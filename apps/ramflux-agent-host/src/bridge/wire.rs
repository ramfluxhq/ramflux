// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Strict bridge v1 framing; media syntax is always inert text on this transport.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

// Bound control-frame memory independently of object-reference file sizes.
// Text admission retains the separate SDK text bound; attachment verification belongs to R5.
pub(super) const MAX_FRAME: usize = 72 * 1024 * 1024;

pub(super) struct ProviderWait<'a> {
    pub wait_ms: u64,
    pub retry_at: &'a str,
}

pub(super) fn provider_wait(params: &Value) -> Result<ProviderWait<'_>> {
    let wait_ms = params.get("wait_ms").and_then(Value::as_u64).ok_or(Error::EngineRejected)?;
    let retry_at = field(params, "retry_at")?;
    let instant =
        time::OffsetDateTime::parse(retry_at, &time::format_description::well_known::Rfc3339)
            .map_err(|_| Error::EngineRejected)?;
    if instant.offset() != time::UtcOffset::UTC {
        return Err(Error::EngineRejected);
    }
    Ok(ProviderWait { wait_ms, retry_at })
}

pub(super) fn attachment_refusal(params: &Value) -> Result<(&str, &str)> {
    let object = field(params, "object_id")?;
    let code = field(params, "code")?;
    if !matches!(
        code,
        "attachment_size_mismatch"
            | "attachment_digest_mismatch"
            | "attachment_name_invalid"
            | "attachment_file_refused"
    ) {
        return Err(Error::EngineRejected);
    }
    Ok((object, code))
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(super) enum Id {
    String(String),
    Number(u64),
    Null,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RpcError {
    pub code: i64,
    pub message: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Frame {
    pub jsonrpc: String,
    pub id: Id,
    pub method: Option<String>,
    pub params: Option<Value>,
    pub result: Option<Value>,
    pub error: Option<RpcError>,
    #[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
    #[serde(skip)]
    pub raw: Value,
}
impl Frame {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        let raw: Value = ramflux_protocol::parse_i_json(bytes)
            .map_err(|_| Error::BridgeRefused { code: -32700 })?;
        #[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
        let recording = raw.clone();
        let frame: Self =
            serde_json::from_value(raw).map_err(|_| Error::BridgeRefused { code: -32600 })?;
        let valid = if frame.method.is_some() {
            frame.result.is_none()
                && frame.error.is_none()
                && frame.params.as_ref().is_some_and(Value::is_object)
        } else {
            frame.params.is_none() && (frame.result.is_some() != frame.error.is_some())
        };
        if frame.jsonrpc != "2.0"
            || !valid
            || matches!(frame.id, Id::Null) && !(frame.method.is_none() && frame.error.is_some())
        {
            return Err(Error::BridgeRefused { code: -32600 });
        }
        #[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
        {
            Ok(Self { raw: recording, ..frame })
        }
        #[cfg(not(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production))))]
        {
            Ok(frame)
        }
    }
}

pub(super) enum ReadFrame {
    Normal(Vec<u8>),
    Oversized(super::wire_drain::OversizedRequest),
}
#[derive(Default)]
pub(super) struct Reader {
    bytes: Vec<u8>,
    drain: Option<super::wire_drain::Drain>,
    ended: bool,
}
impl Reader {
    pub(super) fn is_draining(&self) -> bool {
        self.drain.is_some()
    }
    pub(super) async fn read(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
    ) -> Result<ReadFrame> {
        loop {
            if self.ended {
                let frame = self.drain.as_mut().ok_or(Error::State)?.finish().await?;
                self.drain = None;
                self.ended = false;
                return Ok(ReadFrame::Oversized(frame));
            }
            let chunk = reader.fill_buf().await.map_err(|_| Error::EngineUnavailable)?;
            if chunk.is_empty() {
                return Err(if self.bytes.is_empty() && self.drain.is_none() {
                    Error::EngineUnavailable
                } else {
                    Error::BridgeRefused { code: -32700 }
                });
            }
            let end = chunk.iter().position(|byte| *byte == b'\n');
            let count = end.map_or(chunk.len(), |index| index.saturating_add(1));
            let part = chunk.get(..count).ok_or(Error::EngineRejected)?;
            if self.drain.is_none()
                && self.bytes.len().checked_add(count).is_none_or(|total| total > MAX_FRAME)
            {
                self.drain = Some(super::wire_drain::Drain::start(std::mem::take(&mut self.bytes)));
            }
            if let Some(drain) = &mut self.drain {
                drain.feed(part).await?;
                reader.consume(count);
                if end.is_some() {
                    drain.end();
                    self.ended = true;
                }
            } else {
                self.bytes.try_reserve(part.len()).map_err(|_| Error::Limit)?;
                self.bytes.extend_from_slice(part);
                reader.consume(count);
                if end.is_some() {
                    return Ok(ReadFrame::Normal(std::mem::take(&mut self.bytes)));
                }
            }
        }
    }
}

pub(super) fn request(id: &Id, method: &str, params: Value) -> Value {
    neutralize(Value::Object(serde_json::Map::from_iter([
        ("jsonrpc".into(), json!("2.0")),
        ("id".into(), json!(id)),
        ("method".into(), json!(method)),
        ("params".into(), params),
    ])))
}
pub(super) fn answer(id: &Id, code: Option<i64>) -> Value {
    match code {
        Some(code) => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":"bridge request refused"}})
        }
        None => json!({"jsonrpc":"2.0","id":id,"result":{}}),
    }
}
pub(super) fn neutralize(mut value: Value) -> Value {
    match &mut value {
        Value::String(text) => *text = inert_text(text),
        Value::Array(items) => {
            for item in items {
                *item = neutralize(std::mem::take(item));
            }
        }
        Value::Object(items) => {
            for item in items.values_mut() {
                *item = neutralize(std::mem::take(item));
            }
        }
        _ => {}
    }
    value
}
pub(super) fn inert_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (at, ch) in text.char_indices() {
        out.push(ch);
        if ch == '['
            && text.get(at.saturating_add(1)..).is_some_and(|tail| {
                [
                    "IMAGE:",
                    "FILE:",
                    "AUDIO:",
                    "VIDEO:",
                    "DOCUMENT:",
                    "ATTACHMENT:",
                    "VOICE:",
                    "PHOTO:",
                ]
                .iter()
                .any(|prefix| {
                    tail.get(..prefix.len()).is_some_and(|part| part.eq_ignore_ascii_case(prefix))
                })
            })
        {
            out.push('\u{200b}');
        }
    }
    out
}
pub(super) fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty() && text.len() <= 1024)
        .ok_or(Error::EngineRejected)
}
pub(super) fn digest(value: &Value) -> Result<String> {
    let bytes = ramflux_protocol::canonical_json_bytes(value).map_err(|_| Error::State)?;
    Ok(ramflux_protocol::hash_base64url("ramflux.agent.bridge.receipt.v1", &bytes))
}
