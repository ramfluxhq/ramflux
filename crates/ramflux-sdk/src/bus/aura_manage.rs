// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `aura.host.manage`. Local connections only (`status` / `start` / `stop` / `models`).
//! Wire requests never accept arbitrary binary paths, data directories, or socket paths.

use std::path::PathBuf;

use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::custody_setup::Incoming;
use crate::aura_host::{self, Action, ManageOutcome, Request, SessionMode};
use crate::{LocalBusFrame, LocalBusFrameKind, SdkError};

const FIELDS: &[&str] = &["action", "confirmed", "mode", "near_lang", "far_lang", "voice_id"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    action: String,
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    near_lang: Option<String>,
    #[serde(default)]
    far_lang: Option<String>,
    #[serde(default)]
    voice_id: Option<String>,
}

pub(super) async fn respond(incoming: &mut Incoming) -> Result<Zeroizing<Vec<u8>>, SdkError> {
    let request = incoming.frame()?;
    if request.kind != LocalBusFrameKind::Request {
        return error_frame(request, &aura_host::refused("field_invalid", "request"));
    }
    if let Err(error) = super::requests::deadline(request) {
        return error_frame(request, &error);
    }
    let mut raw = std::mem::take(&mut request.body);
    let parsed = decode(&mut raw);
    match parsed {
        Ok(body) => match apply(body).await {
            Ok(outcome) => {
                let result = serde_json::to_value(outcome)?;
                super::io::encode_local_bus_frame(&super::io::local_bus_response(request, result))
                    .map(Zeroizing::new)
            }
            Err(error) => error_frame(request, &error),
        },
        Err(error) => error_frame(request, &error),
    }
}

fn error_frame(request: &LocalBusFrame, error: &SdkError) -> Result<Zeroizing<Vec<u8>>, SdkError> {
    super::io::encode_local_bus_frame(&super::io::local_bus_error(request, error))
        .map(Zeroizing::new)
}

#[cfg(test)]
pub(crate) fn decode_wire_body_for_validation(body: &mut Value) -> Result<(), SdkError> {
    decode(body).map(|_| ())
}

fn decode(body: &mut Value) -> Result<Body, SdkError> {
    let unknown = match body.as_object() {
        Some(object) => object.keys().any(|key| !FIELDS.contains(&key.as_str())),
        None => true,
    };
    if unknown {
        super::secrets::wipe(body);
        return Err(aura_host::refused("field_invalid", "request"));
    }
    let parsed =
        Body::deserialize(&*body).map_err(|_| aura_host::refused("field_invalid", "request"));
    super::secrets::wipe(body);
    parsed
}

async fn apply(body: Body) -> Result<ManageOutcome, SdkError> {
    let action = parse_action(&body.action)?;
    let mode = match body.mode.as_deref() {
        None => SessionMode::AgentWork,
        Some(raw) => {
            SessionMode::parse(raw).ok_or_else(|| aura_host::refused("field_invalid", "mode"))?
        }
    };
    let request = Request {
        action,
        confirmed: body.confirmed,
        mode,
        near_lang: body.near_lang.unwrap_or_else(|| "zh".to_owned()),
        far_lang: body.far_lang.unwrap_or_else(|| "en".to_owned()),
        voice_id: body.voice_id.filter(|text| !text.is_empty()),
        binary: PathBuf::from("rfa-voice-host"),
        data_dir: None,
        socket_path: None,
    };
    aura_host::check(&request)?;
    aura_host::manage(request).await
}

fn parse_action(text: &str) -> Result<Action, SdkError> {
    match text {
        "status" => Ok(Action::Status),
        "start" => Ok(Action::Start),
        "stop" => Ok(Action::Stop),
        "models" => Ok(Action::Models),
        _ => Err(aura_host::refused("field_invalid", "action")),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::decode_wire_body_for_validation;

    #[test]
    fn wire_decoder_rejects_arbitrary_paths_and_accepts_closed_fields_across_platforms() {
        for forbidden_key in ["socket_path", "binary", "data_dir", "extra_unknown"] {
            let mut body = json!({
                "action": "status",
                forbidden_key: "/tmp/evil.sock",
            });
            assert!(
                decode_wire_body_for_validation(&mut body).is_err(),
                "wire decoder must reject {forbidden_key}"
            );
        }
        let mut valid = json!({
            "action": "models",
            "mode": "call_translation",
            "near_lang": "zh",
            "far_lang": "en",
        });
        assert!(decode_wire_body_for_validation(&mut valid).is_ok());
    }
}
