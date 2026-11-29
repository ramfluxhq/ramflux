// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! `GET /api/sessions/{session_id}/runs/{run_id}` (`run_readback_v1`).
//!
//! The record is the durable run: identity, status, and the assistant reply when the run has
//! finished. A running run has `reply: null`. A deleted run has `deleted: true`. In this version
//! `attachments` and `input_attachments` are always empty arrays.

use crate::capabilities::{Capabilities, RUN_READBACK_V1, require};
use crate::client::PrxClient;
use crate::error::{ApiCode, PrxError, decode_ok, local_refusal, protocol};
use crate::run::{RunCode, RunState, run_state};
use reqwest::Method;
use serde::Deserialize;
use serde_json::Value;

/// One durable run. `reply` is `None` while the run is still going, and when the body sent JSON null.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReadback {
    pub run_id: String,
    pub client_message_id: String,
    pub agent: String,
    pub attempt: u32,
    pub status: RunState,
    pub code: Option<RunCode>,
    pub reply: Option<String>,
    pub deleted: bool,
}

#[derive(Deserialize)]
struct WireRun {
    run_id: String,
    client_message_id: String,
    agent: String,
    attempt: u32,
    status: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    reply: Option<String>,
    #[serde(default)]
    attachments: Vec<Value>,
    #[serde(default)]
    input_attachments: Vec<Value>,
    #[serde(default)]
    deleted: bool,
}

fn run_record_path(session_id: &str, run_id: &str) -> Result<String, PrxError> {
    let session_safe = !session_id.is_empty()
        && session_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    let run_safe =
        !run_id.is_empty() && run_id.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b'-');
    if session_safe && run_safe {
        Ok(format!("/api/sessions/{session_id}/runs/{run_id}"))
    } else {
        Err(local_refusal(ApiCode::FieldInvalid))
    }
}

fn decode_run(body: &[u8], run_id: &str) -> Result<RunReadback, PrxError> {
    let wire: WireRun = decode_ok(body)?;
    if wire.run_id != run_id {
        return Err(protocol("run readback names a different run"));
    }
    if wire.client_message_id.is_empty() || wire.client_message_id.len() > 128 {
        return Err(protocol("run readback client_message_id is empty or too long"));
    }
    if wire.agent.len() > 128 || wire.attempt == 0 {
        return Err(protocol("run readback agent or attempt is not usable"));
    }
    if !wire.attachments.is_empty() || !wire.input_attachments.is_empty() {
        return Err(protocol("run readback attachments are not empty in run_readback_v1"));
    }
    let (status, code) = run_state(&wire.status, wire.code.as_deref())?;
    if matches!(status, RunState::Running | RunState::Cancelling) && wire.reply.is_some() {
        return Err(protocol("a running run readback carried a reply"));
    }
    Ok(RunReadback {
        run_id: wire.run_id,
        client_message_id: wire.client_message_id,
        agent: wire.agent,
        attempt: wire.attempt,
        status,
        code,
        reply: wire.reply,
        deleted: wire.deleted,
    })
}

impl PrxClient {
    /// Reads one run. Needs `run_readback_v1`. A missing token refuses before any request.
    ///
    /// # Errors
    /// Returns `Unsupported` when the token is not advertised, `Api` `run_unknown` on 404,
    /// or a transport or contract error.
    pub async fn read_run(
        &self,
        caps: &Capabilities,
        session_id: &str,
        run_id: &str,
    ) -> Result<RunReadback, PrxError> {
        require(caps, RUN_READBACK_V1)?;
        let path = run_record_path(session_id, run_id)?;
        let raw = self.transport.call(Method::GET, &path, None, None).await?;
        decode_run(&raw.body, run_id)
    }
}
