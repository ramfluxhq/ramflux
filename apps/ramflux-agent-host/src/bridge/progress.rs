// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bridge activity frames become one `agent.progress` body. Timeline text stays `reply.text`.
use super::wire;
use serde_json::{Value, json};

const TEXT_CAP: usize = 4096;
const TOOL_NAME_CAP: usize = 512;

/// One bus body, or nothing when this frame is not activity.
#[must_use]
pub(super) fn observe(method: &str, params: &Value, idx: u64) -> Option<Value> {
    let conversation = wire::field(params, "conversation_id").ok()?;
    if !conversation_ok(conversation) {
        return None;
    }
    let turn = wire::field(params, "turn_id").ok()?;
    let mut body = json!({
        "conversation_id": conversation,
        "session": conversation,
        "run_id": run_id(turn),
        "idx": idx & ramflux_protocol::MAX_SAFE_JSON_INTEGER,
    });
    match method {
        "turn.status" => status_body(&mut body, params)?,
        "reply.typing" => typing_body(&mut body, params)?,
        "tool.event" => tool_body(&mut body, params)?,
        "reply.task_update" => task_body(&mut body, params)?,
        "reply.surface" => stream_body(&mut body, params)?,
        "attachment.refused" => {
            let (object_id, code) = wire::attachment_refusal(params).ok()?;
            body["kind"] = json!("attachment");
            body["state"] = json!("refused");
            body["object_id"] = json!(object_id);
            body["code"] = json!(code);
        }
        _ => return None,
    }
    Some(body)
}

fn status_body(body: &mut Value, params: &Value) -> Option<()> {
    let state = wire::field(params, "state").ok()?;
    let code = params.pointer("/error/code").and_then(Value::as_str).unwrap_or("unknown");
    match state {
        "provider_waiting" => {
            let waiting = wire::provider_wait(params).ok()?;
            body["kind"] = json!("typing");
            body["state"] = json!("provider_waiting");
            body["wait_ms"] = json!(waiting.wait_ms);
            body["retry_at"] = json!(waiting.retry_at);
        }
        "started" | "thinking" | "tool_running" | "awaiting_approval" => {
            body["kind"] = json!("typing");
            body["state"] = json!("thinking");
        }
        "failed" => {
            failure_body(body, code);
            body["error_code"] = json!(code);
            if let Some(message) = params.pointer("/error/message").and_then(Value::as_str) {
                body["error_message"] = json!(failure_note(message));
            }
        }
        _ => body["kind"] = json!("final"),
    }
    Some(())
}

fn failure_body(body: &mut Value, code: &str) {
    body["kind"] = json!("final");
    body["state"] = json!("failed");
    match code {
        "cancelled" => body["state"] = json!("cancelled"),
        "agent_updated" => {
            body["state"] = json!("interrupted");
            body["reason"] = json!("agent_updated");
        }
        "prx_restarted" => {
            body["state"] = json!("interrupted");
            body["reason"] = json!("prx_restarted");
        }
        "turn_aborted" => {
            body["state"] = json!("interrupted");
            body["reason"] = json!("turn_aborted");
        }
        "bridge_lost" => {
            body["state"] = json!("interrupted");
            body["reason"] = json!("bridge_lost");
        }
        _ => {}
    }
}

fn typing_body(body: &mut Value, params: &Value) -> Option<()> {
    match params.get("on").and_then(Value::as_bool) {
        Some(true) => {
            body["kind"] = json!("typing");
            body["state"] = json!("thinking");
        }
        Some(false) | None => return None,
    }
    Some(())
}

fn tool_body(body: &mut Value, params: &Value) -> Option<()> {
    let phase = wire::field(params, "kind").ok()?;
    if !matches!(phase, "started" | "progress" | "finished" | "failed") {
        return None;
    }
    body["kind"] = json!("tool");
    let cancelled =
        phase == "failed" && params.get("summary").and_then(Value::as_str) == Some("cancelled");
    body["phase"] = json!(if cancelled { "cancelled" } else { phase });
    if cancelled {
        body["state"] = json!("cancelled");
    }
    if let Ok(id) = wire::field(params, "tool_call_id")
        && id_ok(id)
    {
        body["tool_call_id"] = json!(id);
    }
    if let Ok(tool) = wire::field(params, "tool_name")
        && !tool.is_empty()
        && tool.len() <= TOOL_NAME_CAP
        && !tool.chars().any(char::is_control)
    {
        body["tool"] = json!(tool);
    }
    Some(())
}

fn task_body(body: &mut Value, params: &Value) -> Option<()> {
    let phase = wire::field(params, "state").ok()?;
    body["kind"] = json!("tool");
    body["phase"] = json!(if id_ok(phase) { phase } else { "progress" });
    if let Ok(task) = wire::field(params, "task_id")
        && id_ok(task)
    {
        body["tool"] = json!(task);
        body["task_id"] = json!(task);
    }
    Some(())
}

fn stream_body(body: &mut Value, params: &Value) -> Option<()> {
    let surface = wire::field(params, "surface_id").ok()?;
    if !surface.starts_with("stream-") || wire::field(params, "op").ok()? != "stream_append" {
        return None;
    }
    let text = params.get("text_delta").and_then(Value::as_str).unwrap_or("");
    if !text_ok(text) {
        return None;
    }
    body["kind"] = json!("delta");
    body["text"] = json!(cap(text));
    Some(())
}

pub(super) fn run_id(turn_id: &str) -> String {
    if id_ok(turn_id) {
        return turn_id.to_owned();
    }
    let hex = ramflux_protocol::hash_hex("ramflux.agent.bridge.progress.v1", turn_id.as_bytes());
    format!("t{}", hex.get(..32).unwrap_or("0"))
}

fn conversation_ok(value: &str) -> bool {
    if id_ok(value) {
        return true;
    }
    let Some(rest) = value.strip_prefix("dm:") else {
        return false;
    };
    rest.len() == 43
        && rest.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn id_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn text_ok(value: &str) -> bool {
    value
        .chars()
        .all(|character| matches!(character, '\n' | '\r' | '\t') || !character.is_control())
}

pub(super) fn failure_note(text: &str) -> String {
    let text: String = cap(text)
        .chars()
        .map(|character| {
            if character.is_control() && !matches!(character, '\n' | '\r' | '\t') {
                '\u{fffd}'
            } else {
                character
            }
        })
        .collect();
    cap(&wire::inert_text(&text))
}

pub(super) fn cap(text: &str) -> String {
    if text.len() <= TEXT_CAP {
        return text.to_owned();
    }
    let mut end = TEXT_CAP;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("").to_owned()
}
