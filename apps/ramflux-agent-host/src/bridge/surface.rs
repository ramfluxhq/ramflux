// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Real bridge cards become `surface.send` intents. Stream and final mirrors do not.
use super::wire;
use crate::Intent;
use ramflux_protocol::{AppendText, CATALOG_ID, DeleteSurface, SurfaceAction, SurfaceSnapshot};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_BLOCKS: usize = 32;
const MAX_ACTIONS: usize = 16;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) enum StagedCard {
    Create(SurfaceSnapshot),
    Replace(SurfaceSnapshot),
    Append {
        surface_id: String,
        path: String,
        delta: String,
        #[serde(rename = "final")]
        final_: bool,
    },
    Close {
        surface_id: String,
    },
}
impl StagedCard {
    pub(super) fn intent(&self) -> Intent {
        match self {
            Self::Create(snapshot) => Intent::CreateSurface(snapshot.clone()),
            Self::Replace(snapshot) => Intent::ReplaceSurface(snapshot.clone()),
            Self::Append { surface_id, path, delta, final_ } => Intent::AppendText(AppendText {
                surface_id: surface_id.clone(),
                path: path.clone(),
                delta: delta.clone(),
                final_: *final_,
            }),
            Self::Close { surface_id } => {
                Intent::CloseSurface(DeleteSurface { surface_id: surface_id.clone() })
            }
        }
    }
}

/// A card to deliver, or nothing for a mirror, a stream, or a card this host will not render.
#[must_use]
pub(super) fn stage(method: &str, params: &Value) -> Option<StagedCard> {
    if method != "reply.surface" {
        return None;
    }
    let surface_id = wire::field(params, "surface_id").ok()?;
    let turn_id = wire::field(params, "turn_id").ok()?;
    if surface_id.starts_with("stream-") || surface_id == format!("final-{turn_id}") {
        return None;
    }
    let op = wire::field(params, "op").ok()?;
    if over_limit(params) {
        return None;
    }
    let safe = safe_id(surface_id);
    match op {
        "create" | "patch" => {
            let snapshot = snapshot(surface_id, &safe, params)?;
            Some(if op == "create" {
                StagedCard::Create(snapshot)
            } else {
                StagedCard::Replace(snapshot)
            })
        }
        "stream_append" => {
            let delta = params.get("text_delta").and_then(Value::as_str).unwrap_or("");
            if !ramflux_protocol::text_safety::free_text_is_safe(delta) || delta.len() > 4096 {
                return None;
            }
            Some(StagedCard::Append {
                surface_id: safe,
                path: "/reply".into(),
                delta: delta.to_owned(),
                final_: params.get("final").and_then(Value::as_bool).unwrap_or(false),
            })
        }
        "close" => Some(StagedCard::Close { surface_id: safe }),
        _ => None,
    }
}

/// Params for `inbound.surface_action`. `prx_surface_id` is the id PRX issued.
#[must_use]
pub(super) fn action_params(
    action: &SurfaceAction,
    principal: &str,
    device: &str,
    prx_surface_id: &str,
    turn_id: Option<&str>,
    message_id: &str,
) -> Value {
    let material = format!(
        "{}|{}|{}|{}",
        action.conversation_id(),
        prx_surface_id,
        action.action_id(),
        action.version()
    );
    let key = format!(
        "rf:{}",
        ramflux_protocol::hash_base64url("ramflux.agent.bridge.surface.v1", material.as_bytes())
    );
    let mut params = json!({
        "conversation_id": action.conversation_id(),
        "sender": {"principal_id": principal, "device_id": device, "kind": "human", "trust": "verified", "is_self": false},
        "surface_id": prx_surface_id,
        "version": action.version(),
        "surface_hash": action.surface_hash(),
        "action_id": action.action_id(),
        "values": action.values(),
        "args_hash": action.args_hash(),
        "message_id": message_id,
        "idempotency_key": key,
    });
    if let Some(turn_id) = turn_id {
        params["turn_id"] = json!(turn_id);
    }
    params
}

pub(super) fn prx_surface_id(snapshot: &SurfaceSnapshot, fallback: &str) -> String {
    snapshot
        .data_model
        .get("prx_surface_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && id.len() <= 1024)
        .unwrap_or(fallback)
        .to_owned()
}

fn snapshot(raw_id: &str, safe: &str, params: &Value) -> Option<SurfaceSnapshot> {
    let fallback = fallback_text(params)?;
    let mut children = vec![json!("reply")];
    let mut components = vec![
        json!({"id":"root","component":"Column","children":[]}),
        json!({"id":"reply","component":"Text","text":{"@path":"/reply"}}),
    ];
    if let Some(actions) = params.get("actions").and_then(Value::as_array) {
        for (index, action) in actions.iter().take(MAX_ACTIONS).enumerate() {
            let Some(name) = action.get("id").and_then(Value::as_str) else { continue };
            if ramflux_protocol::validate_identifier(name).is_err() {
                continue;
            }
            let button = format!("choice{index}");
            let label = format!("label{index}");
            children.push(json!(button));
            components.push(json!({"id":button,"component":"Button","child":label,"action":{"event":{"name":name,"context":{"decision":name}}}}));
            components.push(json!({"id":label,"component":"Text","text":name}));
        }
    }
    let root = components.first_mut()?.as_object_mut()?;
    root.insert("children".into(), json!(children));
    let data_model = json!({"reply": &fallback, "prx_surface_id": raw_id});
    Some(SurfaceSnapshot {
        surface_id: safe.to_owned(),
        catalog_id: CATALOG_ID.into(),
        fallback_text: fallback,
        metadata: None,
        components,
        data_model,
        final_: Vec::new(),
        closed: false,
    })
}

fn fallback_text(params: &Value) -> Option<String> {
    let text = params
        .get("fallback_text")
        .and_then(Value::as_str)
        .filter(|text| {
            ramflux_protocol::text_safety::free_text_is_safe(text) && !text.trim().is_empty()
        })
        .map(str::to_owned)
        .or_else(|| block_text(params));
    let text = text.unwrap_or_else(|| "Card".to_owned());
    if text.len() > 4096 || !ramflux_protocol::text_safety::free_text_is_safe(&text) {
        return None;
    }
    Some(text)
}

fn block_text(params: &Value) -> Option<String> {
    let blocks = params.get("blocks").and_then(Value::as_array)?;
    if blocks.len() > MAX_BLOCKS {
        return None;
    }
    let text = blocks
        .iter()
        .find_map(|block| block.pointer("/data/text").and_then(Value::as_str).map(str::to_owned))?;
    ramflux_protocol::text_safety::free_text_is_safe(&text).then_some(text)
}

fn over_limit(params: &Value) -> bool {
    params.get("blocks").and_then(Value::as_array).is_some_and(|rows| rows.len() > MAX_BLOCKS)
        || params
            .get("actions")
            .and_then(Value::as_array)
            .is_some_and(|rows| rows.len() > MAX_ACTIONS)
}

fn safe_id(raw: &str) -> String {
    if ramflux_protocol::validate_identifier(raw).is_ok() {
        return raw.to_owned();
    }
    let hex = ramflux_protocol::hash_hex("ramflux.agent.bridge.surface.v1", raw.as_bytes());
    format!("s{}", hex.get(..16).unwrap_or("0"))
}
