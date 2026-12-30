// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Persist verified public identity/route/context metadata at actor write boundaries.

use crate::prelude::*;
use serde_json::{Value, json};

pub(crate) fn initialize(account: &LocalBusAccountState) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    let config = &account.gateway_config;
    db.persist_client_record(
        "self",
        "account",
        &json!({"principal_id":config.principal_id,"device_id":config.device_id}),
    )?;
    initialize_own_identity(account)?;
    let mut device = db
        .client_record(
            "device",
            &ramflux_protocol::qualified_device_id(
                &account.principal_commitment,
                &config.device_id,
            )?,
        )?
        .unwrap_or_else(|| json!({}));
    device["principal_id"] = json!(config.principal_id);
    device["principal_commitment"] = json!(account.principal_commitment);
    device["device_id"] = json!(config.device_id);
    db.persist_client_record("device", &config.device_id, &device)?;
    if let Ok(notepad_id) =
        ramflux_protocol::message::dm_scope::derive_notepad(&account.principal_commitment)
    {
        if db.client_record("conversation", &notepad_id)?.is_none() {
            db.persist_client_record(
                "conversation",
                &notepad_id,
                &json!({
                    "id": notepad_id,
                    "kind": "notepad",
                    "title": Value::Null,
                    "group_id": Value::Null,
                    "participants": [config.principal_id],
                    "participant_roots": [account.principal_commitment],
                }),
            )?;
        }
        db.ensure_conversation_list_state(&notepad_id)?;
    }
    Ok(())
}

fn initialize_own_identity(account: &LocalBusAccountState) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    let config = &account.gateway_config;
    let mut identity = db.client_record("identity", &config.principal_id)?.unwrap_or_else(||json!({"id":config.principal_id,"principal_id":config.principal_id,"display_name":null,"kind":null,"is_self":true,"contact_identity_commitment":account.principal_commitment,"safety_number":null}));
    let mut devices = identity["devices"].as_array().cloned().unwrap_or_default();
    let mut device = devices.iter().find(|d|d["device_id"]==config.device_id).cloned().unwrap_or_else(||json!({"id":config.device_id,"device_id":config.device_id,"label":null,"last_seen":null}));
    device["target_delivery_id"] = json!(config.target_delivery_id);
    if let Some(branch) = &account.client.device_branch {
        device["signing_public_key"] = json!(branch.public_key_base64url());
    }
    if let Some(native) = &account.client.born_v3_account
        && let Some(certificate) = native
            .record()
            .body
            .devices
            .iter()
            .find(|entry| entry.device_id == config.device_id)
            .and_then(|entry| entry.branch_certificate.as_ref())
    {
        // This is verified historical metadata, not a fresh capability grant. Data reads
        // must remain available after a branch lease expires or its vault is locked.
        device["signing_public_key"] = json!(certificate.body.branch_signing_public_key);
    }
    devices.retain(|d| d["device_id"] != config.device_id);
    devices.push(device);
    identity["devices"] = json!(devices);
    db.persist_client_record("identity", &config.principal_id, &identity)?;
    Ok(())
}

pub(crate) fn capture(
    account: &LocalBusAccountState,
    request: &LocalBusFrame,
    response: &Value,
) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    let body = &request.body;
    let own = &account.gateway_config.principal_id;
    if matches!(request.method.as_str(), "contact.safety_number" | "contact.verify")
        && let Some(commitment) =
            response.get("contact_identity_commitment").and_then(Value::as_str)
        && let Some(peer) = db.client_record("commitment", commitment)?
        && let Some(id) = peer.get("principal_id").and_then(Value::as_str)
        && let Some(mut value) = db.client_record("identity", id)?
    {
        value["safety_number"] = response.get("safety_number").cloned().unwrap_or(Value::Null);
        db.persist_client_record("identity", id, &value)?;
    }
    if request.method == "message.submit" {
        capture_direct_route(db, body)?;
    }
    if request.method.starts_with("object.put")
        && let Some(id) = body.get("object_id").and_then(Value::as_str)
    {
        object_metadata(db, id, body, own, None)?;
    }
    if matches!(request.method.as_str(), "object.get" | "object.get.begin")
        && let Some(id) = body.get("object_id").and_then(Value::as_str)
    {
        let mut value = db.client_record("object", id)?.unwrap_or_else(|| json!({}));
        if let Some(len) = response.get("total_len") {
            value["size"] = len.clone();
        }
        db.persist_client_record("object", id, &value)?;
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct ObjectMetadata {
    name: Option<String>,
    mime: Option<String>,
    relay_endpoint: Option<String>,
}

fn object_metadata(
    db: &AccountDb,
    id: &str,
    body: &Value,
    own: &str,
    message: Option<&Value>,
) -> Result<(), SdkError> {
    let mut value = db
        .client_record("object", id)?
        .unwrap_or_else(|| json!({"direction":"outgoing","owner":own}));
    let metadata: ObjectMetadata = serde_json::from_value(body.clone())?;
    for (field, text) in [
        ("name", metadata.name),
        ("mime", metadata.mime),
        ("relay_endpoint", metadata.relay_endpoint),
    ] {
        if let Some(text) = text {
            if text.len() > 1024 {
                return Err(SdkError::LocalBus(format!("{field} exceeds 1024 bytes")));
            }
            value[field] = json!(text);
        }
    }
    if let Some(encoded) = body.get("plaintext_base64").and_then(Value::as_str) {
        // Successful dispatch has already validated this base64url payload.
        value["size"] = json!(encoded.trim_end_matches('=').len() * 3 / 4);
    } else if let Some(len) = body.get("total_len") {
        value["size"] = len.clone();
    }
    if let Some(message) = message {
        value["conversation_id"] = message["conversation_id"].clone();
        value["message_id"] = message["message_id"].clone();
    }
    db.persist_client_record("object", id, &value)?;
    Ok(())
}
fn required<'a>(value: &'a Value, key: &str) -> Result<&'a str, SdkError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::LocalBus(format!("missing {key}")))
}

pub(crate) fn capture_mcp_event(
    account: &LocalBusAccountState,
    request: &LocalBusFrame,
    event_type: &str,
    body: &mut Value,
) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    if let Some(id) = body.get("approval_id").and_then(Value::as_str).map(str::to_owned) {
        let previous = db.client_record("approval", &id)?.unwrap_or_else(|| json!({}));
        for field in ["conversation_id", "context_id"] {
            body[field] = request
                .body
                .get(field)
                .cloned()
                .or_else(|| previous.get(field).cloned())
                .unwrap_or(Value::Null);
        }
        let mut record = body.clone();
        record["id"] = json!(id);
        if event_type != "mcp.approval.request"
            && record.get("status").and_then(Value::as_str) == Some("pending")
        {
            record["status"] = json!(event_type);
        }
        db.persist_client_record("approval", &id, &record)?;
    }
    Ok(())
}

/// Authored send owns participants and immutable roots. Capture only presentation/route fields.
fn capture_direct_route(db: &AccountDb, body: &Value) -> Result<(), SdkError> {
    let id = required(body, "conversation_id")?;
    let mut record = db
        .client_record("conversation", id)?
        .ok_or_else(|| SdkError::LocalBus("authored conversation context missing".into()))?;
    if record["kind"] != "direct" || !record["group_id"].is_null() {
        return Err(SdkError::LocalBus("authored direct context mismatch".into()));
    }
    if let Some(title) = body.get("title") {
        record["title"] = title.clone();
    }
    record["direct_route"] = json!({
        "recipient_principal_commitment": body.get("recipient_principal_commitment"),
        "recipient_device_ids": body.get("recipient_device_id")
            .map_or_default(|id| vec![id.clone()]),
        "target_delivery_id": body.get("target_delivery_id"),
        "federation": body.get("federation"),
    });
    db.persist_client_record("conversation", id, &record)?;
    Ok(())
}
