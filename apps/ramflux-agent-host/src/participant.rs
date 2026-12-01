// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain
//! Revalidate current rfd projections before reading content and immediately before sending.
use crate::{AgentBus, Checkpoint, Error, Result};
use serde_json::{Value, json};

pub(crate) async fn directory_find(
    bus: &mut impl AgentBus,
    method: &str,
    field: &str,
    matches: impl Fn(&Value) -> bool,
) -> Result<Option<Value>> {
    let mut cursor = Value::Null;
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let page = bus.request(method, json!({"limit":100,"cursor":cursor}), None).await?;
        let batch = page[field].as_array().ok_or(Error::State)?;
        if batch.len() > 100
            || serde_json::to_vec(&page).map_err(|_| Error::State)?.len() > 1_048_576
        {
            return Err(Error::Limit);
        }
        if let Some(row) = batch.iter().find(|row| matches(row)) {
            return Ok(Some(row.clone()));
        }
        let next = page["next_cursor"].clone();
        if next.is_null() {
            return Ok(None);
        }
        let key = next.as_str().filter(|s| !s.is_empty() && s.len() <= 4096).ok_or(Error::State)?;
        if seen.len() >= 10_000 || !seen.insert(key.to_owned()) {
            return Err(Error::Limit);
        }
        cursor = next;
    }
}
pub(crate) async fn snapshot(bus: &mut impl AgentBus, method: &str, field: &str) -> Result<()> {
    directory_find(bus, method, field, |_| false).await?;
    Ok(())
}
async fn direct_peer(bus: &mut impl AgentBus, message: &Value) -> Result<Value> {
    let commitment = field(&message["author"], "account_anchor")?;
    let mut peer = directory_find(bus, "identity.directory", "identities", |peer| {
        peer["contact_identity_commitment"] == commitment
    })
    .await?
    .ok_or(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotFound))?;
    if peer["devices"].as_array().is_some_and(Vec::is_empty) {
        // One bounded verified manifest fetch and store for an existing contact.
        let commitment = field(&peer, "contact_identity_commitment")?.to_owned();
        bus.request("device.refresh", json!({"principal_commitment":commitment.clone()}), None)
            .await?;
        peer = directory_find(bus, "identity.directory", "identities", |candidate| {
            candidate["contact_identity_commitment"] == commitment
        })
        .await?
        .ok_or(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotFound))?;
    }
    Ok(peer)
}
/// Revalidates the headless account. Returns its custodian when that is a different account.
pub(crate) async fn identity(
    bus: &mut impl AgentBus,
    state: &mut Checkpoint,
    account: &str,
) -> Result<Option<String>> {
    let status = bus.request("account.status", json!({}), None).await?;
    if !status_ready(&status) {
        return Err(Error::IdentityLost);
    }
    let principal = field(&status, "principal_id").map_err(|_| Error::IdentityLost)?;
    let devices = bus.request("device.list", json!({}), None).await?;
    let device = field(&devices, "local_device_id").map_err(|_| Error::IdentityLost)?;
    if devices["principal_id"] != principal || !contains(&devices["devices"], "device_id", device) {
        return Err(Error::IdentityLost);
    }
    let own = directory_find(bus, "identity.directory", "identities", |v| {
        v["principal_id"] == principal && v["is_self"] == true
    })
    .await?
    .ok_or(Error::IdentityLost)?;
    if own["kind"] != "headless_ai" {
        return Err(Error::IdentityLost);
    }
    if !state.account_id.is_empty()
        && (state.account_id != account
            || state.principal_id != principal
            || state.device_id != device)
    {
        return Err(Error::IdentityLost);
    }
    state.account_id = account.into();
    state.principal_id = principal.into();
    state.device_id = device.into();
    state.native_account = status.get("client_mode").is_none();
    Ok(status
        .get("custodian_account_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && *id != account)
        .map(str::to_owned))
}

fn status_ready(status: &Value) -> bool {
    if status.get("client_mode").is_some() {
        return status["client_mode"] == "headless_ai" && status["local_device_authorized"] == true;
    }
    if status["principal_kind"] != "headless_ai"
        || status["authority_blocked"] == true
        || status["local_device_authorized"] != true
    {
        return false;
    }
    match status.get("networking").and_then(Value::as_str) {
        Some("live") => status.get("networking_reason").is_none_or(serde_json::Value::is_null),
        Some(_) => false,
        None => status["state"] == "unlocked",
    }
}

pub(crate) async fn conversation(
    bus: &mut impl AgentBus,
    state: &Checkpoint,
    id: &str,
) -> Result<Option<Value>> {
    let Some(row) =
        directory_find(bus, "conversation.directory", "conversations", |r| r["id"] == id).await?
    else {
        return Ok(None);
    };
    if row["removed"] == true || row["deleted"] == true {
        return Ok(None);
    }
    if let Some(group) = row["group_id"].as_str() {
        let membership = bus.request("group.members", json!({"group_id":group}), None).await?;
        if membership["deleted"] == true
            || !array_has(&membership["members"], &state.device_id)
                && !array_has(&membership["members"], &state.principal_id)
        {
            return Ok(None);
        }
        if state.native_account && !pinned_native_member(bus, state, &membership).await? {
            return Ok(None);
        }
    } else if row["kind"] != "direct" || !array_has(&row["participants"], &state.principal_id) {
        return Ok(None);
    }
    Ok(Some(row))
}

async fn pinned_native_member(
    bus: &mut impl AgentBus,
    state: &Checkpoint,
    membership: &Value,
) -> Result<bool> {
    // The effective device list alone is a display projection. Require the signed,
    // root-qualified roster and the current verified self identity as well.
    let Some(own) = directory_find(bus, "identity.directory", "identities", |row| {
        row["is_self"] == true && row["principal_id"] == state.principal_id
    })
    .await?
    else {
        return Ok(false);
    };
    let Some(root) = own["contact_identity_commitment"].as_str().filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    let Some(device) = own["devices"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["device_id"] == state.device_id))
    else {
        return Ok(false);
    };
    let Some(key) = device["signing_public_key"].as_str().filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    Ok(array_has(&membership["members"], &state.device_id)
        && membership["member_roster"].as_array().is_some_and(|members| {
            members.iter().any(|member| {
                let pin = &member["identity"];
                pin["principal_id"] == state.principal_id
                    && pin["root_commitment"] == root
                    && (pin["device_id"] != state.device_id || pin["signing_public_key"] == key)
            })
        })
        && !membership["excluded_devices"].as_array().is_some_and(|rows| {
            rows.iter()
                .any(|row| row["root_commitment"] == root && row["device_id"] == state.device_id)
        }))
}
pub(crate) fn array_has(value: &Value, id: &str) -> bool {
    value.as_array().is_some_and(|values| values.iter().any(|v| v == id))
}
fn contains(value: &Value, key: &str, id: &str) -> bool {
    value.as_array().is_some_and(|values| values.iter().any(|v| v[key] == id))
}
pub(crate) fn field<'a>(value: &'a Value, key: &'static str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 1024)
        .ok_or(Error::MalformedField(key))
}

pub(crate) async fn bridge_sender(bus: &mut impl AgentBus, message: &Value) -> Result<Value> {
    let root = field(&message["author"], "account_anchor")?;
    let device = field(&message["author"], "device_id")?;
    let identity = directory_find(bus, "identity.directory", "identities", |row| {
        row["contact_identity_commitment"] == root
    })
    .await?
    .ok_or(Error::Unauthorized)?;
    let principal = field(&identity, "principal_id")?;
    let kind = match identity["kind"].as_str() {
        Some("headless_ai" | "bot" | "workflow") => "headless_ai",
        Some("human") => "human",
        _ => return Err(Error::Unauthorized),
    };
    let timestamp = message
        .get("hlc_ms")
        .and_then(Value::as_u64)
        .ok_or(Error::MalformedField("message timestamp"))?;
    Ok(
        serde_json::json!({"principal_id":principal,"device_id":device,"kind":kind,"trust":match identity["safety_state"].as_str() { Some("verified") => "verified", Some("verification_stale") => "stale", _ => "unverified" },"is_self":false,"timestamp_ms":timestamp}),
    )
}

/// Directory kind (the SDK-verified AI marker) of the message author.
pub(crate) async fn author_kind(
    bus: &mut impl AgentBus,
    message: &Value,
) -> Result<crate::loop_guard::AuthorKind> {
    let root = field(&message["author"], "account_anchor")?;
    let identity = directory_find(bus, "identity.directory", "identities", |row| {
        row["contact_identity_commitment"] == root
    })
    .await?;
    Ok(crate::loop_guard::AuthorKind::from_directory(
        identity.as_ref().and_then(|row| row["kind"].as_str()),
    ))
}

pub(crate) async fn sender_display_name(
    bus: &mut impl AgentBus,
    message: &Value,
) -> Result<String> {
    let root = field(&message["author"], "account_anchor")?;
    let identity = directory_find(bus, "identity.directory", "identities", |row| {
        row["contact_identity_commitment"] == root
    })
    .await?;
    Ok(identity
        .as_ref()
        .and_then(|row| row["display_name"].as_str())
        .filter(|name| !name.is_empty() && name.len() <= 256)
        .unwrap_or("unknown")
        .chars()
        .filter(|character| !character.is_control())
        .take(128)
        .collect())
}

pub(crate) async fn mentions_self(
    bus: &mut impl AgentBus,
    state: &Checkpoint,
    message: &Value,
) -> Result<bool> {
    let Some(entities) = message.pointer("/content/message/entities") else { return Ok(false) };
    let rows = entities.as_array().ok_or(Error::MalformedField("entities"))?;
    if rows.len() > 1024 {
        return Err(Error::Limit);
    }
    let own = directory_find(bus, "identity.directory", "identities", |row| {
        row["is_self"] == true && row["principal_id"] == state.principal_id
    })
    .await?
    .ok_or(Error::IdentityLost)?;
    let root = field(&own, "contact_identity_commitment")?;
    for entity in rows {
        let entity: ramflux_protocol::message::Entity =
            serde_json::from_value(entity.clone()).map_err(|_| Error::MalformedField("entity"))?;
        if entity.kind == ramflux_protocol::message::EntityKind::EntityMention as i32
            && entity.value.as_deref() == Some(root)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) async fn self_anchor(bus: &mut impl AgentBus, state: &Checkpoint) -> Result<String> {
    let own = directory_find(bus, "identity.directory", "identities", |row| {
        row["is_self"] == true && row["principal_id"] == state.principal_id
    })
    .await?
    .ok_or(Error::IdentityLost)?;
    field(&own, "contact_identity_commitment").map(str::to_owned)
}

pub(crate) async fn reply_outputs(
    bus: &mut impl AgentBus,
    state: &Checkpoint,
    conversation: &Value,
    message: &Value,
    text: &str,
    index: usize,
) -> Result<Vec<crate::checkpoint::Output>> {
    let conversation_id = field(conversation, "id")?;
    let input_id = field(message, "id")?;
    let operation = ramflux_protocol::hash_base64url(
        "ramflux.agent.reply.v1",
        &ramflux_protocol::canonical_json_bytes(&(
            &state.account_id,
            conversation_id,
            input_id,
            index,
        ))
        .map_err(|_| Error::State)?,
    );
    let message_id = format!("agent-{operation}");
    let mut body = json!({"conversation_id":conversation_id,"message_id":message_id,"sender_id":state.device_id,"encrypted_body_base64":"","plaintext_body_base64":ramflux_protocol::encode_base64url(text.as_bytes())});
    if let Some(group) = conversation["group_id"].as_str() {
        body["group_id"] = json!(group);
        if state.native_account {
            body["sender_id"] = json!(state.principal_id);
        }
        Ok(vec![crate::checkpoint::Output {
            method: "group.send".into(),
            operation_id: operation,
            body,
        }])
    } else {
        let peer = direct_peer(bus, message).await?;
        let principal = field(&peer, "principal_id")?.to_owned();
        if principal == state.principal_id || !array_has(&conversation["participants"], &principal)
        {
            return Err(Error::Unauthorized);
        }
        let devices = peer["devices"]
            .as_array()
            .filter(|devices| !devices.is_empty())
            .ok_or(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotFound))?;
        let mut active = devices
            .iter()
            .filter(|device| device["revoked"] != true && device["status"] != "revoked")
            .collect::<Vec<_>>();
        active.sort_by_key(|device| device["device_id"].as_str());
        if active.is_empty() {
            return Err(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotFound));
        }
        if active.len() > 96 {
            return Err(Error::Limit);
        }
        let created_at = crate::bus::now_ms() / 1000;
        let mut outputs = Vec::with_capacity(active.len());
        for device in active {
            let mut body = body.clone();
            let device_id = field(device, "device_id")
                .map_err(|_| Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotFound))?;
            let delivery_id = field(device, "target_delivery_id")
                .map_err(|_| Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotFound))?;
            let operation_id = ramflux_protocol::hash_base64url(
                "ramflux.agent.reply.device.v1",
                &ramflux_protocol::canonical_json_bytes(&(&operation, device_id))
                    .map_err(|_| Error::State)?,
            );
            body["recipient_device_id"] = json!(device_id);
            body["recipient_principal_commitment"] =
                json!(field(&peer, "contact_identity_commitment")?);
            body["target_delivery_id"] = json!(delivery_id);
            body["source_principal_id"] = json!(state.principal_id);
            body["envelope_id"] = json!(format!("agent-env-{operation_id}"));
            // Freeze this timestamp in the prepared checkpoint so retries reuse the same intent.
            // A delayed input must not inherit an expired gateway delivery timestamp.
            body["created_at"] = json!(created_at);
            body["ttl"] = json!(300);
            outputs.push(crate::checkpoint::Output {
                method: "message.submit".into(),
                operation_id,
                body,
            });
        }
        Ok(outputs)
    }
}

/// One native message on the existing conversation pipeline, without an invented input author.
pub(crate) fn unsolicited_outputs(
    state: &Checkpoint,
    conversation: &str,
    turn_message: &str,
    text: &str,
    index: usize,
) -> Result<Vec<crate::checkpoint::Output>> {
    let operation = ramflux_protocol::hash_base64url(
        "ramflux.agent.unsolicited.reply.v1",
        &ramflux_protocol::canonical_json_bytes(&(
            &state.account_id,
            conversation,
            turn_message,
            index,
        ))
        .map_err(|_| Error::State)?,
    );
    Ok(vec![crate::checkpoint::Output {
        method: "conversation.send".into(),
        operation_id: operation,
        body: json!({"conversation_id":conversation,"text":text}),
    }])
}

#[cfg(test)]
mod status_tests {
    use super::*;

    #[test]
    fn native_status_requires_live_unfenced_authority_and_supports_legacy_shape() {
        let native = json!({
            "account_id":"agent", "local_account_id":"agent", "state":"unlocked",
            "networking":"live", "networking_reason":null, "display_name":"Agent", "local_device_authorized":true,
            "principal_id":"principal", "principal_kind":"headless_ai", "authority_blocked":false,
            "principal_commitment":"commitment", "device_id":"device",
            "target_delivery_id":"target", "node_id":"node", "session_id":"session",
            "active_transport_kind":"quic", "pending_deliveries":0
        });
        assert!(status_ready(&native));
        let mut pending = native.clone();
        pending["networking"] = json!("networking_pending");
        pending["networking_reason"] = json!({"kind":"node_unreachable","retry_after_ms":100});
        assert!(!status_ready(&pending));
        let mut revoked = native.clone();
        revoked["local_device_authorized"] = json!(false);
        assert!(!status_ready(&revoked));
        let mut fenced = native;
        fenced["authority_blocked"] = json!(true);
        assert!(!status_ready(&fenced));
        assert!(status_ready(&json!({"client_mode":"headless_ai","local_device_authorized":true})));
    }
}
