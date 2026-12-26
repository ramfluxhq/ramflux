// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC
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
    check_status(&status)?;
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
    if let Some(anchor) = own
        .get("contact_identity_commitment")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            status.get("principal_commitment").and_then(Value::as_str).filter(|s| !s.is_empty())
        })
    {
        anchor.clone_into(&mut state.agent_anchor);
    }
    Ok(status
        .get("custodian_account_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && *id != account)
        .map(str::to_owned))
}

pub(crate) fn check_status(status: &Value) -> Result<()> {
    if status.get("client_mode").is_some() {
        return if status["client_mode"] == "headless_ai"
            && status["local_device_authorized"] == true
        {
            Ok(())
        } else {
            Err(Error::IdentityLost)
        };
    }
    if status["principal_kind"] != "headless_ai"
        || status["authority_blocked"] == true
        || status["local_device_authorized"] != true
        || status["state"] == "locked"
    {
        return Err(Error::IdentityLost);
    }
    if matches!(
        status.pointer("/networking_reason/kind").and_then(Value::as_str),
        Some("branch_revoked" | "account_deleted" | "credential_rejected" | "device_revoked")
    ) {
        return Err(Error::IdentityLost);
    }
    let ready = match status.get("networking").and_then(Value::as_str) {
        Some("live") => status.get("networking_reason").is_none_or(serde_json::Value::is_null),
        Some(_) => false,
        None => status["state"] == "unlocked",
    };
    if ready { Ok(()) } else { Err(Error::Bus) }
}

#[cfg(test)]
fn status_ready(status: &Value) -> bool {
    check_status(status).is_ok()
}

pub(crate) async fn conversation(
    bus: &mut impl AgentBus,
    state: &Checkpoint,
    id: &str,
) -> Result<Option<Value>> {
    let Some(row) =
        directory_find(bus, "conversation.directory", "conversations", |r| r["id"] == id).await?
    else {
        return group_conversation(bus, id).await;
    };
    if row["removed"] == true || row["deleted"] == true {
        return Ok(None);
    }
    if !row["group_id"].is_null()
        || row["kind"] != "direct"
        || !array_has(&row["participants"], &state.principal_id)
    {
        return Ok(None);
    }
    Ok(Some(row))
}

/// A group id is 32 bytes as base64url (43 chars) or hex (64 chars).
pub(crate) fn is_group_id(id: &str) -> bool {
    (id.len() == 43
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
        || (id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Pseudo conversation row for an MLS group this account is currently an active member of.
/// The group id is the conversation id. `group.list` carries only joined, not removed, groups.
async fn group_conversation(bus: &mut impl AgentBus, id: &str) -> Result<Option<Value>> {
    if !is_group_id(id) {
        return Ok(None);
    }
    let mut cursor = Value::Null;
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let page = bus.request("group.list", json!({"limit":100,"cursor":cursor}), None).await?;
        let batch = page["groups"].as_array().ok_or(Error::State)?;
        if batch.len() > 100
            || serde_json::to_vec(&page).map_err(|_| Error::State)?.len() > 1_048_576
        {
            return Err(Error::Limit);
        }
        if let Some(row) = batch.iter().find(|row| row["group_id"] == id) {
            if row["state"] != "active" {
                return Ok(None);
            }
            let members = row["members"].as_u64().filter(|count| *count > 0).ok_or(Error::State)?;
            return Ok(Some(json!({
                "id": id, "group_id": id, "kind": "group",
                "title": row["name"], "member_count": members,
            })));
        }
        let next = page["cursor"].clone();
        if next.is_null() {
            return Ok(None);
        }
        let key = next.as_str().filter(|s| !s.is_empty() && s.len() <= 4096).ok_or(Error::State)?;
        if seen.len() >= 1_000 || !seen.insert(key.to_owned()) {
            return Err(Error::Limit);
        }
        cursor = next;
    }
}

/// This account's own roster anchor in an MLS group (`group.members` row with `is_me`).
pub(crate) async fn group_self_anchor(bus: &mut impl AgentBus, group_id: &str) -> Result<String> {
    let mut cursor = Value::Null;
    for _ in 0..64 {
        let page = bus
            .request(
                "group.members",
                json!({"group_id":group_id,"limit":200,"cursor":cursor}),
                None,
            )
            .await?;
        let rows = page["rows"].as_array().ok_or(Error::State)?;
        if let Some(own) = rows.iter().find(|row| row["is_me"] == true) {
            return field(own, "anchor").map(str::to_owned);
        }
        cursor = page["cursor"].clone();
        if cursor.is_null() {
            break;
        }
    }
    Err(Error::IdentityLost)
}

/// Current roster of a group this account belongs to, at most ten 200-row pages.
pub(crate) async fn group_roster(bus: &mut impl AgentBus, group_id: &str) -> Result<Vec<Value>> {
    let mut roster = Vec::new();
    let mut cursor = Value::Null;
    for _ in 0..10 {
        let page = bus
            .request(
                "group.members",
                json!({"group_id":group_id,"limit":200,"cursor":cursor}),
                None,
            )
            .await?;
        let rows = page["rows"].as_array().ok_or(Error::State)?;
        if rows.len() > 200 {
            return Err(Error::Limit);
        }
        roster.extend(rows.iter().cloned());
        let next = page["cursor"].clone();
        if next.is_null() {
            return Ok(roster);
        }
        if next == cursor || !next.is_string() {
            return Err(Error::State);
        }
        cursor = next;
    }
    Err(Error::Limit)
}

/// Keep the requested anchors that name another current member, in the requested order.
pub(crate) async fn group_mention_targets(
    bus: &mut impl AgentBus,
    group_id: &str,
    requested: Vec<String>,
) -> Result<Vec<String>> {
    let roster = group_roster(bus, group_id).await?;
    Ok(requested
        .into_iter()
        .filter(|anchor| {
            let mut known = roster.iter().filter(|row| row["anchor"] == anchor.as_str()).peekable();
            !anchor.is_empty() && known.peek().is_some() && known.all(|row| row["is_me"] == false)
        })
        .collect())
}

/// Resolve a reply through at most ten 200-row pages, respecting the visible history floor.
pub(crate) async fn group_reply_author(
    bus: &mut impl AgentBus,
    group_id: &str,
    post: &Value,
    own_anchor: &str,
) -> Result<Option<String>> {
    let Some(target) = post["reply_to"].as_str().filter(|id| !id.is_empty()) else {
        return Ok(None);
    };
    let Some(row) =
        crate::group_history::find(bus, group_id, target, post["log_seq"].as_u64()).await?
    else {
        return Ok(None);
    };
    if row["author"]["is_me"] == true {
        return Ok(Some(own_anchor.to_owned()));
    }
    Ok(row["author"]["anchor"].as_str().filter(|id| !id.is_empty()).map(str::to_owned))
}

/// Bridge sender of a group post. The MLS post author carries a roster anchor and the AI flag
/// only, so the anchor stands in for the principal and device identifiers.
pub(crate) fn group_post_sender(post: &Value) -> Result<Value> {
    let anchor = field(&post["author"], "anchor")?;
    let timestamp = post["appended_at"].as_u64().ok_or(Error::MalformedField("appended_at"))?;
    let kind = if post["author"]["ai_flag"] == true { "headless_ai" } else { "human" };
    Ok(
        json!({"principal_id":anchor,"device_id":anchor,"kind":kind,"trust":"unverified","is_self":false,"timestamp_ms":timestamp}),
    )
}

pub(crate) fn group_author_kind(post: &Value) -> crate::loop_guard::AuthorKind {
    if post["author"]["ai_flag"] == true {
        crate::loop_guard::AuthorKind::Agent
    } else {
        crate::loop_guard::AuthorKind::Human
    }
}

pub(crate) fn group_display_name(post: &Value) -> String {
    post["author"]["display"]
        .as_str()
        .filter(|name| !name.is_empty() && name.len() <= 256)
        .unwrap_or("unknown")
        .chars()
        .filter(|character| !character.is_control())
        .take(128)
        .collect()
}

pub(crate) fn group_mentions(post: &Value, own_anchor: &str) -> bool {
    post["mentions"].as_array().is_some_and(|rows| rows.iter().any(|row| row == own_anchor))
}

/// One MLS `group.send` reply. The post id of the input is the reply target.
pub(crate) fn group_outputs(
    state: &Checkpoint,
    group_id: &str,
    input_id: &str,
    text: &str,
    index: usize,
    mentions: &[String],
) -> Result<Vec<crate::checkpoint::Output>> {
    let operation = ramflux_protocol::hash_base64url(
        "ramflux.agent.reply.group.v1",
        &ramflux_protocol::canonical_json_bytes(&(&state.account_id, group_id, input_id, index))
            .map_err(|_| Error::State)?,
    );
    let mut body = json!({"group_id":group_id,"text":text,"reply_to":input_id});
    set_mentions(&mut body, mentions);
    Ok(vec![crate::checkpoint::Output {
        method: "group.send".into(),
        operation_id: operation,
        body,
    }])
}

fn set_mentions(body: &mut Value, mentions: &[String]) {
    if !mentions.is_empty() {
        body["mentions"] = json!(mentions);
    }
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
    let body = json!({"conversation_id":conversation_id,"message_id":message_id,"sender_id":state.device_id,"encrypted_body_base64":"","plaintext_body_base64":ramflux_protocol::encode_base64url(text.as_bytes())});
    if !conversation["group_id"].is_null() {
        return Err(Error::Unauthorized);
    }
    let peer = direct_peer(bus, message).await?;
    let principal = field(&peer, "principal_id")?.to_owned();
    if principal == state.principal_id || !array_has(&conversation["participants"], &principal) {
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

/// One native message on the existing conversation pipeline, without an invented input author.
/// `group` carries the checked mentions of a group reply and is absent for a direct chat.
pub(crate) fn unsolicited_outputs(
    state: &Checkpoint,
    conversation: &str,
    turn_message: &str,
    text: &str,
    index: usize,
    group: Option<&[String]>,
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
    let (method, body) = if let Some(mentions) = group {
        let mut body = json!({"group_id":conversation,"text":text});
        set_mentions(&mut body, mentions);
        ("group.send", body)
    } else {
        ("conversation.send", json!({"conversation_id":conversation,"text":text}))
    };
    Ok(vec![crate::checkpoint::Output { method: method.into(), operation_id: operation, body }])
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
        let pending_err = check_status(&pending).expect_err("pending networking is not ready");
        assert!(
            matches!(pending_err, Error::Bus) && !pending_err.stops_host(),
            "transient networking_pending must return retryable Error::Bus, never IdentityLost"
        );
        for transient_kind in ["node_busy", "no_node_selected", "rate_limited"] {
            let mut churn = native.clone();
            churn["networking"] = json!("networking_pending");
            churn["networking_reason"] = json!({"kind": transient_kind, "retry_after_ms": 250});
            let err = check_status(&churn).expect_err("transient networking reason must retry");
            assert!(matches!(err, Error::Bus) && !err.stops_host(), "{transient_kind}");
        }
        let mut revoked = native.clone();
        revoked["local_device_authorized"] = json!(false);
        assert!(!status_ready(&revoked));
        let revoked_err = check_status(&revoked).expect_err("unauthorized device must stop host");
        assert!(matches!(revoked_err, Error::IdentityLost) && revoked_err.stops_host());
        let mut branch_revoked = native.clone();
        branch_revoked["networking"] = json!("networking_pending");
        branch_revoked["networking_reason"] = json!({"kind":"branch_revoked"});
        let branch_err =
            check_status(&branch_revoked).expect_err("negative control: branch_revoked stops host");
        assert!(matches!(branch_err, Error::IdentityLost) && branch_err.stops_host());
        let mut locked = native.clone();
        locked["state"] = json!("locked");
        let locked_err =
            check_status(&locked).expect_err("negative control: locked account stops host");
        assert!(matches!(locked_err, Error::IdentityLost) && locked_err.stops_host());
        let mut fenced = native;
        fenced["authority_blocked"] = json!(true);
        assert!(!status_ready(&fenced));
        let fenced_err = check_status(&fenced).expect_err("negative control: fenced stops host");
        assert!(matches!(fenced_err, Error::IdentityLost) && fenced_err.stops_host());
        assert!(status_ready(&json!({"client_mode":"headless_ai","local_device_authorized":true})));
    }
}
