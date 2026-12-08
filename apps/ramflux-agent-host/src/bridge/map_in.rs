// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Group addressing projection and bridge lifecycle frames.
use crate::{Error, Result};
use serde_json::{Value, json};

const DELETE_DOMAIN: &str = "ramflux.agent.bridge.delete.v1";
const CONTROL_DOMAIN: &str = "ramflux.agent.bridge.control.v1";
const MAX_ID: usize = 1024;
const MAX_TITLE_CHARS: usize = 256;

/// Classify a group message as addressed when mentioned or replying to this agent.
#[must_use]
pub(crate) fn group_forward(
    mentioned: bool,
    reply_author: Option<&str>,
    self_anchor: &str,
) -> bool {
    mentioned || reply_author.is_some_and(|author| !self_anchor.is_empty() && author == self_anchor)
}

/// `author_anchor` of a reply, accepting both protobuf JSON spellings.
#[must_use]
pub(crate) fn reply_author(message: &Value) -> Option<&str> {
    let reply = reply_object(message)?;
    reply
        .get("authorAnchor")
        .or_else(|| reply.get("author_anchor"))
        .and_then(Value::as_str)
        .filter(|author| !author.is_empty() && author.len() <= MAX_ID)
}

/// Bus message id of a reply, when the stored reference can be read as one.
#[must_use]
pub(crate) fn reply_message_id(message: &Value) -> Option<String> {
    let encoded = reply_object(message)?.get("id").and_then(Value::as_str)?;
    if encoded.is_empty() || encoded.len() > 4096 {
        return None;
    }
    if let Ok(bytes) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded) {
        if bytes.is_empty() || bytes.len() > 128 {
            return None;
        }
        return Some(ramflux_protocol::encode_base64url(bytes));
    }
    Some(encoded.to_owned())
}

fn reply_object(message: &Value) -> Option<&Value> {
    message
        .pointer("/content/message/reply_to")
        .or_else(|| message.pointer("/content/message/replyTo"))
        .filter(|reply| reply.is_object())
}

/// Chat object for `inbound.message`. `kind` is `dm` or `group`.
///
/// # Errors
/// Rejects an empty conversation, a zero member count, or a kind other than `dm` or `group`.
pub(crate) fn chat_body(
    kind: &str,
    conversation_id: &str,
    title: Option<&str>,
    member_count: u32,
    mentioned: bool,
) -> Result<Value> {
    if !matches!(kind, "dm" | "group")
        || conversation_id.is_empty()
        || conversation_id.len() > MAX_ID
        || member_count == 0
    {
        return Err(Error::EngineRejected);
    }
    let mut chat = serde_json::Map::new();
    chat.insert("conversation_id".into(), json!(conversation_id));
    chat.insert("kind".into(), json!(kind));
    if let Some(title) =
        title.filter(|title| !title.is_empty() && title.chars().count() <= MAX_TITLE_CHARS)
    {
        chat.insert("title".into(), json!(title));
    }
    chat.insert("member_count".into(), json!(member_count));
    chat.insert("mentioned".into(), json!(mentioned));
    Ok(Value::Object(chat))
}

/// Stable key for one delete or control. A retry of the same parts reuses it.
///
/// # Errors
/// Rejects a key that cannot be encoded inside the bridge limit.
pub(crate) fn idempotency(domain: &str, parts: &[&str]) -> Result<String> {
    let bytes = ramflux_protocol::canonical_json_bytes(&parts).map_err(|_| Error::State)?;
    let key = format!("rf:{}", ramflux_protocol::hash_base64url(domain, &bytes));
    if key.len() > 256 { Err(Error::Limit) } else { Ok(key) }
}

/// `inbound.message_deleted` params. `deleted_by` must already name a principal and device.
///
/// # Errors
/// Rejects a sender that is not a bridge `Sender`, or an empty id.
pub(crate) fn delete_params(
    conversation_id: &str,
    message_id: &str,
    deleted_by: &Value,
    timestamp_ms: u64,
    idempotency_key: &str,
) -> Result<Value> {
    if conversation_id.is_empty()
        || message_id.is_empty()
        || conversation_id.len() > MAX_ID
        || message_id.len() > MAX_ID
        || idempotency_key.is_empty()
        || idempotency_key.len() > 256
    {
        return Err(Error::EngineRejected);
    }
    let sender = sender_body(deleted_by)?;
    Ok(json!({
        "conversation_id": conversation_id,
        "message_id": message_id,
        "deleted_by": sender,
        "timestamp_ms": timestamp_ms,
        "idempotency_key": idempotency_key,
    }))
}

/// Project only the contract's Sender fields; event metadata belongs to its envelope.
pub(super) fn sender_body(value: &Value) -> Result<Value> {
    let source = value.as_object().ok_or(Error::EngineRejected)?;
    require_field(source, "principal_id")?;
    require_field(source, "device_id")?;
    if !matches!(source.get("kind").and_then(Value::as_str), Some("human" | "headless_ai")) {
        return Err(Error::EngineRejected);
    }
    let mut sender = serde_json::Map::new();
    for name in ["principal_id", "device_id", "kind", "trust", "is_self", "display_name"] {
        if let Some(value) = source.get(name) {
            sender.insert(name.into(), value.clone());
        }
    }
    sender.entry("trust").or_insert_with(|| json!("unverified"));
    sender.entry("is_self").or_insert_with(|| json!(false));
    Ok(Value::Object(sender))
}

/// `inbound.control` params for one lifecycle kind.
///
/// # Errors
/// Rejects an unknown kind or an empty conversation id.
pub(crate) fn control_params(
    conversation_id: &str,
    kind: &str,
    timestamp_ms: u64,
    idempotency_key: &str,
) -> Result<Value> {
    if !matches!(
        kind,
        "agent_revoked" | "agent_removed" | "agent_offline" | "agent_online" | "agent_added"
    ) || conversation_id.is_empty()
        || conversation_id.len() > MAX_ID
        || idempotency_key.is_empty()
        || idempotency_key.len() > 256
    {
        return Err(Error::EngineRejected);
    }
    Ok(json!({
        "conversation_id": conversation_id,
        "kind": kind,
        "timestamp_ms": timestamp_ms,
        "idempotency_key": idempotency_key,
    }))
}

/// Delete key over the account, conversation, and message.
///
/// # Errors
/// Rejects a key that exceeds the bridge limit.
pub(crate) fn delete_key(account: &str, conversation_id: &str, message_id: &str) -> Result<String> {
    idempotency(DELETE_DOMAIN, &[account, conversation_id, message_id])
}

/// Control key over the account, conversation, kind, and bus sequence.
///
/// # Errors
/// Rejects a key that exceeds the bridge limit.
pub(crate) fn control_key(
    account: &str,
    conversation_id: &str,
    kind: &str,
    seq: u64,
) -> Result<String> {
    let seq = seq.to_string();
    idempotency(CONTROL_DOMAIN, &[account, conversation_id, kind, seq.as_str()])
}

fn require_field(sender: &serde_json::Map<String, Value>, name: &str) -> Result<()> {
    match sender.get(name).and_then(Value::as_str) {
        Some(value) if !value.is_empty() && value.len() <= MAX_ID => Ok(()),
        _ => Err(Error::EngineRejected),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender() -> Value {
        json!({
            "principal_id": "root",
            "device_id": "device",
            "kind": "human",
            "trust": "unverified",
            "is_self": false
        })
    }

    #[test]
    fn group_without_mention_or_reply_is_not_forwarded() {
        assert!(!group_forward(false, None, "self"), "a plain group message must not reach PRX");
        assert!(
            !group_forward(false, Some("other"), "self"),
            "a reply to someone else must not reach PRX"
        );
    }

    #[test]
    fn mention_and_reply_to_self_are_forwarded() {
        assert!(group_forward(true, None, "self"), "a mention is forwarded");
        assert!(group_forward(false, Some("self"), "self"), "a reply to this agent is forwarded");
    }

    #[test]
    fn chat_body_uses_the_projection_and_refuses_a_zero_count() {
        let chat = chat_body("group", "c1", Some("Team"), 4, true).expect("test: group chat");
        assert_eq!(chat["kind"], "group");
        assert_eq!(chat["member_count"], 4);
        assert_eq!(chat["mentioned"], true);
        assert_eq!(chat["title"], "Team");
        let dm = chat_body("dm", "c1", None, 2, false).expect("test: dm chat");
        assert!(dm.get("title").is_none(), "an absent title stays absent");
        assert!(chat_body("dm", "c1", None, 0, true).is_err(), "a zero member count is refused");
    }

    #[test]
    fn delete_frame_keeps_the_sender_and_a_stable_key() {
        let key = delete_key("agent", "c1", "m1").expect("test: delete key");
        assert_eq!(delete_key("agent", "c1", "m1").expect("test: same key"), key);
        assert_ne!(delete_key("agent", "c1", "m2").expect("test: other message"), key);
        let params = delete_params("c1", "m1", &sender(), 9, &key).expect("test: delete params");
        assert_eq!(params["deleted_by"]["principal_id"], "root");
        assert_eq!(params["deleted_by"]["device_id"], "device");
        assert_eq!(params["idempotency_key"], key);
        assert!(delete_params("c1", "m1", &json!({"kind":"human"}), 9, &key).is_err());
    }

    #[test]
    fn delete_sender_excludes_event_metadata_and_unknown_fields() -> Result<()> {
        let source = json!({"principal_id":"root", "device_id":"device", "kind":"human",
            "trust":"verified", "is_self":true, "display_name":"Human",
            "timestamp_ms":123, "extra":{"private":"metadata"}});
        let params = delete_params("c1", "m1", &source, 456, "delete-key")?;
        assert_eq!(
            params.get("deleted_by"),
            Some(&json!({
                "principal_id":"root", "device_id":"device", "kind":"human",
                "trust":"verified", "is_self":true, "display_name":"Human"
            })),
            "delete Sender must contain exactly the contract fields"
        );
        assert_eq!(
            params.get("timestamp_ms"),
            Some(&json!(456)),
            "the event timestamp stays in the delete envelope"
        );
        Ok(())
    }

    #[test]
    fn offline_and_online_frames_name_the_control_kind() {
        let offline = control_key("agent", "agent", "agent_offline", 7).expect("test: offline key");
        let online = control_key("agent", "agent", "agent_online", 0).expect("test: online key");
        assert_ne!(offline, online);
        let frame = control_params("agent", "agent_offline", 11, &offline).expect("test: offline");
        assert_eq!(frame["kind"], "agent_offline");
        assert_eq!(frame["conversation_id"], "agent");
        assert!(
            control_params("agent", "member_left", 11, &offline).is_err(),
            "ignored kinds are not sent"
        );
    }

    #[test]
    fn reply_author_and_message_id_follow_the_content_reference() {
        let id = ramflux_protocol::encode_base64url([7_u8; 32]);
        let standard =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7_u8; 32]);
        let message =
            json!({"content":{"message":{"reply_to":{"id":standard,"authorAnchor":"self"}}}});
        assert_eq!(reply_author(&message), Some("self"));
        assert_eq!(reply_message_id(&message).as_deref(), Some(id.as_str()));
        assert_eq!(reply_author(&json!({"text":"hi"})), None);
    }
}
