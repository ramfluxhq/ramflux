// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Owner-visible agent progress and run approvals.
//! A row is an actor-state record plus one journal event. The same source key is inserted once.
//! Sibling delivery is one own-device copy on the owner-agent conversation.

use crate::client::own_device_copy::{OwnMessageInput, OwnPayloadKind};
use crate::{RamfluxClient, SdkError};
use prost::Message as _;
use ramflux_protocol::message as g;
use serde_json::{Value, json};

pub(crate) mod approval;

const MARKER_KIND: &str = "ramflux.agent_activity";
const MARKER_VERSION: u64 = 1;
const DOMAIN: &str = "ramflux.sdk.agent_activity.v1";
const MAX_MARKER: usize = 16 * 1024;
const MAX_APPROVALS: usize = 256;
const MAX_JOB_SESSIONS: usize = 256;
const MAX_PROGRESS: usize = 128;

pub(crate) struct ActivityPacket {
    pub conversation_id: String,
    pub state_kind: String,
    pub record: Value,
}

/// `None` when the bytes are not an activity marker. A marker with a bad shape is refused.
pub(crate) fn parse_marker(bytes: &[u8]) -> Result<Option<ActivityPacket>, SdkError> {
    if bytes.len() > MAX_MARKER {
        return Ok(None);
    }
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return Ok(None);
    };
    if value.get("kind").and_then(Value::as_str) != Some(MARKER_KIND) {
        return Ok(None);
    }
    if value.get("v").and_then(Value::as_u64) != Some(MARKER_VERSION) {
        return Err(invalid("agent activity version is not 1"));
    }
    let conversation_id = text(&value, "conversation_id")
        .ok_or_else(|| invalid("agent activity conversation missing"))?;
    let state_kind =
        text(&value, "state_kind").ok_or_else(|| invalid("agent activity key missing"))?;
    if !state_kind_ok(&state_kind) || !conversation_ok(&conversation_id) {
        return Err(invalid("agent activity key is invalid"));
    }
    let record =
        value.get("record").cloned().ok_or_else(|| invalid("agent activity record missing"))?;
    if !record.is_object() || message_id_key(&record) {
        return Err(invalid("agent activity record is invalid"));
    }
    Ok(Some(ActivityPacket { conversation_id, state_kind, record }))
}

/// Stores one record when this device should accept it, then appends the journal event.
/// `None` means a later decision lost to the row already stored here.
pub(crate) fn commit(
    client: &RamfluxClient,
    state_kind: &str,
    mut record: Value,
) -> Result<Option<Value>, SdkError> {
    if !state_kind_ok(state_kind) || !record.is_object() || message_id_key(&record) {
        return Err(invalid("agent activity record is invalid"));
    }
    let db = client.account_db()?;
    db.write_transaction(|| {
        if state_kind.starts_with("agent-approval/") && !accept_approval(db, state_kind, &record)? {
            return Ok(None);
        }
        if state_kind.starts_with("agent-progress/") && !accept_progress(db, &record)? {
            return Ok(None);
        }
        trim(db, state_kind)?;
        let source = source_key(state_kind, &record);
        record["source_key"] = json!(source);
        db.persist_actor_state(state_kind, &record)?;
        let topic = if state_kind.starts_with("agent-approval/") {
            "agent.approval"
        } else if state_kind.starts_with("agent-job-session/") {
            "agent.job"
        } else {
            "agent.progress"
        };
        let subject = text(&record, "approval_id").or_else(|| text(&record, "run_id"));
        db.append_journal(
            &source,
            topic,
            &record,
            crate::time::now_unix_timestamp(),
            subject.as_deref(),
        )?;
        Ok(Some(record))
    })
}

pub(crate) const DEFERRED_AGENT_ACTIVITY_PREFIX: &str = "own-device/deferred-agent-activity/";

/// Stores one owner copy with the same journal fence as `commit`, then stages siblings.
/// Sibling queue backpressure never fails an already committed local owner row.
///
/// # Errors
/// Returns a record or journal refusal when the local owner row cannot be committed.
pub(crate) fn store_owner_copy(
    client: &RamfluxClient,
    state_kind: &str,
    record: Value,
) -> Result<(), SdkError> {
    let Some(stored) = commit(client, state_kind, record)? else {
        return Ok(());
    };
    let deferred_key = format!("{DEFERRED_AGENT_ACTIVITY_PREFIX}{state_kind}");
    match fan_out(client, state_kind, &stored) {
        Ok(()) => {
            if !state_kind.starts_with("agent-progress/") {
                client.account_db()?.remove_actor_state(&deferred_key)?;
            }
        }
        Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
            if state_kind.starts_with("agent-progress/") {
                tracing::debug!(
                    %error,
                    "transient agent progress sibling fanout shed under full own-device queue"
                );
            } else {
                client.account_db()?.persist_actor_state(&deferred_key, &true)?;
                tracing::debug!(
                    %error,
                    state_kind,
                    "local agent activity committed; sibling fanout deferred under full own-device queue"
                );
            }
        }
        Err(error) => {
            tracing::warn!(
                %error,
                reason_code = "owner_fanout_failed",
                "agent activity owner copy is stored; sibling delivery was not staged"
            );
        }
    }
    Ok(())
}

/// Flushes deferred `agent-approval/*` and `agent-job-session/*` sibling copies once
/// `own-device/send/` regains headroom.
pub(crate) fn flush_deferred(client: &RamfluxClient) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let keys = db.actor_state_keys(DEFERRED_AGENT_ACTIVITY_PREFIX)?;
    if keys.is_empty() {
        return Ok(());
    }
    let own = client.owned_device_identity().ok();
    for key in keys {
        if !crate::bus::own_device_copy::has_stage_headroom(client)? {
            break;
        }
        let Some(state_kind) = key.strip_prefix(DEFERRED_AGENT_ACTIVITY_PREFIX) else {
            continue;
        };
        let Some(record) = db.load_actor_state::<Value>(state_kind)? else {
            db.remove_actor_state(&key)?;
            continue;
        };
        if let (Some(own), Some(conversation)) = (own.as_ref(), text(&record, "conversation_id"))
            && client.self_sync_conversation_erased(own.root_commitment(), &conversation)?
        {
            db.remove_actor_state(&key)?;
            continue;
        }
        match fan_out(client, state_kind, &record) {
            Ok(()) => {
                db.remove_actor_state(&key)?;
            }
            Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => break,
            Err(error) => {
                tracing::debug!(
                    %error,
                    state_kind,
                    "deferred agent activity sibling fanout skipped"
                );
            }
        }
    }
    Ok(())
}

/// Sends the stored record to the other devices of this root.
/// Only an owner-agent `dm:` conversation is staged. A stage failure does not undo the row.
pub(crate) fn fan_out(
    client: &RamfluxClient,
    state_kind: &str,
    record: &Value,
) -> Result<(), SdkError> {
    let Some(conversation) = text(record, "conversation_id") else {
        return Ok(());
    };
    if !conversation.starts_with("dm:") || !conversation_ok(&conversation) {
        return Ok(());
    }
    let marker = json!({
        "kind": MARKER_KIND,
        "v": MARKER_VERSION,
        "conversation_id": conversation,
        "state_kind": state_kind,
        "record": record,
    });
    let bytes = serde_json::to_vec(&marker).map_err(|_| invalid("agent activity marker"))?;
    if bytes.len() > MAX_MARKER {
        return Ok(());
    }
    if client.own_sent_has_siblings().ok() != Some(true) {
        return Ok(());
    }
    let device = client.own_device_ref()?;
    let qualified = g::QualifiedDevice {
        account_anchor: device.account_anchor.clone(),
        device_id: device.device_id.clone(),
        device_epoch: device.device_epoch,
    };
    let packet = g::AgentHostPacket {
        owner_anchor: client.own_account_anchor()?,
        source: Some(qualified.clone()),
        recipient: Some(qualified),
        correlation_id: "agent-activity".into(),
        body: Some(g::agent_host_packet::Body::Custody(g::AgentCustodyPacket {
            value: Some(g::agent_custody_packet::Value::RequestJson(bytes)),
        })),
    };
    let body = crate::client::generated_control::control_from_payload(
        g::control::Payload::AgentSync(packet),
    )?
    .encode_to_vec();
    let digest = ramflux_protocol::hash_base64url(DOMAIN, &body);
    if state_kind.starts_with("agent-progress/") {
        return stage_progress_copy(client, &conversation, record, &digest, &body);
    }
    if let Some(run_id) =
        state_kind.strip_prefix("agent-job-session/").filter(|run_id| !run_id.is_empty())
    {
        let prefix = format!("agent-job:{run_id}:");
        let id = format!("{prefix}{digest}");
        return crate::bus::own_device_copy::stage_coalesced_control_prefix(
            client,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::Control,
                id: &id,
                created_at: crate::time::now_unix_timestamp(),
                conversation: &conversation,
                body: &body,
            },
            &prefix,
        );
    }
    crate::bus::own_device_copy::stage(
        client,
        OwnMessageInput {
            payload_kind: OwnPayloadKind::Control,
            id: &digest,
            created_at: crate::time::now_unix_timestamp(),
            conversation: &conversation,
            body: &body,
        },
        None,
    )
}

fn stage_progress_copy(
    client: &RamfluxClient,
    conversation: &str,
    record: &Value,
    digest: &str,
    body: &[u8],
) -> Result<(), SdkError> {
    let run_id = text(record, "run_id").unwrap_or_default();
    let prefix = if is_turn_terminal(record) {
        let live_prefix = format!("agent-progress:live:{run_id}:");
        crate::bus::own_device_copy::drop_unsealed_control_prefix(
            client,
            conversation,
            &live_prefix,
        )?;
        format!("agent-progress:final:{run_id}:")
    } else {
        format!("agent-progress:live:{run_id}:")
    };
    let id = format!("{prefix}{digest}");
    crate::bus::own_device_copy::stage_coalesced_control_prefix(
        client,
        OwnMessageInput {
            payload_kind: OwnPayloadKind::Control,
            id: &id,
            created_at: crate::time::now_unix_timestamp(),
            conversation,
            body,
        },
        &prefix,
    )
}

/// `Some(true)` when `expires_at` is a UTC timestamp at or before `now`.
/// `None` means the local clock check is skipped.
#[must_use]
pub(crate) fn approval_expired(expires_at: &str, now: i64) -> Option<bool> {
    rfc3339_unix(expires_at).map(|expires| expires <= now)
}

#[derive(Default, serde::Deserialize, serde::Serialize)]
struct ProgressOrder {
    has_idx: bool,
    max_idx: u64,
    terminal: bool,
}

fn is_turn_terminal(record: &Value) -> bool {
    let kind = record.get("kind").and_then(Value::as_str);
    let state = record.get("state").and_then(Value::as_str);
    kind == Some("final")
        || (kind == Some("typing") && matches!(state, Some("cancelled" | "interrupted")))
}

fn accept_progress(db: &ramflux_storage::AccountDb, incoming: &Value) -> Result<bool, SdkError> {
    let Some(run_id) = text(incoming, "run_id").filter(|id| !id.is_empty()) else {
        return Ok(true);
    };
    let order_key = format!("agent-progress-order/{run_id}");
    let mut order = db.load_actor_state::<ProgressOrder>(&order_key)?.unwrap_or_default();
    let terminal = is_turn_terminal(incoming);
    if order.terminal {
        return Ok(false);
    }
    if terminal {
        order.terminal = true;
    } else if incoming.get("child_run_id").is_none()
        && let Some(idx) = incoming.get("idx").and_then(Value::as_u64)
    {
        if order.has_idx && idx < order.max_idx {
            return Ok(false);
        }
        order.has_idx = true;
        order.max_idx = order.max_idx.max(idx);
    }
    if !db.actor_state_exists(&order_key)? {
        let keys = db.actor_state_keys("agent-progress-order/")?;
        if keys.len() >= MAX_PROGRESS
            && let Some(stale) = keys.into_iter().next()
        {
            db.remove_actor_state(&stale)?;
        }
    }
    db.persist_actor_state(&order_key, &order)?;
    Ok(true)
}

fn accept_approval(
    db: &ramflux_storage::AccountDb,
    key: &str,
    incoming: &Value,
) -> Result<bool, SdkError> {
    let Some(existing) = db.load_actor_state::<Value>(key)? else {
        return Ok(true);
    };
    if let Some(binding) = existing.get("bridge_binding") {
        if incoming.get("bridge_binding") != Some(binding) {
            return Err(invalid("bridge card binding changed"));
        }
        if existing.get("outcome").is_some_and(|v| !v.is_null()) {
            let mut stored = existing.clone();
            let mut candidate = incoming.clone();
            stored
                .as_object_mut()
                .ok_or_else(|| invalid("bridge record missing"))?
                .remove("source_key");
            candidate
                .as_object_mut()
                .ok_or_else(|| invalid("bridge record missing"))?
                .remove("source_key");
            return Ok(stored == candidate);
        }
        if incoming.get("outcome").is_some_and(|v| !v.is_null()) {
            return Ok(true);
        }
        if let Some(choice) = existing.get("decision").and_then(Value::as_str) {
            return Ok(incoming.get("decision").and_then(Value::as_str) == Some(choice));
        }
        return Ok(true);
    }
    if incoming.get("bridge_binding").is_some() {
        return Err(invalid("approval identifier belongs to another source"));
    }
    if existing.get("status").and_then(Value::as_str) != Some("decided") {
        return Ok(true);
    }
    if incoming.get("source").and_then(Value::as_str) == Some("prx") {
        return Ok(incoming.get("status").and_then(Value::as_str) != Some("pending"));
    }
    if incoming.get("status").and_then(Value::as_str) == Some("pending") {
        return Ok(false);
    }
    Ok(existing.get("decision") == incoming.get("decision"))
}

fn trim(db: &ramflux_storage::AccountDb, keep: &str) -> Result<(), SdkError> {
    let (prefix, cap) = if keep.starts_with("agent-approval/") {
        ("agent-approval/", MAX_APPROVALS)
    } else if keep.starts_with("agent-job-session/") {
        ("agent-job-session/", MAX_JOB_SESSIONS)
    } else {
        ("agent-progress/", MAX_PROGRESS)
    };
    if db.actor_state_exists(keep)? {
        return Ok(());
    }
    let keys = db.actor_state_keys(prefix)?;
    if keys.len() < cap {
        return Ok(());
    }
    let drop_key = keys.iter().find(|key| key.as_str() != keep && pending_key(db, key)).cloned();
    if let Some(drop_key) = drop_key.or_else(|| keys.into_iter().find(|key| key != keep)) {
        db.remove_actor_state(&drop_key)?;
        db.remove_actor_state(&format!("{DEFERRED_AGENT_ACTIVITY_PREFIX}{drop_key}"))?;
    }
    Ok(())
}

fn pending_key(db: &ramflux_storage::AccountDb, key: &str) -> bool {
    db.load_actor_state::<Value>(key).ok().flatten().is_some_and(|row| {
        row.get("status").and_then(Value::as_str) == Some("pending")
            && row.get("decision").and_then(Value::as_str).is_none_or(str::is_empty)
            && row.get("outcome").is_none_or(Value::is_null)
    })
}

fn source_key(state_kind: &str, record: &Value) -> String {
    if state_kind.starts_with("agent-job-session/") {
        let agent = text(record, "agent").unwrap_or_default();
        let session = text(record, "session").unwrap_or_default();
        let version = record.get("job_version").and_then(Value::as_u64).unwrap_or(0);
        return format!("agent-job:{agent}:{session}:{version}");
    }
    if state_kind.starts_with("agent-approval/") {
        let id = text(record, "approval_id").unwrap_or_default();
        let status = text(record, "status").unwrap_or_default();
        let decision = text(record, "decision").unwrap_or_default();
        let source = text(record, "source").unwrap_or_default();
        if record.get("bridge_binding").is_some() {
            let outcome = text(record, "outcome").unwrap_or_default();
            return format!("agent-approval:{id}:{status}:{decision}:{source}:{outcome}");
        }
        return format!("agent-approval:{id}:{status}:{decision}:{source}");
    }
    let run = text(record, "run_id").unwrap_or_default();
    let kind = text(record, "kind").unwrap_or_default();
    let idx = record.get("idx").and_then(Value::as_u64).unwrap_or(0);
    format!("agent-progress:{run}:{kind}:{idx}")
}

fn state_kind_ok(kind: &str) -> bool {
    (kind.starts_with("agent-approval/")
        || kind.starts_with("agent-progress/")
        || kind.starts_with("agent-job-session/"))
        && kind.len() <= 256
        && !kind.contains("..")
        && !kind.contains("//")
        && !kind.chars().any(char::is_control)
}

fn message_id_key(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return true;
    };
    ["message_id", "own_copy_message_id", "target_message_id"]
        .into_iter()
        .any(|key| map.contains_key(key))
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

pub(crate) fn conversation_ok(value: &str) -> bool {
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

fn rfc3339_unix(raw: &str) -> Option<i64> {
    let raw = raw.strip_suffix('Z').or_else(|| raw.strip_suffix("+00:00"))?;
    let (date, time) = raw.split_once('T')?;
    let time = time.split_once('.').map_or(time, |(head, _)| head);
    let mut dates = date.split('-');
    let year: i32 = dates.next()?.parse().ok()?;
    let month: u32 = dates.next()?.parse().ok()?;
    let day: u32 = dates.next()?.parse().ok()?;
    if dates.next().is_some() {
        return None;
    }
    let mut times = time.split(':');
    let hour: u32 = times.next()?.parse().ok()?;
    let minute: u32 = times.next()?.parse().ok()?;
    let second: u32 = times.next()?.parse().ok()?;
    if times.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)?.checked_add(i64::from(hour * 3_600 + minute * 60 + second))
}

fn days_from_civil(mut year: i32, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    year -= i32::from(month <= 2);
    let era = if year >= 0 { year } else { year.checked_sub(399)? } / 400;
    let yoe = u32::try_from(year.checked_sub(era.checked_mul(400)?)?).ok()?;
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = yoe * 365 + yoe / 4 - yoe / 100 + day_of_year;
    i64::from(era).checked_mul(146_097)?.checked_add(i64::from(day_of_era))?.checked_sub(719_468)
}

fn invalid(reason: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: "field_invalid".into(),
        message: "field_invalid".into(),
        body: Box::new(json!({"reason_code":"field_invalid","details":{"cause":reason}})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::native_test_support::people::{
        install_native_directories, native_person, native_sibling,
    };

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn remove_one_fill_slot(client: &RamfluxClient) -> TestResult {
        let db = client.account_db()?;
        let key = db
            .actor_state_keys("own-device/send/")?
            .into_iter()
            .find(|k| {
                db.load_actor_state::<serde_json::Value>(k)
                    .ok()
                    .flatten()
                    .and_then(|v| {
                        v.pointer("/intent/id")
                            .and_then(Value::as_str)
                            .map(|s| s.starts_with("fill-"))
                    })
                    .unwrap_or(false)
            })
            .ok_or("expected fill send slot")?;
        db.remove_actor_state(&key)?;
        Ok(())
    }

    #[test]
    fn owner_copy_coalesces_progress_without_touching_approvals() -> TestResult {
        const DM: &str = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
        let mut phone = native_person("owner-human", "primary")?;
        let desktop = native_sibling(&mut phone, "owner-desktop", "desktop")?;
        install_native_directories(&[&phone, &desktop])?;

        crate::bus::own_device_copy::stage(
            &phone.client,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::RawInner,
                id: "chat-copy-1",
                created_at: 1_760_000_000,
                conversation: DM,
                body: b"raw-chat-copy",
            },
            None,
        )?;
        store_owner_copy(
            &phone.client,
            "agent-approval/app-1",
            json!({
                "approval_id": "app-1",
                "conversation_id": DM,
                "status": "pending",
                "source": "prx"
            }),
        )?;
        for idx in 0_u64..5 {
            store_owner_copy(
                &phone.client,
                &format!("agent-progress/run-1/delta/{idx}"),
                json!({
                    "conversation_id": DM,
                    "run_id": "run-1",
                    "idx": idx,
                    "kind": "delta",
                    "text": format!("chunk-{idx}"),
                    "source": "prx"
                }),
            )?;
        }

        let db = phone.client.account_db()?;
        assert_eq!(
            db.actor_state_keys("own-device/send/")?.len(),
            3,
            "5 progress deltas must coalesce to 1 send slot while preserving chat + approval copies"
        );
        assert!(store_owner_copy(&phone.client, "invalid/key", json!({"x": 1})).is_err());
        Ok(())
    }

    #[test]
    fn owner_copy_defers_saturated_approvals_until_flushed_and_keeps_non_capacity_warn()
    -> TestResult {
        const DM: &str = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
        let mut phone = native_person("owner-human-sat", "primary")?;
        let desktop = native_sibling(&mut phone, "owner-desktop-sat", "desktop")?;
        install_native_directories(&[&phone, &desktop])?;
        for slot in 0..256 {
            crate::bus::own_device_copy::stage(
                &phone.client,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::RawInner,
                    id: &format!("fill-{slot}"),
                    created_at: 1_760_000_000,
                    conversation: DM,
                    body: b"fill",
                },
                None,
            )?;
        }
        assert_eq!(phone.client.account_db()?.actor_state_keys("own-device/send/")?.len(), 256);

        store_owner_copy(
            &phone.client,
            "agent-approval/app-2",
            json!({
                "approval_id": "app-2",
                "conversation_id": DM,
                "status": "pending",
                "source": "prx"
            }),
        )?;
        {
            let db = phone.client.account_db()?;
            assert!(db.load_actor_state::<Value>("agent-approval/app-2")?.is_some());
            assert_eq!(
                db.load_actor_state::<bool>(
                    "own-device/deferred-agent-activity/agent-approval/app-2"
                )?,
                Some(true),
            );
            remove_one_fill_slot(&phone.client)?;
        }
        flush_deferred(&phone.client)?;
        {
            let db = phone.client.account_db()?;
            assert!(
                db.load_actor_state::<bool>(
                    "own-device/deferred-agent-activity/agent-approval/app-2"
                )?
                .is_none()
            );
            assert_eq!(db.actor_state_keys("own-device/send/")?.len(), 256);
            remove_one_fill_slot(&phone.client)?;
        }

        let saved_branch = phone.client.device_branch.take();
        let saved_born = phone.client.born_v3_account.take();
        store_owner_copy(
            &phone.client,
            "agent-approval/app-3",
            json!({
                "approval_id": "app-3",
                "conversation_id": DM,
                "status": "pending",
                "source": "prx"
            }),
        )?;
        phone.client.device_branch = saved_branch;
        phone.client.born_v3_account = saved_born;
        let db = phone.client.account_db()?;
        assert!(db.load_actor_state::<Value>("agent-approval/app-3")?.is_some());
        assert!(
            db.load_actor_state::<bool>("own-device/deferred-agent-activity/agent-approval/app-3")?
                .is_none(),
            "non-capacity fan_out error must stay on owner_fanout_failed WARN without false deferral"
        );
        Ok(())
    }

    #[test]
    fn owner_copy_coalesces_job_sessions_and_evicts_stale_progress_at_capacity() -> TestResult {
        const DM: &str = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
        const DM_OTHER: &str = "dm:aZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
        let mut phone2 = native_person("owner-human-2", "primary")?;
        let desktop2 = native_sibling(&mut phone2, "owner-desktop-2", "desktop")?;
        install_native_directories(&[&phone2, &desktop2])?;
        for step in ["queued", "running", "streaming"] {
            store_owner_copy(
                &phone2.client,
                "agent-job-session/run-coalesce-1",
                json!({
                    "conversation_id": DM,
                    "run_id": "run-coalesce-1",
                    "status": step,
                    "source": "prx"
                }),
            )?;
        }
        store_owner_copy(
            &phone2.client,
            "agent-job-session/run-coalesce-2",
            json!({
                "conversation_id": DM,
                "run_id": "run-coalesce-2",
                "status": "running",
                "source": "prx"
            }),
        )?;
        let db2 = phone2.client.account_db()?;
        assert_eq!(
            db2.actor_state_keys("own-device/send/")?.len(),
            2,
            "3 updates for run-coalesce-1 must coalesce to 1 slot while run-coalesce-2 keeps 1 slot"
        );

        store_owner_copy(
            &phone2.client,
            "agent-progress/run-old/delta/0",
            json!({
                "conversation_id": DM_OTHER,
                "run_id": "run-old",
                "idx": 0,
                "kind": "delta",
                "text": "old",
                "source": "prx"
            }),
        )?;
        let used = db2.actor_state_keys("own-device/send/")?.len();
        for slot in used..256 {
            crate::bus::own_device_copy::stage(
                &phone2.client,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::RawInner,
                    id: &format!("fill2-{slot}"),
                    created_at: 1_760_000_000,
                    conversation: DM,
                    body: b"fill",
                },
                None,
            )?;
        }
        assert_eq!(db2.actor_state_keys("own-device/send/")?.len(), 256);
        fan_out(
            &phone2.client,
            "agent-progress/run-new/delta/1",
            &json!({
                "conversation_id": DM,
                "run_id": "run-new",
                "idx": 1,
                "kind": "delta",
                "text": "fresh",
                "source": "prx"
            }),
        )?;
        assert_eq!(
            db2.actor_state_keys("own-device/send/")?.len(),
            256,
            "new progress row must evict stale cross-conversation progress row at 256 capacity"
        );
        Ok(())
    }

    #[test]
    fn multi_turn_progress_enforces_monotonic_run_order_and_blocks_post_final_resurrection()
    -> TestResult {
        const DM: &str = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
        let primary = native_person("owner-mt-order", "primary")?;
        store_owner_copy(
            &primary.client,
            "agent-progress/run-1/delta/5",
            json!({"conversation_id": DM, "run_id": "run-1", "idx": 5, "kind": "delta", "text": "p5", "source": "prx"}),
        )?;
        assert!(
            commit(
                &primary.client,
                "agent-progress/run-1/delta/3",
                json!({"conversation_id": DM, "run_id": "run-1", "idx": 3, "kind": "delta", "text": "stale", "source": "prx"}),
            )?
            .is_none(),
            "out-of-order lower idx delta must be rejected"
        );
        assert!(
            commit(
                &primary.client,
                "agent-progress/run-1/delta/6",
                json!({"conversation_id": DM, "run_id": "run-1", "idx": 6, "kind": "delta", "text": "p6", "source": "prx"}),
            )?
            .is_some(),
            "negative control: higher idx delta must be accepted"
        );
        store_owner_copy(
            &primary.client,
            "agent-progress/run-1/final/2",
            json!({"conversation_id": DM, "run_id": "run-1", "idx": 2, "kind": "final", "text": "done", "source": "prx"}),
        )?;
        assert!(
            commit(
                &primary.client,
                "agent-progress/run-1/typing/99",
                json!({"conversation_id": DM, "run_id": "run-1", "idx": 99, "kind": "typing", "state": "thinking", "source": "prx"}),
            )?
            .is_none(),
            "late sibling typing packet must not resurrect a finished turn after final"
        );
        Ok(())
    }

    #[test]
    fn multi_turn_progress_preserves_previous_turn_final_in_own_device_queue() -> TestResult {
        const DM: &str = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
        let mut primary = native_person("owner-mt-primary", "primary")?;
        let sibling = native_sibling(&mut primary, "owner-mt-sibling", "desktop")?;
        install_native_directories(&[&primary, &sibling])?;
        store_owner_copy(
            &primary.client,
            "agent-progress/run-1/typing/0",
            json!({"conversation_id": DM, "run_id": "run-1", "idx": 0, "kind": "typing", "state": "thinking", "source": "prx"}),
        )?;
        store_owner_copy(
            &primary.client,
            "agent-progress/run-1/final/2",
            json!({"conversation_id": DM, "run_id": "run-1", "idx": 2, "kind": "final", "text": "turn-1 final", "source": "prx"}),
        )?;
        for (kind, idx) in [("typing", 0_u64), ("delta", 1_u64)] {
            store_owner_copy(
                &primary.client,
                &format!("agent-progress/run-2/{kind}/{idx}"),
                json!({"conversation_id": DM, "run_id": "run-2", "idx": idx, "kind": kind, "text": "turn-2 live", "source": "prx"}),
            )?;
        }
        let db = primary.client.account_db()?;
        let send_ids: Vec<String> = db
            .actor_state_keys("own-device/send/")?
            .into_iter()
            .filter_map(|key| {
                db.load_actor_state::<Value>(&key).ok().flatten().and_then(|val| {
                    val.pointer("/intent/id").and_then(Value::as_str).map(str::to_owned)
                })
            })
            .collect();
        assert_eq!(send_ids.len(), 2, "Turn 1 final + Turn 2 live slot must both exist");
        assert!(send_ids.iter().any(|id| id.starts_with("agent-progress:final:run-1:")));
        assert!(send_ids.iter().any(|id| id.starts_with("agent-progress:live:run-2:")));
        Ok(())
    }
}
