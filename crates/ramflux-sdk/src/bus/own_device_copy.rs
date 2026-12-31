// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded durable per-message `OwnDeviceFanout` retries, independent of peer delivery status.
use crate::client::own_device_copy::OwnMessageInput;
use crate::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
mod targets;
use targets::Target;
const PREFIX: &str = "own-device/send/";
pub(crate) const MAX_PENDING: u32 = 256;
pub(crate) const MAX_TARGETED_CONTROL_HEADROOM: u32 = 64;
const MAX_TOTAL_PENDING: u32 = MAX_PENDING + MAX_TARGETED_CONTROL_HEADROOM;
const MAX_PENDING_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const CAPACITY_EXCEEDED: &str = "own-device retry capacity exceeded";

#[must_use]
pub(crate) fn is_capacity_exceeded(error: &SdkError) -> bool {
    matches!(error, SdkError::LocalBus(msg) if msg == CAPACITY_EXCEEDED)
}

pub(crate) fn has_stage_headroom(client: &RamfluxClient) -> Result<bool, SdkError> {
    let (rows, bytes) = client.account_db()?.own_copy_actor_usage(PREFIX)?;
    Ok(rows < u64::from(MAX_PENDING) && bytes < MAX_PENDING_BYTES)
}
#[derive(Clone, Serialize, Deserialize)]
struct Intent {
    payload_kind: crate::client::own_device_copy::OwnPayloadKind,
    copy_id: String,
    #[serde(default)]
    sequence: u64,
    id: String,
    conversation: String,
    body: String,
    created_at: i64,
    expires_at: i64,
    owner_record: Option<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    surface_reference: Option<String>,
}
impl Intent {
    fn expiry(&self) -> i64 {
        self.expires_at
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Work {
    intent: Intent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audience: Option<ramflux_protocol::message::QualifiedDevice>,

    attempts: u32,
    next_at: i64,
    #[serde(default)]
    held: bool,
    #[serde(default)]
    local_manifest: bool,
    #[serde(default)]
    targets: Vec<Target>,
    #[serde(default)]
    context_delivery: Option<crate::client::surface::OwnContextDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generated: Option<Vec<GeneratedCopy>>,
}
#[derive(Clone, Serialize, Deserialize)]
struct GeneratedCopy {
    device: String,
    envelope: ramflux_protocol::Envelope,
}
pub(crate) fn copy_id(client: &RamfluxClient, id: &str) -> Result<String, SdkError> {
    let source = client.read_device_identity()?.ok_or(SdkError::IdentityRootMissing)?;
    crate::client::own_device_copy::copy_id(
        &client.surface_local_root_commitment()?,
        source.device_id(),
        id,
    )
}
pub(crate) fn send_key(client: &RamfluxClient, id: &str) -> Result<String, SdkError> {
    Ok(format!("{PREFIX}{}", copy_id(client, id)?))
}
pub(crate) fn status(client: &RamfluxClient, id: &str) -> Result<String, SdkError> {
    Ok(client
        .account_db()?
        .load_actor_state::<serde_json::Value>(&format!(
            "own-device/status/{}",
            copy_id(client, id)?
        ))?
        .and_then(|value| value["state"].as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into()))
}
pub(crate) fn clear_failed_status(client: &RamfluxClient, id: &str) -> Result<(), SdkError> {
    let cid = copy_id(client, id)?;
    let key = format!("{PREFIX}{cid}");
    let db = client.account_db()?;
    if !db.actor_state_exists(&key)? && status(client, id)? == "failed" {
        db.remove_actor_state(&format!("own-device/status/{cid}"))?;
    }
    Ok(())
}
pub(crate) fn stage(
    client: &RamfluxClient,
    input: OwnMessageInput<'_>,
    owner_record: Option<(&str, &str)>,
) -> Result<(), SdkError> {
    stage_inner(client, input, owner_record, false, None)
}

/// Queues `input`, replacing any older unsealed broadcast in the same conversation.
/// A sealed or single-device copy stays queued so an in-flight packet is not rewritten.
/// # Errors
/// Same as [`stage`].
pub(crate) fn stage_coalesced(
    client: &RamfluxClient,
    input: OwnMessageInput<'_>,
    owner_record: Option<(&str, &str)>,
) -> Result<(), SdkError> {
    let encoded = ramflux_protocol::encode_base64url(input.body);
    let db = client.account_db()?;
    let keys = db.actor_state_keys(PREFIX)?;
    let mut current = false;
    db.join_write(|| {
        for key in &keys {
            let Some(work) = db.load_actor_state::<Work>(key)? else { continue };
            if work.intent.conversation != input.conversation
                || work.audience.is_some()
                || sealed(&work)
            {
                continue;
            }
            if work.intent.body == encoded {
                current = true;
                continue;
            }
            state(client, &work, "not_needed", false)?;
            db.remove_actor_state(key)?;
            db.remove_actor_state(&format!("own-device/status/{}", work.intent.copy_id))?;
        }
        Ok::<(), SdkError>(())
    })?;
    if current {
        return Ok(());
    }
    stage(client, input, owner_record)
}

/// Queues a `SelfSync` `RawInner` packet belonging to `family` (`"archive"`, `"hide"`,
/// `"notepad_clear"`), replacing only unsealed broadcast `SelfSync` packets of the SAME family in
/// `input.conversation` while leaving chat/mutation packets and other `SelfSync` families intact.
/// When `clear_hlc` is `Some(cutoff)` (for `"notepad_clear"`), unsealed broadcast `RawInner`
/// chat/mutation packets in `input.conversation` with `identity.hlc <= cutoff` are also retired.
pub(crate) fn stage_coalesced_self_sync_family(
    client: &RamfluxClient,
    input: OwnMessageInput<'_>,
    family: &str,
    clear_hlc: Option<u64>,
) -> Result<(), SdkError> {
    let encoded = ramflux_protocol::encode_base64url(input.body);
    let db = client.account_db()?;
    let keys = db.actor_state_keys(PREFIX)?;
    let mut current = false;
    db.join_write(|| {
        for key in &keys {
            let Some(work) = db.load_actor_state::<Work>(key)? else { continue };
            if work.held
                || work.intent.conversation != input.conversation
                || work.audience.is_some()
                || sealed(&work)
                || !matches!(
                    work.intent.payload_kind,
                    crate::client::own_device_copy::OwnPayloadKind::RawInner
                )
            {
                continue;
            }
            if work.intent.body == encoded {
                current = true;
                continue;
            }
            if !should_evict_for_self_sync_family(&work.intent.body, family, clear_hlc) {
                continue;
            }
            state(client, &work, "not_needed", false)?;
            db.remove_actor_state(key)?;
            db.remove_actor_state(&format!("own-device/status/{}", work.intent.copy_id))?;
        }
        Ok::<(), SdkError>(())
    })?;
    if current {
        return Ok(());
    }
    if family == "notepad_clear" {
        stage_priority_self_sync(client, input)
    } else {
        stage(client, input, None)
    }
}

fn stage_priority_self_sync(
    client: &RamfluxClient,
    input: OwnMessageInput<'_>,
) -> Result<(), SdkError> {
    stage_inner_with_priority(client, input, None, false, None, true)
}

fn should_evict_for_self_sync_family(encoded: &str, family: &str, clear_hlc: Option<u64>) -> bool {
    use ramflux_protocol::message::{self as g, self_sync};
    let Ok(bytes) = ramflux_protocol::decode_base64url(encoded) else {
        return false;
    };
    let Ok((identity, content)) = RamfluxClient::decode_generated_inner(&bytes) else {
        return false;
    };
    match content.value {
        Some(g::content::Value::SelfSync(sync)) => {
            self_sync::validate(&sync).is_ok_and(|op| op.family() == family)
        }
        _ => clear_hlc.is_some_and(|cutoff| identity.hlc <= cutoff),
    }
}

/// Queues a `SelfSync` `ReadThrough` `RawInner` packet, replacing any older unsealed broadcast
/// `ReadThrough` packet in the same conversation while leaving `Sent`, `Surface`, `Task`,
/// `Control`, and non-`ReadThrough` `RawInner` packets untouched.
/// # Errors
/// Same as [`stage`].
pub(crate) fn stage_coalesced_read_through(
    client: &RamfluxClient,
    input: OwnMessageInput<'_>,
    owner_record: Option<(&str, &str)>,
) -> Result<(), SdkError> {
    let encoded = ramflux_protocol::encode_base64url(input.body);
    let db = client.account_db()?;
    let keys = db.actor_state_keys(PREFIX)?;
    let mut current = false;
    db.join_write(|| {
        for key in &keys {
            let Some(work) = db.load_actor_state::<Work>(key)? else { continue };
            if work.held
                || work.intent.conversation != input.conversation
                || work.audience.is_some()
                || sealed(&work)
                || !matches!(
                    work.intent.payload_kind,
                    crate::client::own_device_copy::OwnPayloadKind::RawInner
                )
                || !is_read_through_body(&work.intent.body)
            {
                continue;
            }
            if work.intent.body == encoded {
                current = true;
                continue;
            }
            state(client, &work, "not_needed", false)?;
            db.remove_actor_state(key)?;
            db.remove_actor_state(&format!("own-device/status/{}", work.intent.copy_id))?;
        }
        Ok::<(), SdkError>(())
    })?;
    if current {
        return Ok(());
    }
    stage(client, input, owner_record)
}

fn is_read_through_body(encoded: &str) -> bool {
    use ramflux_protocol::message::{self as g, self_sync::Operation};
    let Ok(bytes) = ramflux_protocol::decode_base64url(encoded) else {
        return false;
    };
    let Ok((_, content)) = RamfluxClient::decode_generated_inner(&bytes) else {
        return false;
    };
    matches!(
        content.value,
        Some(g::content::Value::SelfSync(sync)) if sync.operation == Operation::ReadThrough as u32
    )
}

/// Queues a control packet, replacing any older unsealed broadcast control packet in the same
/// conversation whose `intent.id` shares `id_prefix`. When the own-device queue is at
/// `MAX_PENDING`, an ephemeral `agent-progress:` packet also evicts the oldest unsealed
/// `agent-progress:` broadcast packet across conversations. Sealed, message, surface, and
/// non-matching control copies stay untouched.
/// # Errors
/// Same as [`stage`].
pub(crate) fn stage_coalesced_control_prefix(
    client: &RamfluxClient,
    input: OwnMessageInput<'_>,
    id_prefix: &str,
) -> Result<(), SdkError> {
    const EPHEMERAL_PROGRESS_PREFIX: &str = "agent-progress:live:";
    let encoded = ramflux_protocol::encode_base64url(input.body);
    let db = client.account_db()?;
    let keys = db.actor_state_keys(PREFIX)?;
    let mut current = false;
    db.join_write(|| {
        let mut oldest_ephemeral: Option<(u64, String, String)> = None;
        for key in &keys {
            let Some(work) = db.load_actor_state::<Work>(key)? else { continue };
            let is_unsealed_broadcast_control = !work.held
                && work.audience.is_none()
                && !sealed(&work)
                && matches!(
                    work.intent.payload_kind,
                    crate::client::own_device_copy::OwnPayloadKind::Control
                );
            if (id_prefix.starts_with(EPHEMERAL_PROGRESS_PREFIX)
                || id_prefix.starts_with("agent-progress:final:"))
                && is_unsealed_broadcast_control
                && work.intent.id.starts_with(EPHEMERAL_PROGRESS_PREFIX)
                && (work.intent.conversation != input.conversation
                    || !work.intent.id.starts_with(id_prefix))
                && oldest_ephemeral.as_ref().is_none_or(|(seq, _, _)| work.intent.sequence < *seq)
            {
                oldest_ephemeral =
                    Some((work.intent.sequence, key.clone(), work.intent.copy_id.clone()));
            }
            if work.intent.conversation != input.conversation
                || !is_unsealed_broadcast_control
                || !work.intent.id.starts_with(id_prefix)
            {
                continue;
            }
            if work.intent.body == encoded {
                current = true;
                continue;
            }
            state(client, &work, "not_needed", false)?;
            db.remove_actor_state(key)?;
            db.remove_actor_state(&format!("own-device/status/{}", work.intent.copy_id))?;
        }
        if !current
            && let Some((_, evict_key, evict_copy_id)) = oldest_ephemeral
            && db.own_copy_actor_usage(PREFIX)?.0 >= u64::from(MAX_PENDING)
        {
            db.remove_actor_state(&evict_key)?;
            db.remove_actor_state(&format!("own-device/status/{evict_copy_id}"))?;
        }
        Ok::<(), SdkError>(())
    })?;
    if current {
        return Ok(());
    }
    stage(client, input, None)
}

/// Drops any older queued targeted `Control` row (unsealed or sealed-retrying, never held)
/// matching `(conversation, id_prefix, target)` whose identity or device epoch differs from
/// `(expected_id, target_epoch)`, and returns `Ok(true)` when an identical current-epoch
/// targeted `Control` packet is already queued for `target`.
pub(crate) fn coalesce_targeted_control_topic(
    client: &RamfluxClient,
    conversation: &str,
    id_prefix: &str,
    expected_id: &str,
    target: &ramflux_crypto::RootQualifiedDeviceRef,
    new_body: &[u8],
) -> Result<bool, SdkError> {
    let target_epoch = client.device_epoch_of(target)?;
    let encoded = ramflux_protocol::encode_base64url(new_body);
    let db = client.account_db()?;
    let keys = db.actor_state_keys(PREFIX)?;
    let mut current = false;
    db.join_write(|| {
        for key in &keys {
            let Some(work) = db.load_actor_state::<Work>(key)? else { continue };
            let matches_topic =
                work.intent.id.starts_with(id_prefix) || conversation.starts_with("agent-profile:");
            let Some(aud) = work.audience.as_ref() else { continue };
            let matches_target = !work.held
                && is_targeted_control(&work)
                && work.intent.conversation == conversation
                && matches_topic
                && aud.account_anchor == target.root_commitment()
                && aud.device_id == target.device_id();
            if !matches_target {
                continue;
            }
            let same_payload = work.intent.id == expected_id
                || (!work.intent.body.is_empty() && work.intent.body == encoded);
            if aud.device_epoch == target_epoch && same_payload {
                current = true;
                continue;
            }
            state(client, &work, "not_needed", false)?;
            db.remove_actor_state(key)?;
            db.remove_actor_state(&format!("own-device/status/{}", work.intent.copy_id))?;
        }
        Ok::<(), SdkError>(())
    })?;
    Ok(current)
}

pub(crate) fn drop_unsealed_control_prefix(
    client: &RamfluxClient,
    conversation: &str,
    id_prefix: &str,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let keys = db.actor_state_keys(PREFIX)?;
    db.join_write(|| {
        for key in &keys {
            let Some(work) = db.load_actor_state::<Work>(key)? else { continue };
            let is_unsealed_broadcast_control = !work.held
                && work.audience.is_none()
                && !sealed(&work)
                && matches!(
                    work.intent.payload_kind,
                    crate::client::own_device_copy::OwnPayloadKind::Control
                );
            if work.intent.conversation != conversation
                || !is_unsealed_broadcast_control
                || !work.intent.id.starts_with(id_prefix)
            {
                continue;
            }
            state(client, &work, "not_needed", false)?;
            db.remove_actor_state(key)?;
            db.remove_actor_state(&format!("own-device/status/{}", work.intent.copy_id))?;
        }
        Ok::<(), SdkError>(())
    })
}
pub(crate) fn stage_to(
    client: &RamfluxClient,
    input: OwnMessageInput<'_>,
    target: &ramflux_crypto::RootQualifiedDeviceRef,
) -> Result<(), SdkError> {
    if target.root_commitment() != client.own_account_anchor()? {
        return Err(SdkError::InboundRejected("own history target root differs".into()));
    }
    client.require_native_operation(
        target,
        crate::client::identity_authority::NativeOperation::Sync,
    )?;
    // A fresh pairing can name the primary on the born roster before the directory row exists.
    // `InboundPending` leaves the send unqueued so the account maintenance tick tries again.
    let epoch = client.device_epoch_of(target)?;
    stage_inner(
        client,
        input,
        None,
        false,
        Some(ramflux_protocol::message::QualifiedDevice {
            account_anchor: target.root_commitment().into(),
            device_id: target.device_id().into(),
            device_epoch: epoch,
        }),
    )
}
#[cfg(test)]
pub(crate) fn stage_held(
    client: &RamfluxClient,
    input: OwnMessageInput<'_>,
    message: &str,
) -> Result<(), SdkError> {
    stage_inner(client, input, Some(("message", message)), true, None)
}
#[cfg(test)]
pub(crate) fn mark_key_sealed_for_test(client: &RamfluxClient, key: &str) -> Result<(), SdkError> {
    use zeroize::Zeroize as _;
    let db = client.account_db()?;
    let Some(mut work) = db.load_actor_state::<Work>(key)? else {
        return Err(SdkError::LocalBus("missing staged own-device work".into()));
    };
    work.intent.body.zeroize();
    work.generated = Some(Vec::new());
    db.persist_actor_state(key, &work)?;
    Ok(())
}
fn stage_inner(
    client: &RamfluxClient,
    input: OwnMessageInput<'_>,
    owner_record: Option<(&str, &str)>,
    held: bool,
    audience: Option<ramflux_protocol::message::QualifiedDevice>,
) -> Result<(), SdkError> {
    stage_inner_with_priority(client, input, owner_record, held, audience, false)
}

fn stage_inner_with_priority(
    client: &RamfluxClient,
    input: OwnMessageInput<'_>,
    owner_record: Option<(&str, &str)>,
    held: bool,
    audience: Option<ramflux_protocol::message::QualifiedDevice>,
    priority_headroom: bool,
) -> Result<(), SdkError> {
    client.require_backup_outbound_ready()?;
    let id = copy_id(client, input.id)?;
    let key = format!("{PREFIX}{id}");
    let db = client.account_db()?;
    if db.actor_state_exists(&key)?
        || matches!(status(client, input.id)?.as_str(), "submitted" | "failed" | "not_needed")
    {
        return Ok(());
    }
    let mut work = Work {
        audience,
        intent: Intent {
            payload_kind: input.payload_kind,
            copy_id: id.clone(),
            sequence: 0,
            id: input.id.into(),
            conversation: input.conversation.into(),
            body: ramflux_protocol::encode_base64url(input.body),
            created_at: input.created_at,
            expires_at: input.created_at.saturating_add(i64::from(client.content_ttl()?)),
            owner_record: owner_record.map(|(directory, id)| (directory.into(), id.into())),
            surface_reference: surface_reference(input)?,
        },

        attempts: 0,
        next_at: input.created_at,
        held,
        local_manifest: true,
        targets: Vec::new(),
        context_delivery: None,
        generated: None,
    };
    let targeted_control = is_targeted_control(&work);
    let allow_headroom = targeted_control || priority_headroom;
    let incoming_is_agent_sync = is_reconcilable_agent_sync_control(&work) || priority_headroom;
    let row_cap =
        if allow_headroom { u64::from(MAX_TOTAL_PENDING) } else { u64::from(MAX_PENDING) };
    db.join_write(|| {
        let (mut rows, mut bytes) = db.own_copy_actor_usage(PREFIX)?;
        if allow_headroom
            && rows >= row_cap
            && evict_one_for_targeted_control(client, db, incoming_is_agent_sync)?
        {
            (rows, bytes) = db.own_copy_actor_usage(PREFIX)?;
        }
        if input.body.len() > crate::client::own_device_copy::MAX_PACKET_BYTES
            || rows >= row_cap
            || bytes.saturating_add(work_bytes(&work)?) > MAX_PENDING_BYTES
        {
            return Err(SdkError::LocalBus(CAPACITY_EXCEEDED.into()));
        }
        let sequence = db
            .load_actor_state::<u64>("own-device/sequence")?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| SdkError::LocalBus("own-device queue sequence exhausted".into()))?;
        work.intent.sequence = sequence;
        db.persist_actor_state("own-device/sequence", &sequence)?;
        if let Some(message) = message_owner(&work) {
            db.persist_message_actor_state(message, &key, &work)?;
        } else {
            db.persist_actor_state(&key, &work)?;
        }
        state(client, &work, "pending", true)
    })
}
fn is_targeted_control(work: &Work) -> bool {
    work.audience.is_some()
        && matches!(
            work.intent.payload_kind,
            crate::client::own_device_copy::OwnPayloadKind::Control
        )
}
fn is_prioritized_targeted_control(work: &Work) -> bool {
    !work.held
        && is_targeted_control(work)
        && work.attempts <= 2
        && work.targets.iter().all(|target| target.attempts() <= 1)
}
fn is_reconcilable_agent_sync_control(work: &Work) -> bool {
    is_targeted_control(work)
        && (work.intent.id.starts_with("agent-metadata:")
            || work.intent.id.starts_with("agent-profile:")
            || work.intent.conversation.starts_with("agent-profile:"))
}
fn is_reconcilable_auxiliary_control(work: &Work) -> bool {
    is_targeted_control(work)
        && matches!(work.intent.conversation.as_str(), "device-label" | "contact-home-pin")
}
fn evict_one_for_targeted_control(
    client: &RamfluxClient,
    db: &ramflux_storage::AccountDb,
    incoming_is_agent_sync: bool,
) -> Result<bool, SdkError> {
    let keys = db.actor_state_keys(PREFIX)?;
    let mut best: Option<((u8, u64), String, Work)> = None;
    for key in keys {
        let Some(work) = db.load_actor_state::<Work>(&key)? else { continue };
        if work.held {
            continue;
        }
        let has_retried = work.attempts > 0 || work.targets.iter().any(|t| t.attempts() > 0);
        let tier = if !sealed(&work)
            && work.audience.is_none()
            && ((matches!(
                work.intent.payload_kind,
                crate::client::own_device_copy::OwnPayloadKind::RawInner
            ) && is_read_through_body(&work.intent.body))
                || (matches!(
                    work.intent.payload_kind,
                    crate::client::own_device_copy::OwnPayloadKind::Control
                ) && work.intent.id.starts_with("agent-progress:live:")))
        {
            0_u8
        } else if is_reconcilable_auxiliary_control(&work) && has_retried {
            1_u8
        } else if is_reconcilable_auxiliary_control(&work) {
            2_u8
        } else if is_reconcilable_agent_sync_control(&work) && has_retried {
            3_u8
        } else if incoming_is_agent_sync && is_reconcilable_agent_sync_control(&work) {
            4_u8
        } else {
            continue;
        };
        let rank = (tier, work.intent.sequence);
        if best.as_ref().is_none_or(|(prev, _, _)| rank < *prev) {
            best = Some((rank, key, work));
        }
    }
    let Some((_, evict_key, evict_work)) = best else {
        return Ok(false);
    };
    // Mark `"failed"` and retain `own-device/status/<copy_id>` so `BroadcastStamp::Audience`
    // reconciliation detects `status == "failed"` and re-stages the latest state automatically.
    state(client, &evict_work, "failed", false)?;
    db.remove_actor_state(&evict_key)?;
    Ok(true)
}
fn pending_ordered(client: &RamfluxClient, now: i64) -> Result<Vec<(String, Work)>, SdkError> {
    let keys = client.account_db()?.due_own_copy_keys(now, MAX_TOTAL_PENDING)?;
    let mut ordered = Vec::new();
    for id in keys {
        if let Some(work) = client.account_db()?.load_actor_state::<Work>(&id)? {
            ordered.push((id, work));
        }
    }
    ordered.sort_by(|a, b| {
        let prio_a = u8::from(!is_prioritized_targeted_control(&a.1));
        let prio_b = u8::from(!is_prioritized_targeted_control(&b.1));
        (prio_a, a.1.intent.sequence, a.1.intent.created_at, &a.0).cmp(&(
            prio_b,
            b.1.intent.sequence,
            b.1.intent.created_at,
            &b.0,
        ))
    });
    Ok(ordered)
}
fn persist_work(client: &RamfluxClient, key: &str, work: &Work) -> Result<bool, SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        let Some(old) = db.load_actor_state::<serde_json::Value>(key)? else { return Ok(false) };
        let old_bytes = u64::try_from(serde_json::to_vec(&old)?.len())
            .map_err(|_| SdkError::LocalBus("own-device record size overflow".into()))?;
        let (_, bytes) = db.own_copy_actor_usage(PREFIX)?;
        if bytes.saturating_sub(old_bytes).saturating_add(work_bytes(work)?) > MAX_PENDING_BYTES {
            return Ok(false);
        }
        db.persist_actor_state(key, work)?;
        Ok(true)
    })
}

fn finish_attempt(
    client: &RamfluxClient,
    id: &str,
    work: &mut Work,
    delivered: Option<&[String]>,
    now: i64,
) -> Result<bool, SdkError> {
    for target in &mut work.targets {
        if let Some(delivered) = delivered {
            target.confirm(delivered);
        }
        target.park_after_attempt(now);
    }
    let completed = work.targets.iter().all(Target::acknowledged);
    client.account_db()?.write_transaction(|| {
        let value = if completed {
            client.account_db()?.remove_actor_state(id)?;
            "submitted"
        } else if persist_work(client, id, work)? {
            "pending"
        } else {
            client.account_db()?.remove_actor_state(id)?;
            "failed"
        };
        state(client, work, value, false)
    })?;
    Ok(completed)
}

#[cfg(test)]
pub(crate) async fn drive_once_for_test(
    account: &mut LocalBusAccountState,
) -> Result<bool, SdkError> {
    background::drive_once(account).await
}

#[cfg(test)]
pub(crate) async fn flush(account: &mut LocalBusAccountState) -> Result<usize, SdkError> {
    let keys = pending_ordered(&account.client, now_unix_timestamp())?;
    let mut sent = 0;
    for (key, work) in keys {
        if !account.client.account_db()?.actor_state_exists(&key)? {
            continue;
        }
        let _ = background::drive_once(account).await;
        sent += usize::from(status(&account.client, &work.intent.id)? == "submitted");
    }
    Ok(sent)
}
fn state(client: &RamfluxClient, work: &Work, value: &str, latest: bool) -> Result<(), SdkError> {
    let id = &work.intent.copy_id;
    let db = client.account_db()?;
    if let Some(context) = &work.context_delivery {
        client.finish_own_surface_context(context, value == "submitted")?;
    }
    let key = format!("own-device/status/{id}");
    let status = json!({"state":value,"acknowledged":value == "submitted","completed":value != "pending","conversation_id":work.intent.conversation,"message_id":message_owner(work).unwrap_or(&work.intent.id),"expires_at":work.intent.expiry().saturating_add(300)});
    if let Some(message) = message_owner(work) {
        db.persist_message_actor_state(message, &key, &status)?;
    } else {
        db.persist_actor_state(&key, &status)?;
    }
    db.maintain_own_copy_delivery(
        now_unix_timestamp(),
        crate::client::own_device_copy::MAX_DELIVERY_ROWS,
    )?;
    for (directory, record) in work
        .intent
        .owner_record
        .iter()
        .map(|(directory, record)| (directory.as_str(), record.as_str()))
        .chain(
            work.intent.surface_reference.iter().map(|reference| ("surface", reference.as_str())),
        )
    {
        if matches!(directory, "surface" | "message")
            && let Some(mut row) = db.client_record(directory, record)?.or_else(|| {
                (directory == "message")
                    .then(|| json!({"id":record,"conversation_id":work.intent.conversation}))
            })
            && (latest || row["own_copy_message_id"].as_str() == Some(id.as_str()))
        {
            row["own_copy_message_id"] = json!(id);
            row["own_device_copy_state"] = json!(value);
            db.persist_client_record(directory, record, &row)?;
        }
    }
    Ok(())
}

fn surface_reference(input: OwnMessageInput<'_>) -> Result<Option<String>, SdkError> {
    if !matches!(input.payload_kind, crate::client::own_device_copy::OwnPayloadKind::Surface) {
        return Ok(None);
    }
    let Some(control) = crate::client::surface::SurfaceControl::decode(input.body)? else {
        // A Surface history page carries checkpoints and controls of many Surfaces, so it is
        // bound to no single Surface reference; any other Surface payload must be a control.
        use prost::Message as _;
        return match ramflux_protocol::message::Surface::decode(input.body) {
            Ok(ramflux_protocol::message::Surface {
                payload: Some(ramflux_protocol::message::surface::Payload::OwnHistory(_)),
            }) => Ok(None),
            _ => Err(SdkError::InboundRejected("own Surface control missing".into())),
        };
    };
    let bytes = ramflux_protocol::decode_base64url(&control.carrier_base64)
        .map_err(|_| SdkError::InboundRejected("own Surface carrier encoding".into()))?;
    let carrier = crate::client::surface::Carrier::decode(&bytes)?
        .ok_or_else(|| SdkError::InboundRejected("own Surface carrier missing".into()))?;
    carrier.surface_reference().map(Some)
}

fn sealed(work: &Work) -> bool {
    work.generated.is_some()
}

fn message_owner(work: &Work) -> Option<&str> {
    work.intent
        .owner_record
        .as_ref()
        .and_then(|(directory, message)| (directory == "message").then_some(message.as_str()))
}

fn work_bytes(work: &Work) -> Result<u64, SdkError> {
    u64::try_from(serde_json::to_vec(work)?.len())
        .map_err(|_| SdkError::LocalBus("own-device record size overflow".into()))
}

/// Release only a held plain-message copy; legacy/surface retries keep their existing lifecycle.
#[cfg(test)]
pub(crate) fn finish_held(
    client: &RamfluxClient,
    envelope: &str,
    confirmed: bool,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let key = format!("{PREFIX}{}", copy_id(client, envelope)?);
    db.write_transaction(|| {
        let Some(mut work) = db.load_actor_state::<Work>(&key)? else { return Ok(()) };
        if !work.held {
            return Ok(());
        }
        if confirmed {
            work.held = false;
            db.persist_actor_state(&key, &work)?;
            state(client, &work, "pending", false)?;
        } else {
            db.remove_actor_state(&key)?;
            state(client, &work, "failed", false)?;
        }
        Ok(())
    })
}

mod background;
#[cfg(test)]
pub(crate) use background::accept_own_copy_manifest;
pub(crate) use background::{OwnCopyWork, apply as apply_background, run as run_background};

#[cfg(test)]
mod retention_compatibility_tests {
    use super::*;
    #[test]
    fn own_copy_intent_without_payload_kind_is_refused() -> Result<(), SdkError> {
        let old = json!({"copy_id":"copy","sequence":1,"id":"message","conversation":"thread",
            "body":"","created_at":100,"expires_at":900,"owner_record":null});
        let error = serde_json::from_value::<Intent>(old).err().ok_or_else(|| {
            SdkError::LocalBus("old intent row without payload_kind parsed".into())
        })?;
        assert!(
            error.to_string().contains("payload_kind"),
            "old intent row must be refused by name for payload_kind, got: {error}"
        );
        Ok(())
    }
    #[test]
    fn own_copy_intent_requires_expiry() -> Result<(), SdkError> {
        let missing = json!({"payload_kind":"RawInner","copy_id":"copy","sequence":1,"id":"message",
            "conversation":"thread","body":"","created_at":100,"owner_record":null});
        assert!(
            serde_json::from_value::<Intent>(missing).is_err(),
            "an intent row without expires_at must be refused"
        );
        let stored = json!({"payload_kind":"RawInner","copy_id":"copy","sequence":1,"id":"message",
            "conversation":"thread","body":"","created_at":100,"expires_at":900,
            "owner_record":null});
        let intent: Intent = serde_json::from_value(stored.clone())?;
        assert_eq!(intent.expiry(), 900, "the stored expiry is the only lifetime");
        assert_eq!(serde_json::to_value(intent)?, stored, "the intent must round trip unchanged");
        Ok(())
    }

    #[test]
    fn coalesced_progress_never_evicts_an_already_sealed_progress_packet_at_capacity()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::native_test_support::people::{
            install_native_directories, native_person, native_sibling,
        };
        use crate::client::own_device_copy::OwnPayloadKind;

        const DM_A: &str = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
        const DM_B: &str = "dm:aZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
        let mut phone = native_person("owner-sealed-guard", "primary")?;
        let desktop = native_sibling(&mut phone, "owner-sealed-desk", "desktop")?;
        install_native_directories(&[&phone, &desktop])?;

        stage_coalesced_control_prefix(
            &phone.client,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::Control,
                id: "agent-progress:sealed-1",
                created_at: 1_760_000_000,
                conversation: DM_A,
                body: b"sealed-progress",
            },
            "agent-progress:",
        )?;
        let sealed_key = send_key(&phone.client, "agent-progress:sealed-1")?;
        let db = phone.client.account_db()?;
        let mut work = db.load_actor_state::<Work>(&sealed_key)?.ok_or("missing staged work")?;
        work.generated = Some(Vec::new());
        db.persist_actor_state(&sealed_key, &work)?;

        for slot in 1..MAX_PENDING {
            stage(
                &phone.client,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::RawInner,
                    id: &format!("durable-{slot}"),
                    created_at: 1_760_000_000,
                    conversation: DM_A,
                    body: b"durable",
                },
                None,
            )?;
        }
        assert_eq!(db.actor_state_keys(PREFIX)?.len(), MAX_PENDING as usize);

        let attempt = stage_coalesced_control_prefix(
            &phone.client,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::Control,
                id: "agent-progress:new-2",
                created_at: 1_760_000_001,
                conversation: DM_B,
                body: b"fresh-progress",
            },
            "agent-progress:",
        );
        assert!(attempt.is_err(), "full queue with only a sealed progress row must refuse stage");
        assert!(
            db.actor_state_exists(&sealed_key)?,
            "negative control: sealed progress packet must never be evicted"
        );
        Ok(())
    }

    fn seed_256_sealed_broadcast_backlog_and_verify_cap(
        client: &RamfluxClient,
        dm_scope: &str,
        base_ts: i64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::own_device_copy::OwnPayloadKind;

        let db = client.account_db()?;
        for slot in 0..MAX_PENDING {
            let id = format!("sealed-broadcast-{slot}");
            stage(
                client,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::RawInner,
                    id: &id,
                    created_at: base_ts,
                    conversation: dm_scope,
                    body: b"offline-sibling-broadcast",
                },
                None,
            )?;
            let key = send_key(client, &id)?;
            mark_key_sealed_for_test(client, &key)?;
        }
        assert_eq!(db.own_copy_actor_usage(PREFIX)?.0, u64::from(MAX_PENDING));
        assert!(
            !has_stage_headroom(client)?,
            "negative control: deferred broadcast headroom must report full at MAX_PENDING=256"
        );
        assert!(
            stage(
                client,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::RawInner,
                    id: "extra-broadcast",
                    created_at: base_ts + 1,
                    conversation: dm_scope,
                    body: b"must-refuse",
                },
                None,
            )
            .is_err(),
            "negative control: ordinary broadcast must still be refused at MAX_PENDING=256"
        );
        Ok(())
    }

    fn assert_ceiling_eviction_protects_custody_and_sealed_broadcasts(
        client: &RamfluxClient,
        desktop_ref: &ramflux_crypto::RootQualifiedDeviceRef,
        custody_decision_key: &str,
        base_ts: i64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::own_device_copy::OwnPayloadKind;

        let db = client.account_db()?;
        for extra in 3..MAX_TARGETED_CONTROL_HEADROOM {
            stage_to(
                client,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::Control,
                    id: &format!("agent-profile:fill-{extra}"),
                    created_at: base_ts + 3,
                    conversation: &format!("agent-profile:fill-{extra}"),
                    body: b"fill",
                },
                desktop_ref,
            )?;
        }
        assert_eq!(db.own_copy_actor_usage(PREFIX)?.0, u64::from(MAX_TOTAL_PENDING));
        stage_to(
            client,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::Control,
                id: "agent-profile:ceiling-fresh",
                created_at: base_ts + 4,
                conversation: "agent-profile:ceiling-fresh",
                body: b"ceiling-fresh",
            },
            desktop_ref,
        )?;
        assert_eq!(db.own_copy_actor_usage(PREFIX)?.0, u64::from(MAX_TOTAL_PENDING));
        assert!(
            db.actor_state_exists(custody_decision_key)?,
            "negative control: non-idempotent agent_custody targeted control must survive ceiling eviction"
        );
        assert_eq!(
            status(client, "agent-metadata:v2")?,
            "failed",
            "evicted reconcilable agent-metadata row must retain failed status so BroadcastStamp self-heals"
        );
        for slot in 0..MAX_PENDING {
            let key = send_key(client, &format!("sealed-broadcast-{slot}"))?;
            assert!(
                db.actor_state_exists(&key)?,
                "negative control: sealed broadcast row {slot} must never be evicted by targeted control"
            );
        }
        Ok(())
    }

    fn stage_control_to_for_test(
        client: &RamfluxClient,
        target: &ramflux_crypto::RootQualifiedDeviceRef,
        id: &str,
        created_at: i64,
        conversation: &str,
        body: &[u8],
    ) -> Result<String, SdkError> {
        stage_to(
            client,
            OwnMessageInput {
                payload_kind: crate::client::own_device_copy::OwnPayloadKind::Control,
                id,
                created_at,
                conversation,
                body,
            },
            target,
        )?;
        send_key(client, id)
    }

    #[test]
    fn targeted_control_headroom_and_priority_bypass_256_sealed_broadcast_backlog_without_relaxing_broadcast_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::native_test_support::people::{
            install_native_directories, native_person, native_sibling,
        };

        const DM_SCOPE: &str = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
        const PROFILE_SCOPE: &str = "agent-profile:agent-anchor-1";
        let mut phone = native_person("owner-headroom-primary", "primary")?;
        let desktop = native_sibling(&mut phone, "owner-headroom-secondary", "secondary")?;
        install_native_directories(&[&phone, &desktop])?;
        let desktop_ref = desktop.client.owned_device_identity()?;
        let db = phone.client.account_db()?;
        let base_ts = 1_760_000_000_i64;

        seed_256_sealed_broadcast_backlog_and_verify_cap(&phone.client, DM_SCOPE, base_ts)?;

        let v1_key = stage_control_to_for_test(
            &phone.client,
            &desktop_ref,
            "agent-metadata:v1",
            base_ts + 1,
            DM_SCOPE,
            b"metadata-v1",
        )?;
        mark_key_sealed_for_test(&phone.client, &v1_key)?;
        let already = coalesce_targeted_control_topic(
            &phone.client,
            DM_SCOPE,
            "agent-metadata:",
            "agent-metadata:v2",
            &desktop_ref,
            b"metadata-v2",
        )?;
        assert!(!already && !db.actor_state_exists(&v1_key)?);

        let v2_key = stage_control_to_for_test(
            &phone.client,
            &desktop_ref,
            "agent-metadata:v2",
            base_ts + 2,
            DM_SCOPE,
            b"metadata-v2",
        )?;
        mark_key_sealed_for_test(&phone.client, &v2_key)?;
        assert!(
            coalesce_targeted_control_topic(
                &phone.client,
                DM_SCOPE,
                "agent-metadata:",
                "agent-metadata:v2",
                &desktop_ref,
                b"metadata-v2",
            )? && db.actor_state_exists(&v2_key)?
        );

        let _ = stage_control_to_for_test(
            &phone.client,
            &desktop_ref,
            "agent-profile:v2",
            base_ts + 2,
            PROFILE_SCOPE,
            b"profile-v2",
        )?;
        let custody_decision_key = stage_control_to_for_test(
            &phone.client,
            &desktop_ref,
            "agent-custody-decision-1",
            base_ts + 2,
            DM_SCOPE,
            b"custody-decision",
        )?;
        assert_eq!(db.own_copy_actor_usage(PREFIX)?.0, u64::from(MAX_PENDING) + 3);

        let ordered = pending_ordered(&phone.client, base_ts + 5)?;
        assert_eq!(ordered.len(), usize::try_from(MAX_PENDING)? + 3);
        assert_eq!(ordered[0].1.intent.id, "agent-metadata:v2");
        assert_eq!(ordered[1].1.intent.id, "agent-profile:v2");
        assert_eq!(ordered[2].1.intent.id, "agent-custody-decision-1");

        assert_ceiling_eviction_protects_custody_and_sealed_broadcasts(
            &phone.client,
            &desktop_ref,
            &custody_decision_key,
            base_ts,
        )
    }
}
