// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! DM lifecycle on the bus (MLS D5): first-send establish, Welcome fan-out, the pending-send
//! queue, stranger Welcomes, `conversation.security`, and the unlock / wake / daily tick.
//!
//! A Welcome is fanned only after `merge_own` (`EstablishOutcome::Established`). Fan-out failure
//! does not roll the merge back. The same operation id replays `identity_change_pending`.

#[path = "conversation_security_inflight.rs"]
mod inflight;
#[path = "conversation_security_membership.rs"]
mod membership;
#[path = "conversation_security_parked.rs"]
mod parked;
#[path = "conversation_security_quiet.rs"]
mod quiet;
pub(crate) use quiet::on_contact_closed;
#[path = "conversation_security_tick.rs"]
mod tick;
#[path = "conversation_security_welcome_wait.rs"]
mod welcome_wait;
pub(crate) use parked::parked_summary;
use parked::{
    AWAITING_PRIMARY_CONSENT, WELCOME_DROPPED_KEY, emit_welcome_state, note_stranger_overflow,
    parked_for_peer, parked_rows, peer_of,
};
pub(crate) use tick::TickThrottle;
use tick::tick_scopes;
#[path = "conversation_security_recovery.rs"]
mod recovery;
use recovery::local_scope_lost;
pub(crate) use recovery::reestablish_known_scope;

use crate::client::trust_pins::{self, SendGate};
use crate::mls::SqlMlsKv;
use crate::mls::key_packages::{self, FetchOutcome, FetchedKeyPackage};
use crate::mls::lifecycle::{self, DeviceAdder, UpdateContext};
use crate::mls::order::{
    self, CommitOutcome, ConvStore, EstablishKind, EstablishOutcome, ReconcileOutcome, Scope,
};
use crate::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Pending outbound sends kept per conversation. The 257th is `rate_limited` and is not stored.
pub(crate) const PENDING_CAP: usize = 256;
/// Stranger Welcomes kept before accept. The 101st is not stored.
pub(crate) const STRANGER_CAP: usize = 100;
/// A stored stranger Welcome is dropped after 30 days.
pub(crate) const STRANGER_TTL: u64 = 30 * 86_400;
const DAY_SECS: i64 = 86_400;
const QUEUE_PREFIX: &str = "mls-pending-send/";
const STRANGER_PREFIX: &str = "mls-stranger-welcome/";
const SCOPE_PREFIX: &str = "mls-scope/";
const EVENT_PREFIX: &str = "mls-event/";
const FORK_PREFIX: &str = "mls-fork/";
const WELCOME_OUTBOX: &str = "mls-welcome-outbox/";
const DEVICE_ADD_PREFIX: &str = "mls-device-add/";
const PIN_SYNC_KEY: &str = "mls-pin-sync/pending";
const LAST_DAILY_KEY: &str = "mls-daemon/last-daily";
const CUSTODY_FLAG_KEY: &str = "mls-daemon/custody-head-changed";
const RECOVERY_DIR: &str = "mls-recovery";

/// Whether the send can seal now or must wait.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PreparedSend {
    /// The DM group is the orderer's current group.
    Ready,
    /// The operation is queued. `reason` is `creating`, `orderer_unreachable`, or `awaiting_welcome`.
    Held { reason: &'static str },
}

/// Inputs of [`security_view`]. The queue and stranger caps are decided beside it.
pub(crate) struct ViewInput<'a> {
    pub phase: &'a str,
    pub reason: Option<&'a str>,
    pub epoch: u64,
    pub members: &'a [Value],
    pub fork_at: Option<u64>,
}

/// `true` when another pending send still fits. `stored == 256` is the 257th and is refused.
pub(crate) fn admit_pending(stored: usize) -> Result<(), ()> {
    if stored >= PENDING_CAP { Err(()) } else { Ok(()) }
}

/// `true` when another stranger Welcome still fits. `stored == 100` is the 101st and is dropped.
pub(crate) fn admit_stranger(stored: usize) -> Result<(), ()> {
    if stored >= STRANGER_CAP { Err(()) } else { Ok(()) }
}

/// `{state, reason?, epoch, members, warning?}`. `fork_recovered` is set only for a real fork.
pub(crate) fn security_view(input: &ViewInput<'_>) -> Value {
    let mut body = json!({
        "state": input.phase,
        "epoch": input.epoch,
        "members": input.members,
    });
    if let Some(reason) = input.reason {
        body["reason"] = json!(reason);
    }
    if let Some(at) = input.fork_at {
        body["warning"] = json!({ "code": "fork_recovered", "params": { "at": at } });
    }
    body
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingSend {
    operation: String,
    reason: String,
    expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StrangerWelcome {
    from_own: bool,
    peers: Vec<String>,
    welcome_b64: String,
    expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ScopeRow {
    kind: String,
    anchors: Vec<String>,
    last_used: u64,
    expires_at: i64,
    /// Set when the primary joined a stranger's Welcome before consent; see `quiet`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unconsented: Option<quiet::Unconsented>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeviceAdd {
    device_id: String,
    anchor: String,
    missing_since: u64,
    role: String,
    jitter: u64,
    expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WelcomeSend {
    anchor: String,
    frame: Vec<u8>,
    created_at: i64,
    expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ForkMark {
    at: u64,
    expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EventRow {
    body: Value,
    expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PinSync {
    bytes: Vec<u8>,
    anchor: String,
    expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DailyMark {
    at: i64,
    expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Flag {
    changed: bool,
    expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ForeignKp {
    packages: Vec<FetchedKeyPackage>,
    expires_at: i64,
}

fn now_u64() -> u64 {
    u64::try_from(now_unix_timestamp()).unwrap_or(0)
}

fn far() -> i64 {
    i64::MAX / 4
}

fn later(now: u64, secs: u64) -> i64 {
    i64::try_from(now.saturating_add(secs)).unwrap_or(far())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn refused(code: &str, message: &str, details: &Value) -> SdkError {
    SdkError::LocalBusRefused {
        code: code.to_owned(),
        message: message.to_owned(),
        body: Box::new(json!({ "reason_code": code, "details": details })),
    }
}

fn not_member(conversation_id: &str) -> SdkError {
    refused(
        "not_member",
        "this device was removed from the conversation",
        &json!({ "conversation_id": conversation_id }),
    )
}

fn rate_limited(message: &str) -> SdkError {
    refused("rate_limited", message, &json!({}))
}

/// A best-effort step must not roll back a merge. The error is logged and dropped.
fn note_error(result: Result<(), SdkError>, message: &'static str) {
    if let Err(error) = result {
        tracing::warn!(%error, "{message}");
    }
}

/// Direct-conversation peer anchor. Groups are left to the caller.
fn direct_peer_anchor(
    client: &RamfluxClient,
    thread: &Value,
    principal: &str,
) -> Result<Option<String>, SdkError> {
    if thread.get("kind").and_then(Value::as_str) != Some("direct") {
        return Ok(None);
    }
    let participants = thread
        .get("participants")
        .and_then(Value::as_array)
        .ok_or_else(|| SdkError::LocalBus("direct participants absent".into()))?;
    if participants.len() != 2 || !participants.iter().any(|id| id.as_str() == Some(principal)) {
        return Err(SdkError::LocalBus("direct conversation membership mismatch".into()));
    }
    let peer = participants
        .iter()
        .filter_map(Value::as_str)
        .find(|id| *id != principal)
        .ok_or_else(|| SdkError::LocalBus("direct peer absent".into()))?;
    if let Some(identity) = client.account_db()?.client_record("identity", peer)? {
        let root = identity
            .get("contact_identity_commitment")
            .and_then(Value::as_str)
            .ok_or_else(|| SdkError::LocalBus("direct peer commitment absent".into()))?;
        return Ok(Some(root.to_owned()));
    }
    let own = client.own_account_anchor()?;
    let mut foreign = thread
        .get("participant_roots")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|root| *root != own);
    let root =
        foreign.next().ok_or_else(|| SdkError::LocalBus("direct peer identity absent".into()))?;
    if foreign.next().is_some() {
        return Err(SdkError::LocalBus("direct peer identity absent".into()));
    }
    Ok(Some(root.to_owned()))
}

/// Identity gate. A stored operation id replays; a new one against a pending pin is refused.
pub(crate) fn gate_anchor(
    client: &RamfluxClient,
    anchor: &str,
    operation: &str,
) -> Result<(), SdkError> {
    let pin = trust_pins::load_pin(client, anchor)?;
    let stored = trust_pins::terminal_stored(client, operation)?;
    match trust_pins::send_gate(pin.as_ref(), stored) {
        SendGate::Proceed => Ok(()),
        SendGate::Replay => Err(trust_pins::identity_pending(anchor)),
        SendGate::Refuse => {
            trust_pins::store_terminal(client, operation, anchor, now_unix_timestamp())?;
            Err(trust_pins::identity_pending(anchor))
        }
    }
}

/// Identity gate for a conversation mutation. Non-DM conversations are unchanged.
pub(crate) fn gate_mutation(
    account: &LocalBusAccountState,
    request: &LocalBusFrame,
    operation: &str,
) -> Result<(), SdkError> {
    let Some(conversation_id) = request.body.get("conversation_id").and_then(Value::as_str) else {
        return Ok(());
    };
    let Some(thread) =
        account.client.account_db()?.client_record("conversation", conversation_id)?
    else {
        return Ok(());
    };
    let principal = account.client.direct_local_principal()?;
    let Some(anchor) = direct_peer_anchor(&account.client, &thread, &principal)? else {
        return Ok(());
    };
    gate_anchor(&account.client, &anchor, operation)
}

/// `conversation.start`: the caller already ran `note_lookup`.
pub(crate) fn gate_resolved(
    client: &RamfluxClient,
    anchor: &str,
    operation: &str,
) -> Result<(), SdkError> {
    gate_anchor(client, anchor, operation)
}

fn queue_prefix(conversation: &str) -> String {
    format!("{QUEUE_PREFIX}{conversation}/")
}

fn queue_key(conversation: &str, operation: &str) -> String {
    format!(
        "{}{}",
        queue_prefix(conversation),
        ramflux_crypto::blake3_256_base64url("ramflux.mls.pending-send.v1", operation.as_bytes())
    )
}

fn enqueue(
    client: &RamfluxClient,
    conversation: &str,
    operation: &str,
    reason: &str,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let prefix = queue_prefix(conversation);
    db.expire_actor_states(&prefix, now_unix_timestamp())?;
    let key = queue_key(conversation, operation);
    if db.load_actor_state::<PendingSend>(&key)?.is_some() {
        return Ok(());
    }
    let stored = db.actor_state_keys(&prefix)?.len();
    if admit_pending(stored).is_err() {
        return Err(rate_limited("the pending send queue is full"));
    }
    db.persist_actor_state(
        &key,
        &PendingSend {
            operation: operation.to_owned(),
            reason: reason.to_owned(),
            expires_at: later(now_u64(), STRANGER_TTL),
        },
    )?;
    Ok(())
}

fn pending_reason(client: &RamfluxClient, conversation: &str) -> Result<Option<String>, SdkError> {
    let db = client.account_db()?;
    let prefix = queue_prefix(conversation);
    for key in db.actor_state_keys(&prefix)? {
        if let Some(row) = db.load_actor_state::<PendingSend>(&key)? {
            return Ok(Some(row.reason));
        }
    }
    Ok(None)
}

/// A joined Welcome ends every hold that only waited for it. Holds raised by operations that
/// never complete a send (for example the contact-control prepare that lost the establish
/// race) have no other owner, so without this they keep the conversation `pending` forever.
fn release_awaiting_welcome(client: &RamfluxClient, conversation: &str) -> Result<(), SdkError> {
    let db = client.account_db()?;
    for key in db.actor_state_keys(&queue_prefix(conversation))? {
        if db
            .load_actor_state::<PendingSend>(&key)?
            .is_some_and(|row| row.reason == "awaiting_welcome")
        {
            db.remove_actor_state(&key)?;
        }
    }
    Ok(())
}

pub(super) fn complete_pending_send(
    client: &RamfluxClient,
    conversation: &str,
    operation: &str,
) -> Result<(), SdkError> {
    client.account_db()?.remove_actor_state(&queue_key(conversation, operation))?;
    Ok(())
}

#[derive(Clone, Copy)]
enum ScopeActivity {
    Send,
    Maintenance,
}

fn remember_scope(client: &RamfluxClient, scope: &Scope, now: u64) -> Result<(), SdkError> {
    remember_scope_joined(client, scope, now, None)
}

/// Maintenance must register a missing scope without making an idle scope look used.
fn remember_scope_activity(
    client: &RamfluxClient,
    scope: &Scope,
    activity: ScopeActivity,
) -> Result<(), SdkError> {
    if matches!(activity, ScopeActivity::Maintenance)
        && client
            .account_db()?
            .load_actor_state::<ScopeRow>(&format!(
                "{SCOPE_PREFIX}{}",
                hex(&scope.conversation_id)
            ))?
            .is_some()
    {
        return Ok(());
    }
    remember_scope(client, scope, now_u64())
}

/// Persist the scope row. An existing unconsented marker survives; `before_consent` is the group
/// a stranger's Welcome just installed, which marks (or extends the marker of) the scope.
fn remember_scope_joined(
    client: &RamfluxClient,
    scope: &Scope,
    now: u64,
    before_consent: Option<&[u8]>,
) -> Result<(), SdkError> {
    let kind = match scope.kind {
        order::DmGroupKind::Dm => "dm",
        order::DmGroupKind::SelfGroup => "self",
    };
    let key = format!("{SCOPE_PREFIX}{}", hex(&scope.conversation_id));
    let db = client.account_db()?;
    let mut unconsented = db.load_actor_state::<ScopeRow>(&key)?.and_then(|row| row.unconsented);
    if let Some(group_id) = before_consent {
        unconsented = Some(quiet::Unconsented::joined(unconsented, now, group_id));
    }
    db.persist_actor_state(
        &key,
        &ScopeRow {
            kind: kind.to_owned(),
            anchors: scope.anchors.clone(),
            last_used: now,
            expires_at: far(),
            unconsented,
        },
    )?;
    Ok(())
}

/// The scope of a stored row, with the orderer node of a DM resolved from the contact record.
fn scope_of_row(client: &RamfluxClient, row: &ScopeRow) -> Option<Scope> {
    if row.kind.as_str() == "self" {
        row.anchors.first().filter(|anchor| !anchor.is_empty()).map(|anchor| Scope::own(anchor))
    } else {
        let own = row.anchors.first().filter(|anchor| !anchor.is_empty())?;
        let peer = row.anchors.get(1).filter(|anchor| !anchor.is_empty())?;
        match Scope::dm_homed(client, own, peer) {
            Ok(scope) => Some(scope),
            Err(error) => {
                tracing::warn!(%error, "MLS scope skipped: its orderer node is unreadable");
                None
            }
        }
    }
}

/// Persist an outbox-visible event. Recovery and a new device use `devices-changed` only.
pub(crate) fn store_event(
    client: &RamfluxClient,
    kind: &str,
    id: &str,
    body: Value,
) -> Result<(), SdkError> {
    let key = format!("{EVENT_PREFIX}{kind}/{id}");
    client
        .account_db()?
        .persist_actor_state(&key, &EventRow { body, expires_at: later(now_u64(), 7 * 86_400) })?;
    Ok(())
}

pub(crate) fn event_kind(state_kind: &str) -> Option<(&'static str, &str)> {
    if let Some(id) = state_kind.strip_prefix("mls-event/identity-changed/") {
        Some(("contact.identity_changed", id))
    } else if let Some(id) = state_kind.strip_prefix("mls-event/welcome-state/") {
        Some(("conversation.welcome_state", id))
    } else {
        state_kind
            .strip_prefix("mls-event/devices-changed/")
            .map(|id| ("conversation.devices_changed", id))
    }
}

pub(crate) fn load_event(
    client: &RamfluxClient,
    state_kind: &str,
) -> Result<Option<Value>, SdkError> {
    let Some(row) = client.account_db()?.load_actor_state::<EventRow>(state_kind)? else {
        return Ok(None);
    };
    Ok(Some(row.body))
}

fn store_fork(client: &RamfluxClient, scope: &Scope, now: u64) -> Result<(), SdkError> {
    client.account_db()?.persist_actor_state(
        &format!("{FORK_PREFIX}{}", hex(&scope.conversation_id)),
        &ForkMark { at: now, expires_at: far() },
    )?;
    Ok(())
}

fn fork_at(client: &RamfluxClient, scope: &Scope) -> Result<Option<u64>, SdkError> {
    Ok(client
        .account_db()?
        .load_actor_state::<ForkMark>(&format!("{FORK_PREFIX}{}", hex(&scope.conversation_id)))?
        .map(|mark| mark.at))
}

/// Accept does not send. The pin sync is one self-group application message, or it waits for the tick.
pub(crate) fn accept_trust(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account = local_bus_account_mut(state, account_id)?;
    let contact = request
        .body
        .get("contact")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| SdkError::LocalBus("contact required".into()))?;
    let pending = request
        .body
        .get("pending_anchor")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| SdkError::LocalBus("pending_anchor required".into()))?;
    let pin = trust_pins::accept_change(&account.client, contact, pending, now_u64())?;
    let bytes = trust_pins::pin_sync_json(&pin, contact, pending)?;
    queue_pin_sync(&account.client, &pin.previous_anchor, bytes)?;
    Ok(local_bus_ok(json!({ "accepted": true, "contact": pin.previous_anchor })))
}

fn queue_pin_sync(client: &RamfluxClient, anchor: &str, bytes: Vec<u8>) -> Result<(), SdkError> {
    client.account_db()?.persist_actor_state(
        PIN_SYNC_KEY,
        &PinSync { bytes, anchor: anchor.to_owned(), expires_at: far() },
    )?;
    Ok(())
}

/// Schedule missing custody devices on an existing member, preserving their first-seen time.
pub(crate) fn schedule_observed_devices(
    client: &RamfluxClient,
    authority: &ramflux_crypto::custody::VerifiedRecord,
    pairing_approver: bool,
) -> Result<(), SdkError> {
    let mut rows = Vec::new();
    for row in scopes(client)? {
        // A scope joined before consent takes no device Add (it stays quiet).
        if !quiet::is_quiet(client, &row)? {
            rows.push(row);
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    let own = client.owned_device_identity()?;
    let body = &authority.envelope().body;
    let Some(roster) = client.custody_message_roster(&body.account_anchor, &body.principal_id)?
    else {
        return Ok(());
    };
    let role = if body.account_anchor != own.root_commitment() {
        "peer"
    } else if pairing_approver
        || body.master_certificate.body.primary_device_ref.device_id == own.device_id()
    {
        "approver"
    } else {
        "sibling"
    };
    let db = client.account_db()?;
    for device_id in roster.devices {
        if body.account_anchor == own.root_commitment() && device_id == own.device_id() {
            continue;
        }
        let target = client.device_identity_for_root(&body.account_anchor, &device_id)?;
        let key = format!("{DEVICE_ADD_PREFIX}{}", target.storage_key());
        let previous = db.load_actor_state::<DeviceAdd>(&key)?;
        if previous.as_ref().is_some_and(|row| role != "approver" || row.role == role) {
            continue;
        }
        let mut missing = false;
        for scope in rows
            .iter()
            .filter_map(|row| scope_of_row(client, row))
            .filter(|scope| scope.anchors.contains(&body.account_anchor))
        {
            let peers: Vec<&str> = scope.anchors.iter().map(String::as_str).collect();
            let runtime = crate::mls::MlsRuntime::open_for(client, &peers)?;
            let Some(state) = ConvStore::new(runtime.mls().kv()).get(&scope.conversation_id)?
            else {
                continue;
            };
            let status = match runtime.mls().status(&state.group_id) {
                Ok(status) => status,
                // Public authority can be refreshed while an admitted scope is recovering.
                // ReEstablish supplies its complete roster; an Add needs a live local group.
                Err(ramflux_mls::MlsError::NotFound(_)) => continue,
                Err(error) => return Err(error.into()),
            };
            missing |= !status.members.iter().any(|member| {
                member.root_commitment.as_deref() == Some(body.account_anchor.as_str())
                    && member.device_id.as_deref() == Some(device_id.as_str())
            });
        }
        if !missing {
            continue;
        }
        let row = if let Some(mut row) = previous {
            row.role = role.into();
            row
        } else {
            let jitter = ramflux_crypto::random_32()?
                .into_iter()
                .take(8)
                .fold(0_u64, |n, byte| (n << 8) | u64::from(byte));
            DeviceAdd {
                device_id,
                anchor: body.account_anchor.clone(),
                role: role.into(),
                jitter,
                missing_since: now_u64(),
                expires_at: far(),
            }
        };
        db.persist_actor_state(&key, &row)?;
    }
    Ok(())
}

fn marker_path(root: &Path, account_id: &str) -> Option<PathBuf> {
    if account_id.is_empty()
        || account_id.contains(['/', '\\'])
        || account_id == "."
        || account_id == ".."
    {
        return None;
    }
    Some(root.join(RECOVERY_DIR).join(account_id))
}

/// Recovery cannot emit from the supervisor. The next unlock tick consumes this marker.
pub(crate) fn mark_recovery_marker(root: &Path, account_id: &str) -> Result<(), SdkError> {
    let Some(path) = marker_path(root, account_id) else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, b"1")?;
    Ok(())
}

fn take_recovery_marker(root: &Path, account_id: &str) -> bool {
    let Some(path) = marker_path(root, account_id) else {
        return false;
    };
    std::fs::remove_file(path).is_ok()
}

/// Note a stranger Welcome seen before routed decode; consent gates its installation.
fn note_stranger_welcome_client(
    client: &RamfluxClient,
    welcome: &[u8],
    from_own: bool,
    peers: &[String],
) -> Result<(), SdkError> {
    if welcome.len() < 4 || welcome.len() > 1024 * 1024 {
        return Ok(());
    }
    match join_welcome(client, welcome, from_own, peers) {
        Ok(()) => {
            tracing::debug!("MLS Welcome joined");
            return Ok(());
        }
        Err(SdkError::NetworkingPending) => {
            tracing::debug!("MLS Welcome retained pending contact consent");
        }
        Err(error) => return Err(error),
    }
    let db = client.account_db()?;
    db.expire_actor_states(STRANGER_PREFIX, now_unix_timestamp())?;
    let key = format!(
        "{STRANGER_PREFIX}{}",
        ramflux_crypto::blake3_256_base64url("ramflux.mls.stranger-welcome.v1", welcome)
    );
    if db.load_actor_state::<StrangerWelcome>(&key)?.is_some() {
        return Ok(());
    }
    let stored = db.actor_state_keys(STRANGER_PREFIX)?.len();
    if admit_stranger(stored).is_err() {
        return note_stranger_overflow(client, stored);
    }
    db.persist_actor_state(
        &key,
        &StrangerWelcome {
            from_own,
            peers: peers.to_vec(),
            welcome_b64: ramflux_protocol::encode_base64url(welcome),
            expires_at: later(now_u64(), STRANGER_TTL),
        },
    )?;
    if !from_own && let Some(peer) = peer_of(&client.own_account_anchor()?, peers) {
        emit_welcome_state(client, AWAITING_PRIMARY_CONSENT, peer, stored.saturating_add(1))?;
    }
    Ok(())
}

fn join_welcome(
    client: &RamfluxClient,
    welcome: &[u8],
    from_own: bool,
    peers: &[String],
) -> Result<(), SdkError> {
    client.account_db()?.write_transaction(|| {
        let own = client.own_account_anchor()?;
        let peer = peers.iter().find(|root| **root != own);
        let expected = match peer {
            Some(peer) => ramflux_mls::ExpectedPrincipals::dm(&own, peer)?,
            None => ramflux_mls::ExpectedPrincipals::own(&own),
        };
        let roots: Vec<&str> = peers.iter().map(String::as_str).collect();
        let runtime = crate::mls::MlsRuntime::open_for(client, &roots)?;
        let joined = runtime
            .mls()
            .join_expecting(welcome, &expected)?
            .commit_plain()
            .map_err(ramflux_mls::MlsError::from)?;
        let roots: std::collections::BTreeSet<_> =
            joined.members.iter().filter_map(|member| member.root_commitment.as_deref()).collect();
        if !roots.contains(own.as_str()) {
            return Err(not_member("welcome"));
        }
        let mut before_consent = false;
        let scope = match joined.kind {
            ramflux_mls::GroupKind::Own if roots.len() == 1 => Scope::own(&own),
            ramflux_mls::GroupKind::Dm if roots.len() == 2 => {
                let peer =
                    roots.iter().find(|root| **root != own).ok_or(SdkError::IdentityRootMissing)?;
                if !from_own
                    && !client.friend_link_peer_is_accepted(peer)?
                    && client.contact_request_policy()?.as_str() != "auto_accept"
                    && !client.open_direct_allowed(
                        peer,
                        &String::from_utf8(Scope::dm(&own, peer)?.conversation_id)
                            .map_err(|_| SdkError::IdentityRootMissing)?,
                    )?
                {
                    if !client.admit_stranger_welcome(peer)? {
                        return Err(SdkError::NetworkingPending);
                    }
                    // Joined before consent: the scope stays quiet until the link is accepted.
                    before_consent = true;
                }
                Scope::dm(&own, peer)?
            }
            _ => return Err(SdkError::InboundRejected("invalid DM Welcome root set".into())),
        };
        client.account_db()?.persist_actor_state(
            &format!("mls-admission/{}", hex(&joined.group_id)),
            &joined.epoch,
        )?;
        // Joining never selects the current group. A status pass will select the orderer's group.
        remember_scope_joined(
            client,
            &scope,
            now_u64(),
            before_consent.then_some(&joined.group_id),
        )?;
        if scope.kind == order::DmGroupKind::SelfGroup {
            client.release_generated_history_backoff()?;
        }
        if let Ok(conversation) = String::from_utf8(scope.conversation_id.clone()) {
            release_awaiting_welcome(client, &conversation)?;
        }
        Ok(())
    })
}

pub(crate) struct PreparedWelcome {
    pub bytes: Vec<u8>,
    pub from_own: bool,
    pub peers: Vec<String>,
}

/// Discover at most two DM/self authorities through the MLS verifier's typed refresh request.
/// Dropping a staged join consumes no `KeyPackage` or group state.
async fn welcome_peers(
    client: &RamfluxClient,
    engine: &impl crate::gateway::access::GatewaySessionAccess,
    bytes: &[u8],
    sender: &str,
) -> Result<Vec<String>, SdkError> {
    let mut peers = vec![sender.to_owned()];
    let mut refreshed = std::collections::BTreeSet::new();
    for _ in 0..=2 {
        let roots: Vec<&str> = peers.iter().map(String::as_str).collect();
        let runtime = crate::mls::MlsRuntime::open_for(client, &roots)?;
        let missing = match runtime.mls().join(bytes) {
            Ok(staged) => {
                // Authority discovery is not membership discovery: a cached peer needs no
                // refresh, but still belongs to the verified Welcome's conversation binding.
                let joined = staged.output();
                let roots = joined
                    .members
                    .iter()
                    .filter_map(|member| member.root_commitment.clone())
                    .collect::<std::collections::BTreeSet<_>>();
                let own = client.own_account_anchor()?;
                let expected_count = match joined.kind {
                    ramflux_mls::GroupKind::Own => 1,
                    ramflux_mls::GroupKind::Dm => 2,
                    ramflux_mls::GroupKind::Group => return Err(not_member("welcome")),
                };
                if roots.len() != expected_count || !roots.contains(&own) || !roots.contains(sender)
                {
                    return Err(not_member("welcome"));
                }
                return Ok(roots.into_iter().collect());
            }
            Err(ramflux_mls::MlsError::AuthorityNeeded(root)) => root,
            Err(ramflux_mls::MlsError::WelcomeNotForDevice) => {
                return Err(SdkError::InboundRejected(
                    "MLS Welcome is not addressed to this device".into(),
                ));
            }
            Err(error) => return Err(error.into()),
        };
        if !refreshed.insert(missing.clone()) || refreshed.len() > 2 {
            return Err(SdkError::NetworkingPending);
        }
        client
            .cache_verified_device_manifest(engine.config(), &missing, "mls-welcome-peer")
            .await?;
        if !peers.contains(&missing) {
            peers.push(missing);
        }
    }
    Err(SdkError::NetworkingPending)
}

/// Fetch public sender evidence without joining or consuming Welcome secrets.
pub(crate) async fn prepare_welcome(
    client: &RamfluxClient,
    engine: &impl crate::gateway::access::GatewaySessionAccess,
    entry: &GatewayInboxEntry,
) -> Result<Option<PreparedWelcome>, SdkError> {
    let Some(bytes) = stranger_welcome_bytes(&entry.envelope.encrypted_payload) else {
        return Ok(None);
    };
    let note = |error: &SdkError| {
        tracing::debug!(inbox_seq = entry.inbox_seq, %error, "MLS Welcome preparation deferred or refused");
    };
    let reference = client.inbound_device_reference(entry)?;
    let (root, _) = ramflux_protocol::parse_qualified_device_id(&reference)?
        .ok_or(SdkError::IdentityRootMissing)?;
    client
        .cache_inbound_sender_manifest(engine.config(), &entry.envelope, &root, "mls-welcome")
        .await
        .inspect_err(note)?;
    client
        .authenticated_envelope_sender(
            crate::client::identity_authority::HeadUse::NewAuthorization,
            entry,
        )
        .inspect_err(note)?;
    crate::reach_grants::refresh_before_receive(client, engine.config(), &root).await?;
    verify_welcome_report(&entry.envelope).inspect_err(note)?;
    let peers = welcome_peers(client, engine, &bytes, &root).await.inspect_err(note)?;
    Ok(Some(PreparedWelcome { bytes, from_own: root == client.own_account_anchor()?, peers }))
}

/// Join or hold the authenticated Welcome inside the receive owner's transaction.
pub(crate) fn commit_welcome(
    client: &RamfluxClient,
    bytes: &[u8],
    from_own: bool,
    peers: &[String],
) -> Result<(), SdkError> {
    note_stranger_welcome_client(client, bytes, from_own, peers)
}

pub(crate) async fn reconcile_welcomes(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
) -> Result<(), SdkError> {
    for scope in scopes(client)?.iter().filter_map(|row| scope_of_row(client, row)) {
        // One scope's refusal (rate limit, orderer error, storage) never stops the others.
        if let Err(error) = reconcile_scope(client, engine, &scope).await {
            if order::is_not_yet_available(&error) {
                tracing::debug!(
                    "MLS Welcome reconcile skipped one scope: orderer not yet available"
                );
            } else {
                tracing::warn!(%error, "MLS Welcome reconcile skipped one scope");
            }
        }
    }
    Ok(())
}

async fn reconcile_scope(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    scope: &Scope,
) -> Result<(), SdkError> {
    let peers: Vec<&str> = scope.anchors.iter().map(String::as_str).collect();
    let runtime = crate::mls::MlsRuntime::open_for(client, &peers)?;
    let store = ConvStore::new(runtime.mls().kv());
    let _ = order::reconcile(engine, runtime.mls(), &store, scope, now_u64()).await?;
    Ok(())
}

/// Standalone receive uses the same Welcome preparation and transactional join as live W1.
pub(crate) async fn receive_welcome(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    entry: &GatewayInboxEntry,
) -> Result<bool, SdkError> {
    let Some(prepared) = prepare_welcome(client, engine, entry).await? else { return Ok(false) };
    client.account_db()?.write_transaction(|| {
        commit_welcome(client, &prepared.bytes, prepared.from_own, &prepared.peers)
    })?;
    note_error(reconcile_welcomes(client, engine).await, "MLS Welcome reconciliation deferred");
    Ok(true)
}

/// Join one stored stranger Welcome. Missing rows are `no_pending_change`.
pub(crate) fn accept_stranger_welcome(
    client: &RamfluxClient,
    key_suffix: &str,
) -> Result<(), SdkError> {
    let key = format!("{STRANGER_PREFIX}{key_suffix}");
    let Some(row) = client.account_db()?.load_actor_state::<StrangerWelcome>(&key)? else {
        return Err(refused("no_pending_change", "no stranger welcome is stored", &json!({})));
    };
    let welcome = ramflux_protocol::decode_base64url(&row.welcome_b64)
        .map_err(|_| SdkError::LocalBus("stored welcome is not base64url".into()))?;
    join_welcome(client, &welcome, row.from_own, &row.peers)?;
    client.account_db()?.remove_actor_state(&key)?;
    if !row.from_own
        && let Some(peer) = peer_of(&client.own_account_anchor()?, &row.peers)
    {
        emit_welcome_state(client, "joined", peer, parked_rows(client)?.len())?;
    }
    Ok(())
}

fn welcome_ciphertext(payload: &str) -> Option<Vec<u8>> {
    let raw = ramflux_protocol::decode_base64url(payload).ok()?;
    let compact = ramflux_protocol::message::outer::decode_compact_cryptobox(&raw).ok()?;
    let frame = ramflux_crypto::parse_report_plaintext(compact.ciphertext).ok()?;
    let bytes = frame.inner();
    if bytes.get(..4) == Some(&[0, 1, 0, 3]) { Some(bytes.to_vec()) } else { None }
}

fn verify_welcome_report(envelope: &ramflux_protocol::Envelope) -> Result<(), SdkError> {
    let raw = ramflux_protocol::decode_base64url(&envelope.encrypted_payload)
        .map_err(|_| SdkError::InboundRejected("invalid MLS Welcome payload encoding".into()))?;
    let compact = ramflux_protocol::message::outer::decode_compact_cryptobox(&raw)
        .map_err(|error| SdkError::InboundRejected(error.to_string()))?;
    let frame = ramflux_crypto::parse_report_plaintext(compact.ciphertext)?;
    let commitment = ramflux_protocol::message::outer::require_live_report_commitment(envelope)
        .map_err(|error| SdkError::InboundRejected(error.to_string()))?;
    let a0 = ramflux_protocol::message::outer::encode_candidate_report_a0(
        &ramflux_protocol::message::outer::candidate_report_a0_from_envelope(envelope)?,
    )?;
    ramflux_crypto::verify_report_opening(frame.opening(), frame.inner(), &a0, &commitment)?;
    Ok(())
}

/// Peek a compact cryptobox. A Welcome is consumed here and never reaches routed decode.
pub(crate) fn stranger_welcome_bytes(payload: &str) -> Option<Vec<u8>> {
    welcome_ciphertext(payload)
}

fn evict_forgotten(client: &RamfluxClient, forgotten: &[Vec<u8>]) -> Result<(), SdkError> {
    for id in forgotten {
        client.seal_cache.borrow_mut().evict_group(id);
        client.account_db()?.remove_actor_state(&format!("mls-admission/{}", hex(id)))?;
    }
    Ok(())
}

/// Only a recorded, authenticated Welcome proves that an epoch predates this leaf's admission.
pub(crate) fn require_admitted_epoch(
    client: &RamfluxClient,
    group_id: &[u8],
    epoch: u64,
) -> Result<(), SdkError> {
    if let Some(joined) =
        client.account_db()?.load_actor_state::<u64>(&format!("mls-admission/{}", hex(group_id)))?
        && epoch < joined
    {
        tracing::debug!(
            message_epoch = epoch,
            joined_epoch = joined,
            "pre-admission MLS application refused"
        );
        return Err(SdkError::InboundRejected(
            "MLS application predates this device's authenticated Welcome".into(),
        ));
    }
    Ok(())
}

fn welcome_envelope(
    client: &RamfluxClient,
    target_delivery_id: &str,
    pending: &WelcomeSend,
) -> Result<ramflux_protocol::Envelope, SdkError> {
    let branch = client
        .device_branch
        .as_ref()
        .ok_or_else(|| SdkError::GatewaySessionRejected("sealing config incomplete".into()))?;
    let nested = crate::dm::SdkDmEncryptedEnvelope {
        source_principal_commitment: Some(client.own_account_anchor()?),
        schema: "ramflux.sdk.dm_x3dh_envelope.v2".to_owned(),
        version: 2,
        x3dh: None,
        ciphertext: ramflux_crypto::DmCiphertext {
            session_id: String::new(),
            counter: 0,
            nonce: [0; 12],
            ciphertext: pending.frame.clone(),
            ratchet_public_key: None,
            previous_chain_length: 0,
            sender_device_id_hash: [0; 32],
            recipient_device_id_hash: [0; 32],
            device_epoch: 0,
            message_event_id: String::new(),
            canonical_header_bytes: Vec::new(),
            header_hash: String::new(),
            key_commitment: String::new(),
            franking_commitment: String::new(),
            commitment: String::new(),
            ciphertext_hash: String::new(),
        },
        collapse_tag: None,
        report_commitment: None,
    };
    let encrypted_payload =
        ramflux_protocol::message::outer::wire_encrypted_payload(&serde_json::to_vec(&nested)?)
            .map_err(|error| SdkError::InboundRejected(error.to_string()))?;
    let payload_hash = ramflux_crypto::blake3_256_base64url(
        ramflux_protocol::domain::ENVELOPE,
        encrypted_payload.as_bytes(),
    );
    let envelope_id = ramflux_crypto::blake3_256_base64url(
        "ramflux.mls.welcome.v1",
        &ramflux_protocol::canonical_json_bytes(&(target_delivery_id, &pending.frame))?,
    );
    let mut envelope = ramflux_protocol::Envelope {
        schema: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
        version: 2,
        domain: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
        ext: ramflux_protocol::Ext::default(),
        signed: crate::gateway::helpers::sdk_device_signed_fields(&branch.device_id, ""),
        envelope_id,
        source_principal_id: branch.principal_id.clone(),
        source_device_id: branch.device_id.clone(),
        target_delivery_id: target_delivery_id.to_owned(),
        routing_set_id: None,
        delivery_class: ramflux_protocol::DeliveryClass::Message,
        priority: ramflux_protocol::Priority::Normal,
        ttl: client.content_ttl()?,
        created_at: pending.created_at,
        encrypted_payload,
        payload_hash,
        delivery_mode: Some("durable".into()),
        collapse_tag: None,
        report_commitment: None,
    };
    crate::dm::apply_candidate_named_fields_with(&mut envelope, None, None);
    envelope
        .ext
        .ext
        .insert("source_root_commitment".into(), Value::String(client.own_account_anchor()?));
    let frame = ramflux_crypto::parse_report_plaintext(&pending.frame)?;
    let a0 = ramflux_protocol::message::outer::encode_candidate_report_a0(
        &ramflux_protocol::message::outer::candidate_report_a0_from_envelope(&envelope)?,
    )?;
    envelope.report_commitment = Some(ramflux_protocol::encode_base64url(
        ramflux_crypto::report_commitment(frame.opening(), frame.inner(), &a0)?,
    ));
    envelope.signed.signature =
        ramflux_crypto::sign_protocol_object_with_device_branch(branch, &envelope)?;
    Ok(envelope)
}

fn queue_welcome(client: &RamfluxClient, anchor: &str, welcome: &[u8]) -> Result<String, SdkError> {
    let key = format!(
        "{WELCOME_OUTBOX}{}",
        ramflux_protocol::hash_base64url(
            "ramflux.mls.welcome-fanout.v1",
            &ramflux_protocol::canonical_json_bytes(&(anchor, welcome))?
        )
    );
    let db = client.account_db()?;
    if db.actor_state_exists(&key)? {
        return Ok(key);
    }
    let opening = zeroize::Zeroizing::new(ramflux_crypto::random_32()?);
    db.persist_actor_state(
        &key,
        &WelcomeSend {
            anchor: anchor.into(),
            frame: ramflux_crypto::frame_report_plaintext(welcome, &opening)?.as_bytes().to_vec(),
            created_at: now_unix_timestamp(),
            expires_at: later(now_u64(), STRANGER_TTL),
        },
    )?;
    Ok(key)
}

async fn drain_welcomes(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.expire_actor_states(WELCOME_OUTBOX, now_unix_timestamp())?;
    for key in db.actor_state_key_page(WELCOME_OUTBOX, 16)? {
        if let Some(row) = db.load_actor_state::<WelcomeSend>(&key)? {
            match submit_welcome(client, engine, &row).await {
                Ok(()) => db.remove_actor_state(&key)?,
                Err(error)
                    if matches!(
                        &error,
                        SdkError::GatewaySessionRejected(code)
                            if matches!(code.as_str(), "recipient_blocked" | "reach_closed")
                    ) || matches!(
                        error.custody_refusal(),
                        Some(
                            ramflux_protocol::custody::CustodyRefusal::RecipientBlocked
                                | ramflux_protocol::custody::CustodyRefusal::ReachClosed
                        )
                    ) =>
                {
                    db.remove_actor_state(&key)?;
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// Graceful-stop flush over the session that is still live: first commits whose answer was
/// dropped are finished (their Welcome queued), then the durable Welcome outbox is sent.
/// It never waits for a connection: a session that is not live, or a failed submission,
/// leaves the markers and outbox rows for the restart recovery. The caller bounds the flush.
///
/// # Errors
/// Returns the storage or submission error; the unsent rows stay in the outbox.
pub(crate) async fn flush_welcomes_on_stop(
    account: &mut LocalBusAccountState,
) -> Result<(), SdkError> {
    if account.client.account_db()?.actor_state_key_page(WELCOME_OUTBOX, 1)?.is_empty()
        && !inflight::any(&account.client)?
    {
        return Ok(());
    }
    let mut engine = account.live_session_client()?;
    let result = async {
        inflight::resume(&account.client, &mut engine).await?;
        drain_welcomes(&account.client, &mut engine).await
    }
    .await;
    account.apply_session_metadata(engine);
    result
}

async fn fan_welcome(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    anchor: &str,
    welcome: &[u8],
) -> Result<(), SdkError> {
    if welcome.is_empty() {
        return Ok(());
    }
    let key = queue_welcome(client, anchor, welcome)?;
    let row = client
        .account_db()?
        .load_actor_state::<WelcomeSend>(&key)?
        .ok_or_else(|| SdkError::InboundRejected("queued MLS Welcome is absent".into()))?;
    submit_welcome(client, engine, &row).await?;
    client.account_db()?.remove_actor_state(&key)?;
    Ok(())
}

async fn submit_welcome(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    pending: &WelcomeSend,
) -> Result<(), SdkError> {
    let anchor = pending.anchor.as_str();
    let manifest =
        client.cache_verified_device_manifest(engine.config(), anchor, "mls_welcome").await?;
    let roster = client
        .custody_message_roster(anchor, &manifest.principal_id)?
        .ok_or(SdkError::NetworkingPending)?;
    let own = client.owned_device_identity()?;
    if anchor != own.root_commitment() && roster.devices.is_empty() {
        return Err(SdkError::NetworkingPending);
    }
    let now = crate::custody::network_now()?;
    tracing::debug!(
        directory_devices = manifest.devices.len(),
        message_devices = roster.devices.len(),
        "MLS Welcome recipient roster"
    );
    // An authority-only response proves the head but contains no prekey directory entries.
    // Welcome recipients need current message authorization, not another prekey lookup.
    let mut delivered = 0usize;
    for device in &roster.authority.envelope().body.devices {
        if !roster.devices.contains(&device.device_id) {
            continue;
        }
        if anchor == own.root_commitment() && device.device_id == own.device_id() {
            continue;
        }
        if !welcome_wait::message_device_live(
            &roster.authority,
            anchor,
            &device.device_id,
            device.device_epoch,
            now,
        ) {
            continue;
        }
        let target = ramflux_protocol::qualified_device_id(anchor, &device.device_id)?;
        let envelope = welcome_envelope(client, &target, pending)?;
        crate::bus::username_directory::open_messages::submit_or_queue(
            client,
            engine,
            envelope,
            anchor,
            pending.expires_at,
        )
        .await?;
        delivered = delivered.saturating_add(1);
    }
    if anchor != own.root_commitment() && delivered == 0 {
        return Err(SdkError::NetworkingPending);
    }
    Ok(())
}

fn open_kv(client: &RamfluxClient) -> Result<SqlMlsKv, SdkError> {
    Ok(SqlMlsKv::new(client.account_db()?.mls_kv()))
}

async fn fetch_packages(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    anchor: &str,
) -> Result<FetchOutcome, SdkError> {
    Box::pin(client.cache_verified_device_manifest(engine.config(), anchor, "mls-key-packages"))
        .await?;
    let now = crate::custody::network_now()?;
    let authority =
        client.current_custody_authority(anchor, now)?.ok_or(SdkError::NetworkingPending)?;
    let roster = client
        .custody_message_roster(anchor, &authority.envelope().body.principal_id)?
        .ok_or(SdkError::NetworkingPending)?;
    let outcome = if crate::client::recipient_home::foreign_target(client, anchor)?.is_some() {
        FetchOutcome::Fetched(
            fetch_foreign(client, anchor, std::time::Duration::from_secs(10)).await?,
        )
    } else {
        key_packages::fetch(engine, anchor).await?
    };
    let FetchOutcome::Fetched(packages) = outcome else { return Ok(outcome) };
    // A home can retain packages published before a device was revoked, after its branch lease
    // lapsed, or from a superseded device epoch. Selecting only validated live packages avoids
    // poisoning Add or SelfGroup establishment.
    let kind = if client.own_account_anchor()? == anchor {
        order::DmGroupKind::SelfGroup
    } else {
        order::DmGroupKind::Dm
    };
    let packages = welcome_wait::filter_live_packages(
        client, anchor, kind, &authority, &roster, packages, now,
    )?;
    Ok(FetchOutcome::Fetched(packages))
}

async fn fetch_foreign(
    client: &RamfluxClient,
    anchor: &str,
    timeout: std::time::Duration,
) -> Result<Vec<FetchedKeyPackage>, SdkError> {
    let key = format!("mls-foreign-kp/{anchor}");
    if let Some(row) = client.account_db()?.load_actor_state::<ForeignKp>(&key)? {
        // A prefetched one-time package belongs to one establishment attempt only.
        client.account_db()?.remove_actor_state(&key)?;
        return Ok(row.packages);
    }
    let base = crate::client::recipient_home::required_public_base(client, anchor, None).await?;
    // The foreign home's public listener serves this as GET `/v1/key-packages/{anchor}`
    // (docs/federation_http.md); the router's internal `/mvp1/key-package/fetch` is not public.
    let response: key_packages::KeyPackageFetchResponse =
        crate::prekey::http_async::get(&base, &format!("/v1/key-packages/{anchor}"), timeout)
            .await?;
    let packages = key_packages::check_fetched(response);
    client
        .account_db()?
        .persist_actor_state(&key, &ForeignKp { packages: packages.clone(), expires_at: far() })?;
    Ok(packages)
}

/// Cache a foreign home's `KeyPackages`. A local peer, or a DM group that already exists, is a no-op.
pub(crate) async fn cache_foreign_key_packages(
    client: &RamfluxClient,
    anchor: &str,
    timeout: std::time::Duration,
) -> Result<(), SdkError> {
    if crate::client::recipient_home::foreign_target(client, anchor)?.is_none() {
        return Ok(());
    }
    let own = client.own_account_anchor()?;
    let scope = Scope::dm(&own, anchor)?;
    let kv = open_kv(client)?;
    if ConvStore::new(&kv).get(&scope.conversation_id)?.is_some() {
        return Ok(());
    }
    if !client.account_db()?.actor_state_exists(&format!("mls-foreign-kp/{anchor}"))? {
        fetch_foreign(client, anchor, timeout).await?;
    }
    Ok(())
}

struct HeldOrReady {
    prepared: PreparedSend,
    welcome: Option<Vec<u8>>,
    forgotten: Vec<Vec<u8>>,
}

struct EstablishSend<'a> {
    scope: &'a Scope,
    anchor: &'a str,
    conversation: &'a str,
    operation: &'a str,
    kind: EstablishKind,
}

async fn establish_dm(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    request: EstablishSend<'_>,
) -> Result<HeldOrReady, SdkError> {
    let EstablishSend { scope, anchor, conversation, operation, kind } = request;
    if kind == EstablishKind::ReEstablish {
        // A previous group may already have consumed the cached peer packages.
        for root in &scope.anchors {
            let key = format!("mls-foreign-kp/{root}");
            let db = client.account_db()?;
            tracing::debug!(
                cache_present = db.actor_state_exists(&key)?,
                "MLS scope replacement refreshes key packages"
            );
            db.remove_actor_state(&key)?;
        }
    }
    let now = now_u64();
    let mut packages = match fetch_packages(client, engine, anchor)
        .await
        .inspect_err(|error| tracing::debug!(%error, "MLS peer package acquisition deferred"))?
    {
        FetchOutcome::NotYetAvailable => {
            tracing::debug!("MLS peer packages not yet available");
            enqueue(client, conversation, operation, "orderer_unreachable")?;
            return Ok(HeldOrReady {
                prepared: PreparedSend::Held { reason: "orderer_unreachable" },
                welcome: None,
                forgotten: Vec::new(),
            });
        }
        FetchOutcome::Fetched(packages)
            if packages.is_empty() && scope.kind != order::DmGroupKind::SelfGroup =>
        {
            return Err(SdkError::Mls {
                code: "policy_rejected",
                detail: "a group needs at least one device to add".to_owned(),
            });
        }
        FetchOutcome::Fetched(packages) => packages,
    };
    let own = client.owned_device_identity()?;
    if anchor == own.root_commitment() {
        packages.retain(|package| package.device_id != own.device_id());
    } else {
        let FetchOutcome::Fetched(mut siblings) =
            fetch_packages(client, engine, own.root_commitment()).await.inspect_err(
                |error| tracing::debug!(%error, "MLS own package acquisition deferred"),
            )?
        else {
            return Err(SdkError::NetworkingPending);
        };
        siblings.retain(|package| package.device_id != own.device_id());
        packages.extend(siblings);
    }
    tracing::debug!(package_count = packages.len(), "MLS establishment packages selected");
    let outcome = {
        let kv = open_kv(client)?;
        let peers: Vec<&str> = scope.anchors.iter().map(String::as_str).collect();
        let runtime = crate::mls::MlsRuntime::open_for(client, &peers)?;
        let store = ConvStore::new(&kv);
        inflight::mark(client, scope, anchor, conversation, operation, kind)?;
        order::establish(
            engine,
            runtime.mls(),
            &store,
            order::Establish { scope, key_packages: &packages, kind },
            now,
        )
        .await
        .inspect_err(|error| tracing::debug!(%error, "MLS ordered establishment deferred"))?
    };
    inflight::clear(client, scope)?;
    establish_result(client, scope, conversation, operation, kind, outcome)
}

fn establish_result(
    client: &RamfluxClient,
    scope: &Scope,
    conversation: &str,
    operation: &str,
    kind: EstablishKind,
    outcome: EstablishOutcome,
) -> Result<HeldOrReady, SdkError> {
    let now = now_u64();
    let prepared = match outcome {
        EstablishOutcome::Established { welcome, forgotten, .. } => {
            remember_scope(client, scope, now)?;
            if scope.kind == order::DmGroupKind::SelfGroup
                && let Ok(own) = client.own_account_anchor()
                && let Ok(Some(authority)) = client.current_custody_authority(&own, now)
            {
                // A newly enrolled device may create the self-group before siblings publish
                // KeyPackages; queue missing own devices at once rather than waiting on refresh.
                schedule_observed_devices(client, &authority, false)?;
            }
            for root in &scope.anchors {
                client.account_db()?.remove_actor_state(&format!("mls-foreign-kp/{root}"))?;
            }
            if !welcome.is_empty() {
                for target in &scope.anchors {
                    queue_welcome(client, target, &welcome)?;
                }
            }
            HeldOrReady { prepared: PreparedSend::Ready, welcome: Some(welcome), forgotten }
        }
        EstablishOutcome::LostRace(
            ReconcileOutcome::InSync { .. } | ReconcileOutcome::Switched { .. },
        ) => {
            remember_scope(client, scope, now)?;
            HeldOrReady { prepared: PreparedSend::Ready, welcome: None, forgotten: Vec::new() }
        }
        EstablishOutcome::LostRace(ReconcileOutcome::WaitingForWelcome { group_id }) => {
            welcome_wait::hold(client, scope, Some(&group_id), None)?;
            enqueue(client, conversation, operation, "awaiting_welcome")?;
            HeldOrReady {
                prepared: PreparedSend::Held { reason: "awaiting_welcome" },
                welcome: None,
                forgotten: Vec::new(),
            }
        }
        EstablishOutcome::NotYetAvailable
        | EstablishOutcome::LostRace(ReconcileOutcome::NotYetAvailable) => {
            enqueue(client, conversation, operation, "orderer_unreachable")?;
            HeldOrReady {
                prepared: PreparedSend::Held { reason: "orderer_unreachable" },
                welcome: None,
                forgotten: Vec::new(),
            }
        }
        EstablishOutcome::RateLimited { retry_after } if kind == EstablishKind::ReEstablish => {
            welcome_wait::hold_reestablish_rate_limited(client, scope, retry_after)?;
            return Err(crate::bindings::AdapterError::new(
                crate::bindings::GeneratedErrorCode::RateLimited,
                format!("scope recovery is rate limited; retry after {retry_after}s"),
            )
            .into());
        }
        EstablishOutcome::RateLimited { .. }
        | EstablishOutcome::LostRace(ReconcileOutcome::UnknownScope) => {
            enqueue(client, conversation, operation, "creating")?;
            HeldOrReady {
                prepared: PreparedSend::Held { reason: "creating" },
                welcome: None,
                forgotten: Vec::new(),
            }
        }
    };
    Ok(prepared)
}

/// The common pre-seal lifecycle for every foreground and prepared DM sender.
pub(crate) async fn ensure_dm(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    anchor: &str,
    operation: &str,
) -> Result<(), SdkError> {
    ensure_dm_scope(client, engine, anchor, operation, ScopeActivity::Send).await
}

async fn ensure_dm_scope(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    anchor: &str,
    operation: &str,
    activity: ScopeActivity,
) -> Result<(), SdkError> {
    drain_welcomes(client, engine).await?;
    let own = client.own_account_anchor()?;
    let scope =
        if anchor == own { Scope::own(&own) } else { Scope::dm_homed(client, &own, anchor)? };
    let conversation = if anchor == own {
        format!("self:{}", ramflux_protocol::encode_base64url(&scope.conversation_id))
    } else {
        String::from_utf8(scope.conversation_id.clone())
            .map_err(|_| SdkError::InboundRejected("invalid MLS conversation scope".into()))?
    };
    if anchor != own {
        gate_anchor(client, anchor, operation)?;
    }
    let kv = open_kv(client)?;
    if let Some(state) = ConvStore::new(&kv).get(&scope.conversation_id)? {
        if state.removed {
            return Err(not_member(&conversation));
        }
        if local_scope_lost(client, &scope)? {
            return reestablish_known_scope(client, engine, &scope).await;
        }
        remember_scope_activity(client, &scope, activity)?;
        Box::pin(membership::remove_known_revoked(client, engine, &scope)).await?;
        client.rotate_revoked_contact_channel(engine, &scope).await?;
        return Ok(());
    }
    // A Welcome can already be installed while the orderer's scope has not been reconciled.
    let runtime = crate::mls::MlsRuntime::open_for(client, &[anchor])?;
    if let Some(error) = welcome_wait::held(client, runtime.mls(), &scope)? {
        return Err(error);
    }
    let reconciled =
        order::reconcile(engine, runtime.mls(), &ConvStore::new(&kv), &scope, now_u64()).await;
    if let Err(error) = &reconciled
        && let Some(secs) = order::status_retry_after(error)
    {
        welcome_wait::hold(client, &scope, None, Some(secs))?;
    }
    match reconciled? {
        ReconcileOutcome::InSync { .. } | ReconcileOutcome::Switched { .. } => {
            remember_scope_activity(client, &scope, activity)?;
            client.rotate_revoked_contact_channel(engine, &scope).await?;
            return Ok(());
        }
        ReconcileOutcome::WaitingForWelcome { group_id }
            if quiet::replaceable(client, &scope, anchor, &group_id)?
                || welcome_wait::self_group_replaceable(client, &scope, &group_id)? =>
        {
            let send = EstablishSend {
                scope: &scope,
                anchor,
                conversation: &conversation,
                operation,
                kind: EstablishKind::ReEstablish,
            };
            return recovery::replace_forgotten(client, engine, send).await;
        }
        ReconcileOutcome::WaitingForWelcome { group_id } => {
            welcome_wait::hold(client, &scope, Some(&group_id), None)?;
            return Err(SdkError::NetworkingPending);
        }
        ReconcileOutcome::NotYetAvailable => return Err(SdkError::NetworkingPending),
        ReconcileOutcome::UnknownScope => {}
    }
    let held = establish_dm(
        client,
        engine,
        EstablishSend {
            scope: &scope,
            anchor,
            conversation: &conversation,
            operation,
            kind: EstablishKind::Create,
        },
    )
    .await?;
    evict_forgotten(client, &held.forgotten)?;
    if held.welcome.is_some() {
        drain_welcomes(client, engine).await?;
    }
    match held.prepared {
        PreparedSend::Ready => client.rotate_revoked_contact_channel(engine, &scope).await,
        PreparedSend::Held { .. } => Err(SdkError::NetworkingPending),
    }
}

/// Identity-gate a DM send and establish the group before the message is sealed.
pub(crate) async fn prepare_dm(
    account: &mut LocalBusAccountState,
    conversation: &str,
    thread: &Value,
    principal: &str,
    operation: &str,
) -> Result<PreparedSend, SdkError> {
    let Some(anchor) = direct_peer_anchor(&account.client, thread, principal)? else {
        return Ok(PreparedSend::Ready);
    };
    gate_anchor(&account.client, &anchor, operation)?;
    let own = account.client.own_account_anchor()?;
    let scope = Scope::dm_homed(&account.client, &own, &anchor)?;
    let removed = {
        let kv = open_kv(&account.client)?;
        ConvStore::new(&kv).get(&scope.conversation_id)?.is_some_and(|state| state.removed)
    };
    if removed {
        return Err(not_member(conversation));
    }
    let exists = {
        let kv = open_kv(&account.client)?;
        ConvStore::new(&kv).get(&scope.conversation_id)?.is_some()
    };
    if exists && !local_scope_lost(&account.client, &scope)? {
        remember_scope(&account.client, &scope, now_u64())?;
        return Ok(PreparedSend::Ready);
    }
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if order::is_not_yet_available(&error) => {
            enqueue(&account.client, conversation, operation, "orderer_unreachable")?;
            return Ok(PreparedSend::Held { reason: "orderer_unreachable" });
        }
        Err(error) => return Err(error),
    };
    if exists {
        let result = reestablish_known_scope(&account.client, &mut engine, &scope).await;
        account.apply_session_metadata(engine);
        result?;
        return Ok(PreparedSend::Ready);
    }
    if quiet::is_forgotten(&account.client, &scope)? {
        let result = recovery::prepare_forgotten(
            &account.client,
            &mut engine,
            &anchor,
            conversation,
            operation,
        )
        .await;
        account.apply_session_metadata(engine);
        return result;
    }
    let result = establish_dm(
        &account.client,
        &mut engine,
        EstablishSend {
            scope: &scope,
            anchor: &anchor,
            conversation,
            operation,
            kind: EstablishKind::Create,
        },
    )
    .await;
    let held = match result {
        Ok(held) => held,
        Err(error) => {
            account.apply_session_metadata(engine);
            return Err(error);
        }
    };
    evict_forgotten(&account.client, &held.forgotten)?;
    if held.welcome.is_some() {
        note_error(drain_welcomes(&account.client, &mut engine).await, "mls welcome fan-out");
    }
    account.apply_session_metadata(engine);
    Ok(held.prepared)
}

fn member_json(member: &ramflux_mls::MemberSummary) -> Value {
    json!({
        "anchor": member.root_commitment.clone().unwrap_or_default(),
        "device_id": member.device_id.clone().unwrap_or_default(),
        "ai_flag": member.ai_flag,
    })
}

/// Reader body of `conversation.security`. A removed device is `not_member`.
pub(crate) fn view(client: &RamfluxClient, request: &LocalBusFrame) -> Result<Value, SdkError> {
    let conversation = request
        .body
        .get("conversation_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| SdkError::LocalBus("conversation_id required".into()))?;
    let Some(thread) = client.account_db()?.client_record("conversation", conversation)? else {
        return Err(SdkError::LocalBus("conversation absent".into()));
    };
    let principal = client.direct_local_principal()?;
    let Some(anchor) = direct_peer_anchor(client, &thread, &principal)? else {
        return Ok(security_view(&ViewInput {
            phase: "ok",
            reason: None,
            epoch: 0,
            members: &[],
            fork_at: None,
        }));
    };
    let own = client.own_account_anchor()?;
    let scope = Scope::dm(&own, &anchor)?;
    let kv = open_kv(client)?;
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let store = ConvStore::new(&kv);
    let state = store.get(&scope.conversation_id)?;
    if state.as_ref().is_some_and(|state| state.removed) {
        return Err(not_member(conversation));
    }
    let reason = pending_reason(client, conversation)?;
    let (epoch, members, phase) = if let Some(state) = state.as_ref() {
        let status = runtime.mls().status(&state.group_id)?;
        let members: Vec<Value> = status.members.iter().map(member_json).collect();
        let phase = if reason.is_some() { "pending" } else { "ok" };
        (status.epoch, members, phase)
    } else {
        (0, Vec::new(), "pending")
    };
    if state.is_none() && parked_for_peer(client, &own, &anchor)? {
        let mut body = security_view(&ViewInput {
            phase: AWAITING_PRIMARY_CONSENT,
            reason: None,
            epoch: 0,
            members: &[],
            fork_at: None,
        });
        body["peer"] = json!(anchor);
        body["parked"] = json!(parked_rows(client)?.len());
        return Ok(body);
    }
    let fork = fork_at(client, &scope)?;
    let reason_str = reason.as_deref().or(if phase == "pending" { Some("creating") } else { None });
    Ok(security_view(&ViewInput {
        phase,
        reason: reason_str,
        epoch,
        members: &members,
        fork_at: fork,
    }))
}

fn custody_changed(client: &RamfluxClient) -> Result<bool, SdkError> {
    Ok(client
        .account_db()?
        .load_actor_state::<Flag>(CUSTODY_FLAG_KEY)?
        .is_some_and(|flag| flag.changed))
}

pub(crate) fn mark_custody_head_changed(client: &RamfluxClient) -> Result<(), SdkError> {
    client
        .account_db()?
        .persist_actor_state(CUSTODY_FLAG_KEY, &Flag { changed: true, expires_at: far() })?;
    Ok(())
}

fn clear_custody(client: &RamfluxClient) -> Result<(), SdkError> {
    client.account_db()?.remove_actor_state(CUSTODY_FLAG_KEY)?;
    Ok(())
}

fn daily_due(client: &RamfluxClient, now: i64) -> Result<bool, SdkError> {
    let last =
        client.account_db()?.load_actor_state::<DailyMark>(LAST_DAILY_KEY)?.map(|mark| mark.at);
    Ok(last.is_none_or(|at| now.saturating_sub(at) >= DAY_SECS))
}

fn mark_daily(client: &RamfluxClient, now: i64) -> Result<(), SdkError> {
    client
        .account_db()?
        .persist_actor_state(LAST_DAILY_KEY, &DailyMark { at: now, expires_at: far() })?;
    Ok(())
}

fn scopes(client: &RamfluxClient) -> Result<Vec<ScopeRow>, SdkError> {
    let db = client.account_db()?;
    let mut rows = Vec::new();
    for key in db.actor_state_keys(SCOPE_PREFIX)? {
        if let Some(row) = db.load_actor_state::<ScopeRow>(&key)? {
            rows.push(row);
        }
    }
    Ok(rows)
}

fn doomed_old(client: &RamfluxClient, scope: &Scope, now: u64) -> Result<Vec<Vec<u8>>, SdkError> {
    let kv = open_kv(client)?;
    let Some(state) = ConvStore::new(&kv).get(&scope.conversation_id)? else {
        return Ok(Vec::new());
    };
    Ok(state
        .old
        .into_iter()
        .filter(|old| now >= old.read_only_until)
        .map(|old| old.group_id)
        .collect())
}

async fn ensure_self_group(
    account: &mut LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
) -> Result<(), SdkError> {
    let anchor = account.client.own_account_anchor()?;
    ensure_dm_scope(&account.client, engine, &anchor, "self-group", ScopeActivity::Maintenance)
        .await
}

fn drain_pin_sync(account: &mut LocalBusAccountState) -> Result<(), SdkError> {
    let Some(pending) = account.client.account_db()?.load_actor_state::<PinSync>(PIN_SYNC_KEY)?
    else {
        return Ok(());
    };
    let anchor = account.client.own_account_anchor()?;
    let scope = Scope::own(&anchor);
    let kv = open_kv(&account.client)?;
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let store = ConvStore::new(&kv);
    let Some(state) = store.get(&scope.conversation_id)? else {
        return Ok(());
    };
    {
        let mut cache = account.client.seal_cache.borrow_mut();
        crate::mls::channel::seal_once(runtime.mls(), &mut cache, &state.group_id, &pending.bytes)?;
    }
    account.client.account_db()?.remove_actor_state(PIN_SYNC_KEY)?;
    Ok(())
}

/// Replay parked Welcomes whose peer is now accepted, or (primary only) whose stranger admission
/// buckets have refilled. Called on unlock, on MLS prepare, and the moment a sibling's consent
/// lands through own-device sync.
pub(crate) fn replay_admitted_strangers(client: &RamfluxClient) -> Result<(), SdkError> {
    let automatic = client.contact_request_policy()?.as_str() == "auto_accept";
    let own = client.own_account_anchor()?;
    let db = client.account_db()?;
    db.expire_actor_states(STRANGER_PREFIX, now_unix_timestamp())?;
    let keys = db.actor_state_keys(STRANGER_PREFIX)?;
    for key in keys {
        let Some(suffix) = key.strip_prefix(STRANGER_PREFIX) else {
            continue;
        };
        if suffix.is_empty() {
            continue;
        }
        let Some(row) = db.load_actor_state::<StrangerWelcome>(&key)? else {
            continue;
        };
        // Consent can become accepted after the receive owner stored the Welcome, and the
        // admission buckets can refill. Skip a peer that is neither accepted nor admissible
        // before staging a join; join_welcome rechecks and charges admission inside the same
        // transaction that installs the group.
        if !automatic && !row.from_own {
            let Some(peer) = row.peers.iter().find(|peer| **peer != own) else {
                continue;
            };
            if !client.friend_link_peer_is_accepted(peer)?
                && !client.stranger_welcome_admissible(peer)?
            {
                continue;
            }
        }
        note_error(accept_stranger_welcome(client, suffix), "mls stranger welcome");
    }
    if db.actor_state_keys(STRANGER_PREFIX)?.len() < STRANGER_CAP {
        db.remove_actor_state(WELCOME_DROPPED_KEY)?;
    }
    Ok(())
}

/// Unlock tick. `NotYetAvailable` does not fail the unlock. The caller logs anything else.
pub(crate) async fn on_unlock(account: &mut LocalBusAccountState) -> Result<(), SdkError> {
    // Unlock can install a native account before its writer attaches the connection channel.
    // The writer's MLS tick resumes this work after it can prepare native networking.
    if account.native_setup.is_some() && account.connection_work.is_none() {
        return Ok(());
    }
    replay_admitted_strangers(&account.client)?;
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if order::is_not_yet_available(&error) => return Ok(()),
        Err(error) => return Err(error),
    };
    let daily = daily_due(&account.client, now_unix_timestamp()).unwrap_or(false);
    let tick = async {
        let now = now_u64();
        let topped_up = key_packages::top_up_client(&account.client, &mut engine, now).await;
        match topped_up {
            Ok(_) => {}
            Err(error) if order::is_not_yet_available(&error) => {}
            Err(error) => tracing::warn!(%error, "mls key package top-up"),
        }
        Box::pin(recovery::recover_marked(account, &mut engine)).await?;
        if let Err(error) = ensure_self_group(account, &mut engine).await
            && !welcome_wait::is_transient_self_group_wait(&error)
        {
            tracing::warn!(
                error_code = crate::bus::io::local_bus_error_code(&error),
                reason = error.diag_reason(),
                %error,
                "mls self group"
            );
        }
        if let Err(error) = inflight::resume(&account.client, &mut engine).await
            && !order::is_not_yet_available(&error)
        {
            tracing::warn!(%error, "mls first commit resume");
        }
        drain_welcomes(&account.client, &mut engine).await?;
        tick_scopes(account, &mut engine, daily).await
    }
    .await;
    account.apply_session_metadata(engine);
    match tick {
        Err(error) if order::is_not_yet_available(&error) => Ok(()),
        other => other,
    }?;
    Box::pin(super::conversation_pending::drain(account)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_view_refuses_the_257th_and_the_101st_stranger() {
        let members = Vec::new();
        let view = security_view(&ViewInput {
            phase: "pending",
            reason: Some("creating"),
            epoch: 1,
            members: &members,
            fork_at: None,
        });
        assert_eq!(view["state"], "pending", "a held send is pending");
        assert_eq!(view["reason"], "creating");
        assert_eq!(view["epoch"], 1);
        assert!(admit_pending(PENDING_CAP).is_err(), "the 257th pending send is rate_limited");
        assert!(admit_pending(PENDING_CAP - 1).is_ok(), "256 pending sends fit");
        assert!(admit_stranger(STRANGER_CAP).is_err(), "the 101st stranger welcome is not stored");
        assert!(admit_stranger(STRANGER_CAP - 1).is_ok(), "100 stranger welcomes fit");
        let forked = security_view(&ViewInput {
            phase: "re_established",
            reason: None,
            epoch: 2,
            members: &members,
            fork_at: Some(30),
        });
        assert_eq!(forked["warning"]["code"], "fork_recovered");
        assert_eq!(forked["warning"]["params"]["at"], 30);
    }
}
