// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Retry cadence for a long hold, and for a held entry whose last attempt was a final refusal.
//! The durable backoff stops moving once a held row is re-attempted, so without this such an
//! entry would be retried on every receive pass. The source preparation and the retry wake ask
//! too, so a hold costs one manifest fetch per interval. Process memory only: a restart allows
//! one early attempt. Also the rules that end a held entry early or raise its hold.

use crate::bus::connection_manager::{ReceiveEntry, ReceiveTurn};
use crate::bus::state::LocalBusAccountState;
use crate::client::reply_outbox::ReplyOutbox;
use crate::{GatewayInboxEntry, RamfluxClient, SdkError};
use ramflux_storage::{
    ReceiveFailureKind, ReceiveFailureReason, ReceiveSettleResult, ReceiveTransaction, StorageError,
};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Seconds between attempts; the longest durable backoff step.
const INTERVAL: i64 = 64;
/// Rows tracked at once (the store keeps at most 64 live retry rows).
const TRACKED: usize = 256;
/// The generic hold of a trusted source; only a raised hold is longer.
const GENERIC_HOLD_SECS: i64 = 600;
/// The longest local hold from the first receipt, whatever lifetime the envelope claims.
const HOLD_MAX_SECS: i64 = 604_800;

#[derive(Clone, Copy, Debug)]
struct RestEntry {
    until: i64,
    consecutive: u8,
}

#[derive(Clone, Debug)]
pub(super) enum PlannedRest {
    Full(String),
    Backoff { key: String, expires_at: i64 },
}

static NEXT: Mutex<BTreeMap<String, RestEntry>> = Mutex::new(BTreeMap::new());

/// Starts the full interval of the entry admitted under `key`.
pub(super) fn rest(key: &str, at: i64) {
    let Ok(mut next) = NEXT.lock() else { return };
    next.retain(|k, state| k == key || state.until.saturating_add(INTERVAL) > at);
    if next.len() < TRACKED || next.contains_key(key) {
        next.insert(
            key.to_owned(),
            RestEntry { until: at.saturating_add(INTERVAL), consecutive: 6 },
        );
    }
}

/// Advances bounded exponential rest (`2 s .. 64 s`) on a repeated retryable failure whose
/// durable `next_at` is already due, clamping short holds so multiple retries still fit before
/// `expires_at` while preventing unthrottled per-tick redrives.
pub(super) fn rest_backoff(key: &str, at: i64, expires_at: i64) {
    let remaining = expires_at.saturating_sub(at);
    if remaining <= 2 {
        return;
    }
    let Ok(mut next) = NEXT.lock() else { return };
    let consecutive = next.get(key).map_or(1, |prev| prev.consecutive.saturating_add(1).min(6));
    next.retain(|k, state| k == key || state.until.saturating_add(INTERVAL) > at);
    let mut step = (1_i64 << u32::from(consecutive)).min(INTERVAL);
    if remaining < step.saturating_mul(2) {
        step = (remaining / 2).max(2);
    }
    if next.len() < TRACKED || next.contains_key(key) {
        next.insert(key.to_owned(), RestEntry { until: at.saturating_add(step), consecutive });
    }
}

/// Clears any in-memory rest interval when a dependency refresh or settlement completes.
pub(crate) fn clear(key: &str) {
    if let Ok(mut next) = NEXT.lock() {
        next.remove(key);
    }
}

#[cfg(test)]
pub(crate) fn clear_all_for_test() {
    if let Ok(mut next) = NEXT.lock() {
        next.clear();
    }
}

pub(super) fn apply_planned(plan: Option<PlannedRest>, at: i64) {
    match plan {
        Some(PlannedRest::Full(key)) => rest(&key, at),
        Some(PlannedRest::Backoff { key, expires_at }) => rest_backoff(&key, at, expires_at),
        None => {}
    }
}

/// True while the entry admitted under `key` waits out its interval.
pub(crate) fn resting(key: &str, at: i64) -> bool {
    NEXT.lock().ok().and_then(|next| next.get(key).copied()).is_some_and(|state| at < state.until)
}

/// The key of the retry row an already covered entry waits under, if it has one: the key the row
/// was read with, else the key of the retained work. A freshly computed key is not used, because
/// it changes with the sender's authority while the row keeps the key of its admission.
pub(super) fn row_key(
    account: &LocalBusAccountState,
    turn: &ReceiveTurn,
    generation: u64,
    prepared: &ReceiveEntry,
) -> Result<Option<String>, SdkError> {
    let db = account.client.account_db()?;
    if let Some(key) = &prepared.retry_key
        && db.has_inbox_retry(key)?
    {
        return Ok(Some(key.clone()));
    }
    Ok(db.receive_transaction(turn.expected(), generation, |tx| {
        match tx.work_admission_key(prepared.entry.inbox_seq)? {
            Some(key) => Ok(tx.account().has_inbox_retry(&key)?.then_some(key)),
            None => Ok(None),
        }
    })?)
}

/// Raises the hold of a trusted entry to its wire expiry, at most [`HOLD_MAX_SECS`] after the
/// first receipt. An untrusted hold does not move.
pub(super) fn raise(
    tx: &ReceiveTransaction<'_>,
    key: &str,
    wire_expiry: i64,
    at: i64,
) -> Result<(), StorageError> {
    let first_seen = tx.account().inbox_hold_window(key)?.map_or(at, |(first_seen, _)| first_seen);
    let cap = first_seen.saturating_add(HOLD_MAX_SECS);
    tx.account().extend_trusted_inbox_hold(key, wire_expiry.min(cap))?;
    Ok(())
}

/// Whether a refused attempt ends an entry that already waits. Only proof does: a verified
/// signed record that revokes or re-keys the device, or a contact that is no longer accepted.
/// A sender that is merely absent can come back. A revoked device ends the entry whatever this
/// attempt failed with; the other proofs count only for a final refusal, because an entry of a
/// removed contact can still belong to a shared group.
pub(super) fn sender_ended(
    tx: &ReceiveTransaction<'_>,
    client: &RamfluxClient,
    entry: &GatewayInboxEntry,
    key: &str,
    kind: ReceiveFailureKind,
) -> Result<bool, SdkError> {
    if client.sender_device_revoked(entry)? {
        return Ok(true);
    }
    if matches!(kind, ReceiveFailureKind::Retryable) {
        return Ok(false);
    }
    match tx.account().inbox_hold_window(key)? {
        Some((first_seen, _)) => client.held_sender_closed(entry, first_seen),
        None => Ok(false),
    }
}

/// Settles a held entry as `policy_rejected` in the transaction that records the refusal:
/// failure record, ACK intent, and removal of the retained work and its retry row.
pub(super) fn settle_ended(
    tx: &ReceiveTransaction<'_>,
    sequence: u64,
    key: &str,
    at: i64,
) -> Result<(), SdkError> {
    match tx.settle_failure(sequence, ReceiveFailureReason::PolicyRejected, at)? {
        ReceiveSettleResult::Settled => {
            ReplyOutbox::prune_marker_in(tx, key)?;
            clear(key);
            tracing::info!(
                reason_code = "policy_rejected",
                inbox_seq = sequence,
                "held entry settled: its sender is revoked, re-keyed or no longer accepted"
            );
            Ok(())
        }
        ReceiveSettleResult::Held | ReceiveSettleResult::Paused => {
            Err(StorageError::Integrity("ended hold did not settle").into())
        }
    }
}

/// Whether an entry that already waited rests before its next attempt. A raised hold can last
/// for days, so every failure rests it. A generic hold rests only after a final refusal, and
/// only while the rest ends before the hold does: an unverified source is held for 30 s, and a
/// prerequisite of a short hold usually arrives within seconds. This account's own history
/// pages wait on raised holds too, but their predecessor can arrive on any pass.
pub(super) fn rests(
    tx: &ReceiveTransaction<'_>,
    client: &RamfluxClient,
    entry: &GatewayInboxEntry,
    key: &str,
    kind: ReceiveFailureKind,
    at: i64,
) -> Result<bool, StorageError> {
    let Some((first_seen, expires_at)) = tx.account().inbox_hold_window(key)? else {
        return Ok(false);
    };
    let own = client
        .device_branch
        .as_ref()
        .is_some_and(|branch| branch.principal_id == entry.envelope.source_principal_id);
    let raised = expires_at.saturating_sub(first_seen) > GENERIC_HOLD_SECS;
    let refused =
        !matches!(kind, ReceiveFailureKind::Retryable) && expires_at.saturating_sub(at) > INTERVAL;
    Ok((raised && !own) || refused)
}

/// Selects the post-commit rest schedule for a re-failed held entry: long/refused holds keep
/// the full [`INTERVAL`], while any other already-waiting retryable hold backs off exponentially
/// (`2 s .. 64 s`) so its due durable row cannot spin on every pass.
pub(super) fn plan_waiting_rest(
    tx: &ReceiveTransaction<'_>,
    client: &RamfluxClient,
    entry: &GatewayInboxEntry,
    key: &str,
    kind: ReceiveFailureKind,
    at: i64,
) -> Result<Option<PlannedRest>, StorageError> {
    if rests(tx, client, entry, key, kind, at)? {
        return Ok(Some(PlannedRest::Full(key.to_owned())));
    }
    if matches!(kind, ReceiveFailureKind::Retryable)
        && tx.account().has_inbox_retry(key)?
        && let Some((_, expires_at)) = tx.account().inbox_hold_window(key)?
    {
        return Ok(Some(PlannedRest::Backoff { key: key.to_owned(), expires_at }));
    }
    Ok(None)
}
