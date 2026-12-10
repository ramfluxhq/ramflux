// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local ingress limits and permanent forward-refusal classification.
//! Counters live on this process. They are not shared with other nodes.
//! The limits themselves are an operator record in the federation store
//! (`/admin/federation/ingress-limits`); an absent record means [`default_limits`].
use ramflux_node_core::FederationIngressLimits;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

// Initial aggregate limits for a node whose operator has set no record. They protect the
// node, not a conversation. The per-(peer node, recipient) limits start unlimited.
// Several honest peers can still reach one person. Same order as the plan's unread cap,
// counted as admissions because unread depth lives in the router store.
const DEFAULT_RECIPIENT_PER_HOUR: u64 = 500;
// Stops many peers combining into a disk flood of one inbox.
const DEFAULT_RECIPIENT_BYTES_PER_HOUR: u64 = 8 * 1024 * 1024;
// One node minting many accounts cannot flood every local recipient.
const DEFAULT_PEER_PER_MINUTE: u64 = 600;
// Bounds one node's total ciphertext for the hour.
const DEFAULT_PEER_BYTES_PER_HOUR: u64 = 64 * 1024 * 1024;
const HOUR: u64 = 3600;
const MINUTE: u64 = 60;
const MAX_ID_LEN: usize = 256;
const MAX_TUPLE_LEN: usize = 2048;
const MAX_KEYS: usize = 8192;

#[derive(Default)]
struct Window {
    start: u64,
    count: u64,
    bytes: u64,
}

#[derive(Default)]
struct Tables {
    limits: FederationIngressLimits,
    peer_recipient: HashMap<(String, String), Window>,
    recipient: HashMap<String, Window>,
    peer_minute: HashMap<String, Window>,
    peer_hour: HashMap<String, Window>,
    /// Replay tuple → hour window that already paid the delivery quota.
    reservations: HashMap<String, u64>,
}

pub(crate) fn is_permanent_outcome(outcome: &str) -> bool {
    matches!(
        outcome,
        "rejected_authority" | "rejected_limit" | "rejected_blocked" | "rejected_malformed"
    )
}

/// Classify a destination failure the sender must not spool or retry.
#[must_use]
pub(crate) fn permanent_outcome(error: &ramflux_node_core::NodeCoreError) -> Option<&'static str> {
    match error {
        ramflux_node_core::NodeCoreError::SourceAuthorityRefused { .. }
        | ramflux_node_core::NodeCoreError::CustodyConflict { .. } => {
            return Some("rejected_authority");
        }
        ramflux_node_core::NodeCoreError::Unauthorized(message)
            if message.contains("foreign custody")
                || message.contains("native forwarded")
                || message.contains("stale native")
                || message.contains("floor") =>
        {
            return Some("rejected_authority");
        }
        _ => {}
    }
    let text = error.to_string();
    if text.contains("rejected_blocked") {
        return Some("rejected_blocked");
    }
    if text.contains("rejected_limit") {
        return Some("rejected_limit");
    }
    if text.contains("rejected_malformed")
        || text.contains("HTTP 400:")
        || text.contains("signing key id mismatch")
        || text.contains("missing federation forward signature")
        || text.contains("must be opaque_event")
    {
        return Some("rejected_malformed");
    }
    if text.contains("envelope root authority mismatch")
        || text.contains("source authority refused")
        || text.contains("rejected_authority")
        || text.contains("sender_authority_refused")
        || text.contains("custody authority conflict")
        || text.contains("missing federation pin")
        || text.contains("missing federation capability")
        || text.contains("missing negotiated capabilities")
        || text.contains("HTTP 401:")
        || text.contains("HTTP 403:")
        || text.contains("HTTP 409:")
        || text.contains("HTTP 422:")
    {
        Some("rejected_authority")
    } else {
        None
    }
}

/// Count one new authenticated attempt against the per-minute peer cap only.
///
/// Called only after the seen-table lease, and only when this replay tuple has no
/// delivery reservation for the current hour. A committed receipt, an in-flight
/// duplicate, a failed device proof, and a retry of a reserved tuple are not counted.
/// Device authentication has to run before a receipt can be recognized, so a
/// bad-device flood is not minute-capped here. That gap does not spend delivery quota.
///
/// # Errors
/// Returns `rejected_malformed` for an empty or oversized peer and `rejected_limit` over the cap.
pub(crate) fn note_attempt(peer: &str, now: u64) -> Result<(), &'static str> {
    if peer.is_empty() || peer.len() > MAX_ID_LEN {
        return Err("rejected_malformed");
    }
    let mut tables = tables().lock().map_err(|_| "rejected_limit")?;
    let Some(per_minute) = tables.limits.peer_per_minute else {
        return Ok(());
    };
    if key_count(&tables) >= MAX_KEYS {
        sweep(&mut tables, now);
    }
    if key_count(&tables) >= MAX_KEYS && !tables.peer_minute.contains_key(peer) {
        return Err("rejected_limit");
    }
    if over(tables.peer_minute.get(peer), now / MINUTE, Some(per_minute), None, 0) {
        return Err("rejected_limit");
    }
    add_one(tables.peer_minute.entry(peer.to_owned()), now / MINUTE, 0);
    Ok(())
}

/// True when this replay tuple already paid the delivery quota for the current hour.
#[must_use]
pub(crate) fn delivery_reserved(tuple: &str, now: u64) -> bool {
    let hour = now / HOUR;
    tables().lock().is_ok_and(|tables| tables.reservations.get(tuple).copied() == Some(hour))
}

/// Charge delivery quota once per replay tuple for the current hour.
///
/// A tuple already reserved this hour returns without charging again, including when a
/// later check would be over the cap. A previous-hour reservation charges the new hour.
/// The reservation is stored only after the charge succeeds.
///
/// # Errors
/// Returns `rejected_malformed` for an empty or oversized id and `rejected_limit` over a cap.
pub(crate) fn reserve_delivery(
    tuple: &str,
    peer: &str,
    recipient: &str,
    bytes: u64,
    now: u64,
) -> Result<(), &'static str> {
    if peer.is_empty()
        || recipient.is_empty()
        || tuple.is_empty()
        || peer.len() > MAX_ID_LEN
        || recipient.len() > MAX_ID_LEN
        || tuple.len() > MAX_TUPLE_LEN
    {
        return Err("rejected_malformed");
    }
    let mut tables = tables().lock().map_err(|_| "rejected_limit")?;
    let hour = now / HOUR;
    if tables.reservations.get(tuple).copied() == Some(hour) {
        return Ok(());
    }
    if key_count(&tables) >= MAX_KEYS {
        sweep(&mut tables, now);
    }
    if key_count(&tables) >= MAX_KEYS && !tables.reservations.contains_key(tuple) {
        return Err("rejected_limit");
    }
    if delivery_exceeds(&tables, peer, recipient, now, bytes) {
        return Err("rejected_limit");
    }
    // An unlimited dimension keeps no counter, so a limit switched on later counts from then.
    let limits = tables.limits;
    if limits.peer_recipient_per_hour.is_some() || limits.peer_recipient_bytes_per_hour.is_some() {
        add_pair(tables.peer_recipient.entry((peer.to_owned(), recipient.to_owned())), hour, bytes);
    }
    if limits.recipient_per_hour.is_some() || limits.recipient_bytes_per_hour.is_some() {
        add_one(tables.recipient.entry(recipient.to_owned()), hour, bytes);
    }
    if limits.peer_bytes_per_hour.is_some() {
        add_one(tables.peer_hour.entry(peer.to_owned()), hour, bytes);
    }
    tables.reservations.insert(tuple.to_owned(), hour);
    Ok(())
}

fn key_count(tables: &Tables) -> usize {
    tables.peer_recipient.len()
        + tables.recipient.len()
        + tables.peer_minute.len()
        + tables.peer_hour.len()
        + tables.reservations.len()
}

fn delivery_exceeds(tables: &Tables, peer: &str, recipient: &str, now: u64, bytes: u64) -> bool {
    let limits = &tables.limits;
    let pair = (peer.to_owned(), recipient.to_owned());
    over(
        tables.peer_recipient.get(&pair),
        now / HOUR,
        limits.peer_recipient_per_hour,
        limits.peer_recipient_bytes_per_hour,
        bytes,
    ) || over(
        tables.recipient.get(recipient),
        now / HOUR,
        limits.recipient_per_hour,
        limits.recipient_bytes_per_hour,
        bytes,
    ) || over(tables.peer_hour.get(peer), now / HOUR, None, limits.peer_bytes_per_hour, bytes)
}

/// `None` skips that check; it is not a large number.
fn over(
    window: Option<&Window>,
    start: u64,
    max_count: Option<u64>,
    max_bytes: Option<u64>,
    bytes: u64,
) -> bool {
    let (count, used) = match window {
        Some(window) if window.start == start => (window.count, window.bytes),
        _ => (0, 0),
    };
    max_count.is_some_and(|max| count >= max)
        || max_bytes.is_some_and(|max| used.saturating_add(bytes) > max)
}

fn add_pair(
    entry: std::collections::hash_map::Entry<'_, (String, String), Window>,
    start: u64,
    bytes: u64,
) {
    match entry {
        std::collections::hash_map::Entry::Occupied(mut slot) => bump(slot.get_mut(), start, bytes),
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(Window { start, count: 1, bytes });
        }
    }
}

fn add_one(entry: std::collections::hash_map::Entry<'_, String, Window>, start: u64, bytes: u64) {
    match entry {
        std::collections::hash_map::Entry::Occupied(mut slot) => bump(slot.get_mut(), start, bytes),
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(Window { start, count: 1, bytes });
        }
    }
}

fn bump(window: &mut Window, start: u64, bytes: u64) {
    if window.start == start {
        window.count = window.count.saturating_add(1);
        window.bytes = window.bytes.saturating_add(bytes);
    } else {
        *window = Window { start, count: 1, bytes };
    }
}

fn sweep(tables: &mut Tables, now: u64) {
    let hour = now / HOUR;
    let minute = now / MINUTE;
    tables.peer_recipient.retain(|_, window| window.start == hour);
    tables.recipient.retain(|_, window| window.start == hour);
    tables.peer_hour.retain(|_, window| window.start == hour);
    tables.peer_minute.retain(|_, window| window.start == minute);
    tables.reservations.retain(|_, window| *window == hour);
}

fn tables() -> &'static Mutex<Tables> {
    static TABLES: OnceLock<Mutex<Tables>> = OnceLock::new();
    TABLES.get_or_init(|| Mutex::new(Tables { limits: default_limits(), ..Tables::default() }))
}

/// Limits in force on a node whose operator has stored no record.
#[must_use]
pub(crate) fn default_limits() -> FederationIngressLimits {
    FederationIngressLimits {
        peer_recipient_per_hour: None,
        peer_recipient_bytes_per_hour: None,
        recipient_per_hour: Some(DEFAULT_RECIPIENT_PER_HOUR),
        recipient_bytes_per_hour: Some(DEFAULT_RECIPIENT_BYTES_PER_HOUR),
        peer_per_minute: Some(DEFAULT_PEER_PER_MINUTE),
        peer_bytes_per_hour: Some(DEFAULT_PEER_BYTES_PER_HOUR),
    }
}

/// Refuses a zero limit: blocking a peer node is the node-block record's job.
///
/// # Errors
/// Returns the name of the first field set to zero.
pub(crate) fn validate(limits: &FederationIngressLimits) -> Result<(), &'static str> {
    let fields = [
        ("peer_recipient_per_hour", limits.peer_recipient_per_hour),
        ("peer_recipient_bytes_per_hour", limits.peer_recipient_bytes_per_hour),
        ("recipient_per_hour", limits.recipient_per_hour),
        ("recipient_bytes_per_hour", limits.recipient_bytes_per_hour),
        ("peer_per_minute", limits.peer_per_minute),
        ("peer_bytes_per_hour", limits.peer_bytes_per_hour),
    ];
    match fields.into_iter().find(|(_, value)| *value == Some(0)) {
        Some((name, _)) => Err(name),
        None => Ok(()),
    }
}

/// Limits now in force.
///
/// # Errors
/// Returns an error when the counter lock is poisoned.
pub(crate) fn effective() -> Result<FederationIngressLimits, ramflux_node_core::NodeCoreError> {
    tables().lock().map(|tables| tables.limits).map_err(|_| poisoned())
}

/// Applies the stored record, or the defaults when there is none, at service start.
///
/// # Errors
/// Returns an error when the record cannot be read, holds a zero limit, or the lock is poisoned.
pub(crate) fn load(
    store: &ramflux_node_core::FederationRedbStore,
) -> Result<FederationIngressLimits, ramflux_node_core::NodeCoreError> {
    let limits = store.load_ingress_limits()?.unwrap_or_else(default_limits);
    validate(&limits).map_err(|field| {
        ramflux_node_core::NodeCoreError::InvalidConfiguration(format!(
            "stored federation ingress limit {field} is zero"
        ))
    })?;
    install(limits)?;
    Ok(limits)
}

/// Stores the operator record and applies it to the running service at once.
///
/// # Errors
/// Returns an error when the record cannot be stored or the lock is poisoned; the
/// limits in force change only after the record is committed.
pub(crate) fn store_and_apply(
    store: &ramflux_node_core::FederationRedbStore,
    limits: FederationIngressLimits,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    let mut tables = tables().lock().map_err(|_| poisoned())?;
    store.save_ingress_limits(&limits)?;
    apply(&mut tables, limits);
    Ok(())
}

// A dimension that becomes unlimited drops its counters, so switching it on again counts from then.
fn apply(tables: &mut Tables, limits: FederationIngressLimits) {
    if limits.peer_recipient_per_hour.is_none() && limits.peer_recipient_bytes_per_hour.is_none() {
        tables.peer_recipient.clear();
    }
    if limits.recipient_per_hour.is_none() && limits.recipient_bytes_per_hour.is_none() {
        tables.recipient.clear();
    }
    if limits.peer_per_minute.is_none() {
        tables.peer_minute.clear();
    }
    if limits.peer_bytes_per_hour.is_none() {
        tables.peer_hour.clear();
    }
    tables.limits = limits;
}

fn install(limits: FederationIngressLimits) -> Result<(), ramflux_node_core::NodeCoreError> {
    tables().lock().map(|mut tables| apply(&mut tables, limits)).map_err(|_| poisoned())
}

fn poisoned() -> ramflux_node_core::NodeCoreError {
    ramflux_node_core::NodeCoreError::ItestHttp("federation ingress limit lock poisoned".to_owned())
}
