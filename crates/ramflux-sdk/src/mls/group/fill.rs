// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local admission deadlines and funding, independent of the existing election slots.

use serde::{Deserialize, Serialize};

use super::{
    admission,
    admit::Ready,
    host, roster,
    store::{GroupRow, Store},
    tokens,
};
use crate::SdkError;

const CLOCKS: &str = "rf/lg/admission-fill";
pub(super) const MANAGEMENT_RESERVE: u32 = 4;
pub(super) const MAX_WAIT_MS: u64 = 300_000;
// A conservative bound for the MLS application framing and growth of snapshot metadata.
const FRAMING_BYTES: usize = 4096;

#[derive(Serialize, Deserialize)]
struct Clock {
    nonce: [u8; 16],
    hash: [u8; 32],
    authority: [u8; 32],
    bans: [u8; 32],
    ready_at: u64,
}

pub(super) fn clear(store: &Store, id: &[u8; 32]) -> Result<(), SdkError> {
    store.remove(CLOCKS, id)
}

pub(super) fn approved_at(
    store: &Store,
    group: &GroupRow,
    request: &Ready,
    now: u64,
) -> Result<(), SdkError> {
    let mut clocks: Vec<Clock> = store.read(CLOCKS, &group.group_id)?.unwrap_or_default();
    if clocks.iter().any(|clock| {
        clock.nonce == request.entry.nonce
            && clock.hash == request.request_hash
            && clock.authority == group.authority_hash
            && clock.bans == group.ban_set_hash
    }) {
        return Ok(());
    }
    // The oldest-ready selection itself is bounded to 32; later requests start when selected.
    if clocks.len() < admission::MAX_ENTRIES {
        clocks.push(Clock {
            nonce: request.entry.nonce,
            hash: request.request_hash,
            authority: group.authority_hash,
            bans: group.ban_set_hash,
            ready_at: now,
        });
        store.write(CLOCKS, &group.group_id, &clocks)?;
    }
    Ok(())
}

/// Record all locally ready requests, including ones outside our current election slot.
pub(super) fn observe(
    store: &Store,
    group: &GroupRow,
    ready: &[Ready],
    now: u64,
) -> Result<u64, SdkError> {
    let old: Vec<Clock> = store.read(CLOCKS, &group.group_id)?.unwrap_or_default();
    let mut clocks = Vec::new();
    for request in ready.iter().take(admission::MAX_ENTRIES) {
        let ready_at = old
            .iter()
            .find(|clock| {
                clock.nonce == request.entry.nonce
                    && clock.hash == request.request_hash
                    && clock.authority == group.authority_hash
                    && clock.bans == group.ban_set_hash
            })
            .map_or(now, |clock| clock.ready_at);
        clocks.push(Clock {
            nonce: request.entry.nonce,
            hash: request.request_hash,
            authority: group.authority_hash,
            bans: group.ban_set_hash,
            ready_at,
        });
    }
    let oldest = clocks.iter().map(|clock| clock.ready_at).min().unwrap_or(now);
    store.write(CLOCKS, &group.group_id, &clocks)?;
    Ok(oldest)
}

pub(super) fn delay(limit: u32, remaining: u32) -> u64 {
    if remaining.saturating_mul(4) >= limit.saturating_mul(3) {
        0
    } else if remaining.saturating_mul(2) >= limit {
        60_000
    } else {
        MAX_WAIT_MS
    }
}

/// Bound the complete State + Welcome + snapshot cost, including possible blob uploads.
pub(super) fn cost(store: &Store, group: &GroupRow, ready: &[Ready]) -> Result<u32, SdkError> {
    let entries: Vec<_> = ready.iter().map(|request| request.entry.clone()).collect();
    let body = admission::encode(&entries)?;
    // Admission State pads anything above 64 KiB to 1 MiB, hence one blob token.
    let state_blob = u32::from(body.len() > 64 * 1024);
    let snapshot_bound = roster::snapshot_body(store, group)?
        .len()
        .saturating_add(body.len())
        .saturating_add(FRAMING_BYTES);
    let snapshot_blob = u32::from(snapshot_bound > host::CHUNK_BYTES);
    let mut replacement = 0;
    for request in ready {
        if roster::replacement(store, group, &request.entry.admission)?.is_some() {
            // Preserve the previous conservative allowance for join-key rotation follow-ups.
            replacement = 2;
        }
    }
    Ok(3 + state_blob + snapshot_blob + replacement + if group.admin { 0 } else { 4 })
}

pub(super) fn funded(
    store: &Store,
    group: &GroupRow,
    ready: &[Ready],
    reserve_exempt: bool,
    now: u64,
) -> Result<bool, SdkError> {
    let reserve = if reserve_exempt { 0 } else { MANAGEMENT_RESERVE };
    tokens::can_spend(store, group, cost(store, group, ready)?.saturating_add(reserve), now)
}
