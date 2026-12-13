// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded rotation of the group poll. A notice, a CLI turn or a send never makes the poll read
//! and probe every held group. Instead one slice of the account's groups is swept at most once
//! per `SWEEP_INTERVAL`, whatever triggered the turn, so the gateway operations per minute stay
//! bounded independent of the notice rate. The slice rotates, so every group is swept again within
//! `ceil(groups / slice) * SWEEP_INTERVAL` (about 80 s for 50 groups, 30 s for up to 4). A missed
//! notice, a removal, an eviction and a dissolution are all found by that sweep at the latest.
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Minimum time between two slices of one account. The idle timer fires every 10 s, so one
/// slice runs on every idle timer turn and none is skipped by scheduling jitter.
const SWEEP_INTERVAL: Duration = Duration::from_secs(9);
/// A full rotation takes at most this many slices for a large account.
const SWEEP_SLICES: usize = 8;
/// Small accounts sweep at least this many groups per slice.
const SWEEP_MIN: usize = 4;
const TABLE_MAX: usize = 1024;
/// An explicit full read (refresh without an id, first turn after start or unlock) runs at most
/// once per account in this time, and covers at most `FULL_MAX` groups; the rest follow by rotation.
const FULL_INTERVAL: Duration = Duration::from_secs(30);
const FULL_MAX: usize = 200;

struct Sweep {
    at: Option<Instant>,
    full_at: Option<Instant>,
    cursor: Option<[u8; 32]>,
}

static SWEEPS: Mutex<BTreeMap<(std::path::PathBuf, String), Sweep>> = Mutex::new(BTreeMap::new());

/// Groups per slice for an account holding `groups` active groups.
pub(super) fn slice_len(groups: usize) -> usize {
    groups.div_ceil(SWEEP_SLICES).max(SWEEP_MIN).min(groups)
}

/// The next slice of `active` (sorted, deduplicated), or empty when the last one is too recent.
pub(super) fn next_slice(
    root: &Path,
    account: &str,
    active: &[[u8; 32]],
    now: Instant,
) -> Vec<[u8; 32]> {
    if active.is_empty() {
        return Vec::new();
    }
    let mut table = SWEEPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = (root.to_path_buf(), account.to_owned());
    if table.len() >= TABLE_MAX && !table.contains_key(&key) {
        table.clear();
    }
    let sweep = table.entry(key).or_insert(Sweep { at: None, full_at: None, cursor: None });
    if sweep.at.is_some_and(|at| now.saturating_duration_since(at) < SWEEP_INTERVAL) {
        return Vec::new();
    }
    let len = slice_len(active.len());
    let start = sweep.cursor.map_or(0, |last| active.partition_point(|id| *id <= last));
    let slice: Vec<[u8; 32]> =
        active.iter().cycle().skip(start).take(len).copied().collect::<Vec<_>>();
    sweep.cursor = slice.last().copied();
    sweep.at = Some(now);
    slice
}

/// The groups of an explicit full read: all of `active` up to `FULL_MAX` from the rotation cursor,
/// or empty when the last full read of this account was under `FULL_INTERVAL` ago. It also counts
/// as the regular slice, so the rotation is not charged twice.
pub(super) fn full_read(
    root: &Path,
    account: &str,
    active: &[[u8; 32]],
    now: Instant,
) -> Vec<[u8; 32]> {
    if active.is_empty() {
        return Vec::new();
    }
    let mut table = SWEEPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = (root.to_path_buf(), account.to_owned());
    if table.len() >= TABLE_MAX && !table.contains_key(&key) {
        table.clear();
    }
    let sweep = table.entry(key).or_insert(Sweep { at: None, full_at: None, cursor: None });
    if sweep.full_at.is_some_and(|at| now.saturating_duration_since(at) < FULL_INTERVAL) {
        return Vec::new();
    }
    let start = sweep.cursor.map_or(0, |last| active.partition_point(|id| *id <= last));
    let slice: Vec<[u8; 32]> =
        active.iter().cycle().skip(start).take(FULL_MAX.min(active.len())).copied().collect();
    sweep.cursor = slice.last().copied();
    sweep.full_at = Some(now);
    sweep.at = Some(now);
    slice
}
