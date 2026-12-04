// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded per-call reuse for call signaling: the recipient manifest fetched for an earlier
//! control batch of the same call, and the one-shot ringing warm-up of the account's ICE servers.
//! Nothing here is sent to a peer, and every entry expires on its own.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::SdkDeviceManifestResponse;

/// A manifest fetched for one call is reused by that call's later control batches for this long.
/// A call's signaling lasts a few seconds; the manifest keeps its original fetch-start stamp, so
/// the identity directory still orders it against anything observed later.
const MANIFEST_REUSE: Duration = Duration::from_secs(10);
const MANIFEST_SLOTS: usize = 4;
const WARMED_SLOTS: usize = 16;
/// The ringing warm-up never holds the call pass longer than this.
pub(super) const WARM_BUDGET: Duration = Duration::from_secs(1);

struct Held {
    call_id: String,
    root: String,
    route: Option<String>,
    fetched: Instant,
    manifest: SdkDeviceManifestResponse,
}

/// A manifest held for one call, with the identity it was fetched for.
pub(super) struct HeldManifest {
    pub root: String,
    pub route: Option<String>,
    pub manifest: SdkDeviceManifestResponse,
}

static HELD: Mutex<Vec<Held>> = Mutex::new(Vec::new());
static WARMED: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn locked<T>(slot: &'static Mutex<T>) -> MutexGuard<'static, T> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The still-fresh manifest an earlier batch of this call fetched.
pub(super) fn held_manifest(call_id: &str) -> Option<HeldManifest> {
    let rows = locked(&HELD);
    let row = rows.iter().find(|row| row.call_id == call_id)?;
    (row.fetched.elapsed() < MANIFEST_REUSE).then(|| HeldManifest {
        root: row.root.clone(),
        route: row.route.clone(),
        manifest: row.manifest.clone(),
    })
}

/// Keeps `manifest` for this call's next batch. The oldest entry makes room when all slots are used.
pub(super) fn hold_manifest(
    call_id: &str,
    root: &str,
    route: Option<String>,
    manifest: &SdkDeviceManifestResponse,
) {
    let mut rows = locked(&HELD);
    rows.retain(|row| row.call_id != call_id && row.fetched.elapsed() < MANIFEST_REUSE);
    if rows.len() >= MANIFEST_SLOTS {
        rows.remove(0);
    }
    rows.push(Held {
        call_id: call_id.to_owned(),
        root: root.to_owned(),
        route,
        fetched: Instant::now(),
        manifest: manifest.clone(),
    });
}

/// Drops the manifest of one call, after a use of it failed.
pub(super) fn forget_manifest(call_id: &str) {
    locked(&HELD).retain(|row| row.call_id != call_id);
}

/// True once per call: the first ringing pass warms the ICE servers, later passes do not retry
/// (a failed fetch is not cached, so a retry per pass would loop on an unreachable service).
pub(super) fn first_warm(call_id: &str) -> bool {
    let mut rows = locked(&WARMED);
    if rows.iter().any(|row| row == call_id) {
        return false;
    }
    if rows.len() >= WARMED_SLOTS {
        rows.remove(0);
    }
    rows.push(call_id.to_owned());
    true
}
