// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded per-call state for call signaling that is not part of the call itself: the one-shot
//! ringing warm-up of the account's ICE servers. Nothing here is sent to a peer.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

const WARMED_SLOTS: usize = 16;
/// The ringing warm-up never holds the call pass longer than this.
pub(super) const WARM_BUDGET: Duration = Duration::from_secs(1);

static WARMED: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn locked<T>(slot: &'static Mutex<T>) -> MutexGuard<'static, T> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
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
