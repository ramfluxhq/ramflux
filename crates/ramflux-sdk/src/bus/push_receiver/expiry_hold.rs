// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Retry cadence for a trusted entry held to its wire expiry. The durable backoff stops
//! moving once a held row is re-attempted, so without this a long hold would be retried on
//! every receive pass. The source preparation and the retry wake ask too, so a hold costs one
//! manifest fetch per interval. Process memory only: a restart allows one early attempt.

use std::collections::BTreeMap;
use std::sync::Mutex;

/// Seconds between attempts; the longest durable backoff step.
const INTERVAL: i64 = 64;
/// Rows tracked at once (the store keeps at most 64 live retry rows).
const TRACKED: usize = 256;

static NEXT: Mutex<BTreeMap<String, i64>> = Mutex::new(BTreeMap::new());

/// Starts the interval of the entry admitted under `key`.
pub(super) fn rest(key: &str, at: i64) {
    let Ok(mut next) = NEXT.lock() else { return };
    next.retain(|_, until| *until > at);
    if next.len() < TRACKED || next.contains_key(key) {
        next.insert(key.to_owned(), at.saturating_add(INTERVAL));
    }
}

/// True while the entry admitted under `key` waits out its interval.
pub(crate) fn resting(key: &str, at: i64) -> bool {
    NEXT.lock().ok().and_then(|next| next.get(key).copied()).is_some_and(|until| at < until)
}
