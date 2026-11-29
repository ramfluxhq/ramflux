// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Epoch notices from an MLS merge. Storage emits; the call module subscribes.
//!
//! The subscriber runs before [`emit`] returns, so a voice session can install
//! the new exporter key before the merge hook returns.

use std::sync::{Mutex, OnceLock, Weak};

use ramflux_mls::Mls;

use super::SqlMlsKv;

/// What a merged group tells a subscriber. The call module installs keys here.
pub(crate) trait EpochListener: Send + Sync {
    /// Install the current exporter for `group_id` before the caller returns.
    fn on_epoch(&self, group_id: &[u8], mls: &Mls<SqlMlsKv>);
}

fn sinks() -> &'static Mutex<Vec<Weak<dyn EpochListener>>> {
    static SINKS: OnceLock<Mutex<Vec<Weak<dyn EpochListener>>>> = OnceLock::new();
    SINKS.get_or_init(|| Mutex::new(Vec::new()))
}

fn lock() -> std::sync::MutexGuard<'static, Vec<Weak<dyn EpochListener>>> {
    sinks().lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Remember `listener` until the owning `Arc` is dropped.
pub(crate) fn register(listener: &std::sync::Arc<dyn EpochListener>) {
    let mut guard = lock();
    guard.retain(|item| item.strong_count() > 0);
    guard.push(std::sync::Arc::downgrade(listener));
}

/// Tell every live subscriber about `group_id`, then return.
pub(crate) fn emit(group_id: &[u8], mls: &Mls<SqlMlsKv>) {
    let listeners = {
        let mut guard = lock();
        guard.retain(|item| item.strong_count() > 0);
        guard.iter().filter_map(Weak::upgrade).collect::<Vec<_>>()
    };
    for listener in listeners {
        listener.on_epoch(group_id, mls);
    }
}
