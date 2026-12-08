// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Key-source notices after MLS key or conversation-state writes. Storage emits; calls subscribe.
//!
//! The subscriber runs after the durable outer commit and before its writer phase
//! returns. A savepoint or captured preview never publishes an exporter.

use std::sync::{Mutex, OnceLock, Weak};

use ramflux_mls::Mls;

use super::SqlMlsKv;

/// Account key availability after a durable merge. The call module installs keys here.
pub(crate) trait EpochListener: Send + Sync {
    /// Observe a durable account commit. Captured receive overlays do not call this.
    fn on_commit(&self, kv: &SqlMlsKv);
    /// Key publication could not be bound to a durable commit; fence media.
    fn on_unavailable(&self, kv: &SqlMlsKv);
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

/// Coalesce explicit group hooks with storage notifications at the durable outer commit.
pub(crate) fn emit(_group_id: &[u8], mls: &Mls<SqlMlsKv>) {
    mls.kv().notify_group_keys_committed();
}

/// Observe epoch/key availability only after the authoritative database commit succeeds.
pub(crate) fn committed(kv: &SqlMlsKv) {
    let listeners = {
        let mut guard = lock();
        guard.retain(|item| item.strong_count() > 0);
        guard.iter().filter_map(Weak::upgrade).collect::<Vec<_>>()
    };
    for listener in listeners {
        listener.on_commit(kv);
    }
}

pub(crate) fn unavailable(kv: &SqlMlsKv) {
    let listeners = {
        let mut guard = lock();
        guard.retain(|item| item.strong_count() > 0);
        guard.iter().filter_map(Weak::upgrade).collect::<Vec<_>>()
    };
    for listener in listeners {
        listener.on_unavailable(kv);
    }
}
