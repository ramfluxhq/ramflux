// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Per-account session frames for `event_poll`. A newer frame replaces only that account.

use super::state::Shared;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Pending {
    order: VecDeque<String>,
    frames: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl Shared {
    pub(super) fn push_session(&self, bytes: Vec<u8>) {
        let Some(account) = account_key(&bytes) else {
            return;
        };
        let Ok(mut pending) = self.sessions.lock() else {
            return;
        };
        let bytes = Zeroizing::new(bytes);
        let full = pending.order.len() >= crate::bus::session_event::QUEUE_LIMIT;
        if full
            && !pending.frames.contains_key(&account)
            && let Some(oldest) = pending.order.pop_front()
        {
            pending.frames.remove(&oldest);
        }
        match pending.frames.entry(account) {
            Entry::Occupied(mut slot) => {
                slot.insert(bytes);
            }
            Entry::Vacant(slot) => {
                let key = slot.key().clone();
                slot.insert(bytes);
                pending.order.push_back(key);
            }
        }
    }

    pub(super) fn pop_session(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut pending = self.sessions.lock().ok()?;
        let account = pending.order.pop_front()?;
        pending.frames.remove(&account)
    }
}

fn account_key(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let from_body = value
        .get("body")
        .and_then(|body| body.get("local_account_id"))
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty());
    if let Some(id) = from_body {
        return Some(id.to_owned());
    }
    value
        .get("account_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
}
