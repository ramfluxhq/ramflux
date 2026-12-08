// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Per-connection session frames. A newer frame for one account replaces only that account.

use super::Message;
use crate::LocalBusFrame;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

pub(crate) struct SessionQueue {
    inner: Mutex<Pending>,
    wake: tokio::sync::Notify,
    /// Set once any subscription on the connection was told `stream.lagged`.
    lagged: std::sync::atomic::AtomicBool,
}

struct Pending {
    order: VecDeque<String>,
    frames: BTreeMap<String, Message>,
}

impl SessionQueue {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Pending { order: VecDeque::new(), frames: BTreeMap::new() }),
            wake: tokio::sync::Notify::new(),
            lagged: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(super) fn push(&self, account: String, message: Message) {
        {
            let mut pending = lock(&self.inner);
            let full = pending.order.len() >= super::super::session_event::QUEUE_LIMIT;
            if full
                && !pending.frames.contains_key(&account)
                && let Some(oldest) = pending.order.pop_front()
            {
                pending.frames.remove(&oldest);
            }
            match pending.frames.entry(account) {
                Entry::Occupied(mut slot) => {
                    slot.insert(message);
                }
                Entry::Vacant(slot) => {
                    let key = slot.key().clone();
                    slot.insert(message);
                    pending.order.push_back(key);
                }
            }
        }
        self.wake.notify_one();
    }

    pub(super) fn pop(&self) -> Option<Message> {
        let mut pending = lock(&self.inner);
        let account = pending.order.pop_front()?;
        pending.frames.remove(&account)
    }

    pub(super) fn mark_lagged(&self) {
        self.lagged.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub(super) fn lag_signaled(&self) -> bool {
        self.lagged.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) async fn notified(&self) {
        self.wake.notified().await;
    }
}

fn lock(inner: &Mutex<Pending>) -> std::sync::MutexGuard<'_, Pending> {
    inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn account_key(frame: &LocalBusFrame) -> Option<String> {
    let from_body = frame
        .body
        .get("local_account_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty());
    if let Some(id) = from_body {
        return Some(id.to_owned());
    }
    frame.account_id.as_deref().filter(|id| !id.is_empty()).map(str::to_owned)
}
