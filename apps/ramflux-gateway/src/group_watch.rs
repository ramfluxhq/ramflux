// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! One anonymous host status watcher per group in a gateway hub. Latest-value channels
//! coalesce sequence hints; entries are still fetched on each member's admitted session.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use ramflux_node_core::{GroupDirectKind, GroupHostReply};
use tokio::sync::watch;

use crate::state::RouterMeshClient;

const GROUPS_MAX: usize = 4_096;
const SUBSCRIBERS_MAX: usize = 4_096;
const POLL: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(crate) struct Registry {
    groups: Mutex<HashMap<String, Weak<GroupWatch>>>,
}

struct GroupWatch {
    latest: watch::Receiver<Option<GroupHostReply>>,
    task: tokio::task::AbortHandle,
}

impl Drop for GroupWatch {
    fn drop(&mut self) {
        // The registry holds only a weak reference. No task or router owns a member handle.
        self.task.abort();
    }
}

pub(crate) struct Subscription {
    _owner: Arc<GroupWatch>,
    latest: watch::Receiver<Option<GroupHostReply>>,
    seen: u64,
}

impl Registry {
    pub(crate) fn subscribe(
        &self,
        router: &RouterMeshClient,
        group_id: &str,
    ) -> Result<Subscription, &'static str> {
        let mut groups = self.groups.lock().map_err(|_| "internal")?;
        let owner = if let Some(owner) = groups.get(group_id).and_then(Weak::upgrade) {
            if Arc::strong_count(&owner) > SUBSCRIBERS_MAX {
                return Err("busy");
            }
            owner
        } else {
            groups.retain(|_, watcher| watcher.strong_count() > 0);
            if groups.len() >= GROUPS_MAX {
                return Err("busy");
            }
            let (sender, latest) = watch::channel(None);
            let task = tokio::spawn(run(router.clone(), group_id.to_owned(), sender));
            let owner = Arc::new(GroupWatch { latest, task: task.abort_handle() });
            groups.insert(group_id.to_owned(), Arc::downgrade(&owner));
            owner
        };
        Ok(Subscription { latest: owner.latest.clone(), _owner: owner, seen: 0 })
    }
}

impl Subscription {
    pub(crate) async fn initial(&mut self) -> GroupHostReply {
        loop {
            if let Some(reply) = self.latest.borrow_and_update().clone() {
                self.seen = super::group_direct::log_seq(&reply).unwrap_or(0);
                return reply;
            }
            if self.latest.changed().await.is_err() {
                return GroupHostReply::status("unavailable");
            }
        }
    }

    /// Token epoch of the latest `status` reply (`epoch u64, log_seq u64, te u32, ...`).
    pub(crate) fn current_te(&self) -> Option<u32> {
        let latest = self.latest.borrow();
        let reply = latest.as_ref()?;
        if reply.status != "ok" {
            return None;
        }
        let bytes = super::group_direct::reply_bytes(reply)?;
        Some(u32::from_be_bytes(bytes.get(16..20)?.try_into().ok()?))
    }

    /// Wait for the next status change.
    pub(crate) async fn changed(&mut self) -> bool {
        self.latest.changed().await.is_ok()
    }

    pub(crate) async fn notice(&mut self) -> anyhow::Result<u64> {
        loop {
            self.latest.changed().await.map_err(|_| anyhow::anyhow!("group watcher closed"))?;
            let seq =
                self.latest.borrow_and_update().as_ref().and_then(super::group_direct::log_seq);
            if let Some(seq) = seq
                && seq > self.seen
            {
                self.seen = seq;
                return Ok(seq);
            }
        }
    }
}

async fn run(
    router: RouterMeshClient,
    group_id: String,
    sender: watch::Sender<Option<GroupHostReply>>,
) {
    let mut ticker = tokio::time::interval(POLL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        let reply = super::group_direct::call(
            &router,
            GroupDirectKind::Member,
            &group_id,
            "status",
            String::new(),
        )
        .await;
        sender.send_if_modified(|latest| {
            if latest.as_ref() == Some(&reply) {
                return false;
            }
            *latest = Some(reply);
            true
        });
    }
}
