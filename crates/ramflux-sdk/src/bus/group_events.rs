// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Live group events for every connection bound to the account, independent of topic filters.

use super::supervisor::Supervisor;
use crate::{LocalBusFrame, LocalBusFrameKind};

impl Supervisor {
    pub(super) fn broadcast_group(&self, event: &LocalBusFrame) {
        let Some(account) = event.account_id.as_deref() else { return };
        let accounts = self.control_accounts.borrow();
        let streams = self.stream_accounts.borrow();
        self.controls.borrow_mut().retain(|id, outbound| {
            if outbound.is_closed() { return false; }
            let bound = match streams.get(id) {
                Some(selected) => selected.as_deref() == Some(account),
                None if outbound.requires_account_stream() => false,
                None => accounts.get(id).is_some_and(|ids| ids.contains(account)),
            };
            if !bound || outbound.has_group_journal() { return true; }
            if outbound.capacity() <= 1 {
                let mut lagged = event.clone();
                lagged.kind = LocalBusFrameKind::Event;
                "stream".clone_into(&mut lagged.sdk_api);
                "stream.lagged".clone_into(&mut lagged.method);
                lagged.seq = None;
                lagged.body = serde_json::json!({ "last_delivered_seq":serde_json::Value::Null, "dropped_topic":"group.event" });
                let _ = outbound.try_send(lagged);
            } else { let _ = outbound.try_send(event.clone()); }
            true
        });
    }
}
