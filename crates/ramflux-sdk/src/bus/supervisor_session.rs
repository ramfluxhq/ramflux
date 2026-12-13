// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Fan `account.session.changed` out after the session state is committed.

use super::Supervisor;
use crate::bus::session_event::{METHOD, SessionReason, SessionState};
use crate::prelude::*;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_FRAME: AtomicU64 = AtomicU64::new(1);

impl Supervisor {
    pub(in crate::bus) fn emit_session_changed(
        &self,
        id: &str,
        state: SessionState,
        reason: SessionReason,
    ) {
        if id.is_empty() {
            return;
        }
        let Some(generation) = self.bump_session_generation(id) else {
            tracing::warn!(
                reason_code = "session_generation_exhausted",
                "session event was not sent"
            );
            return;
        };
        let frame_no = NEXT_FRAME.fetch_add(1, Ordering::Relaxed);
        let request = LocalBusFrame::request(
            format!("ses-{frame_no}"),
            Some(id.to_owned()),
            "account",
            METHOD,
            serde_json::Value::Null,
        );
        let frame = crate::bus::io::local_bus_event(
            &request,
            id,
            "account",
            METHOD,
            serde_json::json!({
                "local_account_id": id,
                "state": state.wire(),
                "reason": reason.wire(),
                "generation": generation,
            }),
        );
        self.controls.borrow_mut().retain(|_, outbound| outbound.try_send(frame.clone()).is_ok());
    }

    fn bump_session_generation(&self, id: &str) -> Option<u64> {
        let mut generations = self.session_generations.borrow_mut();
        let next = generations.get(id).copied().unwrap_or(0).checked_add(1)?;
        generations.insert(id.to_owned(), next);
        Some(next)
    }
}
