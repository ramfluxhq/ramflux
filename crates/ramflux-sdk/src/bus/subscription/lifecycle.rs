// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Journal tails retain their cursor while the actor replaces readers during suspend.

use super::super::actor::AccountActor;
use crate::{LocalBusFrame, SdkError};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

pub(in crate::bus) struct StreamReaders {
    actor: AccountActor,
    background: Arc<AtomicBool>,
    backup_access: bool,
}

impl StreamReaders {
    pub(in crate::bus) fn new(actor: AccountActor, background: Arc<AtomicBool>) -> Self {
        Self { actor, background, backup_access: false }
    }

    pub(in crate::bus) fn with_backup_access(mut self, allowed: bool) -> Self {
        self.backup_access = allowed;
        self
    }

    pub(super) fn subscribe_journal(&self) -> tokio::sync::watch::Receiver<u64> {
        self.actor.subscribe_journal()
    }

    pub(super) async fn request(
        &self,
        mut request: LocalBusFrame,
    ) -> Result<serde_json::Value, SdkError> {
        // This is an internal reader query. Public stream.read requests overwrite this field
        // from the authenticated connection before dispatch, never from caller-supplied JSON.
        if let Some(fields) = request.body.as_object_mut() {
            fields.insert("backup_jobs_authorized".into(), serde_json::json!(self.backup_access));
        }
        let mut wake = self.actor.subscribe_journal();
        loop {
            let _ = wake.borrow_and_update();
            if self.background.load(Ordering::Acquire) {
                // Park until resume or journal wakeup (with a 2s safety check) without touching
                // any parked descriptor.
                tokio::select! {
                    _ = wake.changed() => {},
                    () = tokio::time::sleep(Duration::from_secs(2)) => {},
                }
                continue;
            }
            let readers = self.actor.reader_pool()?;
            let result = readers.request(request.clone()).await;
            if self.background.load(Ordering::Acquire) {
                continue;
            }
            if result.is_err()
                && readers.retired_for_suspend()
                && self.actor.reader_pool().is_ok_and(|current| !readers.same_pool(&current))
            {
                // This read raced a completed suspend rollback. Retry the same cursor on
                // its replacement owner; errors on an unchanged pool still emit lagged.
                continue;
            }
            return result;
        }
    }
}
