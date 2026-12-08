// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One coalesced MLS observer runs after its managed outer SQLite commit.
use super::Connection;
use rusqlite::{Error, Result};

/// Whether an MLS-key write can be published to a live media observer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlsCommitOutcome {
    /// The outer SQLite commit completed successfully.
    Durable,
    /// The commit failed or its ownership no longer proves a durable outcome.
    /// Consumers must fence media without reading an exporter from that transaction.
    Uncertain,
}

pub(super) type Action = Box<dyn FnOnce(MlsCommitOutcome) + Send>;

pub(super) struct Pending {
    transaction: u64,
    action: Action,
}

impl Connection {
    pub(crate) fn after_mls_commit(
        &self,
        action: impl FnOnce(MlsCommitOutcome) + Send + 'static,
    ) -> Result<()> {
        let transaction = *self.inner.transaction_mode.lock().map_err(|_| Error::InvalidQuery)?;
        match (transaction, self.is_autocommit()?) {
            (None, true) => action(MlsCommitOutcome::Durable),
            (Some(transaction), false) => {
                let mut pending = self.inner.mls_commit.lock().map_err(|_| Error::InvalidQuery)?;
                let previous = pending.take();
                if previous.as_ref().is_some_and(|old| old.transaction != transaction.id) {
                    drop(pending);
                    drop(previous);
                    return Err(Error::InvalidQuery);
                }
                *pending = Some(Pending { transaction: transaction.id, action: Box::new(action) });
                drop(pending);
                // A replaced callback can own a connection. Never drop it under this lock.
                drop(previous);
            }
            // A raw BEGIN or an unexpectedly ended managed transaction cannot publish keys.
            _ => return Err(Error::InvalidQuery),
        }
        Ok(())
    }

    pub(super) fn take_mls_commit(&self, transaction: u64) -> Option<Action> {
        let mut pending =
            self.inner.mls_commit.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending.as_ref().is_some_and(|notice| notice.transaction == transaction) {
            pending.take().map(|notice| notice.action)
        } else {
            None
        }
    }
}
