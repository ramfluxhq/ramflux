// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `ramflux_mls::MlsKv` on the `SQLCipher` account database (table `mls_kv`).
use ramflux_mls::{MlsKv, MlsKvError, RowStats, WriteBatch, WriteOp};
use ramflux_storage::{MlsKvCommitError, MlsKvStore, MlsKvTx, MlsKvWrite};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

type ReceiveReadSet = BTreeMap<(String, Vec<u8>), Option<Zeroizing<Vec<u8>>>>;

#[derive(Default)]
pub(crate) struct ReceiveWrites {
    reads: ReceiveReadSet,
    writes: WriteBatch,
}
pub(crate) type ReceiveCapture = Arc<Mutex<ReceiveWrites>>;

/// The account database as the MLS key-value backend. Cheap to clone; shares the database worker.
#[derive(Clone)]
pub struct SqlMlsKv {
    store: MlsKvStore,
    capture: Option<ReceiveCapture>,
}

impl SqlMlsKv {
    /// Wrap the account database handle.
    #[must_use]
    pub fn new(store: MlsKvStore) -> Self {
        Self { store, capture: None }
    }

    pub(crate) fn is_owned_by(&self, identity: &ramflux_storage::MlsKvIdentity) -> bool {
        identity.matches(&self.store)
    }

    pub(crate) fn capturing(mut self, capture: ReceiveCapture) -> Self {
        self.capture = Some(capture);
        self
    }

    pub(crate) fn apply_received(&self, capture: &ReceiveCapture) -> Result<bool, MlsKvError> {
        if self.capture.is_some() {
            return Err(MlsKvError::Backend(
                "receive writes require an uncaptured destination".into(),
            ));
        }
        let mut saved = capture.lock().map_err(|_| MlsKvError::Poisoned)?;
        for ((label, key), expected) in &saved.reads {
            if self.get(label, key)? != *expected {
                return Ok(false);
            }
        }
        self.commit_batch(std::mem::take(&mut saved.writes), |_| Ok(()))?;
        Ok(true)
    }

    /// Whether this adapter talks to the same database as `store`.
    #[must_use]
    pub fn is_on(&self, store: &MlsKvStore) -> bool {
        self.store.same_database(store)
    }

    pub(super) fn notify_group_keys_committed(&self) {
        if self.capture.is_some() {
            return;
        }
        let committed = self.clone();
        if let Err(error) = self.store.after_group_keys_commit(move |outcome| match outcome {
            ramflux_storage::MlsCommitOutcome::Durable => {
                super::epoch_event::committed(&committed);
            }
            ramflux_storage::MlsCommitOutcome::Uncertain => {
                super::epoch_event::unavailable(&committed);
            }
        }) {
            // Storage already accepted the writes. Fence media rather than exposing
            // an uncommitted exporter or reporting a false database rollback.
            tracing::warn!(%error, "MLS key publication unavailable; media fenced");
            super::epoch_event::unavailable(self);
        }
    }
}

fn backend(error: &ramflux_storage::StorageError) -> MlsKvError {
    MlsKvError::Backend(error.to_string())
}

fn affects_call_source(batch: &WriteBatch) -> bool {
    batch.affects_group_keys()
        || batch.ops.iter().any(|op| {
            let label = match op {
                WriteOp::Put { label, .. } | WriteOp::Delete { label, .. } => label,
            };
            label == super::order::CONV_LABEL
        })
}

impl MlsKv for SqlMlsKv {
    type Tx<'a> = MlsKvTx<'a>;

    fn get(&self, label: &str, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, MlsKvError> {
        let value = self.store.get(label, key).map_err(|error| backend(&error))?;
        if let Some(capture) = &self.capture {
            capture
                .lock()
                .map_err(|_| MlsKvError::Poisoned)?
                .reads
                .entry((label.to_owned(), key.to_vec()))
                .or_insert_with(|| value.clone());
        }
        Ok(value)
    }

    fn exists(&self, label: &str, key: &[u8]) -> Result<bool, MlsKvError> {
        if self.capture.is_some() {
            return Ok(self.get(label, key)?.is_some());
        }
        self.store.exists(label, key).map_err(|error| backend(&error))
    }

    fn row_stats(&self) -> Result<RowStats, MlsKvError> {
        let stats = self.store.stats().map_err(|error| backend(&error))?;
        Ok(RowStats { rows: stats.rows, largest_value_bytes: stats.largest_value_bytes })
    }

    fn commit_batch<F>(&self, batch: WriteBatch, caller: F) -> Result<(), MlsKvError>
    where
        F: for<'a> FnOnce(&mut Self::Tx<'a>) -> Result<(), MlsKvError> + Send + 'static,
    {
        if let Some(capture) = &self.capture {
            let mut saved = capture.lock().map_err(|_| MlsKvError::Poisoned)?;
            for op in &batch.ops {
                let (label, key) = match op {
                    WriteOp::Put { label, key, .. } | WriteOp::Delete { label, key } => {
                        (label, key)
                    }
                };
                let before = self.store.get(label, key).map_err(|error| backend(&error))?;
                saved.reads.entry((label.clone(), key.clone())).or_insert(before);
                saved.writes.ops.push(match op {
                    WriteOp::Put { label, key, value } => WriteOp::Put {
                        label: label.clone(),
                        key: key.clone(),
                        value: value.clone(),
                    },
                    WriteOp::Delete { label, key } => {
                        WriteOp::Delete { label: label.clone(), key: key.clone() }
                    }
                });
            }
            saved.writes.epoch_changed |= batch.epoch_changed;
        }
        let notify = self.capture.is_none() && affects_call_source(&batch);
        let WriteBatch { ops, epoch_changed } = batch;
        let writes = ops
            .into_iter()
            .map(|op| match op {
                WriteOp::Put { label, key, value } => MlsKvWrite::Put { label, key, value },
                WriteOp::Delete { label, key } => MlsKvWrite::Delete { label, key },
            })
            .collect();
        if let Err(error) = self.store.commit_batch(writes, epoch_changed, caller) {
            if notify {
                super::epoch_event::unavailable(self);
            }
            return Err(match error {
                MlsKvCommitError::Storage(error) => backend(&error),
                MlsKvCommitError::Caller(error) => error,
            });
        }
        if notify {
            self.notify_group_keys_committed();
        }
        Ok(())
    }
}
