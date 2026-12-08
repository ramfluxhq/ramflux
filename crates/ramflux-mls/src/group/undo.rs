// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! One bounded provider-write checkpoint for the currently voidable ownership commit.

use openmls_traits::OpenMlsProvider as _;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::Mls;
use crate::{
    MlsError,
    storage::kv::{MlsKv, MlsKvError, Staged, WriteOp, decode, encode},
};

/// SDK projections erase this checkpoint when a later authority mutation makes void impossible.
pub const OWNER_UNDO_LABEL: &str = "rf/mls/owner-undo";
/// Bound of one checkpoint. A merge rewrites every group row, so the checkpoint holds the whole
/// stored group. Measured with suite 0x0011 at the 3 000 leaf cap (PQ-MLS-HARDEN-01): message
/// secrets 11.7 MB (three past epochs, each keeping all leaves with their 1 216 byte X-Wing keys)
/// plus a tree of 4.2 MB with mostly blank parents, 15.9 MB in all; every parent filled adds about
/// 3.8 MB, so a mature group needs about 19.7 MB. 32 MiB leaves 1.7 times that and stays under
/// the 64 MiB decode bound of a stored value.
const MAX_UNDO_BYTES: usize = 32 * 1024 * 1024;
const _: () = assert!(MAX_UNDO_BYTES < crate::MAX_STORED_VALUE_BYTES);
const MAX_UNDO_ROWS: usize = 16_384;

#[derive(Serialize, Deserialize)]
struct Preimage {
    label: String,
    key: Vec<u8>,
    value: Option<Vec<u8>>,
}

impl Drop for Preimage {
    fn drop(&mut self) {
        if let Some(value) = &mut self.value {
            value.zeroize();
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Undo {
    group_id: Vec<u8>,
    log_seq: u64,
    epoch_before: u64,
    epoch_after: u64,
    rows: Vec<Preimage>,
}

impl<K: MlsKv, T> Staged<'_, K, T> {
    /// Retain the preimages of this merge in its own transaction, including across a crash.
    ///
    /// # Errors
    /// Refuses oversized checkpoints or storage/codec failures.
    pub fn with_owner_undo(
        mut self,
        group_id: &[u8],
        log_seq: u64,
        epoch_before: u64,
        epoch_after: u64,
    ) -> Result<Self, MlsKvError> {
        if self.batch.ops.len() > MAX_UNDO_ROWS {
            return Err(MlsKvError::TooLarge(self.batch.ops.len()));
        }
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        for operation in &self.batch.ops {
            let (label, key) = match operation {
                WriteOp::Put { label, key, .. } | WriteOp::Delete { label, key } => (label, key),
            };
            if label == OWNER_UNDO_LABEL {
                return Err(MlsKvError::Codec("nested owner checkpoint".to_owned()));
            }
            let value = self.kv.get(label, key)?.map(|value| value.to_vec());
            bytes = bytes
                .checked_add(value.as_ref().map_or(0, Vec::len))
                .and_then(|bytes| bytes.checked_add(label.len() + key.len() + 32))
                .ok_or(MlsKvError::TooLarge(usize::MAX))?;
            if bytes > MAX_UNDO_BYTES {
                return Err(MlsKvError::TooLarge(bytes));
            }
            rows.push(Preimage { label: label.clone(), key: key.clone(), value });
        }
        let checkpoint =
            Undo { group_id: group_id.to_vec(), log_seq, epoch_before, epoch_after, rows };
        let value = encode(&checkpoint)?;
        if value.len() > MAX_UNDO_BYTES {
            return Err(MlsKvError::TooLarge(value.len()));
        }
        self.batch.ops.push(WriteOp::Put {
            label: OWNER_UNDO_LABEL.to_owned(),
            key: group_id.to_vec(),
            value,
        });
        Ok(self)
    }
}

impl<K: MlsKv> Mls<K> {
    /// Restore the one exact ownership merge after its independently verified host Void.
    ///
    /// # Errors
    /// Refuses another group/sequence/epoch, a missing checkpoint, or a storage failure.
    pub fn rewind_owner(
        &self,
        group_id: &[u8],
        log_seq: u64,
    ) -> Result<Staged<'_, K, u64>, MlsError> {
        let op = self.begin()?;
        let current = Self::load(&op, group_id)?;
        let rows = op.provider.mls_storage().rows();
        let raw = rows
            .get(OWNER_UNDO_LABEL, group_id)?
            .ok_or_else(|| MlsError::NotFound("ownership undo".to_owned()))?;
        if raw.len() > MAX_UNDO_BYTES {
            return Err(MlsKvError::TooLarge(raw.len()).into());
        }
        let mut checkpoint: Undo = decode(&raw)?;
        if checkpoint.group_id != group_id
            || checkpoint.log_seq != log_seq
            || checkpoint.epoch_after != current.group.epoch().as_u64()
            || checkpoint.rows.len() > MAX_UNDO_ROWS
        {
            return Err(MlsError::internal("ownership undo binding"));
        }
        for preimage in &mut checkpoint.rows {
            match preimage.value.take() {
                Some(value) => {
                    rows.put(&preimage.label, preimage.key.clone(), Zeroizing::new(value))?;
                }
                None => rows.delete(&preimage.label, preimage.key.clone())?,
            }
        }
        // An own merge's preimage includes the pending commit. Never restage a voided commit.
        let mut restored = Self::load(&op, group_id)?;
        if restored.group.epoch().as_u64() != checkpoint.epoch_before {
            return Err(MlsError::internal("ownership undo epoch"));
        }
        restored.group.clear_pending_commit(op.provider.storage()).map_err(MlsError::mls)?;
        rows.delete(super::gate::OWN_AAD, group_id.to_vec())?;
        rows.delete(OWNER_UNDO_LABEL, group_id.to_vec())?;
        op.finish(checkpoint.epoch_before)
    }
}
