// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Removal tombstones: when an admin removal or a ban deletes a leaf pseudonym, the host keeps
//! `(group, P) -> removal log sequence` so that a device that was offline can still get a few
//! `open` tokens and read the log, reaching the Commit that removed it (the read itself is not
//! capped there: later entries are ciphertext to the device, their headers are cleartext). A tombstone is never a leaf:
//! it gets no `post` or `commit` token, no free refill, and at most [`TOMB_OPEN_BUDGET`] `open`
//! tokens in total. It dies with the log entry that removed it (retention floor), when the table
//! of its group is full (oldest first, at most [`TOMBS_MAX`] rows) or when `P` is added again.
//! Two rows per tombstone in `lg_tomb`: by pseudonym (the lookup) and by sequence (the order).

use ramflux_crypto::large_group::{LgReader as Dec, LgWriter as Enc};

use super::host::Cx;
use super::refusal::{LgRefusal, LgResult};
use super::rows::key;
use crate::router_store::lg_store::LgTable;

/// Tombstones one group keeps; the oldest goes first when a removal finds the table full.
pub(super) const TOMBS_MAX: usize = 1_024;
/// `open` tokens one tombstoned pseudonym may be issued over the tombstone's whole life.
pub(super) const TOMB_OPEN_BUDGET: u32 = 256;
const BY_P: u8 = 0;
const BY_SEQ: u8 = 1;

/// The value of the by-pseudonym row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TombRow {
    /// Log sequence of the Commit that removed the pseudonym.
    pub removal_seq: u64,
    /// `open` tokens issued to it since.
    pub issued: u32,
}

impl TombRow {
    fn encode(self) -> Vec<u8> {
        let mut enc = Enc::default();
        enc.u64(self.removal_seq).u32(self.issued);
        enc.finish()
    }

    fn decode(bytes: &[u8]) -> LgResult<Self> {
        let mut dec = Dec::new(bytes);
        let row = Self {
            removal_seq: dec.u64().map_err(|_| LgRefusal::Internal)?,
            issued: dec.u32().map_err(|_| LgRefusal::Internal)?,
        };
        dec.finish().map_err(|_| LgRefusal::Internal)?;
        Ok(row)
    }
}

fn by_p(gid: &[u8; 32], p: &[u8; 32]) -> Vec<u8> {
    key(gid, &[&[BY_P], p])
}

fn by_seq(gid: &[u8; 32], seq: u64, p: &[u8; 32]) -> Vec<u8> {
    key(gid, &[&[BY_SEQ], &seq.to_be_bytes(), p])
}

impl Cx<'_> {
    pub(super) fn tomb(&self, gid: &[u8; 32], p: &[u8; 32]) -> LgResult<Option<TombRow>> {
        self.tx.get(LgTable::Tomb, &by_p(gid, p))?.map(|bytes| TombRow::decode(&bytes)).transpose()
    }

    /// Record that `p` was removed by the Commit at `removal_seq`; evicts the oldest tombstone
    /// when the group already holds [`TOMBS_MAX`].
    pub(super) fn tomb_record(
        &self,
        gid: &[u8; 32],
        p: &[u8; 32],
        removal_seq: u64,
    ) -> LgResult<()> {
        self.tomb_clear(gid, p)?;
        let prefix = key(gid, &[&[BY_SEQ]]);
        let rows = self.tx.scan(LgTable::Tomb, &prefix, &prefix, TOMBS_MAX)?;
        if rows.len() >= TOMBS_MAX
            && let Some((oldest, _)) = rows.first()
        {
            self.tomb_drop_seq_row(gid, oldest)?;
        }
        let row = TombRow { removal_seq, issued: 0 };
        self.tx.put(LgTable::Tomb, &by_p(gid, p), &row.encode())?;
        Ok(self.tx.put(LgTable::Tomb, &by_seq(gid, removal_seq, p), &[])?)
    }

    /// Forget the tombstone of `p` (it is a leaf again).
    pub(super) fn tomb_clear(&self, gid: &[u8; 32], p: &[u8; 32]) -> LgResult<()> {
        if let Some(row) = self.tomb(gid, p)? {
            self.tx.del(LgTable::Tomb, &by_seq(gid, row.removal_seq, p))?;
            self.tx.del(LgTable::Tomb, &by_p(gid, p))?;
        }
        Ok(())
    }

    /// Count `count` more `open` tokens against the budget of `p`'s tombstone (`row`).
    ///
    /// # Errors
    /// `quota` when the budget would be exceeded.
    pub(super) fn tomb_charge(
        &self,
        gid: &[u8; 32],
        p: &[u8; 32],
        row: TombRow,
        count: u32,
    ) -> LgResult<()> {
        let issued = row.issued.saturating_add(count);
        if issued > TOMB_OPEN_BUDGET {
            return Err(LgRefusal::Quota);
        }
        let next = TombRow { issued, ..row };
        Ok(self.tx.put(LgTable::Tomb, &by_p(gid, p), &next.encode())?)
    }

    /// Tombstones whose removal entry has left the log (`removal_seq < floor_seq`) go.
    pub(super) fn sweep_tombs(&self, gid: &[u8; 32], floor_seq: u64) -> LgResult<()> {
        let prefix = key(gid, &[&[BY_SEQ]]);
        for (row_key, _) in self.tx.scan(LgTable::Tomb, &prefix, &prefix, TOMBS_MAX)? {
            let seq_bytes: [u8; 8] = row_key
                .get(prefix.len()..prefix.len().saturating_add(8))
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(LgRefusal::Internal)?;
            if u64::from_be_bytes(seq_bytes) >= floor_seq {
                break;
            }
            self.tomb_drop_seq_row(gid, &row_key)?;
        }
        Ok(())
    }

    /// Delete a by-sequence row and the by-pseudonym row it names.
    fn tomb_drop_seq_row(&self, gid: &[u8; 32], seq_key: &[u8]) -> LgResult<()> {
        let p: [u8; 32] = seq_key
            .len()
            .checked_sub(32)
            .and_then(|at| seq_key.get(at..))
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(LgRefusal::Internal)?;
        self.tx.del(LgTable::Tomb, seq_key)?;
        Ok(self.tx.del(LgTable::Tomb, &by_p(gid, &p))?)
    }
}
