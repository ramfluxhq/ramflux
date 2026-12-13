// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Opaque active identifiers and retained receipts; account anchors never enter this table.

use ramflux_crypto::large_group::{
    ActiveBanSet, BanId, BanReceipt, BanReceiptBody, EnvHeader, Envelope, LgReader, LgWriter,
    MAX_ACTIVE_BANS, MAX_JOIN_PK_BYTES, RemoveGround, active_ban_set_hash,
};

use super::{
    host::{Cx, LargeGroupHost},
    refusal::{LgRefusal, LgResult},
    rows::{LogRow, key},
};
use crate::{RouterRedbStore, router_store::lg_store::LgTable};

const ACTIVE: u8 = 1;
const RECEIPT: u8 = 2;
const REPLAY: u8 = 3;

pub(super) fn receipt_key(gid: &[u8; 32], id: &BanId) -> Vec<u8> {
    key(gid, &[&[RECEIPT], id])
}

fn is_ban(header: &EnvHeader) -> bool {
    header.removed.iter().any(|row| row.ground == RemoveGround::Ban)
}

impl Cx<'_> {
    pub(super) fn policy_replay(
        &self,
        env: &Envelope,
    ) -> LgResult<Option<super::entries::AppendReceipt>> {
        let header = &env.header;
        if !is_ban(header) && header.revoke_ban_ids.is_empty() {
            return Ok(None);
        }
        let gid = &header.group_id;
        let Some(saved) = self.tx.get(LgTable::Ban, &key(gid, &[&[REPLAY], &header.post_id]))?
        else {
            if is_ban(header) && self.ban_receipt(gid, &header.post_id)?.is_some() {
                return Err(LgRefusal::Internal);
            }
            return Ok(None);
        };
        let mut input = LgReader::new(&saved);
        let log_seq = input.u64()?;
        let appended_at_ms = input.u64()?;
        let head = input.fixed()?;
        let host_sig = input.fixed()?;
        let entry_hash: [u8; 32] = input.fixed()?;
        input.finish()?;
        // The accepted entry hash covers the original admin signature as well as all request
        // bytes. Replaying that exact signed action never depends on a later authority set.
        if env.chain_hash(appended_at_ms, log_seq) != entry_hash {
            return Err(LgRefusal::OperationConflict);
        }
        Ok(Some(super::entries::AppendReceipt {
            log_seq,
            appended_at_ms,
            head,
            host_sig,
            ban_receipt: self.receipt_for_header(gid, header)?,
        }))
    }

    pub(super) fn save_policy_operation(
        &self,
        gid: &[u8; 32],
        header: &EnvHeader,
        row: &LogRow,
        seq: u64,
    ) -> LgResult<()> {
        if !is_ban(header) && header.revoke_ban_ids.is_empty() {
            return Ok(());
        }
        let target = key(gid, &[&[REPLAY], &header.post_id]);
        if self.tx.get(LgTable::Ban, &target)?.is_some() {
            return Err(LgRefusal::OperationConflict);
        }
        let envelope = Envelope::decode(&row.envelope)?;
        let mut saved = LgWriter::default();
        saved
            .u64(seq)
            .u64(row.appended_ms)
            .fixed(&row.head)
            .fixed(&row.sig)
            .fixed(&envelope.chain_hash(row.appended_ms, seq));
        self.tx.put(LgTable::Ban, &target, &saved.finish())?;
        Ok(())
    }

    pub(super) fn active_ban_ids(&self, gid: &[u8; 32]) -> LgResult<Vec<BanId>> {
        let prefix = key(gid, &[&[ACTIVE]]);
        let rows = self.tx.scan(LgTable::Ban, &prefix, &prefix, MAX_ACTIVE_BANS + 1)?;
        if rows.len() > MAX_ACTIVE_BANS {
            return Err(LgRefusal::Internal);
        }
        rows.into_iter()
            .map(|(k, _)| {
                k.get(prefix.len()..).and_then(|v| v.try_into().ok()).ok_or(LgRefusal::Internal)
            })
            .collect()
    }

    pub(super) fn ban_set_hash(&self, gid: &[u8; 32]) -> LgResult<[u8; 32]> {
        Ok(active_ban_set_hash(gid, &self.active_ban_ids(gid)?)?)
    }

    pub(super) fn ban_receipt(&self, gid: &[u8; 32], id: &BanId) -> LgResult<Option<Vec<u8>>> {
        Ok(self.tx.get(LgTable::Ban, &receipt_key(gid, id))?)
    }

    pub(super) fn receipt_for_header(
        &self,
        gid: &[u8; 32],
        header: &EnvHeader,
    ) -> LgResult<Vec<u8>> {
        if is_ban(header) {
            self.ban_receipt(gid, &header.post_id)?.ok_or(LgRefusal::Internal)
        } else {
            Ok(Vec::new())
        }
    }

    pub(super) fn preflight_ban(&self, gid: &[u8; 32], header: &EnvHeader) -> LgResult<()> {
        if is_ban(header) {
            if self.active_ban_ids(gid)?.len() >= MAX_ACTIVE_BANS {
                return Err(LgRefusal::BanCapacity);
            }
            // An operation id is never reused, including after unban or void.
            if self.ban_receipt(gid, &header.post_id)?.is_some() {
                return Err(LgRefusal::OperationConflict);
            }
        }
        Ok(())
    }

    pub(super) fn accept_ban(
        &self,
        gid: &[u8; 32],
        header: &EnvHeader,
        row: &LogRow,
        seq: u64,
        previous_join_pk: &[u8],
    ) -> LgResult<()> {
        if !is_ban(header) {
            return Ok(());
        }
        self.save_policy_operation(gid, header, row, seq)?;
        let receipt = BanReceipt::sign(
            BanReceiptBody {
                group_id: *gid,
                ban_id: header.post_id,
                ban_log_seq: seq,
                accepted_entry_hash: header.chain_hash(
                    &ramflux_crypto::large_group::Envelope::decode(&row.envelope)?.payload,
                    row.appended_ms,
                    seq,
                ),
                authority_hash: header.authority_hash,
                removed_p: header.removed.iter().map(|row| row.p).collect(),
            },
            &self.host.group_keys(gid)?.keys.head_signing_seed()?,
        )?
        .encode()?;
        self.tx.put(LgTable::Ban, &receipt_key(gid, &header.post_id), &receipt)?;
        let active = [seq.to_be_bytes().as_slice(), previous_join_pk].concat();
        self.tx.put(LgTable::Ban, &key(gid, &[&[ACTIVE], &header.post_id]), &active)?;
        Ok(())
    }

    pub(super) fn revoke_bans(&self, gid: &[u8; 32], ids: &[BanId]) -> LgResult<()> {
        for id in ids {
            let row = key(gid, &[&[ACTIVE], id]);
            if self.tx.get(LgTable::Ban, &row)?.is_none() {
                return Err(LgRefusal::AuthorityConflict);
            }
            self.tx.del(LgTable::Ban, &row)?;
        }
        Ok(())
    }

    pub(super) fn signed_active_ban_set(
        &self,
        gid: &[u8; 32],
        poll_nonce: [u8; 16],
    ) -> LgResult<Vec<u8>> {
        let head = self.head(gid)?;
        Ok(ActiveBanSet::sign(
            *gid,
            head.log_seq,
            self.active_ban_ids(gid)?,
            poll_nonce,
            &self.host.group_keys(gid)?.keys.head_signing_seed()?,
        )?
        .encode()?)
    }

    pub(super) fn undo_ban(
        &self,
        gid: &[u8; 32],
        head: &mut super::rows::HeadRow,
        header: &EnvHeader,
    ) -> LgResult<()> {
        if !is_ban(header) {
            return Ok(());
        }
        let active = self
            .tx
            .get(LgTable::Ban, &key(gid, &[&[ACTIVE], &header.post_id]))?
            .ok_or(LgRefusal::AuthorityConflict)?;
        let previous_join_pk = active
            .get(8..)
            .filter(|key| !key.is_empty() && key.len() <= MAX_JOIN_PK_BYTES)
            .ok_or(LgRefusal::Internal)?
            .to_vec();
        self.revoke_bans(gid, &[header.post_id])?;
        // A later revocation cannot be undone by restoring an obsolete commitment.
        if self.ban_set_hash(gid)? != header.ban_set_hash {
            return Err(LgRefusal::AuthorityConflict);
        }
        head.join_pk = previous_join_pk;
        Ok(())
    }
}

impl LargeGroupHost {
    /// Complete, nonce-bound status for every pending outcome; never selects one identifier.
    ///
    /// # Errors
    /// Unknown group, corrupt rows, or a signing/storage failure.
    pub fn active_ban_set(
        &self,
        store: &RouterRedbStore,
        now: u64,
        gid: &[u8; 32],
        poll_nonce: [u8; 16],
    ) -> LgResult<Vec<u8>> {
        self.run(store, now, |cx| cx.signed_active_ban_set(gid, poll_nonce))
    }
}
