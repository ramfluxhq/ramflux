// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Atomic role-log and ownership authority transitions. Receipts survive log retention.

use ramflux_crypto::large_group::{
    AUTHORITY_LIMIT, AdminReceipt, AuthorityChange, AuthorityLink, AuthorityState, EnvAuth,
    EnvKind, Envelope, Genesis, Lifecycle, RoleRequest, SignedReq, TransferRecord,
    verify_envelope_sig,
};

use super::entries::AppendReceipt;
use super::host::{ADMIN_CHAIN, ADMIN_SET, Cx, LargeGroupHost};
use super::refusal::{LgRefusal, LgResult};
use super::rows::{HeadRow, LogRow, ROLE_ADMIN, ROLE_MEMBER, ROLE_OWNER, key};
use crate::RouterRedbStore;
use crate::router_store::lg_store::LgTable;

const ROLE_RECEIPT: u8 = 3;
const LIFECYCLE_RECEIPT: u8 = 4;

impl HeadRow {
    pub(super) fn require_active(&self) -> LgResult<()> {
        if self.dissolved_seq != 0 { Err(LgRefusal::GroupDissolved) } else { Ok(()) }
    }
}

impl LargeGroupHost {
    /// Append a doubly signed Admin envelope and atomically update the role and authority proof.
    ///
    /// # Errors
    /// Refuses invalid signatures, stale authority, protected owner, missing/leaving targets,
    /// unchanged roles, conflicting operation reuse, terminal groups and a full proof chain.
    pub fn admin(
        &self,
        store: &RouterRedbStore,
        now: u64,
        env: &Envelope,
    ) -> LgResult<AdminReceipt> {
        env.header.check()?;
        if env.header.kind != EnvKind::Admin || !matches!(env.header.lifecycle, Lifecycle::None) {
            return Err(LgRefusal::BadRequest);
        }
        let request = SignedReq::decode(&env.payload)?;
        request.verify("admin").map_err(|_| LgRefusal::Unauthorized)?;
        let EnvAuth::AdminSig(signature) = &env.header.auth else {
            return Err(LgRefusal::Unauthorized);
        };
        verify_envelope_sig(&request.p, &env.header, &env.payload, signature)
            .map_err(|_| LgRefusal::Unauthorized)?;
        if request.gid != env.header.group_id {
            return Err(LgRefusal::SessionScope);
        }
        let body = RoleRequest::decode(&request.body)?;
        if body.operation_nonce != env.header.post_id
            || body.expected_authority_hash != env.header.authority_hash
        {
            return Err(LgRefusal::HeaderMismatch);
        }
        let gid = request.gid;
        let fingerprint = *blake3::hash(&request.encode()).as_bytes();
        self.run(store, now, |cx| {
            let receipt_key = key(&gid, &[&[ROLE_RECEIPT], &body.operation_nonce]);
            if let Some(saved) = cx.tx.get(LgTable::Admin, &receipt_key)? {
                let receipt = AdminReceipt::decode(&saved)?;
                return if receipt.request_hash == fingerprint {
                    Ok(receipt)
                } else {
                    Err(LgRefusal::OperationConflict)
                };
            }
            let signer = cx.admin_role(&gid, &request.p)?.ok_or(LgRefusal::Unauthorized)?;
            if !cx.pset(&gid, &request.p)?.is_some_and(|member| !member.leaving) {
                return Err(LgRefusal::Unauthorized);
            }
            let mut head = cx.head(&gid)?;
            head.require_active()?;
            cx.check_prefix(&gid, &head, env)?;
            if env.header.epoch != head.epoch {
                return Err(LgRefusal::Stale { epoch: head.epoch });
            }
            let mut target = cx.pset(&gid, &body.target_p)?.ok_or(LgRefusal::NotFound)?;
            if target.leaving {
                return Err(LgRefusal::MemberLeaving);
            }
            if target.role == ROLE_OWNER {
                return Err(LgRefusal::OwnerUnremovable);
            }
            let desired = if body.action == 1 { ROLE_ADMIN } else { ROLE_MEMBER };
            if body.action == 1 && signer != ROLE_OWNER {
                return Err(LgRefusal::Forbidden);
            }
            if target.role == desired {
                return Err(LgRefusal::RoleUnchanged);
            }
            let previous = head.authority_hash;
            let row = cx.append_entry(&gid, &mut head, env.header.clone(), env.payload.clone())?;
            cx.advance_authority(
                &gid,
                &mut head,
                env,
                &row,
                AuthorityChange::Role(request.clone()),
            )?;
            target.role = desired;
            cx.set_role(&gid, &body.target_p, desired)?;
            cx.tx.put(LgTable::Pset, &key(&gid, &[&body.target_p]), &target.encode())?;
            Self::invalidate_void(&mut head);
            let mut receipt = AdminReceipt {
                group_id: gid,
                operation_nonce: body.operation_nonce,
                request_hash: fingerprint,
                log_seq: head.log_seq,
                appended_at_ms: row.appended_ms,
                epoch: head.epoch,
                previous_authority_hash: previous,
                authority_hash: head.authority_hash,
                entry_hash: env.chain_hash(row.appended_ms, head.log_seq),
                head_hash: row.head,
                receipt_signature: [0; 64],
            };
            receipt.sign(&self.group_keys(&gid)?.keys.head_signing_seed()?);
            cx.tx.put(LgTable::Admin, &receipt_key, &receipt.encode())?;
            cx.put_head(&gid, &head)?;
            Ok(receipt)
        })
    }

    pub(super) fn invalidate_void(head: &mut HeadRow) {
        head.voidable_seq = 0;
        head.undo_removed.clear();
        head.transfer_undo_role = u8::MAX;
    }
}

impl Cx<'_> {
    pub(super) fn check_prefix(
        &self,
        gid: &[u8; 32],
        head: &HeadRow,
        env: &Envelope,
    ) -> LgResult<()> {
        if env.header.authority_hash != head.authority_hash
            || env.header.ban_set_hash != self.ban_set_hash(gid)?
        {
            return Err(LgRefusal::AuthorityConflict);
        }
        Ok(())
    }

    pub(super) fn set_role(&self, gid: &[u8; 32], p: &[u8; 32], role: u8) -> LgResult<()> {
        let row_key = key(gid, &[&[ADMIN_SET], p]);
        if role == ROLE_MEMBER {
            self.tx.del(LgTable::Admin, &row_key)?;
        } else {
            self.tx.put(LgTable::Admin, &row_key, &[role])?;
        }
        if let Some(mut row) = self.pset(gid, p)? {
            row.role = role;
            self.tx.put(LgTable::Pset, &key(gid, &[p]), &row.encode())?;
        }
        Ok(())
    }

    pub(super) fn advance_authority(
        &self,
        gid: &[u8; 32],
        head: &mut HeadRow,
        env: &Envelope,
        row: &LogRow,
        change: AuthorityChange,
    ) -> LgResult<()> {
        let chain = self.admin_chain(gid)?;
        if chain.len() >= AUTHORITY_LIMIT {
            return Err(LgRefusal::Limit);
        }
        let genesis = Genesis::decode(&head.genesis)?;
        let mut authority = AuthorityState::new(*gid, genesis.owner_p_pub);
        for encoded in &chain {
            authority.advance(gid, &AuthorityLink::decode(encoded)?)?;
        }
        if authority.hash != head.authority_hash {
            return Err(LgRefusal::Internal);
        }
        let link = AuthorityLink {
            previous_hash: head.authority_hash,
            change,
            log_seq: head.log_seq,
            appended_at_ms: row.appended_ms,
            entry_hash: env.chain_hash(row.appended_ms, head.log_seq),
        };
        authority.advance(gid, &link)?;
        let index = u32::try_from(chain.len()).map_err(|_| LgRefusal::Internal)?;
        self.tx.put(
            LgTable::Admin,
            &key(gid, &[&[ADMIN_CHAIN], &index.to_be_bytes()]),
            &link.encode(),
        )?;
        head.authority_hash = authority.hash;
        head.owner_p = authority.owner_p;
        Ok(())
    }

    pub(super) fn check_transfer(
        &self,
        gid: &[u8; 32],
        head: &HeadRow,
        record: &TransferRecord,
        signer: &[u8; 32],
    ) -> LgResult<u8> {
        record.verify(gid).map_err(|_| LgRefusal::Unauthorized)?;
        let body = &record.body;
        if *signer != head.owner_p || body.old_owner_p != head.owner_p {
            return Err(LgRefusal::Forbidden);
        }
        if body.previous_hash != head.authority_hash
            || body.expected_epoch != head.epoch
            || body.authority_seq
                != u64::try_from(self.admin_chain(gid)?.len())
                    .map_err(|_| LgRefusal::Internal)?
                    .checked_add(1)
                    .ok_or(LgRefusal::Internal)?
        {
            return Err(LgRefusal::AuthorityConflict);
        }
        let target = self.pset(gid, &body.new_owner_p)?.ok_or(LgRefusal::NotFound)?;
        if target.leaving {
            return Err(LgRefusal::MemberLeaving);
        }
        Ok(target.role)
    }

    pub(super) fn undo_transfer(
        &self,
        gid: &[u8; 32],
        head: &mut HeadRow,
        record: &TransferRecord,
    ) -> LgResult<()> {
        if head.transfer_undo_role == u8::MAX {
            return Err(LgRefusal::Internal);
        }
        let chain = self.admin_chain(gid)?;
        let last = chain.last().ok_or(LgRefusal::Internal)?;
        let link = AuthorityLink::decode(last)?;
        if link.hash() != head.authority_hash
            || link.change != AuthorityChange::Transfer(record.clone())
        {
            return Err(LgRefusal::AuthorityConflict);
        }
        let index = u32::try_from(chain.len().checked_sub(1).ok_or(LgRefusal::Internal)?)
            .map_err(|_| LgRefusal::Internal)?;
        self.tx.del(LgTable::Admin, &key(gid, &[&[ADMIN_CHAIN], &index.to_be_bytes()]))?;
        self.set_role(gid, &record.body.old_owner_p, ROLE_OWNER)?;
        self.set_role(gid, &record.body.new_owner_p, head.transfer_undo_role)?;
        head.owner_p = record.body.old_owner_p;
        head.authority_hash = record.body.previous_hash;
        head.transfer_undo_role = u8::MAX;
        Ok(())
    }

    /// Replays require a fresh cryptographic proof by the original signer, including after close.
    pub(super) fn lifecycle_replay(&self, env: &Envelope) -> LgResult<Option<AppendReceipt>> {
        let nonce = match &env.header.lifecycle {
            Lifecycle::None => return Ok(None),
            Lifecycle::Transfer(record) => record.body.operation_nonce,
            Lifecycle::Dissolve { operation_nonce } => *operation_nonce,
        };
        let row_key = key(&env.header.group_id, &[&[LIFECYCLE_RECEIPT], &nonce]);
        let Some(saved) = self.tx.get(LgTable::Admin, &row_key)? else {
            return Ok(None);
        };
        let mut input = ramflux_crypto::large_group::LgReader::new(&saved);
        let signer = input.fixed()?;
        let original =
            Envelope::decode(input.var(ramflux_crypto::large_group::MAX_ENVELOPE_BYTES)?)?;
        let log_seq = input.u64()?;
        let row = LogRow::decode(input.var(600 * 1024)?)?;
        input.finish()?;
        let EnvAuth::AdminSig(signature) = &env.header.auth else {
            return Err(LgRefusal::Unauthorized);
        };
        verify_envelope_sig(&signer, &env.header, &env.payload, signature)
            .map_err(|_| LgRefusal::Unauthorized)?;
        if original.bind_hash() != env.bind_hash() {
            return Err(LgRefusal::OperationConflict);
        }
        Ok(Some(AppendReceipt {
            log_seq,
            appended_at_ms: row.appended_ms,
            head: row.head,
            host_sig: row.sig,
            ban_receipt: Vec::new(),
        }))
    }

    pub(super) fn save_lifecycle(
        &self,
        env: &Envelope,
        head: &HeadRow,
        row: &LogRow,
        signer: &[u8; 32],
    ) -> LgResult<()> {
        let nonce = match &env.header.lifecycle {
            Lifecycle::None => return Ok(()),
            Lifecycle::Transfer(record) => record.body.operation_nonce,
            Lifecycle::Dissolve { operation_nonce } => *operation_nonce,
        };
        let mut out = ramflux_crypto::large_group::LgWriter::default();
        out.fixed(signer).var(&env.encode()).u64(head.log_seq).var(&row.encode());
        self.tx.put(
            LgTable::Admin,
            &key(&env.header.group_id, &[&[LIFECYCLE_RECEIPT], &nonce]),
            &out.finish(),
        )?;
        Ok(())
    }
}
