// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! One transaction owns the join winner; encrypted notes never choose that winner.
use super::{
    host::{Cx, LargeGroupHost},
    refusal::{LgRefusal, LgResult},
    rows::{HeadRow, JoinRow, QUEUE_MEMBER, QUEUE_OUTSIDER, key},
};
use crate::{RouterRedbStore, router_store::lg_store::LgTable};
use ramflux_crypto::large_group::join_decision::{
    ActiveBanSet, JOIN_POLL_BYTES, JoinDecision, JoinOutcomeReceipt, JoinPollReply, MAILBOX_BYTES,
    NOTE_BYTES, NOTE_SLOTS,
};
use ramflux_crypto::large_group::{
    LgReader as Dec, LgWriter as Enc, SignedReq, Token, TokenBucket, op_bind,
};

/// Ban policy stores current random `BanId`s here. No identity/anchor is stored in this keyspace.
pub(super) const ACTIVE_BAN_IDS: u8 = 5;
const RECORD_CAP: usize = 2000;

impl Cx<'_> {
    pub(super) fn find_join(
        &self,
        gid: &[u8; 32],
        p: &[u8; 32],
    ) -> LgResult<Option<(Vec<u8>, JoinRow)>> {
        for queue in [QUEUE_MEMBER, QUEUE_OUTSIDER] {
            let k = key(gid, &[&[queue], p]);
            if let Some(bytes) = self.tx.get(LgTable::Join, &k)? {
                return Ok(Some((k, JoinRow::decode(&bytes)?)));
            }
        }
        Ok(None)
    }
    pub(super) fn set_join_decision(
        &self,
        gid: &[u8; 32],
        p: &[u8; 32],
        row: &mut JoinRow,
        decision: JoinDecision,
        id: [u8; 16],
    ) -> LgResult<JoinOutcomeReceipt> {
        if let Some(bytes) = &row.receipt {
            return Ok(JoinOutcomeReceipt::decode(bytes)?);
        }
        let mut receipt = JoinOutcomeReceipt {
            group_id: *gid,
            pending_p: *p,
            request_nonce: row.request_nonce,
            request_hash: row.request_hash,
            decision_id: id,
            decision,
            signature: [0; 64],
        };
        receipt.sign(&self.host.group_keys(gid)?.keys.head_signing_seed()?);
        row.receipt = Some(receipt.encode());
        row.notes.clear();
        Ok(receipt)
    }
    pub(super) fn close_joins(&self, gid: &[u8; 32], seq: u64, id: [u8; 16]) -> LgResult<()> {
        for queue in [QUEUE_MEMBER, QUEUE_OUTSIDER] {
            let prefix = key(gid, &[&[queue]]);
            for (k, bytes) in self.tx.scan(LgTable::Join, &prefix, &prefix, RECORD_CAP)? {
                let mut row = JoinRow::decode(&bytes)?;
                if row.receipt.is_none() {
                    let p = k
                        .get(prefix.len()..)
                        .and_then(|p| p.try_into().ok())
                        .ok_or(LgRefusal::Internal)?;
                    self.set_join_decision(
                        gid,
                        &p,
                        &mut row,
                        JoinDecision::Dissolved { log_seq: seq },
                        id,
                    )?;
                    self.tx.put(LgTable::Join, &k, &row.encode())?;
                }
            }
        }
        Ok(())
    }
    pub(super) fn expire_join_row(
        &self,
        gid: &[u8; 32],
        p: &[u8; 32],
        row: &mut JoinRow,
    ) -> LgResult<()> {
        if row.receipt.is_none() && super::check::join_expired(row.created_ms, self.now) {
            let expired_at = row.created_ms.saturating_add(super::check::JOIN_TTL_MS);
            self.set_join_decision(gid, p, row, JoinDecision::Expired { expired_at }, [0; 16])?;
        }
        Ok(())
    }
    fn active_snapshot(
        &self,
        gid: &[u8; 32],
        head: &HeadRow,
        nonce: [u8; 16],
    ) -> LgResult<ActiveBanSet> {
        let prefix = key(gid, &[&[ACTIVE_BAN_IDS]]);
        let mut ids = Vec::new();
        for (k, _) in self.tx.scan(LgTable::Admin, &prefix, &prefix, 4097)? {
            ids.push(
                k.get(prefix.len()..).and_then(|v| v.try_into().ok()).ok_or(LgRefusal::Internal)?,
            );
        }
        let mut set = ActiveBanSet {
            group_id: *gid,
            head_seq: head.log_seq,
            ids,
            poll_nonce: nonce,
            signature: [0; 64],
        };
        set.check()?;
        set.sign(&self.host.group_keys(gid)?.keys.head_signing_seed()?);
        Ok(set)
    }
    fn closure_proof(&self, gid: &[u8; 32], head: &HeadRow) -> LgResult<Vec<u8>> {
        if head.dissolved_seq == 0 {
            return Ok(Vec::new());
        }
        let entry =
            super::host::log_view(&key(gid, &[&head.dissolved_seq.to_be_bytes()]), &head.closure)?;
        Ok(ramflux_crypto::large_group::ReadReply {
            genesis: head.genesis.clone(),
            te: head.te,
            epoch: head.epoch,
            last_seq: head.log_seq,
            floor_seq: head.floor_seq,
            now_ms: self.now,
            admin_chain: self.admin_chain(gid)?,
            closure: Some(entry),
            entries: Vec::new(),
        }
        .encode())
    }
    fn require_join_admin(&self, gid: &[u8; 32], p: &[u8; 32]) -> LgResult<()> {
        if self.admin_role(gid, p)?.is_none() || !self.pset(gid, p)?.is_some_and(|p| !p.leaving) {
            return Err(LgRefusal::Forbidden);
        }
        Ok(())
    }
}
impl LargeGroupHost {
    /// # Errors
    /// Refuses invalid request ownership/nonce, unavailable records or over-budget replies.
    pub fn welcome_get(
        &self,
        store: &RouterRedbStore,
        now: u64,
        req: &SignedReq,
    ) -> LgResult<JoinPollReply> {
        req.verify("welcome.get").map_err(|_| LgRefusal::Unauthorized)?;
        let mut d = Dec::new(&req.body);
        let nonce: [u8; 16] = d.fixed()?;
        let poll_nonce = d.fixed()?;
        d.finish()?;
        self.run(store, now, |cx| {
            let head = cx.head(&req.gid)?;
            let (k, mut row) = cx.find_join(&req.gid, &req.p)?.ok_or(LgRefusal::NotFound)?;
            if row.request_nonce != nonce {
                return Err(LgRefusal::Unauthorized);
            }
            cx.expire_join_row(&req.gid, &req.p, &mut row)?;
            let receipt = row.receipt.as_deref().map(JoinOutcomeReceipt::decode).transpose()?;
            let welcome = if receipt
                .as_ref()
                .is_some_and(|r| matches!(r.decision, JoinDecision::Joined { .. }))
            {
                match cx.welcome_info(&req.gid, &req.p) {
                    Ok(info) => {
                        let mut e = Enc::default();
                        e.u64(info.commit_seq)
                            .fixed(&info.blob_ref)
                            .u32(info.total)
                            .u64(info.bytes)
                            .var(&info.genesis)
                            .u32(info.te);
                        e.finish()
                    }
                    Err(LgRefusal::NotFound) => Vec::new(),
                    Err(e) => return Err(e),
                }
            } else {
                Vec::new()
            };
            cx.tx.put(LgTable::Join, &k, &row.encode())?;
            let reply = JoinPollReply {
                genesis: head.genesis.clone(),
                authority: cx.admin_chain(&req.gid)?,
                active: cx.active_snapshot(&req.gid, &head, poll_nonce)?,
                receipt,
                welcome,
                notes: row.notes,
                closure: cx.closure_proof(&req.gid, &head)?,
            };
            if reply.encode().len() > JOIN_POLL_BYTES {
                return Err(LgRefusal::Limit);
            }
            Ok(reply)
        })
    }
    /// # Errors
    /// Refuses invalid signature, nonce/hash reuse, or an unavailable original request.
    pub fn join_cancel(
        &self,
        store: &RouterRedbStore,
        now: u64,
        req: &SignedReq,
    ) -> LgResult<JoinOutcomeReceipt> {
        req.verify("join.cancel").map_err(|_| LgRefusal::Unauthorized)?;
        let mut d = Dec::new(&req.body);
        let nonce = d.fixed()?;
        let cancel_id = d.fixed()?;
        let hash = d.fixed()?;
        d.finish()?;
        self.run(store, now, |cx| {
            let (k, mut row) = cx.find_join(&req.gid, &req.p)?.ok_or(LgRefusal::NotFound)?;
            if row.request_nonce != nonce || row.request_hash != hash {
                return Err(LgRefusal::OperationConflict);
            }
            cx.expire_join_row(&req.gid, &req.p, &mut row)?;
            let receipt = cx.set_join_decision(
                &req.gid,
                &req.p,
                &mut row,
                JoinDecision::Cancelled { cancel_id },
                cancel_id,
            )?;
            cx.tx.put(LgTable::Join, &k, &row.encode())?;
            Ok(receipt)
        })
    }
    /// # Errors
    /// Refuses unauthorized admin, stale authority, wrong request or changed accepted decision.
    pub fn join_decide(
        &self,
        store: &RouterRedbStore,
        now: u64,
        req: &SignedReq,
    ) -> LgResult<JoinOutcomeReceipt> {
        req.verify("join.decide").map_err(|_| LgRefusal::Unauthorized)?;
        let mut d = Dec::new(&req.body);
        let p = d.fixed()?;
        let nonce = d.fixed()?;
        let authority_hash = d.fixed()?;
        let decision_id = d.fixed()?;
        let cipher = d.var(1024)?;
        d.finish()?;
        if cipher.len() < 48 {
            return Err(LgRefusal::BadRequest);
        }
        self.run(store, now, |cx| {
            let (k, mut row) = cx.find_join(&req.gid, &p)?.ok_or(LgRefusal::NotFound)?;
            if row.request_nonce != nonce {
                return Err(LgRefusal::OperationConflict);
            }
            if let Some(raw) = &row.receipt {
                let receipt = JoinOutcomeReceipt::decode(raw)?;
                if receipt.decision_id == decision_id {
                    if receipt.decision
                        != (JoinDecision::Refused {
                            issuer_p: req.p,
                            authority_hash,
                            encrypted_reply: cipher.to_vec(),
                        })
                    {
                        return Err(LgRefusal::OperationConflict);
                    }
                    return Ok(receipt);
                }
            }
            cx.require_join_admin(&req.gid, &req.p)?;
            cx.expire_join_row(&req.gid, &p, &mut row)?;
            if let Some(raw) = &row.receipt {
                let receipt = JoinOutcomeReceipt::decode(raw)?;
                cx.tx.put(LgTable::Join, &k, &row.encode())?;
                return Ok(receipt);
            }
            let mut head = cx.head(&req.gid)?;
            head.require_active()?;
            if head.authority_hash != authority_hash {
                return Err(LgRefusal::AuthorityConflict);
            }
            let receipt = cx.set_join_decision(
                &req.gid,
                &p,
                &mut row,
                JoinDecision::Refused {
                    issuer_p: req.p,
                    authority_hash,
                    encrypted_reply: cipher.to_vec(),
                },
                decision_id,
            )?;
            LargeGroupHost::invalidate_void(&mut head);
            cx.put_head(&req.gid, &head)?;
            cx.tx.put(LgTable::Join, &k, &row.encode())?;
            Ok(receipt)
        })
    }
    /// # Errors
    /// Refuses stale request, token reuse, note-id reuse or bounded mailbox exhaustion.
    pub fn join_note(
        &self,
        store: &RouterRedbStore,
        now: u64,
        gid: &[u8; 32],
        body: &[u8],
    ) -> LgResult<()> {
        let mut d = Dec::new(body);
        let p = d.fixed()?;
        let nonce = d.fixed()?;
        let id = d.fixed()?;
        let cipher = d.var(NOTE_BYTES)?;
        if cipher.len() != NOTE_BYTES {
            return Err(LgRefusal::BadRequest);
        }
        let mut bind = Enc::default();
        bind.fixed(&p).fixed(&nonce).fixed(&id).var(cipher);
        let bind = bind.finish();
        let token = Token::from_bytes(&d.fixed::<68>()?)?;
        d.finish()?;
        self.run(store, now, |cx| {
            let mut head = cx.head(gid)?;
            head.require_active()?;
            let (k, mut row) = cx.find_join(gid, &p)?.ok_or(LgRefusal::NotFound)?;
            if row.request_nonce != nonce
                || row.receipt.is_some()
                || super::check::join_expired(row.created_ms, now)
            {
                return Err(LgRefusal::NotFound);
            }
            ramflux_crypto::large_group::verify_token_binding(
                &cx.host.group_keys(gid)?.root,
                gid,
                TokenBucket::Commit,
                &token,
                &op_bind("join.note", gid, &bind),
            )
            .map_err(|_| LgRefusal::Unauthorized)?;
            if let Some((_, old)) = row.notes.iter().find(|(old, _)| *old == id) {
                return if old == cipher { Ok(()) } else { Err(LgRefusal::OperationConflict) };
            }
            if row.notes.len() >= NOTE_SLOTS {
                return Err(LgRefusal::Limit);
            }
            let mut used = 0usize;
            for queue in [QUEUE_MEMBER, QUEUE_OUTSIDER] {
                let prefix = key(gid, &[&[queue]]);
                for (_, raw) in cx.tx.scan(LgTable::Join, &prefix, &prefix, RECORD_CAP)? {
                    used = used
                        .checked_add(JoinRow::decode(&raw)?.notes.len() * NOTE_BYTES)
                        .ok_or(LgRefusal::Limit)?;
                }
            }
            if used > MAILBOX_BYTES - NOTE_BYTES {
                return Err(LgRefusal::Limit);
            }
            cx.spend_token(
                gid,
                &mut head,
                TokenBucket::Commit,
                &token,
                &op_bind("join.note", gid, &bind),
            )?;
            row.notes.push((id, cipher.to_vec()));
            cx.tx.put(LgTable::Join, &k, &row.encode())?;
            cx.put_head(gid, &head)
        })
    }
}
