// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `submit`: the check order of MLS-SPEC r1.1 2.3 and the append (from 6ed `entries.rs`).
//!
//! 1 session scope, 2 authorisation, 3 outer MLS header and kind, 4 epoch rule, 5 commit checks
//! (authenticated data, pacing and cap, join tie, removals, blobs, the Welcome), 6 append. One
//! write transaction; every refusal aborts it, so a refused entry spends no token (a commit spends
//! four) and writes no row; the Welcome row is written in the commit's own transaction.

use ramflux_crypto::large_group::{
    ADMIN_COMMIT_GAP_MS, AuthorityChange, EnvAuth, EnvKind, Envelope, Genesis, LEAF_CAP, Lifecycle,
    MEMBER_COMMIT_GAP_MS, RemoveGround, TokenBucket, parse_void_payload, verify_envelope_sig,
};

use super::check::{
    check_commit_aad, check_outer_header, check_pacing, epoch_rule, join_row_live, join_tie,
    prune_ring,
};
use super::host::{Cx, LargeGroupHost};
use super::refusal::{LgRefusal, LgResult};
use super::rows::{
    HeadRow, JoinRow, LogRow, PsetRow, QUEUE_MEMBER, QUEUE_OUTSIDER, RING_MAX, ROLE_MEMBER,
    ROLE_OWNER, key,
};
use crate::RouterRedbStore;
use crate::router_store::lg_store::LgTable;

/// What `submit` answers: the entry's place in the head chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendReceipt {
    /// Position of the entry.
    pub log_seq: u64,
    /// Host time of the append.
    pub appended_at_ms: u64,
    /// Head chain value `head_n`.
    pub head: [u8; 32],
    /// Host signature over `head_n`.
    pub host_sig: [u8; 64],
    /// Retained evidence, present exactly for an accepted Ban commit.
    pub ban_receipt: Vec<u8>,
}

/// Who authorised an entry.
enum Signer {
    /// A redeemed token (the host cannot tell who).
    Token,
    /// An admin pseudonym.
    Admin([u8; 32]),
    /// A leaving pseudonym (`leave` only).
    Leaver([u8; 32]),
}

/// What a commit check needs besides the group and its head.
struct CommitIn<'a> {
    env: &'a Envelope,
    mls: &'a [u8],
    signer: Signer,
}

/// The MLS bytes of an entry: inline, or the first chunk of its blob.
enum Mls<'a> {
    Inline(&'a [u8]),
    Chunk(Vec<u8>),
    None,
}

impl Mls<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Inline(bytes) => bytes,
            Self::Chunk(bytes) => bytes,
            Self::None => &[],
        }
    }
}

impl LargeGroupHost {
    /// Handle one `submit{envelope}` of a session on `session_gid` (member session for posts,
    /// proposals, state, commits, tombstones, leave; ident session for admin entries and void).
    ///
    /// # Errors
    /// The refusals of spec 2.3: `session_scope`, `unauthorized`, `token_spent`,
    /// `token_epoch_stale`, `header_mismatch`, `stale`, `paced`, `commit_bad_adds`,
    /// `blob_missing`, plus `commit_bad_removes`, `leaf_cap`, `owner_unremovable`, `bad_request`.
    pub fn submit(
        &self,
        store: &RouterRedbStore,
        now: u64,
        session_gid: &[u8; 32],
        bytes: &[u8],
    ) -> LgResult<AppendReceipt> {
        let envelope = Envelope::decode(bytes).map_err(|_| LgRefusal::BadRequest)?;
        // 1: session scope (before anything else is read).
        if envelope.header.group_id != *session_gid {
            return Err(LgRefusal::SessionScope);
        }
        self.settle(store, now, session_gid)?;
        let receipt = self.run(store, now, |cx| cx.submit(&envelope))?;
        // `run` returns only after commit and writer release. Refused entries never reach
        // matching, and a dropped wake cannot change the successful append receipt.
        if envelope.header.kind == EnvKind::Post {
            self.enqueue_post_wakes(store, now, &envelope);
        }
        Ok(receipt)
    }
}

impl Cx<'_> {
    fn submit(&self, env: &Envelope) -> LgResult<AppendReceipt> {
        let gid = env.header.group_id;
        if let Some(receipt) = self.policy_replay(env)? {
            return Ok(receipt);
        }
        if let Some(receipt) = self.lifecycle_replay(env)? {
            return Ok(receipt);
        }
        let mut head = self.head(&gid)?;
        // 2: authorisation.
        let signer = self.authorize_entry(&gid, &mut head, env)?;
        head.require_active()?;
        self.check_prefix(&gid, &head, env)?;
        // 3: outer header and kind; 4: epoch rule.
        let mls = self.mls_bytes(&gid, env)?;
        let outer = check_outer_header(&env.header, mls.bytes())?;
        epoch_rule(env.header.kind, env.header.epoch, head.epoch)?;
        if matches!(env.header.lifecycle, Lifecycle::Dissolve { .. })
            && env.encode().len() > 16 * 1024
        {
            return Err(LgRefusal::BadRequest);
        }
        // A trailing token roll may advance the head again. The receipt still names this entry.
        let appended_seq = head.log_seq.checked_add(1).ok_or(LgRefusal::Internal)?;
        // 5 and 6.
        let row = match env.header.kind {
            EnvKind::Commit => {
                outer.ok_or(LgRefusal::Internal)?;
                let input = CommitIn { env, mls: mls.bytes(), signer };
                self.append_commit(&gid, &mut head, &input)?
            }
            EnvKind::Post | EnvKind::Tombstone | EnvKind::Proposal | EnvKind::State => {
                if matches!(signer, Signer::Admin(_)) && head.transfer_undo_role != u8::MAX {
                    LargeGroupHost::invalidate_void(&mut head);
                }
                if !env.header.revoke_ban_ids.is_empty() {
                    if env.header.epoch != head.epoch {
                        return Err(LgRefusal::Stale { epoch: head.epoch });
                    }
                    check_commit_aad(&env.header, mls.bytes())?;
                    LargeGroupHost::invalidate_void(&mut head);
                }
                self.revoke_bans(&gid, &env.header.revoke_ban_ids)?;
                self.reference_blob(&gid, env)?;
                let row =
                    self.append_entry(&gid, &mut head, env.header.clone(), env.payload.clone())?;
                self.save_policy_operation(&gid, &env.header, &row, head.log_seq)?;
                if env.header.kind == EnvKind::Post {
                    head.post_count = head.post_count.saturating_add(1);
                }
                if let Lifecycle::Dissolve { .. } = &env.header.lifecycle {
                    let Signer::Admin(p) = &signer else {
                        return Err(LgRefusal::Unauthorized);
                    };
                    if *p != head.owner_p {
                        return Err(LgRefusal::Forbidden);
                    }
                    if env.header.epoch != head.epoch {
                        return Err(LgRefusal::Stale { epoch: head.epoch });
                    }
                    check_commit_aad(&env.header, mls.bytes())?;
                    head.dissolved_seq = head.log_seq;
                    head.closure = row.encode();
                    LargeGroupHost::invalidate_void(&mut head);
                    self.close_joins(&gid, head.log_seq, env.header.post_id)?;
                    self.save_lifecycle(env, &head, &row, p)?;
                }
                row
            }
            EnvKind::Leave => self.append_leave(&gid, &mut head, env, &signer)?,
            EnvKind::Void => self.append_void(&gid, &mut head, env)?,
            EnvKind::Roll | EnvKind::Admin => return Err(LgRefusal::Unauthorized),
        };
        self.put_head(&gid, &head)?;
        Ok(AppendReceipt {
            log_seq: appended_seq,
            appended_at_ms: row.appended_ms,
            head: row.head,
            host_sig: row.sig,
            ban_receipt: self.receipt_for_header(&gid, &env.header)?,
        })
    }

    /// Spec 2.3 check 2.
    fn authorize_entry(
        &self,
        gid: &[u8; 32],
        head: &mut HeadRow,
        env: &Envelope,
    ) -> LgResult<Signer> {
        match &env.header.auth {
            EnvAuth::Token(token) => {
                let bucket: TokenBucket = env.header.bucket.ok_or(LgRefusal::BadRequest)?;
                self.spend_token(gid, head, bucket, token, &env.bind_hash())?;
                Ok(Signer::Token)
            }
            // A commit pays four tokens, all verified and spent here or none (the caller's
            // transaction aborts on the first refusal).
            EnvAuth::CommitTokens(tokens) => {
                let bucket: TokenBucket = env.header.bucket.ok_or(LgRefusal::BadRequest)?;
                let bind = env.bind_hash();
                for token in tokens {
                    self.spend_token(gid, head, bucket, token, &bind)?;
                }
                Ok(Signer::Token)
            }
            EnvAuth::AdminSig(sig) => {
                for p in self.admin_set(gid)? {
                    if verify_envelope_sig(&p, &env.header, &env.payload, sig).is_ok()
                        && self.pset(gid, &p)?.is_some_and(|row| !row.leaving)
                    {
                        return Ok(Signer::Admin(p));
                    }
                }
                Err(LgRefusal::Unauthorized)
            }
            // A P-signature names no signer, so only `leave` (payload = P) can use it.
            EnvAuth::PSig(sig) if env.header.kind == EnvKind::Leave => {
                let p: [u8; 32] =
                    env.payload.as_slice().try_into().map_err(|_| LgRefusal::BadRequest)?;
                verify_envelope_sig(&p, &env.header, &env.payload, sig)
                    .map_err(|_| LgRefusal::Unauthorized)?;
                Ok(Signer::Leaver(p))
            }
            EnvAuth::PSig(_) | EnvAuth::Host => Err(LgRefusal::Unauthorized),
        }
    }

    /// The MLS bytes the header checks read: inline, or chunk 0 of the complete blob.
    fn mls_bytes<'e>(&self, gid: &[u8; 32], env: &'e Envelope) -> LgResult<Mls<'e>> {
        if env.header.kind.mls_content().is_none() {
            return if env.header.blob_ref.is_some() {
                Err(LgRefusal::HeaderMismatch)
            } else {
                Ok(Mls::None)
            };
        }
        match env.header.blob_ref {
            None => Ok(Mls::Inline(&env.payload)),
            Some(blob_ref) => {
                if !env.payload.is_empty() {
                    return Err(LgRefusal::HeaderMismatch);
                }
                self.blob_complete_chunk0(gid, &blob_ref).map(Mls::Chunk)
            }
        }
    }

    /// Spec 2.3 check 5e for entries that are not commits.
    fn reference_blob(&self, gid: &[u8; 32], env: &Envelope) -> LgResult<()> {
        match env.header.blob_ref {
            Some(blob_ref) => self.blob_reference(gid, &blob_ref),
            None => Ok(()),
        }
    }

    /// The queue where `p` has a live pending join (younger than 24 h; a stale row that nobody
    /// has swept yet does not count).
    pub(super) fn pending_queue(&self, gid: &[u8; 32], p: &[u8; 32]) -> LgResult<Option<u8>> {
        for queue in [QUEUE_MEMBER, QUEUE_OUTSIDER] {
            if let Some(bytes) = self.tx.get(LgTable::Join, &key(gid, &[&[queue], p]))?
                && JoinRow::decode(&bytes)?.receipt.is_none()
                && join_row_live(JoinRow::decode(&bytes)?.created_ms, self.now)
            {
                return Ok(Some(queue));
            }
        }
        Ok(None)
    }

    fn append_commit(
        &self,
        gid: &[u8; 32],
        head: &mut HeadRow,
        input: &CommitIn<'_>,
    ) -> LgResult<LogRow> {
        let CommitIn { env, mls, signer } = input;
        let header = &env.header;
        let by_admin = matches!(signer, Signer::Admin(_));
        let transfer_role = if let Lifecycle::Transfer(record) = &header.lifecycle {
            let Signer::Admin(p) = signer else {
                return Err(LgRefusal::Unauthorized);
            };
            Some(self.check_transfer(gid, head, record, p)?)
        } else {
            None
        };
        // 5a: authenticated data equals the envelope header.
        check_commit_aad(header, mls)?;
        // 5b: pacing and the commit cap C (admin included).
        let gap = if by_admin { ADMIN_COMMIT_GAP_MS } else { MEMBER_COMMIT_GAP_MS };
        let cap = self.host.config.commit_cap_24h.min(u32::try_from(RING_MAX).unwrap_or(u32::MAX));
        check_pacing(self.now, head.last_commit_at_ms, gap, &head.commits_24h, cap)?;
        // 5c: the join tie.
        let found = self.check_pending_adds(gid, head, header, by_admin)?;
        // Removals: leaves of the set only, never the owner; the admin ground needs an admin
        // commit, the leave ground a stored `leave`.
        let mut undo = Vec::with_capacity(header.removed.len());
        for (index, removal) in header.removed.iter().enumerate() {
            let duplicate =
                header.removed.get(..index).is_some_and(|b| b.iter().any(|r| r.p == removal.p));
            let row = self.pset(gid, &removal.p)?;
            let Some(row) = row.filter(|_| !duplicate) else {
                return Err(LgRefusal::CommitBadRemoves);
            };
            if row.role == ROLE_OWNER {
                return Err(LgRefusal::OwnerUnremovable);
            }
            let ground_ok = match removal.ground {
                RemoveGround::Admin | RemoveGround::Ban => by_admin,
                RemoveGround::Leave => row.leaving,
                RemoveGround::OwnSibling | RemoveGround::Rejoin => true,
            };
            if !ground_ok {
                return Err(LgRefusal::CommitBadRemoves);
            }
            undo.push((removal.p, row));
        }
        let adds = u32::try_from(header.added_p.len()).map_err(|_| LgRefusal::BadRequest)?;
        let removes = u32::try_from(undo.len()).map_err(|_| LgRefusal::BadRequest)?;
        if head.pset_count.saturating_add(adds).saturating_sub(removes) > LEAF_CAP {
            return Err(LgRefusal::LeafCap);
        }
        // 5e: the commit's own blob, and the Welcome of its adds (a complete pending blob).
        self.reference_blob(gid, env)?;
        match (header.added_p.is_empty(), header.welcome_ref) {
            (false, Some(welcome_ref)) => self.blob_reference(gid, &welcome_ref)?,
            (false, None) => return Err(LgRefusal::BlobMissing),
            (true, _) => {}
        }
        self.preflight_ban(gid, header)?;
        // 6: append; epoch + 1; leaf set and queues follow the cleartext header.
        let row = self.append_entry(gid, head, header.clone(), env.payload.clone())?;
        let seq = head.log_seq;
        self.accept_ban(gid, header, &row, seq, &head.join_pk)?;
        if let Some(welcome_ref) = header.welcome_ref {
            self.welcome_store(gid, seq, &welcome_ref, &header.added_p)?;
        }
        let admin_removal = self.apply_commit_roster(gid, head, header, &found, row.appended_ms)?;
        if let Some(join_pk) = &header.join_pk_new {
            head.join_pk.clone_from(join_pk);
        }
        head.voidable_seq = seq;
        head.voidable_epoch = head.epoch;
        head.undo_removed = undo;
        head.transfer_undo_role = u8::MAX;
        if let (Lifecycle::Transfer(record), Some(previous_role)) =
            (&header.lifecycle, transfer_role)
        {
            self.advance_authority(
                gid,
                head,
                env,
                &row,
                AuthorityChange::Transfer(*record.clone()),
            )?;
            self.set_role(gid, &record.body.old_owner_p, super::rows::ROLE_ADMIN)?;
            self.set_role(gid, &record.body.new_owner_p, ROLE_OWNER)?;
            head.transfer_undo_role = previous_role;
            self.save_lifecycle(env, head, &row, &record.body.old_owner_p)?;
        }
        head.epoch = head.epoch.checked_add(1).ok_or(LgRefusal::Internal)?;
        head.last_commit_at_ms = row.appended_ms;
        let mut ring = prune_ring(&head.commits_24h, row.appended_ms);
        ring.push(row.appended_ms);
        let excess = ring.len().saturating_sub(RING_MAX);
        head.commits_24h = ring.split_off(excess);
        if admin_removal {
            Self::hold_admin_removal(head, seq);
            self.maybe_roll(gid, head)?;
        }
        Ok(row)
    }

    fn apply_commit_roster(
        &self,
        gid: &[u8; 32],
        head: &mut HeadRow,
        header: &ramflux_crypto::large_group::EnvHeader,
        found: &[Option<u8>],
        appended_ms: u64,
    ) -> LgResult<bool> {
        for (p, queue) in header.added_p.iter().zip(found) {
            if let Some(queue) = queue {
                let row_key = key(gid, &[&[*queue], p]);
                let mut pending = JoinRow::decode(
                    &self.tx.get(LgTable::Join, &row_key)?.ok_or(LgRefusal::Internal)?,
                )?;
                let welcome_ref = header.welcome_ref.ok_or(LgRefusal::BlobMissing)?;
                self.set_join_decision(
                    gid,
                    p,
                    &mut pending,
                    ramflux_crypto::large_group::join_decision::JoinDecision::Joined {
                        commit_seq: head.log_seq,
                        welcome_ref,
                        epoch: head.epoch.checked_add(1).ok_or(LgRefusal::Internal)?,
                    },
                    header.post_id,
                )?;
                self.tx.put(LgTable::Join, &row_key, &pending.encode())?;
            }
            let member = PsetRow { role: ROLE_MEMBER, joined_ms: appended_ms, leaving: false };
            self.pset_insert(gid, head, p, &member)?;
        }
        let mut admin_removal = false;
        for removal in &header.removed {
            let was_leaf = self.pset_remove(gid, head, &removal.p)?.is_some();
            self.set_role(gid, &removal.p, ROLE_MEMBER)?;
            let forced = matches!(removal.ground, RemoveGround::Admin | RemoveGround::Ban);
            if was_leaf && forced {
                self.tomb_record(gid, &removal.p, head.log_seq)?;
            }
            admin_removal |= forced;
        }
        Ok(admin_removal)
    }

    fn check_pending_adds(
        &self,
        gid: &[u8; 32],
        head: &HeadRow,
        header: &ramflux_crypto::large_group::EnvHeader,
        by_admin: bool,
    ) -> LgResult<Vec<Option<u8>>> {
        let genesis = Genesis::decode(&head.genesis)?;
        let mut found = Vec::with_capacity(header.added_p.len());
        for (index, p) in header.added_p.iter().enumerate() {
            let duplicate = header.added_p.get(..index).is_some_and(|before| before.contains(p));
            if duplicate || self.pset(gid, p)?.is_some() {
                return Err(LgRefusal::CommitBadAdds);
            }
            let nonce = header.added_nonces.get(index).ok_or(LgRefusal::CommitBadAdds)?;
            let (_, pending) = self.find_join(gid, p)?.ok_or(LgRefusal::CommitBadAdds)?;
            if pending.request_nonce != *nonce || pending.receipt.is_some() {
                return Err(LgRefusal::CommitBadAdds);
            }
            found.push(self.pending_queue(gid, p)?);
        }
        join_tie(&found, genesis.approval, by_admin)?;
        Ok(found)
    }

    /// `leave{P}`: the leaver gets no more tokens at once; its leaf goes with the next commit that
    /// removes it (ground `leave`). A leaver older than 24 h is listed for the coalesced roll.
    fn append_leave(
        &self,
        gid: &[u8; 32],
        head: &mut HeadRow,
        env: &Envelope,
        signer: &Signer,
    ) -> LgResult<LogRow> {
        let Signer::Leaver(p) = signer else {
            return Err(LgRefusal::Unauthorized);
        };
        let mut row = self.pset(gid, p)?.ok_or(LgRefusal::Unauthorized)?;
        if row.role == ROLE_OWNER {
            return Err(LgRefusal::OwnerMustTransfer);
        }
        if row.leaving {
            return Err(LgRefusal::BadRequest);
        }
        let entry = self.append_entry(gid, head, env.header.clone(), env.payload.clone())?;
        row.leaving = true;
        self.tx.put(LgTable::Pset, &key(gid, &[p]), &row.encode())?;
        if self.now.saturating_sub(row.joined_ms) >= super::check::DAY_MS {
            Self::hold_leave(head, head.log_seq, self.now);
        }
        Ok(entry)
    }

    /// `void{seq}` by an admin: only the head commit; the epoch returns to the voided commit's
    /// epoch and the leaf set to what it was before it. No row is rewritten; the joins the commit
    /// consumed are not restored (those joiners ask again).
    fn append_void(&self, gid: &[u8; 32], head: &mut HeadRow, env: &Envelope) -> LgResult<LogRow> {
        let target = parse_void_payload(&env.payload).map_err(|_| LgRefusal::BadRequest)?;
        if target == 0 || target != head.voidable_seq || env.header.epoch != head.epoch {
            return Err(LgRefusal::Stale { epoch: head.epoch });
        }
        let bytes = self
            .tx
            .get(LgTable::Log, &key(gid, &[&target.to_be_bytes()]))?
            .ok_or(LgRefusal::NotFound)?;
        let voided = Envelope::decode(&LogRow::decode(&bytes)?.envelope)?;
        self.undo_ban(gid, head, &voided.header)?;
        let entry = self.append_entry(gid, head, env.header.clone(), env.payload.clone())?;
        for p in &voided.header.added_p {
            self.pset_remove(gid, head, p)?;
        }
        for (p, row) in std::mem::take(&mut head.undo_removed) {
            self.pset_insert(gid, head, &p, &row)?;
            self.set_role(gid, &p, row.role)?;
        }
        if let Lifecycle::Transfer(record) = &voided.header.lifecycle {
            self.undo_transfer(gid, head, record)?;
        }
        self.welcome_discard(gid, target)?;
        head.epoch = head.voidable_epoch;
        head.voidable_seq = 0;
        Ok(entry)
    }

    /// Sign expired requests after 24 h; retain bounded outcomes for seven days and recount.
    pub(super) fn expire_joins(
        &self,
        gid: &[u8; 32],
        head: &mut HeadRow,
        queue: u8,
    ) -> LgResult<()> {
        let prefix = key(gid, &[&[queue]]);
        let rows = self.tx.scan(
            LgTable::Join,
            &prefix,
            &prefix,
            usize::try_from(super::check::JOIN_QUEUE_MAX).unwrap_or(1_000).saturating_add(1),
        )?;
        let mut left = 0_u32;
        for (row_key, value) in rows {
            let mut row = JoinRow::decode(&value)?;
            if self.now.saturating_sub(row.created_ms) >= 7 * super::check::DAY_MS {
                self.tx.del(LgTable::Join, &row_key)?;
                continue;
            }
            if row.receipt.is_none() && super::check::join_expired(row.created_ms, self.now) {
                let p: [u8; 32] = row_key
                    .get(prefix.len()..)
                    .and_then(|v| v.try_into().ok())
                    .ok_or(LgRefusal::Internal)?;
                let expired_at = row.created_ms.saturating_add(super::check::JOIN_TTL_MS);
                self.set_join_decision(
                    gid,
                    &p,
                    &mut row,
                    ramflux_crypto::large_group::join_decision::JoinDecision::Expired {
                        expired_at,
                    },
                    [0; 16],
                )?;
                self.tx.put(LgTable::Join, &row_key, &row.encode())?;
            }
            left = left.saturating_add(1);
        }
        if queue == QUEUE_MEMBER {
            head.pending_member = left;
        } else {
            head.pending_outsider = left;
        }
        Ok(())
    }
}
