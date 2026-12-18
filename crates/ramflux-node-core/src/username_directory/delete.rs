// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One closed request derives an abort and signed delete, committed in one protected transaction.
use super::{
    CheckpointError, CheckpointHead, DirectoryAuthority, META, Result, VerifiedReporter,
    WriterIdentity, canonical,
    checkpoint_group::{AppendGroup, BatchSeed},
    image::ImagePlan,
    storage,
    transitions::{self, ensure},
};
use ramflux_protocol::username_directory::{self as w, DirectoryCode as Code};
use redb::ReadableDatabase;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccountDeleteMeta {
    pub operation_id: String,
    pub directory_epoch: u64,
    pub username_vacated: bool,
    pub cooldown_until: Option<u64>,
    pub deleted_at: u64,
    pub witness_seq: u64,
    pub held_key: Option<w::HoldKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteHoldOverride {
    pub effective_hold_until: u64,
    pub hold_key: w::HoldKey,
    pub home: String,
}

impl DirectoryAuthority {
    pub(super) fn preempt_delete_if_needed(
        &mut self,
        writer: &WriterIdentity,
        reporter: &VerifiedReporter,
        phase: super::MutationPhase,
        operation: &w::UsernameOperation,
        profile: Option<&w::SignedIdentityProfileV2>,
    ) -> Result<bool> {
        if let Some(request) = self.witness.retained_delete_request(operation)? {
            self.delete_preempting_pending(writer, reporter, &w::encode(&request)?)?;
            return Ok(true);
        }
        if phase == super::MutationPhase::Reserve
            && let Some(root) = self.current_root(&reporter.root)?
            && root.pending_operation_id.is_some()
        {
            super::center::verify_profile(reporter, operation, profile, Some(&root.profile))?;
            let head = self.head();
            let request = w::DeletePreemptingPending {
                tx_id: operation.body.operation_id.clone(),
                operation: operation.clone(),
                expected_head: w::ExpectedHead { lsn: head.lsn, digest: head.digest },
                requested_time: operation.body.issued_at,
            };
            self.delete_preempting_pending(writer, reporter, &w::encode(&request)?)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Whole-request retry lookup precedes stale-head and operation freshness checks.
    /// The returned result is private until primary application and fenced publication.
    /// # Errors
    /// Refuses changed retries, stale heads, invalid signatures, overflow or exhausted capacity.
    pub fn delete_preempting_pending(
        &mut self,
        writer: &WriterIdentity,
        reporter: &VerifiedReporter,
        bytes: &[u8],
    ) -> Result<w::BatchRow> {
        let request: w::DeletePreemptingPending = w::decode(bytes)?;
        let time = self.witness.sample_time()?;
        self.fence.check_ready(writer, &self.head(), time)?;
        ensure(
            request.operation.body.principal_commitment == reporter.root
                && time.wall < reporter.expires_at,
            Code::OwnershipMismatch,
        )?;
        if let Some(row) = self.witness.delete_batch_retry(bytes)? {
            ensure(row.root == reporter.root, Code::OwnershipMismatch)?;
            return Ok(row);
        }
        // Retry lookup persists a newer safe clock. Append must use a fresh sample,
        // with the same writer and reporting authority rechecked after that write.
        let time = self.witness.sample_time()?;
        self.fence.check_ready(writer, &self.head(), time)?;
        ensure(time.wall < reporter.expires_at, Code::AuthenticationRequired)?;
        let expected = self.head();
        ensure(
            request.expected_head.lsn == expected.lsn
                && request.expected_head.digest == expected.digest,
            Code::StaleEpoch,
        )?;
        ensure(
            request.requested_time <= time.wall
                && time.wall.saturating_sub(request.requested_time) <= 300,
            Code::Replay,
        )?;
        ramflux_crypto::username_directory::verify_operation(&reporter.master, &request.operation)?;
        let mut abort = ImagePlan::new(&self.witness.db);
        let root =
            abort.root(&reporter.root)?.ok_or(CheckpointError::Directory(Code::StaleEpoch))?;
        let pending =
            root.pending_operation_id.ok_or(CheckpointError::Directory(Code::OperationPending))?;
        let mut preimage = b"delete_preempting_pending/abort".to_vec();
        for id in [&request.tx_id, &pending] {
            preimage.extend(
                ramflux_protocol::decode_base64url(id)
                    .map_err(|_| CheckpointError::Directory(Code::Replay))?,
            );
        }
        let abort_id = ramflux_protocol::encode_base64url(blake3::hash(&preimage).as_bytes());
        ensure(abort_id != request.tx_id, Code::Replay)?;
        transitions::abort(&mut abort, &reporter.root, &pending, time.wall)?;
        let mut delete = abort.fork();
        let details = delete.detail_count(&reporter.root)?;
        transitions::reserve(&mut delete, reporter, &request.operation, time.wall, details, None)?;
        transitions::commit(&mut delete, reporter, &request.operation, time.wall)?;
        let deltas = vec![
            w::CheckpointDelta {
                kind: w::DeltaKind::Abort,
                tx_id: abort_id,
                writer_incarnation: writer.incarnation.clone(),
                clock_floor: time.wall,
                operation: None,
                rows: abort.finish(),
            },
            w::CheckpointDelta {
                kind: w::DeltaKind::Commit,
                tx_id: request.tx_id.clone(),
                writer_incarnation: writer.incarnation.clone(),
                clock_floor: time.wall,
                operation: Some(request.operation),
                rows: delete.finish(),
            },
        ];
        self.witness.append_group(AppendGroup {
            expected: &expected,
            deltas,
            root: &reporter.root,
            control: true,
            time,
            batch: Some(BatchSeed {
                request_hash: ramflux_protocol::encode_base64url(blake3::hash(bytes).as_bytes()),
            }),
        })?;
        self.fence.advancing_head();
        self.witness
            .delete_batch_retry(bytes)?
            .ok_or(CheckpointError::Directory(Code::DirectoryUnavailable))
    }

    pub(super) fn read_delete_meta(&self, root: &str) -> Result<Option<AccountDeleteMeta>> {
        let tx = self.witness.db.begin_read().map_err(storage)?;
        let meta = tx.open_table(META).map_err(storage)?;
        let key = format!("account_delete_meta:{root}");
        meta.get(key.as_str())
            .map_err(storage)?
            .map(|v| {
                ramflux_protocol::custody::decode(v.value(), 4096)
                    .map_err(|_| CheckpointError::Refused("account_delete_meta"))
            })
            .transpose()
    }

    pub(super) fn read_delete_hold_override(
        &self,
        skel: &str,
    ) -> Result<Option<DeleteHoldOverride>> {
        let tx = self.witness.db.begin_read().map_err(storage)?;
        let meta = tx.open_table(META).map_err(storage)?;
        let key = format!("delete_hold_override:{skel}");
        meta.get(key.as_str())
            .map_err(storage)?
            .map(|v| {
                ramflux_protocol::custody::decode(v.value(), 4096)
                    .map_err(|_| CheckpointError::Refused("delete_hold_override"))
            })
            .transpose()
    }

    pub(super) fn remove_delete_hold_override(
        &mut self,
        skel: &str,
        time: super::CheckpointTime,
    ) -> Result<()> {
        let key = format!("delete_hold_override:{skel}");
        self.witness.update_aux(time, |tx| {
            tx.open_table(META).map_err(storage)?.remove(key.as_str()).map_err(storage)?;
            Ok(())
        })
    }

    pub(super) fn clear_expired_hold_in_plan(
        plan: &mut ImagePlan<'_>,
        ov: &DeleteHoldOverride,
    ) -> Result<bool> {
        if plan.hold(&ov.hold_key)?.is_none() {
            return Ok(false);
        }
        plan.put_hold(&ov.hold_key, None)?;
        plan.put_due(
            &w::DueKey::Hold {
                at: ov.effective_hold_until,
                name: ov.hold_key.name.clone(),
                skeleton: ov.hold_key.skeleton.clone(),
            },
            None,
        )?;
        let credit_key =
            w::DueKey::HomeHoldCredit { at: ov.effective_hold_until, home: ov.home.clone() };
        if let Some(due_row) = plan.due(&credit_key)? {
            let next_row =
                if due_row.count > 1 { Some(w::DueRow { count: due_row.count - 1 }) } else { None };
            plan.put_due(&credit_key, next_row)?;
            transitions::bump(plan, &ov.home, w::Metric::HeldNames, -1)?;
        } else {
            super::cleanup::debit(
                plan,
                &w::CounterKey::Global { metric: w::Metric::HeldNames },
                1,
            )?;
        }
        Ok(true)
    }

    /// Irreversibly tombstone an account anchor upon verified mobile-primary deletion proof,
    /// vacating any active username into a cooldown hold and aborting any pending reservation.
    /// # Errors
    /// Refuses stale writers, invalid/non-mobile signatures, wrong homes and clock overflow.
    #[allow(clippy::too_many_lines, reason = "serialized witness account-delete")]
    pub fn delete_account(
        &mut self,
        writer: &WriterIdentity,
        reporter: &VerifiedReporter,
        authorization: &ramflux_protocol::custody::AccountDeleteAuthorizationV1,
        node_tombstone_committed_at: u64,
    ) -> Result<CheckpointHead> {
        let time = self.witness.sample_time()?;
        self.fence.check_ready(writer, &self.head(), time)?;
        ensure(time.wall < reporter.expires_at, Code::AuthenticationRequired)?;
        ensure(
            node_tombstone_committed_at <= ramflux_protocol::MAX_SAFE_JSON_INTEGER
                && node_tombstone_committed_at
                    <= time.wall.saturating_add(
                        ramflux_protocol::custody::ACCOUNT_DELETE_CLOCK_SKEW_SECONDS,
                    ),
            Code::ClockUnsafe,
        )?;
        ensure(
            authorization.body.account_anchor == reporter.root
                && authorization.body.home_node_id == reporter.home,
            Code::OwnershipMismatch,
        )?;
        ramflux_crypto::custody::verify_account_delete_authorization(
            authorization,
            node_tombstone_committed_at,
        )
        .map_err(|_| CheckpointError::Directory(Code::SignatureInvalid))?;
        ensure(
            authorization.custody_publication.record.body.master_certificate.body.master_public_key
                == reporter.master.to_base64url()
                && authorization.body.home_node_public_key == reporter.history.home().1,
            Code::OwnershipMismatch,
        )?;
        if let Some(existing) = self.current_root(&reporter.root)? {
            if existing.deleted {
                return Ok(self.witness.head());
            }
            if let Some(dec) = existing.receipt_decision {
                ensure(
                    node_tombstone_committed_at.saturating_add(
                        ramflux_protocol::custody::ACCOUNT_DELETE_CLOCK_SKEW_SECONDS,
                    ) >= dec.committed_at,
                    Code::Replay,
                )?;
            }
        }
        let hold_seconds = if authorization.body.release_username {
            self.delete_hold_seconds
        } else {
            super::MAX_DELETE_HOLD_SECONDS
        };
        let op_id_hash = ramflux_protocol::encode_base64url(
            blake3::hash(authorization.body.operation_id.as_bytes()).as_bytes(),
        );
        let auth_hash = super::transport::digest(authorization)?;
        let tombstone_profile_hash = super::transport::digest(&(
            "ramflux.account_delete.tombstone_profile.v1",
            &reporter.root,
            &authorization.body.operation_id,
        ))?;
        let mut plan = ImagePlan::new(&self.witness.db);
        let outcome = transitions::delete_account_root(
            &mut plan,
            reporter,
            transitions::AccountDeleteTransitionInput {
                operation_id_hash: op_id_hash,
                auth_hash: auth_hash.clone(),
                tombstone_profile_hash,
                now: time.wall,
                hold_seconds,
            },
        )?;
        let tx_id = super::transport::digest(&(
            "account_delete",
            &reporter.root,
            &auth_hash,
            outcome.directory_epoch,
        ))?;
        let delta = w::CheckpointDelta {
            kind: w::DeltaKind::Abort,
            tx_id,
            writer_incarnation: writer.incarnation.clone(),
            clock_floor: time.wall,
            operation: None,
            rows: plan.finish(),
        };
        let expected = self.witness.head();
        self.witness.append_at(&expected, delta, &reporter.root, true, time)?;
        self.fence.advancing_head();
        let new_head = self.witness.head();
        let cooldown_until = if outcome.vacated.is_some() {
            Some(transitions::after(time.wall, hold_seconds)?)
        } else {
            None
        };
        let meta_entry = AccountDeleteMeta {
            operation_id: authorization.body.operation_id.clone(),
            directory_epoch: outcome.directory_epoch,
            username_vacated: outcome.vacated.is_some(),
            cooldown_until,
            deleted_at: time.wall,
            witness_seq: new_head.lsn,
            held_key: outcome.vacated.as_ref().map(|(k, _)| k.clone()),
        };
        let meta_key = format!("account_delete_meta:{}", reporter.root);
        let override_entry = match (&outcome.vacated, cooldown_until) {
            (Some((hold_key, home)), Some(effective_hold_until))
                if hold_seconds != transitions::HOLD_SECONDS =>
            {
                Some((
                    format!("delete_hold_override:{}", hold_key.skeleton),
                    DeleteHoldOverride {
                        effective_hold_until,
                        hold_key: hold_key.clone(),
                        home: home.clone(),
                    },
                ))
            }
            _ => None,
        };
        self.witness.update_aux(time, |tx| {
            let mut meta = tx.open_table(META).map_err(storage)?;
            meta.insert(meta_key.as_str(), canonical(&meta_entry)?.as_slice()).map_err(storage)?;
            if let Some((ov_key, ov)) = &override_entry {
                meta.insert(ov_key.as_str(), canonical(ov)?.as_slice()).map_err(storage)?;
            }
            Ok(())
        })?;
        Ok(new_head)
    }
}
