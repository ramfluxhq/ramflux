// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Session-scoped resume inspection and bounded durable cleanup recovery.
use super::{
    AttachmentBackend, AttachmentLedgerError, AttachmentOwner, AttachmentReservation,
    AttachmentReservationState, BackendSegment, ContentManifest, OwnerAdmissionError,
    QualifiedOwner, publication, segment_spec,
};
use crate::relay::attachment::backend::LocalAttachmentBackend;
use ramflux_protocol::attachment_wire::{AttachmentAccountStatus, AttachmentUploadStatus};

/// Exact immutable upload identity expected by the resuming sender.
pub struct AttachmentCheckpoint {
    pub upload_id: [u8; 32],
    pub object_id: [u8; 32],
    pub manifest_hash: [u8; 32],
    pub payload_generation: u64,
    pub index: u32,
}

impl super::super::super::ScopedGrantRegistry {
    /// # Errors
    /// Refuses unreadable accounting or an invalid authenticated account anchor.
    pub fn account_status_after_authentication(
        &self,
        requester: &QualifiedOwner,
    ) -> Result<AttachmentAccountStatus, AttachmentLedgerError> {
        let owner = AttachmentOwner::from_authenticated_session(&requester.account_anchor)?;
        self.ledger.account_status(&owner)
    }

    /// Rechecks the upload fence and reconciles bytes before returning durable slice bits.
    /// # Errors
    /// Refuses foreign uploads, substituted identities, stale generations, expiry and busy I/O.
    pub fn checkpoint_after_authentication(
        &self,
        requester: &QualifiedOwner,
        query: &AttachmentCheckpoint,
        backend: &LocalAttachmentBackend,
        now: u64,
    ) -> Result<AttachmentUploadStatus, OwnerAdmissionError> {
        let owner = AttachmentOwner::from_authenticated_session(&requester.account_anchor)?;
        let _lease = self.acquire_upload(query.upload_id, true)?;
        let record = self.ledger.reservation(&owner, &query.upload_id)?;
        check_record(&record, query, now)?;
        let spec = segment_spec(&record, u64::from(query.index))?;
        let status = backend.checkpoint(&spec).map_err(publication)?;
        // Cleanup/expiry may fence the ledger while physical reconciliation runs.
        check_record(&self.ledger.reservation(&owner, &query.upload_id)?, query, now)?;
        let mut received_bytes = 0_u64;
        for bit in 0..spec.length().div_ceil(u64::from(spec.chunk_bytes())) {
            if status.received & (1 << bit) != 0 {
                received_bytes += (spec.length() - bit * u64::from(spec.chunk_bytes()))
                    .min(u64::from(spec.chunk_bytes()));
            }
        }
        Ok(AttachmentUploadStatus {
            state: if record.state == AttachmentReservationState::Committed {
                "committed"
            } else {
                "pending"
            }
            .into(),
            payload_generation: record.pending_generation,
            index: query.index,
            received_bitmap: status.received,
            received_bytes,
            segment_length: spec.length(),
            network_chunk_bytes: spec.chunk_bytes(),
            lease_until: record.lease_until,
            lease_hard_until: record.lease_hard_until,
            expires_at: record.expires_at,
        })
    }

    /// One bounded expiry/debt turn. Failed backend cleanup stays charged and is retried.
    /// # Errors
    /// Refuses unreadable ledger state. Individual busy/failed erasures retain their debt.
    pub fn cleanup_turn(
        &self,
        backend: &dyn AttachmentBackend,
        now: u64,
        after: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, AttachmentLedgerError> {
        self.ledger.gc_due(now, 64)?;
        let page = self.ledger.debt_page(after, 8)?;
        for record in page.jobs {
            let owner = AttachmentOwner::from_authenticated_session(&record.owner)?;
            let result = self.reclaim_upload(&owner, &record.upload_id, backend);
            if let Err(error) = result {
                tracing::debug!(%error, "attachment cleanup debt retained");
            }
        }
        Ok(page.next)
    }

    fn reclaim_upload(
        &self,
        owner: &AttachmentOwner,
        upload: &[u8; 32],
        backend: &dyn AttachmentBackend,
    ) -> Result<(), OwnerAdmissionError> {
        let _lease = self.acquire_upload(*upload, true)?;
        self.ledger.reclaim(owner, upload, |record| {
            if record.manifest_hash.is_none() {
                return Ok(());
            }
            let manifest = ContentManifest::decode_signed(&record.manifest_bytes)
                .map_err(|_| AttachmentLedgerError::State)?;
            let count = manifest
                .manifest()
                .layout
                .dimensions()
                .map_err(|_| AttachmentLedgerError::State)?
                .0;
            for index in 0..count {
                let spec =
                    BackendSegment::from_manifest(&manifest, record.pending_generation, index)
                        .map_err(|_| AttachmentLedgerError::State)?;
                backend.delete(&spec).map_err(|_| AttachmentLedgerError::State)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Retire all scoped grants and reservations owned by `account_anchors` upon account deletion,
    /// cancelling active publication leases, fencing reservations into durable cleanup debt, and
    /// immediately reclaiming unheld backend chunks so owner quota totals drop to zero.
    ///
    /// # Errors
    /// Refuses oversized anchor batches, invalid anchor bounds, or storage failures.
    #[allow(
        clippy::too_many_lines,
        reason = "atomic owner retirement across live leases, scoped grants, reservations, debts, and totals"
    )]
    pub fn retire_owners(
        &self,
        account_anchors: &[String],
        backend: Option<&dyn AttachmentBackend>,
        now: u64,
    ) -> Result<u64, AttachmentLedgerError> {
        use crate::relay::attachment::{
            BeginError, DEADLINES, DEBTS, RECORDS, deadline, decode, encode,
            grants::{
                GRANTS, RegisteredAttachmentGrant, ScopedGrantState, admission::GRANT_OWNERS,
                clock, store,
            },
        };
        use redb::ReadableTable;
        use std::collections::BTreeSet;
        use std::sync::atomic::Ordering;

        if account_anchors.len() > 256 {
            return Err(AttachmentLedgerError::Capacity);
        }
        let mut owners = Vec::new();
        let mut anchor_set = BTreeSet::new();
        for anchor in account_anchors {
            if !anchor.is_empty() {
                owners.push(AttachmentOwner::from_authenticated_session(anchor)?);
                anchor_set.insert(anchor.as_str());
            }
        }
        if anchor_set.is_empty() {
            return Ok(0);
        }

        let mut retired_count = 0_u64;
        let mut uploads_to_reclaim = Vec::new();
        {
            let leases = self.leases.lock_until(self.deadline.as_ref())?;
            let tx =
                self.ledger.begin_write_until(self.deadline.as_ref()).map_err(|err| match err {
                    BeginError::Busy => AttachmentLedgerError::Capacity,
                    BeginError::Store(msg) => AttachmentLedgerError::Store(msg),
                })?;
            clock(&tx, now)?;
            let mut matching_grants = Vec::new();
            {
                let grant_owners = tx.open_table(GRANT_OWNERS).map_err(store)?;
                for entry in grant_owners.iter().map_err(store)? {
                    let (grant_id, owner_anchor) = entry.map_err(store)?;
                    if anchor_set.contains(owner_anchor.value()) {
                        matching_grants.push(grant_id.value().to_vec());
                    }
                }
            }
            {
                let mut grants = tx.open_table(GRANTS).map_err(store)?;
                for grant_key in matching_grants {
                    if let Ok(fixed_id) = <[u8; 32]>::try_from(grant_key.as_slice())
                        && let Some(active) = leases.get(&fixed_id)
                    {
                        for flag in active.iter().filter_map(std::sync::Weak::upgrade) {
                            flag.store(true, Ordering::Release);
                        }
                    }
                    let current = grants
                        .get(grant_key.as_slice())
                        .map_err(store)?
                        .map(|v| decode::<RegisteredAttachmentGrant>(v.value()))
                        .transpose()?;
                    if let Some(mut row) = current
                        && row.state != ScopedGrantState::Retired
                    {
                        row.state = ScopedGrantState::Retired;
                        grants
                            .insert(grant_key.as_slice(), encode(&row)?.as_slice())
                            .map_err(store)?;
                        retired_count = retired_count.saturating_add(1);
                    }
                }
            }
            {
                let mut records = tx.open_table(RECORDS).map_err(store)?;
                let mut deadlines = tx.open_table(DEADLINES).map_err(store)?;
                let mut debts = tx.open_table(DEBTS).map_err(store)?;
                for owner in &owners {
                    let len_bytes = u64::try_from(owner.0.len())
                        .map_err(|_| AttachmentLedgerError::Invalid)?
                        .to_be_bytes();
                    let mut prefix = len_bytes.to_vec();
                    prefix.extend_from_slice(owner.0.as_bytes());
                    let mut owner_rows = Vec::new();
                    for item in records.range(prefix.as_slice()..).map_err(store)? {
                        let (k, v) = item.map_err(store)?;
                        if !k.value().starts_with(prefix.as_slice()) {
                            break;
                        }
                        owner_rows.push((
                            k.value().to_vec(),
                            decode::<AttachmentReservation>(v.value())?,
                        ));
                    }
                    for (record_key, mut record) in owner_rows {
                        match record.state {
                            AttachmentReservationState::Pending => {
                                let dl = deadline(record.lease_until, &record_key);
                                deadlines.remove(dl.as_slice()).map_err(store)?;
                                record.state = AttachmentReservationState::DebtPending;
                                records
                                    .insert(record_key.as_slice(), encode(&record)?.as_slice())
                                    .map_err(store)?;
                                debts.insert(record_key.as_slice(), ()).map_err(store)?;
                                uploads_to_reclaim.push((owner.clone(), record.upload_id));
                                retired_count = retired_count.saturating_add(1);
                            }
                            AttachmentReservationState::Committed => {
                                if let Some(exp) = record.expires_at {
                                    let dl = deadline(exp, &record_key);
                                    deadlines.remove(dl.as_slice()).map_err(store)?;
                                }
                                record.state = AttachmentReservationState::DebtCommitted;
                                records
                                    .insert(record_key.as_slice(), encode(&record)?.as_slice())
                                    .map_err(store)?;
                                debts.insert(record_key.as_slice(), ()).map_err(store)?;
                                uploads_to_reclaim.push((owner.clone(), record.upload_id));
                                retired_count = retired_count.saturating_add(1);
                            }
                            AttachmentReservationState::DebtPending
                            | AttachmentReservationState::DebtCommitted => {
                                uploads_to_reclaim.push((owner.clone(), record.upload_id));
                            }
                            AttachmentReservationState::Released => {}
                        }
                    }
                }
            }
            tx.commit().map_err(store)?;
        }

        if let Some(backend) = backend {
            for (owner, upload_id) in uploads_to_reclaim {
                let _ = self.reclaim_upload(&owner, &upload_id, backend);
            }
        }
        Ok(retired_count)
    }
}

fn check_record(
    record: &AttachmentReservation,
    query: &AttachmentCheckpoint,
    now: u64,
) -> Result<(), OwnerAdmissionError> {
    if record.object_id != query.object_id
        || record.manifest_hash != Some(query.manifest_hash)
        || record.pending_generation != query.payload_generation
    {
        return Err(AttachmentLedgerError::Conflict.into());
    }
    match record.state {
        AttachmentReservationState::Pending => {
            crate::relay::attachment::quota::pending(record, now)?;
        }
        AttachmentReservationState::Committed
            if record.expires_at.is_some_and(|expiry| now < expiry) =>
        {
            record.require_bound_generation()?;
        }
        _ => return Err(AttachmentLedgerError::Expired.into()),
    }
    Ok(())
}
