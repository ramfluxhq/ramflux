// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Primary head writers (profile, revoke, enroll) share one pending-head fence.
//! Dormant and default-off: callers opt in; P18 wires native Publish.
use super::coordinator::validate_head_advance;
use crate::SdkError;
use crate::custody::{PrimaryVault, load_account, load_data_account, pending_head_fence_blocks};
use ramflux_crypto::custody::VerifiedRecord;
use ramflux_protocol::custody::{
    BranchCertificate, CustodyAuthority, DeviceRef, DeviceSet, Envelope, Publication, decode_epoch,
    encode_epoch, object_hash,
};
use ramflux_protocol::{canonical_json_bytes, parse_i_json};
use ramflux_storage::{AccountDb, HeadRow, TerminalRow};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

static GATES: OnceLock<Mutex<BTreeMap<String, Arc<Mutex<()>>>>> = OnceLock::new();

/// Every head mutation has an immutable durable candidate before network I/O.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadKind {
    Enroll,
    Profile,
    Revoke,
    /// The primary's own message-layer declaration, endorsed by a new native head.
    Layer(crate::custody::DeclarationValidity),
    /// Endorse a secondary's branch-signed renewal (`message_layer`) for the device named by
    /// `recipient_ref`. Journal kind stays `layer_update`; recipient ref is not persisted.
    SecondaryLayer,
}

/// Request for one fenced primary head write.
pub struct HeadWrite {
    pub account_id: String,
    pub operation_id: String,
    pub invitation_id: Option<String>,
    pub generation: u64,
    pub issuer_seq: u64,
    pub local_seq: u64,
    pub kind: HeadKind,
    pub publisher_ref: DeviceRef,
    pub local_ref: DeviceRef,
    pub recipient_ref: Option<DeviceRef>,
    pub revoked_id: Option<String>,
    pub certificate: Option<Envelope<BranchCertificate>>,
    /// The enrolling recipient's branch-signed layer declaration (SECONDARY-LAYER-01, enroll only).
    pub message_layer: Option<ramflux_protocol::custody::SignedLayerDeclaration>,
    pub display_name: Option<String>,
    pub now: u64,
    pub branch_vault_ref: String,
    pub data_vault_ref: String,
    pub primary_vault_ref: Option<String>,
}

/// Node persistence for a signed candidate. Tests inject the real router path.
pub trait NodeHeadPersist: Send + Sync {
    /// Persist `publication` and return the Published `record_hash`.
    ///
    /// # Errors
    /// Returns a pairing or local-bus error when the node refuses the candidate.
    fn persist_head(&self, publication: &Publication, now: u64) -> Result<String, SdkError>;
    /// Close only the ceremony proof connection after local role handback.
    /// Ordinary branch sessions have an independent owner and remain available.
    fn close_ceremony(&self) {}
}

/// Outcome of a published head.
#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use]
pub struct PublishedHead {
    pub record_hash: String,
    pub record: Envelope<DeviceSet>,
    pub epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HeadAck {
    record_hash: String,
    device_set_epoch: u64,
}

/// Publish one primary head through the pending-head fence.
///
/// # Errors
/// `Busy` when another operation holds the durable head, `PrimaryRequired` when the
/// caller is not the current primary, `submitted_required` when a publisher skips
/// submitted, or storage/crypto/node errors.
pub fn publish_head(
    db: &Mutex<AccountDb>,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
    persist: &dyn NodeHeadPersist,
) -> Result<PublishedHead, SdkError> {
    with_pending_head_fence(db, &write.account_id, &write.operation_id, || {
        publish_inside_fence(db, root, vault, write, persist, true)
    })
}

/// Ceremony publishers retain their acknowledged head until the recipient has installed it.
pub(crate) fn publish_ceremony_head(
    db: &Mutex<AccountDb>,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
    persist: &dyn NodeHeadPersist,
) -> Result<PublishedHead, SdkError> {
    with_pending_head_fence(db, &write.account_id, &write.operation_id, || {
        publish_inside_fence(db, root, vault, write, persist, false)
    })
}

/// Responder-only prepared→acknowledged using the stored `publisher_ref`.
///
/// # Errors
/// `submitted_required` when the local device is the publisher; `state` when no
/// prepared head exists; storage errors otherwise.
pub fn acknowledge_as_responder(
    db: &Mutex<AccountDb>,
    local_ref: &DeviceRef,
) -> Result<(), SdkError> {
    journal(db, |db| {
        let mut head = db.pairing_head()?.ok_or(SdkError::PairingField("state"))?;
        let publisher = decode_ref(&head.publisher_ref)?;
        validate_head_advance(&head.state, "acknowledged", &publisher, local_ref)?;
        let publication = decode_candidate(&head.candidate)?;
        head.ack = Some(ack_bytes(&head.candidate_hash, publication.record.body.device_set_epoch)?);
        head.state = "acknowledged".into();
        db.commit_pairing_head(&head)?;
        Ok(())
    })
}

/// Write adoption and atomically delete the acknowledged head.
/// `local_role` is derived from the stored head's publisher versus `write.local_ref`.
///
/// # Errors
/// Storage field errors when adoption or terminal cleanup is refused.
pub(crate) fn retire_prepared_head(
    db: &Mutex<AccountDb>,
    write: &HeadWrite,
    record_hash: &str,
    finished_at: u64,
) -> Result<(), SdkError> {
    journal(db, |db| retire_acknowledged(db, write, record_hash, finished_at))
}

fn publish_inside_fence(
    db: &Mutex<AccountDb>,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
    persist: &dyn NodeHeadPersist,
    retire: bool,
) -> Result<PublishedHead, SdkError> {
    let head = prepare_candidate(db, root, vault, write)?;
    let published = submit_and_ack(db, root, vault, write, persist, head)?;
    if retire {
        retire_prepared_head(db, write, &published.record_hash, write.now)?;
    }
    Ok(published)
}

/// Prepare and durably mark the exact candidate submitted before an asynchronous native send.
/// The frontend keeps its actual DB throughout the await; retry resumes this same journal.
pub(crate) fn prepare_head_submission(
    db: &Mutex<AccountDb>,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
) -> Result<Publication, SdkError> {
    prepare_submission(db, root, vault, write)
}

pub(crate) fn prepare_head_submission_in(
    db: &AccountDb,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
) -> Result<Publication, SdkError> {
    prepare_submission(db, root, vault, write)
}

/// Test seam: stop after the `prepared` row is durable, as a crash before the submitted commit.
#[cfg(test)]
pub(crate) fn stage_prepared_head(
    db: &AccountDb,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
) -> Result<HeadRow, SdkError> {
    with_pending_head_fence(db, &write.account_id, &write.operation_id, || {
        prepare_candidate(db, root, vault, write)
    })
}

fn prepare_submission(
    db: &impl Journal,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
) -> Result<Publication, SdkError> {
    with_pending_head_fence(db, &write.account_id, &write.operation_id, || {
        // One authority-lock scope and one signing lease cover the prepared commit, the re-read
        // and the submitted commit. Nothing is committed from a cached row after a reacquire.
        let lock = super::activate::authority_lock(root, &write.account_id)?;
        let (built, _lease) = prepare_candidate_leased(db, root, vault, write, &lock)?;
        let mut head = journal(db, |db| db.pairing_head()?.ok_or(SdkError::PairingField("state")))?;
        if head.operation_id != built.operation_id {
            return Err(head_changed("prepare_journal_operation"));
        }
        if head.candidate_hash != built.candidate_hash {
            return Err(head_changed("prepare_journal_candidate"));
        }
        if head.state == "prepared" {
            validate_head_advance("prepared", "submitted", &write.publisher_ref, &write.local_ref)?;
            head.state = "submitted".into();
            journal(db, |db| {
                db.commit_pairing_head(&head)?;
                Ok(())
            })?;
        }
        decode_candidate(&head.candidate)
    })
}

/// Discard a layer candidate that never left this device, serialized with the publication
/// gate and the authority lock so it cannot interleave with a submission.
pub(crate) fn discard_prepared_layer(
    db: &AccountDb,
    root: &Path,
    account_id: &str,
    operation_id: &str,
    candidate_hash: &str,
) -> Result<bool, SdkError> {
    let gate = account_gate(account_id);
    let _hold = match gate.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let _lock = super::activate::authority_lock(root, account_id)?;
    if let Some(head) = db.pairing_head()?
        && head.kind == "layer_update"
        && head.state == "prepared"
        && head.operation_id == operation_id
        && head.candidate_hash == candidate_hash
    {
        let candidate = decode_candidate(&head.candidate)?;
        let (range, revision) = decode_epoch(candidate.record.body.device_set_epoch)?;
        let _reserved = db.reserve_custody_revision(
            &object_hash(&candidate.record.body.master_certificate)?,
            range,
            revision,
        )?;
    }
    Ok(db.discard_prepared_layer_head(operation_id, candidate_hash)?)
}

/// Apply an exact own native observation after the network owner has released its work.
pub(crate) fn acknowledge_ceremony_in(
    db: &AccountDb,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
    authority: &CustodyAuthority,
) -> Result<PublishedHead, SdkError> {
    let acknowledgement_fence = super::activate::authority_lock(root, &write.account_id)?;
    let now = crate::custody::network_now()?;
    let verified = ramflux_crypto::custody::verify_publication(authority, now)?;
    let hash = object_hash(verified.envelope())?;
    let mut head = db.pairing_head()?.ok_or(SdkError::PairingField("state"))?;
    if head.operation_id != write.operation_id {
        return Err(head_changed("acknowledge_operation"));
    }
    if head.kind != kind_label(write.kind) {
        return Err(head_changed("acknowledge_kind"));
    }
    if !matches!(head.state.as_str(), "submitted" | "acknowledged") {
        return Err(head_changed("acknowledge_state"));
    }
    if head.candidate_hash != hash {
        return Err(head_changed("acknowledge_record"));
    }
    if canonical_json_bytes(&authority.publication)? != head.candidate {
        return Err(head_changed("acknowledge_publication"));
    }
    if decode_ref(&head.publisher_ref)? != write.local_ref {
        return Err(head_changed("acknowledge_stored_publisher"));
    }
    if write.publisher_ref != write.local_ref {
        return Err(head_changed("acknowledge_requested_publisher"));
    }
    validate_head_advance(&head.state, "acknowledged", &write.publisher_ref, &write.local_ref)?;
    head.state = "acknowledged".into();
    head.ack = Some(ack_bytes(&hash, verified.envelope().body.device_set_epoch)?);
    db.commit_pairing_head(&head)?;
    // refresh_authority takes its own file fence, so release this short acknowledgement fence first.
    drop(acknowledgement_fence);
    super::activate::refresh_authority(root, db, vault, &write.account_id, authority, now)?;
    Ok(PublishedHead {
        record_hash: hash,
        record: verified.envelope().clone(),
        epoch: verified.envelope().body.device_set_epoch,
    })
}

/// The signing lease (when a candidate is built or resumed) is returned so the caller keeps one
/// scope across the prepared and submitted commits. `_authority` proves the authority lock is held.
fn prepare_candidate_leased(
    db: &impl Journal,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
    _authority: &std::fs::File,
) -> Result<(HeadRow, Option<crate::custody::PrimarySigningLease>), SdkError> {
    let lease: Option<crate::custody::PrimarySigningLease>;
    let head = {
        if journal(db, |db| Ok(db.authority_refresh_pending()?))? {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        refuse_foreign_head(db, &write.operation_id)?;
        if let Some(head) = journal(db, |db| Ok(db.pairing_head()?))? {
            if head.kind != kind_label(write.kind) {
                return Err(SdkError::PairingCode("Busy"));
            }
            lease = Some(require_resume_primary(root, vault, write, &head)?);
            head
        } else {
            let account = load_account(root, &write.account_id, write.now)?;
            if write.kind == HeadKind::Enroll {
                super::require_enrollment_capacity(account.record())?;
            }
            if write.kind == HeadKind::Revoke
                && write.revoked_id.as_deref() == Some(write.local_ref.device_id.as_str())
            {
                // Native device management requires moving primary first. Do not
                // sign/journal an unusable self-revocation candidate.
                return Err(SdkError::PairingField("revoked_ref"));
            }
            let primary = if matches!(write.kind, HeadKind::Layer(_)) {
                require_layer_primary(&account, vault, &write.publisher_ref, &write.local_ref)?
            } else {
                require_primary(&account, vault, &write.publisher_ref, &write.local_ref)?
            };
            let (range, accepted) = decode_epoch(account.record().body.device_set_epoch)?;
            let master = object_hash(&account.record().body.master_certificate)?;
            let revision =
                journal(db, |db| Ok(db.reserve_custody_revision(&master, range, accepted)?))?;
            let record = match write.kind {
                HeadKind::Enroll => primary.enroll_device_at_revision(
                    account.verified(),
                    write.certificate.clone().ok_or(SdkError::PairingField("certificate"))?,
                    write.message_layer.clone().ok_or(SdkError::PairingField("message_layer"))?,
                    write.now,
                    revision,
                )?,
                HeadKind::Profile => {
                    let mut body = next_body(account.verified(), write.now, revision)?;
                    body.profile.display_name.clone_from(
                        write
                            .display_name
                            .as_ref()
                            .ok_or(SdkError::PairingField("display_name"))?,
                    );
                    primary.sign_record(body)?
                }
                HeadKind::Revoke => primary.revoke_device_at_revision(
                    account.verified(),
                    write.revoked_id.as_deref().ok_or(SdkError::PairingField("revoked_ref"))?,
                    write.now,
                    revision,
                )?,
                HeadKind::SecondaryLayer => {
                    let declaration = write
                        .message_layer
                        .clone()
                        .ok_or(SdkError::PairingField("message_layer"))?;
                    let target = write
                        .recipient_ref
                        .as_ref()
                        .ok_or(SdkError::PairingField("recipient_ref"))?;
                    primary.endorse_device_layer_at_revision(
                        account.verified(),
                        &target.device_id,
                        declaration,
                        write.now,
                        revision,
                    )?
                }
                HeadKind::Layer(validity) => {
                    if validity.issued_at != write.now {
                        return Err(SdkError::PairingField("issued_at"));
                    }
                    // `primary` is the one signing lease: it stays held until the prepared row
                    // below is committed, and the builder never takes a second lock.
                    let (_, branch) =
                        account.credentials(vault, &write.local_ref.device_id, write.now)?;
                    account
                        .candidate_message_layer_publication_leased(
                            root, &primary, &branch, validity, revision,
                        )?
                        .record
                }
            };
            crate::custody::remember_issued_layers(root, &write.account_id, &record)?;
            let head = prepared_head_row(&account, write, &record)?;
            journal(db, |db| {
                db.commit_pairing_head(&head)?;
                Ok(())
            })?;
            lease = Some(primary);
            head
        }
    };
    Ok((head, lease))
}

fn prepare_candidate(
    db: &impl Journal,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
) -> Result<HeadRow, SdkError> {
    let lock = super::activate::authority_lock(root, &write.account_id)?;
    Ok(prepare_candidate_leased(db, root, vault, write, &lock)?.0)
}

fn require_resume_primary(
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
    head: &HeadRow,
) -> Result<crate::custody::PrimarySigningLease, SdkError> {
    let publisher = decode_ref(&head.publisher_ref)?;
    if publisher != write.publisher_ref || publisher != write.local_ref {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    let account = load_data_account(root, &write.account_id, write.now)?;
    let current_hash = object_hash(account.record())?;
    if account.authority_blocked() {
        return Err(head_changed("prepare_resume_authority_fenced"));
    }
    if current_hash != head.base_record_hash && current_hash != head.candidate_hash {
        return Err(head_changed("prepare_resume_record"));
    }
    if matches!(write.kind, HeadKind::Layer(_)) {
        if account.local_layer_publisher_ref()? != publisher {
            return Err(SdkError::PairingCode("PrimaryRequired"));
        }
        return account.layer_primary(vault);
    }
    if account.local_device_id()? != publisher.device_id
        || account.record().body.master_certificate.body.primary_device_ref != publisher
    {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    account.group_primary(vault)
}

fn submit_and_ack(
    db: &impl Journal,
    root: &Path,
    vault: &dyn PrimaryVault,
    write: &HeadWrite,
    persist: &dyn NodeHeadPersist,
    mut head: HeadRow,
) -> Result<PublishedHead, SdkError> {
    let publication = decode_candidate(&head.candidate)?;
    let stored = decode_ref(&head.publisher_ref)?;
    if stored != write.publisher_ref || stored != write.local_ref {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    if head.state != "acknowledged" {
        {
            let _lock = super::activate::authority_lock(root, &write.account_id)?;
            head = journal(db, |db| db.pairing_head()?.ok_or(SdkError::PairingField("state")))?;
            if head.state == "prepared" {
                validate_head_advance("prepared", "submitted", &stored, &write.local_ref)?;
                head.state = "submitted".into();
                journal(db, |db| {
                    db.commit_pairing_head(&head)?;
                    Ok(())
                })?;
            }
        }
        if head.state != "acknowledged" {
            // No authority file lock (and no SQLite transaction) spans this call.
            let published = persist.persist_head(&publication, write.now)?;
            if published != head.candidate_hash {
                return Err(head_changed("submit_sync_returned_record"));
            }
            let _lock = super::activate::authority_lock(root, &write.account_id)?;
            validate_head_advance("submitted", "acknowledged", &stored, &write.local_ref)?;
            head.ack = Some(ack_bytes(&published, publication.record.body.device_set_epoch)?);
            head.state = "acknowledged".into();
            journal(db, |db| {
                db.commit_pairing_head(&head)?;
                Ok(())
            })?;
        }
    }
    let custodian_publication = load_data_account(root, &write.account_id, write.now)?
        .custodian_publication(root, write.now)?;
    journal(db, |db| {
        super::activate::refresh_authority(
            root,
            db,
            vault,
            &write.account_id,
            &CustodyAuthority { publication: publication.clone(), custodian_publication },
            write.now,
        )
    })?;
    Ok(PublishedHead {
        record_hash: head.candidate_hash,
        epoch: publication.record.body.device_set_epoch,
        record: publication.record,
    })
}

fn retire_acknowledged(
    db: &AccountDb,
    write: &HeadWrite,
    record_hash: &str,
    finished_at: u64,
) -> Result<(), SdkError> {
    let adoption = db.pairing_adoption()?.ok_or(SdkError::PairingField("record_hash"))?;
    if adoption.operation_id != write.operation_id || adoption.record_hash != record_hash {
        return Err(SdkError::PairingField("record_hash"));
    }
    if write.kind != HeadKind::Enroll {
        db.commit_ordinary_head_cleanup(&adoption)?;
        return Ok(());
    }
    let invitation_id =
        write.invitation_id.clone().ok_or(SdkError::PairingField("invitation_id"))?;
    db.commit_pairing_adoption_cleanup(
        &adoption,
        &TerminalRow {
            account_id: write.account_id.clone(),
            operation_id: write.operation_id.clone(),
            invitation_id,
            issuer_seq: write.issuer_seq,
            local_seq: write.local_seq,
            generation: write.generation,
            outcome: "completed".into(),
            record_hash: Some(record_hash.to_owned()),
            finished_at,
            cleanup: "done".into(),
        },
    )?;
    Ok(())
}

fn prepared_head_row(
    account: &crate::custody::BornAccount,
    write: &HeadWrite,
    record: &Envelope<DeviceSet>,
) -> Result<HeadRow, SdkError> {
    let recipient_ref = if write.kind == HeadKind::Enroll {
        Some(ref_bytes(
            write.recipient_ref.as_ref().ok_or(SdkError::PairingField("recipient_ref"))?,
        )?)
    } else {
        None
    };
    let revoked_ref = if write.kind == HeadKind::Revoke {
        let id = write.revoked_id.as_deref().ok_or(SdkError::PairingField("revoked_ref"))?;
        let entry = account
            .record()
            .body
            .devices
            .iter()
            .find(|device| device.device_id == id)
            .ok_or(SdkError::PairingField("revoked_ref"))?;
        Some(ref_bytes(&DeviceRef {
            account_anchor: account.record().body.account_anchor.clone(),
            device_id: id.into(),
            device_epoch: entry.device_epoch,
        })?)
    } else {
        None
    };
    Ok(HeadRow {
        account_id: write.account_id.clone(),
        operation_id: write.operation_id.clone(),
        invitation_id: write.invitation_id.clone(),
        generation: write.generation,
        kind: kind_label(write.kind).into(),
        base_record_hash: object_hash(account.record())?,
        base_epoch: account.record().body.device_set_epoch,
        publisher_ref: ref_bytes(&write.publisher_ref)?,
        candidate: canonical_json_bytes(&Publication {
            record: record.clone(),
            compacted_ids: None,
        })?,
        candidate_hash: object_hash(record)?,
        state: "prepared".into(),
        ack: None,
        recipient_ref,
        revoked_ref,
        created_at: write.now,
    })
}

fn require_layer_primary(
    account: &crate::custody::BornAccount,
    vault: &dyn PrimaryVault,
    publisher_ref: &DeviceRef,
    local_ref: &DeviceRef,
) -> Result<crate::custody::PrimarySigningLease, SdkError> {
    if publisher_ref != local_ref {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    let expected = account.local_layer_publisher_ref()?;
    if &expected != publisher_ref {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    account.layer_primary(vault)
}

fn require_primary(
    account: &crate::custody::BornAccount,
    vault: &dyn PrimaryVault,
    publisher_ref: &DeviceRef,
    local_ref: &DeviceRef,
) -> Result<crate::custody::PrimarySigningLease, SdkError> {
    if publisher_ref != local_ref {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    let primary = account.group_primary(vault)?;
    let expected = &account.record().body.master_certificate.body.primary_device_ref;
    if expected != publisher_ref {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    Ok(primary)
}

fn with_pending_head_fence<T>(
    db: &impl Journal,
    account_id: &str,
    operation_id: &str,
    write: impl FnOnce() -> Result<T, SdkError>,
) -> Result<T, SdkError> {
    let gate = account_gate(account_id);
    let _hold = match gate.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    refuse_foreign_head(db, operation_id)?;
    write()
}

fn refuse_foreign_head(db: &impl Journal, operation_id: &str) -> Result<(), SdkError> {
    journal(db, |db| {
        if journal(db, |db| {
            Ok(db.pairing_head()?.is_none()
                && super::refresh_owner::operation_retired(db, operation_id)?)
        })? {
            return Err(head_changed("prepare_retired_operation"));
        }
        let pending = db.pairing_head()?.map(|head| head.operation_id);
        if pending_head_fence_blocks(pending.as_deref(), operation_id) {
            Err(SdkError::PairingCode("Busy"))
        } else {
            Ok(())
        }
    })
}

pub(crate) fn head_changed(reason: &'static str) -> SdkError {
    tracing::debug!(
        stage = "pairing_approval_publication",
        reason,
        "pairing publication head changed"
    );
    SdkError::PairingCode("HeadChanged")
}

fn account_gate(account_id: &str) -> Arc<Mutex<()>> {
    let mut map = match GATES.get_or_init(|| Mutex::new(BTreeMap::new())).lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    Arc::clone(map.entry(account_id.to_owned()).or_insert_with(|| Arc::new(Mutex::new(()))))
}

trait Journal {
    fn apply<T>(&self, body: impl FnOnce(&AccountDb) -> Result<T, SdkError>)
    -> Result<T, SdkError>;
}
impl Journal for AccountDb {
    fn apply<T>(
        &self,
        body: impl FnOnce(&AccountDb) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        body(self)
    }
}
impl Journal for Mutex<AccountDb> {
    fn apply<T>(
        &self,
        body: impl FnOnce(&AccountDb) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        let held = self.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        body(&held)
    }
}
fn journal<T>(
    db: &impl Journal,
    body: impl FnOnce(&AccountDb) -> Result<T, SdkError>,
) -> Result<T, SdkError> {
    db.apply(body)
}

fn next_body(current: &VerifiedRecord, now: u64, reserved: u64) -> Result<DeviceSet, SdkError> {
    let mut body = current.envelope().body.clone();
    let (range, revision) = decode_epoch(body.device_set_epoch)?;
    if now < body.issued_at || reserved <= revision {
        return Err(SdkError::PairingField("issued_at"));
    }
    body.device_set_epoch = encode_epoch(range, reserved)?;
    body.previous_record_hash = Some(object_hash(current.envelope())?);
    body.issued_at = now;
    Ok(body)
}

fn kind_label(kind: HeadKind) -> &'static str {
    match kind {
        HeadKind::Enroll => "enroll",
        HeadKind::Profile => "head_update",
        HeadKind::Revoke => "revoke",
        HeadKind::Layer(_) | HeadKind::SecondaryLayer => "layer_update",
    }
}

/// The journal's stored candidate, through the one registered decode site.
pub(crate) fn decode_head_candidate(bytes: &[u8]) -> Result<Publication, SdkError> {
    decode_candidate(bytes)
}

fn decode_candidate(bytes: &[u8]) -> Result<Publication, SdkError> {
    let value: Publication =
        parse_i_json(bytes).map_err(|_| SdkError::PairingField("candidate"))?;
    Ok(value)
}

fn decode_ref(bytes: &[u8]) -> Result<DeviceRef, SdkError> {
    let value: DeviceRef =
        parse_i_json(bytes).map_err(|_| SdkError::PairingField("publisher_ref"))?;
    Ok(value)
}

fn ref_bytes(value: &DeviceRef) -> Result<Vec<u8>, SdkError> {
    Ok(canonical_json_bytes(value)?)
}

fn ack_bytes(record_hash: &str, device_set_epoch: u64) -> Result<Vec<u8>, SdkError> {
    Ok(canonical_json_bytes(&HeadAck { record_hash: record_hash.to_owned(), device_set_epoch })?)
}

#[cfg(test)]
#[path = "publication/tests.rs"]
mod tests;
