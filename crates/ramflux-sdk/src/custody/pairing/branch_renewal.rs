// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The primary's sealed renewal prepare/submit/ack owner. Ordinary head writers stay fenced.
use super::{activate, publication::decode_head_candidate, refresh_owner};
use crate::{
    SdkError,
    custody::{self, PrimaryVault},
};
use ramflux_protocol::{
    canonical_json_bytes,
    custody::{CustodyAuthority, DeviceRef, Publication, decode_epoch, object_hash},
};
use ramflux_storage::{AccountDb, HeadRow};
use std::path::Path;

#[derive(serde::Serialize)]
struct Ack<'a> {
    record_hash: &'a str,
    device_set_epoch: u64,
}
pub(crate) struct PrepareOptions<'a> {
    pub current: &'a CustodyAuthority,
    pub now: u64,
    pub drained: &'a refresh_owner::DrainedRefreshOwner,
    pub allow_mobile_upgrade: bool,
}
fn pending() -> SdkError {
    SdkError::PairingCode("PublicationPending")
}
fn local_ref(account: &custody::BornAccount) -> Result<DeviceRef, SdkError> {
    let id = account.local_device_id()?;
    let row =
        account.record().body.devices.iter().find(|d| d.device_id == id).ok_or_else(pending)?;
    Ok(DeviceRef {
        account_anchor: account.record().body.account_anchor.clone(),
        device_id: id.into(),
        device_epoch: row.device_epoch,
    })
}
fn existing_renewal_head(
    db: &AccountDb,
    account: &custody::BornAccount,
    current: &CustodyAuthority,
    now: u64,
) -> Result<Option<Publication>, SdkError> {
    let Some(head) = db.pairing_head()? else {
        return Ok(None);
    };
    if !matches!(head.kind.as_str(), "head_update" | "layer_update" | "revoke" | "branch_renewal") {
        return Err(pending());
    }
    let candidate = decode_head_candidate(&head.candidate)?;
    let current_hash = object_hash(&current.publication.record)?;
    if head.kind == "branch_renewal"
        && (head.base_record_hash == current_hash || head.candidate_hash == current_hash)
        && ramflux_crypto::custody::verify_record(
            &candidate.record,
            now,
            candidate.compacted_ids.as_deref(),
            None,
        )?
        .authorize(&local_ref(account)?, "register", now)
        .is_ok()
    {
        return Ok(Some(candidate));
    }
    // Another usable current candidate keeps priority. A never-submitted expired layer
    // or an unknown expired publication is retained by the supersession slot instead.
    if head.kind != "branch_renewal"
        && candidate
            .record
            .body
            .devices
            .iter()
            .find(|d| d.device_id == account.local_device_id().unwrap_or(""))
            .and_then(|d| d.branch_certificate.as_ref())
            .is_some_and(|c| c.body.expires_at > now)
    {
        return Err(pending());
    }
    Ok(None)
}
/// Prepare one immutable replacement, persisting the signing floor before signing and the
/// source continuity owner before retiring any old journal. No network runs under these locks.
pub(crate) fn prepare(
    root: &Path,
    db: &AccountDb,
    vault: &dyn PrimaryVault,
    options: &PrepareOptions<'_>,
) -> Result<Publication, SdkError> {
    let current = options.current;
    let now = options.now;
    let generations = crate::bus::backup_jobs::generation_lock::GenerationLocks::for_root(root)?;
    let _generation = generations.try_acquire(&db.local_account_id)?.ok_or_else(pending)?;
    let _lock = activate::authority_lock(root, &db.local_account_id)?;
    options.drained.require(root, db)?;
    let account = custody::load_data_account(root, &db.local_account_id, now)?;
    refresh_owner::prepare_marker_capacity(root, db, now)?;
    let source = refresh_owner::validate_maintenance_source(root, db, &account, vault, now)?;
    let verified = account.renewal_base(&source, current, vault, now)?;
    let lease = account.renewal_primary_lease(vault, &source)?;
    if let Some(candidate) = existing_renewal_head(db, &account, current, now)? {
        return Ok(candidate);
    }
    let (range, mut accepted) = decode_epoch(verified.envelope().body.device_set_epoch)?;
    if let Some(head) = db.pairing_head()? {
        let old = decode_head_candidate(&head.candidate)?;
        let (old_range, issued) = decode_epoch(old.record.body.device_set_epoch)?;
        if old_range != range
            || old.record.body.master_certificate != verified.envelope().body.master_certificate
        {
            return Err(pending());
        }
        accepted = accepted.max(issued);
    }
    let revision = db.reserve_custody_revision(
        &object_hash(&verified.envelope().body.master_certificate)?,
        range,
        accepted,
    )?;
    let record = if options.allow_mobile_upgrade
        && custody::primary_lacks_mobile_delete_capability(verified.envelope())
    {
        lease.upgrade_mobile_primary_delete_capability_at_revision(&verified, now, revision)?
    } else {
        lease.renew_branches(&verified, now, revision)?
    };
    let publication =
        Publication { record, compacted_ids: current.publication.compacted_ids.clone() };
    let reference = local_ref(&account)?;
    let head = HeadRow {
        account_id: db.local_account_id.clone(),
        operation_id: ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
        invitation_id: None,
        generation: 1,
        kind: "branch_renewal".into(),
        base_record_hash: object_hash(&current.publication.record)?,
        base_epoch: current.publication.record.body.device_set_epoch,
        publisher_ref: canonical_json_bytes(&reference)?,
        candidate: canonical_json_bytes(&publication)?,
        candidate_hash: object_hash(&publication.record)?,
        state: "prepared".into(),
        ack: None,
        recipient_ref: None,
        revoked_ref: None,
        created_at: now,
    };
    refresh_owner::stage_renewal(
        root,
        db,
        vault,
        refresh_owner::RenewalStage {
            authority: &CustodyAuthority {
                publication: publication.clone(),
                custodian_publication: None,
            },
            candidate: &head,
            now,
            base: current,
        },
    )?;
    Ok(publication)
}
/// Submitted is durable before the socket is opened. Retries keep identical candidate bytes.
pub(crate) fn mark_submitted(db: &AccountDb, hash: &str) -> Result<(), SdkError> {
    let head = db.pairing_head()?.ok_or_else(pending)?;
    if head.kind != "branch_renewal" || head.candidate_hash != hash {
        return Err(pending());
    }
    if head.state == "prepared" {
        let mut next = head.clone();
        next.state = "submitted".into();
        refresh_owner::advance_renewal(db, &head, &next, None)?;
    }
    Ok(())
}
/// A real Publish ACK or an independently read exact native head is the only ACK source.
pub(crate) fn acknowledge(root: &Path, db: &AccountDb, hash: &str) -> Result<(), SdkError> {
    let _lock = activate::authority_lock(root, &db.local_account_id)?;
    let head = db.pairing_head()?.ok_or_else(pending)?;
    if head.kind != "branch_renewal" || head.candidate_hash != hash {
        return Err(pending());
    }
    if head.state == "acknowledged" {
        return Ok(());
    }
    let publication = decode_head_candidate(&head.candidate)?;
    let mut next = head.clone();
    next.state = "acknowledged".into();
    next.ack = Some(canonical_json_bytes(&Ack {
        record_hash: hash,
        device_set_epoch: publication.record.body.device_set_epoch,
    })?);
    let pins = custody::remember_refresh_observation(
        root,
        &db.local_account_id,
        &CustodyAuthority { publication: publication.clone(), custodian_publication: None },
        custody::network_now()?,
    )?;
    refresh_owner::advance_renewal(db, &head, &next, Some(&pins))
}
