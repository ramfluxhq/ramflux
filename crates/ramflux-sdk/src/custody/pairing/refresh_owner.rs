// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Closed, device-local redo owner for authority refreshes over one selected data generation.
use super::{
    activate, full_generation,
    install_store::{self, Install},
};
use crate::{SdkError, custody};
use ramflux_protocol::{
    canonical_json_bytes,
    custody::{CustodyAuthority, object_hash},
    parse_i_json,
};
use ramflux_storage::{AccountDb, AccountIndex, AdoptionRow, AuthorityRefreshCommit, HeadRow};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

mod head_witness;
use head_witness::HeadWitness;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    root: PathBuf,
    database: PathBuf,
    objects: String,
    manifest_hash: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Source {
    CompletedBaseline { installed: Option<Box<Install>> },
    InterruptedRefresh { install: Box<Install>, head: Option<Box<HeadWitness>> },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Captured,
    TargetReady,
    MarkerLinked,
    AuthorityDurable,
    AdoptionDurable,
    InstalledDurable,
    Complete,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Provenance {
    Observed,
    PublicationOwned,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owners {
    authority_hash: String,
    adoption: Option<AdoptionRow>,
    installed: Option<Install>,
    pending: Option<Install>,
    head: Option<HeadWitness>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Handover {
    repair_id: String,
    revision: u64,
    account_id: String,
    source: Source,
    selection: Selection,
    owners: Owners,
    target: Install,
    target_adoption: AdoptionRow,
    authority: CustodyAuthority,
    provenance: Provenance,
    target_head: Option<HeadWitness>,
    phase: Phase,
    retired_head: Option<HeadWitness>,
    pins: ramflux_crypto::custody::AuthorityPins,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "owner", rename_all = "snake_case", deny_unknown_fields)]
enum Slot {
    InstallHandover(Box<Handover>),
    HeadSupersession(Box<HeadSupersession>),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadSupersession {
    selection: Selection,
    previous: Option<HeadWitness>,
    candidate: HeadWitness,
    retired: bool,
    pins: ramflux_crypto::custody::AuthorityPins,
}
fn pending() -> SdkError {
    SdkError::PairingCode("PublicationPending")
}
fn fresh() -> Result<String, SdkError> {
    Ok(ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?))
}
fn selection(root: &Path, db: &AccountDb) -> Result<Selection, SdkError> {
    // Unlock repairs run before the supervisor marks the account active in the index.
    // The selected live writer proves authenticated data access; a historical reader cannot.
    let _ = db.pairing_admission_reader().renewal_head_for(root, &db.local_account_id)?;
    let selected = AccountIndex::open(root)?.account_generation_selection(&db.local_account_id)?;
    let actual = std::fs::canonicalize(&db.path)?;
    if !matches!(selected.account.account_state.as_str(), "active" | "locked")
        || actual != std::fs::canonicalize(root.join(&selected.account.db_relative_path))?
        || std::fs::canonicalize(db.account_index_root())? != std::fs::canonicalize(root)?
    {
        return Err(pending());
    }
    Ok(Selection {
        root: std::fs::canonicalize(root)?,
        database: actual,
        objects: selected.account.object_dir_relative_path,
        manifest_hash: selected.manifest_json.as_ref().map(object_hash).transpose()?,
    })
}
fn decode(bytes: &[u8]) -> Result<Slot, SdkError> {
    if bytes.len() > ramflux_storage::MAX_AUTHORITY_REFRESH_OWNER_BYTES {
        return Err(pending());
    }
    Ok(parse_i_json(bytes)?)
}
fn encoded(owner: &Handover) -> Result<Vec<u8>, SdkError> {
    let bytes = canonical_json_bytes(&Slot::InstallHandover(Box::new(owner.clone())))?;
    if bytes.len() > ramflux_storage::MAX_AUTHORITY_REFRESH_OWNER_BYTES {
        return Err(SdkError::PairingCode("Capacity"));
    }
    Ok(bytes)
}
fn current_owners(root: &Path, db: &AccountDb, id: &str, now: u64) -> Result<Owners, SdkError> {
    let account = custody::load_data_account(root, id, now)?;
    let pending_rows = install_store::list_pending(root, id)?;
    let refreshes = pending_rows
        .iter()
        .filter(|row| row.install_purpose == "authority_refresh")
        .collect::<Vec<_>>();
    let chosen = if refreshes.len() <= 1 {
        refreshes.first().copied()
    } else {
        let bytes = db.authority_refresh_owner()?.ok_or_else(pending)?;
        let Slot::InstallHandover(owner) = decode(&bytes)? else { return Err(pending()) };
        let old = owner.owners.pending.as_ref().ok_or_else(pending)?;
        if owner.phase == Phase::Complete
            || refreshes.len() != 2
            || old.operation_id == owner.target.operation_id
        {
            return Err(pending());
        }
        let mut target = None;
        for row in refreshes {
            if row.operation_id == old.operation_id {
                if row != old {
                    return Err(pending());
                }
            } else if row.operation_id == owner.target.operation_id {
                let mut expected = owner.target.clone();
                expected.state.clone_from(&row.state);
                if row != &expected
                    || !matches!(row.state.as_str(), "adopt_prepared" | "authority_durable")
                {
                    return Err(pending());
                }
                target = Some(row);
            } else {
                return Err(pending());
            }
        }
        target
    };
    Ok(Owners {
        authority_hash: object_hash(account.record())?,
        adoption: db.pairing_adoption()?,
        installed: install_store::read_installed(root, id)?,
        pending: chosen.cloned(),
        head: head_witness::actual(db)?,
    })
}
fn target_install(
    root: &Path,
    account: &custody::BornAccount,
    authority: &CustodyAuthority,
    head: Option<&HeadWitness>,
) -> Result<Install, SdkError> {
    let id = account.local_device_id()?;
    let device =
        account.record().body.devices.iter().find(|d| d.device_id == id).ok_or_else(pending)?;
    let reference = ramflux_protocol::custody::DeviceRef {
        account_anchor: account.record().body.account_anchor.clone(),
        device_id: id.into(),
        device_epoch: device.device_epoch,
    };
    let hash = object_hash(&authority.publication.record)?;
    let operation_id = match head {
        Some(head) if head.candidate_hash == hash && head.state == "acknowledged" => {
            head.operation_id.clone()
        }
        _ => fresh()?,
    };
    let rec_body = &authority.publication.record.body;
    let holds_self_signing = rec_body.master_certificate.body.primary_device_ref == reference
        || (rec_body.principal_kind == ramflux_protocol::PrincipalKind::HeadlessAi
            && !account.primary_vault_ref().is_empty()
            && rec_body.devices.iter().any(|d| {
                d.device_id == reference.device_id && d.device_epoch == reference.device_epoch
            }));
    Ok(Install {
        schema: "ramflux.pairing.Install.v2".into(),
        version: 2,
        account_id: account.local_account_id().into(),
        account_anchor: reference.account_anchor.clone(),
        operation_id,
        recipient_mode: "existing".into(),
        install_purpose: "authority_refresh".into(),
        record_hash: Some(hash),
        prior_record_hash: Some(object_hash(account.record())?),
        branch_vault_ref: account.branch_vault_ref().into(),
        data_vault_ref: ramflux_storage::FileVaultSecretSource::owner_ref(
            account.local_account_id(),
        ),
        primary_vault_ref: holds_self_signing
            .then(|| {
                if account.primary_vault_ref().is_empty() {
                    custody::custody_vault_reference(
                        root,
                        account.local_account_id(),
                        &reference.account_anchor,
                    )
                } else {
                    Ok(account.primary_vault_ref().into())
                }
            })
            .transpose()?,
        recipient_ref: reference,
        state: "adopt_prepared".into(),
        cleanup_ref: None,
        cleanup_owner_ref: None,
        full_transfer: None,
    })
}
fn allowed_latches(
    root: &Path,
    id: &str,
    target: &Install,
    old: Option<&Install>,
) -> Result<(), SdkError> {
    let others = install_store::list_pending(root, id)?
        .into_iter()
        .filter(|row| old.is_none_or(|old| row.operation_id != old.operation_id))
        .collect::<Vec<_>>();
    let mut installed = target.clone();
    installed.state = "installed".into();
    if install_store::pending_blocks_network(&others, Some(&installed)) {
        return Err(pending());
    }
    Ok(())
}
fn eligible_interrupted(old: &Install, head: Option<&HeadWitness>) -> Result<(), SdkError> {
    if old.install_purpose != "authority_refresh"
        || old.recipient_mode != "existing"
        || old.full_transfer.is_some()
        || !matches!(old.state.as_str(), "adopt_prepared" | "authority_durable")
    {
        return Err(pending());
    }
    if let Some(head) = head
        && (head.operation_id != old.operation_id
            || old.record_hash.as_deref() != Some(head.candidate_hash.as_str())
            || head.state != "acknowledged"
            || !matches!(
                head.kind.as_str(),
                "head_update" | "layer_update" | "revoke" | "branch_renewal"
            ))
    {
        return Err(pending());
    }
    Ok(())
}
/// A completed native baseline is a real DB/index/install receipt, not absence of full fields.
/// During an interrupted refresh compare materialized I1 owners before deriving an I2 receipt.
fn validate_source_receipt(
    root: &Path,
    db: &AccountDb,
    account: &custody::BornAccount,
    owners: &Owners,
) -> Result<(), SdkError> {
    let selected =
        AccountIndex::open(root)?.account_generation_selection(account.local_account_id())?;
    if selected.account.principal_commitment != account.record().body.account_anchor {
        return Err(pending());
    }
    if let Some(old) = &owners.pending {
        eligible_interrupted(old, None)?;
        if old.account_id != account.local_account_id()
            || old.account_anchor != account.record().body.account_anchor
            || old.branch_vault_ref != account.branch_vault_ref()
            || old.data_vault_ref
                != ramflux_storage::FileVaultSecretSource::owner_ref(account.local_account_id())
            || (owners.authority_hash != old.record_hash.clone().ok_or_else(pending)?
                && Some(owners.authority_hash.as_str()) != old.prior_record_hash.as_deref())
        {
            return Err(pending());
        }
        let expected = full_generation::preserved_refresh_adoption(root, db, old)?;
        full_generation::validate_refresh_generation(
            root,
            old,
            &expected,
            owners.installed.as_ref(),
        )?;
        if let Some(installed) = &owners.installed {
            if installed.state != "installed"
                || installed.account_id != old.account_id
                || installed.account_anchor != old.account_anchor
                || installed.recipient_ref != old.recipient_ref
                || installed.branch_vault_ref != old.branch_vault_ref
                || installed.data_vault_ref != old.data_vault_ref
                || installed.primary_vault_ref != old.primary_vault_ref
                || (installed.record_hash != old.prior_record_hash
                    && installed.record_hash != old.record_hash)
            {
                return Err(pending());
            }
            if expected.full_generation_nonce.is_none() {
                let baseline = activate::adoption(installed)?;
                if owners.adoption.as_ref() != Some(&baseline)
                    && owners.adoption.as_ref() != Some(&expected)
                {
                    return Err(pending());
                }
            }
        } else if expected.full_generation_nonce.is_some()
            || (owners.adoption.is_some() && owners.adoption.as_ref() != Some(&expected))
        {
            return Err(pending());
        }
        if owners.adoption.as_ref() == Some(&expected)
            && Some(owners.authority_hash.as_str()) != old.record_hash.as_deref()
        {
            return Err(pending());
        }
        return Ok(());
    }
    match (&owners.installed, &owners.adoption) {
        (None, None)
            if !account.pairing_adoption_required()
                && !full_generation::has_selected_full_generation(
                    root,
                    account.local_account_id(),
                )? =>
        {
            Ok(())
        }
        (Some(installed), Some(actual)) if installed.state == "installed" => {
            if actual.full_generation_nonce.is_some() || installed.full_transfer.is_some() {
                if !custody::matches_local_install_owners(account, installed)?
                    && !account.recovery_publication_pending(root)?
                {
                    return Err(pending());
                }
                full_generation::validate_completed_refresh_baseline(root, installed, actual)
            } else if activate::adoption(installed)? == *actual
                && (custody::matches_local_install_owners(account, installed)?
                    || account.recovery_publication_pending(root)?)
            {
                Ok(())
            } else {
                Err(pending())
            }
        }
        _ => Err(pending()),
    }
}
/// Discard only an unsubmitted marker whose attempt changed none of the completed owners.
/// Actual adoption, selected generation and installed authority must still agree exactly.
pub(crate) fn discard_unwritten_refresh(
    root: &Path,
    db: &AccountDb,
    row: &Install,
    now: u64,
    drained: &DrainedRefreshOwner,
) -> Result<bool, SdkError> {
    let id = db.local_account_id.as_str();
    let generations = crate::bus::backup_jobs::generation_lock::GenerationLocks::for_root(root)?;
    let _generation = generations.try_acquire(id)?.ok_or_else(pending)?;
    let _authority = activate::authority_lock(root, id)?;
    drained.require(root, db)?;
    let _ = selection(root, db)?;
    if db.authority_refresh_pending()? || db.pairing_head()?.is_some() {
        return Ok(false);
    }
    let account = custody::load_data_account(root, id, now)?;
    let mut owners = current_owners(root, db, id, now)?;
    let Some(installed) = owners.installed.as_ref() else { return Ok(false) };
    if owners.pending.as_ref() != Some(row)
        || row.install_purpose != "authority_refresh"
        || row.recipient_mode != "existing"
        || row.full_transfer.is_some()
        || row.state != "adopt_prepared"
        || row.record_hash == installed.record_hash
        || installed.record_hash.as_deref() != Some(owners.authority_hash.as_str())
        || !custody::matches_install(&account, installed)?
    {
        return Ok(false);
    }
    let mut unchanged = row.clone();
    unchanged.operation_id.clone_from(&installed.operation_id);
    unchanged.state.clone_from(&installed.state);
    unchanged.record_hash.clone_from(&installed.record_hash);
    if unchanged != *installed {
        return Ok(false);
    }
    owners.pending = None;
    validate_source_receipt(root, db, &account, &owners)?;
    install_store::remove_pending(root, id, &row.operation_id)?;
    Ok(true)
}

/// Repeated passive directory observations do not request another installation.
/// Explicit refreshes still execute the ordered durable install and its recovery boundaries.
pub(crate) fn observe(
    root: &Path,
    db: &AccountDb,
    vault: &dyn custody::PrimaryVault,
    id: &str,
    authority: &CustodyAuthority,
    now: u64,
) -> Result<(), SdkError> {
    if id != db.local_account_id {
        return Err(pending());
    }
    match observation_is_current(root, db, vault, authority, now) {
        Ok(true) => Ok(()),
        Ok(false) => refresh(root, db, vault, id, authority, now),
        Err(error) => {
            super::lease_wake::wake(root, id);
            Err(error)
        }
    }
}

fn observation_is_current(
    root: &Path,
    db: &AccountDb,
    vault: &dyn custody::PrimaryVault,
    authority: &CustodyAuthority,
    now: u64,
) -> Result<bool, SdkError> {
    let generations = crate::bus::backup_jobs::generation_lock::GenerationLocks::for_root(root)?;
    let _generation = generations.try_acquire(&db.local_account_id)?.ok_or_else(pending)?;
    let _authority = activate::authority_lock(root, &db.local_account_id)?;
    if db.authority_refresh_pending()? {
        return Ok(false);
    }
    let account = custody::load_data_account(root, &db.local_account_id, now)?;
    let owners = current_owners(root, db, &db.local_account_id, now)?;
    if !unchanged_completed_authority(root, &account, &owners, authority, now)? {
        return Ok(false);
    }
    account.validate_refresh_target(authority, now)?;
    validate_source_receipt(root, db, &account, &owners)?;
    let _ = selection(root, db)?;
    let installed = owners.installed.as_ref().ok_or_else(pending)?;
    if installed.full_transfer.is_some() {
        custody::verify_generation_keys(installed, authority, vault, now)?;
    } else {
        custody::verify_pairing_local(installed, authority, vault, now)?;
    }
    Ok(true)
}

/// The caller has independently observed the native current target or its exact Publish ACK.
/// Capture all source operands before any pending/file write. Expired source credentials are
/// historical only; ordinary authorization is performed exclusively against the fresh target.
pub(crate) fn refresh(
    root: &Path,
    db: &AccountDb,
    vault: &dyn custody::PrimaryVault,
    id: &str,
    authority: &CustodyAuthority,
    now: u64,
) -> Result<(), SdkError> {
    if db.authority_refresh_pending()?
        || install_store::list_pending(root, id)?
            .iter()
            .any(|row| row.install_purpose == "authority_refresh")
    {
        super::lease_wake::wake(root, id);
        return Err(pending());
    }
    if id != db.local_account_id {
        return Err(pending());
    }
    let result = refresh_inner(root, db, vault, authority, now, None);
    if result.is_err() {
        super::lease_wake::wake(root, id);
    }
    result
}
/// Redo/retarget only after the actual account's previous network owners have drained.
pub(crate) fn refresh_after_drain(
    root: &Path,
    db: &AccountDb,
    vault: &dyn custody::PrimaryVault,
    authority: &CustodyAuthority,
    now: u64,
    owner: &DrainedRefreshOwner,
) -> Result<(), SdkError> {
    refresh_inner(root, db, vault, authority, now, Some(owner))
}
fn refresh_inner(
    root: &Path,
    db: &AccountDb,
    vault: &dyn custody::PrimaryVault,
    authority: &CustodyAuthority,
    now: u64,
    drained: Option<&DrainedRefreshOwner>,
) -> Result<(), SdkError> {
    let id = db.local_account_id.as_str();
    let generations = crate::bus::backup_jobs::generation_lock::GenerationLocks::for_root(root)?;
    let _generation = generations.try_acquire(id)?.ok_or_else(pending)?;
    let _authority = activate::authority_lock(root, id)?;
    if let Some(drained) = drained {
        drained.require(root, db)?;
    }
    let bytes = db.authority_refresh_owner()?;
    let old = bytes.as_deref().map(decode).transpose()?;
    let (previous, mut retired_head) = prior_refresh(root, db, old)?;
    let account = custody::load_data_account(root, id, now)?;
    if let Err(error) = account.validate_refresh_target(authority, now) {
        if matches!(error, SdkError::CustodyForkFenced) {
            custody::remember_refresh_conflict(root, id, authority, now)?;
        }
        return Err(error);
    }
    let hash = object_hash(&authority.publication.record)?;
    if let Some(owner) = &previous
        && owner.target.record_hash.as_deref() == Some(hash.as_str())
    {
        return redo(root, db, vault, owner.as_ref().clone(), bytes.ok_or_else(pending)?, now);
    }
    if let Some(previous) = &previous {
        prepare_retarget(root, db, previous, now)?;
    }
    let owners = current_owners(root, db, id, now)?;
    remember_head_layers(root, db, &account, &owners)?;
    if previous.is_none() {
        validate_source_receipt(root, db, &account, &owners)?;
    }
    if drained.is_none() {
        super::lease_wake::wake(root, id);
    }
    if (previous.is_some() || owners.pending.is_some())
        && authority.publication.record.body.master_certificate
            != account.record().body.master_certificate
    {
        return Err(super::publication::head_changed("acknowledge_refresh_master_certificate"));
    }
    let target = target_install(root, &account, authority, owners.head.as_ref())?;
    custody::verify_pairing_local(&target, authority, vault, now)?;
    if let Some(previous) = &previous {
        require_actual(root, db, previous, now)?;
        if authority.publication.record.body.device_set_epoch
            <= previous.authority.publication.record.body.device_set_epoch
        {
            return Err(pending());
        }
    }
    if let Some(retired) = refresh_journal(
        db,
        &owners,
        &hash,
        authority.publication.record.body.device_set_epoch,
        previous.is_some(),
        drained.is_some(),
    )? {
        retired_head = Some(retired);
    }
    allowed_latches(root, id, &target, owners.pending.as_ref())?;
    let adoption = refresh_adoption(root, db, &owners, previous.as_deref(), &target)?;
    let target_head = owners.head.as_ref().filter(|head| head.candidate_hash == hash).cloned();
    let source = refresh_source(previous.as_deref(), &owners);
    let pins = custody::remember_refresh_observation(root, id, authority, now)?;
    let owner = Handover {
        repair_id: previous.as_ref().map_or_else(fresh, |p| Ok(p.repair_id.clone()))?,
        revision: previous
            .as_ref()
            .map_or(Ok(1), |p| p.revision.checked_add(1).ok_or_else(pending))?,
        account_id: id.into(),
        source,
        selection: selection(root, db)?,
        owners,
        target,
        target_adoption: adoption,
        authority: authority.clone(),
        provenance: if target_head.is_some() {
            Provenance::PublicationOwned
        } else {
            Provenance::Observed
        },
        target_head,
        phase: Phase::Captured,
        retired_head,
        pins,
    };
    commit_refresh(root, db, vault, owner, bytes.as_deref(), now)
}
fn remember_head_layers(
    root: &Path,
    db: &AccountDb,
    account: &custody::BornAccount,
    owners: &Owners,
) -> Result<(), SdkError> {
    if let Some(head) = head_witness::exact(db, owners.head.as_ref())? {
        let issued = super::publication::decode_head_candidate(&head.candidate)?;
        if issued.record.body.master_certificate == account.record().body.master_certificate {
            custody::remember_issued_layers(root, account.local_account_id(), &issued.record)?;
        }
    }
    Ok(())
}

// A passive observation may be a no-op only for exact installed owners. The caller
// still validates pins, the completed generation receipt, writer selection and actual keys.
fn unchanged_completed_authority(
    root: &Path,
    account: &custody::BornAccount,
    owners: &Owners,
    authority: &CustodyAuthority,
    now: u64,
) -> Result<bool, SdkError> {
    if owners.pending.is_some()
        || owners.head.is_some()
        || !install_store::list_pending(root, account.local_account_id())?.is_empty()
        || account.publication() != authority.publication
        || account.custodian_publication(root, now)? != authority.custodian_publication
    {
        return Ok(false);
    }
    let Some(installed) = &owners.installed else { return Ok(false) };
    if installed.full_transfer.is_some() {
        custody::matches_generation_install(account, installed)
    } else {
        custody::matches_install(account, installed)
    }
}

fn refresh_source(previous: Option<&Handover>, owners: &Owners) -> Source {
    match previous {
        Some(previous) => previous.source.clone(),
        None => match &owners.pending {
            Some(old) => Source::InterruptedRefresh {
                install: Box::new(old.clone()),
                head: owners.head.clone().map(Box::new),
            },
            None => Source::CompletedBaseline { installed: owners.installed.clone().map(Box::new) },
        },
    }
}
fn commit_refresh(
    root: &Path,
    db: &AccountDb,
    vault: &dyn custody::PrimaryVault,
    owner: Handover,
    bytes: Option<&[u8]>,
    now: u64,
) -> Result<(), SdkError> {
    let next = encoded(&owner)?;
    let expected_head = head_witness::exact(db, owner.owners.head.as_ref())?;
    db.commit_authority_refresh(&AuthorityRefreshCommit {
        expected: bytes,
        next: &next,
        expected_head: expected_head.as_ref(),
        expected_adoption: owner.owners.adoption.as_ref(),
        adoption: None,
        retire_head: owner.owners.head.is_some() && owner.target_head.is_none(),
        replacement_head: None,
    })?;
    redo(root, db, vault, owner, next, now)
}
fn prior_refresh(
    root: &Path,
    db: &AccountDb,
    old: Option<Slot>,
) -> Result<(Option<Box<Handover>>, Option<HeadWitness>), SdkError> {
    let retired_head = match &old {
        Some(Slot::HeadSupersession(owner)) => {
            if owner.selection != selection(root, db)? {
                return Err(pending());
            }
            if owner.retired { Some(owner.candidate.clone()) } else { owner.previous.clone() }
        }
        Some(Slot::InstallHandover(owner)) => owner.retired_head.clone(),
        _ => None,
    };
    let previous = match old {
        Some(Slot::InstallHandover(owner)) if owner.phase != Phase::Complete => Some(owner),
        _ => None,
    };
    Ok((previous, retired_head))
}
fn refresh_journal(
    db: &AccountDb,
    owners: &Owners,
    hash: &str,
    epoch: u64,
    interrupted_owner: bool,
    drained: bool,
) -> Result<Option<HeadWitness>, SdkError> {
    let mut retired_head = None;
    if interrupted_owner && owners.head.as_ref().is_some_and(|head| head.candidate_hash != hash) {
        retired_head.clone_from(&owners.head);
    }
    if let Some(old) = &owners.pending {
        eligible_interrupted(
            old,
            owners.head.as_ref().filter(|head| !interrupted_owner && head.candidate_hash != hash),
        )?;
    } else if let Some(head) = &owners.head
        && (head.candidate_hash != hash || head.state != "acknowledged")
    {
        let raw = head_witness::exact(db, owners.head.as_ref())?.ok_or_else(pending)?;
        let candidate = super::publication::decode_head_candidate(&raw.candidate)?;
        let higher = epoch > candidate.record.body.device_set_epoch;
        if !matches!(
            head.kind.as_str(),
            "head_update" | "layer_update" | "revoke" | "branch_renewal"
        ) || !higher
        {
            return Err(pending());
        }
        if !drained {
            return Err(pending());
        }
        // The native higher observation does not assert a terminal result for the old request.
        retired_head = Some(head.clone());
    }
    Ok(retired_head)
}
fn refresh_adoption(
    root: &Path,
    db: &AccountDb,
    owners: &Owners,
    previous: Option<&Handover>,
    target: &Install,
) -> Result<AdoptionRow, SdkError> {
    // Validate I1 -> completed G before deriving I2. Do not call preserve(I2) on mixed I1/B.
    let continuity = if let Some(previous) = previous {
        previous.target_adoption.clone()
    } else if let Some(old) = &owners.pending {
        full_generation::preserved_refresh_adoption(root, db, old)?
    } else {
        full_generation::preserved_refresh_adoption(root, db, target)?
    };
    let mut adoption = activate::adoption(target)?;
    adoption.full_generation_nonce.clone_from(&continuity.full_generation_nonce);
    adoption.full_initial_union_root.clone_from(&continuity.full_initial_union_root);
    full_generation::validate_refresh_generation(
        root,
        target,
        &adoption,
        owners.installed.as_ref(),
    )?;
    Ok(adoption)
}
fn prepare_retarget(
    root: &Path,
    db: &AccountDb,
    owner: &Handover,
    now: u64,
) -> Result<(), SdkError> {
    custody::remember_issued_layers(root, &owner.account_id, &owner.authority.publication.record)?;
    require_actual(root, db, owner, now)?;
    if let Some(old) = &owner.owners.pending
        && old.operation_id != owner.target.operation_id
        && install_store::read_pending(root, &owner.account_id, &owner.target.operation_id)?
            .is_some()
        && let Some(actual) =
            install_store::read_pending(root, &owner.account_id, &old.operation_id)?
    {
        if actual != *old {
            return Err(pending());
        }
        install_store::remove_pending(root, &owner.account_id, &old.operation_id)?;
    }
    Ok(())
}

fn require_actual(root: &Path, db: &AccountDb, owner: &Handover, now: u64) -> Result<(), SdkError> {
    if owner.account_id != db.local_account_id
        || owner.target.account_id != db.local_account_id
        || owner.target.account_anchor != owner.authority.publication.record.body.account_anchor
    {
        return Err(pending());
    }
    owner.target.validate()?;
    if selection(root, db)? != owner.selection {
        return Err(pending());
    }
    let account = custody::load_data_account(root, &owner.account_id, now)?;
    account.refresh_pin_floor().require_floor(&owner.pins, &owner.target.account_anchor)?;
    if account.local_device_id()? != owner.target.recipient_ref.device_id
        || account.record().body.account_anchor != owner.target.account_anchor
        || account.branch_vault_ref() != owner.target.branch_vault_ref
    {
        return Err(pending());
    }
    let hash = object_hash(account.record())?;
    if hash != owner.owners.authority_hash
        && Some(hash.as_str()) != owner.target.record_hash.as_deref()
    {
        return Err(pending());
    }
    let adoption = db.pairing_adoption()?;
    if adoption != owner.owners.adoption && adoption.as_ref() != Some(&owner.target_adoption) {
        return Err(pending());
    }
    let installed = install_store::read_installed(root, &owner.account_id)?;
    let mut target = owner.target.clone();
    target.state = "installed".into();
    if installed != owner.owners.installed && installed.as_ref() != Some(&target) {
        return Err(pending());
    }
    let head = head_witness::actual(db)?;
    if head != owner.target_head && !(head.is_none() && owner.phase == Phase::Complete) {
        return Err(pending());
    }
    for row in install_store::list_pending(root, &owner.account_id)? {
        if row.operation_id == owner.target.operation_id {
            let mut expected = owner.target.clone();
            expected.state.clone_from(&row.state);
            if row != expected
                || !matches!(row.state.as_str(), "adopt_prepared" | "authority_durable")
            {
                return Err(pending());
            }
        } else if owner
            .owners
            .pending
            .as_ref()
            .is_some_and(|old| old.operation_id == row.operation_id)
        {
            if owner.owners.pending.as_ref() != Some(&row) {
                return Err(pending());
            }
        } else {
            let mut completed = owner.target.clone();
            completed.state = "installed".into();
            if install_store::pending_blocks_network(&[row], Some(&completed)) {
                return Err(pending());
            }
        }
    }
    Ok(())
}
fn checkpoint(
    db: &AccountDb,
    owner: &mut Handover,
    bytes: &mut Vec<u8>,
    phase: Phase,
    adoption: bool,
    retire: bool,
) -> Result<(), SdkError> {
    owner.phase = phase;
    owner.revision = owner.revision.checked_add(1).ok_or_else(pending)?;
    let next = encoded(owner)?;
    let actual_adoption = db.pairing_adoption()?;
    if actual_adoption != owner.owners.adoption
        && actual_adoption.as_ref() != Some(&owner.target_adoption)
    {
        return Err(pending());
    }
    let expected_head = head_witness::exact(db, owner.target_head.as_ref())?;
    db.commit_authority_refresh(&AuthorityRefreshCommit {
        expected: Some(bytes),
        next: &next,
        expected_head: expected_head.as_ref(),
        expected_adoption: actual_adoption.as_ref(),
        adoption: adoption.then_some(&owner.target_adoption),
        retire_head: retire,
        replacement_head: None,
    })?;
    *bytes = next;
    Ok(())
}
fn redo(
    root: &Path,
    db: &AccountDb,
    vault: &dyn custody::PrimaryVault,
    mut owner: Handover,
    mut bytes: Vec<u8>,
    now: u64,
) -> Result<(), SdkError> {
    require_actual(root, db, &owner, now)?;
    if owner.target_head.as_ref().is_some_and(|head| head.state != "acknowledged") {
        return Err(pending());
    }
    custody::verify_pairing_local(&owner.target, &owner.authority, vault, now)?;
    checkpoint(db, &mut owner, &mut bytes, Phase::TargetReady, false, false)?;
    let mut row = owner.target.clone();
    // S2: both markers may coexist; the DB slot has fenced the pre-marker gap already.
    install_store::write_pending(root, &row)?;
    activate::cut(1)?;
    if let Some(old) = &owner.owners.pending
        && old.operation_id != row.operation_id
        && let Some(actual) = install_store::read_pending(root, &row.account_id, &old.operation_id)?
    {
        if actual != *old {
            return Err(pending());
        }
        install_store::remove_pending(root, &row.account_id, &old.operation_id)?;
    }
    checkpoint(db, &mut owner, &mut bytes, Phase::MarkerLinked, false, false)?;
    require_actual(root, db, &owner, now)?;
    custody::write_pairing_authority(root, &row, &owner.authority, vault, now)?;
    activate::cut(2)?;
    checkpoint(db, &mut owner, &mut bytes, Phase::AuthorityDurable, false, false)?;
    row.state = "authority_durable".into();
    install_store::write_pending(root, &row)?;
    activate::cut(3)?;
    require_actual(root, db, &owner, now)?;
    checkpoint(db, &mut owner, &mut bytes, Phase::AdoptionDurable, true, false)?;
    activate::cut(4)?;
    custody::verify_pairing_local(&row, &owner.authority, vault, custody::network_now()?.max(now))?;
    require_actual(root, db, &owner, now)?;
    row.state = "installed".into();
    install_store::write_installed(root, &row)?;
    checkpoint(db, &mut owner, &mut bytes, Phase::InstalledDurable, false, false)?;
    require_actual(root, db, &owner, now)?;
    let retire = owner.target_head.as_ref().is_some_and(|head| head.kind == "branch_renewal");
    checkpoint(db, &mut owner, &mut bytes, Phase::Complete, false, retire)?;
    install_store::remove_pending(root, &row.account_id, &row.operation_id)?;
    activate::INSTALL_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Release);
    activate::INSTALL_SETTLED.notify_waiters();
    Ok(())
}
/// Dispatch before ordinary marker/journal recovery. An expired target remains fenced and the
/// maintenance owner must independently fetch a usable higher head before retrying it.
pub(crate) fn recover(
    root: &Path,
    db: &AccountDb,
    vault: &dyn custody::PrimaryVault,
    id: &str,
    now: u64,
    drained: &DrainedRefreshOwner,
) -> Result<bool, SdkError> {
    let Some(bytes) = db.authority_refresh_owner()? else { return Ok(false) };
    match decode(&bytes)? {
        Slot::InstallHandover(owner) => {
            if owner.account_id != id {
                return Err(pending());
            }
            if owner.phase == Phase::Complete {
                let Some(row) = install_store::read_pending(root, id, &owner.target.operation_id)?
                else {
                    return Ok(false);
                };
                let generations =
                    crate::bus::backup_jobs::generation_lock::GenerationLocks::for_root(root)?;
                let _generation = generations.try_acquire(id)?.ok_or_else(pending)?;
                let _lock = activate::authority_lock(root, id)?;
                drained.require(root, db)?;
                if owner.selection != selection(root, db)? {
                    return Err(pending());
                }
                let mut completed = owner.target.clone();
                completed.state = "installed".into();
                let actual = custody::load_data_account(root, id, now)?;
                if row.record_hash != owner.target.record_hash
                    || row.operation_id != owner.target.operation_id
                    || install_store::read_installed(root, id)?.as_ref() != Some(&completed)
                    || db.pairing_adoption()?.as_ref() != Some(&owner.target_adoption)
                    || !custody::matches_install(&actual, &completed)?
                {
                    return Err(pending());
                }
                install_store::remove_pending(root, id, &row.operation_id)?;
                return Ok(true);
            }
            refresh_after_drain(root, db, vault, &owner.authority, now, drained)?;
            Ok(true)
        }
        Slot::HeadSupersession(owner) if owner.retired => Ok(false),
        Slot::HeadSupersession(_) => Err(pending()),
    }
}

/// Historical continuity is deliberately not a branch/session credential. It permits only
/// constructing a renewal candidate or reading the root-free current native head.
pub(crate) struct ValidatedRefreshHandover {
    account_id: String,
    authority_hash: String,
    pins: ramflux_crypto::custody::AuthorityPins,
}
pub(crate) fn validate_maintenance_source(
    root: &Path,
    db: &AccountDb,
    account: &custody::BornAccount,
    vault: &dyn custody::PrimaryVault,
    now: u64,
) -> Result<ValidatedRefreshHandover, SdkError> {
    let id = account.local_account_id();
    if db.local_account_id != id
        || account.branch_pending()
        || account.recovery_publication_pending(root)?
    {
        return Err(pending());
    }
    let selected = selection(root, db)?;
    let device = account
        .record()
        .body
        .devices
        .iter()
        .find(|d| d.device_id == account.local_device_id().unwrap_or(""))
        .ok_or_else(pending)?;
    if device.status != ramflux_protocol::DeviceSetStatus::Active
        || device.migration_state != ramflux_protocol::custody::MigrationState::Native
    {
        return Err(pending());
    }
    let certificate = device.branch_certificate.as_ref().ok_or_else(pending)?;
    let reference = ramflux_protocol::custody::DeviceRef {
        account_anchor: account.record().body.account_anchor.clone(),
        device_id: device.device_id.clone(),
        device_epoch: device.device_epoch,
    };
    let branch = vault.load_branch(
        account.branch_vault_ref(),
        &account.record().body.principal_id,
        &reference,
    )?;
    if branch.signing.hybrid_public_key()? != certificate.body.branch_signing_public_key
        || ramflux_protocol::encode_base64url(branch.agreement.public)
            != certificate.body.agreement_identity_public_key
    {
        return Err(SdkError::CustodyVaultUnavailable);
    }
    let owners = current_owners(root, db, id, now)?;
    if let Some(bytes) = db.authority_refresh_owner()?
        && let Slot::InstallHandover(owner) = decode(&bytes)?
        && owner.phase != Phase::Complete
    {
        if owner.selection != selected {
            return Err(pending());
        }
        require_actual(root, db, &owner, now)?;
    } else {
        validate_source_receipt(root, db, account, &owners)?;
        if let Some(old) = &owners.pending {
            eligible_interrupted(old, owners.head.as_ref())?;
        }
        let authority = ramflux_protocol::custody::CustodyAuthority {
            publication: account.publication(),
            custodian_publication: None,
        };
        let target = target_install(root, account, &authority, None)?;
        allowed_latches(root, id, &target, owners.pending.as_ref())?;
        let receipt = full_generation::preserved_refresh_adoption(
            root,
            db,
            owners.pending.as_ref().unwrap_or(&target),
        )?;
        full_generation::validate_refresh_generation(
            root,
            owners.pending.as_ref().unwrap_or(&target),
            &receipt,
            owners.installed.as_ref(),
        )?;
    }
    Ok(ValidatedRefreshHandover {
        account_id: id.into(),
        authority_hash: object_hash(account.record())?,
        pins: account.maintenance_pins()?,
    })
}

impl ValidatedRefreshHandover {
    pub(crate) fn require_native(
        &self,
        authority: &CustodyAuthority,
        now: u64,
    ) -> Result<(), SdkError> {
        let verified = ramflux_crypto::custody::verify_publication(authority, now)?;
        let mut pins = self.pins.clone();
        if matches!(pins.observe(&verified)?, ramflux_crypto::custody::PinOutcome::Fenced(_)) {
            return Err(SdkError::CustodyForkFenced);
        }
        Ok(())
    }
    pub(crate) fn require_account(&self, account: &custody::BornAccount) -> Result<(), SdkError> {
        if self.account_id != account.local_account_id()
            || self.authority_hash != object_hash(account.record())?
        {
            return Err(pending());
        }
        Ok(())
    }
}

/// Capture the exact old owners and replacement intent atomically with its prepared journal.
/// The caller holds the shared selection lease, authority lock and primary signing lease.
#[derive(Clone, Copy)]
pub(crate) struct RenewalStage<'a> {
    pub authority: &'a CustodyAuthority,
    pub candidate: &'a HeadRow,
    pub now: u64,
    pub base: &'a CustodyAuthority,
}
pub(crate) fn stage_renewal(
    root: &Path,
    db: &AccountDb,
    vault: &dyn custody::PrimaryVault,
    stage: RenewalStage<'_>,
) -> Result<(), SdkError> {
    let RenewalStage { authority, candidate, now, base } = stage;
    if let Some(head) = db.pairing_head()? {
        let issued = super::publication::decode_head_candidate(&head.candidate)?;
        custody::remember_issued_layers(root, &db.local_account_id, &issued.record)?;
    }
    let pins = custody::remember_refresh_observation(root, &db.local_account_id, base, now)?;
    let bytes = db.authority_refresh_owner()?;
    let previous = bytes.as_deref().map(decode).transpose()?;
    let account = custody::load_data_account(root, &db.local_account_id, now)?;
    let _source = validate_maintenance_source(root, db, &account, vault, now)?;
    let owners = current_owners(root, db, &db.local_account_id, now)?;
    let selected = selection(root, db)?;
    let next = if owners.pending.is_some()
        || matches!(&previous, Some(Slot::InstallHandover(owner)) if owner.phase != Phase::Complete)
    {
        let mut target = target_install(root, &account, authority, None)?;
        target.operation_id.clone_from(&candidate.operation_id);
        custody::verify_pairing_local(&target, authority, vault, now)?;
        let old_owner = match previous {
            Some(Slot::InstallHandover(owner)) if owner.phase != Phase::Complete => Some(owner),
            _ => None,
        };
        let adoption = refresh_adoption(root, db, &owners, old_owner.as_deref(), &target)?;
        let source = match &old_owner {
            Some(owner) => owner.source.clone(),
            None => Source::InterruptedRefresh {
                install: Box::new(owners.pending.clone().ok_or_else(pending)?),
                head: owners.head.clone().map(Box::new),
            },
        };
        encoded(&Handover {
            repair_id: old_owner
                .as_ref()
                .map_or_else(fresh, |owner| Ok(owner.repair_id.clone()))?,
            revision: old_owner
                .as_ref()
                .map_or(Ok(1), |owner| owner.revision.checked_add(1).ok_or_else(pending))?,
            account_id: db.local_account_id.clone(),
            source,
            selection: selected,
            owners: owners.clone(),
            target,
            target_adoption: adoption,
            authority: authority.clone(),
            provenance: Provenance::PublicationOwned,
            target_head: Some(HeadWitness::capture(candidate)?),
            phase: Phase::Captured,
            retired_head: owners.head.clone(),
            pins: pins.clone(),
        })?
    } else {
        let retained = match previous {
            Some(Slot::HeadSupersession(owner)) => {
                if owner.selection != selected {
                    return Err(pending());
                }
                Some(owner.candidate)
            }
            _ => owners.head.clone(),
        };
        canonical_json_bytes(&Slot::HeadSupersession(Box::new(HeadSupersession {
            selection: selected,
            previous: retained,
            candidate: HeadWitness::capture(candidate)?,
            retired: false,
            pins,
        })))?
    };
    let expected_head = head_witness::exact(db, owners.head.as_ref())?;
    db.commit_authority_refresh(&AuthorityRefreshCommit {
        expected: bytes.as_deref(),
        next: &next,
        expected_head: expected_head.as_ref(),
        expected_adoption: owners.adoption.as_ref(),
        adoption: None,
        retire_head: false,
        replacement_head: Some(candidate),
    })?;
    Ok(())
}
/// Advance the slot's journal witness in the same transaction as the journal state itself.
pub(crate) fn advance_renewal(
    db: &AccountDb,
    expected: &HeadRow,
    next: &HeadRow,
    pins: Option<&ramflux_crypto::custody::AuthorityPins>,
) -> Result<(), SdkError> {
    let bytes = db.authority_refresh_owner()?.ok_or_else(pending)?;
    let mut slot = decode(&bytes)?;
    match &mut slot {
        Slot::InstallHandover(owner) => {
            if owner.target_head.as_ref() != Some(&HeadWitness::capture(expected)?) {
                return Err(pending());
            }
            owner.target_head = Some(HeadWitness::capture(next)?);
            if let Some(pins) = pins {
                owner.pins = pins.clone();
            }
            owner.revision = owner.revision.checked_add(1).ok_or_else(pending)?;
        }
        Slot::HeadSupersession(owner) => {
            if owner.candidate != HeadWitness::capture(expected)? {
                return Err(pending());
            }
            owner.candidate = HeadWitness::capture(next)?;
            if let Some(pins) = pins {
                owner.pins = pins.clone();
            }
        }
    }
    let next_bytes = canonical_json_bytes(&slot)?;
    let adoption = db.pairing_adoption()?;
    db.commit_authority_refresh(&AuthorityRefreshCommit {
        expected: Some(&bytes),
        next: &next_bytes,
        expected_head: Some(expected),
        expected_adoption: adoption.as_ref(),
        adoption: None,
        retire_head: false,
        replacement_head: Some(next),
    })?;
    Ok(())
}

/// Memory-only proof tied to the actual unlock and selected writer. Never serialized/exported.
pub(crate) struct DrainedRefreshOwner {
    selection: Selection,
    reader: ramflux_storage::PairingAdmissionReader,
    account_id: String,
}
impl DrainedRefreshOwner {
    /// The native unlock caller has opened data only and has not admitted a network owner.
    pub(crate) fn on_unlock(client: &crate::RamfluxClient) -> Result<Self, SdkError> {
        let db = client.account_db()?;
        Ok(Self {
            selection: selection(client.account_index()?.root(), db)?,
            reader: db.pairing_admission_reader(),
            account_id: db.local_account_id.clone(),
        })
    }
    /// Called after awaited stop/drain on the account actor, before taking the signing owner.
    pub(crate) fn after_runtime_drain(
        account: &crate::bus::state::LocalBusAccountState,
    ) -> Result<Self, SdkError> {
        if account.connection.is_some() {
            return Err(pending());
        }
        Self::on_unlock(&account.client)
    }
    pub(crate) fn require(&self, root: &Path, db: &AccountDb) -> Result<(), SdkError> {
        if self.account_id != db.local_account_id
            || !self.reader.is_open()
            || self.selection != selection(root, db)?
        {
            return Err(pending());
        }
        let _ = self.reader.renewal_head_for(root, &self.account_id)?;
        Ok(())
    }
}

/// Finish only the already-linked S2 retirement before another target needs the bounded marker
/// slot. The expired I2 is not installed: its exact pending marker remains the active fence.
pub(crate) fn prepare_marker_capacity(
    root: &Path,
    db: &AccountDb,
    now: u64,
) -> Result<(), SdkError> {
    let Some(bytes) = db.authority_refresh_owner()? else { return Ok(()) };
    let Slot::InstallHandover(owner) = decode(&bytes)? else { return Ok(()) };
    if owner.phase == Phase::Complete {
        return Ok(());
    }
    require_actual(root, db, &owner, now)?;
    if let Some(old) = &owner.owners.pending
        && old.operation_id != owner.target.operation_id
        && install_store::read_pending(root, &owner.account_id, &owner.target.operation_id)?
            .is_some()
        && let Some(actual) =
            install_store::read_pending(root, &owner.account_id, &old.operation_id)?
    {
        if actual != *old {
            return Err(pending());
        }
        install_store::remove_pending(root, &owner.account_id, &old.operation_id)?;
    }
    Ok(())
}

/// A prepared-only renewal has no remote outcome. A user head mutation may retire it while
/// the ordinary baseline is still usable; an active `InstallHandover` is never discarded here.
pub(crate) fn retire_prepared_renewal(
    root: &Path,
    db: &AccountDb,
    id: &str,
    operation: &str,
    hash: &str,
) -> Result<bool, SdkError> {
    let _lock = activate::authority_lock(root, id)?;
    let Some(bytes) = db.authority_refresh_owner()? else { return Ok(false) };
    let mut slot = decode(&bytes)?;
    let Slot::HeadSupersession(owner) = &mut slot else { return Ok(false) };
    let Some(head) = db.pairing_head()? else { return Ok(false) };
    if owner.retired
        || owner.selection != selection(root, db)?
        || owner.candidate != HeadWitness::capture(&head)?
        || head.kind != "branch_renewal"
        || head.state != "prepared"
        || head.operation_id != operation
        || head.candidate_hash != hash
    {
        return Ok(false);
    }
    owner.retired = true;
    let next = canonical_json_bytes(&slot)?;
    let adoption = db.pairing_adoption()?;
    db.commit_authority_refresh(&AuthorityRefreshCommit {
        expected: Some(&bytes),
        next: &next,
        expected_head: Some(&head),
        expected_adoption: adoption.as_ref(),
        adoption: None,
        retire_head: true,
        replacement_head: None,
    })?;
    Ok(true)
}
/// Reject a stale callback attempting to allocate a second candidate for a retained old owner.
pub(crate) fn operation_retired(db: &AccountDb, operation: &str) -> Result<bool, SdkError> {
    let Some(bytes) = db.authority_refresh_owner()? else { return Ok(false) };
    Ok(match decode(&bytes)? {
        Slot::HeadSupersession(owner) => {
            owner.previous.as_ref().is_some_and(|h| h.operation_id == operation)
                || (owner.retired && owner.candidate.operation_id == operation)
        }
        Slot::InstallHandover(owner) => {
            owner.retired_head.as_ref().is_some_and(|h| h.operation_id == operation)
                || matches!(&owner.source, Source::InterruptedRefresh { install,.. } if install.operation_id==operation && operation != owner.target.operation_id)
        }
    })
}
