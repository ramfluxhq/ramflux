// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Pairing's native authority-file owner. No seed or credential crosses this boundary.

use super::{BornAccount, CreationState, StoredAuthority, directory, invalid};
use crate::SdkError;
use crate::custody::PrimaryVault;
use crate::custody::pairing::install_store::Install;
use crate::custody::pairing::publication::head_changed;
use ramflux_crypto::custody::{AuthorityPins, PinOutcome};
use ramflux_protocol::custody::{CustodyAuthority, object_hash};
use std::{fs, path::Path};

pub(crate) fn verify_local(
    install: &Install,
    authority: &CustodyAuthority,
    vault: &dyn PrimaryVault,
    now: u64,
) -> Result<(), SdkError> {
    install.validate()?;
    // Full installs additionally need immutable generation/adoption/index agreement.
    // The legacy authority-only owner must remain closed until that owner is wired.
    if install.full_transfer.is_some() {
        return Err(SdkError::PairingCode("PublicationPending"));
    }
    verify_keys_and_record(install, authority, vault, now)
}
/// Data preparation only: no authority file, selection or ordinary admission is changed.
pub(crate) fn verify_generation_keys(
    install: &Install,
    authority: &CustodyAuthority,
    vault: &dyn PrimaryVault,
    now: u64,
) -> Result<(), SdkError> {
    install.validate()?;
    if install.full_transfer.is_none() {
        return Err(SdkError::PairingCode("WrongContext"));
    }
    verify_keys_and_record(install, authority, vault, now)
}
fn verify_keys_and_record(
    install: &Install,
    authority: &CustodyAuthority,
    vault: &dyn PrimaryVault,
    now: u64,
) -> Result<(), SdkError> {
    let verified = ramflux_crypto::custody::verify_publication(authority, now)?;
    let body = &verified.envelope().body;
    if body.account_anchor != install.account_anchor {
        return Err(head_changed("acknowledge_install_anchor"));
    }
    if install.record_hash.as_deref() != Some(object_hash(verified.envelope())?.as_str()) {
        return Err(head_changed("acknowledge_install_record"));
    }
    if install.recipient_ref.account_anchor != body.account_anchor {
        return Err(head_changed("acknowledge_install_recipient_anchor"));
    }
    let cert = verified.authorize(&install.recipient_ref, "register", now)?;
    let branch =
        vault.load_branch(&install.branch_vault_ref, &body.principal_id, &install.recipient_ref)?;
    if branch.signing.hybrid_public_key()? != cert.branch_signing_public_key
        || ramflux_protocol::encode_base64url(branch.agreement.public)
            != cert.agreement_identity_public_key
    {
        return Err(SdkError::PairingCode("VaultUnavailable"));
    }
    let hosted_agent = body.principal_kind == ramflux_protocol::PrincipalKind::HeadlessAi
        && authority.custodian_publication.is_some();
    if let Some(reference) = &install.primary_vault_ref {
        if (!hosted_agent
            && body.master_certificate.body.primary_device_ref != install.recipient_ref)
            || vault.load_primary(reference)?.public_key()
                != body.master_certificate.body.self_signing_public_key
        {
            return Err(SdkError::PairingCode("PrimaryRequired"));
        }
    } else if body.master_certificate.body.primary_device_ref == install.recipient_ref {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    if install.data_vault_ref
        != ramflux_storage::FileVaultSecretSource::owner_ref(&install.account_id)
    {
        return Err(SdkError::PairingField("data_vault_ref"));
    }
    Ok(())
}

/// Caller holds the authority lock and has verified independent native head evidence.
pub(crate) fn write_authority(
    root: &Path,
    install: &Install,
    authority: &CustodyAuthority,
    vault: &dyn PrimaryVault,
    now: u64,
) -> Result<(), SdkError> {
    verify_local(install, authority, vault, now)?;
    write_verified_authority(root, install, authority, vault, now)
}
pub(crate) fn write_generation_authority(
    local: &crate::custody::pairing::Installation<'_>,
    install: &Install,
    authority: &CustodyAuthority,
    selected: &ramflux_storage::FullSelectedReceiverGeneration,
) -> Result<(), SdkError> {
    selected.require_database(local.db)?;
    let adoption =
        local.db.pairing_adoption()?.ok_or(SdkError::PairingCode("PublicationPending"))?;
    crate::custody::pairing::full_generation::require_selected_full_generation(
        local.root, install, &adoption,
    )?;
    verify_generation_keys(install, authority, local.vault, local.now)?;
    write_verified_authority(local.root, install, authority, local.vault, local.now)
}
fn write_verified_authority(
    root: &Path,
    install: &Install,
    authority: &CustodyAuthority,
    vault: &dyn PrimaryVault,
    now: u64,
) -> Result<(), SdkError> {
    let dir = directory(root, &install.account_id)?;
    super::genesis::require_owned_reservation(
        root,
        &install.account_id,
        &install.account_anchor,
        &dir,
    )?;
    let verified = ramflux_crypto::custody::verify_publication(authority, now)?;
    let mut stored = if dir.join("authority.json").try_exists()? {
        let current = super::load_data_account(root, &install.account_id, now)?;
        if current.record().body.account_anchor != install.account_anchor
            || current.stored.branch_vault_ref != install.branch_vault_ref
        {
            return Err(invalid());
        }
        let mut stored = current.stored;
        if !matches!(
            stored.pins.observe_with_previous(&verified, Some(&stored.record))?,
            PinOutcome::Advanced | PinOutcome::Unchanged
        ) {
            return Err(head_changed("acknowledge_write_pins"));
        }
        stored
    } else {
        if install.recipient_mode != "new" || install.prior_record_hash.is_some() {
            return Err(invalid());
        }
        let mut pins = AuthorityPins::default();
        pins.observe(&verified)?;
        pins.discard_retained_records();
        StoredAuthority {
            schema: "ramflux.local.custody_account.v1".into(),
            local_account_id: install.account_id.clone(),
            local_device_id: install.recipient_ref.device_id.clone(),
            state: CreationState::NetworkingPending,
            last_registration_hash: None,
            networking_reason: None,
            networking_node: None,
            capacity_retry_at: None,
            pending_branch: false,
            custody_v3_observed: true,
            pairing_adoption_required: true,
            primary_vault_ref: String::new(),
            branch_vault_ref: install.branch_vault_ref.clone(),
            vault_class: vault.vault_class().into(),
            record: authority.publication.record.clone(),
            compacted_ids: authority.publication.compacted_ids.clone(),
            custodian_publication: authority.custodian_publication.clone().map(Box::new),
            pins,
            message_layer_sequences: std::collections::BTreeMap::default(),
            custodian_account_id: None,
            agent_provisioning_vault_ref: None,
        }
    };
    stored.pairing_adoption_required = true;
    stored.record = authority.publication.record.clone();
    stored.compacted_ids.clone_from(&authority.publication.compacted_ids);
    stored.custodian_publication = authority.custodian_publication.clone().map(Box::new);
    stored.primary_vault_ref = install.primary_vault_ref.clone().unwrap_or_default();
    super::super::layer_declaration::remember_sequences(
        &mut stored.message_layer_sequences,
        &stored.record.body.account_anchor,
        &stored.record.body.devices,
    )?;
    let bytes = ramflux_protocol::canonical_json_bytes(&stored)?;
    if bytes.len() > super::MAX_STORED_AUTHORITY_BYTES {
        return Err(invalid());
    }
    let temp = dir.join(format!(
        ".authority-{}",
        ramflux_protocol::encode_base64url(*super::super::random()?)
    ));
    let result = (|| {
        super::create_private_temp(&temp, &bytes)?;
        super::record_trace::write(
            "pairing_authority_install",
            root,
            &install.account_id,
            &stored.record,
            || fs::rename(&temp, dir.join("authority.json")),
        )?;
        crate::platform::fs::sync_path(&dir)?;
        Ok::<_, SdkError>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub(crate) fn matches_install(account: &BornAccount, install: &Install) -> Result<bool, SdkError> {
    Ok(install.full_transfer.is_none() && matches_authority_owners(account, install)?)
}
pub(crate) fn matches_generation_install(
    account: &BornAccount,
    install: &Install,
) -> Result<bool, SdkError> {
    if install.full_transfer.is_none() {
        return Ok(false);
    }
    matches_authority_owners(account, install)
}
fn matches_authority_owners(account: &BornAccount, install: &Install) -> Result<bool, SdkError> {
    Ok(object_hash(account.record())?.as_str() == install.record_hash.as_deref().unwrap_or("")
        && matches_local_install_owners(account, install)?)
}

// Local key locators only. A completed DB/generation receipt is still required for refresh;
// these fields never prove that the installed authority is current for ordinary admission.
pub(crate) fn matches_local_install_owners(
    account: &BornAccount,
    install: &Install,
) -> Result<bool, SdkError> {
    Ok(account.local_account_id() == install.account_id
        && account.local_device_id()? == install.recipient_ref.device_id
        && account.record().body.account_anchor == install.account_anchor
        && account.branch_vault_ref() == install.branch_vault_ref
        && account.primary_vault_ref() == install.primary_vault_ref.as_deref().unwrap_or(""))
}

pub(super) fn require_installed_marker(root: &Path, account: &BornAccount) -> Result<(), SdkError> {
    use crate::custody::pairing::install_store;
    let id = account.local_account_id();
    let pending = install_store::list_pending(root, id)?;
    let installed = install_store::read_installed(root, id)?;
    if install_store::pending_blocks_network(&pending, installed.as_ref()) {
        return Err(SdkError::PairingCode("PublicationPending"));
    }
    match installed {
        Some(row)
            if row.full_transfer.is_some()
                || crate::custody::pairing::full_generation::has_selected_full_generation(
                    root, id,
                )? =>
        {
            crate::custody::pairing::full_generation::require_installed_native_generation(
                root, account, &row,
            )?;
        }
        Some(row) if row.state != "installed" || !matches_install(account, &row)? => {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        None if account.stored.pairing_adoption_required => {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        _ => {}
    }
    Ok(())
}

/// Remove an unpublished pairing reservation and its owned data/file-vault directory when no
/// `authority.json` has been published.
pub(crate) fn discard_unpublished_pairing_account(
    root: &Path,
    id: &str,
    anchor: &str,
) -> Result<(), SdkError> {
    let dir = directory(root, id)?;
    if super::authority_exists(root, id)? || dir.join("authority.json").try_exists()? {
        return Ok(());
    }
    let index = ramflux_storage::AccountIndex::open(root)?;
    match index.account(id) {
        Ok(row) if row.principal_commitment == anchor => {
            index.clear_device_wrapped_db_key(id)?;
            index.reset_code_attempts(id)?;
        }
        Ok(_) => return Ok(()),
        Err(ramflux_storage::StorageError::AccountNotFound(_)) => {}
        Err(error) => return Err(error.into()),
    }
    drop(index);
    let vault_key = ramflux_storage::FileVaultSecretSource::new(root).vault_secret_path(id);
    if let Some(vault_parent) = vault_key.parent() {
        for candidate in [vault_parent, vault_key.as_path()] {
            match fs::symlink_metadata(candidate) {
                Ok(meta) if meta.file_type().is_symlink() => return Err(super::erase_symlink()),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        match fs::remove_file(&vault_key) {
            Ok(()) => {
                let _ = crate::platform::fs::sync_path(vault_parent);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    super::genesis::discard_unpublished(root, id, anchor)
}
