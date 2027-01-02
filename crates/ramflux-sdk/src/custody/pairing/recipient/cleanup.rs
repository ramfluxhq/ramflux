// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Cleanup of unpublished `new`-mode recipient staging residue on terminal failure or setup abort.

use super::{StageNew, StagedRecipient};
use crate::SdkError;
use crate::custody::PrimaryVault;
use crate::custody::pairing::install_store;
use crate::custody::pairing::local_credential::{cancel_credential, remove_reservation};
use std::path::Path;

pub(super) fn rollback_failed_stage_new(request: &StageNew<'_>, staged: &StagedRecipient) {
    cancel_credential(request.root, request.account_id);
    let _ = remove_reservation(request.root, request.account_id);
    let _ = install_store::remove_pending(
        request.root,
        request.account_id,
        &staged.install.operation_id,
    );
    let _ = crate::custody::discard_unpublished_pairing_account(
        request.root,
        request.account_id,
        &staged.recipient_ref.account_anchor,
    );
    super::super::coordinator::registry::release_event_stream_if_unused(
        request.root,
        request.account_id,
    );
}

/// Remove unpublished pre-authority staging artifacts for a `new` recipient after its DB loan is
/// dropped. Never touches an account with `authority.json`, `installed.json`, `existing` mode,
/// or a prepared/released candidate (`record_hash.is_some()`).
pub(crate) fn cleanup_unpublished_new_recipient(
    root: &Path,
    account_id: &str,
    expected_operation_id: &str,
    account_anchor: &str,
    vault: &dyn PrimaryVault,
) -> Result<(), SdkError> {
    crate::custody::valid_id(account_id)?;
    let dir = root.join("custody_accounts").join(account_id);
    if crate::custody::authority_exists(root, account_id)?
        || dir.join("authority.json").try_exists()?
    {
        return Ok(());
    }
    if install_store::read_installed(root, account_id)?.is_some() {
        return Ok(());
    }
    let pending = install_store::list_pending(root, account_id)?;
    if pending.is_empty() {
        if !crate::custody::account_exists(root, account_id)?
            && matches!(
                ramflux_storage::AccountIndex::open(root)?.account(account_id),
                Err(ramflux_storage::StorageError::AccountNotFound(_))
            )
        {
            crate::bus::pairing::home_node::clear_pending_home_node(root, account_id);
            crate::client::device_label::clear_pending_declaration(root, account_id);
            super::super::coordinator::registry::release_event_stream_if_unused(root, account_id);
        }
        return Ok(());
    }
    let [row] = pending.as_slice() else {
        return Ok(());
    };
    if row.operation_id != expected_operation_id
        || row.recipient_mode != "new"
        || row.account_anchor != account_anchor
        || row.record_hash.is_some()
        || row.full_transfer.is_some()
        || !matches!(row.state.as_str(), "reserved" | "vault_durable")
    {
        return Ok(());
    }
    if row.state == "vault_durable" {
        delete_vault_ignore_missing(vault, &row.branch_vault_ref)?;
        match crate::client::device_unlock::delete_device_secret(vault, account_id) {
            Ok(()) | Err(SdkError::CustodyVault(crate::custody::CustodyVaultReason::Missing)) => {}
            Err(error) => return Err(error),
        }
    }
    cancel_credential(root, account_id);
    remove_reservation(root, account_id)?;
    install_store::remove_pending(root, account_id, &row.operation_id)?;
    crate::bus::pairing::home_node::clear_pending_home_node(root, account_id);
    crate::client::device_label::clear_pending_declaration(root, account_id);
    crate::custody::discard_unpublished_pairing_account(root, account_id, account_anchor)?;
    super::super::coordinator::registry::release_event_stream_if_unused(root, account_id);
    Ok(())
}

fn delete_vault_ignore_missing(vault: &dyn PrimaryVault, reference: &str) -> Result<(), SdkError> {
    if reference.is_empty() {
        return Ok(());
    }
    match vault.delete(reference) {
        Ok(()) | Err(SdkError::CustodyVault(crate::custody::CustodyVaultReason::Missing)) => Ok(()),
        Err(error) => Err(error),
    }
}
