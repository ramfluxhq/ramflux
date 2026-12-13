// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Atomic public own-head adoption keeps independently held credentials and mode immutable.
use super::{
    MAX_STORED_AUTHORITY_BYTES, create_private_temp, directory, invalid, load_data_account,
};
use crate::SdkError;
use ramflux_crypto::custody::PinOutcome;
use ramflux_protocol::custody::CustodyAuthority;
use std::{fs, path::Path};

/// Durable `pairing_head` is a fence: another operation must not mint a second candidate.
#[must_use]
pub(crate) fn pending_head_fence_blocks(
    pending_operation: Option<&str>,
    writer_operation: &str,
) -> bool {
    pending_operation.is_some_and(|operation| operation != writer_operation)
}

pub(crate) fn accept_publication(
    root: &Path,
    id: &str,
    authority: &CustodyAuthority,
    now: u64,
) -> Result<PinOutcome, SdkError> {
    let verified = ramflux_crypto::custody::verify_publication(authority, now)?;
    let dir = directory(root, id)?;
    let lock = crate::platform::fs::open_owner_only_read_write(&dir.join(".authority.lock"))?;
    crate::platform::fs::lock_exclusive(&lock)?;
    let mut account = load_data_account(root, id, now)?;
    if verified.envelope().body.account_anchor != account.record().body.account_anchor {
        return Err(invalid());
    }
    let outcome =
        account.stored.pins.observe_with_previous(&verified, Some(&account.stored.record))?;
    super::super::layer_declaration::remember_sequences(
        &mut account.stored.message_layer_sequences,
        &account.stored.record.body.account_anchor,
        &account.stored.record.body.devices,
    )?;
    if outcome == PinOutcome::Unchanged
        && account.stored.compacted_ids == authority.publication.compacted_ids
        && account.stored.custodian_publication.as_deref()
            == authority.custodian_publication.as_ref()
    {
        return Ok(outcome);
    }
    if !matches!(outcome, PinOutcome::Fenced(_)) {
        super::super::layer_declaration::remember_sequences(
            &mut account.stored.message_layer_sequences,
            &authority.publication.record.body.account_anchor,
            &authority.publication.record.body.devices,
        )?;
        account.stored.record = authority.publication.record.clone();
        account.stored.compacted_ids.clone_from(&authority.publication.compacted_ids);
        account.stored.custodian_publication =
            authority.custodian_publication.clone().map(Box::new);
        account.verified = verified;
    }
    let bytes = ramflux_protocol::canonical_json_bytes(&account.stored)?;
    if bytes.len() > MAX_STORED_AUTHORITY_BYTES {
        return Err(invalid());
    }
    let temp = dir.join(format!(
        ".authority-{}",
        ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
    ));
    let result = (|| -> Result<(), SdkError> {
        create_private_temp(&temp, &bytes)?;
        super::record_trace::write("accept_publication", root, id, &account.stored.record, || {
            fs::rename(&temp, dir.join("authority.json"))
        })?;
        crate::platform::fs::sync_path(&dir)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result?;
    Ok(outcome)
}

#[cfg(test)]
#[path = "publication_tests.rs"]
mod tests;

/// Caller holds the authority writer fence. Retain issued declaration high-water before an
/// unknown candidate is superseded; this neither adopts that head nor grants its permissions.
pub(crate) fn remember_issued_layers(
    root: &Path,
    id: &str,
    candidate: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
) -> Result<(), SdkError> {
    let mut stored = super::read_stored(root, id)?;
    if candidate.body.account_anchor != stored.record.body.account_anchor
        || candidate.body.master_certificate != stored.record.body.master_certificate
    {
        return Err(invalid());
    }
    crate::custody::layer_declaration::remember_sequences(
        &mut stored.message_layer_sequences,
        &candidate.body.account_anchor,
        &candidate.body.devices,
    )?;
    let bytes = ramflux_protocol::canonical_json_bytes(&stored)?;
    if bytes.len() > MAX_STORED_AUTHORITY_BYTES {
        return Err(invalid());
    }
    let dir = directory(root, id)?;
    let temp = dir.join(format!(
        ".authority-{}",
        ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
    ));
    let result = (|| -> Result<(), SdkError> {
        create_private_temp(&temp, &bytes)?;
        super::record_trace::write("remember_issued_layers", root, id, &stored.record, || {
            fs::rename(&temp, dir.join("authority.json"))
        })?;
        crate::platform::fs::sync_path(&dir)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Caller holds the authority file fence. Persist equivocation evidence without adopting the
/// conflicting publication. This only removes authority and cannot open an ordinary session.
pub(crate) fn remember_refresh_conflict(
    root: &Path,
    id: &str,
    authority: &CustodyAuthority,
    now: u64,
) -> Result<(), SdkError> {
    let verified = ramflux_crypto::custody::verify_publication(authority, now)?;
    let mut stored = super::read_stored(root, id)?;
    if !matches!(
        stored.pins.observe_with_previous(&verified, Some(&stored.record))?,
        PinOutcome::Fenced(_)
    ) {
        return Ok(());
    }
    let bytes = ramflux_protocol::canonical_json_bytes(&stored)?;
    if bytes.len() > MAX_STORED_AUTHORITY_BYTES {
        return Err(invalid());
    }
    let dir = directory(root, id)?;
    let temp = dir.join(format!(
        ".authority-{}",
        ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
    ));
    let result = (|| -> Result<(), SdkError> {
        create_private_temp(&temp, &bytes)?;
        super::record_trace::write("remember_refresh_conflict", root, id, &stored.record, || {
            fs::rename(&temp, dir.join("authority.json"))
        })?;
        crate::platform::fs::sync_path(&dir)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Caller holds the authority writer fence. Retain an independently observed accepted native
/// head's pins/denials while leaving the authority record and installation owners untouched.
pub(crate) fn remember_refresh_observation(
    root: &Path,
    id: &str,
    authority: &CustodyAuthority,
    now: u64,
) -> Result<ramflux_crypto::custody::AuthorityPins, SdkError> {
    let verified = ramflux_crypto::custody::verify_publication(authority, now)?;
    let mut stored = super::read_stored(root, id)?;
    let outcome = stored.pins.observe_with_previous(&verified, Some(&stored.record))?;
    crate::custody::layer_declaration::remember_sequences(
        &mut stored.message_layer_sequences,
        &authority.publication.record.body.account_anchor,
        &authority.publication.record.body.devices,
    )?;
    let bytes = ramflux_protocol::canonical_json_bytes(&stored)?;
    if bytes.len() > MAX_STORED_AUTHORITY_BYTES {
        return Err(SdkError::PairingCode("Capacity"));
    }
    let dir = directory(root, id)?;
    let temp = dir.join(format!(
        ".authority-{}",
        ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
    ));
    let result = (|| -> Result<(), SdkError> {
        create_private_temp(&temp, &bytes)?;
        super::record_trace::write(
            "remember_refresh_observation",
            root,
            id,
            &stored.record,
            || fs::rename(&temp, dir.join("authority.json")),
        )?;
        crate::platform::fs::sync_path(&dir)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result?;
    if matches!(outcome, PinOutcome::Fenced(_)) {
        return Err(SdkError::CustodyForkFenced);
    }
    Ok(stored.pins)
}

/// Two independently valid same-epoch heads remove authority even when one was an unknown local
/// publication. Caller supplies public bytes only; no candidate is installed by this function.
pub(crate) fn remember_pending_conflict(
    root: &Path,
    id: &str,
    candidate: &CustodyAuthority,
    current: &CustodyAuthority,
    now: u64,
) -> Result<(), SdkError> {
    let _lock = crate::custody::pairing::activate::authority_lock(root, id)?;
    let first = ramflux_crypto::custody::verify_publication(candidate, now)?;
    let second = ramflux_crypto::custody::verify_publication(current, now)?;
    let mut stored = super::read_stored(root, id)?;
    let mut pins = stored.pins.clone();
    pins.observe_with_previous(&first, Some(&stored.record))?;
    if !matches!(
        pins.observe_with_previous(&second, Some(&candidate.publication.record))?,
        PinOutcome::Fenced(_)
    ) {
        return Err(invalid());
    }
    stored.pins = pins;
    let bytes = ramflux_protocol::canonical_json_bytes(&stored)?;
    if bytes.len() > MAX_STORED_AUTHORITY_BYTES {
        return Err(SdkError::PairingCode("Capacity"));
    }
    let dir = directory(root, id)?;
    let temp = dir.join(format!(
        ".authority-{}",
        ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
    ));
    let result = (|| -> Result<(), SdkError> {
        create_private_temp(&temp, &bytes)?;
        super::record_trace::write("remember_pending_conflict", root, id, &stored.record, || {
            fs::rename(&temp, dir.join("authority.json"))
        })?;
        crate::platform::fs::sync_path(&dir)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
