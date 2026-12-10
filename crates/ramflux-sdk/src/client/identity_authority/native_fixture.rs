// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![cfg(test)]

//! Genuine native signatures and scoped private-state fixtures for authority contract ports.
use super::*;
use crate::client::native_test_support::{Fixture, TestResult};
use ramflux_protocol::custody::{CustodyManifest, DeviceRef};

pub(super) fn pair(local: &Fixture, remote: &Fixture) -> TestResult<String> {
    let local_ref = local.client.owned_device_identity()?;
    let remote_ref = remote.client.owned_device_identity()?;
    let bundle = remote.client.load_x3dh_private_state(&remote_ref)?.bundle;
    let hash = crate::dm::prekey_bundle_hash(&bundle)?;
    let message = GatewayDirectMessage {
        conversation_id: "authority-contract".into(),
        message_id: "authority-contract".into(),
        envelope_id: "authority-contract".into(),
        source_principal_id: local.manifest.principal_id.clone(),
        sender_id: local_ref.device_id().into(),
        recipient_device_id: Some(remote_ref.device_id().into()),
        recipient_principal_commitment: Some(remote_ref.root_commitment().into()),
        target_delivery_id: remote_ref.storage_key().into(),
        encrypted_body: Vec::new(),
        created_at: now_unix_timestamp(),
        ttl: 3600,
    };
    let (session, _) = local.client.create_send_dm_session_from_bundle(
        &message,
        remote_ref.device_id(),
        bundle,
        local_ref.device_id(),
    )?;
    local.client.persist_pair(&local_ref, &remote_ref, &hash, &session)?;
    Ok(format!("dm-pair/session/{}", session.session_id))
}

pub(super) fn revoke(owner: &Fixture, device: &str) -> TestResult<SdkDeviceManifestResponse> {
    let mut native = owner.manifest.custody.as_ref().ok_or("native authority")?.clone();
    let now = crate::custody::network_now()?;
    let primary = owner.vault.primary_for_public_key(
        &native.publication.record.body.master_certificate.body.self_signing_public_key,
    )?;
    let current =
        ramflux_crypto::custody::verify_record(&native.publication.record, now, None, None)?;
    native.publication.record = primary.revoke_device(&current, device, now)?;
    native.devices.retain(|entry| entry.device_ref.device_id != device);
    Ok(SdkDeviceManifestResponse::from_native(*native)?)
}

pub(super) fn reopen(peer: &mut Fixture) -> TestResult {
    let account = peer.client.account_db()?.local_account_id.clone();
    drop(std::mem::replace(&mut peer.client, RamfluxClient::new()));
    peer.client.open_account_index(&peer.root.0)?;
    peer.client.unlock_account(&account, b"native fixture data passphrase")?;
    peer.client
        .initialize_born_v3_branch_for_fixture(&peer.config.device_id, peer.vault.as_ref())?;
    Ok(())
}

pub(super) fn rotate(owner: &Fixture, target: &Fixture) -> TestResult<SdkDeviceManifestResponse> {
    let mut native = owner.manifest.custody.as_ref().ok_or("native authority")?.clone();
    let primary = owner.vault.primary_for_public_key(
        &native.publication.record.body.master_certificate.body.self_signing_public_key,
    )?;
    let mut body = native.publication.record.body.clone();
    body.previous_record_hash =
        Some(ramflux_protocol::custody::object_hash(&native.publication.record)?);
    body.device_set_epoch += 1;
    let entry =
        body.devices.iter_mut().find(|d| d.device_id == target.config.device_id).ok_or("device")?;
    let mut certificate = entry.branch_certificate.as_ref().ok_or("certificate")?.body.clone();
    certificate.device_epoch += 1;
    certificate.cert_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
    let branch = ramflux_crypto::create_device_branch(
        &owner.manifest.principal_id,
        &target.config.device_id,
        certificate.device_epoch,
        ramflux_crypto::random_32()?,
    );
    let agreement = ramflux_crypto::X25519KeyPair::from_seed(ramflux_crypto::random_32()?);
    let signed = ramflux_crypto::X25519KeyPair::from_seed(ramflux_crypto::random_32()?);
    certificate.branch_signing_public_key =
        ramflux_protocol::encode_base64url(branch.signing_key.verifying_key().to_bytes());
    certificate.agreement_identity_public_key =
        ramflux_protocol::encode_base64url(agreement.public);
    let commitments = ramflux_crypto::device_key_commitments(
        &certificate.branch_signing_public_key,
        &certificate.agreement_identity_public_key,
    )?;
    entry.device_epoch = certificate.device_epoch;
    entry.signing_key_commitment = commitments.0;
    entry.agreement_key_commitment = commitments.1;
    entry.message_layer =
        Some(ramflux_crypto::custody::sign_enrollment_layer(&branch, &certificate)?);
    entry.branch_certificate = Some(primary.certify_branch(certificate)?);
    let advertised = native
        .devices
        .iter_mut()
        .find(|d| d.device_ref.device_id == target.config.device_id)
        .ok_or("advertisement")?;
    advertised.device_ref.device_epoch = entry.device_epoch;
    advertised.message_layer = entry.message_layer.clone();
    advertised.prekey_bundle = serde_json::to_value(ramflux_crypto::create_prekey_bundle(
        &branch, &agreement, "rotated", &signed, None, None,
    )?)?;
    native.publication.record = primary.sign_record(body)?;
    Ok(SdkDeviceManifestResponse::from_native(*native)?)
}

/// Endorse actual branch-signed declarations; injected selection clocks never alter revocation.
pub(super) fn layers(
    owner: &Fixture,
    devices: &[(&Fixture, u64, u64)],
) -> TestResult<CustodyManifest> {
    let mut native = (**owner.manifest.custody.as_ref().ok_or("native authority")?).clone();
    let primary = owner.vault.primary_for_public_key(
        &native.publication.record.body.master_certificate.body.self_signing_public_key,
    )?;
    let mut body = native.publication.record.body.clone();
    body.previous_record_hash =
        Some(ramflux_protocol::custody::object_hash(&native.publication.record)?);
    body.device_set_epoch += 1;
    for (fixture, issued, expires) in devices {
        let id = fixture.client.owned_device_identity()?;
        let entry =
            body.devices.iter_mut().find(|d| d.device_id == id.device_id()).ok_or("device")?;
        let sequence =
            entry.message_layer.as_ref().map_or(1, |d| d.declaration.declaration_sequence + 1);
        entry.message_layer = Some(crate::custody::sign_layer_declaration(
            fixture.client.device_branch.as_ref().ok_or("branch")?,
            DeviceRef {
                account_anchor: id.root_commitment().into(),
                device_id: id.device_id().into(),
                device_epoch: entry.device_epoch,
            },
            ramflux_protocol::message::registry::COMPILED_LAYER,
            sequence,
            *issued,
            *expires,
        )?);
        body.issued_at = body.issued_at.max(*issued);
    }
    native.publication.record = primary.sign_record(body)?;
    for ad in &mut native.devices {
        ad.message_layer = native
            .publication
            .record
            .body
            .devices
            .iter()
            .find(|d| d.device_id == ad.device_ref.device_id)
            .ok_or("device")?
            .message_layer
            .clone();
    }
    Ok(native)
}
