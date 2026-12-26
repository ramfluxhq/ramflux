// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Native directory provenance and key substitution regressions through ordinary client APIs.
use super::*;
use crate::custody::tests::{Root, TestVault, create};
use ramflux_protocol::custody::{CustodyManifest, CustodyManifestDevice, Publication};
use serde_json::json;
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn manifest_for(
    account: &crate::custody::BornAccount,
    vault: &TestVault,
    now: u64,
) -> TestResult<CustodyManifest> {
    let (reference, credentials) = account.credentials(vault, "primary", now)?;
    let signed = ramflux_crypto::X25519KeyPair::random()?;
    let bundle = ramflux_crypto::create_custody_prekey_bundle(
        &credentials.signing,
        &credentials.agreement,
        "native-signed",
        &signed,
        None,
        None,
    )?;
    let identity =
        ramflux_crypto::RootQualifiedDeviceRef::from_custody_record(account.verified(), "primary")?;
    Ok(CustodyManifest {
        publication: Publication { record: account.record().clone(), compacted_ids: None },
        custodian_publication: None,
        devices: vec![CustodyManifestDevice {
            device_ref: reference.clone(),
            target_delivery_id: identity.storage_key().into(),
            prekey_bundle: serde_json::to_value(bundle)?,
            message_layer: crate::custody::layer_declaration::endorsed_for(
                account.record(),
                &reference,
            ),
        }],
    })
}
fn native_manifest(
    root: &Root,
    id: &str,
    vault: &TestVault,
    now: u64,
) -> TestResult<CustodyManifest> {
    manifest_for(&create(&root.0, id, vault, now)?, vault, now)
}
fn receiver(root: &Root, vault: &TestVault, now: u64) -> TestResult<RamfluxClient> {
    let account = create(&root.0, "receiver", vault, now)?;
    let mut client = RamfluxClient::new();
    client.open_account_index(&root.0)?;
    client.seal_new_account_data(
        "receiver",
        &account.record().body.account_anchor,
        b"test-passphrase",
    )?;
    client.unlock_account("receiver", b"test-passphrase")?;
    let manifest = manifest_for(&account, vault, now)?;
    let anchor = account.record().body.account_anchor.clone();
    client.observe_custody_manifest(&manifest, &anchor, now)?;
    Ok(client)
}
#[test]
fn ordinary_directory_accepts_native_provenance_and_rejects_metadata_or_key_substitution()
-> TestResult {
    let root = Root::new()?;
    let vault = TestVault::default();
    let now = crate::custody::network_now()?;
    let native = native_manifest(&root, "peer", &vault, now)?;
    let anchor = native.publication.record.body.account_anchor.clone();
    let principal = native.publication.record.body.principal_id.clone();
    let material = crate::prekey::SdkDeviceManifestResponse::from_native(native.clone())?;
    assert!(material.signed_device_set.is_none());
    assert!(material.devices[0].branch_proof.is_none());
    RamfluxClient::verify_device_manifest_json(serde_json::to_value(&native)?, &anchor)?;
    let client = receiver(&root, &vault, now)?;
    client.persist_identity_directory(&material)?;
    let identity = client.peer_device_identity(&principal, "primary")?;
    assert_eq!(identity.root_commitment(), anchor);
    assert!(client.require_current_device_authorization(&identity).is_err());
    client.persist_observed_identity_directory_now(&material)?;
    client.require_current_device_authorization(&identity)?;
    // Neither restored evidence nor the public JSON import API can manufacture a fresh fetch.
    *client.native_head_freshness.borrow_mut() = NativeHeadFreshness::default();
    client.observe_device_manifest_json(serde_json::to_value(&material)?, &anchor)?;
    assert!(client.require_current_device_authorization(&identity).is_err());
    client.persist_observed_identity_directory_now(&material)?;
    client.require_current_device_authorization(&identity)?;
    assert_eq!(client.root_asserted_principal_kind(&principal)?, Some(PrincipalKind::Human));
    let profile = client.verified_identity_profile(&principal)?.ok_or("native profile absent")?;
    assert_eq!(profile.display_name, native.publication.record.body.profile.display_name);
    assert_eq!(profile.principal_commitment, anchor);
    assert_eq!(profile.kind, PrincipalKind::Human);
    let mut mixed = material.clone();
    mixed.root_public_key = ramflux_crypto::fixture_public_key_base64url();
    assert!(client.persist_observed_identity_directory_now(&mixed).is_err());
    let mut substituted = native;
    substituted.devices[0].prekey_bundle["device_identity_ed25519_public"] =
        serde_json::json!(ramflux_crypto::fixture_public_key_base64url());
    let substituted = crate::prekey::SdkDeviceManifestResponse::from_native(substituted)?;
    assert!(client.persist_observed_identity_directory_now(&substituted).is_err());
    client.require_current_device_authorization(&identity)?;
    Ok(())
}

#[tokio::test]
async fn native_message_layer_projection_must_match_endorsed_roster() -> TestResult {
    let fixture = crate::client::native_test_support::Fixture::new("layer-projection").await?;
    let now = crate::custody::network_now()?;
    let id = fixture.client.account_db()?.local_account_id.clone();
    let account = crate::custody::load_account(&fixture.root.0, &id, now)?;
    let mut native = (**fixture.manifest.custody.as_ref().ok_or("native manifest")?).clone();
    let device = native.devices[0].device_ref.clone();
    let (_, branch) = account.credentials(fixture.vault.as_ref(), &device.device_id, now)?;
    let primary = fixture.vault.primary_for_public_key(
        &account.record().body.master_certificate.body.self_signing_public_key,
    )?;
    let declaration = account.candidate_message_layer_publication(
        &fixture.root.0,
        &branch,
        &primary,
        ramflux_protocol::custody::MESSAGE_LAYER_FLOOR,
        crate::custody::DeclarationValidity { issued_at: now + 1, expires_at: now + 60 },
    )?;
    native.publication = declaration.clone();
    native.devices[0].message_layer = declaration.record.body.devices[0].message_layer.clone();

    // Transport bytes carry a substituted projection while the signed roster remains unchanged.
    let mut wire = serde_json::to_value(&native)?;
    let projection = &mut wire["devices"][0]["message_layer"]["declaration"]["expires_at"];
    *projection = serde_json::json!(projection.as_u64().ok_or("projection expiry")? + 1);
    let bytes = ramflux_protocol::canonical_json_bytes(&wire)?;
    let received: CustodyManifest = ramflux_protocol::custody::decode(
        &bytes,
        ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES,
    )?;
    let anchor = received.publication.record.body.account_anchor.clone();
    let client = receiver(&fixture.root, fixture.vault.as_ref(), now)?;
    let Err(error) = client.observe_custody_manifest(&received, &anchor, now + 2) else {
        return Err("substituted message-layer projection was accepted".into());
    };
    assert!(matches!(
        error,
        SdkError::InboundRejected(message)
            if message == "identity authority: custody message-layer projection differs from signed roster"
    ));
    Ok(())
}

#[test]
fn authenticated_native_head_is_retained_when_prekey_signature_is_bad() -> TestResult {
    let root = Root::new()?;
    let vault = TestVault::default();
    let now = crate::custody::network_now()?;
    let mut native = native_manifest(&root, "peer", &vault, now)?;
    let anchor = native.publication.record.body.account_anchor.clone();
    native.devices[0].prekey_bundle["signature_by_device_identity"] =
        serde_json::json!(ramflux_protocol::encode_base64url([0; 64]));
    let client = receiver(&root, &vault, now)?;
    assert!(client.observe_custody_manifest(&native, &anchor, now).is_err());
    assert!(client.current_custody_authority(&anchor, now)?.is_some());
    assert!(
        client
            .account_db()?
            .client_record("identity", &native.publication.record.body.principal_id)?
            .is_none()
    );
    Ok(())
}

#[test]
fn authority_only_observation_retains_verified_routes_but_revocation_removes_them() -> TestResult {
    let root = Root::new()?;
    let vault = TestVault::default();
    let now = crate::custody::network_now()?;
    let mut native = native_manifest(&root, "peer", &vault, now)?;
    let anchor = native.publication.record.body.account_anchor.clone();
    let principal = native.publication.record.body.principal_id.clone();
    let client = receiver(&root, &vault, now)?;
    client.observe_custody_manifest(&native, &anchor, now)?;
    let before =
        client.account_db()?.client_record("identity", &principal)?.ok_or("identity")?["devices"]
            .clone();
    assert_eq!(before.as_array().map(Vec::len), Some(1));
    native.devices.clear();
    client.observe_custody_manifest(&native, &anchor, now)?;
    assert_eq!(
        client.account_db()?.client_record("identity", &principal)?.ok_or("identity")?["devices"],
        before
    );
    let primary = vault.primary_for_public_key(
        &native.publication.record.body.master_certificate.body.self_signing_public_key,
    )?;
    let current = client.current_custody_authority(&anchor, now)?.ok_or("authority")?;
    native.publication.record = primary.revoke_device(&current, "primary", now)?;
    client.observe_custody_manifest(&native, &anchor, now)?;
    assert_eq!(
        client.account_db()?.client_record("identity", &principal)?.ok_or("identity")?["devices"],
        json!([])
    );
    Ok(())
}

#[test]
fn native_safety_uses_stable_anchor_comparison_and_separate_roster_stamp() -> TestResult {
    let root = Root::new()?;
    let vault = TestVault::default();
    let now = crate::custody::network_now()?;
    let mut peer = native_manifest(&root, "peer", &vault, now)?;
    let anchor = peer.publication.record.body.account_anchor.clone();
    let client = receiver(&root, &vault, now)?;
    client.observe_custody_manifest(&peer, &anchor, now)?;
    let own = client.own_account_anchor()?;
    client.establish_friend_link("native-link", &own, &anchor)?;
    let before = client.contact_safety_number(&anchor)?;
    assert_eq!(before.algorithm_version, 2);
    assert_eq!(before.safety_number, ramflux_crypto::custody::safety_number(&own, &anchor)?);
    crate::client::contact_verification_cas::verify_linked_contact(&client, &anchor)?;
    assert_eq!(client.contact_safety_number(&anchor)?.verification_state, "verified");
    let primary = vault.primary_for_public_key(
        &peer.publication.record.body.master_certificate.body.self_signing_public_key,
    )?;
    let mut body = peer.publication.record.body.clone();
    body.previous_record_hash =
        Some(ramflux_protocol::custody::object_hash(&peer.publication.record)?);
    body.device_set_epoch += 1;
    body.profile.display_name = "Renamed Human".into();
    peer.publication.record = primary.sign_record(body)?;
    client.observe_custody_manifest(&peer, &anchor, now)?;
    let renamed = client.contact_safety_number(&anchor)?;
    assert_eq!(renamed.safety_number, before.safety_number);
    assert_eq!(renamed.contact_device_set_hash, before.contact_device_set_hash);
    assert_eq!(renamed.verification_state, "verification_stale");
    let current = client.current_custody_authority(&anchor, now)?.ok_or("authority")?;
    peer.publication.record = primary.revoke_device(&current, "primary", now)?;
    peer.devices.clear();
    client.observe_custody_manifest(&peer, &anchor, now)?;
    let revoked = client.contact_safety_number(&anchor)?;
    assert_eq!(revoked.safety_number, before.safety_number);
    assert_ne!(revoked.contact_device_set_hash, before.contact_device_set_hash);
    assert_eq!(revoked.verification_state, "verification_stale");
    Ok(())
}

#[tokio::test]
async fn observing_agent_custodian_preserves_human_own_device_manifest() -> TestResult {
    async {
        use ramflux_protocol::custody::{CustodyManifest, CustodyManifestDevice, DeviceRef};
        let root = crate::bus::runtime_tests::root("custodian-manifest");
        let (clients, _vault) =
            crate::client::surface::test_support::owned_terminals_with_vault(&root).await?;
        let agent = clients.first().ok_or("agent terminal")?;
        let human = clients.get(2).ok_or("human terminal")?;
        let sibling = clients.get(3).ok_or("human sibling")?;
        let account = human.born_v3_account.as_ref().ok_or("human account")?;
        let mut devices = Vec::new();
        for client in [human, sibling] {
            let identity = client.owned_device_identity()?;
            let branch = client.device_branch.as_ref().ok_or("human branch")?;
            let device_ref = DeviceRef {
                account_anchor: identity.root_commitment().into(),
                device_id: identity.device_id().into(),
                device_epoch: branch.device_epoch,
            };
            devices.push(CustodyManifestDevice {
                message_layer: crate::custody::layer_declaration::endorsed_for(
                    account.record(),
                    &device_ref,
                ),
                device_ref,
                target_delivery_id: identity.storage_key().into(),
                prekey_bundle: serde_json::to_value(
                    client.load_x3dh_private_state(&identity)?.bundle,
                )?,
            });
        }
        let manifest = crate::prekey::SdkDeviceManifestResponse::from_native(CustodyManifest {
            publication: account.publication(),
            custodian_publication: None,
            devices,
        })?;
        human.persist_observed_identity_directory_now(&manifest)?;
        assert_eq!(
            human.local_own_copy_manifest()?.devices.len(),
            2,
            "the real human manifest must start with both enrolled terminals",
        );
        let agent_manifest = agent.local_own_copy_manifest()?;
        human.persist_observed_identity_directory_now(&agent_manifest)?;
        assert_eq!(
            human.local_own_copy_manifest()?.devices.len(),
            2,
            "an agent's authority-only custodian observation must preserve the human's ready own-device manifest",
        );
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await
}

#[tokio::test]
async fn own_floor_allows_still_authorized_device_on_sibling_addition_and_blocks_revocation()
-> TestResult {
    use ramflux_protocol::custody::CustodyAuthority;
    let fixture = crate::client::native_test_support::Fixture::new("own-floor-sibling").await?;
    let mut native = fixture.manifest.custody.as_ref().ok_or("native authority")?.clone();
    let now = crate::custody::network_now()?.max(native.publication.record.body.issued_at);
    let primary = fixture.vault.primary_for_public_key(
        &native.publication.record.body.master_certificate.body.self_signing_public_key,
    )?;
    let current =
        ramflux_crypto::custody::verify_record(&native.publication.record, now, None, None)?;
    let branch = ramflux_crypto::create_custody_device_branch(
        &fixture.manifest.principal_id,
        "tablet",
        1,
        [21_u8; 32],
    );
    let agreement = ramflux_crypto::X25519KeyPair::from_seed([22_u8; 32]);
    let mut cert = native.publication.record.body.devices[0]
        .branch_certificate
        .as_ref()
        .ok_or("certificate")?
        .body
        .clone();
    cert.device_id = "tablet".into();
    cert.capabilities = ramflux_protocol::custody::LINKED_SECONDARY_BRANCH_CAPABILITIES
        .into_iter()
        .map(str::to_owned)
        .collect();
    cert.branch_signing_public_key = branch.hybrid_public_key()?;
    cert.agreement_identity_public_key = ramflux_protocol::encode_base64url(&agreement.public);
    cert.cert_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
    let layer = ramflux_crypto::custody::sign_enrollment_layer(&branch, &cert)?;
    native.publication.record =
        primary.enroll_device(&current, primary.certify_branch(cert)?, layer, now)?;
    let account_id = fixture.client.account_db()?.local_account_id.clone();
    crate::custody::accept_publication(
        &fixture.root.0,
        &account_id,
        &CustodyAuthority { publication: native.publication.clone(), custodian_publication: None },
        now,
    )?;

    let identity = fixture.client.owned_device_identity()?;
    let _ = fixture.client.manifest_demand.take();
    fixture.client.require_pair_device_active(&identity)?;
    assert!(
        fixture.client.manifest_demand.take().contains(identity.root_commitment()),
        "stale directory cache behind durable sibling floor must still trigger manifest_demand",
    );
    let directory_error = fixture
        .client
        .require_current_device_authorization(&identity)
        .err()
        .ok_or("directory cache check must stay fenced until refreshed")?;
    assert!(
        directory_error
            .to_string()
            .contains("own custody cache is behind the durable authority floor"),
        "strict directory cache check must fail with floor mismatch, got: {directory_error}",
    );

    let durable =
        ramflux_crypto::custody::verify_record(&native.publication.record, now, None, None)?;
    native.publication.record = primary.revoke_device(&durable, "primary", now)?;
    crate::custody::accept_publication(
        &fixture.root.0,
        &account_id,
        &CustodyAuthority { publication: native.publication.clone(), custodian_publication: None },
        now,
    )?;
    let error = fixture
        .client
        .require_current_device_authorization(&identity)
        .err()
        .ok_or("revoked own device must fail closed")?;
    assert!(
        error.to_string().contains("own custody cache is behind the durable authority floor"),
        "revoked device must still fail with floor mismatch, got: {error}",
    );
    let pair_error = fixture
        .client
        .require_pair_device_active(&identity)
        .err()
        .ok_or("revoked own device must fail pair active check")?;
    assert!(
        pair_error.to_string().contains("own custody cache is behind the durable authority floor"),
        "revoked device pair check must fail with floor mismatch, got: {pair_error}",
    );
    Ok(())
}
