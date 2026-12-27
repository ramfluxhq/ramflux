// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Injectable registration clocks separate durable device authority from renewable session proofs.
use super::*;
use crate::client::identity_authority::HeadUse;
#[test]
fn renewed_registration_at_two_hours_is_accepted_but_original_proof_replay_and_expiry_are_refused()
-> TestResult {
    let owner = Actor::new("alice", "one", 71, 72, 1)?;
    let record = owner.client.prepare_owned_authority(None)?;
    owner.client.account_db()?.persist_actor_state("identity/registration_set", &record)?;
    let start = now_unix_timestamp() - 7200;
    let request: ramflux_node_core::IdentityRegisterRequest = serde_json::from_value(
        serde_json::to_value(owner.client.mvp1_identity_registration_request_at(
            "one",
            "one",
            "initial",
            &record.principal_commitment,
            start,
        )?)?,
    )?;
    let mut node = ramflux_node_core::IdentityRegistry::new();
    node.register_identity(&request)?;
    node.publish_prekey(ramflux_node_core::PrekeyPublishRequest {
        device_id: "one".into(),
        bundle: owner
            .client
            .load_x3dh_private_state(&owner.client.owned_device_identity()?)?
            .bundle,
    })?;
    assert!(node.register_identity(&request).is_err(), "a still-live old proof remains a replay");
    let mut expired = request.clone();
    expired.now = start + 7200;
    assert!(node.register_identity(&expired).is_err());
    let manifest: SdkDeviceManifestResponse = serde_json::from_value(serde_json::to_value(
        node.device_manifest(&record.principal_commitment).ok_or("durable manifest")?,
    )?)?;
    verify_manifest(&manifest, &record.principal_commitment)?;
    owner.client.persist_identity_directory(&manifest)?;
    owner
        .client
        .account_db()?
        .persist_actor_state("identity/owned_proof_refresh_at", &(start + 10_000))?;
    assert!(
        owner.client.own_proof_refresh_due(start + 7200)?,
        "expired cached proof overrides a stale later refresh schedule on startup"
    );
    let renewal: ramflux_node_core::IdentityRegisterRequest = serde_json::from_value(
        serde_json::to_value(owner.client.mvp1_identity_registration_request_at(
            "one",
            "one",
            "renewed",
            &record.principal_commitment,
            start + 7200,
        )?)?,
    )?;
    assert_ne!(request.proof.proof_id, renewal.proof.proof_id);
    assert_eq!(
        request.device_set, renewal.device_set,
        "renewal does not change durable authorization"
    );
    node.register_identity(&renewal)?;
    assert!(node.register_identity(&renewal).is_err());
    let renewed = node.device_manifest(&record.principal_commitment).ok_or("manifest")?;
    assert_eq!(renewed.devices[0].branch_proof.proof_id, renewal.proof.proof_id);
    Ok(())
}
#[test]
fn bound_constructor_renewal_has_a_distinct_time_bound_identifier() -> TestResult {
    let root = ramflux_crypto::create_identity_root("alice", [71; 32]);
    let device = ramflux_crypto::create_device_branch("alice", "one", 1, [72; 32]);
    let first = ramflux_crypto::authorize_device_branch_v2(
        &root,
        &device,
        ramflux_crypto::BranchAuthorization {
            audience: "ramflux-node",
            capability_scope: vec!["device.delivery.bind".into()],
            issued_at: 1000,
            expires_at: 4600,
            principal_kind: ramflux_protocol::PrincipalKind::Human,
            agreement_identity_public_key: ramflux_crypto::X25519KeyPair::from_seed([73; 32])
                .public,
        },
    )?;
    let second = ramflux_crypto::authorize_device_branch_v2(
        &root,
        &device,
        ramflux_crypto::BranchAuthorization {
            audience: "ramflux-node",
            capability_scope: vec!["device.delivery.bind".into()],
            issued_at: 2800,
            expires_at: 6400,
            principal_kind: ramflux_protocol::PrincipalKind::Human,
            agreement_identity_public_key: ramflux_crypto::X25519KeyPair::from_seed([73; 32])
                .public,
        },
    )?;
    assert_ne!(first.proof_id, second.proof_id);
    ramflux_crypto::verify_branch_proof(
        &root.signing_key.verifying_key(),
        &second,
        "ramflux-node",
        "device.delivery.bind",
        3000,
    )?;
    Ok(())
}

#[test]
fn durable_manifest_proof_age_is_bounded_to_thirty_days_with_an_injectable_clock() -> TestResult {
    let owner = Actor::new("alice", "one", 71, 72, 1)?;
    let manifest = owner.manifest()?;
    let issued = manifest.devices[0].legacy_proof()?.issued_at;
    let root = &manifest.principal_commitment;
    verify_manifest(&manifest, root)?;
    assert_eq!(
        super::super::verify::ready_manifest(manifest.clone(), issued + 7200).devices.len(),
        1
    );
    assert_eq!(
        super::super::verify::ready_manifest(manifest.clone(), issued + 30 * 86400).devices.len(),
        1
    );
    for now in [issued + 30 * 86400 + 1, issued - 301] {
        assert_eq!(super::super::verify::ready_manifest(manifest.clone(), now).devices.len(), 0);
    }
    assert_eq!(
        super::super::verify::ready_manifest(manifest.clone(), issued - 300).devices.len(),
        1
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn one_dormant_device_never_invalidates_live_siblings_or_becomes_revoked() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        use crate::client::native_test_support::Fixture;
        let mut live = Fixture::with_device("authority-layers", "live").await?;
        let stale = live.enroll_sibling("authority-dormant", "dormant").await?;
        let future = live.enroll_sibling("authority-future", "future").await?;
        let peer = Fixture::new("authority-layers-peer").await?;
        let now = crate::custody::network_now()?;
        let native = native_fixture::layers(
            &live,
            &[(&live, now, now + 100), (&stale, now, now + 1), (&future, now + 50, now + 100)],
        )?;
        let manifest = SdkDeviceManifestResponse::from_native(native)?;
        let roster =
            super::super::verified_roster::VerifiedLayerRoster::verify(&manifest, now + 50)?;
        let devices = roster.media_devices(now + 10);
        assert_eq!(devices.len(), 3, "all non-revoked branch leases must retain durable authority");
        for (id, layer) in [
            ("live", ramflux_protocol::message::registry::COMPILED_LAYER),
            ("dormant", ramflux_protocol::message::registry::COMPILED_LAYER),
            ("future", 0),
        ] {
            assert_eq!(
                devices.iter().find(|d| d.device_id == id).ok_or("device")?.layer,
                layer,
                "endorsed declarations stay effective across an active branch lease while future-dated declarations remain 0"
            );
        }
        peer.client.observe_custody_manifest(
            manifest.custody.as_ref().ok_or("native")?,
            &manifest.principal_commitment,
            now + 50,
        )?;
        let authority = peer
            .client
            .current_custody_authority(&manifest.principal_commitment, now + 50)?
            .ok_or("head")?;
        assert!(
            authority.revoked_ids().is_empty(),
            "expired or future layer declarations are not revocations"
        );
        assert!(
            authority.envelope().body.devices.iter().all(|d| d.status == DeviceSetStatus::Active),
            "all native devices must remain active"
        );
        Ok(())
    })
    .await?
}

#[test]
fn an_omitted_stale_advertisement_preserves_fresh_pre_upgrade_cached_material() -> TestResult {
    use crate::client::native_test_support::Fixture;
    let owner = Fixture::blocking("authority-omitted", "phone")?;
    let peer = Fixture::blocking("authority-omitted-peer", "primary")?;
    peer.client.persist_observed_identity_directory_now(&owner.manifest)?;
    let identity = owner.client.owned_device_identity()?;
    let before = peer.client.trusted_device(HeadUse::NewAuthorization, &identity)?;
    let mut omitted = owner.manifest.custody.as_ref().ok_or("native")?.clone();
    omitted.devices.clear();
    let omitted = SdkDeviceManifestResponse::from_native(*omitted)?;
    peer.client.persist_identity_directory(&omitted)?;
    assert_eq!(
        peer.client.trusted_device(HeadUse::NewAuthorization, &identity)?,
        before,
        "an omitted advertisement cannot discard verified material still authorized by the same native head"
    );
    let current = peer
        .client
        .current_custody_authority(identity.root_commitment(), crate::custody::network_now()?)?
        .ok_or("head")?;
    assert!(
        !current.revoked_ids().contains("phone"),
        "advertisement omission is not device revocation"
    );
    Ok(())
}

#[test]
fn unready_material_never_bypasses_root_bound_key_checks() -> TestResult {
    let owner = Actor::new("alice", "future", 71, 72, 1)?;
    let mut manifest = owner.manifest()?;
    manifest.devices[0].branch_proof = Some(
        owner
            .client
            .mvp1_identity_registration_request_at(
                "future",
                "future",
                "future-proof",
                &manifest.principal_commitment,
                now_unix_timestamp() + 3600,
            )?
            .proof,
    );
    verify_manifest(&manifest, &manifest.principal_commitment)?;
    assert_eq!(
        super::super::verify::ready_manifest(manifest.clone(), now_unix_timestamp()).devices.len(),
        0
    );
    let mut substituted = manifest.clone();
    substituted.devices[0].branch_public_key =
        ramflux_crypto::public_key_base64url_from_seed(&[99; 32]);
    assert!(
        verify_manifest(&substituted, &manifest.principal_commitment).is_err(),
        "unready cannot authenticate a substituted key"
    );
    manifest.devices[0].legacy_proof_mut()?.signature = "forged".into();
    assert!(
        verify_manifest(&manifest, &manifest.principal_commitment).is_err(),
        "unready cannot authenticate an invalid proof"
    );
    Ok(())
}
