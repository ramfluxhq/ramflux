// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Publication forks and expired session proofs cannot wedge long-lived root authority.
use super::*;
use crate::client::identity_authority::HeadUse;
#[test]
fn concurrent_own_registration_proposals_rebase_on_the_nodes_accepted_fork() -> TestResult {
    let first = Actor::new("alice", "one", 181, 182, 1)?;
    let second = Actor::new("alice", "two", 181, 183, 1)?;
    let rotated = Actor::new("alice", "one", 181, 184, 2)?;
    let mut node = ramflux_node_core::IdentityRegistry::new();
    let initial = enroll(&mut node, &first, None)?;
    let pending = second.client.prepare_owned_authority(Some(&initial))?;
    assert_eq!(pending.device_set_epoch, 2);
    let accepted_fork = enroll(&mut node, &rotated, Some(&initial))?;
    assert_eq!(accepted_fork.signed_device_set.as_ref().ok_or("set")?.device_set_epoch, 2);
    let converged = enroll(&mut node, &second, Some(&accepted_fork))?;
    let record = converged.signed_device_set.ok_or("set")?;
    assert_eq!(record.device_set_epoch, 3);
    assert_eq!(record.devices.len(), 2);
    assert_eq!(second.client.observed_device_set(&record.principal_commitment)?, Some(record));
    assert!(!second.client.account_db()?.actor_state_exists("identity/owned_pending_set")?);
    assert!(
        second
            .client
            .account_db()?
            .journal_after(0, 100)?
            .iter()
            .any(|entry| entry.topic == "safety.changed")
    );
    Ok(())
}
#[test]
fn expired_proof_keeps_durable_device_authority_but_new_registration_still_requires_freshness()
-> TestResult {
    use crate::client::native_test_support::Fixture;
    let owner = Fixture::blocking("authority-freshness", "one")?;
    let mut peer = Fixture::blocking("authority-freshness-peer", "primary")?;
    let now = crate::custody::network_now()?;
    let native = native_fixture::layers(&owner, &[(&owner, now, now + 1)])?;
    let manifest = SdkDeviceManifestResponse::from_native(native)?;
    peer.client.persist_observed_identity_directory_now(&manifest)?;
    let identity = owner.client.owned_device_identity()?;
    let authority = peer
        .client
        .current_custody_authority(identity.root_commitment(), now + 2)?
        .ok_or("durable authority")?;
    let devices =
        super::super::verified_roster::VerifiedLayerRoster::from_verified(authority.clone())
            .media_devices(now + 2);
    assert_eq!(
        devices.first().ok_or("device")?.layer,
        ramflux_protocol::message::registry::COMPILED_LAYER,
        "an endorsed declaration remains effective while its branch certificate lease is active"
    );
    assert!(
        !authority.revoked_ids().contains("one"),
        "expired availability is not durable revocation"
    );
    let native = manifest.custody.as_ref().ok_or("native")?;
    authority.authorize(
        &native.devices.first().ok_or("advertisement")?.device_ref,
        "message",
        now + 2,
    )?;
    native_fixture::reopen(&mut peer)?;
    peer.client.persist_identity_directory(&manifest)?;
    assert!(
        matches!(
            peer.client.require_current_device_authorization(&identity),
            Err(SdkError::FreshHeadRequired { .. })
        ),
        "restored evidence cannot grant a new authorization without a fresh network observation"
    );
    peer.client.persist_observed_identity_directory_now(&manifest)?;
    peer.client.require_current_device_authorization(&identity)?;
    peer.client.verify_root_bound_prekey(
        &identity,
        &owner.client.load_x3dh_private_state(&identity)?.bundle,
    )?;
    Ok(())
}

#[test]
fn own_proof_refresh_is_due_at_half_the_proof_lifetime() -> TestResult {
    let owner = Actor::new("alice", "one", 211, 212, 1)?;
    assert!(!owner.client.own_proof_refresh_due(1000)?);
    owner.client.record_owned_proof_published(1000)?;
    assert!(!owner.client.own_proof_refresh_due(2799)?);
    assert!(owner.client.own_proof_refresh_due(2800)?);
    assert!(owner.client.own_proof_refresh_due(4601)?);
    Ok(())
}

#[test]
fn another_roots_equal_device_name_and_tombstone_leave_bobs_keys_and_pair_intact() -> TestResult {
    use crate::client::native_test_support::Fixture;
    let alice = Fixture::blocking("authority-isolation", "primary")?;
    let bob = Fixture::blocking("authority-bob", "shared")?;
    let mallory = Fixture::blocking("authority-mallory", "shared")?;
    alice.client.persist_observed_identity_directory_now(&bob.manifest)?;
    alice.client.persist_observed_identity_directory_now(&mallory.manifest)?;
    let bob_ref = bob.client.owned_device_identity()?;
    let mallory_ref = mallory.client.owned_device_identity()?;
    let before = alice.client.trusted_device(HeadUse::NewAuthorization, &bob_ref)?;
    let pair = native_fixture::pair(&alice, &bob)?;
    let private =
        alice.client.account_db()?.load_actor_state::<serde_json::Value>(&pair)?.ok_or("pair")?;
    alice
        .client
        .persist_observed_identity_directory_now(&native_fixture::revoke(&mallory, "shared")?)?;
    assert!(
        alice.client.account_db()?.client_record("device", "shared").is_err(),
        "an ambiguous bare device name must not select another root"
    );
    assert_eq!(
        alice.client.trusted_device(HeadUse::NewAuthorization, &bob_ref)?,
        before,
        "foreign-root revocation must leave Bob's exact verified keys intact"
    );
    assert_eq!(
        alice.client.account_db()?.load_actor_state::<serde_json::Value>(&pair)?,
        Some(private),
        "foreign-root revocation must preserve Bob's private pair byte-for-byte"
    );
    assert_ne!(
        RamfluxClient::pair_key(&alice.client.owned_device_identity()?, &bob_ref)?,
        RamfluxClient::pair_key(&alice.client.owned_device_identity()?, &mallory_ref)?,
        "pair namespaces must be root-qualified"
    );
    assert_eq!(
        alice
            .client
            .account_db()?
            .load_actor_state::<bool>(&RamfluxClient::device_revocation_key(&mallory_ref))?,
        Some(true),
        "Mallory's signed tombstone must persist"
    );
    assert_eq!(
        alice
            .client
            .account_db()?
            .load_actor_state::<bool>(&RamfluxClient::device_revocation_key(&bob_ref))?,
        None,
        "Mallory's tombstone cannot revoke Bob"
    );
    assert!(
        alice.client.require_current_device_authorization(&mallory_ref).is_err(),
        "revoked native branch must stay refused"
    );
    let addressed = GatewayDirectMessage {
        conversation_id: "authority-contract".into(),
        message_id: "addressed".into(),
        envelope_id: "addressed".into(),
        source_principal_id: alice.manifest.principal_id.clone(),
        sender_id: "primary".into(),
        recipient_device_id: Some("shared".into()),
        recipient_principal_commitment: Some(bob_ref.root_commitment().into()),
        target_delivery_id: bob_ref.storage_key().into(),
        encrypted_body: Vec::new(),
        created_at: now_unix_timestamp(),
        ttl: 300,
    };
    let (selected, _, _) = alice.client.send_pair_session_from_url(
        &alice.client.owned_device_identity()?,
        &addressed,
        None,
    )?;
    assert_eq!(
        format!("dm-pair/session/{}", selected.session_id),
        pair,
        "addressed routing must retain Bob's pair despite the same raw device name"
    );
    Ok(())
}

#[test]
fn pending_revocation_intent_survives_a_concurrent_own_registration_fork() -> TestResult {
    let first = Actor::new("alice", "one", 51, 52, 1)?;
    let second = Actor::new("alice", "two", 51, 53, 1)?;
    let stolen = Actor::new("alice", "stolen", 51, 54, 1)?;
    let mut registry = ramflux_node_core::IdentityRegistry::new();
    let initial = enroll(&mut registry, &first, None)?;
    let initial = enroll(&mut registry, &stolen, Some(&initial))?;
    let old = initial.signed_device_set.as_ref().ok_or("set")?;
    first.client.accept_owned_record(old)?;
    let mut entries = old.devices.clone();
    let entry = entries.iter_mut().find(|entry| entry.device_id == "stolen").ok_or("stolen")?;
    entry.status = DeviceSetStatus::Revoked;
    entry.revoked_at = Some(now_unix_timestamp());
    let pending = ramflux_crypto::sign_device_set(
        first.client.identity_root.as_ref().ok_or("root")?,
        ramflux_crypto::DeviceSetSigningInput {
            principal_kind: PrincipalKind::Human,
            device_set_epoch: 3,
            devices: entries,
        },
    )?;
    first.client.account_db()?.persist_actor_state("identity/owned_pending_set", &pending)?;
    let fork = enroll(&mut registry, &second, Some(&initial))?;
    first.client.accept_owned_record(fork.signed_device_set.as_ref().ok_or("fork")?)?;
    let proposal = first.client.prepare_owned_authority(Some(&fork))?;
    assert_eq!(proposal.device_set_epoch, 4);
    assert!(
        proposal
            .devices
            .iter()
            .any(|entry| entry.device_id == "stolen" && entry.status == DeviceSetStatus::Revoked)
    );
    assert!(
        proposal
            .devices
            .iter()
            .any(|entry| entry.device_id == "two" && entry.status == DeviceSetStatus::Active)
    );
    Ok(())
}
