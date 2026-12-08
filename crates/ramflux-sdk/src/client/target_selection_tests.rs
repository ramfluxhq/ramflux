// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::*;
use crate::client::identity_authority::VerifiedLayerRoster;
use crate::client::native_test_support::{Fixture, TestResult};
use crate::custody::{DeclarationValidity, load_account, sign_layer_declaration};
use crate::prekey::SdkDeviceManifestResponse;
use crate::time::FixedClock;
use crate::{GatewayDirectMessage, RamfluxClient, SdkError};
use ramflux_protocol::custody::{
    CustodyManifest, CustodyManifestDevice, DeviceRef, LayerDeclaration,
    MAX_LAYER_DECLARATION_VALIDITY_SECONDS, MESSAGE_LAYER_FLOOR, SignedLayerDeclaration,
};
use ramflux_protocol::group_state::{GroupStateChange, SharedGroupRole};
use ramflux_protocol::message::KindId;
use ramflux_protocol::message::registry::{COMPILED_LAYER, PROFILE_FLOOR};
use ramflux_protocol::schema_profile::{ACTIVE_STORAGE_GENERATION, MESSAGE_SCHEMA_V1_GENERATION};
use std::cell::Cell;
use std::collections::BTreeSet;

fn representation<'a>(
    plan: &'a SelectionPlan,
    contains: &str,
) -> Result<&'a Representation, Box<dyn std::error::Error>> {
    plan.representations
        .iter()
        .find(|row| row.targets.iter().any(|target| target.device_id == contains))
        .ok_or_else(|| "missing representation".into())
}

fn assert_typed(encoding: Encoding, kind: KindId, layer: u32) {
    assert_eq!(encoding, Encoding::Typed { kind, layer });
}

fn assert_peer_upgrade(error: &SdkError) -> TestResult {
    match error {
        SdkError::LocalBusRefused { code, message, .. }
            if code == "PeerUpgradeRequired"
                && message == "admitted clients must support the profile floor" =>
        {
            Ok(())
        }
        other => Err(format!("expected PeerUpgradeRequired, got {other}").into()),
    }
}

fn wall_now() -> TestResult<u64> {
    Ok(crate::custody::network_now()?)
}

fn primary_key(fixture: &Fixture) -> TestResult<ramflux_crypto::custody::SelfSigningKey> {
    let native = fixture.manifest.custody.as_ref().ok_or("native")?;
    Ok(fixture.vault.primary_for_public_key(
        &native.publication.record.body.master_certificate.body.self_signing_public_key,
    )?)
}

fn native_of(manifest: &SdkDeviceManifestResponse) -> TestResult<CustodyManifest> {
    Ok((**manifest.custody.as_ref().ok_or("native")?).clone())
}

fn persist_declared(fixture: &Fixture, manifest: &SdkDeviceManifestResponse) -> TestResult {
    fixture.client.persist_observed_identity_directory_now(manifest)?;
    Ok(())
}

fn dm_message(sender: &Fixture, peer: &Fixture, message_id: &str) -> GatewayDirectMessage {
    GatewayDirectMessage {
        conversation_id: "dm".into(),
        message_id: message_id.into(),
        envelope_id: message_id.into(),
        source_principal_id: sender.manifest.principal_id.clone(),
        sender_id: sender.config.device_id.clone(),
        recipient_device_id: Some(peer.config.device_id.clone()),
        recipient_principal_commitment: Some(peer.manifest.principal_commitment.clone()),
        target_delivery_id: peer.config.target_delivery_id.clone(),
        encrypted_body: Vec::new(),
        created_at: crate::time::now_unix_timestamp(),
        ttl: 0,
    }
}

fn publish_primary(
    fixture: &Fixture,
    issued: u64,
    expires: u64,
) -> TestResult<SdkDeviceManifestResponse> {
    let id = fixture.client.account_db()?.local_account_id.clone();
    let account = load_account(&fixture.root.0, &id, issued)?;
    let (_, branch) =
        account.credentials(fixture.vault.as_ref(), &fixture.config.device_id, issued)?;
    let publication = account.candidate_message_layer_publication(
        &fixture.root.0,
        &branch,
        &primary_key(fixture)?,
        MESSAGE_LAYER_FLOOR,
        DeclarationValidity { issued_at: issued, expires_at: expires },
    )?;
    let mut native = native_of(&fixture.manifest)?;
    native.publication = publication.clone();
    native.devices[0].message_layer = publication.record.body.devices[0].message_layer.clone();
    Ok(SdkDeviceManifestResponse::from_native(native)?)
}

fn enroll_sibling(
    fixture: &Fixture,
    native: &mut CustodyManifest,
    device_id: &str,
    issued: u64,
) -> TestResult<ramflux_crypto::DeviceBranch> {
    let primary = primary_key(fixture)?;
    let current =
        ramflux_crypto::custody::verify_record(&native.publication.record, issued, None, None)?;
    let branch = ramflux_crypto::create_device_branch(
        &fixture.manifest.principal_id,
        device_id,
        1,
        ramflux_crypto::random_32()?,
    );
    let agreement = ramflux_crypto::X25519KeyPair::from_seed(ramflux_crypto::random_32()?);
    let mut certificate = native.publication.record.body.devices[0]
        .branch_certificate
        .as_ref()
        .ok_or("branch")?
        .body
        .clone();
    certificate.device_id = device_id.into();
    certificate.device_epoch = 1;
    certificate.branch_signing_public_key =
        ramflux_protocol::encode_base64url(branch.signing_key.verifying_key().as_bytes());
    certificate.agreement_identity_public_key =
        ramflux_protocol::encode_base64url(&agreement.public);
    certificate.cert_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
    let message_layer = ramflux_crypto::custody::sign_enrollment_layer(&branch, &certificate)?;
    native.publication.record = primary.enroll_device(
        &current,
        primary.certify_branch(certificate)?,
        message_layer,
        issued,
    )?;
    native.devices.push(CustodyManifestDevice {
        device_ref: DeviceRef {
            account_anchor: fixture.manifest.principal_commitment.clone(),
            device_id: device_id.into(),
            device_epoch: 1,
        },
        target_delivery_id: format!("{device_id}-delivery"),
        prekey_bundle: native.devices[0].prekey_bundle.clone(),
        message_layer: None,
    });
    Ok(branch)
}

fn sign_layers(
    fixture: &Fixture,
    native: &mut CustodyManifest,
    layers: &[(&str, &ramflux_crypto::DeviceBranch, u64, u64)],
    issued: u64,
) -> TestResult {
    sign_layers_at(fixture, native, layers, issued, MESSAGE_LAYER_FLOOR)
}

fn sign_layers_at(
    fixture: &Fixture,
    native: &mut CustodyManifest,
    layers: &[(&str, &ramflux_crypto::DeviceBranch, u64, u64)],
    issued: u64,
    max_layer: u32,
) -> TestResult {
    let primary = primary_key(fixture)?;
    let mut body = native.publication.record.body.clone();
    body.previous_record_hash =
        Some(ramflux_protocol::custody::object_hash(&native.publication.record)?);
    let (range, revision) = ramflux_protocol::custody::decode_epoch(body.device_set_epoch)?;
    body.device_set_epoch =
        ramflux_protocol::custody::encode_epoch(range, revision.checked_add(1).ok_or("revision")?)?;
    body.issued_at = issued;
    for (device_id, branch, layer_issued, layer_expires) in layers {
        let device =
            body.devices.iter_mut().find(|row| row.device_id == *device_id).ok_or("device")?;
        let signed = sign_layer_declaration(
            branch,
            DeviceRef {
                account_anchor: body.account_anchor.clone(),
                device_id: (*device_id).into(),
                device_epoch: device.device_epoch,
            },
            max_layer,
            1,
            *layer_issued,
            *layer_expires,
        )?;
        device.message_layer = Some(signed.clone());
        let projected = native
            .devices
            .iter_mut()
            .find(|row| row.device_ref.device_id == *device_id)
            .ok_or("proj")?;
        projected.message_layer = Some(signed);
    }
    native.publication.record = primary.sign_record(body)?;
    Ok(())
}

fn sign_layer_raw(
    branch: &ramflux_crypto::DeviceBranch,
    device: DeviceRef,
    issued_at: u64,
    expires_at: u64,
) -> TestResult<SignedLayerDeclaration> {
    let declaration = LayerDeclaration {
        device,
        max_layer: MESSAGE_LAYER_FLOOR,
        declaration_sequence: 1,
        issued_at,
        expires_at,
    };
    let bytes = ramflux_protocol::custody::signing_bytes(
        ramflux_protocol::domain::CUSTODY_MESSAGE_LAYER_DECLARATION,
        &declaration,
    )?;
    Ok(SignedLayerDeclaration {
        branch_signature: ramflux_crypto::sign_canonical_bytes_with_device_branch(&bytes, branch),
        declaration,
    })
}

fn project_layers(native: &mut CustodyManifest) {
    for device in &mut native.devices {
        device.message_layer = native
            .publication
            .record
            .body
            .devices
            .iter()
            .find(|row| row.device_id == device.device_ref.device_id)
            .and_then(|row| row.message_layer.clone());
    }
}

/// Re-sign the mutated body without P04 `record_structure`, so only the attacked rule fails.
fn resign_publication_raw(fixture: &Fixture, native: &mut CustodyManifest) -> TestResult {
    let primary = primary_key(fixture)?;
    let mut body = native.publication.record.body.clone();
    body.section_hashes = ramflux_protocol::custody::section_hashes(&body)?;
    let bytes = ramflux_protocol::custody::signing_bytes(
        ramflux_protocol::domain::SIGNED_DEVICE_SET_V3,
        &body,
    )?;
    native.publication.record.body = body;
    native.publication.record.signature =
        ramflux_crypto::sign_canonical_bytes_with_seed(&bytes, *primary.vault_seed());
    Ok(())
}

fn attack_manifest(
    fixture: &Fixture,
    mut native: CustodyManifest,
    mutate: impl FnOnce(&mut CustodyManifest) -> TestResult,
) -> TestResult<SdkDeviceManifestResponse> {
    mutate(&mut native)?;
    project_layers(&mut native);
    resign_publication_raw(fixture, &mut native)?;
    Ok(SdkDeviceManifestResponse::from_native(native)?)
}

fn own_roster(
    fixture: &Fixture,
    extras: &[(&str, u64, u64)],
    issued: u64,
) -> TestResult<SdkDeviceManifestResponse> {
    let mut native = native_of(&fixture.manifest)?;
    let id = fixture.client.account_db()?.local_account_id.clone();
    let account = load_account(&fixture.root.0, &id, issued)?;
    let (_, primary_branch) =
        account.credentials(fixture.vault.as_ref(), &fixture.config.device_id, issued)?;
    let primary_id = fixture.config.device_id.clone();
    let mut branches = Vec::new();
    for (name, layer_issued, layer_expires) in extras {
        if *name == primary_id {
            continue;
        }
        let branch = enroll_sibling(fixture, &mut native, name, issued)?;
        branches.push((name.to_string(), branch, *layer_issued, *layer_expires));
    }
    let mut layers = Vec::new();
    let primary_window = extras
        .iter()
        .find(|(name, _, _)| *name == primary_id)
        .map_or((issued, issued + 3_600), |row| (row.1, row.2));
    layers.push((primary_id.as_str(), &primary_branch.signing, primary_window.0, primary_window.1));
    for (name, branch, layer_issued, layer_expires) in &branches {
        layers.push((name.as_str(), branch, *layer_issued, *layer_expires));
    }
    sign_layers(fixture, &mut native, &layers, issued)?;
    Ok(SdkDeviceManifestResponse::from_native(native)?)
}

fn shared_group(
    owner: &Fixture,
    owner_manifest: &SdkDeviceManifestResponse,
    members: &[(&Fixture, &SdkDeviceManifestResponse)],
    group_id: &str,
) -> TestResult {
    persist_declared(owner, owner_manifest)?;
    let current =
        load_account(&owner.root.0, &owner.client.account_db()?.local_account_id, wall_now()?)?;
    let primary = current.group_primary(owner.vault.as_ref())?;
    owner.client.shared_group_create_with_primary(
        group_id,
        "thread",
        Some("group".into()),
        &owner.config.target_delivery_id,
        Some(&primary),
    )?;
    for (member, manifest) in members {
        persist_declared(owner, manifest)?;
        let actor = member.client.owned_group_actor(&member.config.target_delivery_id)?;
        owner.client.shared_group_change_with_primary(
            group_id,
            &owner.config.target_delivery_id,
            GroupStateChange::Add { member: actor.identity, role: SharedGroupRole::Member },
            Some(&primary),
        )?;
    }
    Ok(())
}

fn plan_of(request: &SelectionRequest) -> TestResult<SelectionPlan> {
    Ok(select(request)?)
}

#[tokio::test]
async fn group_fresh_cohort_minimum() -> TestResult {
    let alice = Fixture::with_device("p05-group-alice", "alice").await?;
    let bob = Fixture::with_device("p05-group-bob", "bob").await?;
    let carol = Fixture::with_device("p05-group-carol", "carol").await?;
    let issued = wall_now()? + 1;
    let alice_m = publish_primary(&alice, issued, issued + 3_600)?;
    let bob_m = publish_primary(&bob, issued, issued + 3_600)?;
    let carol_m = publish_primary(&carol, issued, issued + 10)?;
    persist_declared(&alice, &alice_m)?;
    shared_group(&alice, &alice_m, &[(&bob, &bob_m), (&carol, &carol_m)], "g1")?;
    let _clock = FixedClock::set(i64::try_from(issued + 20)?);
    let request =
        alice.client.group_selection_request("g1", "alice", "event-1", KindId::KindMessage)?;
    assert_eq!(request.source_compiled_support, COMPILED_LAYER);
    let plan = plan_of(&request)?;
    assert_eq!(plan.logical_event_id, "event-1");
    assert_eq!(plan.fresh_cohort_layer, Some(PROFILE_FLOOR));
    assert_eq!(plan.representations.len(), 2);
    let fresh = representation(&plan, "bob")?;
    let floor = representation(&plan, "carol")?;
    assert_eq!(fresh.variant_counter, 1);
    assert_eq!(floor.variant_counter, 2);
    assert_eq!(fresh.selected_layer, PROFILE_FLOOR);
    assert_eq!(floor.selected_layer, PROFILE_FLOOR);
    assert!(!fresh.targets.iter().any(|target| target.device_id == "carol"));
    assert!(!fresh.targets.iter().any(|target| target.device_id == "alice"));
    assert_eq!(floor.targets.len(), 1);
    assert_typed(fresh.encoding, KindId::KindMessage, PROFILE_FLOOR);
    assert_typed(floor.encoding, KindId::KindMessage, PROFILE_FLOOR);
    Ok(())
}

#[tokio::test]
async fn own_and_dm_fresh_minimum() -> TestResult {
    let own = Fixture::new("p05-own-dm").await?;
    let peer = Fixture::new("p05-own-dm-peer").await?;
    let issued = wall_now()? + 1;
    let own_m = own_roster(
        &own,
        &[("watch", issued, issued + 3_600), ("laptop", issued, issued + 10)],
        issued,
    )?;
    let peer_fresh = publish_primary(&peer, issued, issued + 3_600)?;
    persist_declared(&own, &peer_fresh)?;
    persist_declared(&peer, &peer_fresh)?;
    let _clock = FixedClock::set(i64::try_from(issued + 20)?);
    let own_plan = plan_of(&RamfluxClient::own_copy_selection_request(
        "own-1",
        &own.config.device_id,
        &own_m,
        KindId::KindMessage,
    )?)?;
    let dm_plan = plan_of(
        &own.client.dm_selection_request(&dm_message(&own, &peer, "dm-1"), KindId::KindMessage)?,
    )?;
    assert_eq!(own_plan.scope, FanoutScope::OwnCopy);
    assert_eq!(dm_plan.scope, FanoutScope::Dm);
    assert_eq!(own_plan.logical_event_id, "own-1");
    assert_eq!(dm_plan.logical_event_id, "dm-1");
    assert_eq!(own_plan.fresh_cohort_layer, Some(PROFILE_FLOOR));
    assert_eq!(dm_plan.fresh_cohort_layer, Some(PROFILE_FLOOR));
    let roster = VerifiedLayerRoster::verify(&own_m, issued + 20)?;
    let laptop_epoch = roster.device("laptop").ok_or("laptop")?.device_epoch;
    assert_ne!(laptop_epoch, 0);
    let own_request = RamfluxClient::own_copy_selection_request(
        "own-1",
        &own.config.device_id,
        &own_m,
        KindId::KindMessage,
    )?;
    let laptop = own_request
        .targets
        .iter()
        .find(|target| target.device_id() == "laptop")
        .ok_or("laptop target")?;
    assert_eq!(laptop.device_epoch(), laptop_epoch);
    let own_fresh = representation(&own_plan, "watch")?;
    let own_floor = representation(&own_plan, "laptop")?;
    assert_eq!(own_fresh.variant_counter, 1);
    assert_eq!(own_floor.variant_counter, 2);
    assert!(!own_fresh.targets.iter().any(|target| target.device_id == "laptop"));
    assert_eq!(dm_plan.representations.len(), 1);
    assert_eq!(representation(&dm_plan, &peer.config.device_id)?.variant_counter, 1);
    FixedClock::advance_to(i64::try_from(issued + 3_600)?);
    let at_expiry = plan_of(
        &own.client
            .dm_selection_request(&dm_message(&own, &peer, "dm-bound"), KindId::KindMessage)?,
    )?;
    assert_eq!(at_expiry.representations.len(), 1);
    assert_eq!(at_expiry.fresh_cohort_layer, Some(PROFILE_FLOOR));
    Ok(())
}

#[tokio::test]
async fn membership_change_rebuilds_unsubmitted_representation() -> TestResult {
    let owner = Fixture::with_device("p05-recheck-owner", "owner").await?;
    let alice = Fixture::with_device("p05-recheck-alice", "alice").await?;
    let bob = Fixture::with_device("p05-recheck-bob", "bob").await?;
    let issued = wall_now()? + 1;
    let owner_m = publish_primary(&owner, issued, issued + 3_600)?;
    let alice_m = publish_primary(&alice, issued, issued + 3_600)?;
    let bob_m = publish_primary(&bob, issued, issued + 3_600)?;
    persist_declared(&owner, &owner_m)?;
    shared_group(&owner, &owner_m, &[(&alice, &alice_m), (&bob, &bob_m)], "g-recheck")?;
    let _clock = FixedClock::set(i64::try_from(issued)?);
    let first = owner.client.group_selection_request(
        "g-recheck",
        "owner",
        "event-1",
        KindId::KindMessage,
    )?;
    let plan = select(&first)?;
    let unchanged = recheck(&plan, &first)?;
    assert_eq!(unchanged.variant_counter_high_water, 1);
    assert_eq!(plan.representations[0].variant_counter, 1);
    assert_eq!(unchanged.representations[0].variant_counter, 1);
    let current =
        load_account(&owner.root.0, &owner.client.account_db()?.local_account_id, wall_now()?)?;
    let primary = current.group_primary(owner.vault.as_ref())?;
    let bob_id = bob.client.owned_device_identity()?;
    let reads = Cell::new(0);
    let rebuilt = select_with_current_membership(|| {
        reads.set(reads.get() + 1);
        if reads.get() == 2 {
            owner.client.shared_group_change_with_primary(
                "g-recheck",
                &owner.config.target_delivery_id,
                GroupStateChange::Remove {
                    root_commitment: bob_id.root_commitment().into(),
                    device_id: bob_id.device_id().into(),
                },
                Some(&primary),
            )?;
        }
        owner.client.group_selection_request("g-recheck", "owner", "event-1", KindId::KindMessage)
    })?;
    assert_eq!(reads.get(), 2);
    assert_eq!(rebuilt.logical_event_id, "event-1");
    assert_eq!(rebuilt.variant_counter_high_water, 2);
    assert!(
        !rebuilt
            .representations
            .iter()
            .any(|row| { row.targets.iter().any(|target| target.device_id == "bob") })
    );
    assert!(rebuilt.representations.iter().all(|row| {
        !plan.representations.iter().any(|old| old.variant_counter == row.variant_counter)
    }));
    Ok(())
}

#[tokio::test]
async fn downgrade_does_not_execute_structural_control() -> TestResult {
    let owner = Fixture::with_device("p05-down-owner", "owner").await?;
    let alice = Fixture::with_device("p05-down-alice", "alice").await?;
    let issued = wall_now()? + 1;
    let owner_m = publish_primary(&owner, issued, issued + 3_600)?;
    let alice_m = publish_primary(&alice, issued, issued + 3_600)?;
    persist_declared(&owner, &owner_m)?;
    shared_group(&owner, &owner_m, &[(&alice, &alice_m)], "g-down")?;
    let _clock = FixedClock::set(i64::try_from(issued)?);
    for kind in [KindId::KindDelete, KindId::KindEdit, KindId::KindReaction, KindId::KindControl] {
        assert_typed(encoding_for(kind, PROFILE_FLOOR)?, kind, PROFILE_FLOOR);
        assert_eq!(encoding_for(kind, PROFILE_FLOOR - 1)?, Encoding::PeerUpgradeRequired);
        let request = owner.client.group_selection_request("g-down", "owner", "event-1", kind)?;
        let plan = plan_of(&request)?;
        for row in &plan.representations {
            assert_typed(row.encoding, kind, PROFILE_FLOOR);
        }
    }
    let mut refused =
        owner.client.group_selection_request("g-down", "owner", "event-1", KindId::KindDelete)?;
    refused.source_compiled_support = PROFILE_FLOOR - 1;
    match select(&refused) {
        Err(error) => assert_peer_upgrade(&error)?,
        Ok(_) => return Err("layer-1-only client must fail admission".into()),
    }
    Ok(())
}

#[tokio::test]
async fn offline_over_24h_still_receives_floor_in_dm_group_and_own_copy() -> TestResult {
    let owner = Fixture::with_device("p05-off-owner", "owner").await?;
    let fresh = Fixture::with_device("p05-off-fresh", "fresh").await?;
    let stale = Fixture::with_device("p05-off-stale", "stale").await?;
    let issued = wall_now()? + 1;
    let stale_exp = issued + MAX_LAYER_DECLARATION_VALIDITY_SECONDS;
    let fresh_issued = issued + 120;
    let fresh_exp = fresh_issued + MAX_LAYER_DECLARATION_VALIDITY_SECONDS;
    let owner_m = publish_primary(&owner, fresh_issued, fresh_exp)?;
    let fresh_m = publish_primary(&fresh, fresh_issued, fresh_exp)?;
    let stale_m = publish_primary(&stale, issued, stale_exp)?;
    persist_declared(&owner, &owner_m)?;
    persist_declared(&owner, &fresh_m)?;
    persist_declared(&owner, &stale_m)?;
    persist_declared(&fresh, &fresh_m)?;
    persist_declared(&stale, &stale_m)?;
    shared_group(&owner, &owner_m, &[(&fresh, &fresh_m), (&stale, &stale_m)], "g-off")?;
    let own_m = own_roster(
        &owner,
        &[("watch", fresh_issued, fresh_exp), ("stale", issued, stale_exp)],
        fresh_issued,
    )?;
    let _clock = FixedClock::set(i64::try_from(stale_exp + 5)?);
    let group = plan_of(&owner.client.group_selection_request(
        "g-off",
        "owner",
        "event-1",
        KindId::KindDelete,
    )?)?;
    let dm = plan_of(
        &owner
            .client
            .dm_selection_request(&dm_message(&owner, &stale, "dm-off"), KindId::KindDelete)?,
    )?;
    let own = plan_of(&RamfluxClient::own_copy_selection_request(
        "own-off",
        &owner.config.device_id,
        &own_m,
        KindId::KindDelete,
    )?)?;
    for (plan, stale_id, fresh_id) in [
        (&group, "stale", Some("fresh")),
        (&dm, stale.config.device_id.as_str(), None),
        (&own, "stale", Some("watch")),
    ] {
        let floor = representation(plan, stale_id)?;
        assert_eq!(floor.selected_layer, PROFILE_FLOOR);
        assert_typed(floor.encoding, KindId::KindDelete, PROFILE_FLOOR);
        if let Some(fresh_id) = fresh_id {
            let fresh_row = representation(plan, fresh_id)?;
            assert_eq!(fresh_row.variant_counter, 1);
            assert_eq!(floor.variant_counter, 2);
            assert!(!fresh_row.targets.iter().any(|target| target.device_id == stale_id));
            assert_eq!(plan.representations.len(), 2);
        } else {
            assert_eq!(plan.fresh_cohort_layer, None);
            assert_eq!(plan.representations.len(), 1);
            assert_eq!(floor.variant_counter, 1);
        }
    }
    Ok(())
}

#[test]
fn active_schema_builds_candidate_plan() {
    assert_eq!(ACTIVE_STORAGE_GENERATION, MESSAGE_SCHEMA_V1_GENERATION, "schema v1 must be active");
    let built = Cell::new(false);
    let plan = RamfluxClient::candidate_target_plan(|| {
        built.set(true);
        Err(SdkError::CustodySetupInvalid)
    });
    assert!(
        matches!(plan, Err(SdkError::CustodySetupInvalid)),
        "selection must propagate authority refusal"
    );
    assert!(built.get(), "active adapters must construct the real selection request");
}

#[test]
fn variant_counter_overflow_is_exact() -> TestResult {
    let mut representations = Vec::new();
    let mut counter = u64::MAX;
    let error = push_representation(
        &mut representations,
        &mut counter,
        KindId::KindMessage,
        PROFILE_FLOOR,
        BTreeSet::new(),
    )
    .err()
    .ok_or("overflow")?;
    match error {
        SdkError::LocalBusRefused { code, message, .. }
            if code == "ValidationFailed" && message == "variant counter overflow" =>
        {
            Ok(())
        }
        other => Err(format!("expected overflow, got {other}").into()),
    }
}

fn classify_own(
    manifest: &SdkDeviceManifestResponse,
    source: &str,
    now: u64,
) -> TestResult<SelectionPlan> {
    let _clock = FixedClock::set(i64::try_from(now)?);
    plan_of(&RamfluxClient::own_copy_selection_request(
        "class-1",
        source,
        manifest,
        KindId::KindMessage,
    )?)
}

fn assert_target_stale(plan: &SelectionPlan, device_id: &str) -> TestResult {
    assert_eq!(plan.fresh_cohort_layer, None);
    let floor = representation(plan, device_id)?;
    assert_eq!(floor.selected_layer, PROFILE_FLOOR);
    assert_eq!(floor.variant_counter, 1);
    Ok(())
}

fn classify_unverified_stale(
    manifest: &SdkDeviceManifestResponse,
    source: &str,
    now: u64,
    device_id: &str,
    reason: &str,
) -> TestResult {
    match VerifiedLayerRoster::verify(manifest, now) {
        Err(SdkError::Crypto(actual)) if actual.to_string() == reason => {}
        other => return Err(format!("expected {reason}, got {other:?}").into()),
    }
    assert_target_stale(&classify_own(manifest, source, now)?, device_id)
}

#[tokio::test]
async fn forged_declaration_is_classified_stale() -> TestResult {
    let own = Fixture::new("p05-forged").await?;
    let issued = wall_now()? + 1;
    let native = native_of(&own_roster(&own, &[("laptop", issued, issued + 3_600)], issued)?)?;
    let manifest = attack_manifest(&own, native, |native| {
        let device = native
            .publication
            .record
            .body
            .devices
            .iter_mut()
            .find(|row| row.device_id == "laptop")
            .ok_or("laptop")?;
        let signed = device.message_layer.as_mut().ok_or("layer")?;
        signed.branch_signature = ramflux_protocol::encode_base64url([7_u8; 64]);
        Ok(())
    })?;
    classify_unverified_stale(
        &manifest,
        &own.config.device_id,
        issued + 1,
        "laptop",
        "identity authority rejected: message-layer branch signature verification failed",
    )
}

#[tokio::test]
async fn foreign_device_declaration_is_classified_stale() -> TestResult {
    let own = Fixture::new("p05-foreign").await?;
    let issued = wall_now()? + 1;
    let mut native = native_of(&own.manifest)?;
    let laptop = enroll_sibling(&own, &mut native, "laptop", issued)?;
    let primary_ref = DeviceRef {
        account_anchor: own.manifest.principal_commitment.clone(),
        device_id: own.config.device_id.clone(),
        device_epoch: 1,
    };
    let foreign = sign_layer_declaration(
        &laptop,
        primary_ref,
        MESSAGE_LAYER_FLOOR,
        1,
        issued,
        issued + 3_600,
    )?;
    let manifest = attack_manifest(&own, native, |native| {
        let device = native
            .publication
            .record
            .body
            .devices
            .iter_mut()
            .find(|row| row.device_id == "laptop")
            .ok_or("laptop")?;
        device.message_layer = Some(foreign);
        Ok(())
    })?;
    classify_unverified_stale(
        &manifest,
        &own.config.device_id,
        issued + 1,
        "laptop",
        "identity authority rejected: message-layer declaration device binding mismatch",
    )
}

#[tokio::test]
async fn wrong_epoch_declaration_is_classified_stale() -> TestResult {
    let own = Fixture::new("p05-epoch").await?;
    let issued = wall_now()? + 1;
    let mut native = native_of(&own.manifest)?;
    let laptop = enroll_sibling(&own, &mut native, "laptop", issued)?;
    let wrong = sign_layer_declaration(
        &laptop,
        DeviceRef {
            account_anchor: own.manifest.principal_commitment.clone(),
            device_id: "laptop".into(),
            device_epoch: 99,
        },
        MESSAGE_LAYER_FLOOR,
        1,
        issued,
        issued + 3_600,
    )?;
    let manifest = attack_manifest(&own, native, |native| {
        let device = native
            .publication
            .record
            .body
            .devices
            .iter_mut()
            .find(|row| row.device_id == "laptop")
            .ok_or("laptop")?;
        device.message_layer = Some(wrong);
        Ok(())
    })?;
    classify_unverified_stale(
        &manifest,
        &own.config.device_id,
        issued + 1,
        "laptop",
        "identity authority rejected: message-layer declaration device binding mismatch",
    )
}

#[tokio::test]
async fn legacy_unsigned_layer_field_is_classified_stale() -> TestResult {
    let own = Fixture::new("p05-legacy").await?;
    let issued = wall_now()? + 1;
    let mut manifest = own_roster(&own, &[("laptop", issued, issued + 3_600)], issued)?;
    manifest.custody = None;
    match VerifiedLayerRoster::verify(&manifest, issued + 1) {
        Err(SdkError::InboundRejected(message))
            if message == "identity authority: legacy unsigned directory" => {}
        other => return Err(format!("expected legacy unsigned refusal, got {other:?}").into()),
    }
    assert_target_stale(&classify_own(&manifest, &own.config.device_id, issued + 1)?, "laptop")
}

#[tokio::test]
async fn attacker_branch_key_swapped_in_is_classified_stale() -> TestResult {
    let own = Fixture::new("p05-attacker-branch").await?;
    let issued = wall_now()? + 1;
    let native = native_of(&own_roster(&own, &[("laptop", issued, issued + 3_600)], issued)?)?;
    let attacker = ramflux_crypto::create_device_branch(
        &own.manifest.principal_id,
        "attacker",
        1,
        ramflux_crypto::random_32()?,
    );
    let manifest = attack_manifest(&own, native, |native| {
        let device = native
            .publication
            .record
            .body
            .devices
            .iter_mut()
            .find(|row| row.device_id == "laptop")
            .ok_or("laptop")?;
        let certificate = device.branch_certificate.as_mut().ok_or("cert")?;
        certificate.body.branch_signing_public_key =
            ramflux_protocol::encode_base64url(attacker.signing_key.verifying_key().as_bytes());
        let epoch = device.device_epoch;
        device.message_layer = Some(sign_layer_raw(
            &attacker,
            DeviceRef {
                account_anchor: own.manifest.principal_commitment.clone(),
                device_id: "laptop".into(),
                device_epoch: epoch,
            },
            issued,
            issued + 3_600,
        )?);
        Ok(())
    })?;
    classify_unverified_stale(
        &manifest,
        &own.config.device_id,
        issued + 1,
        "laptop",
        "ed25519 verification failed",
    )
}

#[tokio::test]
async fn thirty_day_declaration_observed_on_day_10_is_classified_stale() -> TestResult {
    let own = Fixture::new("p05-thirty-day").await?;
    let issued = wall_now()? + 1;
    let mut native = native_of(&own.manifest)?;
    let laptop = enroll_sibling(&own, &mut native, "laptop", issued)?;
    let thirty_days = 30 * MAX_LAYER_DECLARATION_VALIDITY_SECONDS;
    let day_10 = issued + 10 * MAX_LAYER_DECLARATION_VALIDITY_SECONDS;
    let manifest = attack_manifest(&own, native, |native| {
        let device = native
            .publication
            .record
            .body
            .devices
            .iter_mut()
            .find(|row| row.device_id == "laptop")
            .ok_or("laptop")?;
        device.message_layer = Some(sign_layer_raw(
            &laptop,
            DeviceRef {
                account_anchor: own.manifest.principal_commitment.clone(),
                device_id: "laptop".into(),
                device_epoch: device.device_epoch,
            },
            issued,
            issued + thirty_days,
        )?);
        Ok(())
    })?;
    classify_unverified_stale(
        &manifest,
        &own.config.device_id,
        day_10,
        "laptop",
        "identity authority rejected: message-layer declaration validity exceeds 24 hours",
    )
}

#[tokio::test]
async fn one_hour_declaration_on_the_same_record_is_fresh() -> TestResult {
    let own = Fixture::new("p05-one-hour").await?;
    let issued = wall_now()? + 1;
    let manifest = own_roster(&own, &[("laptop", issued, issued + 3_600)], issued)?;
    VerifiedLayerRoster::verify(&manifest, issued + 1)?;
    let plan = classify_own(&manifest, &own.config.device_id, issued + 1)?;
    let fresh = representation(&plan, "laptop")?;
    assert_eq!(plan.fresh_cohort_layer, Some(PROFILE_FLOOR));
    assert_eq!(fresh.variant_counter, 1);
    assert_eq!(fresh.selected_layer, PROFILE_FLOOR);
    Ok(())
}

#[tokio::test]
async fn bad_cached_authority_isolates_that_member_as_stale() -> TestResult {
    let owner = Fixture::with_device("p05-iso-owner", "owner").await?;
    let alice = Fixture::with_device("p05-iso-alice", "alice").await?;
    let bob = Fixture::with_device("p05-iso-bob", "bob").await?;
    let issued = wall_now()? + 1;
    let owner_m = publish_primary(&owner, issued, issued + 3_600)?;
    let alice_m = publish_primary(&alice, issued, issued + 3_600)?;
    let bob_m = publish_primary(&bob, issued, issued + 3_600)?;
    persist_declared(&owner, &owner_m)?;
    shared_group(&owner, &owner_m, &[(&alice, &alice_m), (&bob, &bob_m)], "g-iso")?;
    owner.client.retire_custody_directory_payload(&bob.manifest.principal_commitment)?;
    let _clock = FixedClock::set(i64::try_from(issued)?);
    let group = plan_of(&owner.client.group_selection_request(
        "g-iso",
        "owner",
        "event-1",
        KindId::KindMessage,
    )?)?;
    let dm = plan_of(
        &owner
            .client
            .dm_selection_request(&dm_message(&owner, &bob, "dm-iso"), KindId::KindMessage)?,
    )?;
    let alice_row = representation(&group, "alice")?;
    let bob_row = representation(&group, "bob")?;
    assert_eq!(alice_row.variant_counter, 1);
    assert_eq!(bob_row.variant_counter, 2);
    assert_eq!(bob_row.selected_layer, PROFILE_FLOOR);
    assert!(
        bob_row.targets.iter().all(|target| target.device_epoch == 0),
        "stale planning metadata cannot borrow another root's device authority"
    );
    let state = owner.client.account_db()?.shared_group_state("g-iso")?.ok_or("signed group")?;
    assert!(
        owner.client.shared_group_selected_devices(&state).is_err(),
        "layer planning must not relax live roster authorization"
    );
    assert!(!alice_row.targets.iter().any(|target| target.device_id == "bob"));
    assert_target_stale(&dm, bob.config.device_id.as_str())?;
    Ok(())
}

#[test]
fn storage_errors_in_cached_roster_are_not_classified_stale() -> TestResult {
    match roster_from_authority_result(Err(SdkError::AccountDbNotUnlocked)) {
        Err(SdkError::AccountDbNotUnlocked) => {}
        other => return Err(format!("storage must propagate, got {other:?}").into()),
    }
    match roster_from_authority_result(Err(SdkError::InboundRejected("authority refused".into()))) {
        Ok(None) => {}
        other => return Err(format!("authority refusal must be stale, got {other:?}").into()),
    }
    assert!(roster_from_authority_result(Ok(None))?.is_none());
    Ok(())
}

#[test]
fn control_route_selects_control_kind() {
    assert_eq!(kind_id_for_route(&crate::client::routed::Kind::Control), KindId::KindControl);
    assert_eq!(kind_id_for_route(&crate::client::routed::Kind::GroupControl), KindId::KindControl);
    assert_eq!(kind_id_for_route(&crate::client::routed::Kind::Direct), KindId::KindMessage);
}

#[test]
fn group_logical_event_id_is_message_id_not_group_id() -> TestResult {
    assert!(
        group_logical_event_id("g1", Some("g1")).is_err(),
        "using group_id as the event id must fail"
    );
    assert_eq!(group_logical_event_id("g1", Some("msg-1"))?, "msg-1");
    let generated = group_logical_event_id("g1", None)?;
    assert_ne!(generated, "g1");
    assert_ne!(generated, "");
    Ok(())
}

/// Primary declares layer 4; the enrolled secondary has never published a declaration.
fn layer4_roster(
    fixture: &Fixture,
    secondary: Option<&str>,
    issued: u64,
) -> TestResult<SdkDeviceManifestResponse> {
    let mut native = native_of(&fixture.manifest)?;
    let id = fixture.client.account_db()?.local_account_id.clone();
    let account = load_account(&fixture.root.0, &id, issued)?;
    let (_, primary_branch) =
        account.credentials(fixture.vault.as_ref(), &fixture.config.device_id, issued)?;
    if let Some(secondary) = secondary {
        enroll_sibling(fixture, &mut native, secondary, issued)?;
    }
    let primary_id = fixture.config.device_id.clone();
    sign_layers_at(
        fixture,
        &mut native,
        &[(primary_id.as_str(), &primary_branch.signing, issued, issued + 3_600)],
        issued,
        COMPILED_LAYER,
    )?;
    Ok(SdkDeviceManifestResponse::from_native(native)?)
}

/// Primary declares layer 4 and enrolled secondary `device_id` is genuinely undeclared: the
/// enrollment declaration that `enroll_sibling` writes (#620, LAYER-SECONDARY-01) is removed from
/// the re-signed roster and from its manifest projection, so the floor rules apply to it.
fn undeclared_secondary_roster(
    fixture: &Fixture,
    device_id: &str,
    issued: u64,
) -> TestResult<SdkDeviceManifestResponse> {
    let manifest = layer4_roster(fixture, Some(device_id), issued)?;
    let mut native = native_of(&manifest)?;
    let primary = primary_key(fixture)?;
    let mut body = native.publication.record.body.clone();
    body.previous_record_hash =
        Some(ramflux_protocol::custody::object_hash(&native.publication.record)?);
    let (range, revision) = ramflux_protocol::custody::decode_epoch(body.device_set_epoch)?;
    body.device_set_epoch =
        ramflux_protocol::custody::encode_epoch(range, revision.checked_add(1).ok_or("revision")?)?;
    body.issued_at = issued;
    body.devices
        .iter_mut()
        .find(|row| row.device_id == device_id)
        .ok_or("roster device")?
        .message_layer = None;
    native
        .devices
        .iter_mut()
        .find(|row| row.device_ref.device_id == device_id)
        .ok_or("manifest device")?
        .message_layer = None;
    native.publication.record = primary.sign_record(body)?;
    Ok(SdkDeviceManifestResponse::from_native(native)?)
}

fn assert_layer_refusal(result: Result<(), SdkError>, required: u32) -> TestResult {
    match result {
        Err(SdkError::LocalBusRefused { code, body, .. }) if code == "PeerUpgradeRequired" => {
            assert_eq!(body["required_layer"], required, "refusal must name the required layer");
            assert_eq!(body["retry_after_ms"], RETRY_AFTER_MS, "refusal carries the fixed hint");
            Ok(())
        }
        other => Err(format!("expected a layer refusal, got {other:?}").into()),
    }
}

/// MEDIA-LAYER-DECL-01 section 1: the sender's own declaration is not a send gate, and a
/// device without a layer-4 declaration (a secondary until LAYER-SECONDARY-01) is not a layer-4
/// receive target in any scope.
#[tokio::test]
async fn undeclared_device_is_not_a_layer_four_target_in_any_scope() -> TestResult {
    crate::client::native_test_support::watchdog::within(undeclared_device_scopes())
        .await
        .map_err(|_| "test: deadline exceeded")?
}

async fn undeclared_device_scopes() -> TestResult {
    let owner = Fixture::with_device("m4-owner", "owner").await?;
    let sender = Fixture::with_device("m4-sender", "sender").await?;
    let member = Fixture::with_device("m4-member", "member").await?;
    let undeclared = Fixture::with_device("m4-undeclared", "undeclared").await?;
    let issued = wall_now()? + 1;
    let owner_m = undeclared_secondary_roster(&owner, "phone", issued)?;
    let owner_primary_only = layer4_roster(&owner, None, issued)?;
    let member_m = layer4_roster(&member, None, issued)?;
    persist_declared(&sender, &owner_primary_only)?;
    persist_declared(&sender, &member_m)?;
    persist_declared(&sender, &undeclared.manifest)?;
    let _clock = FixedClock::set(i64::try_from(issued + 20)?);

    // Own-copy fan-out: the secondary is isolated at the floor, so layer-4 content is refused.
    let own_plan = plan_of(&RamfluxClient::own_copy_selection_request(
        "own-media",
        &owner.config.device_id,
        &owner_m,
        KindId::KindMessage,
    )?)?;
    assert_eq!(
        representation(&own_plan, "phone")?.selected_layer,
        PROFILE_FLOOR,
        "own-copy: an undeclared secondary must be isolated at the floor"
    );
    assert_layer_refusal(require_layer(Some(own_plan), COMPILED_LAYER), COMPILED_LAYER)?;

    // DM scope toward the undeclared secondary device: floor only, refused.
    let mut to_phone = RamfluxClient::own_copy_selection_request(
        "dm-phone",
        "sender",
        &owner_m,
        KindId::KindMessage,
    )?;
    to_phone.scope = FanoutScope::Dm;
    to_phone.targets.retain(|target| target.device_id() == "phone");
    let phone_plan = plan_of(&to_phone)?;
    assert_eq!(
        representation(&phone_plan, "phone")?.selected_layer,
        PROFILE_FLOOR,
        "dm: an undeclared secondary must be floor only"
    );
    assert_layer_refusal(require_layer(Some(phone_plan), COMPILED_LAYER), COMPILED_LAYER)?;

    // DM to the declared primary: allowed although the SENDER has no declaration at all
    // (source cap is the compiled layer when its own declaration is absent).
    let to_primary = dm_message(&sender, &owner, "dm-primary");
    let primary_plan =
        plan_of(&sender.client.dm_selection_request(&to_primary, KindId::KindMessage)?)?;
    assert_eq!(
        primary_plan.fresh_cohort_layer,
        Some(COMPILED_LAYER),
        "dm: a declared primary is a layer-4 target even when the sender is undeclared"
    );
    sender.client.require_dm_layer(&to_primary, Some(primary_plan), COMPILED_LAYER)?;

    // The undeclared secondary may itself send layer 4 to a fresh target.
    let from_phone = plan_of(&RamfluxClient::own_copy_selection_request(
        "own-from-phone",
        "phone",
        &owner_m,
        KindId::KindMessage,
    )?)?;
    assert_eq!(
        representation(&from_phone, &owner.config.device_id)?.selected_layer,
        COMPILED_LAYER,
        "an undeclared secondary may send layer 4 to a declared target"
    );
    require_layer(Some(from_phone), COMPILED_LAYER)?;

    // Group scope: one undeclared member device refuses layer-4 content for the whole send.
    let sender_m = sender.manifest.clone();
    shared_group(
        &sender,
        &sender_m,
        &[(&member, &member_m), (&undeclared, &undeclared.manifest)],
        "g-media",
    )?;
    let group = plan_of(&sender.client.group_selection_request(
        "g-media",
        "sender",
        "group-media",
        KindId::KindMessage,
    )?)?;
    assert_eq!(
        representation(&group, "member")?.selected_layer,
        COMPILED_LAYER,
        "group: the declared member keeps layer 4"
    );
    assert_eq!(
        representation(&group, "undeclared")?.selected_layer,
        PROFILE_FLOOR,
        "group: the undeclared member is isolated at the floor"
    );
    assert_layer_refusal(require_layer(Some(group), COMPILED_LAYER), COMPILED_LAYER)?;
    Ok(())
}

/// ATTACH-SEND-01 r1 M2: a media target's layer counts only inside its own signed window, and
/// its keys are the ones the verified branch certificate names.
#[tokio::test]
async fn media_devices_count_a_declaration_only_inside_its_window() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let own = Fixture::with_device("r2-window", "owner").await?;
        let issued = wall_now()? + 1;
        let manifest = layer4_roster(&own, None, issued)?;
        let roster = VerifiedLayerRoster::verify(&manifest, issued + 1)?;
        let layer_of = |now: u64| -> TestResult<u32> {
            roster
                .media_devices(now)
                .into_iter()
                .find(|device| device.device_id == own.config.device_id)
                .map(|device| device.layer)
                .ok_or_else(|| "the device is not a message device".into())
        };
        assert_eq!(layer_of(issued + 1)?, COMPILED_LAYER, "inside the window the layer counts");
        assert_eq!(layer_of(issued + 3_700)?, 0, "an expired declaration is not layer 4");
        let device = roster
            .media_devices(issued + 1)
            .into_iter()
            .find(|device| device.device_id == own.config.device_id)
            .ok_or("device")?;
        let entry = manifest
            .devices
            .iter()
            .find(|entry| entry.device_id == own.config.device_id)
            .ok_or("manifest entry")?;
        assert_eq!(
            ramflux_protocol::encode_base64url(device.signing_public),
            entry.branch_public_key,
            "the signing key comes from the verified branch certificate"
        );
        Ok(())
    })
    .await
    .map_err(|_| "test: deadline exceeded")?
}
