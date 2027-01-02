// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Six-device `own_device_copy` regression tests with an expired-sync-lease offline sibling.
use super::*;
use crate::bus::state::LocalBusAccountState;
use crate::client::native_test_support::people::{manifest_of, native_person, native_sibling};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Renews the branch certificates of `live_device_ids` while leaving offline `expired_device_id`
/// unrenewed so advancing the clock past the original 7-day lease naturally expires only that
/// offline sibling.
fn renew_online_siblings_leaving_one_expired(
    phone: &mut LocalBusAccountState,
    sender: &mut LocalBusAccountState,
    expired_device_id: &str,
    now: u64,
) -> TestResult<u64> {
    let material = phone.client.native_bus_fixture.as_ref().ok_or("phone fixture material")?;
    let mut native = (**material.manifest.custody.as_ref().ok_or("phone native custody")?).clone();
    let primary = material.vault.primary_for_public_key(
        &native.publication.record.body.master_certificate.body.self_signing_public_key,
    )?;
    let current =
        ramflux_crypto::custody::verify_record(&native.publication.record, now, None, None)?;
    let anchor = current.envelope().body.account_anchor.clone();
    let expired_entry = current
        .envelope()
        .body
        .devices
        .iter()
        .find(|row| row.device_id == expired_device_id)
        .ok_or("expired sibling entry")?;
    let expired_deadline = current.authorization_deadline(
        &ramflux_protocol::custody::DeviceRef {
            account_anchor: anchor,
            device_id: expired_entry.device_id.clone(),
            device_epoch: expired_entry.device_epoch,
        },
        "sync",
        now,
    )?;

    let mut body = current.envelope().body.clone();
    let (range, revision) = ramflux_protocol::custody::decode_epoch(body.device_set_epoch)?;
    body.device_set_epoch = ramflux_protocol::custody::encode_epoch(
        range,
        revision.checked_add(1).ok_or("revision overflow")?,
    )?;
    body.previous_record_hash = Some(ramflux_protocol::custody::object_hash(current.envelope())?);
    body.issued_at = now;
    for device in &mut body.devices {
        if device.device_id == expired_device_id {
            continue;
        }
        let cert = device.branch_certificate.as_ref().ok_or("live branch certificate")?;
        let duration = cert.body.expires_at.checked_sub(cert.body.not_before).ok_or("duration")?;
        let mut renewed = cert.body.clone();
        renewed.not_before = now;
        renewed.expires_at = now.checked_add(duration).ok_or("lease overflow")?;
        renewed.cert_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
        device.branch_certificate = Some(primary.certify_branch(renewed)?);
        device.message_layer = None;
    }
    native.publication.record = primary.sign_record(body)?;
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
    let authority = ramflux_protocol::custody::CustodyAuthority {
        publication: native.publication.clone(),
        custodian_publication: native.custodian_publication.clone(),
    };
    let refreshed = crate::prekey::SdkDeviceManifestResponse::from_native(native)?;
    for holder in [phone, sender] {
        let root =
            holder.client.native_bus_fixture.as_ref().ok_or("holder fixture")?.root.0.to_path_buf();
        let vault = holder.client.native_bus_fixture.as_ref().ok_or("holder vault")?.vault.clone();
        let account_id = holder.client.account_db()?.local_account_id.clone();
        let dev_id = holder.gateway_config.device_id.clone();
        crate::custody::accept_publication(&root, &account_id, &authority, now)?;
        holder.client.initialize_born_v3_branch_for_fixture(&dev_id, vault.as_ref())?;
        holder.client.persist_observed_identity_directory_now(&refreshed)?;
        if let Some(fixture) = holder.client.native_bus_fixture.as_mut() {
            fixture.manifest = refreshed.clone();
        }
    }
    Ok(expired_deadline)
}

#[test]
fn six_device_account_with_expired_offline_sibling_delivers_to_primary_and_live_siblings()
-> TestResult {
    const START: i64 = 1_797_900_000;
    let _clock = crate::time::FixedClock::set(START);
    let mut phone = native_person("six-dev-owner", "phone")?;
    let d1 = native_sibling(&mut phone, "six-dev-d1", "d1")?;
    let d2 = native_sibling(&mut phone, "six-dev-d2", "d2")?;
    let d3 = native_sibling(&mut phone, "six-dev-d3", "d3")?;
    let d4 = native_sibling(&mut phone, "six-dev-d4", "d4")?;
    let mut d5 = native_sibling(&mut phone, "six-dev-d5", "d5")?;
    let latest = manifest_of(&phone)?;
    for holder in [&phone, &d1, &d2, &d3, &d4, &d5] {
        holder.client.persist_observed_identity_directory_now(&latest)?;
    }

    let renew_at = START + 550_000;
    crate::time::FixedClock::advance_to(renew_at);
    let d1_deadline = renew_online_siblings_leaving_one_expired(
        &mut phone,
        &mut d5,
        "d1",
        u64::try_from(renew_at)?,
    )?;

    let after_expiry = i64::try_from(d1_deadline.saturating_add(1))?;
    crate::time::FixedClock::advance_to(after_expiry);

    let root = d5.client.own_account_anchor()?;
    let manifest = manifest_of(&d5)?;
    assert_eq!(manifest.devices.len(), 6, "manifest still lists all 6 enrolled devices");

    // Negative control 1: d1's Sync lease has genuinely expired and fails closed when targeted.
    let d1_identity = d5.client.device_identity_for_root(&root, "d1")?;
    assert!(d5.client.require_native_operation(&d1_identity, NativeOperation::Sync).is_err());
    let input = OwnMessageInput {
        payload_kind: OwnPayloadKind::Control,
        id: "agent-plan-and-label",
        created_at: after_expiry,
        conversation: "own-agent-custody",
        body: b"payload",
    };
    let expires_at = after_expiry + 3600;
    let d1_qualified = generated::qualified(&root, "d1", 1);
    assert!(
        d5.client
            .prepare_own_copy_draft_for(
                &d5.gateway_config,
                input,
                manifest.clone(),
                expires_at,
                Some(&d1_qualified),
            )
            .is_err(),
        "targeting the expired sibling directly must still fail closed"
    );

    // Positive control A: stage_to(primary) succeeds despite expired offline d1 in manifest.
    let phone_qualified = generated::qualified(&root, "phone", 1);
    let mut targeted = d5
        .client
        .prepare_own_copy_draft_for(
            &d5.gateway_config,
            input,
            manifest.clone(),
            expires_at,
            Some(&phone_qualified),
        )?
        .ok_or("targeted primary draft")?;
    RamfluxClient::restrict_own_copy_target(&mut targeted, &phone_qualified)?;
    assert_eq!(targeted.messages.len(), 1);
    assert_eq!(targeted.siblings, vec![phone_qualified]);

    // Positive control B: broadcast (device_label / device_exchange) targets the 4 live siblings,
    // skips expired d1, and requests own SelfGroup DM preparation only once (index 0).
    let mut broadcast = d5
        .client
        .prepare_own_copy_draft_for(&d5.gateway_config, input, manifest, expires_at, None)?
        .ok_or("broadcast draft")?;
    let mut live_targets: Vec<_> =
        broadcast.siblings.iter().map(|s| s.device_id.as_str()).collect();
    live_targets.sort_unstable();
    assert_eq!(live_targets, vec!["d2", "d3", "d4", "phone"]);
    let requests = d5.client.own_copy_material_requests(&d5.gateway_config, &broadcast)?;
    assert_eq!(requests.len(), 4);
    assert!(requests[0].dm.is_some());
    assert!(requests[1..].iter().all(|req| req.dm.is_none() && req.root.is_none()));
    assert_pruned_broadcast_clears_surface_context(&mut broadcast)?;
    Ok(())
}

fn assert_pruned_broadcast_clears_surface_context(draft: &mut OwnCopyDraft) -> TestResult {
    draft.packet.context_delivery = Some(serde_json::from_value(json!({
        "conversation": "surface-thread",
        "epoch": null,
        "targets": "full-audience",
        "included": true
    }))?);
    assert!(!RamfluxClient::retain_own_copy_targets(draft, &[]));
    assert!(RamfluxClient::retain_own_copy_targets(draft, &[0, 2, 3]));
    assert_eq!(draft.messages.len(), 3);
    assert_eq!(draft.siblings.len(), 3);
    assert!(draft.packet.context_delivery.is_none());
    Ok(())
}

#[test]
fn newly_paired_source_without_prekey_and_lagged_manifest_return_inbound_pending() -> TestResult {
    const START: i64 = 1_797_910_000;
    let _clock = crate::time::FixedClock::set(START);
    let mut phone = native_person("seven-dev-owner", "phone")?;
    let pre_h4_manifest = manifest_of(&phone)?;
    let _d1 = native_sibling(&mut phone, "seven-dev-d1", "d1")?;
    let _d2 = native_sibling(&mut phone, "seven-dev-d2", "d2")?;
    let _d3 = native_sibling(&mut phone, "seven-dev-d3", "d3")?;
    let _d4 = native_sibling(&mut phone, "seven-dev-d4", "d4")?;
    let _d5 = native_sibling(&mut phone, "seven-dev-d5", "d5")?;
    let h4 = native_sibling(&mut phone, "seven-dev-h4", "h4")?;
    let latest = manifest_of(&phone)?;
    assert_eq!(latest.devices.len(), 7);
    phone.client.persist_observed_identity_directory_now(&latest)?;
    h4.client.persist_observed_identity_directory_now(&latest)?;

    // Positive 1: right after unlock, before h4 uploads its first prekey bundle, `/mvp1/device-manifest`
    // omits h4 from `manifest.devices`. `prepare_own_copy_draft_for` returns `InboundPending` (DEBUG),
    // not `InboundRejected` (WARN ValidationFailed).
    let mut prekey_lagged = latest.clone();
    prekey_lagged.devices.retain(|entry| entry.device_id != "h4");
    let input = OwnMessageInput {
        payload_kind: OwnPayloadKind::Control,
        id: "label-h4",
        created_at: START,
        conversation: "own-device-labels",
        body: b"label",
    };
    let outcome = h4.client.prepare_own_copy_draft_for(
        &h4.gateway_config,
        input,
        prekey_lagged.clone(),
        START + 3600,
        None,
    );
    assert!(
        matches!(outcome, Err(SdkError::InboundPending(_))),
        "active own source missing only from prekey directory must defer as InboundPending"
    );

    // Positive 2: an in-flight `/mvp1/device-manifest` GET returning an older epoch right after
    // `phone` enrolled siblings maps `custody epoch rollback` to `InboundPending`.
    let root = phone.client.own_account_anchor()?;
    let lagged =
        crate::bus::own_device_copy::accept_own_copy_manifest(&phone, pre_h4_manifest, &root);
    assert!(
        matches!(lagged, Err(SdkError::InboundPending(_))),
        "stale own manifest rollback against higher local authority must defer as InboundPending"
    );

    // Negative control: a genuinely revoked source device must still fail closed (`require_native_operation`),
    // never returning `InboundPending`.
    let material = phone.client.native_bus_fixture.as_ref().ok_or("phone fixture")?;
    let native = (**material.manifest.custody.as_ref().ok_or("phone custody")?).clone();
    let primary = material.vault.primary_for_public_key(
        &native.publication.record.body.master_certificate.body.self_signing_public_key,
    )?;
    let verified = ramflux_crypto::custody::verify_record(
        &native.publication.record,
        u64::try_from(START)?,
        None,
        None,
    )?;
    let revoked_record = primary.revoke_device(&verified, "h4", u64::try_from(START + 1)?)?;
    crate::time::FixedClock::advance_to(START + 1);
    let h4_fix = h4.client.native_bus_fixture.as_ref().ok_or("h4 fixture")?;
    let account_id = h4.client.account_db()?.local_account_id.clone();
    crate::custody::accept_publication(
        &h4_fix.root.0,
        &account_id,
        &ramflux_protocol::custody::CustodyAuthority {
            publication: ramflux_protocol::custody::Publication {
                record: revoked_record,
                compacted_ids: None,
            },
            custodian_publication: None,
        },
        u64::try_from(START + 1)?,
    )?;
    let revoked_outcome = h4.client.prepare_own_copy_draft_for(
        &h4.gateway_config,
        input,
        prekey_lagged,
        START + 3600,
        None,
    );
    assert!(
        revoked_outcome.is_err() && !matches!(revoked_outcome, Err(SdkError::InboundPending(_))),
        "revoked source device must fail closed, never InboundPending"
    );
    Ok(())
}

fn publish_fresh_layers_except(
    holders: &mut [&mut LocalBusAccountState],
    stale_device_id: &str,
    now: u64,
) -> TestResult<SdkDeviceManifestResponse> {
    use ramflux_protocol::message::registry::COMPILED_LAYER;

    let primary_material =
        holders[0].client.native_bus_fixture.as_ref().ok_or("primary fixture material")?;
    let mut native =
        (**primary_material.manifest.custody.as_ref().ok_or("primary native custody")?).clone();
    let vault = primary_material.vault.clone();
    let primary = vault.primary_for_public_key(
        &native.publication.record.body.master_certificate.body.self_signing_public_key,
    )?;

    for holder in holders.iter() {
        let dev_id = holder.gateway_config.device_id.clone();
        if dev_id == stale_device_id {
            continue;
        }
        let branch = holder.client.device_branch.as_ref().ok_or("holder device branch")?;
        let verified =
            ramflux_crypto::custody::verify_record(&native.publication.record, now, None, None)?;
        let entry = verified
            .envelope()
            .body
            .devices
            .iter()
            .find(|row| row.device_id == dev_id)
            .ok_or("layer device")?;
        let cert_expiry =
            entry.branch_certificate.as_ref().map_or(now + 600, |cert| cert.body.expires_at);
        let sequence = entry
            .message_layer
            .as_ref()
            .map_or(0, |layer| layer.declaration.declaration_sequence)
            .checked_add(1)
            .ok_or("layer sequence")?;
        let signed = crate::custody::sign_layer_declaration(
            branch,
            ramflux_protocol::custody::DeviceRef {
                account_anchor: verified.envelope().body.account_anchor.clone(),
                device_id: entry.device_id.clone(),
                device_epoch: entry.device_epoch,
            },
            COMPILED_LAYER,
            sequence,
            now,
            cert_expiry.min(now + 600),
        )?;
        native.publication.record =
            primary.endorse_device_layer(&verified, &dev_id, signed, now)?;
    }

    // Explicitly strip any layer declaration on `stale_device_id` so it models an old unreachable
    // test sibling whose layer declaration is missing/expired (falling back to PROFILE_FLOOR = 1).
    let current =
        ramflux_crypto::custody::verify_record(&native.publication.record, now, None, None)?;
    let mut body = current.envelope().body.clone();
    let (range, revision) = ramflux_protocol::custody::decode_epoch(body.device_set_epoch)?;
    body.device_set_epoch = ramflux_protocol::custody::encode_epoch(
        range,
        revision.checked_add(1).ok_or("revision overflow")?,
    )?;
    body.previous_record_hash = Some(ramflux_protocol::custody::object_hash(current.envelope())?);
    body.issued_at = now;
    for device in &mut body.devices {
        if device.device_id == stale_device_id {
            device.message_layer = None;
        }
    }
    native.publication.record = primary.sign_record(body)?;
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
    let authority = ramflux_protocol::custody::CustodyAuthority {
        publication: native.publication.clone(),
        custodian_publication: native.custodian_publication.clone(),
    };
    let refreshed = crate::prekey::SdkDeviceManifestResponse::from_native(native)?;
    for holder in holders.iter_mut() {
        let holder_fixture = holder.client.native_bus_fixture.as_ref().ok_or("holder fixture")?;
        let root = holder_fixture.root.0.to_path_buf();
        let holder_vault = holder_fixture.vault.clone();
        let account_id = holder.client.account_db()?.local_account_id.clone();
        let dev_id = holder.gateway_config.device_id.clone();
        crate::custody::accept_publication(&root, &account_id, &authority, now)?;
        holder.client.initialize_born_v3_branch_for_fixture(&dev_id, holder_vault.as_ref())?;
        holder.client.persist_observed_identity_directory_now(&refreshed)?;
        if let Some(fixture) = holder.client.native_bus_fixture.as_mut() {
            fixture.manifest = refreshed.clone();
        }
    }
    Ok(refreshed)
}

fn encode_higher_and_floor_inners(
    client: &RamfluxClient,
    start: i64,
) -> TestResult<(Vec<u8>, Vec<u8>)> {
    use prost::Message as _;
    use ramflux_protocol::message as g;

    let identity = client.allocate_generated_identity(
        "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4",
        u64::try_from(start)?.saturating_mul(1000),
        true,
    )?;
    let higher_layer = g::registry::COMPILED_LAYER;
    assert!(higher_layer > g::registry::PROFILE_FLOOR);
    let higher_inner = RamfluxClient::encode_generated_inner_at_layer(
        identity,
        &g::Content {
            value: Some(g::content::Value::Message(g::Message {
                text: "higher-layer copy".into(),
                ..Default::default()
            })),
        },
        higher_layer,
    )?;
    let floor_identity = client.allocate_generated_identity(
        "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4",
        u64::try_from(start + 1)?.saturating_mul(1000),
        true,
    )?;
    let floor_inner = g::Inner {
        layer: g::registry::PROFILE_FLOOR,
        kind: 1,
        identity: Some(floor_identity),
        body: g::Message {
            text: "floor copy".into(),
            erasure_nonce: vec![7; 32],
            ..Default::default()
        }
        .encode_to_vec(),
    }
    .encode_to_vec();
    Ok((higher_inner, floor_inner))
}

#[test]
fn stale_layer_sibling_is_pruned_from_higher_layer_broadcast_without_local_bus_refused()
-> TestResult {
    const START: i64 = 1_797_950_000;
    const DM: &str = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";
    let _clock = crate::time::FixedClock::set(START);
    let mut phone = native_person("stale-layer-owner", "phone")?;
    let mut healthy = native_sibling(&mut phone, "stale-layer-healthy", "healthy")?;
    let mut stale = native_sibling(&mut phone, "stale-layer-old-test", "old-test")?;

    let manifest = publish_fresh_layers_except(
        &mut [&mut phone, &mut healthy, &mut stale],
        "old-test",
        u64::try_from(START)?,
    )?;
    let (higher_inner, floor_inner) = encode_higher_and_floor_inners(&phone.client, START)?;

    let draft = phone
        .client
        .prepare_own_copy_draft_for(
            &phone.gateway_config,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::RawInner,
                id: "higher-layer-mixed",
                created_at: START,
                conversation: DM,
                body: &higher_inner,
            },
            manifest.clone(),
            START + 3600,
            None,
        )?
        .ok_or("expected draft targeting healthy sibling")?;
    let targets: Vec<_> = draft.siblings.iter().map(|s| s.device_id.as_str()).collect();
    assert_eq!(targets, vec!["healthy"]);

    let stale_target = generated::qualified(&phone.client.own_account_anchor()?, "old-test", 1);
    assert!(
        phone
            .client
            .prepare_own_copy_draft_for(
                &phone.gateway_config,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::RawInner,
                    id: "higher-layer-targeted-stale",
                    created_at: START,
                    conversation: DM,
                    body: &higher_inner,
                },
                manifest.clone(),
                START + 3600,
                Some(&stale_target),
            )?
            .is_none()
    );

    let mut only_stale_manifest = manifest.clone();
    only_stale_manifest.devices.retain(|d| d.device_id != "healthy");
    assert!(
        phone
            .client
            .prepare_own_copy_draft_for(
                &phone.gateway_config,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::RawInner,
                    id: "higher-layer-all-stale",
                    created_at: START,
                    conversation: DM,
                    body: &higher_inner,
                },
                only_stale_manifest,
                START + 3600,
                None,
            )?
            .is_none()
    );

    let floor_draft = phone
        .client
        .prepare_own_copy_draft_for(
            &phone.gateway_config,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::RawInner,
                id: "floor-layer-all",
                created_at: START,
                conversation: DM,
                body: &floor_inner,
            },
            manifest,
            START + 3600,
            None,
        )?
        .ok_or("expected floor-layer draft for both siblings")?;
    let mut floor_targets: Vec<_> =
        floor_draft.siblings.iter().map(|s| s.device_id.as_str()).collect();
    floor_targets.sort_unstable();
    assert_eq!(floor_targets, vec!["healthy", "old-test"]);
    Ok(())
}
