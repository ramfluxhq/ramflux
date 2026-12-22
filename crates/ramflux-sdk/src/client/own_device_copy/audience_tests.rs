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
    assert!(requests[0].dm.is_some() && requests[0].root.is_some());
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
