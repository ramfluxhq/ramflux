// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Real encrypted group-state fanout across partial drains and one failed recipient.
use super::*;
use crate::bus::connection_manager::SessionMetadata;
use crate::bus::runtime_tests;
use prost::Message as _;
use ramflux_protocol::message as g;
use std::sync::{Arc, Mutex, atomic::AtomicBool};
#[path = "shared_group_member_cap_fixture.rs"]
mod member_cap_fixture;
type TestResult = Result<(), Box<dyn std::error::Error>>;
fn pending(client: &RamfluxClient) -> Result<Value, SdkError> {
    client
        .account_db()?
        .list_actor_states::<Value>("group-state/send/")?
        .into_iter()
        .next()
        .ok_or_else(|| SdkError::LocalBus("expected pending group state".into()))
}
fn create_group(
    source: &RamfluxClient,
    target: ramflux_protocol::group_state::GroupMemberIdentity,
) -> Result<(), SdkError> {
    source.fixture_group_create("group", "group-thread", Some("Shared name".into()), "sender")?;
    source.fixture_group_change(
        "group",
        "sender",
        ramflux_protocol::group_state::GroupStateChange::Add {
            member: target,
            role: ramflux_protocol::SharedGroupRole::Member,
        },
    )?;
    Ok(())
}
#[tokio::test]
async fn shared_group_routed_fanout_resumes_one_round_and_one_failed_device_does_not_hide_siblings()
-> TestResult {
    let root = runtime_tests::root("group-routed-fanout");
    let mut source = runtime_tests::account(
        &root.join("source"),
        "sender",
        None,
        Arc::new(AtomicBool::new(false)),
    )?;
    let devices = [
        "device-peer-0",
        "device-peer-1",
        "device-peer-2",
        "device-peer-3",
        "device-peer-4",
        "device-peer-5",
    ];
    let super::dm_tests::PeerFixture { mut peers, config, address: _, directory } =
        super::dm_tests::peer_fixture_devices(&root, &mut source, &devices).await?;
    source.gateway_config = config.clone();
    source.target_delivery_id = config.target_delivery_id.clone();
    source.principal_commitment = source.client.owned_device_identity()?.root_commitment().into();
    let target = peers[0].client.fixture_group_actor(devices[0])?.identity;
    create_group(&source.client, target)?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let mut gateway = super::fixture::RecordingGateway::new(captured.clone());
    gateway.fail_target = Some(peers[0].client.owned_device_identity()?.storage_key().into());
    source.install_test_session(GatewaySessionEngine::with_test_transport(
        config.clone(),
        Box::new(gateway),
    ));
    assert_eq!(crate::bus::shared_group_sync::flush(&mut source).await?, 3);
    let first = pending(&source.client)?;
    assert_eq!(first["attempt"], 1);
    assert_eq!(first["round_active"], true);
    source.install_test_session(GatewaySessionEngine::with_test_transport(
        config.clone(),
        Box::new(super::fixture::RecordingGateway::new(captured.clone())),
    ));
    assert_work_window_yields(&mut source, first).await?;
    assert_eq!(crate::bus::shared_group_sync::flush(&mut source).await?, 2);
    let mut second = pending(&source.client)?;
    assert_eq!(second["attempt"], 1, "partial drains do not consume another retry");
    assert_eq!(second["round_active"], false);
    second["next_at"] = json!(0);
    let id = format!("group-state/send/{}", ramflux_protocol::encode_base64url("group"));
    source.client.account_db()?.persist_actor_state(&id, &second)?;
    assert_eq!(crate::bus::shared_group_sync::flush(&mut source).await?, 1);
    // Gateway acceptance does not settle a membership grant (#590): the sender keeps one idle
    // retry owner until the invited device confirms, which no peer here does.
    let retained = source.client.account_db()?.list_actor_states::<Value>("group-state/send/")?;
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0]["round_active"], false);
    let entries = captured.lock().map_err(|_| "capture lock")?.clone();
    assert_eq!(entries.len(), 6);
    let (logical, encrypted) = prepared_group_frame(&source.client, &config)?;
    for envelope in entries {
        let index = peers
            .iter()
            .position(|peer| peer.gateway_config.target_delivery_id == envelope.target_delivery_id)
            .ok_or("unexpected certified target")?;
        let peer = &mut peers[index];
        let root_commitment = source.client.owned_device_identity()?.root_commitment().to_owned();
        peer.client.establish_friend_link(
            "owner-consent",
            &peer.client.own_account_anchor()?,
            &root_commitment,
        )?;
        let receiver = crate::client::native_test_support::bus::config_for(&peer.client, &config)?;
        let mut receiver = GatewaySessionEngine::with_test_transport(
            receiver,
            Box::new(super::fixture::RecordingGateway::new(Arc::default())),
        );
        let pool = ramflux_transport::RelayQuicPool::new(
            ramflux_transport::RelayQuicPoolConfig::functional_default()?,
        );
        let entry = GatewayInboxEntry {
            forwarded: false,
            inbox_seq: 1,
            target_delivery_id: envelope.target_delivery_id.clone(),
            envelope,
        };
        peer.client.apply_routed_entry(&mut receiver, &pool, &entry).await?;
        assert_eq!(peer.client.group_state("group")?.group_epoch, 2);
        let sender = peer.client.device_identity_for_root(&root_commitment, &config.device_id)?;
        let plaintext =
            peer.client.decrypt_group_envelope_for_identity(&encrypted, &logical, &sender)?;
        assert_eq!(g::Message::decode(plaintext.as_slice())?.text, "first group message");
    }
    directory.abort();
    drop((source, peers));
    Ok(())
}

fn prepared_group_frame(
    source: &RamfluxClient,
    config: &GatewaySessionConfig,
) -> Result<(String, crate::group::SdkGroupEncryptedEnvelope), Box<dyn std::error::Error>> {
    let identity = source.allocate_generated_identity(
        "group-thread",
        u64::try_from(now_unix_timestamp())?.saturating_mul(1_000),
        false,
    )?;
    let exact = source.encrypt_generated_group_inner(
        "group",
        &config.device_id,
        identity,
        &g::Message { text: "first group message".into(), ..Default::default() },
    )?;
    let inner = g::Inner::decode(exact.as_slice())?;
    let logical = ramflux_protocol::encode_base64url(&inner.identity.ok_or("group identity")?.id);
    let message = g::Message::decode(inner.body.as_slice())?;
    let encrypted = crate::client::generated_group::to_native(
        message.sealed_group.as_ref().ok_or("sealed group Message")?,
    )?;
    Ok((logical, encrypted))
}

#[tokio::test]
async fn shared_group_member_cap_snapshot_seals_and_submits_within_one_gateway_frame() -> TestResult
{
    use crate::client::native_test_support::Fixture;
    use ramflux_protocol::group_state::{
        GroupStateChange, MAX_GROUP_STATE_BYTES, MAX_GROUP_STATE_MEMBERS, SharedGroupRole,
    };
    let source = Box::pin(Fixture::new("native-group-frame-source")).await?;
    let peer = Box::pin(Fixture::new("native-group-frame-peer")).await?;
    source.client.persist_observed_identity_directory_now(&peer.manifest)?;
    let primary = source
        .client
        .born_v3_account
        .as_ref()
        .ok_or("account")?
        .group_primary(source.vault.as_ref())?;
    source.client.shared_group_create_with_primary(
        "group",
        "group-thread",
        Some("Shared name".into()),
        &source.config.target_delivery_id,
        Some(&primary),
    )?;
    source.client.shared_group_change_with_primary(
        "group",
        &source.config.target_delivery_id,
        GroupStateChange::Add {
            member: peer.client.fixture_group_actor(&peer.config.target_delivery_id)?.identity,
            role: SharedGroupRole::Member,
        },
        Some(&primary),
    )?;
    member_cap_fixture::populate(&source.client, &source.config.target_delivery_id, &primary)?;
    let state = source
        .client
        .account_db()?
        .shared_group_state("group")?
        .ok_or(StorageError::GroupPermissionDenied)?;
    assert_eq!(state.view().members.len(), MAX_GROUP_STATE_MEMBERS);
    let extra = ramflux_crypto::certify_group_state_actor(
        &ramflux_crypto::create_identity_root("extra", [250; 32]),
        &ramflux_crypto::create_device_branch("extra", "extra", 1, [251; 32]),
        "extra",
    )?
    .identity;
    assert!(matches!(
        source.client.shared_group_change_with_primary(
            "group",
            &source.config.target_delivery_id,
            GroupStateChange::Add { member: extra, role: SharedGroupRole::Member },
            Some(&primary)
        ),
        Err(SdkError::Crypto(CryptoError::Protocol(
            ramflux_protocol::ProtocolError::GroupStateLimit(
                ramflux_protocol::group_state::GroupStateLimit::Members
            )
        )))
    ));
    let recipient = peer.client.owned_device_identity()?;
    let payload = source.client.shared_group_packet_for_recipient(&state, &recipient)?;
    assert_eq!(
        ramflux_protocol::message::validation::scan_inner(&payload)?.outcome,
        ramflux_protocol::message::validation::ScanOutcome::Supported
    );
    let captured = Arc::new(Mutex::new(Vec::new()));
    let gateway = super::fixture::RecordingGateway::new(captured.clone());
    let lengths = gateway.frame_lengths.clone();
    let mut engine =
        GatewaySessionEngine::with_test_transport(source.config.clone(), Box::new(gateway));
    let mut message = GatewayDirectMessage {
        conversation_id: "group-thread".into(),
        message_id: RamfluxClient::shared_group_packet_message_id(&payload, "max-state")?,
        envelope_id: "max-state".into(),
        source_principal_id: source.config.principal_id.clone(),
        sender_id: source.config.device_id.clone(),
        recipient_device_id: Some(recipient.device_id().into()),
        recipient_principal_commitment: Some(recipient.root_commitment().into()),
        target_delivery_id: recipient.storage_key().into(),
        encrypted_body: Vec::new(),
        created_at: now_unix_timestamp(),
        ttl: 3600,
    };
    let sealing = SessionMetadata::sealing_config_for(&source.config)?;
    let sealed = source.client.seal_routed_prepared(
        &sealing,
        &message,
        &payload,
        crate::client::routed::Route::group_control("group"),
        crate::client::routed::SendMaterial {
            manifest: None,
            bundle: Some(peer.manifest.devices.first().ok_or("peer device")?.prekey_bundle.clone()),
        },
    )?;
    let envelope = crate::dm::gateway_envelope_from_sealed(&sealing, &mut message, sealed, None)?;
    engine.submit_envelope(envelope).await?;
    assert_eq!(captured.lock().map_err(|_| "capture lock")?.len(), 1);
    let state_bytes = ramflux_protocol::canonical_json_bytes(state.snapshot())?.len();
    let frame_bytes = *lengths.lock().map_err(|_| "length lock")?.last().ok_or("missing submit")?;
    assert!(state_bytes <= MAX_GROUP_STATE_BYTES);
    assert!(frame_bytes <= 10 * state_bytes + 64 * 1024);
    assert!(frame_bytes <= 1024 * 1024);
    Ok(())
}

async fn assert_work_window_yields(source: &mut LocalBusAccountState, first: Value) -> TestResult {
    let mut window = first;
    window["round_devices"] = json!(1024);
    let window_id = format!("group-state/send/{}", ramflux_protocol::encode_base64url("group"));
    source.client.account_db()?.persist_actor_state(&window_id, &window)?;
    assert_eq!(
        crate::bus::shared_group_sync::flush(source).await?,
        0,
        "work window yields instead of rejecting the group"
    );
    let yielded = pending(&source.client)?;
    assert_eq!(yielded["round_active"], true);
    assert_eq!(yielded["attempt"], 1);
    assert_eq!(yielded["round_devices"], 0);
    Ok(())
}

#[tokio::test]
async fn shared_group_removal_is_delivered_first_above_forty_pending_groups_without_a_seed()
-> TestResult {
    use ramflux_protocol::group_state::GroupStateChange;
    let root = runtime_tests::root("group-priority-delivery");
    let mut source = runtime_tests::account(
        &root.join("source"),
        "sender",
        None,
        Arc::new(AtomicBool::new(false)),
    )?;
    let super::dm_tests::PeerFixture { peers, config, address: _, directory } =
        super::dm_tests::peer_fixture_devices(&root, &mut source, &["device-peer-0"]).await?;
    source.gateway_config = config.clone();
    source.target_delivery_id = config.target_delivery_id.clone();
    source.principal_commitment = source.client.owned_device_identity()?.root_commitment().into();
    for index in 0..40 {
        source.client.fixture_group_create(
            &format!("pending-{index}"),
            &format!("thread-{index}"),
            None,
            "sender",
        )?;
    }
    let peer = &peers[0].client;
    create_group(&source.client, peer.fixture_group_actor("device-peer-0")?.identity)?;
    let removed = source.client.fixture_group_change(
        "group",
        "sender",
        GroupStateChange::Remove {
            root_commitment: peer.owned_device_identity()?.root_commitment().into(),
            device_id: "device-peer-0".into(),
        },
    )?;
    source.client.fixture_group_change(
        "group",
        "sender",
        GroupStateChange::SetName { name: "Private later title".into() },
    )?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    source.install_test_session(GatewaySessionEngine::with_test_transport(
        config.clone(),
        Box::new(super::fixture::RecordingGateway::new(captured.clone())),
    ));
    assert_eq!(crate::bus::shared_group_sync::flush(&mut source).await?, 1);
    let envelopes = captured.lock().map_err(|_| "capture lock")?.clone();
    assert_eq!(envelopes.len(), 1);
    let envelope = envelopes.into_iter().next().ok_or("missing boundary")?;
    assert_eq!(envelope.target_delivery_id, peer.owned_device_identity()?.storage_key());
    peer.establish_friend_link(
        "owner-consent",
        &peer.own_account_anchor()?,
        source.client.owned_device_identity()?.root_commitment(),
    )?;
    let entry = GatewayInboxEntry {
        forwarded: false,
        inbox_seq: 1,
        target_delivery_id: envelope.target_delivery_id.clone(),
        envelope,
    };
    let opened = peer.open_routed(&entry, "device-peer-0")?;
    let verified = crate::client::shared_group::decode_shared_group_packet(&opened.body)?
        .ok_or("the removed device receives a signed boundary snapshot")?;
    assert_eq!(verified.view(), removed.view());
    assert_eq!(verified.view().name.as_deref(), Some("Shared name"));
    let alias = other_root_snapshot(&config)?;
    assert!(matches!(peer.verify_shared_group_source(&config, &alias, &entry).await,
        Err(SdkError::InboundRejected(reason)) if reason == "group state issuer differs from authenticated transport"));
    directory.abort();
    drop((source, peers));
    Ok(())
}

fn other_root_snapshot(
    config: &GatewaySessionConfig,
) -> Result<ramflux_crypto::VerifiedGroupState, SdkError> {
    let root = ramflux_crypto::create_identity_root(&config.principal_id, [7; 32]);
    let branch =
        ramflux_crypto::create_device_branch(&config.principal_id, &config.device_id, 1, [8; 32]);
    let actor =
        ramflux_crypto::certify_group_state_actor(&root, &branch, &config.target_delivery_id)?;
    Ok(ramflux_crypto::create_group_state(
        &root,
        &branch,
        &actor,
        ramflux_crypto::GroupStateCreateInput {
            group_id: "group",
            conversation_id: "thread",
            max_members: 200,
            new_member_history: "no_history",
            name: None,
            now: now_unix_timestamp(),
        },
    )?)
}

#[tokio::test]
async fn background_group_delivery_preserves_partial_round_and_recipient_crypto() -> TestResult {
    let root = runtime_tests::root("group-background-round");
    let mut source = runtime_tests::account(
        &root.join("source"),
        "sender",
        None,
        Arc::new(AtomicBool::new(false)),
    )?;
    let names =
        ["device-peer-0", "device-peer-1", "device-peer-2", "device-peer-3", "device-peer-4"];
    let super::dm_tests::PeerFixture { mut peers, config, directory, .. } =
        super::dm_tests::peer_fixture_devices(&root, &mut source, &names).await?;
    source.gateway_config = config.clone();
    source.target_delivery_id = config.target_delivery_id.clone();
    create_group(&source.client, peers[0].client.fixture_group_actor(names[0])?.identity)?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    source.install_test_session(GatewaySessionEngine::with_test_transport(
        config.clone(),
        Box::new(super::fixture::RecordingGateway::new(captured.clone())),
    ));
    assert!(
        crate::bus::couriers::test_pass::drive(
            &mut source,
            crate::bus::shared_group_sync::deliver_pass
        )
        .await?
    );
    assert_eq!(captured.lock().map_err(|_| "capture")?.len(), 4);
    let partial = pending(&source.client)?;
    assert_eq!(partial["attempt"], 1);
    assert_eq!(partial["round_active"], true);
    assert!(
        crate::bus::couriers::test_pass::drive(
            &mut source,
            crate::bus::shared_group_sync::deliver_pass
        )
        .await?
    );
    let envelopes = captured.lock().map_err(|_| "capture")?.clone();
    assert_eq!(envelopes.len(), 5);
    // Gateway acceptance does not settle a membership grant (#590): the sender keeps one idle
    // retry owner until the invited device confirms, which no peer here does.
    let retained = source.client.account_db()?.list_actor_states::<Value>("group-state/send/")?;
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0]["round_active"], false);
    let pool = ramflux_transport::RelayQuicPool::new(
        ramflux_transport::RelayQuicPoolConfig::functional_default()?,
    );
    for envelope in envelopes {
        let index = peers
            .iter()
            .position(|peer| peer.gateway_config.target_delivery_id == envelope.target_delivery_id)
            .ok_or("target")?;
        let peer = &mut peers[index];
        let commitment = source.client.owned_device_identity()?.root_commitment().to_owned();
        let anchor = peer.client.own_account_anchor()?;
        peer.client.establish_friend_link("owner-consent", &anchor, &commitment)?;
        let receiver = crate::client::native_test_support::bus::config_for(&peer.client, &config)?;
        let mut receiver = GatewaySessionEngine::with_test_transport(
            receiver,
            Box::new(super::fixture::RecordingGateway::new(Arc::default())),
        );
        let entry = GatewayInboxEntry {
            forwarded: false,
            inbox_seq: 1,
            target_delivery_id: envelope.target_delivery_id.clone(),
            envelope,
        };
        peer.client.apply_routed_entry(&mut receiver, &pool, &entry).await?;
        assert_eq!(peer.client.group_state("group")?.group_epoch, 2);
    }
    directory.abort();
    drop((source, peers));
    Ok(())
}
