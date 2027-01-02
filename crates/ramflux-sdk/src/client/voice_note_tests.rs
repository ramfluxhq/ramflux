// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Adversarial positive and negative-control verification for E2EE Voice Notes across
//! `attachment.prepare.*`, 1:1 DM, Agent DM, MLS Group, directory previews, and own-device
//! `voice_played` synchronization.

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};

use prost::Message as _;
use ramflux_protocol::large_attachment as large;
use ramflux_protocol::message as g;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::bus::own_device_copy::{self, MAX_PENDING};
use crate::bus::protocol::LocalBusFrame;
use crate::bus::state::{LocalBusAccountState, LocalBusConnectionState, LocalBusDaemonState};
use crate::client::native_test_support::people::{
    install_native_directories, native_person, native_sibling,
};
use crate::client::own_device_copy::{OwnMessageInput, OwnPayloadKind};
use crate::mls::group::GroupEngine;
use crate::mls::group::store::{GroupFileRef, GroupRow, HistoryRow, RosterEntry};
use crate::{LocalBusConfig, RamfluxClient, SdkError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Deserialize)]
struct LegacyGroupMetadata {
    width: Option<u32>,
    height: Option<u32>,
    duration_ms: Option<String>,
    animated: Option<bool>,
}

fn bus_request(account_id: &str, method: &str, body: Value) -> LocalBusFrame {
    LocalBusFrame::request("req-voice-test", Some(account_id.to_owned()), "v1", method, body)
}

fn daemon_with_account(
    account_id: &str,
    account: LocalBusAccountState,
) -> Result<
    (tempfile::TempDir, LocalBusDaemonState, LocalBusConnectionState),
    Box<dyn std::error::Error>,
> {
    let root = tempfile::tempdir()?;
    let mut state = LocalBusDaemonState {
        account_index: None,
        nodes: crate::node::NodeStore::load(root.path(), &[])?,
        config: LocalBusConfig::new(root.path().join("bus.sock"), root.path()),
        accounts: BTreeMap::new(),
        active_account_id: Some(account_id.to_owned()),
        attended_accounts: BTreeSet::new(),
        subscribers: BTreeMap::new(),
    };
    state.accounts.insert(account_id.to_owned(), account);
    let (outbound, _rx) = tokio::sync::mpsc::channel(4);
    let conn = LocalBusConnectionState::new(1, outbound);
    Ok((root, state, conn))
}

fn sample_voice_media_ref(
    mime_type: &str,
    duration_ms: u64,
    waveform: Vec<u8>,
) -> Result<g::MediaRef, Box<dyn std::error::Error>> {
    let slots = vec![large::MediaKeySlot {
        recipient: large::QualifiedDevice {
            account_anchor: "voice-recipient-anchor".into(),
            device_id: "voice-recipient-device".into(),
            device_epoch: 1,
        },
        encrypted_key: Vec::new(),
        format: 2,
        grant_id: vec![0x33; 32],
        read_capability: b"voice-relay-grant-capability".to_vec(),
    }];
    let manifest = large::MediaManifest {
        manifest_id: [0x41; 32],
        plaintext_digest: [0x42; 32],
        plaintext_length: 4_096,
        ciphertext_length: 4_112,
        encrypted_segment_bytes: large::SEGMENT_BYTES,
        network_chunk_bytes: 524_288,
        segment_digests: vec![[0x43; 32]],
        key_slots: slots.clone(),
        relay_origin: "https://relay.voice.test".into(),
        read_capability: vec![0x77; 32],
        expires_at: 4_000_000_000,
        retention_class: "relay_retained.v1".into(),
    };
    let native = large::MediaRef {
        mime_type: mime_type.to_owned(),
        file_name: Some("voice-note.ogg".into()),
        inline_thumbnail: None,
        width: None,
        height: None,
        duration_ms: Some(duration_ms),
        animated: None,
        voice_note: Some(true),
        waveform: Some(waveform),
        object_id: ramflux_protocol::encode_base64url([0x55; 32]),
        manifest_digest: manifest.hash()?,
        size: manifest.plaintext_length,
        key_slots: slots,
        large_manifest: manifest,
    };
    let bytes = native.canonical_bytes()?;
    Ok(g::MediaRef::decode(bytes.as_slice())?)
}

fn seed_generated_dm_message(
    client: &RamfluxClient,
    author_anchor: &str,
    author_device: &str,
    conversation_id: &str,
    seq: u64,
    message: g::Message,
) -> Result<String, Box<dyn std::error::Error>> {
    let author = g::QualifiedDevice {
        account_anchor: author_anchor.to_owned(),
        device_id: author_device.to_owned(),
        device_epoch: 1,
    };
    let id_bytes = g::identity::derive(&author, conversation_id, seq)?;
    let message_id = ramflux_protocol::encode_base64url(id_bytes);
    let identity = g::EventIdentity {
        id: id_bytes.to_vec(),
        conversation_id: conversation_id.to_owned(),
        author: Some(author),
        device_sequence: seq,
        hlc: (1_760_000_000_000_u64.saturating_add(seq)) << 16,
    };
    let exact = RamfluxClient::encode_generated_inner(
        identity.clone(),
        &g::Content { value: Some(g::content::Value::Message(message)) },
    )?;
    let db = client.account_db()?;
    db.write_transaction(|| {
        db.import_direct_message_projection(ramflux_storage::DirectMessageWrite {
            conversation_id,
            message_id: &message_id,
            sender_id: author_anchor,
            encrypted_body: &[],
            metadata: &ramflux_storage::MessageMetadata::default(),
            created_at: 1_760_000_000 + i64::try_from(seq).unwrap_or(0),
        })?;
        db.store_message_content(conversation_id, &message_id, &exact)?;
        crate::client::voice_played::promote_early_dm_if_voice_note(
            db,
            conversation_id,
            &message_id,
        )?;
        db.persist_actor_state(&format!("routed/generated-identity/{message_id}"), &identity)?;
        let row = db
            .direct_message_by_id(&message_id)?
            .ok_or_else(|| SdkError::LocalBus("seeded row missing".into()))?;
        let update = client.generated_message_update(&row, conversation_id, 0)?;
        db.append_message_update(
            &format!("test-seed/{message_id}"),
            "message.created",
            &update,
            1_760_000_000,
        )?;
        Ok::<_, SdkError>(())
    })?;
    Ok(message_id)
}

fn run_async<T>(
    future: impl std::future::Future<Output = Result<T, Box<dyn std::error::Error>>>,
) -> Result<T, Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(future)
}

#[test]
fn attachment_prepare_finish_accepts_voice_notes_and_rejects_counterexamples() -> TestResult {
    let person = native_person("voice-prepare-owner", "phone")?;
    let peer = native_person("voice-prepare-peer", "phone")?;
    install_native_directories(&[&person, &peer])?;
    run_async(async move {
        let account_id = person.client.account_db()?.local_account_id.clone();
        let peer_root = peer.client.own_account_anchor()?;

        let (_dir, mut daemon_state, _conn) = daemon_with_account(&account_id, person)?;

        let enable_req = bus_request(
            &account_id,
            "attachment.enable",
            json!({
                "from_node": false,
                "source": "node.voice.test",
                "generation": 1,
                "public_key_hex": "11".repeat(32),
                "home_node_id": "node.voice.test",
            }),
        );
        let _ = crate::attachment_send::dispatch(&enable_req, &mut daemon_state).await?;

        let payload = b"OggS\x00\x02opus-voice-note-demo-bytes";
        let digest_hex = blake3::hash(payload).to_hex().to_string();
        let data_b64 = ramflux_protocol::encode_base64url(payload);

        let stage_prepare = |op: &str, mime: &str| {
            (
                bus_request(
                    &account_id,
                    "attachment.prepare.begin",
                    json!({
                        "operation_id": op,
                        "kind": "dm",
                        "peer": peer_root,
                        "file_name": "voice.ogg",
                        "mime": mime,
                    }),
                ),
                bus_request(
                    &account_id,
                    "attachment.prepare.chunk",
                    json!({"data_base64": data_b64}),
                ),
            )
        };

        // 1. Positive controls: audio/ogg (Opus) with [u8] waveform + audio/m4a with base64url waveform.
        let waveform_vec: Vec<u8> = vec![0, 12, 39, 77, 100, 64, 18, 4];
        for (idx, (mime, wf_value, dur_value)) in [
            ("audio/ogg; codecs=opus", json!(waveform_vec), json!(12_345)),
            ("audio/m4a", json!(ramflux_protocol::encode_base64url(&waveform_vec)), json!("8500")),
            ("audio/mp4", json!([50]), json!(1)),
        ]
        .into_iter()
        .enumerate()
        {
            let (begin_req, mut chunk_req) = stage_prepare(&format!("op-pos-{idx}"), mime);
            let begun = crate::attachment_send::dispatch(&begin_req, &mut daemon_state)
                .await?
                .response_body;
            let prep_id = begun["prepare_id"].as_str().ok_or("prepare_id")?.to_owned();
            let generation = begun["generation"].as_u64().ok_or("generation")?;
            chunk_req.body["prepare_id"] = json!(prep_id);
            chunk_req.body["generation"] = json!(generation);
            chunk_req.body["offset"] = json!(0);
            let _ = crate::attachment_send::dispatch(&chunk_req, &mut daemon_state).await?;

            let finish_req = bus_request(
                &account_id,
                "attachment.prepare.finish",
                json!({
                    "prepare_id": prep_id,
                    "generation": generation,
                    "plaintext_length": payload.len(),
                    "plaintext_digest": digest_hex,
                    "duration_ms": dur_value,
                    "voice_note": true,
                    "waveform": wf_value,
                }),
            );
            let finished = crate::attachment_send::dispatch(&finish_req, &mut daemon_state)
                .await?
                .response_body;
            assert_eq!(finished["state"], "accepted");

            let account = daemon_state.accounts.get(&account_id).ok_or("account")?;
            let store = crate::attachment_send::bus::open_store(&account.client, &account_id)?;
            let row = store.load(&prep_id).map_err(|err| err.code)?;
            assert_eq!(row.metadata.voice_note, Some(true));
            if idx < 2 {
                assert_eq!(row.metadata.waveform.as_deref(), Some(waveform_vec.as_slice()));
            }

            // Legacy GroupMediaBundle metadata compatibility: older group decoders without
            // voice_note/waveform fields must still decode duration_ms cleanly.
            let encoded_meta = serde_json::to_vec(&row.metadata)?;
            let legacy: LegacyGroupMetadata = serde_json::from_slice(&encoded_meta)?;
            assert_eq!(legacy.width, None);
            assert_eq!(legacy.height, None);
            assert!(legacy.duration_ms.is_some());
            assert_eq!(legacy.animated, None);
        }

        // 2. Negative controls: spoofed non-audio MIMEs, invalid durations, bad waveforms, visual tags.
        let too_long_wf = vec![50_u8; 101];
        let bad_cases: Vec<(&str, Value)> = vec![
            (
                "image/png",
                json!({"duration_ms": 5000, "voice_note": true, "waveform": [10, 40, 80]}),
            ),
            (
                "video/mp4",
                json!({"duration_ms": 5000, "voice_note": true, "waveform": [10, 40, 80]}),
            ),
            (
                "application/pdf",
                json!({"duration_ms": 5000, "voice_note": true, "waveform": [10, 40, 80]}),
            ),
            ("audio/ogg", json!({"voice_note": true, "waveform": [10, 40, 80]})),
            ("audio/ogg", json!({"duration_ms": 0, "voice_note": true, "waveform": [10, 40, 80]})),
            (
                "audio/ogg",
                json!({"duration_ms": 86_400_001, "voice_note": true, "waveform": [10, 40, 80]}),
            ),
            ("audio/ogg", json!({"duration_ms": 5000, "voice_note": true, "waveform": []})),
            (
                "audio/ogg",
                json!({"duration_ms": 5000, "voice_note": true, "waveform": too_long_wf}),
            ),
            (
                "audio/ogg",
                json!({"duration_ms": 5000, "voice_note": true, "waveform": [0, 50, 101]}),
            ),
            ("audio/ogg", json!({"duration_ms": 5000, "voice_note": false, "waveform": [10, 20]})),
            ("audio/ogg", json!({"duration_ms": 5000, "waveform": [10, 20]})),
            (
                "audio/ogg",
                json!({"duration_ms": 5000, "width": 64, "height": 64, "voice_note": true}),
            ),
            ("audio/ogg", json!({"duration_ms": 5000, "animated": true, "voice_note": true})),
        ];

        for (idx, (mime, extra)) in bad_cases.into_iter().enumerate() {
            let (begin_req, mut chunk_req) = stage_prepare(&format!("op-neg-{idx}"), mime);
            let begun = crate::attachment_send::dispatch(&begin_req, &mut daemon_state)
                .await?
                .response_body;
            let prep_id = begun["prepare_id"].as_str().ok_or("prepare_id")?.to_owned();
            let generation = begun["generation"].as_u64().ok_or("generation")?;
            chunk_req.body["prepare_id"] = json!(prep_id);
            chunk_req.body["generation"] = json!(generation);
            chunk_req.body["offset"] = json!(0);
            let _ = crate::attachment_send::dispatch(&chunk_req, &mut daemon_state).await?;

            let mut finish_body = json!({
                "prepare_id": prep_id,
                "generation": generation,
                "plaintext_length": payload.len(),
                "plaintext_digest": digest_hex,
            });
            if let (Some(dst), Some(src)) = (finish_body.as_object_mut(), extra.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            let finish_req = bus_request(&account_id, "attachment.prepare.finish", finish_body);
            let Err(err) = crate::attachment_send::dispatch(&finish_req, &mut daemon_state).await
            else {
                return Err(format!("counterexample {idx} ({mime}) must be refused").into());
            };
            match err {
                SdkError::LocalBusRefused { code, .. } => assert_eq!(code, "layout_invalid"),
                other => return Err(format!("expected layout_invalid, got {other:?}").into()),
            }
            let account = daemon_state.accounts.get(&account_id).ok_or("account")?;
            let store = crate::attachment_send::bus::open_store(&account.client, &account_id)?;
            assert_eq!(
                store.load(&prep_id).map_err(|e| e.code)?.phase,
                crate::attachment_send::Phase::Accepting,
                "failed finish validation must leave prepare row in Accepting without partial mutation"
            );
        }

        Ok(())
    })
}

#[test]
fn dm_and_agent_dm_voice_note_roundtrip_preview_and_multidevice_played_sync() -> TestResult {
    let alice = native_person("voice-dm-alice", "phone")?;
    let mut bob = native_person("voice-dm-bob", "phone")?;
    let bob_tablet = native_sibling(&mut bob, "voice-dm-bob-tab", "tablet")?;
    let agent = native_person("voice-dm-agent", "bot")?;
    install_native_directories(&[&alice, &bob, &bob_tablet, &agent])?;

    run_async(async move {
        let alice_anchor = alice.client.own_account_anchor()?;
        let alice_principal = alice.gateway_config.principal_id.clone();
        let alice_device = alice.client.owned_device_identity()?.device_id().to_owned();
        let bob_anchor = bob.client.own_account_anchor()?;
        let bob_principal = bob.gateway_config.principal_id.clone();
        let agent_anchor = agent.client.own_account_anchor()?;
        let agent_principal = "agent-bot-voice-test";

        let dm_conv = g::dm_scope::derive(&alice_anchor, &bob_anchor)?;
        let agent_conv = g::dm_scope::derive(&agent_anchor, &bob_anchor)?;

        for target in [&bob, &bob_tablet] {
            let db = target.client.account_db()?;
            db.persist_client_record("self", "account", &json!({"principal_id": bob_principal}))?;
            db.persist_client_record(
                "conversation",
                &dm_conv,
                &json!({
                    "conversation_id": dm_conv,
                    "kind": "direct",
                    "participants": [bob_principal, alice_principal],
                    "participant_roots": [bob_anchor, alice_anchor],
                }),
            )?;
            db.persist_client_record("identity", agent_principal, &json!({"kind": "headless_ai"}))?;
            db.persist_client_record(
                "conversation",
                &agent_conv,
                &json!({
                    "conversation_id": agent_conv,
                    "kind": "direct",
                    "participants": [bob_principal, agent_principal],
                    "participant_roots": [bob_anchor, agent_anchor],
                }),
            )?;
        }

        let waveform: Vec<u8> = (0..32_u8).map(|i| (i * 3) % 101).collect();
        let dm_voice_media =
            sample_voice_media_ref("audio/ogg; codecs=opus", 12_400, waveform.clone())?;
        let agent_voice_media = sample_voice_media_ref("audio/mp4", 7_200, vec![10, 55, 95, 30])?;

        let text_msg_id = seed_generated_dm_message(
            &bob.client,
            &alice_anchor,
            &alice_device,
            &dm_conv,
            1,
            g::Message { text: "text before voice".into(), ..Default::default() },
        )?;
        let mut voice_id = String::new();
        for target in [&bob, &bob_tablet] {
            voice_id = seed_generated_dm_message(
                &target.client,
                &alice_anchor,
                &alice_device,
                &dm_conv,
                2,
                g::Message {
                    text: String::new(),
                    media: vec![dm_voice_media.clone()],
                    ..Default::default()
                },
            )?;
        }
        let agent_device = agent.client.owned_device_identity()?.device_id().to_owned();
        let agent_voice_id = seed_generated_dm_message(
            &bob.client,
            &agent_anchor,
            &agent_device,
            &agent_conv,
            1,
            g::Message {
                text: "summary ready".into(),
                media: vec![agent_voice_media],
                ..Default::default()
            },
        )?;

        // 1. Verify MessageView exposes VoiceNoteView + voice_played=false and strips media key secrets.
        let detail = bob.client.generated_message_detail(&dm_conv, &voice_id)?;
        let vn = detail.message.voice_note.as_ref().ok_or("VoiceNoteView missing")?;
        assert_eq!(vn.mime_type, "audio/ogg; codecs=opus");
        assert_eq!(vn.duration_ms, 12_400);
        assert_eq!(vn.duration_text, "0:12");
        assert_eq!(vn.waveform.as_deref(), Some(waveform.as_slice()));
        assert_eq!(detail.message.voice_played, Some(false));
        let serialized_detail = serde_json::to_string(&detail)?;
        assert!(!serialized_detail.contains("voice-relay-grant-capability"));

        // 2. Verify conversation.directory non-blank previews for both 1:1 DM and Agent DM!
        let bob_account_id = bob.client.account_db()?.local_account_id.clone();
        let directory = crate::bus::read_model::read(
            &bob.client,
            &bus_request(&bob_account_id, "conversation.directory", json!({})),
        )?;
        let rows = directory["conversations"].as_array().ok_or("conversations array")?;
        let dm_row = rows.iter().find(|row| row["id"] == dm_conv).ok_or("1:1 DM directory row")?;
        assert_eq!(dm_row["preview"]["kind"], "voice_note");
        assert_eq!(dm_row["preview"]["voice_note"], true);
        assert_eq!(dm_row["preview"]["duration_ms"], 12_400);
        assert_eq!(dm_row["preview"]["duration_text"], "0:12");
        assert_eq!(dm_row["preview"]["text"], "Voice message (0:12)");

        let agent_row =
            rows.iter().find(|row| row["id"] == agent_conv).ok_or("Agent DM directory row")?;
        assert_eq!(agent_row["peer_kind"], "agent");
        assert_eq!(agent_row["preview"]["kind"], "voice_note");
        assert_eq!(agent_row["preview"]["voice_note"], true);
        assert_eq!(agent_row["preview"]["duration_ms"], 7_200);
        assert_eq!(agent_row["preview"]["text"], "Voice message (0:07) · summary ready");
        assert_eq!(agent_row["preview"]["caption"], "summary ready");

        // 3. Dispatch message.voice_played via LocalBus: test negative controls first!
        let (_dir, mut daemon_state, conn) = daemon_with_account(&bob_account_id, bob)?;

        let bad_text_req = bus_request(
            &bob_account_id,
            "message.voice_played",
            json!({"conversation_id": dm_conv, "message_id": text_msg_id}),
        );
        assert!(
            crate::bus::dispatch::dispatch_message_bus_request(
                &bad_text_req,
                &mut daemon_state,
                &conn
            )
            .await
            .is_err()
        );

        let missing_id = ramflux_protocol::encode_base64url([0x99; 32]);
        let bad_missing_req = bus_request(
            &bob_account_id,
            "message.voice_played",
            json!({"conversation_id": dm_conv, "message_id": missing_id}),
        );
        assert!(
            crate::bus::dispatch::dispatch_message_bus_request(
                &bad_missing_req,
                &mut daemon_state,
                &conn
            )
            .await
            .is_err()
        );

        // Positive control: mark 1:1 DM voice note played on Bob's phone -> advances journal cursor &
        // stages own-device sync packet for Bob's tablet.
        let bob_before_cursor = daemon_state
            .accounts
            .get(&bob_account_id)
            .ok_or("bob")?
            .client
            .generated_message_changes(&dm_conv, 0, 100)?
            .next_after;
        let play_req = bus_request(
            &bob_account_id,
            "message.voice_played",
            json!({"conversation_id": dm_conv, "message_id": voice_id}),
        );
        let play_resp =
            crate::bus::dispatch::dispatch_message_bus_request(&play_req, &mut daemon_state, &conn)
                .await?
                .response_body;
        assert_eq!(play_resp["voice_played"], true);

        let bob_client = &daemon_state.accounts.get(&bob_account_id).ok_or("bob")?.client;
        assert_eq!(
            bob_client.generated_message_detail(&dm_conv, &voice_id)?.message.voice_played,
            Some(true)
        );
        let bob_delta = bob_client.generated_message_changes(&dm_conv, bob_before_cursor, 100)?;
        assert_eq!(bob_delta.changes.len(), 1);
        assert_eq!(bob_delta.changes[0].id, voice_id);
        assert_eq!(bob_delta.changes[0].voice_played, Some(true));

        // Negative control C: foreign account (Alice) spoofing OwnVoiceNotePlayed into Bob's tablet
        // must be rejected fail-closed and leave tablet voice_played == Some(false)!
        let spoofed_packet = g::OwnGroupControl {
            delivery_nonce: vec![0xaa; 16],
            packet: Some(g::own_group_control::Packet::VoicePlayed(g::OwnVoiceNotePlayed {
                conversation_id: dm_conv.clone(),
                message_id: voice_id.clone(),
                group_id: Vec::new(),
                post_id: Vec::new(),
                played_at: 1_760_000_555_000,
            })),
        };
        let alice_source = alice.client.owned_device_identity()?;
        assert!(
            crate::mls::group::receive_own_control(
                &bob_tablet.client,
                &alice_source,
                &spoofed_packet
            )
            .is_err(),
            "foreign root spoofing OwnVoiceNotePlayed must fail closed"
        );
        assert_eq!(
            bob_tablet.client.generated_message_detail(&dm_conv, &voice_id)?.message.voice_played,
            Some(false)
        );

        // Deliver Bob's own-device OwnVoiceNotePlayed packet to Bob's sibling tablet -> flips to true!
        let tablet_before_cursor =
            bob_tablet.client.generated_message_changes(&dm_conv, 0, 100)?.next_after;
        let bob_source = bob_client.owned_device_identity()?;
        crate::mls::group::receive_own_control(&bob_tablet.client, &bob_source, &spoofed_packet)?;
        assert_eq!(
            bob_tablet.client.generated_message_detail(&dm_conv, &voice_id)?.message.voice_played,
            Some(true)
        );
        let tablet_delta =
            bob_tablet.client.generated_message_changes(&dm_conv, tablet_before_cursor, 100)?;
        assert_eq!(tablet_delta.changes.len(), 1);
        assert_eq!(tablet_delta.changes[0].voice_played, Some(true));

        // 4. Full 256-slot own-device queue deferred self-heal + local deletion marker cleanup.
        for slot in 0..MAX_PENDING {
            if !own_device_copy::has_stage_headroom(bob_client)? {
                break;
            }
            own_device_copy::stage(
                bob_client,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::RawInner,
                    id: &format!("voice-fill-{slot}"),
                    created_at: 1_760_000_000,
                    conversation: "dm:voice-saturation",
                    body: b"fill",
                },
                None,
            )?;
        }
        assert!(!own_device_copy::has_stage_headroom(bob_client)?);

        let play_agent_req = bus_request(
            &bob_account_id,
            "message.voice_played",
            json!({"conversation_id": agent_conv, "message_id": agent_voice_id}),
        );
        let play_agent_resp = crate::bus::dispatch::dispatch_message_bus_request(
            &play_agent_req,
            &mut daemon_state,
            &conn,
        )
        .await?
        .response_body;
        assert_eq!(play_agent_resp["voice_played"], true);
        let bob_client = &daemon_state.accounts.get(&bob_account_id).ok_or("bob")?.client;
        let bob_db = bob_client.account_db()?;
        assert_eq!(bob_db.actor_state_keys("own-device/deferred-voice-played/")?.len(), 1);

        let freed = own_device_copy::send_key(bob_client, "voice-fill-0")?;
        bob_db.remove_actor_state(&freed)?;
        crate::client::voice_played::flush_deferred(bob_client)?;
        assert_eq!(bob_db.actor_state_keys("own-device/deferred-voice-played/")?.len(), 0);

        let tombstone = ramflux_protocol::encode_base64url([0x7e; 32]);
        bob_client.delete_direct_message(&dm_conv, &voice_id, "local", &tombstone)?;
        assert!(!crate::client::voice_played::is_dm_played(bob_db, &dm_conv, &voice_id)?);

        // 5. Out-of-order early-arrival OwnVoiceNotePlayed promotion: if OwnVoiceNotePlayed arrives
        // on Bob's tablet BEFORE the DM voice note message arrives, and 70 subsequent early markers
        // overflow the 64-slot early ring AFTER the message arrives, voice_played MUST remain true!
        let early_author = g::QualifiedDevice {
            account_anchor: alice_anchor.clone(),
            device_id: alice_device.clone(),
            device_epoch: 1,
        };
        let early_voice_id =
            ramflux_protocol::encode_base64url(g::identity::derive(&early_author, &dm_conv, 99)?);
        let early_packet = g::OwnGroupControl {
            delivery_nonce: vec![0xcd; 16],
            packet: Some(g::own_group_control::Packet::VoicePlayed(g::OwnVoiceNotePlayed {
                conversation_id: dm_conv.clone(),
                message_id: early_voice_id.clone(),
                group_id: Vec::new(),
                post_id: Vec::new(),
                played_at: 1_760_000_888_000,
            })),
        };
        crate::mls::group::receive_own_control(&bob_tablet.client, &bob_source, &early_packet)?;
        let arrived_early_id = seed_generated_dm_message(
            &bob_tablet.client,
            &alice_anchor,
            &alice_device,
            &dm_conv,
            99,
            g::Message { text: String::new(), media: vec![dm_voice_media], ..Default::default() },
        )?;
        assert_eq!(arrived_early_id, early_voice_id);
        for idx in 0..70_u8 {
            let filler_id = ramflux_protocol::encode_base64url([idx.wrapping_add(1); 32]);
            let filler_pkt = g::OwnGroupControl {
                delivery_nonce: vec![idx; 16],
                packet: Some(g::own_group_control::Packet::VoicePlayed(g::OwnVoiceNotePlayed {
                    conversation_id: dm_conv.clone(),
                    message_id: filler_id,
                    group_id: Vec::new(),
                    post_id: Vec::new(),
                    played_at: 1_760_000_900_000 + i64::from(idx),
                })),
            };
            crate::mls::group::receive_own_control(&bob_tablet.client, &bob_source, &filler_pkt)?;
        }
        assert_eq!(
            bob_tablet
                .client
                .generated_message_detail(&dm_conv, &early_voice_id)?
                .message
                .voice_played,
            Some(true),
            "promoted early-arrival DM voice_played must never regress when 64-entry early ring rotates"
        );

        Ok(())
    })
}

#[test]
fn mls_group_voice_note_history_last_post_preview_and_multidevice_played_sync() -> TestResult {
    let mut bob = native_person("voice-grp-bob", "phone")?;
    let bob_tablet = native_sibling(&mut bob, "voice-grp-bob-tab", "tablet")?;
    let peer = native_person("voice-grp-peer", "phone")?;
    install_native_directories(&[&bob, &bob_tablet, &peer])?;

    run_async(async move {
        let group_id = [0x61_u8; 32];
        let group_b64 = crate::mls::group::b64_id(&group_id);
        let text_post_raw = [0x11_u8; 16];
        let voice_post_raw = [0x22_u8; 16];
        let text_post_id = crate::mls::group::b64_id(&text_post_raw);
        let voice_post_id = crate::mls::group::b64_id(&voice_post_raw);
        let peer_anchor = peer.client.own_account_anchor()?;
        let peer_device_id = peer.client.owned_device_identity()?.device_id().to_owned();
        let bob_anchor = bob.client.own_account_anchor()?;
        let bob_owner_device_id = bob.client.owned_device_identity()?.device_id().to_owned();

        for device in [&bob, &bob_tablet] {
            let mut slot = None;
            let runtime = device.client.mls_runtime(&mut slot)?;
            let engine = GroupEngine::new(&device.client, runtime);
            let store = crate::mls::group::store::Store::with_owner(
                device.client.account_db()?.mls_kv(),
                device.client.account_db()?.local_account_id.clone(),
            );
            let owner_seed = [3_u8; 32];
            let owner_p = [4_u8; 32];
            let row = GroupRow {
                group_id,
                name: "Voice Note Group".to_owned(),
                description: String::new(),
                host_node_id: "node.voice.test".to_owned(),
                approval: false,
                created_at_ms: 1_760_000_000_000,
                joined_at_ms: 1_760_000_000_000,
                owner_seed,
                owner_p,
                authority_hash: group_id,
                ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
                dissolved_seq: None,
                join_pk: vec![5_u8; 32],
                join_sk: [6_u8; 32],
                mention_key: [7_u8; 32],
                epoch: 1,
                log_seq: 2,
                applied_seq: 2,
                te: 1,
                floor_seq: 1,
                leaf_count: 2,
                own_leaf: 0,
                admin: true,
                read_log_seq: 0,
                genesis: Vec::new(),
                token_root_pk: [8_u8; 32],
                warnings: Vec::new(),
                open_per_day: 0,
                open_spent: 0,
                member: true,
                removed: false,
                last_commit_ms: 0,
            };
            store.put_group(&row)?;
            store.put_roster(
                &group_id,
                &[
                    RosterEntry {
                        p: owner_p,
                        anchor: bob_anchor.clone(),
                        self_name: Some("Bob".into()),
                        role: 2,
                        ai_flag: 0,
                        mention_key: [7_u8; 32],
                        devices: vec![bob_owner_device_id.clone()],
                        leaf: Some(0),
                    },
                    RosterEntry {
                        p: [9_u8; 32],
                        anchor: peer_anchor.clone(),
                        self_name: Some("Peer".into()),
                        role: 0,
                        ai_flag: 0,
                        mention_key: [10_u8; 32],
                        devices: vec![peer_device_id.clone()],
                        leaf: Some(1),
                    },
                ],
            )?;
            let posts = vec![
                HistoryRow {
                    log_seq: Some(1),
                    appended_at: Some(1_760_000_001_000),
                    post_id: text_post_id.clone(),
                    kind: "text".into(),
                    body: "earlier text".into(),
                    author_p: crate::mls::group::b64_id(&[9_u8; 32]),
                    author_anchor: peer_anchor.clone(),
                    is_me: false,
                    state: "sent".into(),
                    send: None,
                    attachments: Vec::new(),
                    mentions: Vec::new(),
                    reply_to: None,
                    revision: 1,
                    edited_at: None,
                    reactions: std::collections::BTreeMap::new(),
                },
                HistoryRow {
                    log_seq: Some(2),
                    appended_at: Some(1_760_000_002_000),
                    post_id: voice_post_id.clone(),
                    kind: "attachment".into(),
                    body: String::new(),
                    author_p: crate::mls::group::b64_id(&[9_u8; 32]),
                    author_anchor: peer_anchor.clone(),
                    is_me: false,
                    state: "sent".into(),
                    send: None,
                    attachments: vec![GroupFileRef {
                        state: "available".into(),
                        attachment_id: "att-voice-1".into(),
                        name: "voice.m4a".into(),
                        mime: "audio/mp4".into(),
                        size: 18_432,
                        expires_at: 4_000_000_000,
                        thumb: None,
                        width: None,
                        height: None,
                        duration_ms: Some(65_000),
                        animated: None,
                        voice_note: Some(true),
                        waveform: Some(vec![5, 40, 88, 100, 12]),
                    }],
                    mentions: Vec::new(),
                    reply_to: None,
                    revision: 1,
                    edited_at: None,
                    reactions: std::collections::BTreeMap::new(),
                },
            ];
            store.put_history(&group_id, &posts)?;

            // Verify group.info last_post preview is non-blank Voice Note summary (never stale text).
            let info = engine.info_json(&group_id, 1_760_000_003_000)?;
            assert_eq!(info["last_post"]["log_seq"], 2);
            assert_eq!(info["last_post"]["kind"], "voice_note");
            assert_eq!(info["last_post"]["voice_note"], true);
            assert_eq!(info["last_post"]["duration_ms"], 65_000);
            assert_eq!(info["last_post"]["duration_text"], "1:05");
            assert_eq!(info["last_post"]["snippet"], "Voice message (1:05)");

            let history = engine.history_json(&group_id, None, None, None)?;
            let post_row = history["posts"]
                .as_array()
                .ok_or("posts")?
                .iter()
                .find(|row| row["post_id"] == voice_post_id)
                .ok_or("voice post")?;
            assert_eq!(post_row["attachments"][0]["voice_note"], true);
            assert_eq!(post_row["attachments"][0]["duration_ms"], 65_000);
            assert_eq!(post_row["attachments"][0]["duration_text"], "1:05");
            assert_eq!(post_row["attachments"][0]["waveform"], json!([5, 40, 88, 100, 12]));
            assert_eq!(post_row["attachments"][0]["voice_played"], false);
        }

        let bob_account_id = bob.client.account_db()?.local_account_id.clone();
        let bob_source = bob.client.owned_device_identity()?;
        let (_dir, mut daemon_state, mut conn) = daemon_with_account(&bob_account_id, bob)?;

        // Negative control: text post must be rejected by group.voice_played.
        let bad_text_grp = bus_request(
            &bob_account_id,
            "group.voice_played",
            json!({"group_id": group_b64, "post_id": text_post_id}),
        );
        assert!(
            crate::bus::dispatch::group::dispatch(&bad_text_grp, &mut daemon_state, &mut conn)
                .await
                .is_err()
        );

        // Positive control: mark group voice note played on Bob's phone.
        let play_grp_req = bus_request(
            &bob_account_id,
            "group.voice_played",
            json!({"group_id": group_b64, "post_id": voice_post_id}),
        );
        let play_grp_resp =
            crate::bus::dispatch::group::dispatch(&play_grp_req, &mut daemon_state, &mut conn)
                .await?
                .response_body;
        assert_eq!(play_grp_resp["voice_played"], true);

        {
            let bob_client = &daemon_state.accounts.get(&bob_account_id).ok_or("bob")?.client;
            let mut slot = None;
            let runtime = bob_client.mls_runtime(&mut slot)?;
            let engine = GroupEngine::new(bob_client, runtime);
            let history = engine.history_json(&group_id, None, None, None)?;
            let post_row = history["posts"]
                .as_array()
                .ok_or("posts")?
                .iter()
                .find(|row| row["post_id"] == voice_post_id)
                .ok_or("voice post")?;
            assert_eq!(post_row["attachments"][0]["voice_played"], true);
        }

        // Foreign-root spoofing negative control + authentic sibling sync on Bob's tablet.
        let group_sync_packet = g::OwnGroupControl {
            delivery_nonce: vec![0xbb; 16],
            packet: Some(g::own_group_control::Packet::VoicePlayed(g::OwnVoiceNotePlayed {
                conversation_id: String::new(),
                message_id: String::new(),
                group_id: group_id.to_vec(),
                post_id: voice_post_raw.to_vec(),
                played_at: 1_760_000_777_000,
            })),
        };
        let peer_source = peer.client.owned_device_identity()?;
        assert!(
            crate::mls::group::receive_own_control(
                &bob_tablet.client,
                &peer_source,
                &group_sync_packet,
            )
            .is_err()
        );

        crate::mls::group::receive_own_control(
            &bob_tablet.client,
            &bob_source,
            &group_sync_packet,
        )?;
        {
            let mut slot = None;
            let runtime = bob_tablet.client.mls_runtime(&mut slot)?;
            let engine = GroupEngine::new(&bob_tablet.client, runtime);
            let history = engine.history_json(&group_id, None, None, None)?;
            let post_row = history["posts"]
                .as_array()
                .ok_or("posts")?
                .iter()
                .find(|row| row["post_id"] == voice_post_id)
                .ok_or("voice post")?;
            assert_eq!(post_row["attachments"][0]["voice_played"], true);

            let store = crate::mls::group::store::Store::with_owner(
                bob_tablet.client.account_db()?.mls_kv(),
                bob_tablet.client.account_db()?.local_account_id.clone(),
            );
            assert!(crate::client::voice_played::is_group_post_played(
                &store,
                &group_id,
                &voice_post_id
            )?);
            store.remove(
                crate::client::voice_played::MLS_VOICE_PLAYED_LABEL,
                &crate::client::voice_played::group_post_key(&group_id, &voice_post_raw),
            )?;
            assert!(!crate::client::voice_played::is_group_post_played(
                &store,
                &group_id,
                &voice_post_id
            )?);

            // Early-arrival group promotion across >64 subsequent early markers:
            let early_post_raw = [0x44_u8; 16];
            let early_post_id = crate::mls::group::b64_id(&early_post_raw);
            let early_grp_pkt = g::OwnGroupControl {
                delivery_nonce: vec![0xee; 16],
                packet: Some(g::own_group_control::Packet::VoicePlayed(g::OwnVoiceNotePlayed {
                    conversation_id: String::new(),
                    message_id: String::new(),
                    group_id: group_id.to_vec(),
                    post_id: early_post_raw.to_vec(),
                    played_at: 1_760_000_910_000,
                })),
            };
            crate::mls::group::receive_own_control(
                &bob_tablet.client,
                &bob_source,
                &early_grp_pkt,
            )?;
            let mut updated_posts = store.history(&group_id)?;
            updated_posts.push(HistoryRow {
                log_seq: Some(3),
                appended_at: Some(1_760_000_004_000),
                post_id: early_post_id.clone(),
                kind: "attachment".into(),
                body: String::new(),
                author_p: crate::mls::group::b64_id(&[9_u8; 32]),
                author_anchor: peer_anchor.clone(),
                is_me: false,
                state: "sent".into(),
                send: None,
                attachments: vec![GroupFileRef {
                    state: "available".into(),
                    attachment_id: "att-voice-early".into(),
                    name: "early.ogg".into(),
                    mime: "audio/ogg".into(),
                    size: 4096,
                    expires_at: 4_000_000_000,
                    thumb: None,
                    width: None,
                    height: None,
                    duration_ms: Some(4_000),
                    animated: None,
                    voice_note: Some(true),
                    waveform: Some(vec![20, 60, 40]),
                }],
                mentions: Vec::new(),
                reply_to: None,
                revision: 1,
                edited_at: None,
                reactions: std::collections::BTreeMap::new(),
            });
            store.put_history(&group_id, &updated_posts)?;
            for idx in 0..70_u8 {
                let filler_post = [idx.wrapping_add(0x50); 16];
                let filler_pkt = g::OwnGroupControl {
                    delivery_nonce: vec![idx; 16],
                    packet: Some(g::own_group_control::Packet::VoicePlayed(
                        g::OwnVoiceNotePlayed {
                            conversation_id: String::new(),
                            message_id: String::new(),
                            group_id: group_id.to_vec(),
                            post_id: filler_post.to_vec(),
                            played_at: 1_760_000_920_000 + i64::from(idx),
                        },
                    )),
                };
                crate::mls::group::receive_own_control(
                    &bob_tablet.client,
                    &bob_source,
                    &filler_pkt,
                )?;
            }
            assert!(
                crate::client::voice_played::is_group_post_played(
                    &store,
                    &group_id,
                    &early_post_id
                )?,
                "promoted early-arrival group voice_played must never regress when 64-entry ring rotates"
            );

            // Deleted/fenced group post negative control: playing under 256-slot full queue then
            // fencing/deleting the post must purge DeferredVoicePlayed::Group without transmitting
            // OwnVoiceNotePlayed for the deleted post, and late receive_own_control must ignore it!
            for slot in 0..MAX_PENDING {
                if !own_device_copy::has_stage_headroom(&bob_tablet.client)? {
                    break;
                }
                own_device_copy::stage(
                    &bob_tablet.client,
                    OwnMessageInput {
                        payload_kind: OwnPayloadKind::RawInner,
                        id: &format!("grp-voice-fill-{slot}"),
                        created_at: 1_760_000_000,
                        conversation: "dm:grp-voice-saturation",
                        body: b"fill",
                    },
                    None,
                )?;
            }
            assert!(!own_device_copy::has_stage_headroom(&bob_tablet.client)?);
            let _ = crate::client::voice_played::mark_group_voice_played_json(
                &engine,
                &bob_tablet.client,
                &group_id,
                &voice_post_id,
            )?;
            let tab_db = bob_tablet.client.account_db()?;
            assert_eq!(tab_db.actor_state_keys("own-device/deferred-voice-played/")?.len(), 1);
            engine.fence_media_post(&group_id, &voice_post_id)?;
            crate::mls::group::media::erase(&store, &group_id, &voice_post_raw)?;
            assert_eq!(
                tab_db.actor_state_keys("own-device/deferred-voice-played/")?.len(),
                0,
                "fencing a deleted group post must immediately purge its deferred voice_played row"
            );
            let freed = own_device_copy::send_key(&bob_tablet.client, "grp-voice-fill-0")?;
            tab_db.remove_actor_state(&freed)?;
            let pending_before_flush = tab_db.actor_state_keys("own-device/send/")?.len();
            crate::client::voice_played::flush_deferred(&bob_tablet.client)?;
            assert_eq!(
                tab_db.actor_state_keys("own-device/send/")?.len(),
                pending_before_flush,
                "deleted group post must never transmit a deferred OwnVoiceNotePlayed packet"
            );
            crate::mls::group::receive_own_control(
                &bob_tablet.client,
                &bob_source,
                &group_sync_packet,
            )?;
            assert!(
                !crate::client::voice_played::is_group_post_played(
                    &store,
                    &group_id,
                    &voice_post_id
                )?,
                "deleted/fenced group post must reject late OwnVoiceNotePlayed re-insertion"
            );
        }

        Ok(())
    })
}
