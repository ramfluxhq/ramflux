// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Two-account same-process `PcmCarrier::Bus` unlocking and `MLS-CALL` `SFrame` E2EE controls.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use ramflux_protocol::{decode_base64url, encode_base64url};
use ramflux_webrtc::FRAME_BYTES;
use serde_json::{Value, json};

use super::call_transport::{self, PcmGate};
use super::*;
use crate::bus::protocol::MediaOwnership;
use crate::client::call::media_owner::PcmCarrier;
use crate::client::call::voice_link;

#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn tone_pcm_b64(freq_hz: f32) -> String {
    let mut bytes = Vec::with_capacity(FRAME_BYTES);
    for idx in 0..(FRAME_BYTES / 2) {
        let phase = (idx as f32) * freq_hz * core::f32::consts::TAU / 48_000.0;
        let sample = (phase.sin() * 12_000.0) as i16;
        bytes.extend_from_slice(&sample.to_le_bytes());
    }
    encode_base64url(bytes)
}

#[allow(clippy::too_many_lines)]
async fn setup_two_account_bus_daemon(
    name: &str,
) -> Result<(ramflux_test_support::TestPath, LocalBusDaemonState, String), SdkError> {
    let root = crate::bus::runtime_tests::root(name);
    let mut config = LocalBusConfig::in_process(root.join("bus.sock"), &root);
    if let Some(control) = config.media_control.as_mut() {
        control.carry_pcm_on_bus();
    }
    assert_eq!(
        config.pcm_carrier(),
        PcmCarrier::Bus,
        "test: daemon config must carry PCM on the local bus"
    );

    let crate::bus::runtime_tests::BornAccount { state: mut alice, manifest: alice_manifest } =
        crate::bus::runtime_tests::born_account(
            &root,
            "alice",
            "alice",
            "device-alice",
            b"alice-bus-sframe-secret",
            "target-alice",
        )
        .await?;
    let crate::bus::runtime_tests::BornAccount { state: mut bob, manifest: bob_manifest } =
        crate::bus::runtime_tests::born_account(
            &root,
            "bob",
            "bob",
            "device-bob",
            b"bob-bus-sframe-secret",
            "target-bob",
        )
        .await?;

    for acct in [&mut alice, &mut bob] {
        acct.native_setup = Some(config.clone());
        acct.client.bind_process_media_ownership(config.media_ownership())?;
        acct.client.bind_process_pcm_carrier(config.pcm_carrier());
    }

    alice.client.persist_observed_identity_directory_now(&bob_manifest)?;
    bob.client.persist_observed_identity_directory_now(&alice_manifest)?;

    let alice_anchor = alice.client.own_account_anchor()?;
    let bob_anchor = bob.client.own_account_anchor()?;
    let conversation_id = ramflux_protocol::message::dm_scope::derive(&alice_anchor, &bob_anchor)
        .map_err(|_| invalid("test: derive DM scope"))?;

    for acct in [&alice, &bob] {
        acct.client.establish_friend_link("friend-alice-bob", &alice_anchor, &bob_anchor)?;
        acct.client.account_db()?.persist_client_record(
            "conversation",
            &conversation_id,
            &json!({
                "kind": "direct",
                "group_id": null,
                "participants": [alice_manifest.principal_id, bob_manifest.principal_id],
            }),
        )?;
    }

    let now_u64 = u64::try_from(now_unix_timestamp()).unwrap_or(1_700_000_000);
    let _group_id =
        crate::client::native_test_support::mls::ensure_dm(&alice.client, &bob.client, now_u64)?;

    let alice_ep = alice.client.call_local_endpoint()?;
    let bob_ep = bob.client.call_local_endpoint()?;
    let call_id = encode_base64url([0x5a; 16]);
    let now = now_unix_timestamp();

    let mut outgoing = LiveCall::outgoing(
        call_id.clone(),
        conversation_id.clone(),
        alice_ep.clone(),
        vec![bob_ep.clone()],
        false,
        now,
    )?;
    outgoing.pin_peer(bob_ep.clone(), bob_manifest.devices[0].branch_public_key.clone())?;
    outgoing.gateway_generation = Some("gen-alice-1".into());
    outgoing.allow_media();
    outgoing.row.state = "active".into();
    outgoing.row.answered_at = Some(now);
    outgoing.pending.clear();
    *alice.client.media_connection_generation.borrow_mut() = Some("gen-alice-1".into());
    alice.client.reserve_call_audio_with_carrier(&call_id, PcmCarrier::Bus)?;
    alice.client.account_db()?.write_transaction(|| alice.client.persist_live_call(&outgoing))?;
    alice.client.voice_calls.insert(call_id.clone(), outgoing);

    let mut invite_ctrl = LiveCall::outgoing(
        call_id.clone(),
        conversation_id,
        alice_ep.clone(),
        vec![bob_ep.clone()],
        false,
        now,
    )?
    .pending
    .remove(0);
    invite_ctrl.signature = ramflux_crypto::sign_canonical_bytes_with_device_branch(
        &crate::client::call::signing_bytes(&invite_ctrl)?,
        alice.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?,
    );
    let mut incoming = LiveCall::incoming(&invite_ctrl, bob_ep, now)?;
    incoming.pin_peer(alice_ep, alice_manifest.devices[0].branch_public_key.clone())?;
    incoming.gateway_generation = Some("gen-bob-1".into());
    incoming.allow_media();
    incoming.pending.clear();
    *bob.client.media_connection_generation.borrow_mut() = Some("gen-bob-1".into());
    bob.client.account_db()?.write_transaction(|| bob.client.persist_live_call(&incoming))?;
    bob.client.voice_calls.insert(call_id.clone(), incoming);

    let mut state = LocalBusDaemonState {
        account_index: None,
        nodes: crate::node::NodeStore::default(),
        config,
        accounts: BTreeMap::from([("alice".into(), alice), ("bob".into(), bob)]),
        active_account_id: Some("alice".into()),
        attended_accounts: BTreeSet::new(),
        subscribers: BTreeMap::new(),
    };

    // Bob answers in the same rfd process while Alice already holds her Bus reservation.
    let answer_req = LocalBusFrame::request(
        "bob-answer",
        Some("bob".into()),
        "call",
        "call.answer",
        json!({ "call_id": call_id, "video": false }),
    );
    let answered = super::dispatch(&answer_req, &mut state).await?;
    assert_eq!(
        answered.response_body["state"], "active",
        "test: second account in the same rfd process must answer without colliding on AUDIO_RESERVED"
    );
    {
        let bob_acct = local_bus_account_mut(&mut state, "bob")?;
        if let Some(call) = bob_acct.client.voice_calls.get_mut(&call_id) {
            call.pending.clear();
        }
        *bob_acct.client.media_connection_generation.borrow_mut() = Some("gen-bob-1".into());
    }

    Ok((root, state, call_id))
}

async fn step_voice_link(
    state: &mut LocalBusDaemonState,
    who: &str,
    peer: &str,
    call_id: &str,
) -> Result<bool, SdkError> {
    let config = voice_link::direct_config();
    let (hub, work) = {
        let acct = local_bus_account_mut(state, who)?;
        let work = voice_link::prepare(acct, call_id)?;
        if matches!(work, voice_link::Work::Idle) {
            (None, voice_link::Work::Idle)
        } else {
            (Some(std::sync::Arc::clone(&acct.client.voice)), work)
        }
    };
    if let Some(hub) = hub {
        let done = voice_link::run(&hub, call_id, work, &config).await?;
        let acct = local_bus_account_mut(state, who)?;
        voice_link::commit(acct, call_id, done)?;
    } else {
        let acct = local_bus_account_mut(state, who)?;
        voice_link::commit(acct, call_id, voice_link::Done::Idle)?;
    }

    let actions: Vec<ramflux_protocol::CallAction> = {
        let acct = local_bus_account_mut(state, who)?;
        let Some(call) = acct.client.voice_calls.get_mut(call_id) else {
            return Ok(false);
        };
        call.pending.drain(..).map(|ctrl| ctrl.body).collect()
    };
    if actions.is_empty() {
        return Ok(false);
    }
    let peer_acct = local_bus_account_mut(state, peer)?;
    let kv = crate::mls::SqlMlsKv::new(peer_acct.client.account_db()?.mls_kv());
    for action in &actions {
        peer_acct.client.voice.remember(call_id, action, &kv)?;
    }
    Ok(true)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn same_process_bus_accounts_establish_sframe_e2ee_call_and_drop_tampered_tag()
-> Result<(), Box<dyn std::error::Error>> {
    crate::client::native_test_support::watchdog::within(async {
        let (root, mut state, call_id) =
            Box::pin(setup_two_account_bus_daemon("bus-multi-account-sframe")).await?;

        // Negative control 1: per-account reservation still rejects a second concurrent call on the same account.
        {
            let alice_acct = local_bus_account_mut(&mut state, "alice")?;
            let second =
                alice_acct.client.reserve_call_audio_with_carrier("second-call-on-alice", PcmCarrier::Bus);
            assert!(
                matches!(second, Err(SdkError::LocalBusRefused { ref code, .. }) if code == "rate_limited"),
                "test: single account must still reject a second concurrent call reservation, got {second:?}"
            );
        }

        // Drive WebRTC offer/answer + local ICE candidates across both in-process accounts.
        let mut tick = tokio::time::interval(Duration::from_millis(15));
        tick.tick().await;
        for _ in 0..40 {
            let a_moved = step_voice_link(&mut state, "alice", "bob", &call_id).await?;
            let b_moved = step_voice_link(&mut state, "bob", "alice", &call_id).await?;
            let both_open = {
                let alice = state.accounts.get("alice").ok_or("alice missing")?;
                let bob = state.accounts.get("bob").ok_or("bob missing")?;
                alice.client.in_process_media.is_some()
                    && bob.client.in_process_media.is_some()
                    && alice
                        .client
                        .voice
                        .transport(&call_id)
                        .ok()
                        .and_then(|t| t.status().ok())
                        .is_some_and(|s| s.connection == "connected")
                    && bob
                        .client
                        .voice
                        .transport(&call_id)
                        .ok()
                        .and_then(|t| t.status().ok())
                        .is_some_and(|s| s.connection == "connected")
            };
            if both_open && !a_moved && !b_moved {
                break;
            }
            tick.tick().await;
        }

        // Verify both accounts independently own Bus sessions without pcm_bridge collision.
        let (alice_gate, bob_gate) = {
            let alice = state.accounts.get("alice").ok_or("alice missing")?;
            let bob = state.accounts.get("bob").ok_or("bob missing")?;
            let alice_owned = alice
                .client
                .in_process_media
                .as_ref()
                .ok_or("test: alice OwnedMedia must be open on PcmCarrier::Bus")?;
            let bob_owned = bob
                .client
                .in_process_media
                .as_ref()
                .ok_or("test: bob OwnedMedia must be open on PcmCarrier::Bus")?;
            assert!(!alice_owned.uses_pcm_bridge(), "test: alice Bus media must not touch pcm_bridge");
            assert!(!bob_owned.uses_pcm_bridge(), "test: bob Bus media must not touch pcm_bridge");
            assert_ne!(
                alice_owned.token(),
                bob_owned.token(),
                "test: each account must hold a distinct media token"
            );

            let a_transport = alice.client.voice.transport(&call_id)?;
            let b_transport = bob.client.voice.transport(&call_id)?;
            let a_status = a_transport.status()?;
            let b_status = b_transport.status()?;
            assert_eq!(
                a_status.counters.epoch, b_status.counters.epoch,
                "test: MLS-CALL SFrame epoch must match"
            );
            assert_ne!(
                a_status.counters.send_kid, b_status.counters.send_kid,
                "test: distinct MLS-CALL leaves must install distinct SFrame send KIDs"
            );
            #[cfg(feature = "itest-mls-debug")]
            {
                let a_ks = a_transport.key_state()?;
                let b_ks = b_transport.key_state()?;
                assert_eq!(a_ks.epoch, b_ks.epoch, "test: MLS-CALL SFrame key_state epoch must match");
                assert!(
                    !a_ks.kids_send.is_empty() && !b_ks.kids_send.is_empty(),
                    "test: both accounts must install non-empty SFrame send KIDs"
                );
                assert!(
                    a_ks.kids_send.iter().all(|kid| b_ks.kids_recv.contains(kid)),
                    "test: Alice send KIDs {:?} must be installed in Bob receive KIDs {:?}",
                    a_ks.kids_send,
                    b_ks.kids_recv
                );
                assert!(
                    b_ks.kids_send.iter().all(|kid| a_ks.kids_recv.contains(kid)),
                    "test: Bob send KIDs {:?} must be installed in Alice receive KIDs {:?}",
                    b_ks.kids_send,
                    a_ks.kids_recv
                );
            }

            (PcmGate::capture(alice), PcmGate::capture(bob))
        };

        #[cfg(feature = "itest-mls-debug")]
        {
            let a_dbg = crate::bus::dispatch::debug_mls::dispatch(
                &LocalBusFrame::request(
                    "dbg-a",
                    Some("alice".into()),
                    "debug",
                    "debug.call.key_state",
                    json!({ "call_id": call_id }),
                ),
                &mut state,
            )
            .await?
            .response_body;
            let b_dbg = crate::bus::dispatch::debug_mls::dispatch(
                &LocalBusFrame::request(
                    "dbg-b",
                    Some("bob".into()),
                    "debug",
                    "debug.call.key_state",
                    json!({ "call_id": call_id }),
                ),
                &mut state,
            )
            .await?
            .response_body;
            assert_eq!(
                a_dbg["epoch"], b_dbg["epoch"],
                "test: debug.call.key_state epoch must match across accounts"
            );
            assert_eq!(
                a_dbg["base_key_b3"], b_dbg["base_key_b3"],
                "test: debug.call.key_state base_key_b3 must match across accounts"
            );
            assert!(
                a_dbg["base_key_b3"].as_str().is_some_and(|hex| hex.len() == 16),
                "test: base_key_b3 must be a 16-hex BLAKE3 prefix"
            );
        }

        // Positive control: bidirectional SFrame-authenticated 48 kHz 20 ms PCM flow.
        let alice_pcm = tone_pcm_b64(440.0);
        let bob_pcm = tone_pcm_b64(660.0);
        let mut last_alice_sealed: Option<String> = None;
        let mut bob_decoded_bytes: Option<Vec<u8>> = None;
        let mut alice_decoded_bytes: Option<Vec<u8>> = None;
        let mut bob_auth_count = 0_u64;
        let mut alice_auth_count = 0_u64;

        for step in 0..80 {
            let push_a = call_transport::pump(
                &alice_gate,
                &LocalBusFrame::request(
                    format!("push-a-{step}"),
                    Some("alice".into()),
                    "call",
                    "call.transport.push_pcm",
                    json!({ "call_id": call_id, "pcm_b64": alice_pcm }),
                ),
            )
            .await?;
            if let Some(sealed) = push_a["last_sent_frame_b64"].as_str() {
                last_alice_sealed = Some(sealed.to_owned());
            }

            let _ = call_transport::pump(
                &bob_gate,
                &LocalBusFrame::request(
                    format!("push-b-{step}"),
                    Some("bob".into()),
                    "call",
                    "call.transport.push_pcm",
                    json!({ "call_id": call_id, "pcm_b64": bob_pcm }),
                ),
            )
            .await?;

            let take_b = call_transport::pump(
                &bob_gate,
                &LocalBusFrame::request(
                    format!("take-b-{step}"),
                    Some("bob".into()),
                    "call",
                    "call.transport.take_pcm",
                    json!({ "call_id": call_id }),
                ),
            )
            .await?;
            bob_auth_count = take_b["authenticated"].as_u64().unwrap_or(0);
            assert_eq!(
                take_b["auth_failed"].as_u64(),
                Some(0),
                "test: genuine SFrame packets must have 0 auth_failed"
            );
            if let Some(encoded) = take_b["pcm_b64"].as_str() {
                bob_decoded_bytes = Some(decode_base64url(encoded)?);
            }

            let take_a = call_transport::pump(
                &alice_gate,
                &LocalBusFrame::request(
                    format!("take-a-{step}"),
                    Some("alice".into()),
                    "call",
                    "call.transport.take_pcm",
                    json!({ "call_id": call_id }),
                ),
            )
            .await?;
            alice_auth_count = take_a["authenticated"].as_u64().unwrap_or(0);
            assert_eq!(
                take_a["auth_failed"].as_u64(),
                Some(0),
                "test: genuine SFrame packets must have 0 auth_failed"
            );
            if let Some(encoded) = take_a["pcm_b64"].as_str() {
                alice_decoded_bytes = Some(decode_base64url(encoded)?);
            }

            if bob_auth_count > 0
                && alice_auth_count > 0
                && bob_decoded_bytes.is_some()
                && alice_decoded_bytes.is_some()
                && last_alice_sealed.is_some()
            {
                break;
            }
            tick.tick().await;
        }

        assert!(bob_auth_count > 0, "test: Bob must authenticate Alice's SFrame media");
        assert!(alice_auth_count > 0, "test: Alice must authenticate Bob's SFrame media");
        assert_eq!(
            bob_decoded_bytes.as_ref().map(Vec::len),
            Some(FRAME_BYTES),
            "test: Bob must decode full 1,920-byte 48 kHz 20 ms PCM frame"
        );
        assert_eq!(
            alice_decoded_bytes.as_ref().map(Vec::len),
            Some(FRAME_BYTES),
            "test: Alice must decode full 1,920-byte 48 kHz 20 ms PCM frame"
        );

        // Snapshot Alice's exact genuine `sealed` count (`G`) before ceasing all genuine sends.
        // At most `G` packets can ever authenticate/decrypt/decode on Bob, even after Bob's RTP
        // jitter buffer finishes flushing any in-flight genuine packets ahead of the tampered burst.
        let alice_status: Value = call_transport::pump(
            &alice_gate,
            &LocalBusFrame::request(
                "alice-send-kid",
                Some("alice".into()),
                "call",
                "call.transport.take_pcm",
                json!({ "call_id": call_id }),
            ),
        )
        .await?;
        let alice_genuine_sealed = alice_status["sealed"]
            .as_u64()
            .ok_or("test: expected Alice genuine sealed count")?;
        let alice_send_kid = alice_status["send_kid"]
            .as_u64()
            .ok_or("test: expected Alice send_kid")?;
        let baseline_b: Value = call_transport::pump(
            &bob_gate,
            &LocalBusFrame::request(
                "baseline-b",
                Some("bob".into()),
                "call",
                "call.transport.take_pcm",
                json!({ "call_id": call_id }),
            ),
        )
        .await?;
        let failed_before_tamper = baseline_b["auth_failed"].as_u64().unwrap_or(0);
        assert_eq!(failed_before_tamper, 0, "test: 0 auth_failed prior to tamper injection");

        // Negative control 2: 1-byte SFrame authentication tag tamper on 20 fresh counters
        // (200..220) MUST flush through the RTP jitter buffer, fail AES-256-GCM-SHA-512 tag
        // verification (`auth_failed` >= 8), and NEVER authenticate, decrypt, or Opus-decode!
        let sealed_b64 = last_alice_sealed.ok_or("test: expected captured SFrame packet")?;
        let captured = decode_base64url(&sealed_b64)?;
        if captured.len() < 20 {
            return Err("test: captured SFrame packet unexpectedly short".into());
        }
        for offset in 0..20_u8 {
            let fresh_ctr = 200_u8.saturating_add(offset);
            let mut header = Vec::with_capacity(10);
            if alice_send_kid < 8 {
                let kid_low = u8::try_from(alice_send_kid).unwrap_or(0);
                header.push((kid_low << 4) | 0x08);
            } else {
                let be = alice_send_kid.to_be_bytes();
                let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
                let kid_bytes = &be[first_nz..];
                let k_field = u8::try_from(kid_bytes.len().saturating_sub(1)).unwrap_or(0) & 0x07;
                header.push(0x80 | (k_field << 4) | 0x08);
                header.extend_from_slice(kid_bytes);
            }
            header.push(fresh_ctr);
            let mut tampered = header;
            tampered.extend_from_slice(&captured[2..]);
            let last_idx = tampered.len().saturating_sub(1);
            tampered[last_idx] ^= 0x01;
            let _ = call_transport::pump(
                &alice_gate,
                &LocalBusFrame::request(
                    format!("push-tampered-sframe-{offset}"),
                    Some("alice".into()),
                    "call",
                    "call.transport.push_frame",
                    json!({ "call_id": call_id, "frame_b64": encode_base64url(tampered) }),
                ),
            )
            .await?;
            tick.tick().await;
        }

        let mut failed_after_tamper = failed_before_tamper;
        let mut auth_after_tamper = 0_u64;
        let mut decrypted_after_tamper = 0_u64;
        let mut decoded_after_tamper = 0_u64;
        for poll_idx in 0..60 {
            tick.tick().await;
            let status_b = call_transport::pump(
                &bob_gate,
                &LocalBusFrame::request(
                    format!("check-tamper-{poll_idx}"),
                    Some("bob".into()),
                    "call",
                    "call.transport.take_pcm",
                    json!({ "call_id": call_id }),
                ),
            )
            .await?;
            failed_after_tamper = status_b["auth_failed"].as_u64().unwrap_or(0);
            auth_after_tamper = status_b["authenticated"].as_u64().unwrap_or(0);
            decrypted_after_tamper = status_b["decrypted"].as_u64().unwrap_or(0);
            decoded_after_tamper = status_b["decoded"].as_u64().unwrap_or(0);
            if failed_after_tamper >= 8 {
                break;
            }
        }
        assert!(
            failed_after_tamper >= 8,
            "test: 1-byte SFrame tag tamper burst must increment auth_failed (got {failed_after_tamper})"
        );
        assert!(
            auth_after_tamper <= alice_genuine_sealed,
            "test: zero tampered SFrame packets may authenticate (authenticated={auth_after_tamper}, genuine_sealed={alice_genuine_sealed})"
        );
        assert!(
            decrypted_after_tamper <= alice_genuine_sealed,
            "test: zero tampered SFrame packets may decrypt (decrypted={decrypted_after_tamper}, genuine_sealed={alice_genuine_sealed})"
        );
        assert!(
            decoded_after_tamper <= alice_genuine_sealed,
            "test: zero tampered SFrame packets may reach Opus decoder (decoded={decoded_after_tamper}, genuine_sealed={alice_genuine_sealed})"
        );

        // Cleanly close transports and sessions.
        for who in ["alice", "bob"] {
            let acct = local_bus_account_mut(&mut state, who)?;
            let _ = acct.client.close_in_process_media(&call_id)?;
            if let Ok(t) = acct.client.voice.take_transport(&call_id) {
                t.close().await?;
            }
        }
        drop(state);
        let _ = std::fs::remove_dir_all(root);
        Ok::<_, Box<dyn std::error::Error>>(())
    })
    .await
    .map_err(|_| "test: two-account SFrame E2EE watchdog expired")??;
    Ok(())
}

#[test]
fn bridge_carrier_retains_process_global_singleton_while_bus_carrier_stays_per_account() {
    let mut bridge_a = RamfluxClient::new();
    let mut bridge_b = RamfluxClient::new();
    let mut bus_c = RamfluxClient::new();
    bridge_a.media_ownership = MediaOwnership::InProcess;
    bridge_b.media_ownership = MediaOwnership::InProcess;
    bus_c.media_ownership = MediaOwnership::InProcess;

    bridge_a
        .reserve_call_audio_with_carrier("bridge-call-1", PcmCarrier::Bridge)
        .expect("test: first Bridge carrier reservation must succeed");

    // Negative control: second account using PcmCarrier::Bridge (mobile hardware callback) MUST be refused.
    let second_bridge =
        bridge_b.reserve_call_audio_with_carrier("bridge-call-2", PcmCarrier::Bridge);
    assert!(
        matches!(second_bridge, Err(SdkError::LocalBusRefused { ref code, .. }) if code == "rate_limited"),
        "test: PcmCarrier::Bridge must preserve global singleton lock across clients"
    );

    // Positive control: a PcmCarrier::Bus account does not contend with AUDIO_RESERVED.
    bus_c
        .reserve_call_audio_with_carrier("bus-call-1", PcmCarrier::Bus)
        .expect("test: PcmCarrier::Bus reservation is independent of PcmCarrier::Bridge");

    // Dropping bus_c's reservation MUST NOT release bridge_a's global Bridge lock!
    bus_c.media_reservation.borrow_mut().take();
    let still_locked =
        bridge_b.reserve_call_audio_with_carrier("bridge-call-3", PcmCarrier::Bridge);
    assert!(
        still_locked.is_err(),
        "test: dropping a Bus reservation must not clear PcmCarrier::Bridge AUDIO_RESERVED"
    );

    // Dropping bridge_a's reservation releases the Bridge singleton cleanly.
    bridge_a.media_reservation.borrow_mut().take();
    bridge_b
        .reserve_call_audio_with_carrier("bridge-call-4", PcmCarrier::Bridge)
        .expect("test: releasing first Bridge reservation must free AUDIO_RESERVED");
}
