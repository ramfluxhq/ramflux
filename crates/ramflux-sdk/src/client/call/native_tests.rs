// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Native master provenance through the ordinary signed call-control state machine.
use super::*;
use crate::client::native_test_support::{Fixture, TestResult};
use ramflux_protocol::message as g;
fn signed_control(
    sender: &Fixture,
    target: &Fixture,
    control: &CallControl,
) -> TestResult<(GatewayInboxEntry, zeroize::Zeroizing<Vec<u8>>)> {
    let mut control = control.clone();
    let event_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
    let target_endpoint =
        if control.sender == control.caller { &control.callee } else { &control.caller };
    let target_root = crate::identity_root_public_key_commitment(&target_endpoint.root_public_key)?;
    let target_delivery =
        ramflux_protocol::qualified_device_id(&target_root, &target_endpoint.device_id)?;
    if matches!(control.body, ramflux_protocol::CallAction::Invite { .. }) {
        let branch = sender.client.device_branch.as_ref().ok_or("test: sender branch missing")?;
        let created_at = u64::try_from(control.created_at)?;
        let (signature_alg, signing_key_id) = if branch.is_custody() {
            (
                ramflux_protocol::WakeSignatureAlg::Ed25519MlDsa65,
                ramflux_crypto::device_signing_key_commitment(
                    branch.hybrid_public_key_bytes()?.as_slice(),
                ),
            )
        } else {
            (ramflux_protocol::WakeSignatureAlg::Ed25519, branch.public_key_base64url())
        };
        let body = ramflux_protocol::CallIntentV1 {
            version: 1,
            signing_key_id,
            signature_alg,
            audience: ramflux_protocol::GATEWAY_CALL_INTENT_AUDIENCE.into(),
            sender_device: ramflux_protocol::qualified_device_id(
                &sender.manifest.principal_commitment,
                &control.caller.device_id,
            )?,
            sender_epoch: 1,
            target_device: target_delivery.clone(),
            target_epoch: 1,
            target_delivery_id: target_delivery.clone(),
            call_ref: control
                .call_ref
                .clone()
                .unwrap_or_else(|| ramflux_protocol::encode_base64url([43; 16])),
            source_event_id: event_id.clone(),
            kind: ramflux_protocol::CallIntentKind::OneToOne,
            action: ramflux_protocol::CallIntentAction::Start,
            seq: 0,
            created_at,
            issued_at: created_at,
            expires_at: created_at + 30,
            start_digest: None,
        };
        let signature = ramflux_crypto::sign_canonical_bytes_with_device_branch(
            &ramflux_protocol::call_intent_signing_bytes(&body)?,
            branch,
        );
        control.call_ref = Some(body.call_ref.clone());
        control.call_start = Some(ramflux_protocol::SignedCallIntentV1 { body, signature });
    }
    control.signature = ramflux_crypto::sign_canonical_bytes_with_device_branch(
        &signing_bytes(&control)?,
        sender.client.device_branch.as_ref().ok_or("branch")?,
    );
    let body = bytes(&control)?;
    let identity = sender.client.account_db()?.write_transaction(|| {
        sender.client.allocate_generated_identity(
            &control.conversation_id,
            crate::client::generated_identity::now_ms(),
            false,
        )
    })?;
    let exact = RamfluxClient::encode_generated_inner(
        identity,
        &g::Content {
            value: Some(g::content::Value::Call(
                crate::client::generated_call::native::from_native(&control)?,
            )),
        },
    )?;
    Ok((
        GatewayInboxEntry {
            forwarded: false,
            inbox_seq: 1,
            target_delivery_id: target.config.target_delivery_id.clone(),
            envelope: sender.seal_inner_to_with_id(
                target,
                &exact,
                control
                    .call_start
                    .as_ref()
                    .map_or(event_id.as_str(), |start| start.body.source_event_id.as_str()),
            )?,
        },
        body,
    ))
}
#[tokio::test]
async fn native_call_invite_and_replay_hold_media_with_real_master_and_anchor() -> TestResult {
    let mut alice = Fixture::new("native-call-alice").await?;
    let mut bob = Fixture::new("native-call-bob").await?;
    alice.client.persist_observed_identity_directory_now(&bob.manifest)?;
    bob.client.persist_observed_identity_directory_now(&alice.manifest)?;
    for fixture in [&alice, &bob] {
        fixture.client.establish_friend_link(
            "native-call-friend",
            &alice.manifest.principal_commitment,
            &bob.manifest.principal_commitment,
        )?;
        fixture.client.account_db()?.persist_client_record(
            "conversation",
            "native-call-thread",
            &json!({
                "kind":"direct", "group_id":null,
                "participants":[alice.manifest.principal_id,bob.manifest.principal_id],
            }),
        )?;
    }
    let local = alice.client.call_local_endpoint()?;
    let peer = bob.client.call_local_endpoint()?;
    assert_eq!(local.root_public_key, alice.client.own_master_public_key()?);
    assert_eq!(
        bob.client.call_device_identity(&local)?.root_commitment(),
        alice.manifest.principal_commitment
    );
    assert_eq!(
        crate::identity_root_public_key_commitment(&local.root_public_key)?,
        alice.manifest.principal_commitment
    );
    let id = ramflux_protocol::encode_base64url([38; 16]);
    let mut outgoing = LiveCall::outgoing(
        id.clone(),
        "native-call-thread".into(),
        local.clone(),
        vec![peer.clone()],
        false,
        crate::time::now_unix_timestamp(),
    )?;
    outgoing.pin_peer(peer.clone(), bob.manifest.devices[0].branch_public_key.clone())?;
    let invite = outgoing.pending[0].clone();
    alice.client.voice_calls.insert(id.clone(), outgoing);
    let (entry, body) = signed_control(&alice, &bob, &invite)?;
    assert!(bob.client.project_call_control(&entry, "native-call-thread", &body)?);
    assert!(bob.client.refresh_call_control(&body)?);
    let before = bob.client.voice_calls[&id].row.clone();
    assert!(bob.client.project_call_control(&entry, "native-call-thread", &body)?);
    assert!(bob.client.refresh_call_control(&body)?);
    assert_eq!(bob.client.voice_calls[&id].row, before);
    let call = bob.client.voice_calls.get_mut(&id).ok_or("incoming")?;
    call.pending.clear();
    assert!(
        call.answer(crate::time::now_unix_timestamp()).is_err(),
        "answer requires a correlated Ringing resolution"
    );
    assert!(call.media_held, "native provenance alone released media");
    assert_eq!(alice.client.voice_calls[&id].callee, peer);
    let mut forged = invite;
    forged.sender.root_public_key = peer.root_public_key;
    let (entry, body) = signed_control(&alice, &bob, &forged)?;
    assert!(bob.client.project_call_control(&entry, "native-call-thread", &body).is_err());
    assert!(alice.client.identity_root.is_none());
    assert!(bob.client.identity_root.is_none());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn generated_call_cache_uses_exact_inner_transition_after_native_commit() -> TestResult {
    let alice = Fixture::new("generated-cache-alice").await?;
    let mut bob = Fixture::new("generated-cache-bob").await?;
    alice.client.persist_observed_identity_directory_now(&bob.manifest)?;
    bob.client.persist_observed_identity_directory_now(&alice.manifest)?;
    let conversation = ramflux_protocol::message::dm_scope::derive(
        &alice.client.own_account_anchor()?,
        &bob.client.own_account_anchor()?,
    )?;
    for fixture in [&alice, &bob] {
        fixture.client.establish_friend_link(
            "native-cache-friend",
            &alice.client.own_account_anchor()?,
            &bob.client.own_account_anchor()?,
        )?;
        fixture.client.account_db()?.persist_client_record(
            "conversation",
            &conversation,
            &json!({
                "kind": "direct", "group_id": null,
                "participants": [alice.manifest.principal_id, bob.manifest.principal_id],
            }),
        )?;
    }
    let local = alice.client.call_local_endpoint()?;
    let peer = bob.client.call_local_endpoint()?;
    let id = ramflux_protocol::encode_base64url([39; 16]);
    let mut outgoing = LiveCall::outgoing(
        id.clone(),
        conversation.clone(),
        local,
        vec![peer.clone()],
        false,
        crate::time::now_unix_timestamp(),
    )?;
    outgoing.pin_peer(peer, bob.manifest.devices[0].branch_public_key.clone())?;
    let (entry, native_body) =
        signed_control(&alice, &bob, outgoing.pending.first().ok_or("test: invite")?)?;
    let signed = decode(&native_body)?.ok_or("signed call")?;
    let identity = alice.client.account_db()?.write_transaction(|| {
        alice.client.allocate_generated_identity(
            &conversation,
            crate::client::generated_identity::now_ms(),
            false,
        )
    })?;
    let raw = RamfluxClient::encode_generated_inner(
        identity,
        &ramflux_protocol::message::Content {
            value: Some(ramflux_protocol::message::content::Value::Call(
                crate::client::generated_call::native::from_native(&signed)?,
            )),
        },
    )?;
    let (_, content) = RamfluxClient::decode_generated_inner(&raw)?;
    let Some(g::content::Value::Call(call)) = content.value else {
        return Err("test: generated call missing".into());
    };
    let converted = crate::client::generated_call::native::to_native(call)?;
    assert!(converted == signed, "generated carrier must retain signed Start authority");
    bob.client.account_db()?.write_transaction(|| {
        bob.client.project_native_call_control(&entry, &conversation, &converted, &raw)
    })?;
    assert!(bob.client.refresh_generated_control_cache(&raw)?);
    assert!(
        bob.client.voice_calls.contains_key(&id),
        "generated cache lost the committed native call transition"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn native_sibling_answers_require_their_own_start_permission() -> TestResult {
    tokio::time::timeout(std::time::Duration::from_secs(30), Box::pin(async {
        let mut alice = Fixture::new("call-sibling-alice").await?;
        let mut bob = Fixture::new("call-sibling-bob").await?;
        let mut secondary = bob.enroll_sibling("call-sibling-secondary", "secondary").await?;
        alice.client.persist_observed_identity_directory_now(&bob.manifest)?;
        for receiver in [&mut bob, &mut secondary] {
            receiver.client.persist_observed_identity_directory_now(&alice.manifest)?;
        }
        let conversation = ramflux_protocol::message::dm_scope::derive(&alice.client.own_account_anchor()?, &bob.client.own_account_anchor()?)?;
        for fixture in [&alice, &bob, &secondary] {
            fixture.client.establish_friend_link("native-sibling-call", &alice.client.own_account_anchor()?, &bob.client.own_account_anchor()?)?;
            fixture.client.account_db()?.persist_client_record("conversation", &conversation, &json!({"kind":"direct", "group_id":null, "participants":[alice.manifest.principal_id,bob.manifest.principal_id]}))?;
        }
        let now = crate::time::now_unix_timestamp();
        let local = alice.client.call_local_endpoint()?;
        let first = bob.client.call_local_endpoint()?;
        let second = secondary.client.call_local_endpoint()?;
        let mut caller = LiveCall::outgoing(ramflux_protocol::encode_base64url([61;16]), conversation.clone(), local.clone(), vec![first.clone(),second.clone()], false, now)?;
        for peer in [&first,&second] {
            let identity = alice.client.call_device_identity(peer)?;
            let record = alice.client.trusted_device(HeadUse::NewAuthorization,&identity)?;
            caller.pin_peer(peer.clone(),record["signing_public_key"].as_str().ok_or("test: peer key")?.into())?;
        }
        let mut starts = Vec::new();
        for (index, receiver) in [&mut bob,&mut secondary].into_iter().enumerate() {
            let mut control = caller.pending.get(index).ok_or("test: invite")?.clone();
            let reference = if index == 0 { [62;16] } else { [63;16] };
            control.call_ref = Some(ramflux_protocol::encode_base64url(reference));
            let (entry, body) = signed_control(&alice,receiver,&control)?;
            receiver.client.project_call_control(&entry,&conversation,&body)?;
            receiver.client.refresh_call_control(&body)?;
            starts.push(decode(&body)?.and_then(|c|c.call_start).ok_or("test: Start")?);
        }
        let first_start = starts.first().ok_or("test: first Start")?;
        let second_start = starts.get(1).ok_or("test: second Start")?;
        caller.pending.clear();
        caller.apply_media_for(first.clone(),first_start,true,false)?;
        // Persisted before submit; this target's matching decision was lost.
        alice.client.account_db()?.persist_actor_state(
            &format!("voice/intent/{}/{}/start", caller.row.call_id, second.device_id),
            &json!({"envelope_id":second_start.body.source_event_id,"signed":second_start}),
        )?;
        let mut both_confirmed = caller.clone();
        both_confirmed.apply_media_for(second.clone(),second_start,true,false)?;
        let recipient = secondary.client.voice_calls.get_mut(&caller.row.call_id).ok_or("test: incoming call")?;
        recipient.pending.clear();
        recipient.apply_media_for(local,second_start,true,false)?;
        recipient.answer(now)?;
        let answer = recipient.pending.last().ok_or("test: answer")?.clone();
        let (answer_entry, answer_body) = signed_control(&secondary,&alice,&answer)?;
        let answer = decode(&answer_body)?.ok_or("test: signed answer")?;
        let id = caller.row.call_id.clone();
        alice.client.persist_call_row(&caller.row)?;
        alice.client.voice_calls.insert(id.clone(),caller);
        alice.client.project_call_control(&answer_entry,&conversation,&answer_body)?;
        alice.client.refresh_call_control(&answer_body)?;
        let selected = alice.client.voice_calls.get(&id).ok_or("test: selected call")?;
        assert!(selected.callee == second, "native secondary answer did not select its endpoint");
        assert!(selected.media_held, "primary sibling permission released secondary media");
        both_confirmed.apply(&answer,now)?;
        assert!(!both_confirmed.media_held, "losing sibling notice revoked the winner's own permission");
        assert!(both_confirmed.call_ref.as_deref() == Some(second_start.body.call_ref.as_str()), "winner reused its sibling's reference");
        let mut cross = answer;
        cross.call_ref = Some(first_start.body.call_ref.clone());
        let (cross_entry,cross_body) = signed_control(&secondary,&alice,&cross)?;
        let refusal = alice.client.project_call_control(&cross_entry,&conversation,&cross_body).err().ok_or("test: cross-sibling reference admitted")?;
        assert!(refusal.to_string().contains("control Start reference differs"), "cross-sibling control failed at the wrong boundary: {refusal}");
        both_confirmed.apply_media_for(second.clone(),second_start,true,true)?;
        both_confirmed.hold_media_for(&second);
        assert!(both_confirmed.media_held && both_confirmed.gateway_answered, "holding a fresh operation erased the answered lifecycle");
        assert!(!both_confirmed.expire(now+31)?, "answered call was reset to its expired ringing budget");
        let selected = alice.client.voice_calls.get_mut(&id).ok_or("test: selected call")?;
        assert!(selected.expire(now+31)?, "unanswered Start exceeded its immutable signed deadline");
        both_confirmed.bind_gateway_generation(Some("fresh-authenticated-generation"))?;
        assert!(both_confirmed.media_held && both_confirmed.gateway_answered, "reconnect must hold media while retaining the verified answered lifecycle");
        assert!(!both_confirmed.expire(now+31)?, "reconnect reset the answered lifecycle to the ring deadline");
        Ok(())
    })).await?
}

#[tokio::test(flavor = "current_thread")]
async fn native_call_invite_crosses_sealed_receive_and_replays_without_reringing() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let alice = Fixture::new("native-wire-call-alice").await?;
        let mut bob = Fixture::new("native-wire-call-bob").await?;
        alice.accept_peer(&bob)?;
        bob.accept_peer(&alice)?;
        let conversation = g::dm_scope::derive(
            &alice.client.own_account_anchor()?,
            &bob.client.own_account_anchor()?,
        )?;
        let local = alice.client.call_local_endpoint()?;
        let peer = bob.client.call_local_endpoint()?;
        let id = ramflux_protocol::encode_base64url([40; 16]);
        let mut outgoing = LiveCall::outgoing(
            id.clone(),
            conversation.clone(),
            local,
            vec![peer.clone()],
            false,
            crate::time::now_unix_timestamp(),
        )?;
        outgoing.pin_peer(
            peer,
            bob.manifest
                .devices
                .first()
                .ok_or("test: peer device missing")?
                .branch_public_key
                .clone(),
        )?;
        let invite = outgoing.pending.first().ok_or("test: invite missing")?;
        let (entry, _) = signed_control(&alice, &bob, invite)?;
        let (routing, body) = bob
            .client
            .preview_inbound_route(&entry, &bob.config.device_id)?
            .ok_or("test: typed Call receive preview missing")?;
        assert_eq!(
            routing.kind,
            crate::client::routed::Kind::Control,
            "the generated Call must retain the producer's control route",
        );
        assert!(is_call_body(&body), "the decrypted Inner must carry the typed Call");
        bob.receive(entry.envelope.clone(), 1).await?;
        let received = bob.client.voice_calls.get(&id).ok_or("test: received call missing")?;
        assert_eq!(received.row.state, "incoming_ringing");
        assert_eq!(received.pending.len(), 1, "one invite produces one ringing response");
        let before = bob.client.account_db()?.journal_bounds()?.head_seq;
        bob.receive(entry.envelope, 1).await?;
        assert_eq!(bob.client.account_db()?.journal_bounds()?.head_seq, before);
        assert_eq!(
            bob.client.voice_calls.get(&id).ok_or("test: replay lost call")?.pending.len(),
            1,
            "a committed delivery cannot ring twice",
        );
        assert!(
            bob.client.generated_message_view_page(&conversation, None, 10)?.messages.is_empty(),
            "Call control must not become an ordinary Message row",
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn a_crossed_restart_delivered_twice_keeps_the_live_call() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let mut alice = Fixture::new("crossed-restart-alice").await?;
        let mut bob = Fixture::new("crossed-restart-bob").await?;
        alice.client.persist_observed_identity_directory_now(&bob.manifest)?;
        bob.client.persist_observed_identity_directory_now(&alice.manifest)?;
        let thread = "crossed-restart-thread";
        for fixture in [&alice, &bob] {
            fixture.client.establish_friend_link(
                "crossed-restart-friend",
                &alice.manifest.principal_commitment,
                &bob.manifest.principal_commitment,
            )?;
            fixture.client.account_db()?.persist_client_record(
                "conversation",
                thread,
                &json!({
                    "kind":"direct", "group_id":null,
                    "participants":[alice.manifest.principal_id,bob.manifest.principal_id],
                }),
            )?;
        }
        let peer = bob.client.call_local_endpoint()?;
        let id = ramflux_protocol::encode_base64url([41; 16]);
        let now = crate::time::now_unix_timestamp();
        let mut outgoing = LiveCall::outgoing(
            id.clone(),
            thread.into(),
            alice.client.call_local_endpoint()?,
            vec![peer.clone()],
            false,
            now,
        )?;
        let peer_key =
            bob.manifest.devices.first().ok_or("test: peer device")?.branch_public_key.clone();
        outgoing.pin_peer(peer, peer_key)?;
        let invite = outgoing.pending.first().ok_or("test: invite")?.clone();
        let (entry, body) = signed_control(&alice, &bob, &invite)?;
        assert!(bob.client.project_call_control(&entry, thread, &body)?);
        assert!(bob.client.refresh_call_control(&body)?);
        // Both sides lost the link together: the callee already started round 1 itself.
        let call = bob.client.voice_calls.get_mut(&id).ok_or("test: incoming call")?;
        call.pending.clear();
        call.row.state = "active".into();
        call.signaling_generation = 1;
        let row = call.row.clone();
        bob.client.persist_call_row(&row)?;
        let mut restart = outgoing.control(CallAction::Restart { generation: 1 }, now)?;
        restart.call_ref = Some(ramflux_protocol::encode_base64url([43; 16]));
        alice.client.voice_calls.insert(id.clone(), outgoing);
        // The caller's crossed Restart{1} arrives in two envelopes (a resubmitted batch).
        for delivery in ["first", "second"] {
            let (entry, body) = signed_control(&alice, &bob, &restart)?;
            assert!(bob.client.project_call_control(&entry, thread, &body)?);
            assert!(bob.client.refresh_call_control(&body)?);
            let live = bob.client.voice_calls.get(&id);
            assert!(
                live.is_some_and(
                    |call| call.row.state == "active" && call.signaling_generation == 1
                ),
                "the {delivery} delivery of a refused Restart changed the live call"
            );
        }
        let stored = bob
            .client
            .account_db()?
            .load_actor_state::<CallRow>(&format!("voice/public/{id}"))?
            .ok_or("test: stored row")?;
        assert_eq!(stored.state, "active", "a refused Restart retired the stored call");
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn retiring_a_live_call_closes_its_transport() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let alice = Fixture::new("retire-transport-alice").await?;
        let id = ramflux_protocol::encode_base64url([42; 16]);
        let peer = CallEndpoint {
            principal_id: "peer".into(),
            device_id: "peer-device".into(),
            root_public_key: "peer-root".into(),
        };
        let mut call = LiveCall::outgoing(
            id.clone(),
            "retire-transport-thread".into(),
            alice.client.call_local_endpoint()?,
            vec![peer],
            false,
            crate::time::now_unix_timestamp(),
        )?;
        call.row.state = "active".into();
        alice.client.persist_call_row(&call.row)?;
        // The transport's socket is the observable: it is free again once the connection closes.
        let port = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
        let address = format!("127.0.0.1:{port}");
        let mut config = ramflux_webrtc::TransportConfig::default();
        config.bind = vec![address.clone()];
        let material = ramflux_webrtc::CallMaterial {
            epoch: 1,
            own_leaf: 0,
            base_key: zeroize::Zeroizing::new([7; 32]),
            member_leaves: vec![0, 1],
        };
        let (transport, _) = ramflux_webrtc::VoiceTransport::offer(&material, &config).await?;
        assert!(
            std::net::UdpSocket::bind(&address).is_err(),
            "test: the open transport must hold its socket"
        );
        alice.client.voice.install_test_transport(
            &id,
            &alice.client.account_db()?.mls_kv(),
            alice.client.owned_device_identity()?,
            transport,
        );
        alice.client.retire_call_without_keys(&id)?;
        assert!(alice.client.voice.transport(&id).is_err(), "a retired call kept its session");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::net::UdpSocket::bind(&address).is_err() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "a retired call left its peer connection open"
            );
            // The spawned close runs on this runtime; yielding lets it reach the socket.
            tokio::task::yield_now().await;
        }
        let stored = alice
            .client
            .account_db()?
            .load_actor_state::<CallRow>(&format!("voice/public/{id}"))?
            .ok_or("test: stored row")?;
        assert_eq!(stored.state, "ended");
        Ok(())
    })
    .await?
}

/// Bob holds an active incoming call from Alice at `generation`; Alice's side is returned.
async fn active_callee(
    tag: &str,
    id_byte: u8,
    generation: u64,
) -> TestResult<(Fixture, Fixture, LiveCall, String, String)> {
    let alice = Fixture::new(&format!("{tag}-alice")).await?;
    let mut bob = Fixture::new(&format!("{tag}-bob")).await?;
    alice.client.persist_observed_identity_directory_now(&bob.manifest)?;
    bob.client.persist_observed_identity_directory_now(&alice.manifest)?;
    let thread = format!("{tag}-thread");
    for fixture in [&alice, &bob] {
        fixture.client.establish_friend_link(
            &format!("{tag}-friend"),
            &alice.manifest.principal_commitment,
            &bob.manifest.principal_commitment,
        )?;
        fixture.client.account_db()?.persist_client_record(
            "conversation",
            &thread,
            &json!({
                "kind":"direct", "group_id":null,
                "participants":[alice.manifest.principal_id,bob.manifest.principal_id],
            }),
        )?;
    }
    let peer = bob.client.call_local_endpoint()?;
    let id = ramflux_protocol::encode_base64url([id_byte; 16]);
    let mut outgoing = LiveCall::outgoing(
        id.clone(),
        thread.clone(),
        alice.client.call_local_endpoint()?,
        vec![peer.clone()],
        false,
        crate::time::now_unix_timestamp(),
    )?;
    let peer_key =
        bob.manifest.devices.first().ok_or("test: peer device")?.branch_public_key.clone();
    outgoing.pin_peer(peer, peer_key)?;
    let invite = outgoing.pending.first().ok_or("test: invite")?.clone();
    let (entry, body) = signed_control(&alice, &bob, &invite)?;
    assert!(bob.client.project_call_control(&entry, &thread, &body)?);
    assert!(bob.client.refresh_call_control(&body)?);
    let call = bob.client.voice_calls.get_mut(&id).ok_or("test: incoming call")?;
    call.pending.clear();
    call.row.state = "active".into();
    call.row.answered_at = Some(crate::time::now_unix_timestamp());
    call.signaling_generation = generation;
    let row = call.row.clone();
    bob.client.persist_call_row(&row)?;
    outgoing.row.state = "active".into();
    outgoing.signaling_generation = generation;
    Ok((alice, bob, outgoing, id, thread))
}

/// The caller's controls carry the Start reference `signed_control` gave the invite.
fn referenced(mut control: CallControl) -> CallControl {
    control.call_ref = Some(ramflux_protocol::encode_base64url([43; 16]));
    control
}

fn fill_receipts(bob: &Fixture, id: &str, rounds: &[u64]) -> TestResult {
    let db = bob.client.account_db()?;
    let mut index = 0_usize;
    while db.actor_state_usage(&format!("voice/control/{id}/"))?.0 < 128 {
        let round = rounds.get(index % rounds.len()).ok_or("test: rounds")?;
        db.persist_actor_state(&format!("voice/control/{id}/{round:020}/filler{index:03}"), &"r")?;
        index += 1;
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn a_hangup_ends_the_call_when_the_receipt_cap_is_full() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let (alice, mut bob, mut outgoing, id, thread) = active_callee("cap-hangup", 44, 0).await?;
        fill_receipts(&bob, &id, &[0])?;
        let now = crate::time::now_unix_timestamp();
        // Receipts of the current round are not pruned: other controls stay refused.
        let ringing = referenced(outgoing.control(CallAction::Ringing, now)?);
        let (entry, body) = signed_control(&alice, &bob, &ringing)?;
        assert!(matches!(
            bob.client.project_call_control(&entry, &thread, &body),
            Err(SdkError::CallControlReceiptCapacity { limit: 128 })
        ));
        let hangup = referenced(outgoing.control(CallAction::Hangup, now)?);
        let (entry, body) = signed_control(&alice, &bob, &hangup)?;
        assert!(bob.client.project_call_control(&entry, &thread, &body)?);
        assert!(bob.client.refresh_call_control(&body)?);
        let stored = bob
            .client
            .account_db()?
            .load_actor_state::<CallRow>(&format!("voice/public/{id}"))?
            .ok_or("test: stored row")?;
        assert_eq!(stored.state, "ended");
        assert_eq!(stored.end_reason.as_deref(), Some("completed"));
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn restart_rounds_past_the_receipt_cap_drop_old_round_receipts() -> TestResult {
    crate::client::native_test_support::watchdog::within(async {
        let (alice, mut bob, mut outgoing, id, thread) = active_callee("cap-rounds", 45, 2).await?;
        // Earlier rounds filled the cap; none of them can be admitted any more.
        fill_receipts(&bob, &id, &[0, 1])?;
        let now = crate::time::now_unix_timestamp();
        let restart = referenced(outgoing.control(CallAction::Restart { generation: 3 }, now)?);
        let (entry, body) = signed_control(&alice, &bob, &restart)?;
        assert!(bob.client.project_call_control(&entry, &thread, &body)?);
        assert!(bob.client.refresh_call_control(&body)?);
        let live = bob.client.voice_calls.get(&id).ok_or("test: live call")?;
        assert_eq!(live.row.state, "active");
        assert_eq!(live.signaling_generation, 3);
        let usage = bob.client.account_db()?.actor_state_usage(&format!("voice/control/{id}/"))?;
        assert_eq!(usage.0, 1, "only the admitted round's receipt remains");
        Ok(())
    })
    .await?
}
