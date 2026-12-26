// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Public contact bus commands across real encrypted pairs and a cold receiver trust cache.
use super::*;
use crate::client::contact_requests;
async fn contact(
    state: &mut LocalBusDaemonState,
    who: &str,
    method: &str,
    body: Value,
) -> Result<Value, SdkError> {
    Ok(crate::bus::dispatch::contact::dispatch_contact_bus_request(
        &request(who, method, body),
        state,
    )
    .await?
    .response_body)
}
fn frames(directory: &Directory) -> Result<Vec<GatewayInboxEntry>, SdkError> {
    Ok(std::mem::take(&mut *directory.captured.lock().map_err(|_| invalid("capture lock"))?)
        .into_iter()
        .enumerate()
        .map(|(index, envelope)| GatewayInboxEntry {
            forwarded: false,
            inbox_seq: u64::try_from(index + 1).unwrap_or(u64::MAX),
            target_delivery_id: envelope.target_delivery_id.clone(),
            envelope,
        })
        .collect())
}
async fn flush(state: &mut LocalBusDaemonState, who: &str) -> Result<usize, SdkError> {
    contact_requests::flush(state.accounts.get_mut(who).ok_or_else(|| invalid("account"))?).await
}
async fn reestablish_rotated_request(
    state: &mut LocalBusDaemonState,
    directory: &Directory,
) -> Result<(), SdkError> {
    let now = u64::try_from(now_unix_timestamp().max(0)).unwrap_or(0);
    crate::client::native_test_support::mls::ensure_dm(
        account(state, "alice")?,
        account(state, "bob")?,
        now,
    )?;
    directory.reinstall_session(state, "alice")?;
    let db = account(state, "alice")?.account_db()?;
    for key in db.actor_state_keys("contact-request/send/")? {
        if let Some(mut row) = db.load_actor_state::<Value>(&key)? {
            row["next_at"] = json!(0);
            db.persist_actor_state(&key, &row)?;
        }
    }
    flush(state, "alice").await?;
    Ok(())
}
async fn deliver(
    state: &mut LocalBusDaemonState,
    who: &str,
    entry: &GatewayInboxEntry,
) -> Result<Delivery, SdkError> {
    let account = state.accounts.get_mut(who).ok_or_else(|| invalid("account"))?;
    let mut engine = account.session_client().await?;
    let result =
        account.client.apply_routed_entry(&mut engine, &super::super::review::pool()?, entry).await;
    account.install_test_session(engine);
    result
}
async fn message(state: &mut LocalBusDaemonState, text: &str) -> Result<(), SdkError> {
    let target = account(state, "bob")?.owned_device_identity()?;
    let source = account(state, "alice")?.owned_device_identity()?;
    let target_delivery = state
        .accounts
        .get("bob")
        .ok_or_else(|| invalid("bob account"))?
        .gateway_config
        .target_delivery_id
        .clone();
    let request = request(
        "alice",
        "message.submit",
        json!({"conversation_id":direct_thread(state)?,
        "message_id":text,"envelope_id":text,"source_principal_id":"alice","sender_id":source.device_id(),
        "recipient_device_id":target.device_id(),"recipient_principal_commitment":target.root_commitment(),"target_delivery_id":target_delivery,"encrypted_body_base64":"",
        "plaintext_body_base64":ramflux_protocol::encode_base64url(text),"created_at":now_unix_timestamp().saturating_sub(120),"ttl":3600}),
    );
    let (outbound, _receiver) = tokio::sync::mpsc::channel(8);
    let connection = crate::bus::state::LocalBusConnectionState::new(1, outbound);
    Box::pin(crate::bus::dispatch::message::dispatch_message_bus_request(
        &request,
        state,
        &connection,
    ))
    .await?;
    Ok(())
}
pub(super) fn account<'a>(
    state: &'a LocalBusDaemonState,
    who: &str,
) -> Result<&'a RamfluxClient, SdkError> {
    Ok(&state.accounts.get(who).ok_or_else(|| invalid("account"))?.client)
}
async fn pending(
    state: &mut LocalBusDaemonState,
    directory: &Directory,
) -> Result<GatewayInboxEntry, SdkError> {
    contact(
        state,
        "alice",
        "contact.add",
        json!({"principal_id":"bob","note":"PRIVATE_REQUEST_NOTE"}),
    )
    .await?;
    assert!(
        account(state, "bob")?.account_db()?.client_record("identity", "alice")?.is_none(),
        "receiver is genuinely cold"
    );
    assert_eq!(flush(state, "alice").await?, 0, "contact.add already submitted the request");
    let entries = frames(directory)?;
    assert_eq!(entries.len(), 1);
    let entry = entries.into_iter().next().ok_or_else(|| invalid("request frame"))?;
    let raw = ramflux_protocol::decode_base64url(&entry.envelope.encrypted_payload)
        .map_err(|error| invalid(&error.to_string()))?;
    assert!(!String::from_utf8_lossy(&raw).contains("PRIVATE_REQUEST_NOTE"));
    deliver(state, "bob", &entry).await?;
    Ok(entry)
}

#[tokio::test]
async fn contact02_request_auto_accept_then_first_message_crosses_the_cold_receiver_boundary()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_request_auto_accept_then_first_message_crosses_the_cold_receiver_boundary_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_request_auto_accept_then_first_message_crosses_the_cold_receiver_boundary_body()
-> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 51)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 61)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = state(&mut alice, &mut bob, &directory)?;
    contact(
        &mut state,
        "bob",
        "contact.requests.policy.set",
        json!({"contact_requests":"auto_accept"}),
    )
    .await?;
    pending(&mut state, &directory).await?;
    let root = account(&state, "alice")?.owned_device_identity()?.root_commitment().to_owned();
    assert!(account(&state, "bob")?.friend_link_peer_is_accepted(&root)?);
    assert_eq!(flush(&mut state, "bob").await?, 1);
    for entry in frames(&directory)? {
        deliver(&mut state, "alice", &entry).await?;
    }
    let target = account(&state, "bob")?.owned_device_identity()?.root_commitment().to_owned();
    assert_eq!(
        account(&state, "alice")?
            .account_db()?
            .contact_request(&target, "outbound")?
            .ok_or_else(|| invalid("outbound"))?
            .state,
        "accepted"
    );
    message(&mut state, "first-after-auto-accept").await?;
    for entry in frames(&directory)? {
        assert!(deliver(&mut state, "bob", &entry).await?.plaintext.is_some());
    }
    assert_eq!(account(&state, "bob")?.direct_messages(&direct_thread(&state)?)?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn contact02_manual_request_holds_content_without_a_thread_then_accept_releases_it_once()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_manual_request_holds_content_without_a_thread_then_accept_releases_it_once_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_manual_request_holds_content_without_a_thread_then_accept_releases_it_once_body()
-> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 71)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 81)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = state(&mut alice, &mut bob, &directory)?;
    let original = pending(&mut state, &directory).await?;
    deliver(&mut state, "bob", &original).await?;
    message(&mut state, "held-before-consent").await?;
    let entries = frames(&directory)?;
    assert_eq!(entries.len(), 1);
    for entry in &entries {
        assert!(deliver(&mut state, "bob", entry).await?.plaintext.is_none());
    }
    let bob = account(&state, "bob")?;
    assert_eq!(bob.direct_messages(&direct_thread(&state)?)?.len(), 0);
    assert!(bob.account_db()?.client_record("conversation", &direct_thread(&state)?)?.is_none());
    let list = contact(&mut state, "bob", "contact.requests.list", json!({})).await?;
    assert_eq!(list["requests"].as_array().map(Vec::len), Some(1));
    assert_eq!(list["requests"][0]["message_count"], 1);
    assert_eq!(list["requests"][0]["safety_number"].as_array().map(Vec::len), Some(12), "{list}");
    let id = list["requests"][0]["request_id"].clone();
    contact(&mut state, "bob", "contact.accept", json!({"request_id":id})).await?;
    assert_eq!(account(&state, "bob")?.direct_messages(&direct_thread(&state)?)?.len(), 1);
    let thread = direct_thread(&state)?;
    let receiver = account(&state, "bob")?;
    let messages = receiver.direct_messages(&thread)?;
    let [stored] = messages.as_slice() else {
        return Err(invalid("expected one released DM"));
    };
    let sent = entries.first().ok_or_else(|| invalid("sent frame"))?;
    assert_eq!(stored.created_at, sent.envelope.created_at);
    assert_eq!(
        receiver.generated_message_detail(&thread, &stored.message_id)?.message.text.as_deref(),
        Some("held-before-consent"),
        "consent release must retain typed Message text"
    );
    for entry in &entries {
        deliver(&mut state, "bob", entry).await?;
    }
    assert_eq!(
        account(&state, "bob")?.direct_messages(&direct_thread(&state)?)?.len(),
        1,
        "consent replay must not duplicate content"
    );
    assert_eq!(
        contact(&mut state, "bob", "contact.requests.list", json!({})).await?["requests"],
        json!([])
    );
    Ok(())
}

#[tokio::test]
async fn contact02_decline_and_block_discard_held_messages_and_refuse_later_sender_frames()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_decline_and_block_discard_held_messages_and_refuse_later_sender_frames_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_decline_and_block_discard_held_messages_and_refuse_later_sender_frames_body()
-> Result<(), SdkError> {
    for (action, seeds) in [("contact.decline", (91, 101)), ("contact.block", (111, 121))] {
        let mut alice = Box::pin(Fixture::native_named("alice", seeds.0)).await?;
        let mut bob = Box::pin(Fixture::native_named("bob", seeds.1)).await?;
        let directory = Directory::new(&alice, &bob).await?;
        let mut state = state(&mut alice, &mut bob, &directory)?;
        let original = pending(&mut state, &directory).await?;
        message(&mut state, "unaccepted-first-message").await?;
        for entry in frames(&directory)? {
            deliver(&mut state, "bob", &entry).await?;
        }
        let list = contact(&mut state, "bob", "contact.requests.list", json!({})).await?;
        contact(&mut state, "bob", action, json!({"request_id":list["requests"][0]["request_id"]}))
            .await?;
        let (identity_before, journal_before) = {
            let db = account(&state, "bob")?.account_db()?;
            (db.client_record("identity", "alice")?, db.journal_bounds()?.head_seq)
        };
        let duplicate = deliver(&mut state, "bob", &original).await?;
        assert!(duplicate.plaintext.is_none());
        let db = account(&state, "bob")?.account_db()?;
        assert_eq!(db.client_record("identity", "alice")?, identity_before);
        assert_eq!(db.journal_bounds()?.head_seq, journal_before);
        let root = account(&state, "alice")?.owned_device_identity()?.root_commitment().to_owned();
        assert_eq!(account(&state, "bob")?.account_db()?.held_contact_messages(&root)?.len(), 0);
        assert_eq!(account(&state, "bob")?.direct_messages(&direct_thread(&state)?)?.len(), 0);
        message(&mut state, "new-message-after-refusal").await?;
        for entry in frames(&directory)? {
            assert!(deliver(&mut state, "bob", &entry).await.is_err());
        }
        assert_eq!(account(&state, "bob")?.direct_messages(&direct_thread(&state)?)?.len(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn contact02_a_stranger_cannot_relabel_a_direct_packet_to_poison_the_trust_cache()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_a_stranger_cannot_relabel_a_direct_packet_to_poison_the_trust_cache_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_a_stranger_cannot_relabel_a_direct_packet_to_poison_the_trust_cache_body()
-> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 131)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 141)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = state(&mut alice, &mut bob, &directory)?;
    contact(&mut state, "alice", "contact.add", json!({"principal_id":"bob"})).await?;
    message(&mut state, "stranger-without-the-request").await?;
    let mut entries = frames(&directory)?;
    assert_eq!(entries.len(), 2, "native request precedes ordinary DM");
    let mut entry = entries.pop().ok_or_else(|| invalid("direct frame"))?;
    assert!(
        deliver(&mut state, "bob", &entry).await.is_err(),
        "unrequested strangers stay rejected"
    );
    let raw = ramflux_protocol::decode_base64url(&entry.envelope.encrypted_payload)
        .map_err(|error| invalid(&error.to_string()))?;
    let compact = ramflux_protocol::message::outer::decode_compact_cryptobox(&raw)
        .map_err(|error| invalid(&error.to_string()))?;
    let mut sidecar: Value = serde_json::from_slice(compact.sidecar)?;
    sidecar["schema"] = json!("ramflux.sdk.contact_request.envelope.v1");
    entry.envelope.encrypted_payload = ramflux_protocol::encode_base64url(
        ramflux_protocol::message::outer::encode_compact_cryptobox(
            compact.ciphertext,
            &serde_json::to_vec(&sidecar)?,
        )
        .map_err(|error| invalid(&error.to_string()))?,
    );
    entry.envelope.payload_hash = ramflux_crypto::blake3_256_base64url(
        ramflux_protocol::domain::ENVELOPE,
        entry.envelope.encrypted_payload.as_bytes(),
    );
    entry.envelope.signed.signature = ramflux_crypto::sign_protocol_object_with_device_branch(
        account(&state, "alice")?.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?,
        &entry.envelope,
    )?;
    assert!(deliver(&mut state, "bob", &entry).await.is_err());
    assert!(account(&state, "bob")?.account_db()?.client_record("identity", "alice")?.is_none());
    assert_eq!(
        contact(&mut state, "bob", "contact.requests.list", json!({})).await?["requests"],
        json!([])
    );
    assert_eq!(account(&state, "bob")?.direct_messages(&direct_thread(&state)?)?.len(), 0);
    Ok(())
}

#[tokio::test]
async fn contact02_first_message_drains_its_request_before_loading_the_ordinary_send_ratchet()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_first_message_drains_its_request_before_loading_the_ordinary_send_ratchet_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_first_message_drains_its_request_before_loading_the_ordinary_send_ratchet_body()
-> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 151)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 161)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = state(&mut alice, &mut bob, &directory)?;
    {
        let source = state.accounts.get_mut("alice").ok_or_else(|| invalid("source"))?;
        let mut engine = source.session_client().await?;
        let config = engine.config.clone();
        source
            .client
            .resolve_contact(
                &config,
                &config,
                crate::client::contact_resolution::ContactResolution {
                    send_request: true,
                    request_note: None,
                    selector: "bob",
                    expected_root: None,
                    card: None,
                    link_id: "deferred-contact-request".into(),
                    allow_commitment: false,
                    requester_is_peer: false,
                    replace_provisional_root: None,
                    verification: None,
                    directory_base: None,
                },
                &mut engine,
            )
            .await?;
        source.install_test_session(engine);
    }
    assert!(
        frames(&directory)?.is_empty(),
        "the SDK resolution has staged but not submitted its control"
    );
    message(&mut state, "immediate-first-message").await?;
    let entries = frames(&directory)?;
    assert_eq!(entries.len(), 2, "request and message must both use normal gateway submission");
    for (index, entry) in entries.into_iter().enumerate() {
        deliver(&mut state, "bob", &entry).await?;
        if index == 0 {
            let list = contact(&mut state, "bob", "contact.requests.list", json!({})).await?;
            assert_eq!(
                list["requests"].as_array().map(Vec::len),
                Some(1),
                "the first native control installs consent before the DM ratchet is opened"
            );
            assert_eq!(list["requests"][0]["message_count"], 0);
        }
    }
    let list = contact(&mut state, "bob", "contact.requests.list", json!({})).await?;
    assert_eq!(list["requests"][0]["message_count"], 1);
    assert_eq!(account(&state, "bob")?.direct_messages(&direct_thread(&state)?)?.len(), 0);
    Ok(())
}

#[tokio::test]
async fn contact02_fresh_request_after_decline_cooldown_does_not_clear_a_block()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_fresh_request_after_decline_cooldown_does_not_clear_a_block_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_fresh_request_after_decline_cooldown_does_not_clear_a_block_body()
-> Result<(), SdkError> {
    for action in ["contact.decline", "contact.block"] {
        let mut alice = Box::pin(Fixture::native_named("alice", 171)).await?;
        let mut bob = Box::pin(Fixture::native_named("bob", 181)).await?;
        let directory = Directory::new(&alice, &bob).await?;
        let mut state = state(&mut alice, &mut bob, &directory)?;
        let original = pending(&mut state, &directory).await?;
        let list = contact(&mut state, "bob", "contact.requests.list", json!({})).await?;
        let old_id = list["requests"][0]["request_id"]
            .as_str()
            .ok_or_else(|| invalid("request id"))?
            .to_owned();
        contact(&mut state, "bob", action, json!({"request_id":old_id})).await?;
        let a_root =
            account(&state, "alice")?.owned_device_identity()?.root_commitment().to_owned();
        let b_root = account(&state, "bob")?.owned_device_identity()?.root_commitment().to_owned();
        // Advance the persisted decision age, without sleeping or changing the signed request clock.
        let past = now_unix_timestamp().saturating_sub(2 * 24 * 3600);
        let decision = if action == "contact.block" { "blocked" } else { "declined" };
        account(&state, "bob")?
            .account_db()?
            .decide_contact_request(&a_root, "inbound", &old_id, decision, past)?;
        account(&state, "alice")?
            .account_db()?
            .decide_contact_request(&b_root, "outbound", &old_id, "declined", past)?;
        if action == "contact.decline" {
            account(&state, "bob")?.account_db()?.fence_contact_request(
                &a_root,
                "declined",
                past + 24 * 3600,
            )?;
        }
        let _ = flush(&mut state, "bob").await?;
        let _ = frames(&directory)?;
        contact(&mut state, "alice", "contact.add", json!({"principal_id":"bob"})).await?;
        reestablish_rotated_request(&mut state, &directory).await?;
        let entries = frames(&directory)?;
        assert_eq!(entries.len(), 1);
        let _ = deliver(&mut state, "bob", &original).await;
        assert_eq!(
            contact(&mut state, "bob", "contact.requests.list", json!({})).await?["requests"],
            json!([]),
            "old wire replay cannot reopen consent"
        );
        if action == "contact.block" {
            assert!(deliver(&mut state, "bob", &entries[0]).await.is_err());
            assert_eq!(
                contact(&mut state, "bob", "contact.requests.list", json!({})).await?["requests"],
                json!([])
            );
        } else {
            deliver(&mut state, "bob", &entries[0]).await?;
            let next = contact(&mut state, "bob", "contact.requests.list", json!({})).await?;
            assert_ne!(next["requests"][0]["request_id"], old_id);
            contact(
                &mut state,
                "bob",
                "contact.accept",
                json!({"request_id":next["requests"][0]["request_id"]}),
            )
            .await?;
            message(&mut state, "fresh-consent-message").await?;
            for entry in frames(&directory)? {
                if entry.envelope.source_principal_id == "alice" {
                    deliver(&mut state, "bob", &entry).await?;
                }
            }
            assert_eq!(account(&state, "bob")?.direct_messages(&direct_thread(&state)?)?.len(), 1);
        }
    }
    Ok(())
}

#[tokio::test]
async fn contact02_authenticated_own_contact_acceptance_releases_a_siblings_pending_messages()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_authenticated_own_contact_acceptance_releases_a_siblings_pending_messages_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_authenticated_own_contact_acceptance_releases_a_siblings_pending_messages_body()
-> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 191)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 201)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = state(&mut alice, &mut bob, &directory)?;
    pending(&mut state, &directory).await?;
    message(&mut state, "sibling-consent").await?;
    for entry in frames(&directory)? {
        deliver(&mut state, "bob", &entry).await?;
    }
    let list = contact(&mut state, "bob", "contact.requests.list", json!({})).await?;
    let client = account(&state, "bob")?;
    let root = list["requests"][0]["root_commitment"].as_str().ok_or_else(|| invalid("root"))?;
    let id = list["requests"][0]["link_id"].as_str().ok_or_else(|| invalid("link"))?;
    let mut link = client.account_db()?.friend_link(id)?;
    link.state = "accepted".into();
    let manifest: SdkDeviceManifestResponse = client
        .account_db()?
        .load_actor_state(&format!("identity/manifest-root/{root}"))?
        .ok_or_else(|| invalid("manifest"))?;
    // The owned-root transport authenticates this executor's caller; this case
    // exercises the generated same-root consent projection and held-message release.
    client.receive_generated_own_contact(&ramflux_protocol::message::OwnContactSync {
        manifest: Some(ramflux_protocol::message::NativeDeviceManifest::try_from(&manifest)?),
        link: Some(ramflux_protocol::message::FriendLinkRecord {
            link_id: link.link_id,
            requester_id: link.requester_id,
            target_id: link.target_id,
            state: link.state,
            remove_scope: link.remove_scope,
            blocked: link.blocked,
            capability_revoked_at: link.capability_revoked_at,
        }),
        ..Default::default()
    })?;
    assert_eq!(client.direct_messages(&direct_thread(&state)?)?.len(), 1);
    assert_eq!(client.account_db()?.held_contact_messages(root)?.len(), 0);
    assert_eq!(
        contact(&mut state, "bob", "contact.requests.list", json!({})).await?["requests"],
        json!([])
    );
    Ok(())
}

#[tokio::test]
async fn contact02_desktop_contract_exposes_outgoing_states_and_idempotent_decision_codes()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_desktop_contract_exposes_outgoing_states_and_idempotent_decision_codes_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_desktop_contract_exposes_outgoing_states_and_idempotent_decision_codes_body()
-> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 211)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 221)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = state(&mut alice, &mut bob, &directory)?;
    pending(&mut state, &directory).await?;
    let outgoing = contact(&mut state, "alice", "contact.requests.list", json!({})).await?;
    let row = &outgoing["requests"][0];
    assert_eq!(row["direction"], "outbound");
    assert_eq!(row["state"], "pending");
    assert_eq!(row["message_count"], 0);
    let id = row["request_id"].clone();
    let contacts = contact(&mut state, "alice", "contact.list", json!({})).await?;
    assert_eq!(contacts["contacts"][0]["request_id"], id, "{contacts}");
    assert!(
        account(&state, "bob")?.account_db()?.client_record("identity", "alice")?.is_some(),
        "pending peers have directory metadata"
    );
    let response = contact(&mut state, "bob", "contact.decline", json!({"request_id":id})).await?;
    assert_eq!(response["principal_id"], "alice");
    assert_eq!(response["direction"], "inbound");
    assert_eq!(
        contact(&mut state, "bob", "contact.decline", json!({"request_id":id})).await?,
        response
    );
    let error = contact(&mut state, "bob", "contact.accept", json!({"request_id":id}))
        .await
        .err()
        .ok_or_else(|| invalid("expected closed request"))?;
    assert!(matches!(error, SdkError::ContactInput(crate::ContactReason::RequestClosed)));
    let error = contact(&mut state, "bob", "contact.accept", json!({"request_id":"gone"}))
        .await
        .err()
        .ok_or_else(|| invalid("expected missing request"))?;
    assert!(matches!(error, SdkError::ContactInput(crate::ContactReason::RequestNotFound)));
    flush(&mut state, "bob").await?;
    for entry in frames(&directory)? {
        deliver(&mut state, "alice", &entry).await?;
    }
    let outgoing = contact(&mut state, "alice", "contact.requests.list", json!({})).await?;
    assert_eq!(outgoing["requests"][0]["state"], "declined");
    Ok(())
}

#[tokio::test]
async fn contact02_note_character_limit_and_persistent_outbound_rate_refusal()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_note_character_limit_and_persistent_outbound_rate_refusal_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_note_character_limit_and_persistent_outbound_rate_refusal_body()
-> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 31)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 41)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = state(&mut alice, &mut bob, &directory)?;
    for note in ["é".repeat(141), "unsafe\nnote".into()] {
        let error =
            contact(&mut state, "alice", "contact.add", json!({"principal_id":"bob","note":note}))
                .await
                .err()
                .ok_or_else(|| invalid("invalid note admitted"))?;
        assert!(matches!(error, SdkError::ContactInput(crate::ContactReason::InvalidRequestNote)));
    }
    let db = account(&state, "alice")?.account_db()?;
    for _ in 0..4096 {
        assert!(db.charge_contact_request("outbound-account", 4096, 3600, now_unix_timestamp())?);
    }
    let error = contact(
        &mut state,
        "alice",
        "contact.add",
        json!({"principal_id":"bob","note":"é".repeat(140)}),
    )
    .await
    .err()
    .ok_or_else(|| invalid("rate limit bypassed"))?;
    assert!(matches!(error, SdkError::ContactInput(crate::ContactReason::LookupRateLimited)));
    assert_eq!(
        contact(&mut state, "alice", "contact.requests.list", json!({})).await?["requests"],
        json!([])
    );
    assert!(!account(&state, "alice")?.friend_link_peer_is_accepted("bob")?);
    Ok(())
}

#[tokio::test]
async fn contact02_expired_request_can_recover_a_lost_acceptance_without_reopening_consent()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_expired_request_can_recover_a_lost_acceptance_without_reopening_consent_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_expired_request_can_recover_a_lost_acceptance_without_reopening_consent_body()
-> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 231)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 241)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = state(&mut alice, &mut bob, &directory)?;
    pending(&mut state, &directory).await?;
    let incoming = contact(&mut state, "bob", "contact.requests.list", json!({})).await?;
    let id =
        incoming["requests"][0]["request_id"].as_str().ok_or_else(|| invalid("id"))?.to_owned();
    contact(&mut state, "bob", "contact.accept", json!({"request_id":id})).await?;
    flush(&mut state, "bob").await?;
    let _ = frames(&directory)?; // Lost acceptance: the source request eventually expires.
    let root = account(&state, "bob")?.owned_device_identity()?.root_commitment().to_owned();
    account(&state, "alice")?.account_db()?.decide_contact_request(
        &root,
        "outbound",
        &id,
        "expired",
        now_unix_timestamp(),
    )?;
    contact(&mut state, "alice", "contact.add", json!({"principal_id":"bob"})).await?;
    reestablish_rotated_request(&mut state, &directory).await?;
    for entry in frames(&directory)? {
        deliver(&mut state, "bob", &entry).await?;
    }
    assert_eq!(
        contact(&mut state, "bob", "contact.requests.list", json!({})).await?["requests"],
        json!([])
    );
    flush(&mut state, "bob").await?;
    for entry in frames(&directory)? {
        deliver(&mut state, "alice", &entry).await?;
    }
    let outgoing = contact(&mut state, "alice", "contact.requests.list", json!({})).await?;
    assert_eq!(outgoing["requests"][0]["state"], "accepted");
    assert_ne!(outgoing["requests"][0]["request_id"], id);
    Ok(())
}

#[path = "contact_request_r2_tests.rs"]
mod r2;

#[path = "contact_request_r3_tests.rs"]
mod r3;

#[path = "contact_request_r4_tests.rs"]
mod r4;

#[tokio::test]
async fn contact02_accepting_a_received_lookup_request_keeps_stable_lookup_provenance()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        contact02_accepting_a_received_lookup_request_keeps_stable_lookup_provenance_body(),
    )
    .await
    .map_err(|_| invalid("test: native contact component exceeded its watchdog"))?
}
async fn contact02_accepting_a_received_lookup_request_keeps_stable_lookup_provenance_body()
-> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 71)).await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 81)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = state(&mut alice, &mut bob, &directory)?;
    // The request reaches the cold receiver before it accepts by principal name.
    let entry = pending(&mut state, &directory).await?;
    let source = |state: &LocalBusDaemonState, who: &str, peer: &str| -> Result<Value, SdkError> {
        let db = account(state, who)?.account_db()?;
        let row = db.client_record("identity", peer)?.ok_or_else(|| invalid("identity"))?;
        Ok(row["root_source"].clone())
    };
    assert_eq!(source(&state, "bob", "alice")?, "lookup", "a requester root is never a card");
    // Retry delivery and republish the peer manifest after contact.add decorated the row.
    deliver(&mut state, "bob", &entry).await?;
    let manifest = directory
        .records
        .lock()
        .map_err(|_| invalid("directory"))?
        .iter()
        .find(|record| record.principal_id == "bob")
        .cloned()
        .ok_or_else(|| invalid("bob manifest"))?;
    account(&state, "alice")?.persist_root_verified_directory(&manifest)?;
    assert_eq!(source(&state, "alice", "bob")?, "lookup");
    let accepted =
        contact(&mut state, "bob", "contact.accept", json!({"principal_id":"alice"})).await?;
    assert_eq!(accepted["direction"], "inbound");
    assert_eq!(accepted["contact"]["root_source"], "lookup");
    assert_eq!(account(&state, "alice")?.contact_entry("bob")?["root_source"], "lookup");
    Ok(())
}

#[path = "eight_device_ack_and_seal_tests.rs"]
mod eight_device_ack_and_seal;
#[path = "eight_device_backfill_receive_yield_tests.rs"]
mod eight_device_backfill_receive_yield;
#[path = "contact_followup_tests.rs"]
mod followups;
#[path = "inline_grant_resolve_tests.rs"]
mod inline_grant_resolve;
#[path = "multidevice_lifecycle_tests.rs"]
mod multidevice_lifecycle;
#[path = "rfcore225_multidevice_closeout_tests.rs"]
mod rfcore225_multidevice_closeout;
#[path = "contact_request_safety_tests.rs"]
mod safety;

fn direct_thread(state: &LocalBusDaemonState) -> Result<String, SdkError> {
    ramflux_protocol::message::dm_scope::derive(
        account(state, "alice")?.owned_device_identity()?.root_commitment(),
        account(state, "bob")?.owned_device_identity()?.root_commitment(),
    )
    .map_err(|error| invalid(&error.to_string()))
}
