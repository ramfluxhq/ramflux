// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Born-v3 `AccountRuntime` (`send_flight.enabled = true`) personal Notepad lifecycle and negative
//! controls over a real `LocalBus` connection.

use super::*;
use crate::client::native_test_support::{Fixture, watchdog};
use serde_json::{Value, json};

fn op_request(id: &str, account: &str, method: &str, op: &str, body: Value) -> LocalBusFrame {
    let mut frame = request(id, account, method, body);
    frame.operation_id = Some(op.to_owned());
    frame
}

fn alice_with_attachment_plane(pair: &native_actor::Pair, plane_dir: &Path) -> AccountInitializer {
    let base = pair.alice.initializer(
        &pair.data_root,
        &pair.bob.manifest,
        native_actor::gateway(None, Arc::new(AtomicBool::new(false)), Arc::default(), None),
    );
    let plane_root = plane_dir.to_path_buf();
    Box::new(move |index| {
        let mut account = base(index)?;
        let branch = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let owner = ramflux_protocol::large_attachment::QualifiedOwner {
            account_anchor: account.client.own_account_anchor()?,
            device_id: branch.device_id.clone(),
            device_epoch: branch.device_epoch,
            signing_public_key: branch.signing_key.verifying_key().to_bytes(),
            home_node_id: "node-a".into(),
        };
        let now = crate::attachment_send::unix_now()?;
        let plane = Arc::new(
            crate::attachment_send::listener::Listener::open_at(&plane_root, owner, now)
                .map_err(|err| failure(&err))?,
        );
        account.client.attachment_plane = Some(plane);
        let pin = ed25519_dalek::SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes();
        let mut pin_hex = String::with_capacity(64);
        for byte in pin {
            use std::fmt::Write as _;
            let _ = write!(&mut pin_hex, "{byte:02x}");
        }
        account.client.account_db()?.persist_client_record(
            crate::attachment_send::CONFIG_DIRECTORY,
            crate::attachment_send::CONFIG_ID,
            &json!({
                "enabled": true,
                "source": "node-a",
                "authority_generation": 4,
                "authority_public_key": pin_hex,
                "home_node_id": "node-a",
            }),
        )?;
        Ok(account)
    })
}

async fn prepare_and_send_notepad_voice_note(
    bus: &LocalBusClient,
    notepad_id: &str,
    tag: &str,
) -> Result<String, SdkError> {
    let op_begin = format!("op-np-rt-att-begin-{tag}");
    let op_send = format!("op-np-rt-send-voice-{tag}");
    let begin = bus
        .request_frame(op_request(
            "np-att-begin",
            "alice",
            "attachment.prepare.begin",
            &op_begin,
            json!({
                "operation_id": op_begin,
                "kind": "dm",
                "peer": notepad_id,
                "file_name": "runtime-memo.ogg",
                "mime": "audio/ogg",
            }),
        ))
        .await?;
    let prepare_id =
        begin["prepare_id"].as_str().ok_or_else(|| failure("missing prepare_id"))?.to_owned();
    let generation = begin["generation"].as_u64().ok_or_else(|| failure("missing generation"))?;
    let audio = vec![0x5a_u8; 1024];
    let digest = blake3::hash(&audio).to_hex().to_string();
    bus.request_frame(request(
        "np-att-chunk",
        "alice",
        "attachment.prepare.chunk",
        json!({
            "prepare_id": prepare_id,
            "generation": generation,
            "offset": 0,
            "data_base64": ramflux_protocol::encode_base64url(&audio),
        }),
    ))
    .await?;
    let finished = bus
        .request_frame(request(
            "np-att-finish",
            "alice",
            "attachment.prepare.finish",
            json!({
                "prepare_id": prepare_id,
                "generation": generation,
                "plaintext_length": audio.len(),
                "plaintext_digest": digest,
                "duration_ms": 2_400,
                "voice_note": true,
                "waveform": [12, 48, 95, 30],
            }),
        ))
        .await?;
    assert_eq!(finished["state"].as_str(), Some("accepted"));
    let sent = bus
        .request_frame(op_request(
            "np-send-voice",
            "alice",
            "conversation.send",
            &op_send,
            json!({
                "conversation_id": notepad_id,
                "text": "",
                "prepares": [{ "prepare_id": prepare_id }],
            }),
        ))
        .await?;
    assert_eq!(sent["delivery_state"].as_str(), Some("submitted"));
    sent["message_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| failure("voice note send missing message_id"))
}

async fn exercise_notepad_mutations(
    bus: &LocalBusClient,
    notepad_id: &str,
    note_id: &str,
    voice_id: &str,
) -> Result<(), SdkError> {
    let edited = bus
        .request_frame(op_request(
            "np-edit",
            "alice",
            "conversation.edit",
            "op-np-rt-edit",
            json!({
                "conversation_id": notepad_id,
                "message_id": note_id,
                "text": "edited born-v3 runtime note",
                "expected_revision": 0,
            }),
        ))
        .await?;
    assert_eq!(edited["delivery_state"].as_str(), Some("submitted"));

    let reacted = bus
        .request_frame(op_request(
            "np-react",
            "alice",
            "conversation.react",
            "op-np-rt-react",
            json!({
                "conversation_id": notepad_id,
                "message_id": note_id,
                "token": "\u{1f44d}",
            }),
        ))
        .await?;
    assert_eq!(reacted["delivery_state"].as_str(), Some("submitted"));

    let replied = bus
        .request_frame(op_request(
            "np-reply",
            "alice",
            "conversation.reply",
            "op-np-rt-reply",
            json!({
                "conversation_id": notepad_id,
                "message_id": note_id,
                "text": "reply inside personal notepad",
            }),
        ))
        .await?;
    assert_eq!(replied["delivery_state"].as_str(), Some("submitted"));
    let reply_id =
        replied["event_id"].as_str().ok_or_else(|| failure("reply event_id missing"))?.to_owned();

    let conv_deleted = bus
        .request_frame(op_request(
            "np-conv-del",
            "alice",
            "conversation.delete",
            "op-np-rt-conv-del",
            json!({
                "conversation_id": notepad_id,
                "message_id": reply_id,
                "scope": "everyone",
            }),
        ))
        .await?;
    assert_eq!(conv_deleted["delivery_state"].as_str(), Some("submitted"));

    let msg_deleted = bus
        .request_frame(op_request(
            "np-msg-del",
            "alice",
            "message.delete",
            "op-np-rt-msg-del",
            json!({
                "conversation_id": notepad_id,
                "message_id": voice_id,
                "delete_scope": "everyone",
                "operation_id": "op-np-rt-msg-del",
            }),
        ))
        .await?;
    assert_eq!(msg_deleted["delete_scope"].as_str(), Some("everyone"));
    Ok(())
}

async fn exercise_notepad_purge_and_resend(
    bus: &LocalBusClient,
    notepad_id: &str,
) -> Result<String, SdkError> {
    let purged = bus
        .request_frame(op_request(
            "np-purge",
            "alice",
            "conversation.purge",
            "op-np-rt-purge",
            json!({ "conversation_id": notepad_id }),
        ))
        .await?;
    assert_eq!(purged["purged"].as_bool(), Some(true));

    let post_purge = bus
        .request_frame(op_request(
            "np-post-purge-send",
            "alice",
            "conversation.send",
            "op-np-rt-after-purge",
            json!({
                "conversation_id": notepad_id,
                "text": "note written immediately after conversation.purge",
            }),
        ))
        .await?;
    assert_eq!(post_purge["delivery_state"].as_str(), Some("submitted"));
    let post_purge_id = post_purge["message_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| failure("post-purge note missing message_id"))?;
    let after_read = bus
        .request_frame(request(
            "np-read-after-purge",
            "alice",
            "message.read",
            json!({ "conversation_id": notepad_id, "read_model": true }),
        ))
        .await?;
    let rows =
        after_read["messages"].as_array().ok_or_else(|| failure("messages array missing"))?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["text"].as_str(), Some("note written immediately after conversation.purge"));
    Ok(post_purge_id)
}

async fn assert_foreign_notepad_negative_controls(
    bus: &LocalBusClient,
    own_notepad_id: &str,
    live_own_note_id: &str,
    bob_anchor: &str,
) -> Result<(), SdkError> {
    let foreign_notepad = ramflux_protocol::message::dm_scope::derive_notepad(bob_anchor)
        .map_err(|err| failure(&format!("derive bob notepad: {err}")))?;
    let send_reply = bus
        .request_frame_response(op_request(
            "neg-send",
            "alice",
            "conversation.send",
            "neg-send",
            json!({ "conversation_id": foreign_notepad, "text": "spoof" }),
        ))
        .await?;
    assert_eq!(send_reply.ok, Some(false), "foreign notepad send must fail closed: {send_reply:?}");
    let send_msg = send_reply.error.as_ref().map_or_default(|err| err.message.as_str());
    assert!(
        send_msg.contains("forged or foreign personal notepad"),
        "foreign notepad send must reject on notepad anchor mismatch, got: {send_reply:?}"
    );

    for (req_id, method, body) in [
        (
            "neg-edit",
            "conversation.edit",
            json!({
                "conversation_id": foreign_notepad,
                "message_id": live_own_note_id,
                "text": "spoof",
                "expected_revision": 0,
            }),
        ),
        (
            "neg-react",
            "conversation.react",
            json!({
                "conversation_id": foreign_notepad,
                "message_id": live_own_note_id,
                "token": "\u{1f44d}",
            }),
        ),
        (
            "neg-reply",
            "conversation.reply",
            json!({
                "conversation_id": foreign_notepad,
                "message_id": live_own_note_id,
                "text": "spoof reply",
            }),
        ),
        (
            "neg-delete",
            "conversation.delete",
            json!({
                "conversation_id": foreign_notepad,
                "message_id": live_own_note_id,
                "scope": "everyone",
            }),
        ),
    ] {
        let reply =
            bus.request_frame_response(op_request(req_id, "alice", method, req_id, body)).await?;
        assert_eq!(
            reply.ok,
            Some(false),
            "foreign notepad {method} against real local note must fail closed: {reply:?}"
        );
        let msg = reply.error.as_ref().map_or_default(|err| err.message.as_str());
        assert!(
            !msg.contains("invalid conversation mutation fields"),
            "negative control {method} must not pass due to schema typo: {reply:?}"
        );
    }

    let intact = bus
        .request_frame(request(
            "np-read-after-neg",
            "alice",
            "message.read",
            json!({ "conversation_id": own_notepad_id, "read_model": true }),
        ))
        .await?;
    let rows =
        intact["messages"].as_array().ok_or_else(|| failure("intact messages array missing"))?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"].as_str(), Some(live_own_note_id));
    assert_eq!(rows[0]["text"].as_str(), Some("note written immediately after conversation.purge"));
    Ok(())
}

async fn assert_direct_send_account_and_dm_roots_controls() -> Result<(), SdkError> {
    // Direct `send_account` (journal = None, send_flight.enabled = true — C-ABI / direct path)
    // must also bypass `conversation_flight` and return `submitted` immediately, while a malformed
    // 1-participant `"direct"` thread still fails closed with `direct_membership_mismatch` in
    // `stale_roots_since`.
    let solo = Box::pin(Fixture::new("notepad-direct-flight"))
        .await
        .map_err(|err| failure(&format!("solo fixture: {err}")))?;
    let solo_notepad = solo.client.own_notepad_conversation_id()?;
    let mut solo_account = solo.into_bus();
    solo_account.send_flight.enabled = true;
    solo_account.send_flight.journal = None;
    let solo_id = solo_account.client.account_db()?.local_account_id.clone();
    let direct_out = Box::pin(super::super::dispatch::conversation_send::send_account(
        &op_request(
            "direct-send-account",
            &solo_id,
            "conversation.send",
            "op-direct-send-account",
            json!({ "conversation_id": solo_notepad, "text": "direct send_account note" }),
        ),
        &mut solo_account,
    ))
    .await?;
    assert_eq!(direct_out.response_body["delivery_state"].as_str(), Some("submitted"));
    assert!(
        solo_account.send_flight.queued.is_empty(),
        "notepad send_account must never queue into 1:1 DM send_flight"
    );

    solo_account.client.account_db()?.persist_client_record(
        "conversation",
        "dm:corrupted-single-participant",
        &json!({
            "kind": "direct",
            "participants": ["notepad-direct-flight"],
        }),
    )?;
    let bad_dm = op_request(
        "bad-dm-roots",
        &solo_id,
        "conversation.send",
        "op-bad-dm-roots",
        json!({ "conversation_id": "dm:corrupted-single-participant", "text": "must fail" }),
    );
    let err = super::super::account_runtime::head_refresh::stale_roots_since(
        &solo_account,
        &bad_dm,
        Some(std::time::Instant::now()),
    )
    .expect_err("1-participant direct conversation must still fail direct_membership_mismatch");
    assert!(
        format!("{err:?}").contains("direct_membership_mismatch"),
        "expected direct_membership_mismatch, got {err:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn born_v3_account_runtime_notepad_full_lifecycle_and_negative_controls()
-> Result<(), SdkError> {
    watchdog::within(Box::pin(LocalSet::new().run_until(Box::pin(async {
        let pair = Box::pin(native_actor::pair())
            .await
            .map_err(|err| failure(&format!("native pair: {err}")))?;
        let plane_dir = tempfile::tempdir().map_err(|err| failure(&format!("tempdir: {err}")))?;
        let alice = alice_with_attachment_plane(&pair, plane_dir.path());
        let root = pair.data_root.clone();
        let supervisor = supervisor(&root, BTreeMap::from([("alice".to_owned(), alice)]))?;
        let (bus, server) = client(Rc::clone(&supervisor), 1).await?;

        let got = bus
            .request_frame(request("np-get", "alice", "conversation.notepad.get", json!({})))
            .await?;
        let notepad_id = got["conversation_id"]
            .as_str()
            .ok_or_else(|| failure("notepad conversation_id missing"))?
            .to_owned();
        assert_eq!(got["is_notepad"].as_bool(), Some(true));

        let sent = bus
            .request_frame(op_request(
                "np-send-text",
                "alice",
                "conversation.send",
                "op-np-rt-send-1",
                json!({
                    "conversation_id": notepad_id,
                    "text": "first born-v3 runtime note",
                }),
            ))
            .await?;
        assert_eq!(sent["delivery_state"].as_str(), Some("submitted"));
        let note_id = sent["message_id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| failure("text send missing message_id"))?
            .to_owned();

        let voice_id = prepare_and_send_notepad_voice_note(&bus, &notepad_id, "online").await?;
        exercise_notepad_mutations(&bus, &notepad_id, &note_id, &voice_id).await?;
        let post_purge_id = exercise_notepad_purge_and_resend(&bus, &notepad_id).await?;
        assert_foreign_notepad_negative_controls(
            &bus,
            &notepad_id,
            &post_purge_id,
            &pair.bob.root_commitment,
        )
        .await?;
        Box::pin(assert_direct_send_account_and_dm_roots_controls()).await?;

        drop(bus);
        let _ = server.await;
        supervisor.shutdown().await?;
        drop(supervisor);
        Ok(())
    }))))
    .await
    .map_err(|_| failure("born-v3 notepad runtime test exceeded watchdog"))?
}

struct OfflineGateway;

impl GatewaySessionFrameSink for OfflineGateway {
    fn send_frame<'a>(&'a mut self, _frame: &'a [u8]) -> GatewaySessionFrameFuture<'a, ()> {
        Box::pin(async {
            Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated airplane-mode offline gateway",
            )))
        })
    }

    fn finish(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}

impl GatewaySessionFrameSource for OfflineGateway {
    fn recv_idle_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(std::future::pending())
    }

    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async {
            Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated airplane-mode offline gateway",
            )))
        })
    }
}

fn alice_offline_without_attachment_plane(pair: &native_actor::Pair) -> AccountInitializer {
    let base = pair.alice.initializer(&pair.data_root, &pair.bob.manifest, OfflineGateway);
    Box::new(move |index| {
        let mut account = base(index)?;
        // No in-process mock plane and gateway refuses connection: 100% offline mobile state.
        account.client.attachment_plane = None;
        let pin = ed25519_dalek::SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes();
        let mut pin_hex = String::with_capacity(64);
        for byte in pin {
            use std::fmt::Write as _;
            let _ = write!(&mut pin_hex, "{byte:02x}");
        }
        account.client.account_db()?.persist_client_record(
            crate::attachment_send::CONFIG_DIRECTORY,
            crate::attachment_send::CONFIG_ID,
            &json!({
                "enabled": true,
                "source": "node-a",
                "authority_generation": 4,
                "authority_public_key": pin_hex,
                "home_node_id": "node-a",
            }),
        )?;
        Ok(account)
    })
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn born_v3_account_runtime_offline_notepad_direct_mutations_and_dm_negative_control()
-> Result<(), SdkError> {
    watchdog::within(Box::pin(LocalSet::new().run_until(Box::pin(async {
        let pair = Box::pin(native_actor::pair())
            .await
            .map_err(|err| failure(&format!("native pair: {err}")))?;
        let dm_cid =
            pair.conversation().map_err(|err| failure(&format!("dm conversation: {err}")))?;
        let alice = alice_offline_without_attachment_plane(&pair);
        let root = pair.data_root.clone();
        let supervisor = supervisor(&root, BTreeMap::from([("alice".to_owned(), alice)]))?;
        let (bus, server) = client(Rc::clone(&supervisor), 1).await?;

        let got = bus
            .request_frame(request("off-np-get", "alice", "conversation.notepad.get", json!({})))
            .await?;
        let notepad_id = got["conversation_id"]
            .as_str()
            .ok_or_else(|| failure("notepad conversation_id missing"))?
            .to_owned();

        // 1. Direct method_table network classification check: Notepad is offline-exempt, DM is not.
        for method in [
            "conversation.send",
            "conversation.edit",
            "conversation.react",
            "conversation.reply",
            "conversation.delete",
        ] {
            assert!(
                !crate::bus::method_table::requires_network(
                    method,
                    &json!({ "conversation_id": notepad_id }),
                    false,
                    Some(false),
                ),
                "{method} targeting notepad:* must NOT require network when offline"
            );
            assert!(
                crate::bus::method_table::requires_network(
                    method,
                    &json!({ "conversation_id": dm_cid }),
                    false,
                    Some(false),
                ),
                "{method} targeting normal direct conversation MUST still require network"
            );
        }
        assert!(
            !crate::bus::method_table::requires_network(
                "message.delete",
                &json!({ "conversation_id": notepad_id, "delete_scope": "everyone" }),
                false,
                Some(false),
            ),
            "message.delete targeting notepad:* must NOT require network when offline"
        );

        // 2. Positive controls: offline Notepad text send, voice-note prepare+send, local import
        //    readback, edit, react, reply, conversation.delete, and message.delete all commit
        //    immediately with zero NetworkingPending!
        let sent = bus
            .request_frame(op_request(
                "off-np-send-text",
                "alice",
                "conversation.send",
                "op-off-np-send-1",
                json!({
                    "conversation_id": notepad_id,
                    "text": "offline airplane-mode memo",
                }),
            ))
            .await?;
        assert_eq!(sent["delivery_state"].as_str(), Some("submitted"));
        let note_id = sent["message_id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| failure("offline text send missing message_id"))?
            .to_owned();

        let voice_id = prepare_and_send_notepad_voice_note(&bus, &notepad_id, "offline").await?;

        // Offline local import readback must succeed via Source::Owned without any live relay!
        let imp = bus
            .request_frame(request(
                "off-np-imp-begin",
                "alice",
                "attachment.import.begin",
                json!({
                    "operation_id": "op-off-np-imp-1",
                    "message_id": voice_id,
                    "index": 0,
                }),
            ))
            .await?;
        let import_id = imp["import_id"]
            .as_str()
            .ok_or_else(|| failure("offline import_id missing"))?
            .to_owned();
        let import_gen = imp["generation"]
            .as_u64()
            .ok_or_else(|| failure("offline import generation missing"))?;
        let mut ready = false;
        for _ in 0..500 {
            let st = bus
                .request_frame(request(
                    "off-np-imp-status",
                    "alice",
                    "attachment.import.status",
                    json!({ "import_id": import_id }),
                ))
                .await?;
            if st["state"].as_str() == Some("ready") {
                ready = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(ready, "offline-sealed Notepad voice note must stream ready via Source::Owned");
        let chunk = bus
            .request_frame(request(
                "off-np-imp-read",
                "alice",
                "attachment.import.read",
                json!({
                    "import_id": import_id,
                    "generation": import_gen,
                    "offset": 0,
                    "max_bytes": 2048,
                }),
            ))
            .await?;
        let raw_read = ramflux_protocol::decode_base64url(
            chunk["bytes"].as_str().ok_or_else(|| failure("bytes missing"))?,
        )
        .map_err(|err| failure(&format!("decode read bytes: {err}")))?;
        assert_eq!(raw_read, vec![0x5a_u8; 1024]);
        let _ = bus
            .request_frame(request(
                "off-np-imp-finish",
                "alice",
                "attachment.import.finish",
                json!({ "import_id": import_id, "generation": import_gen }),
            ))
            .await?;

        exercise_notepad_mutations(&bus, &notepad_id, &note_id, &voice_id).await?;
        let post_purge_id = exercise_notepad_purge_and_resend(&bus, &notepad_id).await?;

        // 3. Negative control A: all 6 foreign notepad:* mutations fail closed offline before storage.
        assert_foreign_notepad_negative_controls(
            &bus,
            &notepad_id,
            &post_purge_id,
            &pair.bob.root_commitment,
        )
        .await?;

        // 4. Negative control B: normal 1:1 direct conversation.send on the SAME offline runtime
        //    does NOT bypass requires_network (held behind network readiness until deadline_ms
        //    expires, never returning delivery_state == "submitted" or writing local DM timeline).
        let short_deadline = crate::push_keyset::unix_millis_now().unwrap_or(1).saturating_add(40);
        let mut dm_req = op_request(
            "off-neg-dm-send",
            "alice",
            "conversation.send",
            "op-off-neg-dm-send",
            json!({
                "conversation_id": dm_cid,
                "text": "must wait for network when offline",
            }),
        );
        dm_req.deadline_ms = Some(short_deadline);
        match bus.request_frame_response(dm_req).await {
            Err(SdkError::LocalBus(msg)) => {
                assert!(
                    msg.contains("deadline"),
                    "offline 1:1 DM must block until request deadline: {msg}"
                );
            }
            Ok(dm_frame) => {
                assert_eq!(
                    dm_frame.ok,
                    Some(false),
                    "offline 1:1 DM must refuse under network readiness gate: {dm_frame:?}"
                );
                assert_ne!(
                    dm_frame.body.get("delivery_state").and_then(Value::as_str),
                    Some("submitted"),
                    "offline 1:1 DM must never bypass network gate as submitted: {dm_frame:?}"
                );
            }
            Err(other) => return Err(other),
        }
        let dm_after = bus
            .request_frame(request(
                "off-neg-dm-read",
                "alice",
                "message.read",
                json!({ "conversation_id": dm_cid, "read_model": true }),
            ))
            .await?;
        let dm_rows =
            dm_after["messages"].as_array().ok_or_else(|| failure("dm messages array missing"))?;
        assert!(
            dm_rows.is_empty(),
            "offline 1:1 DM blocked by requires_network must not commit local timeline rows: {dm_rows:?}"
        );

        drop(bus);
        let _ = server.await;
        supervisor.shutdown().await?;
        drop(supervisor);
        Ok(())
    }))))
    .await
    .map_err(|_| failure("offline born-v3 notepad runtime test exceeded watchdog"))?
}
