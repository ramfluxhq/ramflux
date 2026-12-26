// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account requests and the actor share the injected clock used for queue deadlines.

use super::*;
use serde_json::json;
use std::sync::atomic::AtomicBool;

#[tokio::test]
async fn actor_local_fixture_uses_the_production_loop_and_independent_readers()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = super::super::runtime_tests::root("admission-fixture");
            let loaded_root = root.clone();
            let index = AccountIndex::open(&root)?;
            let (events, mut batches) = mpsc::channel::<EventBatch>(64);
            let router = tokio::task::spawn_local(async move {
                while let Some(batch) = batches.recv().await {
                    let _ = batch.accepted.send(());
                }
            });
            let actor = AccountActor::start_local(
                "alice".into(),
                LocalBusConfig::new(root.join("bus.sock"), &root),
                crate::node::NodeStore::default(),
                index,
                events,
                ActorOptions {
                    initial: Some(Box::new(move |_| {
                        super::super::runtime_tests::account(
                            &loaded_root,
                            "alice",
                            None,
                            Arc::new(AtomicBool::new(false)),
                        )
                    })),
                    timeouts: super::super::runtime_limits::RuntimeTimeouts::default(),
                },
            )
            .await?;
            let (outbound, _receive) = mpsc::channel(8);
            let (entered, entered_at) = oneshot::channel();
            let (release, released) = oneshot::channel();
            let held_actor = actor.clone();
            let held_outbound = outbound.clone();
            let held = tokio::task::spawn_local(async move {
                held_actor
                    .request(AccountCommand {
                        admission: None,
                        private: Some(PrivateCommand::HoldLocalMutation {
                            entered,
                            release: released,
                        }),
                        request: LocalBusFrame::request(
                            "held-local",
                            Some("alice".into()),
                            "account",
                            "bot.trust.add",
                            json!({}),
                        ),
                        connection_id: 1,
                        topics: BTreeSet::new(),
                        attended: false,
                        nodes: None,
                        outbound: held_outbound.into(),
                        reply: None,
                    })
                    .await
            });
            entered_at.await?;
            let started = std::time::Instant::now();
            let response = actor
                .request(AccountCommand {
                    admission: None,
                    private: None,
                    request: LocalBusFrame::request(
                        "status",
                        Some("alice".into()),
                        "account",
                        "account.status",
                        json!({}),
                    ),
                    connection_id: 1,
                    topics: BTreeSet::new(),
                    attended: false,
                    nodes: None,
                    outbound: outbound.into(),
                    reply: None,
                })
                .await?;
            assert!(started.elapsed() < Duration::from_secs(1));
            release.send(()).map_err(|()| "local mutation barrier closed")?;
            assert!(held.await?.is_err(), "the private barrier has no product reply");
            assert_eq!(response.body["local_account_id"], "alice");
            assert_eq!(response.body["state"], "unlocked");
            actor.stop().await?;
            drop(actor);
            router.await?;
            std::fs::remove_dir_all(root)?;
            Ok(())
        })
        .await
}

async fn assert_retained_ready_command_backpressure(
    timeouts: &super::super::runtime_limits::RuntimeTimeouts,
) -> Result<(), Box<dyn std::error::Error>> {
    let (outbound, _events_rx) = mpsc::channel(4);
    let (tx, mut rx) = mpsc::channel(4);
    let permit = tx.clone().reserve_owned().await?;
    let admission = Arc::new(crate::bus::command_admission::CommandAdmission::new(
        tokio::time::Instant::now(),
        timeouts,
    ));
    crate::bus::account_runtime::ready_commands::retain(
        permit,
        AccountCommand {
            admission: Some(Arc::clone(&admission)),
            private: None,
            request: LocalBusFrame::request(
                "retained-1",
                Some("alice".into()),
                "account",
                "conversation.mute",
                json!({}),
            ),
            connection_id: 1,
            topics: BTreeSet::new(),
            attended: false,
            nodes: None,
            outbound: outbound.clone().into(),
            reply: None,
        },
    );
    assert!(
        !admission.is_claimed(),
        "retaining into ready_commands must keep the command QUEUED so 5 s residence applies"
    );
    let retained_cmd = rx.recv().await.ok_or("missing retained command")?;
    let (_reply_tx, reply_rx) = oneshot::channel();
    tokio::time::advance(timeouts.network_wait).await;
    let expired =
        retained_cmd.admission.as_ref().ok_or("missing admission")?.response(reply_rx).await;
    assert!(
        matches!(expired, Err(SdkError::AccountCommandBackpressure)),
        "unserviced command in ready_commands must fail with AccountCommandBackpressure at 5 s"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn retained_ready_commands_stay_unclaimed_and_media_page_hints_deduplicate_per_group()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let root = super::super::runtime_tests::root("admission-retain-dedup");
            let loaded_root = root.clone();
            let index = AccountIndex::open(&root)?;
            let (events, mut batches) = mpsc::channel::<EventBatch>(64);
            let router = tokio::task::spawn_local(async move {
                while let Some(batch) = batches.recv().await {
                    let _ = batch.accepted.send(());
                }
            });
            let timeouts = super::super::runtime_limits::RuntimeTimeouts::default();
            let actor = AccountActor::start_local(
                "alice".into(),
                LocalBusConfig::new(root.join("bus.sock"), &root),
                crate::node::NodeStore::default(),
                index,
                events,
                ActorOptions {
                    initial: Some(Box::new(move |_| {
                        super::super::runtime_tests::account(
                            &loaded_root,
                            "alice",
                            None,
                            Arc::new(AtomicBool::new(false)),
                        )
                    })),
                    timeouts: timeouts.clone(),
                },
            )
            .await?;

            let (outbound, _events_rx) = mpsc::channel(4);
            assert_retained_ready_command_backpressure(&timeouts).await?;

            let (entered, entered_at) = oneshot::channel();
            let (release, released) = oneshot::channel();
            let held_actor = actor.clone();
            let held = tokio::task::spawn_local(async move {
                held_actor
                    .request(AccountCommand {
                        admission: None,
                        private: Some(PrivateCommand::HoldLocalMutation {
                            entered,
                            release: released,
                        }),
                        request: LocalBusFrame::request(
                            "held-hint",
                            Some("alice".into()),
                            "account",
                            "bot.trust.add",
                            json!({}),
                        ),
                        connection_id: 1,
                        topics: BTreeSet::new(),
                        attended: false,
                        nodes: None,
                        outbound: outbound.into(),
                        reply: None,
                    })
                    .await
            });
            entered_at.await?;
            let cap_before = actor.sender.capacity();
            for seq in 0..20_u64 {
                actor.enqueue_media_page_hint(json!({"group_id": "group-a", "after_log_seq": seq}));
            }
            assert_eq!(
                cap_before.saturating_sub(actor.sender.capacity()),
                1,
                "20 repeated group.history media hints for group-a must consume only 1 queue slot"
            );
            actor.enqueue_media_page_hint(json!({"group_id": "group-b", "after_log_seq": 1}));
            assert_eq!(cap_before.saturating_sub(actor.sender.capacity()), 2);

            release.send(()).map_err(|()| "release closed")?;
            let _ = held.await?;
            actor.stop().await?;
            drop(actor);
            router.await?;
            std::fs::remove_dir_all(root)?;
            Ok(())
        })
        .await
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn burst_group_mark_read_and_message_receipt_read_complete_under_five_seconds_with_single_wire_submit()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::client::native_test_support::{Fixture as NativeFixture, bus as native_bus};

    crate::client::native_test_support::watchdog::within(
        tokio::task::LocalSet::new().run_until(async {
            let mut alice = NativeFixture::new("burst-read-alice").await?;
            let mut bob = NativeFixture::new("burst-read-bob").await?;
            let now = crate::custody::network_now()?;
            let alice_id = alice.client.account_db()?.local_account_id.clone();
            let bob_id = bob.client.account_db()?.local_account_id.clone();
            crate::custody::tests::mark_live(&alice.root.0, &alice_id, now)?;
            crate::custody::tests::mark_live(&bob.root.0, &bob_id, now)?;
            alice.client.initialize_born_v3_branch("primary", alice.vault.clone()).await?;
            bob.client.initialize_born_v3_branch("primary", bob.vault.clone()).await?;
            alice.client.persist_observed_identity_directory_now(&bob.manifest)?;
            bob.client.persist_observed_identity_directory_now(&alice.manifest)?;
            alice.client.establish_friend_link(
                "burst-read-link",
                &alice.manifest.principal_commitment,
                &bob.manifest.principal_commitment,
            )?;
            bob.client.establish_friend_link(
                "burst-read-link",
                &alice.manifest.principal_commitment,
                &bob.manifest.principal_commitment,
            )?;
            crate::client::native_test_support::mls::ensure_dm(&alice.client, &bob.client, 0)?;

            let (dir_addr, _directory) =
                crate::bus::dispatch::surface_transport::fixture::directory(
                    &alice.root.0,
                    BTreeMap::from([
                        (
                            alice.manifest.principal_commitment.clone(),
                            serde_json::to_value(&alice.manifest)?,
                        ),
                        (
                            bob.manifest.principal_commitment.clone(),
                            serde_json::to_value(&bob.manifest)?,
                        ),
                    ]),
                )
                .await?;
            for cfg in [&mut alice.config, &mut bob.config] {
                cfg.transport_kind = crate::GatewaySessionTransportKind::TcpTls;
                cfg.gateway_addr = dir_addr;
                cfg.tcp_gateway_addr = Some(dir_addr);
                cfg.server_name = "test-gateway".into();
                cfg.ca_cert = alice.root.0.join("ca.pem");
            }

            let dm_conv = ramflux_protocol::message::dm_scope::derive(
                &alice.manifest.principal_commitment,
                &bob.manifest.principal_commitment,
            )?;
            let bob_bundle = bob
                .client
                .load_x3dh_private_state(&bob.client.owned_device_identity()?)?
                .bundle;
            let (alice_rec, _) = crate::bus::test_gateway::Recorder::new(Some((
                bob.manifest.principal_commitment.clone(),
                bob_bundle,
            )));
            let alice_engine = crate::GatewaySessionEngine::with_test_transport(
                alice.config.clone(),
                Box::new(alice_rec),
            );
            let mut alice_account = crate::bus::state::LocalBusAccountState::new(
                alice.client,
                alice_engine,
                alice.manifest.principal_commitment.clone(),
            );

            let alice_sender_id =
                alice_account.client.owned_device_identity()?.device_id().to_owned();
            let mut sent_ids = Vec::with_capacity(2);
            for (mid, text) in [("m-burst-1", "hello 1"), ("m-burst-2", "hello 2")] {
                let req: crate::LocalBusMessageSubmitRequest = serde_json::from_value(json!({
                    "conversation_id": dm_conv,
                    "message_id": mid,
                    "envelope_id": format!("e-{mid}"),
                    "source_principal_id": alice.manifest.principal_id,
                    "sender_id": alice_sender_id,
                    "recipient_principal_commitment": bob.manifest.principal_commitment,
                    "recipient_device_id": bob.config.device_id,
                    "target_delivery_id": bob.config.target_delivery_id,
                    "encrypted_body_base64": "",
                    "plaintext_body_base64": ramflux_protocol::encode_base64url(text.as_bytes()),
                    "created_at": crate::time::now_unix_timestamp(),
                    "ttl": 60,
                }))?;
                let sent = crate::bus::dispatch::message::submit_conversation_message(
                    &mut alice_account,
                    req,
                )
                .await?;
                let real_id = sent.response_body["message_id"]
                    .as_str()
                    .ok_or("missing generated message_id")?
                    .to_owned();
                let entry: crate::GatewayInboxEntry =
                    serde_json::from_value(sent.response_body)?;
                assert!(native_bus::receive_copy(&mut bob.client, &bob.config, &entry).await?);
                sent_ids.push(real_id);
            }
            let m1_id = sent_ids[0].clone();
            let m2_id = sent_ids[1].clone();

            let group_id_b64 =
                crate::mls::group::seed_test_group_for_mark_read(&bob.client, [93_u8; 32], 48)?;
            let alice_bundle = alice_account
                .client
                .load_x3dh_private_state(&alice_account.client.owned_device_identity()?)?
                .bundle;
            let (bob_rec, sealed_on_bob) = crate::bus::test_gateway::Recorder::new(Some((
                alice.manifest.principal_commitment.clone(),
                alice_bundle,
            )));
            let reader_device = bob.client.owned_device_identity()?.device_id().to_owned();
            let bob_root = bob.root.0.clone();
            let bob_vault = bob.vault.clone();
            let bob_config = bob.config.clone();
            let bob_manifest = bob.manifest.clone();
            let alice_manifest = alice.manifest.clone();
            let bob_anchor = bob.manifest.principal_commitment.clone();
            drop(bob.client);
            let index = AccountIndex::open(&bob_root)?;
            let (events_tx, mut events_rx) = mpsc::channel::<EventBatch>(128);
            let router = tokio::task::spawn_local(async move {
                while let Some(batch) = events_rx.recv().await {
                    let _ = batch.accepted.send(());
                }
            });
            let timeouts = super::super::runtime_limits::RuntimeTimeouts::default();
            let mut rec_slot = Some(bob_rec);
            let actor = AccountActor::start_local(
                bob_id.clone(),
                LocalBusConfig::new(bob_root.join("actor.sock"), &bob_root),
                crate::node::NodeStore::default(),
                index,
                events_tx,
                ActorOptions {
                    initial: Some(Box::new(move |idx| {
                        let rec = rec_slot
                            .take()
                            .ok_or_else(|| SdkError::LocalBus("missing recorder".into()))?;
                        let mut client = RamfluxClient::new();
                        let loaded_root = idx.root().to_path_buf();
                        client.account_index = Some(idx);
                        client.open_account_index(&loaded_root)?;
                        client.bind_device_unlock(
                            &loaded_root,
                            bob_vault.as_ref(),
                            &bob_id,
                            crate::client::device_unlock::DeviceSecret::Load,
                        )?;
                        client.unlock_account(&bob_id, b"native fixture data passphrase")?;
                        client.initialize_born_v3_branch_for_fixture(
                            "primary",
                            bob_vault.as_ref(),
                        )?;
                        client.born_v3_vault = Some(bob_vault);
                        client.persist_observed_identity_directory_now(&alice_manifest)?;
                        client.persist_observed_identity_directory_now(&bob_manifest)?;
                        let bob_engine = crate::GatewaySessionEngine::with_test_transport(
                            bob_config,
                            Box::new(rec),
                        );
                        Ok(crate::bus::state::LocalBusAccountState::new(
                            client,
                            bob_engine,
                            bob_anchor,
                        ))
                    })),
                    timeouts,
                },
            )
            .await?;

            let conn = actor.connection_for_test().ok_or("missing bob connection")?;
            conn.require_live(std::time::Duration::from_secs(5)).await?;
            sealed_on_bob.lock().map_err(|_| "sealed lock")?.clear();

            let bob_account_id = actor.account_id().to_owned();
            // Concurrent 37-command burst: 25 group.mark_read + 12 message.receipt.read(m-burst-1).
            let (outbound_tx, _outbound_rx) = mpsc::channel(64);
            let mut tasks = Vec::with_capacity(37);
            for idx in 1..=25_u64 {
                let actor_clone = actor.clone();
                let acct = bob_account_id.clone();
                let gid = group_id_b64.clone();
                let out = outbound_tx.clone();
                let seq = idx.saturating_mul(2).min(48);
                tasks.push(tokio::task::spawn_local(async move {
                    actor_clone
                        .request(AccountCommand {
                            admission: None,
                            private: None,
                            request: LocalBusFrame::request(
                                format!("g-read-{idx}"),
                                Some(acct),
                                "group",
                                "group.mark_read",
                                json!({ "group_id": gid, "log_seq": seq }),
                            ),
                            connection_id: 1,
                            topics: BTreeSet::new(),
                            attended: true,
                            nodes: None,
                            outbound: out.into(),
                            reply: None,
                        })
                        .await
                }));
            }
            for idx in 1..=12_u64 {
                let actor_clone = actor.clone();
                let acct = bob_account_id.clone();
                let conversation_id = dm_conv.clone();
                let rdr = reader_device.clone();
                let target_mid = m1_id.clone();
                let out = outbound_tx.clone();
                tasks.push(tokio::task::spawn_local(async move {
                    actor_clone
                        .request(AccountCommand {
                            admission: None,
                            private: None,
                            request: LocalBusFrame::request(
                                format!("dm-read-{idx}"),
                                Some(acct),
                                "message",
                                "message.receipt.read",
                                json!({
                                    "conversation_id": conversation_id,
                                    "message_id": target_mid,
                                    "reader_id": rdr,
                                }),
                            ),
                            connection_id: 1,
                            topics: BTreeSet::new(),
                            attended: true,
                            nodes: None,
                            outbound: out.into(),
                            reply: None,
                        })
                        .await
                }));
            }

            let mut last_group_body = serde_json::Value::Null;
            let mut receipt_entries = Vec::new();
            for (idx, handle) in tasks.into_iter().enumerate() {
                let resp = handle.await??;
                if idx < 25 {
                    last_group_body = resp.body;
                } else {
                    assert_eq!(resp.body["scope"], "network_e2ee");
                    assert_eq!(resp.body["read_through_message_id"], m1_id);
                    receipt_entries.push(resp.body["entry"].clone());
                }
            }
            assert_eq!(last_group_body["read_log_seq"], 48);
            assert_eq!(last_group_body["unread"], 0);
            assert_eq!(last_group_body["unread_mentions"], 0);
            assert_eq!(receipt_entries.len(), 12);
            for entry in &receipt_entries[1..] {
                assert_eq!(
                    entry, &receipt_entries[0],
                    "repeated message.receipt.read burst calls on m1_id must reuse identical receipt entry"
                );
            }
            assert_eq!(
                sealed_on_bob.lock().map_err(|_| "sealed lock")?.len(),
                1,
                "12 repeated message.receipt.read calls on m1_id must issue exactly 1 gateway wire submit"
            );

            // Negative sensitivity control: distinct message_id (m2_id) must issue a 2nd wire submit.
            let m2_resp = actor
                .request(AccountCommand {
                    admission: None,
                    private: None,
                    request: LocalBusFrame::request(
                        "dm-read-m2",
                        Some(bob_account_id),
                        "message",
                        "message.receipt.read",
                        json!({
                            "conversation_id": dm_conv,
                            "message_id": m2_id,
                            "reader_id": reader_device,
                        }),
                    ),
                    connection_id: 1,
                    topics: BTreeSet::new(),
                    attended: true,
                    nodes: None,
                    outbound: outbound_tx.into(),
                    reply: None,
                })
                .await?;
            assert_eq!(m2_resp.body["scope"], "network_e2ee");
            assert_eq!(m2_resp.body["read_through_message_id"], m2_id);
            assert_eq!(
                sealed_on_bob.lock().map_err(|_| "sealed lock")?.len(),
                2,
                "distinct message m-burst-2 must trigger a second real gateway wire submit"
            );

            actor.stop().await?;
            drop(actor);
            router.await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        }),
    )
    .await
    .map_err(|_| "burst read command test exceeded watchdog")?
}
