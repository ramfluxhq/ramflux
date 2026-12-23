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
