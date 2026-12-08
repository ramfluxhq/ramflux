// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Delivery is a receiving-daemon responsibility; no recipient socket is opened in these tests.
use super::*;
use crate::bus::runtime_tests;
use fixture::{Shared, Spec, TestResult};
use std::sync::{Arc, Mutex};
use tokio::task::LocalSet;
mod bindings;
mod erasure;
mod erasure_audit;
mod erasure_matrix;
mod fixture;
mod followups;
mod limits;
mod logging;
#[tokio::test(flavor = "current_thread")]
async fn peer_dm_is_delivered_without_a_recipient_ui_and_restart_does_not_send_another_receipt()
-> TestResult {
    LocalSet::new()
        .run_until(Box::pin(async {
            let root = runtime_tests::root("receipt-two-daemons");
            let a = Spec::new(&root, "alice", 51);
            let b = Spec::new(&root, "bob", 61);
            let mail: Shared = Arc::new(Mutex::default());
            fixture::seed_pair(&a, &b)?;
            let existing = b.client(None)?;
            existing.send_direct_message(
                "other-thread",
                "dm-wire-for-bob",
                &b.device,
                b"unrelated own message",
            )?;
            drop(existing);
            let mut source = a.account(None, mail.clone())?;
            let mut gateway = source.session_client().await?;
            a.send_text(
                &source.client,
                &mut gateway,
                {
                    let mut message = a.message(&b, "dm-one");
                    message.envelope_id = "dm-wire-for-bob".into();
                    message
                },
                b"hello",
            )
            .await?;
            source.install_test_session(gateway);
            drop(source);
            let sender = a.daemon(mail.clone())?;
            let recipient = b.daemon(mail.clone())?;
            let (bus, server) = fixture::socket(&a, Rc::clone(&sender)).await?;
            let result =
                fixture::delivered(&bus, "alice", &a.event("dm-one")?, &a.conversation(&b)?, 1)
                    .await?;
            assert_eq!(result["messages"][0]["receipts"][0]["device_id"], b.device);
            recipient.shutdown().await?;
            drop(recipient);
            let resumed = b.daemon(mail.clone())?;
            tokio::time::sleep(Duration::from_millis(700)).await;
            let envelopes = mail.lock().map_err(|_| "mailbox")?.submissions.clone();
            assert_eq!(envelopes.iter().filter(|e| e.source_device_id == b.device).count(), 1);
            assert!(
                envelopes
                    .iter()
                    .filter(|e| e.source_device_id == b.device)
                    .all(|e| e.target_delivery_id
                        == a.identity().expect("test: receipt target").storage_key())
            );
            resumed.shutdown().await?;
            sender.shutdown().await?;
            drop(bus);
            server.abort();
            let _ = server.await;
            drop(sender);
            drop(resumed);
            let observer = b.client(None)?;
            let received = observer.direct_messages(&a.conversation(&b)?)?;
            assert_eq!(received.len(), 1);
            assert_ne!(received[0].message_id, "dm-wire-for-bob");
            let origin = observer
                .message_origin(&a.conversation(&b)?, &received[0].message_id)?
                .ok_or("origin")?;
            assert_eq!(
                observer
                    .direct_message_by_id("dm-wire-for-bob")?
                    .ok_or("original own row")?
                    .encrypted_body,
                b"unrelated own message"
            );
            assert_eq!(origin["sender_device_id"], a.device);
            let sender_root = a.client(None)?.surface_local_root_commitment()?;
            assert_eq!(origin["sender_root_commitment"], sender_root);
            assert_eq!(origin["sender_device_display"], format!("{}@{sender_root}", a.device));
            drop(observer);
            std::fs::remove_dir_all(root)?;
            Ok(())
        }))
        .await
}

#[tokio::test(flavor = "current_thread")]
async fn group_delivery_receipts_go_only_to_the_sender_device_without_recipient_uis() -> TestResult
{
    LocalSet::new()
        .run_until(Box::pin(async {
            let root = runtime_tests::root("receipt-group-daemons");
            let a = Spec::new(&root, "alice", 51);
            let b = Spec::new(&root, "bob", 61);
            let c = Spec::new(&root, "charlie", 71);
            let mail: Shared = Arc::new(Mutex::default());
            fixture::seed_pair(&a, &b)?;
            fixture::seed_pair(&a, &c)?;
            let source = a.client(None)?;
            let bob = b.client(None)?;
            let charlie = c.client(None)?;
            a.prepare_group(&source, "group", "thread", &[(&b, &bob), (&c, &charlie)])?;
            let mut account = a.account(None, mail.clone())?;
            let id = Box::pin(a.send_group_text(&mut account, "group", "group-one", "group hello"))
                .await?;
            let distribution =
                account.client.export_group_sender_key_distribution("group", &a.device)?;
            bob.import_group_sender_key_distribution(&distribution)?;
            charlie.import_group_sender_key_distribution(&distribution)?;
            drop(account);
            drop(source);
            drop(bob);
            drop(charlie);
            let sender = a.daemon(mail.clone())?;
            let recipient = b.daemon(mail.clone())?;
            let third = c.daemon(mail.clone())?;
            let (bus, server) = fixture::socket(&a, Rc::clone(&sender)).await?;
            let result = fixture::delivered(&bus, "alice", &id, "thread", 2).await?;
            let devices = result["messages"][0]["receipts"]
                .as_array()
                .ok_or("receipts")?
                .iter()
                .filter_map(|r| r["device_id"].as_str())
                .collect::<BTreeSet<_>>();
            assert_eq!(devices, BTreeSet::from([b.device.as_str(), c.device.as_str()]));
            let packets = mail.lock().map_err(|_| "mailbox")?.submissions.clone();
            assert_eq!(packets.iter().filter(|p| p.source_device_id != a.device).count(), 2);
            assert!(
                packets.iter().filter(|p| p.source_device_id != a.device).all(|p| p
                    .target_delivery_id
                    == a.identity().expect("test: qualified group receipt target").storage_key())
            );
            for daemon in [&sender, &recipient, &third] {
                daemon.shutdown().await?;
            }
            drop(bus);
            server.abort();
            let _ = server.await;
            drop(sender);
            drop(recipient);
            drop(third);
            std::fs::remove_dir_all(root)?;
            Ok(())
        }))
        .await
}

#[tokio::test(flavor = "current_thread")]
async fn an_uncertain_receipt_ack_reuses_its_ciphertext_after_restart_and_client_calls_are_noops()
-> TestResult {
    LocalSet::new()
        .run_until(Box::pin(async {
            let root = runtime_tests::root("receipt-lost-ack");
            let a = Spec::new(&root, "alice", 51);
            let b = Spec::new(&root, "bob", 61);
            let mail: Shared = Arc::new(Mutex::default());
            fixture::seed_pair(&a, &b)?;
            let mut source = a.account(None, mail.clone())?;
            let mut gateway = source.session_client().await?;
            a.send_text(&source.client, &mut gateway, a.message(&b, "dm-one"), b"hello").await?;
            source.install_test_session(gateway);
            drop(source);
            mail.lock().map_err(|_| "mailbox")?.lose_ack = true;
            let mut receiver = b.account(None, mail.clone())?;
            crate::bus::sync_driver::run(&mut receiver).await?;
            super::background::test_flush(&mut receiver).await?;
            let prefix = crate::client::delivery_receipts::PREFIX;
            let key = receiver
                .client
                .account_db()?
                .actor_state_key_page(prefix, 256)?
                .into_iter()
                .next()
                .ok_or("retry")?;
            let work = receiver
                .client
                .account_db()?
                .load_actor_state::<crate::client::delivery_receipts::Work>(&key)?
                .ok_or("work")?;
            assert_eq!(work.attempts, 1);
            assert!(work.next_at > now_unix_timestamp());
            assert!(work.packet.is_some());
            let mut waiting = work.clone();
            waiting.next_at = now_unix_timestamp() + 30;
            receiver.client.account_db()?.persist_actor_state(&key, &waiting)?;
            drop(receiver);
            fixture::explicit_noop(&b, &a, mail.clone(), "pending", 1).await?;
            let mut receiver = b.account(None, mail.clone())?;
            let mut recovered = receiver
                .client
                .account_db()?
                .load_actor_state::<crate::client::delivery_receipts::Work>(&key)?
                .ok_or("recovered")?;
            assert_eq!(recovered.packet, work.packet);
            recovered.next_at = 0;
            receiver.client.account_db()?.persist_actor_state(&key, &recovered)?;
            assert_eq!(super::background::test_flush(&mut receiver).await?, 1);
            assert_eq!(super::background::test_flush(&mut receiver).await?, 0);
            let packets = mail
                .lock()
                .map_err(|_| "mailbox")?
                .submissions
                .iter()
                .filter(|e| e.source_device_id == b.device)
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(packets.len(), 2);
            assert_eq!(packets[0], packets[1]);
            drop(receiver);
            fixture::explicit_noop(&b, &a, mail.clone(), "sent", 2).await?;
            let mut sender = a.account(None, mail.clone())?;
            crate::bus::sync_driver::run(&mut sender).await?;
            let message =
                sender.client.direct_message_by_id(&a.event("dm-one")?)?.ok_or("sender row")?;
            assert_eq!(message.receipts.len(), 1);
            assert_eq!(message.receipts[0].state, "delivered");
            assert_eq!(sender.client.account_db()?.actor_state_usage(prefix)?.0, 0);
            drop(sender);
            std::fs::remove_dir_all(root)?;
            Ok(())
        }))
        .await
}
