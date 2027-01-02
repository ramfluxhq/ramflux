// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Unit and recovery tests for `RouterWalStore` and `RouterWalState`.

use super::*;
use ramflux_protocol::{DeliveryClass, Envelope, Ext, Priority, SignatureAlg, SignedFields};
use std::sync::Barrier;

#[test]
fn classified_receipts_do_not_gain_sender_assignments() -> Result<(), Box<dyn std::error::Error>> {
    for assigned in [false, true] {
        let entry = router_wal_inbox_entry("legacy-classified", "target");
        let stored = StoredRouterWalPayload::SubmissionClassified {
            replay_key: crate::tests::request_replay_fixture("classified"),
            replay_expires_at: i64::MAX,
            accepted_at: 1_760_000_001,
            entry: Some(Box::new(StoredRouterWalInboxEntry::try_from(&entry)?)),
            local_delivery: RouterWalLocalDelivery {
                sender_root_commitment: "sender".into(),
                envelope_id: entry.envelope.envelope_id.clone(),
                target_delivery_id: "target".into(),
            },
        };
        let stored = if assigned {
            StoredRouterWalPayload::SenderAssigned { payload: Box::new(stored) }
        } else {
            stored
        };
        let stored = StoredRouterWalPayload::Incarnated {
            incarnation_id: crate::router_store::incarnation::new_id()?,
            payload: Box::new(stored),
        };
        let bytes = postcard::to_allocvec(&stored)?;
        let stored: StoredRouterWalPayload = postcard::from_bytes(&bytes)?;
        assert_eq!(stored.sender_assigned(), assigned);
        let mut state = RouterWalState::default();
        let payload = identity::decode_payload(stored, &mut state)?;
        state.apply_with_sender_assignment(
            payload,
            RouterWalRecordLocation { segment_id: 0, offset: 0, len: 1 },
            assigned,
        );
        assert!(state.has_local_delivery_envelope(
            "sender",
            "legacy-classified",
            "target",
            1_760_000_002
        ));
        let receipt = &state.local_delivery_by_sender_envelope["sender"]
            [&("legacy-classified".into(), "target".into())];
        assert_eq!(
            receipt.assignment.is_some(),
            assigned,
            "legacy replay behavior must survive upgrade"
        );
    }
    Ok(())
}

#[test]
fn current_wal_record_reopens_with_its_exact_tuple_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let root = ramflux_crypto::create_identity_root("alice", [0x91; 32]);
    let branch = ramflux_crypto::create_device_branch(
        "alice",
        "device_router_wal",
        1,
        ramflux_crypto::FIXTURE_SIGNING_KEY_BYTES,
    );
    let source = ramflux_crypto::RootQualifiedDeviceRef::for_owned_device(&root, &branch)?;
    let directory = tempfile::TempDir::new()?;
    let path = directory.path();
    let db_path = path.join("db");
    let wal_path = path.join("wal");
    let entry = router_wal_inbox_entry("same-id", "left");
    let key = format!(
        "envelope/v3/{}/{}/{}",
        source.storage_key(),
        ramflux_protocol::encode_base64url("same-id"),
        ramflux_protocol::encode_base64url("left")
    );
    {
        let wal = RouterWalStore::open(&wal_path)?;
        wal.record_submission_classified(
            &key,
            1_760_000_300,
            Some(&entry),
            Some(RouterWalLocalDelivery {
                sender_root_commitment: source.root_commitment().into(),
                envelope_id: "same-id".into(),
                target_delivery_id: "left".into(),
            }),
        )?;
    }
    let store = crate::RouterRedbStore::open_with_wal(&db_path, &wal_path)?;
    let (inbox, mut guard) = store.load_delivery_state(1_760_000_001)?;
    assert_eq!(inbox.pending_entries().count(), 1);
    assert!(!guard.accept_envelope_once(&source, &entry.envelope, 1_760_000_001)?);
    assert!(guard.accept_envelope_once(
        &source,
        &router_wal_envelope("same-id", "right"),
        1_760_000_001
    )?);
    assert!(store.has_local_delivery_envelope(
        source.root_commitment(),
        "same-id",
        "left",
        1_760_000_001
    )?);
    assert!(!store.has_local_delivery_envelope(
        source.root_commitment(),
        "same-id",
        "right",
        1_760_000_001
    )?);
    drop(store);
    Ok(())
}

#[test]
fn same_sender_envelope_id_two_targets_survive_restart_and_dedup_independently()
-> Result<(), Box<dyn std::error::Error>> {
    let root = ramflux_crypto::create_identity_root("alice", [0x91; 32]);
    let branch = ramflux_crypto::create_device_branch(
        "alice",
        "device_router_wal",
        1,
        ramflux_crypto::FIXTURE_SIGNING_KEY_BYTES,
    );
    let source = ramflux_crypto::RootQualifiedDeviceRef::for_owned_device(&root, &branch)?;
    for use_wal in [false, true] {
        let path = temp_router_wal_dir("tuple-v3")?;
        fs::create_dir_all(&path)?;
        let open = || {
            if use_wal {
                crate::RouterRedbStore::open_with_wal(path.join("db"), path.join("wal"))
            } else {
                crate::RouterRedbStore::open_without_wal(path.join("db"))
            }
        };
        let store = open()?;
        let mut guard = crate::NodeReplayGuardState::new();
        for target in ["left", "right"] {
            let mut entry = router_wal_inbox_entry("same-id", target);
            // Forwarder attribution is deliberately outside the sender tuple.
            entry.envelope.ext.ext.insert("forwarder".into(), serde_json::json!(target));
            assert!(guard.accept_envelope_once(&source, &entry.envelope, 1_760_000_001)?);
            store.record_submission_increment_for_sender(
                &crate::envelope_replay_tuple_key(&source, &entry.envelope),
                1_760_000_300,
                Some(&entry),
                Some(source.root_commitment()),
            )?;
        }
        drop(store);
        let store = open()?;
        let (inbox, mut guard) = store.load_delivery_state(1_760_000_001)?;
        assert_eq!(inbox.pending_entries().count(), 2);
        for target in ["left", "right"] {
            let envelope = router_wal_envelope("same-id", target);
            assert_eq!(
                inbox
                    .pending_entries()
                    .filter(|entry| entry.target_delivery_id == target
                        && entry.envelope.envelope_id == "same-id")
                    .count(),
                1
            );
            assert!(store.has_local_delivery_envelope(
                source.root_commitment(),
                "same-id",
                target,
                1_760_000_001
            )?);
            assert!(!guard.accept_envelope_once(&source, &envelope, 1_760_000_001)?);
        }
        assert!(!store.has_local_delivery_envelope(
            source.root_commitment(),
            "same-id",
            "third",
            1_760_000_001
        )?);
        drop(store);
    }
    Ok(())
}

#[test]
fn local_delivery_index_is_keyed_rebuilt_and_pruned_without_submission_scan() {
    let mut state = RouterWalState::default();
    for index in 0..10_000_u64 {
        state.apply(
            RouterWalPayload::Submission {
                replay_key: format!("unrelated-replay-{index}"),
                replay_expires_at: 200,
                entry: None,
                accepted_at: Some(100),
                local_delivery: None,
            },
            RouterWalRecordLocation { segment_id: 0, offset: index, len: 1 },
        );
    }
    state.apply(
        RouterWalPayload::Submission {
            replay_key: "indexed-replay".to_owned(),
            replay_expires_at: 200,
            entry: None,
            accepted_at: Some(100),
            local_delivery: Some(RouterWalLocalDelivery {
                sender_root_commitment: "sender-root".to_owned(),
                envelope_id: "indexed-envelope".to_owned(),
                target_delivery_id: "indexed-target".to_owned(),
            }),
        },
        RouterWalRecordLocation { segment_id: 0, offset: 10_001, len: 1 },
    );

    assert_eq!(state.submissions_by_replay_key.len(), 10_001);
    assert_eq!(state.local_delivery_by_sender_envelope.len(), 1);
    assert!(state.has_local_delivery_envelope(
        "sender-root",
        "indexed-envelope",
        "indexed-target",
        199,
    ));
    assert!(!state.has_local_delivery_envelope(
        "other-root",
        "indexed-envelope",
        "indexed-target",
        199,
    ));
    assert_eq!(state.prune(201), 10_001);
    assert!(state.local_delivery_by_sender_envelope.is_empty());
}

#[test]
fn router_wal_recovers_submission_and_truncates_bad_tail() -> Result<(), Box<dyn std::error::Error>>
{
    let root = temp_router_wal_dir("router_wal_recovers_submission_and_truncates_bad_tail")?;
    let store = RouterWalStore::open(&root)?;
    let entry = router_wal_inbox_entry("env_router_wal_recover", "target_router_wal");
    store.record_submission(
        &crate::tests::request_replay_fixture(
            "device:env_router_wal_recover:env_router_wal_recover",
        ),
        9_999_999_999,
        Some(&entry),
    )?;
    drop(store);

    let segment = first_router_wal_segment_file(&root)?;
    let mut file = OpenOptions::new().append(true).open(&segment)?;
    file.write_all(&32_u32.to_le_bytes())?;
    file.write_all(&123_u32.to_le_bytes())?;
    file.write_all(b"partial")?;
    drop(file);
    let len_with_tail = fs::metadata(&segment)?.len();

    let reopened = RouterWalStore::open(&root)?;
    let submissions = reopened.submissions(0);
    assert_eq!(submissions.len(), 1);
    assert_eq!(
        submissions[0].entry.as_ref().map(|entry| entry.envelope.envelope_id.as_str()),
        Some("env_router_wal_recover")
    );
    assert!(fs::metadata(&segment)?.len() < len_with_tail);

    Ok(())
}

#[test]
fn router_wal_shards_route_by_target_and_recover_all_shards()
-> Result<(), Box<dyn std::error::Error>> {
    let root = temp_router_wal_dir("router_wal_shards_route_by_target_and_recover_all_shards")?;
    let shard_count = 4usize;
    let (left_target, right_target) = different_shard_targets(shard_count);
    let store = RouterWalStore::open_with_shards(&root, shard_count)?;
    let left_entry = router_wal_inbox_entry("env_router_wal_shard_left", &left_target);
    let right_entry = router_wal_inbox_entry("env_router_wal_shard_right", &right_target);
    let left_replay_key = crate::tests::request_replay_fixture(&format!(
        "device_router_wal_shard:{}:{}",
        left_entry.envelope.envelope_id, left_entry.envelope.envelope_id
    ));
    let right_replay_key = crate::tests::request_replay_fixture(&format!(
        "device_router_wal_shard:{}:{}",
        right_entry.envelope.envelope_id, right_entry.envelope.envelope_id
    ));

    store.record_submission(&left_replay_key, 9_999_999_999, Some(&left_entry))?;
    store.record_submission(&right_replay_key, 9_999_999_999, Some(&right_entry))?;
    let left_shard = router_wal_shard_for_payload(
        &RouterWalPayload::Submission {
            replay_key: left_replay_key.clone(),
            replay_expires_at: 9_999_999_999,
            entry: Some(Box::new(left_entry)),
            accepted_at: Some(router_wal_now()),
            local_delivery: None,
        },
        shard_count,
    );
    let right_shard = router_wal_shard_for_payload(
        &RouterWalPayload::Submission {
            replay_key: right_replay_key.clone(),
            replay_expires_at: 9_999_999_999,
            entry: Some(Box::new(right_entry)),
            accepted_at: Some(router_wal_now()),
            local_delivery: None,
        },
        shard_count,
    );
    drop(store);

    assert!(router_wal_segment_path(&router_wal_shard_root(&root, left_shard), 0).exists());
    assert!(router_wal_segment_path(&router_wal_shard_root(&root, right_shard), 0).exists());
    let reopened = RouterWalStore::open_with_shards(&root, shard_count)?;
    let submissions = reopened.submissions(0);
    assert_eq!(submissions.len(), 2);
    assert!(submissions.iter().any(|submission| submission.replay_key == left_replay_key));
    assert!(submissions.iter().any(|submission| submission.replay_key == right_replay_key));

    Ok(())
}

#[test]
fn router_wal_shard_routing_keeps_same_target_on_same_writer() {
    let shard_count = 8usize;
    let first = router_wal_submission_payload(
        "replay_router_wal_same_target_1",
        "env_router_wal_same_target_1",
        "target_router_wal_same_target",
    );
    let second = router_wal_submission_payload(
        "replay_router_wal_same_target_2",
        "env_router_wal_same_target_2",
        "target_router_wal_same_target",
    );
    assert_eq!(
        router_wal_shard_for_payload(&first, shard_count),
        router_wal_shard_for_payload(&second, shard_count)
    );
}

#[test]
fn router_wal_group_commit_recovers_concurrent_submissions()
-> Result<(), Box<dyn std::error::Error>> {
    let root = temp_router_wal_dir("router_wal_group_commit_recovers_concurrent_submissions")?;
    let store = Arc::new(RouterWalStore::open(&root)?);
    let thread_count = 8usize;
    let started = Arc::new(Barrier::new(thread_count + 1));
    let mut workers = Vec::with_capacity(thread_count);
    for thread_index in 0..thread_count {
        let worker_store = Arc::clone(&store);
        let worker_started = Arc::clone(&started);
        workers.push(thread::spawn(move || -> Result<(), NodeCoreError> {
            worker_started.wait();
            let entry = router_wal_inbox_entry(
                &format!("env_router_wal_batch_{thread_index}"),
                "target_router_wal_batch",
            );
            worker_store.record_submission(
                &crate::tests::request_replay_fixture(&format!(
                    "device_router_wal_batch:{}:{}",
                    entry.envelope.envelope_id, entry.envelope.envelope_id
                )),
                9_999_999_999,
                Some(&entry),
            )?;
            Ok(())
        }));
    }
    started.wait();
    for worker in workers {
        worker.join().map_err(|_| io::Error::other("router WAL worker panicked"))??;
    }
    drop(store);

    let reopened = RouterWalStore::open(&root)?;
    assert_eq!(reopened.submissions(0).len(), thread_count);

    Ok(())
}

#[test]
fn router_wal_async_append_recovers_after_await() -> Result<(), Box<dyn std::error::Error>> {
    let root = temp_router_wal_dir("router_wal_async_append_recovers_after_await")?;
    let store = Arc::new(RouterWalStore::open(&root)?);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let task_count = 64usize;
        let mut tasks = tokio::task::JoinSet::new();
        for task_index in 0..task_count {
            let task_store = Arc::clone(&store);
            tasks.spawn(async move {
                let entry = router_wal_inbox_entry(
                    &format!("env_router_wal_async_{task_index}"),
                    "target_router_wal_async",
                );
                task_store
                    .record_submission_async(
                        &crate::tests::request_replay_fixture(&format!(
                            "device_router_wal_async:{}:{}",
                            entry.envelope.envelope_id, entry.envelope.envelope_id
                        )),
                        9_999_999_999,
                        Some(&entry),
                    )
                    .await
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.map_err(|source| io::Error::other(source.to_string()))??;
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    drop(store);

    let reopened = RouterWalStore::open(&root)?;
    assert_eq!(reopened.submissions(0).len(), 64);

    Ok(())
}

#[test]
fn router_wal_pipeline_append_recovers_submission() -> Result<(), Box<dyn std::error::Error>> {
    let root = temp_router_wal_dir("router_wal_pipeline_append_recovers_submission")?;
    let store = RouterWalStore::open_with_shards_config(&root, 1, true)?;
    let entry =
        router_wal_inbox_entry("env_router_wal_pipeline_recover", "target_router_wal_pipeline");
    let replay_key = crate::tests::request_replay_fixture(&format!(
        "device_router_wal_pipeline:{}:{}",
        entry.envelope.envelope_id, entry.envelope.envelope_id
    ));
    store.record_submission(&replay_key, 9_999_999_999, Some(&entry))?;
    drop(store);

    let reopened = RouterWalStore::open_with_shards_config(&root, 1, true)?;
    let submissions = reopened.submissions(0);
    assert_eq!(submissions.len(), 1);
    assert_eq!(submissions[0].replay_key, replay_key);
    assert_eq!(
        submissions[0].entry.as_ref().map(|entry| entry.target_delivery_id.as_str()),
        Some("target_router_wal_pipeline")
    );

    Ok(())
}

#[test]
#[ignore = "set RAMFLUX_ROUTER_WAL_BENCH=1 to run the router WAL throughput bench"]
fn router_wal_throughput_bench() -> Result<(), Box<dyn std::error::Error>> {
    if crate::environment::var("RAMFLUX_ROUTER_WAL_BENCH").as_deref() != Ok("1") {
        eprintln!("ROUTER_WAL_BENCH skipped set RAMFLUX_ROUTER_WAL_BENCH=1 to run");
        return Ok(());
    }
    let thread_count = router_wal_bench_env_usize("RAMFLUX_ROUTER_WAL_BENCH_THREADS", 64).max(1);
    let total_ops = router_wal_bench_env_usize("RAMFLUX_ROUTER_WAL_BENCH_TOTAL", 200_000).max(1);
    let root = temp_router_wal_dir("router_wal_throughput_bench")?;
    let store = Arc::new(RouterWalStore::open(&root)?);
    let started = Arc::new(Barrier::new(thread_count + 1));
    let ops_per_thread = total_ops.div_ceil(thread_count);
    let mut workers = Vec::with_capacity(thread_count);
    for thread_index in 0..thread_count {
        let worker_store = Arc::clone(&store);
        let worker_started = Arc::clone(&started);
        let first_op = thread_index * ops_per_thread;
        let end_op = total_ops.min(first_op + ops_per_thread);
        workers.push(thread::spawn(move || -> Result<usize, NodeCoreError> {
            worker_started.wait();
            for op_index in first_op..end_op {
                let target = format!("target_router_wal_bench_{}", op_index % 1024);
                let entry =
                    router_wal_inbox_entry(&format!("env_router_wal_bench_{op_index}"), &target);
                worker_store.record_submission(
                    &crate::tests::request_replay_fixture(&format!(
                        "device_router_wal:{}:{}",
                        entry.envelope.envelope_id, entry.envelope.envelope_id
                    )),
                    9_999_999_999,
                    Some(&entry),
                )?;
            }
            Ok(end_op.saturating_sub(first_op))
        }));
    }
    let begun_at = Instant::now();
    started.wait();
    let mut completed_ops = 0usize;
    for worker in workers {
        let worker_result =
            worker.join().map_err(|_| io::Error::other("router WAL bench worker panicked"))?;
        completed_ops += worker_result?;
    }
    let elapsed = begun_at.elapsed();
    let completed_ops_f64 = f64::from(u32::try_from(completed_ops).unwrap_or(u32::MAX));
    let ops_per_sec = completed_ops_f64 / elapsed.as_secs_f64();
    eprintln!(
        "ROUTER_WAL_BENCH ops_per_sec={ops_per_sec:.2} total_ops={completed_ops} threads={thread_count} elapsed_ms={:.2}",
        elapsed.as_secs_f64() * 1000.0
    );

    Ok(())
}

#[test]
#[ignore = "set RAMFLUX_ROUTER_WAL_BENCH=1 to run the async router WAL throughput bench"]
fn router_wal_async_throughput_bench() -> Result<(), Box<dyn std::error::Error>> {
    if crate::environment::var("RAMFLUX_ROUTER_WAL_BENCH").as_deref() != Ok("1") {
        eprintln!("ROUTER_WAL_ASYNC_BENCH skipped set RAMFLUX_ROUTER_WAL_BENCH=1 to run");
        return Ok(());
    }
    let concurrency =
        router_wal_bench_env_usize("RAMFLUX_ROUTER_WAL_BENCH_CONCURRENCY", 1024).max(1);
    let total_ops = router_wal_bench_env_usize("RAMFLUX_ROUTER_WAL_BENCH_TOTAL", 200_000).max(1);
    let root = temp_router_wal_dir("router_wal_async_throughput_bench")?;
    let store = Arc::new(RouterWalStore::open(&root)?);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let begun_at = Instant::now();
    let completed_ops = runtime.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        let ops_per_task = total_ops.div_ceil(concurrency);
        for task_index in 0..concurrency {
            let task_store = Arc::clone(&store);
            let first_op = task_index * ops_per_task;
            let end_op = total_ops.min(first_op + ops_per_task);
            tasks.spawn(async move {
                for op_index in first_op..end_op {
                    let target = format!("target_router_wal_async_bench_{}", op_index % 4096);
                    let entry = router_wal_inbox_entry(
                        &format!("env_router_wal_async_bench_{op_index}"),
                        &target,
                    );
                    task_store
                        .record_submission_async(
                            &crate::tests::request_replay_fixture(&format!(
                                "device_router_wal_async_bench:{}:{}",
                                entry.envelope.envelope_id, entry.envelope.envelope_id
                            )),
                            9_999_999_999,
                            Some(&entry),
                        )
                        .await?;
                }
                Ok::<usize, NodeCoreError>(end_op.saturating_sub(first_op))
            });
        }
        let mut completed_ops = 0usize;
        while let Some(result) = tasks.join_next().await {
            completed_ops += result.map_err(|source| io::Error::other(source.to_string()))??;
        }
        Ok::<usize, Box<dyn std::error::Error>>(completed_ops)
    })?;
    let elapsed = begun_at.elapsed();
    let completed_ops_f64 = f64::from(u32::try_from(completed_ops).unwrap_or(u32::MAX));
    let ops_per_sec = completed_ops_f64 / elapsed.as_secs_f64();
    eprintln!(
        "ROUTER_WAL_ASYNC_BENCH ops_per_sec={ops_per_sec:.2} total_ops={completed_ops} concurrency={concurrency} elapsed_ms={:.2}",
        elapsed.as_secs_f64() * 1000.0
    );

    Ok(())
}

pub(super) fn router_wal_inbox_entry(envelope_id: &str, target_delivery_id: &str) -> InboxEntry {
    InboxEntry {
        inbox_seq: 1,
        target_delivery_id: target_delivery_id.to_owned(),
        envelope: router_wal_envelope(envelope_id, target_delivery_id),
    }
}

fn router_wal_submission_payload(
    replay_key: &str,
    envelope_id: &str,
    target_delivery_id: &str,
) -> RouterWalPayload {
    RouterWalPayload::Submission {
        replay_key: replay_key.to_owned(),
        replay_expires_at: 9_999_999_999,
        entry: Some(Box::new(router_wal_inbox_entry(envelope_id, target_delivery_id))),
        accepted_at: Some(router_wal_now()),
        local_delivery: None,
    }
}

fn different_shard_targets(shard_count: usize) -> (String, String) {
    let left = "target_router_wal_shard_0".to_owned();
    let left_shard = router_wal_shard_for_payload(
        &router_wal_submission_payload("replay_left", "env_left", &left),
        shard_count,
    );
    for index in 1..1024 {
        let right = format!("target_router_wal_shard_{index}");
        let right_shard = router_wal_shard_for_payload(
            &router_wal_submission_payload("replay_right", "env_right", &right),
            shard_count,
        );
        if right_shard != left_shard {
            return (left, right);
        }
    }
    (left, "target_router_wal_shard_fallback".to_owned())
}

fn router_wal_envelope(envelope_id: &str, target_delivery_id: &str) -> Envelope {
    Envelope {
        schema: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.into(),
        version: 2,
        domain: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.into(),
        ext: Ext::default(),
        signed: SignedFields {
            signing_key_id: "router_wal_test".to_owned(),
            signature_alg: SignatureAlg::Ed25519,
            signature: "signature".to_owned(),
        },
        envelope_id: envelope_id.to_owned(),
        source_principal_id: "principal_router_wal".to_owned(),
        source_device_id: "device_router_wal".to_owned(),
        target_delivery_id: target_delivery_id.to_owned(),
        routing_set_id: None,
        delivery_class: DeliveryClass::Message,
        priority: Priority::Normal,
        ttl: 300,
        created_at: 1_760_000_000,
        encrypted_payload: "UkYxQwEAAAAQBwcHBwcHBwcHBwcHBwcHBwAAAAA".into(),
        payload_hash: ramflux_crypto::blake3_256_base64url(
            ramflux_protocol::domain::ENVELOPE,
            b"UkYxQwEAAAAQBwcHBwcHBwcHBwcHBwcHBwAAAAA",
        ),
        delivery_mode: Some("durable".into()),
        collapse_tag: Some(ramflux_protocol::encode_base64url([0x22; 32])),
        report_commitment: Some(ramflux_protocol::encode_base64url([0x33; 32])),
    }
}

fn temp_router_wal_dir(
    test_name: &str,
) -> Result<ramflux_test_support::TestPath, Box<dyn std::error::Error>> {
    let elapsed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    Ok(ramflux_test_support::TestPath::new().expect("test: allocate fixture directory").child(
        format!("ramflux-node-core-{test_name}-{}-{}", std::process::id(), elapsed.as_nanos()),
    ))
}

fn first_router_wal_segment_file(root: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                stack.push(entry.path());
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if router_wal_segment_id_from_name(name).is_some() {
                return Ok(entry.path());
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "router WAL segment file not found").into())
}

fn router_wal_bench_env_usize(name: &str, default: usize) -> usize {
    crate::environment::parsed::<usize>(name).unwrap_or(default)
}

fn seed_born_pq_wal_fixture(
    root_dir: &Path,
    source: &ramflux_crypto::RootQualifiedDeviceRef,
    target: &str,
    now: i64,
    authority_blob: &str,
) -> Result<(Envelope, PathBuf), Box<dyn std::error::Error>> {
    let replay_expires_at = now + 3_600;
    let mut live_envelope = None;
    let store = crate::router_store::incarnation::test_store(root_dir, 1, 1)?;
    for (seq, id, created_at, ttl) in [
        (1_u64, "env_settled", now - 20, 600_u32),
        (2_u64, "env_expired", now - 400, 60_u32),
        (3_u64, "env_live", now - 10, 600_u32),
    ] {
        let mut entry = router_wal_inbox_entry(id, target);
        entry.inbox_seq = seq;
        entry.envelope.created_at = created_at;
        entry.envelope.ttl = ttl;
        entry.envelope.ext.ext.insert(
            "source_device_authority".into(),
            serde_json::json!({ "born_pq_manifest": authority_blob }),
        );
        if seq == 3 {
            live_envelope = Some(entry.envelope.clone());
        }
        let replay_key = crate::envelope_replay_tuple_key(source, &entry.envelope);
        store.record_submission_increment_for_sender(
            &replay_key,
            replay_expires_at,
            Some(&entry),
            Some(source.root_commitment()),
        )?;
    }
    let ack_cursor = crate::CursorAckState {
        target_delivery_id: target.into(),
        inbox_seq: 1,
        issued_inbox_seq: 3,
        settled_inbox_seq: 1,
        last_acknowledged_inbox_seq: Some(1),
        acked_inbox_seqs: BTreeSet::from([1]),
        ..crate::CursorAckState::default()
    };
    store.record_ack_increment(&ack_cursor, "env_settled")?;
    let wal_path = root_dir.join("wal");
    let closed_segment = router_wal_segment_path(&router_wal_shard_root(&wal_path, 0), 0);
    Ok((live_envelope.ok_or("missing live envelope snapshot")?, closed_segment))
}

#[test]
fn settled_and_expired_born_pq_wal_records_omit_resident_entries_and_preserve_live_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(
        std::mem::size_of::<RouterWalIndexedSubmission>() < 512,
        "WAL index record must store compact metadata rather than inline InboxEntry payloads"
    );
    let root = ramflux_crypto::create_identity_root("alice", [0x5a; 32]);
    let branch = ramflux_crypto::create_device_branch(
        "alice",
        "device_router_wal",
        1,
        ramflux_crypto::FIXTURE_SIGNING_KEY_BYTES,
    );
    let source = ramflux_crypto::RootQualifiedDeviceRef::for_owned_device(&root, &branch)?;
    let directory = tempfile::TempDir::new()?;
    let db_path = directory.path().join("db");
    let wal_path = directory.path().join("wal");
    let authority_blob = "P".repeat(180 * 1024);
    let target = "born_pq_target";
    let now = router_wal_now();
    let (live_envelope, closed_segment) =
        seed_born_pq_wal_fixture(directory.path(), &source, target, now, &authority_blob)?;
    let backdated = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    File::options().write(true).open(&closed_segment)?.set_modified(backdated)?;

    let reopened = crate::RouterRedbStore::open_with_wal(&db_path, &wal_path)?;
    assert_eq!(
        fs::metadata(&closed_segment)?.modified()?,
        backdated,
        "clean WAL recovery on a closed segment must preserve mtime for segment retirement"
    );
    {
        let wal = reopened.submission_wal.as_ref().ok_or("expected associated WAL")?;
        let state = wal.state.lock().map_err(|e| io::Error::other(e.to_string()))?;
        assert_eq!(state.submissions_by_replay_key.len(), 3);
        assert_eq!(
            state.entries_by_coord.len(),
            2,
            "settled ACK cursor must clear WAL pinned entry coordinate during open"
        );
    }
    let (inbox, mut guard) = reopened.load_delivery_state(now)?;
    assert!(
        inbox.pending_rows().all(crate::inbox::PendingInboxRow::is_wal_backed),
        "recovered live unsettled inbox rows must stay WAL-backed without resident InboxEntry heap"
    );
    let pending = inbox.pending_entries().collect::<Vec<_>>();
    assert_eq!(pending.len(), 1, "only live un-acked un-expired row must enter inbox");
    assert_eq!(pending[0].inbox_seq, 3);
    assert_eq!(
        pending[0].envelope.ext.ext["source_device_authority"]["born_pq_manifest"].as_str(),
        Some(authority_blob.as_str()),
        "on-demand WAL read must preserve full Born-PQ source_device_authority extension"
    );
    assert_eq!(inbox.issued_sequence(target), 3, "issued sequence watermark must survive");
    for id in ["env_settled", "env_expired", "env_live"] {
        let mut probe = router_wal_envelope(id, target);
        probe.created_at = now;
        probe.ttl = 600;
        assert!(
            !guard.accept_envelope_once(&source, &probe, now)?,
            "replay tuple for {id} must still be enforced after compact WAL recovery"
        );
    }
    let assignment = reopened
        .sender_assignment(source.root_commitment(), &live_envelope, now)?
        .ok_or("expected preserved sender assignment for classified WAL submission")?;
    assert_eq!(assignment.inbox_seq, 3);
    let mut tampered_retry = live_envelope;
    tampered_retry.encrypted_payload = "UkYxQwEAAAAQCAgICAgICAgICAgICAgICAAAAAA".into();
    tampered_retry.payload_hash = ramflux_crypto::blake3_256_base64url(
        ramflux_protocol::domain::ENVELOPE,
        tampered_retry.encrypted_payload.as_bytes(),
    );
    assert!(
        matches!(
            reopened.sender_assignment(source.root_commitment(), &tampered_retry, now),
            Err(NodeCoreError::SenderRetry(
                crate::router_store::sender_retry::SenderRetryRefusal::IdempotencyConflict
            ))
        ),
        "negative control: altered sender payload must fail sender assignment digest check"
    );
    drop(reopened);
    assert_live_demotion_and_segment_pinning(&source, target, now, &authority_blob)?;
    assert_corrupted_wal_controls(&db_path, &wal_path, &closed_segment, target, now)?;
    Ok(())
}

fn assert_live_demotion_and_segment_pinning(
    source: &ramflux_crypto::RootQualifiedDeviceRef,
    target: &str,
    now: i64,
    authority_blob: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::TempDir::new()?;
    let store = crate::router_store::incarnation::test_store(dir.path(), 1, 1)?;
    let router = crate::RouterCore::new();
    router.prepare_publication_target(&store, target)?;
    let lease = store.acquire_submission(target)?;
    let mut env = router_wal_envelope("env_live_demote", target);
    env.created_at = now;
    env.ttl = 600;
    env.ext.ext.insert(
        "source_device_authority".into(),
        serde_json::json!({ "born_pq_manifest": authority_blob }),
    );
    let mut shared_replay = String::new();
    crate::publication::capture(|| -> Result<(), Box<dyn std::error::Error>> {
        let entry = match router.submit_envelope_at(source, env, now) {
            crate::RouterSubmitOutcome::OfflineQueued(queued) => queued.entry,
            other => return Err(format!("expected offline queue, got {other:?}").into()),
        };
        shared_replay = crate::envelope_replay_tuple_key(source, &entry.envelope);
        store.record_leased_submission(
            &shared_replay,
            now - 10,
            Some(&entry),
            Some(source.root_commitment()),
            Some(lease),
        )?;
        Ok(())
    })?
    .published_blocking()??;
    assert!(
        router
            .target_shard(target)
            .inbox
            .pending_rows()
            .all(crate::inbox::PendingInboxRow::is_wal_backed),
        "accepted live WAL submission must immediately demote resident InboxEntry to WAL reference"
    );
    let roll_lease = store.acquire_submission(target)?;
    let mut roll_env = router_wal_envelope("env_roll_head", target);
    roll_env.created_at = now;
    roll_env.ttl = 600;
    crate::publication::capture(|| -> Result<(), Box<dyn std::error::Error>> {
        let roll_entry = match router.submit_envelope_at(source, roll_env, now) {
            crate::RouterSubmitOutcome::OfflineQueued(queued) => queued.entry,
            other => return Err(format!("expected roll offline queue, got {other:?}").into()),
        };
        store.record_leased_submission(
            &shared_replay,
            now + 600,
            Some(&roll_entry),
            None,
            Some(roll_lease),
        )?;
        Ok(())
    })?
    .published_blocking()??;
    let seg0 = router_wal_segment_path(&router_wal_shard_root(&dir.path().join("wal"), 0), 0);
    let backdated = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    File::options().write(true).open(&seg0)?.set_modified(backdated)?;
    store.sweep_delivery_retention(now, false)?;
    assert!(
        seg0.exists(),
        "closed segment must stay pinned even after duplicate replay_key replacement on new segment"
    );
    let wal = store.submission_wal.as_ref().ok_or("expected WAL")?;
    assert_eq!(wal.migration_target_view(target)?.1.len(), 2);
    let page = router.resume_page(target, 0, 10, now)?;
    assert_eq!(page.entries.len(), 2);
    assert_eq!(page.entries[0].entry.envelope.envelope_id, "env_live_demote");
    verify_raii_pin_across_wal_settlement(&store, &router, target, &seg0, now)?;
    Ok(())
}

fn verify_raii_pin_across_wal_settlement(
    store: &crate::RouterRedbStore,
    router: &crate::RouterCore,
    target: &str,
    seg0: &Path,
    now: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let wal = store.submission_wal.as_ref().ok_or("expected WAL")?;
    let settled_one = crate::CursorAckState {
        target_delivery_id: target.into(),
        inbox_seq: 1,
        issued_inbox_seq: 2,
        settled_inbox_seq: 1,
        acked_inbox_seqs: BTreeSet::from([1]),
        ..crate::CursorAckState::default()
    };
    wal.observe_settlement(&settled_one)?;
    wal.prune_expired(now)?;
    assert!(
        seg0.exists(),
        "RAII WalSegmentPin must prevent unlinking while router pending row still exists in RAM"
    );
    assert!(router.fetch_entry(target, 1, now).is_ok());
    let _ = router.target_shard(target).inbox.retire_pending(target, 1);
    wal.prune_expired(now)?;
    assert!(!seg0.exists(), "closed segment must unlink once both WAL index and RAII pin release");
    Ok(())
}

fn assert_corrupted_wal_controls(
    db_path: &Path,
    wal_path: &Path,
    closed_segment: &Path,
    target: &str,
    now: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let retention_store = crate::RouterRedbStore::open_with_wal(db_path, wal_path)?;
    retention_store.sweep_delivery_retention(now, false)?;
    assert!(
        closed_segment.exists(),
        "backdated closed segment must not be unlinked while indexed replay records remain live"
    );
    let wal = retention_store.submission_wal.as_ref().ok_or("expected associated WAL")?;
    assert_eq!(
        wal.submissions(now).len(),
        3,
        "submissions() must succeed without fencing after retention sweep on backdated segment"
    );
    drop(retention_store);

    let live_segment = router_wal_segment_path(&router_wal_shard_root(wal_path, 0), 2);
    let post_open = crate::RouterRedbStore::open_with_wal(db_path, wal_path)?;
    let restored_router = post_open.load_router()?.ok_or("expected persisted router")?;
    assert!(
        restored_router
            .target_shard(target)
            .inbox
            .pending_rows()
            .all(crate::inbox::PendingInboxRow::is_wal_backed),
        "RouterCore::from_snapshot must preserve WAL-backed pending rows without materialization"
    );
    let original_live_bytes = fs::read(&live_segment)?;
    let mut huge_len_bytes = original_live_bytes.clone();
    huge_len_bytes[identity::HEADER_LEN + 3] ^= 0xff;
    fs::write(&live_segment, &huge_len_bytes)?;
    assert!(
        restored_router.resume_page(target, 0, 10, now).is_err(),
        "negative control: corrupted 4GiB length prefix must fail closed before allocation"
    );
    assert!(
        restored_router.fetch_entry(target, 3, now).is_err(),
        "negative control: fetch_entry on corrupted length prefix must fail closed"
    );
    assert!(
        restored_router.try_mvp1_inbox_at(target, 0, 10, now).is_err(),
        "negative control: try_mvp1_inbox_at must fail closed instead of returning empty 200 OK"
    );
    let mut live_bytes = original_live_bytes;
    live_bytes[identity::HEADER_LEN + 4] ^= 0xff;
    fs::write(&live_segment, &live_bytes)?;
    assert!(
        restored_router.resume_page(target, 0, 10, now).is_err(),
        "negative control: post-open resume_page WAL read must fail closed without RAM fallback"
    );
    assert!(
        restored_router.fetch_entry(target, 3, now).is_err(),
        "negative control: post-open fetch_entry WAL read must fail closed without RAM fallback"
    );
    assert!(
        restored_router.try_mvp1_inbox_at(target, 0, 10, now).is_err(),
        "negative control: post-open try_mvp1_inbox_at CRC mismatch must fail closed"
    );
    drop(restored_router);
    drop(post_open);

    let crc_reopened = crate::RouterRedbStore::open_with_wal(db_path, wal_path)?;
    let (crc_inbox, _) = crc_reopened.load_delivery_state(now)?;
    assert_eq!(
        crc_inbox.pending_entries().count(),
        0,
        "negative control: CRC-corrupted tail record must not be admitted on reopen"
    );
    drop(crc_reopened);

    let mut header_bytes = fs::read(closed_segment)?;
    header_bytes[identity::HEADER_LEN - 48] = b'!';
    fs::write(closed_segment, header_bytes)?;
    assert!(
        crate::RouterRedbStore::open_with_wal(db_path, wal_path).is_err(),
        "negative control: corrupted chained WAL header must fail closed on reopen"
    );
    Ok(())
}
