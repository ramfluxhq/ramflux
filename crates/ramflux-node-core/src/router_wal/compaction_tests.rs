// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Adversarial positive and negative-control tests for checkpoint-based `ramflux-router-wal-v2`
//! chained segment compaction, sparse live delivery tail migration, `WalSegmentPin` reader safety,
//! and dead-sibling per-mailbox pending backlog overflow bounds.

#![allow(clippy::expect_used, clippy::too_many_lines, reason = "storage fixture assertions")]

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::router_store::{incarnation, sender_retry::SenderRetryRefusal};
use crate::router_wal::{
    identity::HEADER_LEN, router_wal_segment_ids, router_wal_segment_path, router_wal_shard_root,
};
use crate::{CursorAckState, DeadLetterReason, InboxEntry, NodeCoreError, OpaqueDeviceInbox};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn fixture(name: &str) -> ramflux_test_support::TestPath {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    ramflux_test_support::TestPath::new().expect("test: allocate fixture directory").child(format!(
        "wal-compaction-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn make_entry(target: &str, envelope_id: &str, seq: u64, payload_seed: u8) -> InboxEntry {
    let mut inbox = OpaqueDeviceInbox::new();
    let payload_bytes = vec![payload_seed; 512];
    let encrypted_payload = ramflux_protocol::encode_base64url(&payload_bytes);
    let payload_hash = ramflux_crypto::blake3_256_base64url(
        ramflux_protocol::domain::ENVELOPE,
        encrypted_payload.as_bytes(),
    );
    let now = i64::try_from(crate::now_unix_seconds()).expect("server time");
    let envelope = ramflux_protocol::Envelope {
        schema: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.into(),
        version: 2,
        domain: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.into(),
        ext: ramflux_protocol::Ext::default(),
        signed: ramflux_protocol::SignedFields {
            signing_key_id: "compaction-test-key".into(),
            signature_alg: ramflux_protocol::SignatureAlg::Ed25519,
            signature: "signature".into(),
        },
        envelope_id: envelope_id.to_owned(),
        source_principal_id: "sender-principal".into(),
        source_device_id: "sender-device".into(),
        target_delivery_id: target.to_owned(),
        routing_set_id: None,
        delivery_class: ramflux_protocol::DeliveryClass::Message,
        priority: ramflux_protocol::Priority::Normal,
        ttl: 7_200,
        created_at: now,
        encrypted_payload,
        payload_hash,
        delivery_mode: Some("durable".into()),
        collapse_tag: Some(ramflux_protocol::encode_base64url([payload_seed; 32])),
        report_commitment: Some(ramflux_protocol::encode_base64url([payload_seed ^ 0x5A; 32])),
    };
    let mut entry = inbox.append(envelope);
    entry.inbox_seq = seq;
    entry
}

#[test]
fn chained_wal_compaction_reclaims_cold_segments_migrates_sparse_live_rows_and_survives_reopen()
-> TestResult {
    let root = fixture("reclaim-and-reopen");
    let now = i64::try_from(crate::now_unix_seconds()).expect("server time");
    let replay_deadline = now.saturating_add(7_200);

    let store = incarnation::test_store(&root, 2, 900)?;
    let shard_dir = router_wal_shard_root(&root.join("wal"), 0);

    // 1. First settled entry carries a sender-qualified local delivery assignment so we can prove
    //    SenderAssignment idempotency survives segment compaction + unlink + independent reopen.
    let sender_assigned_entry = make_entry("online-device", "env-online-1", 1, 0x11);
    let sender_assigned_replay = crate::tests::request_replay_fixture("replay-online-1");
    store.record_submission_increment_for_sender(
        &sender_assigned_replay,
        replay_deadline,
        Some(&sender_assigned_entry),
        Some("sender-root-compacted"),
    )?;

    // 2. Two sparse unsettled offline-device entries land in early cold segments 2 & 3.
    let sparse_one = make_entry("sparse-offline", "env-sparse-1", 1, 0xA1);
    let sparse_two = make_entry("sparse-offline", "env-sparse-2", 2, 0xB2);
    store.record_submission_increment(
        &crate::tests::request_replay_fixture("replay-sparse-1"),
        replay_deadline,
        Some(&sparse_one),
    )?;
    store.record_submission_increment(
        &crate::tests::request_replay_fixture("replay-sparse-2"),
        replay_deadline,
        Some(&sparse_two),
    )?;

    // 3. Roll 15 more online-device submissions across 15+ chained v2 segments and settle them all.
    let mut online_replays = vec![sender_assigned_replay.clone()];
    for seq in 2..=16_u64 {
        let entry = make_entry(
            "online-device",
            &format!("env-online-{seq}"),
            seq,
            u8::try_from(seq).unwrap_or(0x33),
        );
        let replay = crate::tests::request_replay_fixture(&format!("replay-online-{seq}"));
        store.record_submission_increment(&replay, replay_deadline, Some(&entry))?;
        online_replays.push(replay);
    }

    let (online_incarnation_before, online_issued_before) = store.inbox_status("online-device")?;
    let (sparse_incarnation_before, sparse_issued_before) = store.inbox_status("sparse-offline")?;
    assert_eq!(online_issued_before, 16);
    assert_eq!(sparse_issued_before, 2);

    let segments_before = router_wal_segment_ids(&shard_dir)?;
    assert!(
        segments_before.len() >= 14,
        "expected >= 14 chained WAL segments before compaction, got {}",
        segments_before.len()
    );
    let bytes_before = store.submission_wal.as_ref().expect("wal").durable_ingress_byte_len()?;

    // Durably checkpoint all 16 online-device deliveries as settled; sparse-offline remains unsettled!
    store.retain_cursor_checkpoint(&CursorAckState {
        target_delivery_id: "online-device".into(),
        inbox_seq: 16,
        issued_inbox_seq: 16,
        settled_inbox_seq: 16,
        last_acknowledged_inbox_seq: Some(16),
        retired_inbox_seqs: (1..=16).collect(),
        ..CursorAckState::default()
    })?;

    // Simulate a cold router restart-before-compaction path WITH a bound live `RouterCore`
    // (`load_router` + `bind_publication`, matching `apps/ramflux-router/src/startup.rs` where
    // `RouterCore`'s `WalBackedInboxEntry` rows hold `WalSegmentPin`s until `demote_published_entry`
    // transfers them to the migrated tail segment!).
    drop(store);
    let store = incarnation::test_store(&root, 2, 900)?;
    let live_router = store.load_router()?.expect("non-empty router core");
    live_router.bind_publication(&store)?;

    let unlinked = store.compact_checkpointed_wal_with_retained(now, 1)?;
    assert!(unlinked >= 12, "expected >= 12 cold prefix segments unlinked, got {unlinked}");
    // Sweep 2 may finish unlinking the old `retained + head` settled segments that became cold
    // once sparse migration rolled new tail segments; once only pure-unsettled segments remain,
    // the immediate follow-up steady-state sweep MUST perform 0 redundant migrations/unlinks!
    let _second_sweep_unlinked = store.compact_checkpointed_wal_with_retained(now, 1)?;
    let third_sweep_unlinked = store.compact_checkpointed_wal_with_retained(now, 1)?;
    assert_eq!(
        third_sweep_unlinked, 0,
        "steady-state follow-up sweep must not churn pure-unsettled tail segments"
    );

    // Verify the live bound `RouterCore` seamlessly resolves both migrated sparse entries from
    // their new tail WAL coordinates after the old cold segments were physically unlinked!
    let live_resumed = live_router.resume("sparse-offline", 0, 10);
    assert_eq!(live_resumed.len(), 2);
    assert_eq!(live_resumed[0].envelope.envelope_id, "env-sparse-1");
    assert_eq!(live_resumed[1].envelope.envelope_id, "env-sparse-2");

    let segments_after = router_wal_segment_ids(&shard_dir)?;
    assert!(
        segments_after.len() <= 4,
        "compaction must leave only retained closed + migrated tail segments: {segments_after:?}"
    );
    let bytes_after = store.submission_wal.as_ref().expect("wal").durable_ingress_byte_len()?;
    assert!(
        bytes_after * 3 < bytes_before,
        "compaction must reclaim >66% of cold WAL disk bytes ({bytes_before} -> {bytes_after})"
    );

    // 4. Independent store close & reopen (`open_associated_config` runs full v2 chained header preflight).
    drop(live_router);
    drop(store);
    let reopened = incarnation::test_store(&root, 2, 900)?;

    // Zero unintended incarnation rotation and preserved monotonic issued sequence watermarks!
    assert_eq!(
        reopened.inbox_status("online-device")?,
        (online_incarnation_before, 16),
        "online-device incarnation E and issued watermark must survive WAL compaction unchanged"
    );
    assert_eq!(
        reopened.inbox_status("sparse-offline")?,
        (sparse_incarnation_before, 2),
        "sparse-offline incarnation E and issued watermark must survive tail migration unchanged"
    );

    let (recovered_inbox, recovered_replays) = reopened.load_delivery_state(now)?;
    let recovered_sparse: Vec<InboxEntry> = recovered_inbox
        .pending_entries()
        .filter(|row| row.target_delivery_id == "sparse-offline")
        .map(std::borrow::Cow::into_owned)
        .collect();
    assert_eq!(recovered_sparse.len(), 2, "both sparse unsettled rows must survive compaction");
    assert_eq!(recovered_sparse[0].envelope.envelope_id, "env-sparse-1");
    assert_eq!(
        recovered_sparse[0].envelope.encrypted_payload,
        sparse_one.envelope.encrypted_payload
    );
    assert_eq!(recovered_sparse[1].envelope.envelope_id, "env-sparse-2");
    assert_eq!(
        recovered_sparse[1].envelope.encrypted_payload,
        sparse_two.envelope.encrypted_payload
    );

    // NEGATIVE CONTROL 1: Replay keys from compacted & unlinked segments MUST still be active!
    let active_replays: std::collections::BTreeSet<&str> = recovered_replays
        .accepted_entries()
        .filter_map(|(k, &exp)| (exp >= now).then_some(k.as_str()))
        .collect();
    for replay_key in &online_replays {
        assert!(
            active_replays.contains(replay_key.as_str()),
            "compacted replay key {replay_key} from unlinked WAL segment must still reject duplicates"
        );
    }

    // NEGATIVE CONTROL 2: SenderAssignment from unlinked segment 0/1 resolves identically for exact
    // retry, and fails closed with IdempotencyConflict if 1 byte of sender content is mutated!
    let assignment = reopened
        .sender_assignment("sender-root-compacted", &sender_assigned_entry.envelope, now)?
        .expect("sender assignment must survive segment compaction into redb");
    assert_eq!(assignment.inbox_seq, 1);
    assert_eq!(assignment.target_delivery_id, "online-device");

    let mut tampered_retry = sender_assigned_entry.envelope.clone();
    tampered_retry.encrypted_payload = ramflux_protocol::encode_base64url([0xEE_u8; 512]);
    tampered_retry.payload_hash = ramflux_crypto::blake3_256_base64url(
        ramflux_protocol::domain::ENVELOPE,
        tampered_retry.encrypted_payload.as_bytes(),
    );
    let conflict = reopened
        .sender_assignment("sender-root-compacted", &tampered_retry, now)
        .expect_err("tampered sender retry after WAL compaction must fail closed");
    assert!(
        matches!(conflict, NodeCoreError::SenderRetry(SenderRetryRefusal::IdempotencyConflict)),
        "expected IdempotencyConflict on tampered retry, got {conflict:?}"
    );

    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn wal_segment_pin_defers_unlinking_pinned_segment_and_broken_chain_header_fails_closed()
-> TestResult {
    let root = fixture("pin-and-header-tamper");
    let now = i64::try_from(crate::now_unix_seconds()).expect("server time");
    let store = incarnation::test_store(&root, 2, 900)?;
    let shard_dir = router_wal_shard_root(&root.join("wal"), 0);

    for seq in 1..=8_u64 {
        let entry = make_entry("pinned-target", &format!("env-pin-{seq}"), seq, 0x42);
        store.record_submission_increment(
            &crate::tests::request_replay_fixture(&format!("replay-pin-{seq}")),
            now + 3_600,
            Some(&entry),
        )?;
    }
    store.retain_cursor_checkpoint(&CursorAckState {
        target_delivery_id: "pinned-target".into(),
        inbox_seq: 8,
        issued_inbox_seq: 8,
        settled_inbox_seq: 8,
        last_acknowledged_inbox_seq: Some(8),
        retired_inbox_seqs: (1..=8).collect(),
        ..CursorAckState::default()
    })?;

    let mut segs = router_wal_segment_ids(&shard_dir)?;
    segs.sort_unstable();
    assert!(segs.len() >= 6);
    let pinned_seg = segs[2];

    // NEGATIVE CONTROL 3: Holding an active WalSegmentPin on `pinned_seg` prevents unlinking
    // `pinned_seg` AND prevents `chain.anchor` from advancing past `pinned_seg`!
    let wal_ref = store.submission_wal.as_ref().expect("wal");
    let pin = wal_ref.reader.pin_segment(Some(0), pinned_seg);
    let _first_unlinked = store.compact_checkpointed_wal_with_retained(now, 1)?;
    let while_pinned = router_wal_segment_ids(&shard_dir)?;
    assert!(
        while_pinned.contains(&pinned_seg),
        "segment {pinned_seg} must NOT be unlinked while an active WalSegmentPin is held"
    );
    let (anchor_while_pinned, _head_while_pinned) = wal_ref
        .association
        .as_ref()
        .expect("association")
        .current_chain(&shard_dir)?
        .expect("recorded chain");
    assert!(
        anchor_while_pinned <= pinned_seg,
        "chain.anchor ({anchor_while_pinned}) must never advance past pinned_seg ({pinned_seg})"
    );

    // Releasing the pin immediately allows compaction to retire `pinned_seg` and advance anchor!
    drop(pin);
    let second_unlinked = store.compact_checkpointed_wal_with_retained(now, 1)?;
    assert!(second_unlinked >= 1);
    let after_release = router_wal_segment_ids(&shard_dir)?;
    assert!(
        !after_release.contains(&pinned_seg),
        "segment {pinned_seg} must unlink once its WalSegmentPin drops"
    );
    assert_eq!(after_release.len(), 2);

    // NEGATIVE CONTROL 4a: Corrupting 1 byte in a non-empty surviving segment's `previous` link
    // header (segment 2 of the surviving pair `[anchor, head]`, after appending 1 live record to
    // `head` so `head` is non-empty and not treated as header-only crash residue) MUST be detected
    // by `inspect` and rotate incarnation `E` (contrast with healthy compaction above, where `E`
    // stayed 100% identical!).
    let extra_entry = make_entry("pinned-target", "env-pin-9", 9, 0x43);
    store.record_submission_increment(
        &crate::tests::request_replay_fixture("replay-pin-9"),
        now + 3_600,
        Some(&extra_entry),
    )?;
    let (incarnation_before_tamper, _) = store.inbox_status("pinned-target")?;
    let mut non_empty_segs = router_wal_segment_ids(&shard_dir)?;
    non_empty_segs.sort_unstable();
    let surviving_head = *non_empty_segs.last().expect("head segment");
    drop(store);
    let head_path = router_wal_segment_path(&shard_dir, surviving_head);
    let mut raw = fs::read(&head_path)?;
    assert!(raw.len() > HEADER_LEN, "head segment must carry a record beyond HEADER_LEN");
    raw[HEADER_LEN - 8] ^= 0xFF;
    fs::write(&head_path, &raw)?;
    let rotated_store = incarnation::test_store(&root, 2, 900)?;
    let (incarnation_after_link_tamper, _) = rotated_store.inbox_status("pinned-target")?;
    assert_ne!(
        incarnation_before_tamper, incarnation_after_link_tamper,
        "broken surviving v2 segment previous-link header must be detected and rotate incarnation E"
    );
    drop(rotated_store);

    // NEGATIVE CONTROL 4b: Corrupting the v2 header directory_id bytes on a non-empty surviving
    // segment MUST fail closed on reopen (`WalSegmentRequiresQuarantine`)!
    let mut current_segs = router_wal_segment_ids(&shard_dir)?;
    current_segs.sort_unstable();
    let non_empty_seg = current_segs
        .into_iter()
        .find(|&id| {
            fs::metadata(router_wal_segment_path(&shard_dir, id))
                .is_ok_and(|m| m.len() > HEADER_LEN as u64)
        })
        .expect("non-empty surviving segment");
    let target_seg_path = router_wal_segment_path(&shard_dir, non_empty_seg);
    let mut bad_header = fs::read(&target_seg_path)?;
    // Non-UTF8 byte inside the 32-byte ASCII directory_id field of `ramflux-router-wal-v2\n` header.
    bad_header[24] = 0xFF;
    fs::write(&target_seg_path, &bad_header)?;
    assert!(
        incarnation::test_store(&root, 2, 900).is_err(),
        "corrupted surviving v2 segment directory_id header must fail closed on reopen"
    );

    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn dead_sibling_pending_byte_cap_evicts_oldest_overflow_and_unlocks_wal_compaction() -> TestResult {
    let root = fixture("dead-sibling-overflow");
    let now = i64::try_from(crate::now_unix_seconds()).expect("server time");
    let store = incarnation::test_store(&root, 2, 900)?;
    let shard_dir = router_wal_shard_root(&root.join("wal"), 0);

    for seq in 1..=10_u64 {
        let entry = make_entry("dead-sibling", &format!("env-dead-{seq}"), seq, 0x77);
        store.record_submission_increment(
            &crate::tests::request_replay_fixture(&format!("replay-dead-{seq}")),
            now + 3_600,
            Some(&entry),
        )?;
    }
    let segs_before = router_wal_segment_ids(&shard_dir)?;
    assert!(segs_before.len() >= 8);

    // Without overflow eviction, dead-sibling has settled_inbox_seq == 0 so cold segments hold live rows.
    let (mut inbox, _) = store.load_delivery_state(now)?;
    assert_eq!(inbox.pending_entries().count(), 10);

    // Enforce a 2-row cap on dead-sibling (simulating a permanently offline sibling mailbox cap):
    // oldest 8 rows must dead-letter as AckWindowOverflow, advancing settled_inbox_seq to 8!
    let mut overflow_removed = Vec::new();
    inbox.enforce_pending_bounds_with_limits(2, u64::MAX, &mut overflow_removed);
    assert_eq!(overflow_removed.len(), 8);

    let due_cursors = inbox.take_checkpoint_due();
    assert_eq!(due_cursors.len(), 1);
    let dead_cursor = &due_cursors[0];
    assert_eq!(dead_cursor.target_delivery_id, "dead-sibling");
    assert_eq!(dead_cursor.settled_inbox_seq, 8);
    assert!(
        dead_cursor.dead_letters.iter().all(|dl| dl.reason == DeadLetterReason::AckWindowOverflow)
    );

    let remaining_seqs: Vec<u64> = inbox.pending_entries().map(|e| e.inbox_seq).collect();
    assert_eq!(remaining_seqs, vec![9, 10], "newest pending rows within cap must stay intact");

    // Persist the overflow cursor checkpoint and run full delivery retention sweep + WAL compaction!
    store.retain_cursor_checkpoints(&due_cursors)?;
    let _ = store.sweep_delivery_retention(now, false)?;
    let _ = store.compact_checkpointed_wal_with_retained(now, 1)?;

    let segs_after = router_wal_segment_ids(&shard_dir)?;
    assert_eq!(
        segs_after.len(),
        2,
        "dead-sibling backlog eviction must unlock cold WAL segment truncation: {segs_after:?}"
    );

    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn enospc_during_live_migration_unlinks_pure_settled_prefix_first_and_recovers_without_abort()
-> TestResult {
    let root = fixture("enospc-prefix-and-defer");
    let now = i64::try_from(crate::now_unix_seconds()).expect("server time");
    let replay_deadline = now.saturating_add(3_600);
    let store = incarnation::test_store(&root, 2, 900)?;
    let shard_dir = router_wal_shard_root(&root.join("wal"), 0);

    // 1. Write 5 pure-settled prefix deliveries across early segments.
    let mut prefix_replays = Vec::new();
    for seq in 1..=5_u64 {
        let entry = make_entry("settled-prefix", &format!("env-pre-{seq}"), seq, 0x31);
        let replay = crate::tests::request_replay_fixture(&format!("replay-pre-{seq}"));
        store.record_submission_increment(&replay, replay_deadline, Some(&entry))?;
        prefix_replays.push(replay);
    }
    store.retain_cursor_checkpoint(&CursorAckState {
        target_delivery_id: "settled-prefix".into(),
        inbox_seq: 5,
        issued_inbox_seq: 5,
        settled_inbox_seq: 5,
        last_acknowledged_inbox_seq: Some(5),
        retired_inbox_seqs: (1..=5).collect(),
        ..CursorAckState::default()
    })?;

    // 2. Place 1 sparse unsettled delivery right after the pure-settled prefix.
    let sparse_entry = make_entry("sparse-enospc", "env-sparse-enospc-1", 1, 0xE5);
    let sparse_replay = crate::tests::request_replay_fixture("replay-sparse-enospc-1");
    store.record_submission_increment(&sparse_replay, replay_deadline, Some(&sparse_entry))?;
    let (sparse_inc_before, _) = store.inbox_status("sparse-enospc")?;

    // 3. Roll 6 settled suffix deliveries behind `sparse-enospc` so compaction wants to migrate
    //    `sparse-enospc` after unlinking the leading pure-settled prefix.
    for seq in 1..=6_u64 {
        let entry = make_entry("settled-suffix", &format!("env-suf-{seq}"), seq, 0x52);
        let replay = crate::tests::request_replay_fixture(&format!("replay-suf-{seq}"));
        store.record_submission_increment(&replay, replay_deadline, Some(&entry))?;
    }
    store.retain_cursor_checkpoint(&CursorAckState {
        target_delivery_id: "settled-suffix".into(),
        inbox_seq: 6,
        issued_inbox_seq: 6,
        settled_inbox_seq: 6,
        last_acknowledged_inbox_seq: Some(6),
        retired_inbox_seqs: (1..=6).collect(),
        ..CursorAckState::default()
    })?;

    let mut segs_before = router_wal_segment_ids(&shard_dir)?;
    segs_before.sort_unstable();
    assert!(segs_before.len() >= 10, "expected >= 10 segments, got {segs_before:?}");

    // NEGATIVE CONTROL: Inject real ENOSPC (`io::ErrorKind::StorageFull`, mapped from OS `ENOSPC`)
    // on any compaction WAL append or roll while running `sweep_delivery_retention`.
    let enospc_hits = std::sync::Arc::new(AtomicU64::new(0));
    let hits_observer = std::sync::Arc::clone(&enospc_hits);
    let hook = crate::durability_test_hooks::observe(
        shard_dir.clone(),
        std::sync::Arc::new(move |_path, op, after| {
            if !after && matches!(op, "compaction_record_write" | "compaction_roll_write") {
                hits_observer.fetch_add(1, Ordering::SeqCst);
                #[cfg(unix)]
                return Err(std::io::Error::from_raw_os_error(28));
                #[cfg(not(unix))]
                return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
            }
            Ok(())
        }),
    );

    // Must NOT abort (`SIGABRT`) or trip `fatal_durability`; pure-settled prefix MUST unlink first!
    let _sweep = store.sweep_delivery_retention(now, false)?;
    crate::fatal_durability::check()?;
    assert!(enospc_hits.load(Ordering::SeqCst) >= 1, "ENOSPC hook must fire on live migration");
    drop(hook);

    let mut segs_during_enospc = router_wal_segment_ids(&shard_dir)?;
    segs_during_enospc.sort_unstable();
    assert!(
        segs_during_enospc.len() <= segs_before.len().saturating_sub(3),
        "pure-settled prefix segments must unlink with zero WAL appends under ENOSPC: before={segs_before:?}, during={segs_during_enospc:?}"
    );

    // Reopen independently while still unmigrated: chain headers, incarnation, unsettled entry,
    // and compacted prefix replay tuples must all verify cleanly.
    drop(store);
    let reopened = incarnation::test_store(&root, 2, 900)?;
    assert_eq!(reopened.inbox_status("sparse-enospc")?, (sparse_inc_before, 1));
    let (inbox_mid, replays_mid) = reopened.load_delivery_state(now)?;
    let pending_mid: Vec<_> =
        inbox_mid.pending_entries().filter(|e| e.target_delivery_id == "sparse-enospc").collect();
    assert_eq!(pending_mid.len(), 1);
    assert_eq!(pending_mid[0].envelope.envelope_id, "env-sparse-enospc-1");
    drop(pending_mid);
    drop(inbox_mid);
    let replay_set: std::collections::BTreeSet<&str> = replays_mid
        .accepted_entries()
        .filter_map(|(k, &exp)| (exp >= now).then_some(k.as_str()))
        .collect();
    for key in &prefix_replays {
        assert!(replay_set.contains(key.as_str()), "prefix replay {key} must survive ENOSPC");
    }

    // Once ENOSPC clears, the next compaction migrates `sparse-enospc` and reclaims the suffix!
    let live_router = reopened.load_router()?.expect("router");
    live_router.bind_publication(&reopened)?;
    let unlinked_after_clear = reopened.compact_checkpointed_wal_with_retained(now, 1)?;
    assert!(unlinked_after_clear >= 4, "expected suffix segments reclaimed once ENOSPC clears");
    assert_eq!(live_router.resume("sparse-enospc", 0, 10).len(), 1);

    drop(live_router);
    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn unpersisted_cursor_never_unlinks_and_crash_before_unlink_self_heals_orphan_files() -> TestResult
{
    let root = fixture("unpersisted-and-orphan-crash");
    let now = i64::try_from(crate::now_unix_seconds()).expect("server time");
    let store = incarnation::test_store(&root, 2, 900)?;
    let shard_dir = router_wal_shard_root(&root.join("wal"), 0);

    let mut replays = Vec::new();
    for seq in 1..=8_u64 {
        let entry = make_entry("cursor-target", &format!("env-cur-{seq}"), seq, 0x64);
        let replay = crate::tests::request_replay_fixture(&format!("replay-cur-{seq}"));
        store.record_submission_increment(&replay, now + 3_600, Some(&entry))?;
        replays.push(replay);
    }
    let mut segs_initial = router_wal_segment_ids(&shard_dir)?;
    segs_initial.sort_unstable();
    assert!(segs_initial.len() >= 6);

    // NEGATIVE CONTROL A: Acknowledge/evict in memory WITHOUT calling `retain_cursor_checkpoint`!
    let (mut in_memory_inbox, _) = store.load_delivery_state(now)?;
    let mut evicted = Vec::new();
    in_memory_inbox.enforce_pending_bounds_with_limits(0, u64::MAX, &mut evicted);
    assert_eq!(evicted.len(), 8);
    let _unpersisted_due = in_memory_inbox.take_checkpoint_due();
    assert_eq!(
        store.compact_checkpointed_wal_with_retained(now, 1)?,
        0,
        "unpersisted in-memory cursor must NEVER allow WAL segments to unlink"
    );
    assert_eq!(router_wal_segment_ids(&shard_dir)?.len(), segs_initial.len());

    // Now durably checkpoint `1..=8`, copy the cold prefix `.wal` files aside, run compaction so
    // `redb` advances `chain.anchor`, and then write the cold `.wal` files back onto disk below
    // `chain.anchor` to simulate a crash immediately after the `redb` checkpoint commit and right
    // before `fs::remove_file` unlinked the retired `.wal` files!
    let saved_first_two: Vec<(u64, Vec<u8>)> = segs_initial[..2]
        .iter()
        .map(|&id| Ok((id, fs::read(router_wal_segment_path(&shard_dir, id))?)))
        .collect::<Result<_, std::io::Error>>()?;

    store.retain_cursor_checkpoint(&CursorAckState {
        target_delivery_id: "cursor-target".into(),
        inbox_seq: 8,
        issued_inbox_seq: 8,
        settled_inbox_seq: 8,
        last_acknowledged_inbox_seq: Some(8),
        retired_inbox_seqs: (1..=8).collect(),
        ..CursorAckState::default()
    })?;
    let (inc_before, _) = store.inbox_status("cursor-target")?;
    assert!(store.compact_checkpointed_wal_with_retained(now, 1)? >= 4);
    let (committed_anchor, _) = store
        .submission_wal
        .as_ref()
        .expect("wal")
        .association
        .as_ref()
        .expect("assoc")
        .current_chain(&shard_dir)?
        .expect("chain");
    drop(store);

    // Restore retired `.wal` files `< committed_anchor` to simulate crash-before-unlink residue.
    for (seg_id, bytes) in &saved_first_two {
        assert!(*seg_id < committed_anchor);
        fs::write(router_wal_segment_path(&shard_dir, *seg_id), bytes)?;
    }

    // Reopen MUST succeed with zero incarnation rotation, preserve all replay tuples, and unlink
    // the `< committed_anchor` orphan `.wal` files on the next compaction pass!
    let reopened = incarnation::test_store(&root, 2, 900)?;
    assert_eq!(reopened.inbox_status("cursor-target")?, (inc_before, 8));
    let (_, recovered_replays) = reopened.load_delivery_state(now)?;
    let active: std::collections::BTreeSet<&str> = recovered_replays
        .accepted_entries()
        .filter_map(|(k, &exp)| (exp >= now).then_some(k.as_str()))
        .collect();
    for key in &replays {
        assert!(active.contains(key.as_str()));
    }
    let orphan_cleaned = reopened.compact_checkpointed_wal_with_retained(now, 1)?;
    assert_eq!(orphan_cleaned, saved_first_two.len());
    for (seg_id, _) in &saved_first_two {
        assert!(!router_wal_segment_path(&shard_dir, *seg_id).exists());
    }

    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn explicit_segment_refcounts_detect_settled_replay_paired_with_unpaired_live_entry() -> TestResult
{
    let root = fixture("explicit-refcounts-edge");
    let now = i64::try_from(crate::now_unix_seconds()).expect("server time");
    let store = incarnation::test_store(&root, 2, 1_500)?;
    let shard_dir = router_wal_shard_root(&root.join("wal"), 0);

    // Put BOTH a replay-only record (0 live entries, 1 settled replay) AND a live entry (1 live
    // entry, 1 replay) into segment 0 (`4_096`-byte segment fits two ~600B records), then re-submit
    // the live entry's replay key as a replay-only update after rolling into later pure-unsettled
    // segments so segment 0 has `live_entry_count == 1` and `settled_replay_count == 1`
    // (`total_refs == 2 == 2 * live_entries`, where the retired `total_refs > 2 * live_entries`
    // heuristic falsely returned `false`!).
    let settled_only_replay = crate::tests::request_replay_fixture("replay-settled-only-seg0");
    store.record_submission_increment(&settled_only_replay, now + 3_600, None)?;

    let live_seg0 = make_entry("unsettled-seg0", "env-seg0-live", 1, 0x91);
    let shared_replay = crate::tests::request_replay_fixture("replay-repointed-later");
    store.record_submission_increment(&shared_replay, now + 3_600, Some(&live_seg0))?;

    // Roll 4 pure-unsettled segments so segment 0 is outside `retained_closed_segments = 1`, while
    // NO later segment has settled records (making segment 0 the ONLY segment eligible via
    // `settled_replay_count > 0`!).
    for seq in 1..=12_u64 {
        let filler = make_entry("pure-unsettled", &format!("env-unsettled-{seq}"), seq, 0x22);
        store.record_submission_increment(
            &crate::tests::request_replay_fixture(&format!("replay-unsettled-{seq}")),
            now + 3_600,
            Some(&filler),
        )?;
    }
    // Re-point `shared_replay` to the current head segment without touching `entries_by_coord` for
    // `("unsettled-seg0", 1)` in segment 0!
    store.record_submission_increment(&shared_replay, now + 7_200, None)?;

    {
        let wal = store.submission_wal.as_ref().expect("wal");
        let state = wal.state.lock().expect("wal state");
        assert_eq!(state.live_entry_count(Some(0), 0), 1);
        assert_eq!(state.replay_count(Some(0), 0), 1);
        assert_eq!(state.settled_replay_count(Some(0), 0), 1);
        assert!(
            state.segment_has_settled_records(Some(0), 0),
            "explicit settled_replay_count must detect settled replay even when total_refs == 2 * live_entries"
        );
    }

    let live_router = store.load_router()?.expect("router");
    live_router.bind_publication(&store)?;
    let unlinked = store.compact_checkpointed_wal_with_retained(now, 1)?;
    assert_eq!(unlinked, 1, "segment 0 must migrate its 1 live entry and unlink");
    assert!(!router_wal_segment_path(&shard_dir, 0).exists());
    assert_eq!(live_router.resume("unsettled-seg0", 0, 10).len(), 1);

    drop(live_router);
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}
