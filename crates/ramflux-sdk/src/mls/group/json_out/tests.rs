// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::*;

fn post_by(author_anchor: &str, is_me: bool) -> HistoryRow {
    HistoryRow {
        log_seq: Some(7),
        appended_at: Some(1),
        post_id: "post".to_owned(),
        kind: "text".to_owned(),
        body: "hello".to_owned(),
        author_p: String::new(),
        author_anchor: author_anchor.to_owned(),
        is_me,
        state: "sent".to_owned(),
        send: None,
        attachments: Vec::new(),
        mentions: Vec::new(),
        reply_to: None,
        revision: 1,
        edited_at: None,
        reactions: std::collections::BTreeMap::new(),
    }
}

#[test]
fn sibling_device_post_of_the_same_account_is_own() {
    assert!(own_post(&post_by("account-x", false), "account-x"), "sibling leaf post");
    assert!(own_post(&post_by("", true), "account-x"), "this device's post");
    assert!(!own_post(&post_by("account-y", false), "account-x"), "another account");
    assert!(!own_post(&post_by("", false), ""), "unknown anchors never match");
}

#[test]
fn state_value_omits_removed_daily_quota_fields() {
    for bucket in ["post", "commit", "open"] {
        let (name, detail) = state_value(&SendState::RateLimited { bucket });
        assert_eq!(name, "rate_limited");
        assert_eq!(detail, json!({ "bucket": bucket }));
    }
}

fn seeded_group_row(group_id: [u8; 32], log_seq: u64, read_log_seq: u64) -> GroupRow {
    GroupRow {
        group_id,
        name: "Confirmed Read Group".to_owned(),
        host_node_id: "node.test".to_owned(),
        approval: false,
        created_at_ms: 1_700_000_000_000,
        joined_at_ms: 1_700_000_000_000,
        owner_seed: [3_u8; 32],
        owner_p: [4_u8; 32],
        authority_hash: group_id,
        ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
        dissolved_seq: None,
        join_pk: vec![5_u8; 32],
        join_sk: [6_u8; 32],
        mention_key: [7_u8; 32],
        epoch: 1,
        log_seq,
        applied_seq: log_seq,
        te: 1,
        floor_seq: 1,
        leaf_count: 2,
        own_leaf: 0,
        admin: true,
        read_log_seq,
        genesis: Vec::new(),
        token_root_pk: [8_u8; 32],
        warnings: Vec::new(),
        open_per_day: 0,
        open_spent: 0,
        member: true,
        removed: false,
        last_commit_ms: 0,
    }
}

fn sample_accepted_tombstone(group_id: [u8; 32]) -> ramflux_crypto::large_group::Envelope {
    use ramflux_crypto::large_group::{
        EnvAuth, EnvHeader, EnvKind, Envelope, Lifecycle, Token, TokenBucket,
    };
    Envelope {
        header: EnvHeader {
            group_id,
            authority_hash: group_id,
            ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
            revoke_ban_ids: Vec::new(),
            lifecycle: Lifecycle::None,
            kind: EnvKind::Tombstone,
            epoch: 1,
            post_id: [9_u8; 16],
            bucket: Some(TokenBucket::Post),
            tags: [[0_u8; 16]; 8],
            del_hash: None,
            blob_ref: None,
            welcome_ref: None,
            added_p: Vec::new(),
            added_nonces: Vec::new(),
            removed: Vec::new(),
            join_pk_new: None,
            auth: EnvAuth::Token(Token { te: 1, input: [11_u8; 32], tag: [12_u8; 32] }),
        },
        payload: vec![1, 2, 3, 4],
    }
}

#[test]
fn mark_read_accepts_confirmed_sent_seq_before_catch_up_and_clamps_unconfirmed_seq()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture =
        crate::client::native_test_support::account::blocking("group-mark-read", "local")?;
    let client = &fixture.client;
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(client, runtime);
    let store = engine.store_handle()?;
    let group_id = [42_u8; 32];
    store.put_group(&seeded_group_row(group_id, 64, 64))?;

    // Negative control 1: benign out-of-range log_seq > observed ceiling (64) clamps cleanly
    // without error or pre-advancing read_sync::POSITION past 64.
    let clamped_initial = engine.mark_read_json(&group_id, 65)?;
    assert_eq!(clamped_initial, json!({ "read_log_seq": 64, "unread": 0, "unread_mentions": 0 }));
    assert_eq!(store.group(&group_id)?.expect("test: group row").read_log_seq, 64);
    assert_eq!(store.read::<u64>(super::super::read_sync::POSITION, &group_id)?.unwrap_or(0), 0);

    // Negative control 2: a queued/pending local row (log_seq: None) must not inflate ceiling.
    let mut pending = post_by("account-x", true);
    pending.post_id = b64(&[64_u8; 16]);
    pending.log_seq = None;
    pending.state = "pending".to_owned();
    store.put_history(&group_id, &[pending])?;
    let clamped_pending = engine.mark_read_json(&group_id, 65)?;
    assert_eq!(clamped_pending["read_log_seq"], json!(64));
    assert_eq!(store.group(&group_id)?.expect("test: group row").read_log_seq, 64);

    // Positive proof: host-confirmed group.send row at log_seq=65 while group.log_seq is 64.
    let mut sent = post_by("account-x", true);
    sent.post_id = b64(&[65_u8; 16]);
    sent.log_seq = Some(65);
    sent.state = "sent".to_owned();
    let _ = engine.take_events();
    store.put_history(&group_id, &[sent])?;

    let marked = engine.mark_read_json(&group_id, 65)?;
    assert_eq!(marked, json!({ "read_log_seq": 65, "unread": 0, "unread_mentions": 0 }));
    let events = engine.take_events();
    assert_eq!(events.len(), 1, "test: mark_read_json must emit one read event");
    assert_eq!(events[0].read_log_seq, Some(65));
    assert_eq!(store.group(&group_id)?.expect("test: group row").read_log_seq, 65);
    assert_eq!(engine.history_json(&group_id, None, None, None)?["last_log_seq"], json!(65));
    let current_row = store.group(&group_id)?.expect("test: active row");
    let parts = Parts { mls: engine.runtime.mls(), store: &store, root: join::data_root(client)? };
    assert_eq!(catch_up_view(&parts, &current_row)?["state"], json!("idle"));

    // Negative control 3: sent_log_seq + 10 (75) clamps to 65 and MUST NOT poison unread
    // counts when a peer post subsequently arrives at log_seq = 66.
    let clamped_beyond_sent = engine.mark_read_json(&group_id, 75)?;
    assert_eq!(clamped_beyond_sent["read_log_seq"], json!(65));
    assert_eq!(store.group(&group_id)?.expect("test: group row").read_log_seq, 65);
    assert_eq!(
        store.read::<u64>(super::super::read_sync::POSITION, &group_id)?,
        Some(65),
        "test: persisted POSITION must record clamped ceiling, never unclamped future seq"
    );

    let mut peer_post = post_by("peer-account", false);
    peer_post.post_id = b64(&[66_u8; 16]);
    peer_post.log_seq = Some(66);
    peer_post.state = "sent".to_owned();
    store.put_history(&group_id, &[peer_post])?;
    let mut at_66 = store.group(&group_id)?.expect("test: row at 66");
    at_66.log_seq = 66;
    at_66.applied_seq = 66;
    store.put_group_progress(&at_66)?;
    let refreshed_66 = store.group(&group_id)?.expect("test: refreshed row at 66");
    assert_eq!(refreshed_66.read_log_seq, 65);
    assert_eq!(
        unread_counts(&engine, &parts, &refreshed_66)?,
        (1, 0),
        "test: peer post arriving after clamped mark_read(75) must still count as unread"
    );

    // Accepted op ceiling + remote read-through clamping until catch-up reaches 99.
    store.note_accepted(&group_id, 67, &sample_accepted_tombstone(group_id).encode())?;
    assert_eq!(engine.mark_read_json(&group_id, 67)?["read_log_seq"], json!(67));
    assert_eq!(engine.mark_read_json(&group_id, 68)?["read_log_seq"], json!(67));
    store.write(super::super::read_sync::POSITION, &group_id, &99_u64)?;
    store.put_group_progress(&store.group(&group_id)?.expect("test: group row"))?;
    assert_eq!(store.group(&group_id)?.expect("test: clamped row").read_log_seq, 67);
    let mut caught_up = store.group(&group_id)?.expect("test: caught-up base");
    caught_up.log_seq = 99;
    caught_up.applied_seq = 99;
    store.put_group_progress(&caught_up)?;
    assert_eq!(store.group(&group_id)?.expect("test: caught-up row").read_log_seq, 99);
    drop(fixture);
    Ok(())
}

#[test]
fn unread_counts_and_mark_read_event_ignore_non_post_log_entries_and_own_or_deleted_posts()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture =
        crate::client::native_test_support::account::blocking("group-unread-posts", "local")?;
    let client = &fixture.client;
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(client, runtime);
    let store = engine.store_handle()?;
    let group_id = [44_u8; 32];
    let row = seeded_group_row(group_id, 25, 10);
    let mine_p = b64(&display::our_p(&row.owner_seed));
    store.put_group(&row)?;

    // Sequences 11..=25 span 15 log entries, mostly Roll/State/Commit/Admin entries plus
    // one deleted post (14) and one own post (16), and only 2 visible peer posts (12, 18).
    let mut peer_plain = post_by("peer-a", false);
    peer_plain.post_id = b64(&[12_u8; 16]);
    peer_plain.log_seq = Some(12);

    let mut peer_deleted = post_by("peer-a", false);
    peer_deleted.post_id = b64(&[14_u8; 16]);
    peer_deleted.log_seq = Some(14);
    peer_deleted.state = "deleted".to_owned();

    let mut own = post_by("local-self", true);
    own.post_id = b64(&[16_u8; 16]);
    own.log_seq = Some(16);

    let mut peer_mention = post_by("peer-b", false);
    peer_mention.post_id = b64(&[18_u8; 16]);
    peer_mention.log_seq = Some(18);
    peer_mention.mentions = vec![mine_p];

    store.put_history(&group_id, &[peer_plain, peer_deleted, own, peer_mention])?;

    // Negative control: log_seq - read_log_seq is 15, but unread visible peer posts are 2.
    let event_at_10 = engine.mark_read(&group_id, 10)?;
    assert_eq!(event_at_10.read_log_seq, Some(10));
    assert_eq!(event_at_10.unread, Some(2));
    assert_eq!(event_at_10.unread_mentions, Some(1));

    let marked_12 = engine.mark_read_json(&group_id, 12)?;
    assert_eq!(marked_12, json!({ "read_log_seq": 12, "unread": 1, "unread_mentions": 1 }));

    let clamped_all = engine.mark_read_json(&group_id, 500)?;
    assert_eq!(clamped_all, json!({ "read_log_seq": 25, "unread": 0, "unread_mentions": 0 }));
    drop(fixture);
    Ok(())
}

#[test]
fn departed_group_caps_observed_log_seq_at_departure_position()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture =
        crate::client::native_test_support::account::blocking("group-departed-cap", "local")?;
    let client = &fixture.client;
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(client, runtime);
    let store = engine.store_handle()?;
    let group_id = [43_u8; 32];
    let mut departed = seeded_group_row(group_id, 50, 50);
    departed.removed = true;
    departed.member = false;
    store.put_group(&departed)?;

    let mut trailing = post_by("account-x", true);
    trailing.post_id = b64(&[55_u8; 16]);
    trailing.log_seq = Some(55);
    store.put_history(&group_id, &[trailing])?;
    store.note_accepted(&group_id, 58, &sample_accepted_tombstone(group_id).encode())?;

    assert_eq!(
        store.observed_log_seq(&departed)?,
        50,
        "test: departed member observed_log_seq must stay capped at departure log_seq"
    );
    assert_eq!(engine.history_json(&group_id, None, None, None)?["last_log_seq"], json!(50));
    store.write(super::super::read_sync::POSITION, &group_id, &58_u64)?;
    store.put_group_progress(&departed)?;
    assert_eq!(store.group(&group_id)?.expect("test: departed row").read_log_seq, 50);
    drop(fixture);
    Ok(())
}

#[test]
fn pre_snapshot_sibling_posts_use_account_anchor_fallback_and_exclude_from_unread()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = crate::client::native_test_support::account::blocking(
        "group-pre-snapshot-sibling-unread",
        "local",
    )?;
    let client = &fixture.client;
    let own_anchor = client.own_account_anchor()?;
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(client, runtime);
    let store = engine.store_handle()?;
    let group_id = [45_u8; 32];
    let row = seeded_group_row(group_id, 20, 10);
    let mine_p = b64(&display::our_p(&row.owner_seed));
    store.put_group(&row)?;

    // No roster snapshot is written yet (`mine_anchor` from roster::snapshot is empty),
    // simulating a freshly joined group before its first roster snapshot refresh.
    let mut sibling_post = post_by("sibling-pseudonym", false);
    sibling_post.post_id = b64(&[11_u8; 16]);
    sibling_post.log_seq = Some(11);
    sibling_post.author_anchor = own_anchor;
    sibling_post.mentions = vec![mine_p.clone()];

    let mut peer_post = post_by("foreign-peer", false);
    peer_post.post_id = b64(&[12_u8; 16]);
    peer_post.log_seq = Some(12);
    peer_post.author_anchor = "foreign-root-anchor".to_owned();
    peer_post.mentions = vec![mine_p];

    store.put_history(&group_id, &[sibling_post.clone(), peer_post.clone()])?;
    let counts = engine.mark_read(&group_id, 10)?;
    assert_eq!(
        counts.unread,
        Some(1),
        "pre-snapshot sibling-device post sharing own_account_anchor must not increment unread"
    );
    assert_eq!(
        counts.unread_mentions,
        Some(1),
        "pre-snapshot sibling-device post must not self-increment unread_mentions"
    );

    // Negative control: changing author_anchor to another peer's anchor increments both to 2.
    sibling_post.author_anchor = "second-foreign-anchor".to_owned();
    store.put_history(&group_id, &[sibling_post, peer_post])?;
    let foreign_counts = engine.mark_read(&group_id, 10)?;
    assert_eq!(
        foreign_counts.unread,
        Some(2),
        "negative control: distinct peer anchor must count as unread"
    );
    assert_eq!(foreign_counts.unread_mentions, Some(2));

    // Verify send_op binding in mls_kv replays identical post_id and rejects payload mutation.
    let p1 = store.lookup_or_bind_send_op(&group_id, "op-1", "fp-a", || Ok([9_u8; 16]))?;
    let p2 = store.lookup_or_bind_send_op(&group_id, "op-1", "fp-a", || Ok([8_u8; 16]))?;
    assert_eq!(p1, [9_u8; 16]);
    assert_eq!(p2, p1, "same (group_id, operation_id, fingerprint) must replay exact post_id");
    assert!(
        matches!(
            store.lookup_or_bind_send_op(&group_id, "op-1", "fp-mutated", || Ok([7_u8; 16])),
            Err(SdkError::OperationReconciliationRequired(_))
        ),
        "negative control: mutated payload under same operation_id must fail OperationReconciliationRequired"
    );
    drop(fixture);
    Ok(())
}
