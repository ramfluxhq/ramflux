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
        description: String::new(),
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

fn solid_64x64_png(rgb: [u8; 3]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, 64, 64);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header()?;
        let mut pixels = Vec::with_capacity(64 * 64 * 3);
        for _ in 0..(64 * 64) {
            pixels.extend_from_slice(&rgb);
        }
        writer.write_image_data(&pixels)?;
    }
    Ok(out)
}

fn signed_settings_log_view(
    group: &GroupRow,
    owner_seed: &[u8; 32],
    host_head_seed: &[u8; 32],
    seq: u64,
    prev_head: [u8; 32],
    doc_bytes: &[u8],
) -> Result<ramflux_crypto::large_group::LogView, SdkError> {
    use ramflux_crypto::large_group::{
        EnvAuth, EnvHeader, EnvKind, Envelope, Lifecycle, LogView, TAG_SLOTS, host_head_sign,
        next_head, sign_envelope,
    };
    let mut header = EnvHeader {
        group_id: group.group_id,
        authority_hash: group.authority_hash,
        ban_set_hash: group.ban_set_hash,
        revoke_ban_ids: Vec::new(),
        lifecycle: Lifecycle::None,
        kind: EnvKind::State,
        epoch: group.epoch,
        post_id: super::super::settings::document_id(doc_bytes)?,
        bucket: None,
        tags: [[0_u8; 16]; TAG_SLOTS],
        del_hash: None,
        blob_ref: None,
        welcome_ref: None,
        added_p: Vec::new(),
        added_nonces: Vec::new(),
        removed: Vec::new(),
        join_pk_new: None,
        auth: EnvAuth::AdminSig([0_u8; 64]),
    };
    let payload = doc_bytes.to_vec();
    let admin_sig = sign_envelope(owner_seed, &header, &payload);
    header.auth = EnvAuth::AdminSig(admin_sig);
    let mut view = LogView {
        seq,
        appended_at_ms: 1_780_000_000_000 + seq * 1_000,
        previous_head: prev_head,
        head: [0_u8; 32],
        host_sig: [0_u8; 64],
        envelope: Envelope { header, payload },
        ban_receipt: Vec::new(),
    };
    let eh = view.entry_hash();
    view.head = next_head(&prev_head, seq, &eh);
    view.host_sig = host_head_sign(host_head_seed, &group.group_id, seq, &view.head);
    Ok(view)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn group_e2ee_description_and_versioned_avatar_replacement_positive_and_negative_controls()
-> Result<(), Box<dyn std::error::Error>> {
    use ed25519_dalek::SigningKey;
    use ramflux_crypto::large_group::{AuthorityState, Genesis, TIER_1000};

    // 1. Description validator boundary & negative controls (0..=512 Unicode chars, \n allowed,
    //    \r\n normalized, control chars rejected).
    assert_eq!(
        super::super::settings::clean_description("  第一行：RamFlux MLS\r\n第二行：群描述  ")?,
        "第一行：RamFlux MLS\n第二行：群描述"
    );
    assert_eq!(super::super::settings::clean_description("   \n  ")?, "");
    let exact_512 = "群".repeat(512);
    assert_eq!(super::super::settings::clean_description(&exact_512)?.chars().count(), 512);
    let over_513 = "群".repeat(513);
    assert!(matches!(
        super::super::settings::clean_description(&over_513),
        Err(SdkError::Mls { code: "bad_request", .. })
    ));
    for bad in ["hello\0world", "bad\x07bell", "\x0bleading_vtab", "lone\rcr"] {
        assert!(
            matches!(
                super::super::settings::clean_description(bad),
                Err(SdkError::Mls { code: "bad_request", .. })
            ),
            "control character in {bad:?} must fail closed"
        );
    }

    // 2. Cryptographic end-to-end settings seed (seq=1), description update, clear, and
    //    versioned avatar replacement cache-busting!
    let fixture = crate::client::native_test_support::Fixture::with_device(
        "group-desc-and-avatar-replace",
        "local",
    )
    .await?;
    let client = &fixture.client;
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(client, runtime);
    let store = engine.store_handle()?;
    let root = join::data_root(client)?;
    let parts = Parts { mls: runtime.mls(), store: &store, root: root.clone() };

    let owner_seed = [0x31_u8; 32];
    let owner_p = SigningKey::from_bytes(&owner_seed).verifying_key().to_bytes();
    let host_head_seed = [0x42_u8; 32];
    let host_head_pk = SigningKey::from_bytes(&host_head_seed).verifying_key().to_bytes();
    let genesis = Genesis {
        host_node_id: "node.test".into(),
        host_head_pk,
        owner_p_pub: owner_p,
        token_root_pk: [8_u8; 32],
        approval: false,
        join_pk_0: vec![5_u8; 32],
        tier: TIER_1000,
        created_at: 1_780_000_000_000,
        nonce: [9_u8; 32],
    };
    let group_id = genesis.group_id();
    let auth_hash = AuthorityState::new(group_id, owner_p).hash;

    let mut group = seeded_group_row(group_id, 4, 4);
    group.name = "Core Spec Group".into();
    group.description = "Initial multiline\ndescription 🎉".into();
    group.owner_seed = owner_seed;
    group.owner_p = owner_p;
    group.authority_hash = auth_hash;
    group.genesis = genesis.encode();
    super::super::ban_policy::initialize(&store, &group_id)?;
    store.put_group(&group)?;
    store.put_roster(
        &group_id,
        &[RosterEntry {
            p: owner_p,
            anchor: client.own_account_anchor()?,
            self_name: Some("Owner".into()),
            role: host::ROLE_OWNER,
            ai_flag: 0,
            mention_key: group.mention_key,
            devices: vec!["local".into()],
            leaf: Some(0),
        }],
    )?;

    // (a) Seed document at seq=1 keeps 4-key `kind=="roster"` wire shape for 0.2.9 compatibility,
    //     passes `admission::decode`, and initial multiline description lands via `kind=="settings"`.
    let seed_roster = super::super::roster::state(&super::super::roster::Admission {
        kind: ramflux_crypto::large_group::JoinKind::Invite.code(),
        join_pk_id: [0x11_u8; 32],
        raw: vec![0x22_u8; 16],
    })?;
    let seed_doc = super::super::settings::seed_document(&group, &seed_roster)?;
    let seed_val: Value = serde_json::from_slice(&seed_doc)?;
    assert!(
        seed_val.get("description").is_none(),
        "seq=1 roster seed must omit description so 0.2.9 clients pass 4-key admission::decode"
    );
    assert_eq!(super::super::admission::decode(&seed_val)?.len(), 1);
    let mut forward_seed = seed_val.clone();
    forward_seed
        .as_object_mut()
        .ok_or("seed object")?
        .insert("description".into(), json!("Forward-compatible seed"));
    assert_eq!(super::super::admission::decode(&forward_seed)?.len(), 1);
    let mut bogus_seed = seed_val;
    bogus_seed.as_object_mut().ok_or("seed object")?.insert("unexpected_key".into(), json!(true));
    assert!(matches!(
        super::super::admission::decode(&bogus_seed),
        Err(SdkError::Mls { code: "policy_rejected", .. })
    ));

    let entry_1 =
        signed_settings_log_view(&group, &owner_seed, &host_head_seed, 1, [0_u8; 32], &seed_doc)?;
    let mut joiner_group = group.clone();
    joiner_group.description.clear();
    super::super::settings::receive(&parts, &mut joiner_group, &seed_doc, &entry_1)?;
    let doc_init = super::super::settings::document(
        &store,
        &joiner_group,
        super::super::settings::SettingsMutation {
            name: None,
            description: Some(&group.description),
            approval: None,
            avatar: None,
        },
    )?;
    let entry_init = signed_settings_log_view(
        &joiner_group,
        &owner_seed,
        &host_head_seed,
        2,
        entry_1.head,
        &doc_init,
    )?;
    super::super::settings::receive(&parts, &mut joiner_group, &doc_init, &entry_init)?;
    store.put_group(&joiner_group)?;
    assert_eq!(joiner_group.description, "Initial multiline\ndescription 🎉");
    let info_1 = engine.info_json(&group_id, 1_780_000_010_000)?;
    assert_eq!(info_1["description"].as_str(), Some("Initial multiline\ndescription 🎉"));
    let list_1 = engine.list_json(None, None, 1_780_000_010_000)?;
    assert_eq!(
        list_1["groups"][0]["description"].as_str(),
        Some("Initial multiline\ndescription 🎉")
    );

    // (b) Admin updates description (seq=3) and sets initial avatar_1 -> verify versioned cache path.
    let png_1 = crate::bus::sanitize_avatar(&solid_64x64_png([20, 120, 220])?)?.png;
    let avatar_id_1 = b64(blake3::hash(&png_1).as_bytes());
    let doc_2 = super::super::settings::document(
        &store,
        &joiner_group,
        super::super::settings::SettingsMutation {
            name: None,
            description: Some("Updated line 1\nUpdated line 2"),
            approval: None,
            avatar: Some(json!({
                "png": b64(&png_1),
                "avatar_id": avatar_id_1,
                "updated_at": 1_780_000_002_000_u64,
            })),
        },
    )?;
    let entry_2 = signed_settings_log_view(
        &joiner_group,
        &owner_seed,
        &host_head_seed,
        3,
        entry_init.head,
        &doc_2,
    )?;
    super::super::settings::receive(&parts, &mut joiner_group, &doc_2, &entry_2)?;
    store.put_group(&joiner_group)?;
    assert_eq!(
        engine.info_json(&group_id, 1_780_000_010_000)?["description"].as_str(),
        Some("Updated line 1\nUpdated line 2")
    );
    let av_get_1 = engine.avatar_get_json(&group_id)?;
    let path_1 = std::path::PathBuf::from(av_get_1["path"].as_str().ok_or("missing path_1")?);
    assert!(
        path_1.to_string_lossy().contains(&avatar_id_1),
        "avatar cache path must be versioned by avatar_id_1: {}",
        path_1.display()
    );
    assert_eq!(std::fs::read(&path_1)?, png_1);

    // (c) Replace existing avatar with distinct avatar_2 AND clear description to "" (seq=4) ->
    //     path_2 != path_1, path_2 holds png_2 bytes, AND stale path_1 is pruned from disk!
    let png_2 = crate::bus::sanitize_avatar(&solid_64x64_png([230, 80, 40])?)?.png;
    let avatar_id_2 = b64(blake3::hash(&png_2).as_bytes());
    assert_ne!(avatar_id_1, avatar_id_2);
    let doc_3 = super::super::settings::document(
        &store,
        &joiner_group,
        super::super::settings::SettingsMutation {
            name: None,
            description: Some("   "),
            approval: None,
            avatar: Some(json!({
                "png": b64(&png_2),
                "avatar_id": avatar_id_2,
                "updated_at": 1_780_000_003_000_u64,
            })),
        },
    )?;
    let entry_3 = signed_settings_log_view(
        &joiner_group,
        &owner_seed,
        &host_head_seed,
        4,
        entry_2.head,
        &doc_3,
    )?;
    super::super::settings::receive(&parts, &mut joiner_group, &doc_3, &entry_3)?;
    store.put_group(&joiner_group)?;
    assert_eq!(engine.info_json(&group_id, 1_780_000_010_000)?["description"].as_str(), Some(""));
    let av_get_2 = engine.avatar_get_json(&group_id)?;
    let path_2 = std::path::PathBuf::from(av_get_2["path"].as_str().ok_or("missing path_2")?);
    assert_ne!(path_1, path_2, "replacing group avatar must produce a distinct cache file path");
    assert!(path_2.to_string_lossy().contains(&avatar_id_2));
    assert_eq!(std::fs::read(&path_2)?, png_2);
    assert!(!path_1.exists(), "previous versioned avatar file must be pruned upon replacement");

    // 3. Negative controls on `settings_json` & `avatar_change_json`:
    // (a) One-field-per-call XOR violation fails closed before network.
    assert!(matches!(
        engine
            .settings_json(
                &group_id,
                &json!({ "name": "New Name", "description": "Both" }),
                &fixture.config,
                1_780_000_010_000,
            )
            .await,
        Err(SdkError::Mls { code: "bad_request", .. })
    ));
    // (b) Non-admin member attempting `group.settings.set { description }` or `group.avatar.set`
    //     fails closed with `not_admin`!
    joiner_group.admin = false;
    joiner_group.owner_seed = [0x77_u8; 32];
    store.put_group(&joiner_group)?;
    assert!(matches!(
        engine
            .settings_json(
                &group_id,
                &json!({ "description": "Unauthorized edit" }),
                &fixture.config,
                1_780_000_010_000,
            )
            .await,
        Err(SdkError::Mls { code: "not_admin", .. })
    ));
    assert!(matches!(
        engine.avatar_change_json(&group_id, Some("prep-unauth"), 1_780_000_010_000).await,
        Err(SdkError::Mls { code: "not_admin", .. })
    ));

    Ok(())
}
