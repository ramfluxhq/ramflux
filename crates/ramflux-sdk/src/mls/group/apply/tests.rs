// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::*;
use ramflux_crypto::large_group::{
    EnvAuth, EnvHeader, Envelope, Lifecycle, LogView, RollKind, SKEW_MS, TAG_SLOTS,
    empty_ban_set_hash,
};

fn seeded_group(group_id: [u8; 32], joined_at_ms: u64) -> GroupRow {
    GroupRow {
        group_id,
        name: "Roll Warning Group".to_owned(),
        description: String::new(),
        host_node_id: "node.test".to_owned(),
        approval: false,
        created_at_ms: joined_at_ms,
        joined_at_ms,
        owner_seed: [3_u8; 32],
        owner_p: [4_u8; 32],
        authority_hash: group_id,
        ban_set_hash: empty_ban_set_hash(&group_id),
        dissolved_seq: None,
        join_pk: vec![5_u8; 32],
        join_sk: [6_u8; 32],
        mention_key: [7_u8; 32],
        epoch: 1,
        log_seq: 10,
        applied_seq: 10,
        te: 1,
        floor_seq: 1,
        leaf_count: 4,
        own_leaf: 0,
        admin: true,
        read_log_seq: 10,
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

fn roll_entry(group_id: [u8; 32], seq: u64, appended_at_ms: u64, te: u32) -> LogView {
    LogView {
        seq,
        appended_at_ms,
        head: [1_u8; 32],
        previous_head: [0_u8; 32],
        host_sig: [2_u8; 64],
        envelope: Envelope {
            header: EnvHeader {
                group_id,
                authority_hash: group_id,
                ban_set_hash: empty_ban_set_hash(&group_id),
                revoke_ban_ids: Vec::new(),
                lifecycle: Lifecycle::None,
                kind: EnvKind::Roll,
                epoch: 1,
                post_id: [0_u8; 16],
                bucket: None,
                tags: [[0_u8; 16]; TAG_SLOTS],
                del_hash: None,
                blob_ref: None,
                welcome_ref: None,
                added_p: Vec::new(),
                added_nonces: Vec::new(),
                removed: Vec::new(),
                join_pk_new: None,
                auth: EnvAuth::Host,
            },
            payload: RollPayload { kind: RollKind::Daily, te, ref_seqs: Vec::new() }.encode(),
        },
        ban_receipt: Vec::new(),
    }
}

#[test]
fn offline_and_post_wake_and_newly_joined_rolls_never_flag_late_roll() {
    let joined_at = 1_700_000_000_000;
    let roll_at = joined_at + 60_000;
    let hours_later = roll_at + 6 * 60 * 60 * 1000;

    // Offline / cold-start / post-sleep first page has no prior live baseline.
    assert!(
        !roll_is_live_withheld(RollCheck {
            baseline: None,
            joined_at_ms: joined_at,
            page_te: 2,
            roll_te: 2,
            entry_seq: 15,
            appended_at_ms: roll_at,
            now_ms: hours_later,
        }),
        "offline or post-suspend catch-up without a prior live baseline must not flag late_roll"
    );

    // Multi-page offline catch-up: baseline head_seq was already >= entry_seq when connected.
    let reconnect_baseline = Some(LiveBaseline { head_seq: 120, since_ms: hours_later });
    assert!(
        !roll_is_live_withheld(RollCheck {
            baseline: reconnect_baseline,
            joined_at_ms: joined_at,
            page_te: 2,
            roll_te: 2,
            entry_seq: 120,
            appended_at_ms: roll_at,
            now_ms: hours_later,
        }),
        "entries up to the reconnect subscription head belong to backlog catch-up"
    );

    // Newly joined member replaying a roll written before join timestamp on prompt post-join sync.
    let late_join = roll_at + 50_000;
    let post_join_baseline = Some(LiveBaseline { head_seq: 10, since_ms: late_join });
    assert!(
        !roll_is_live_withheld(RollCheck {
            baseline: post_join_baseline,
            joined_at_ms: late_join,
            page_te: 2,
            roll_te: 2,
            entry_seq: 15,
            appended_at_ms: roll_at,
            now_ms: late_join + 500,
        }),
        "rolls stamped before join/subscribe delivered promptly must not flag late_roll"
    );

    // Superseded historical token epoch in a multi-epoch backlog (`roll_te < page_te`).
    let live_baseline = Some(LiveBaseline { head_seq: 10, since_ms: joined_at });
    assert!(
        !roll_is_live_withheld(RollCheck {
            baseline: live_baseline,
            joined_at_ms: joined_at,
            page_te: 3,
            roll_te: 2,
            entry_seq: 15,
            appended_at_ms: roll_at,
            now_ms: hours_later,
        }),
        "a superseded historical roll epoch must not flag late_roll"
    );
}

#[test]
fn live_subscribed_session_flags_genuinely_withheld_current_roll() {
    let joined_at = 1_700_000_000_000;
    let baseline_since = joined_at + 10_000;
    let baseline = Some(LiveBaseline { head_seq: 50, since_ms: baseline_since });
    let roll_at = joined_at + 20_000;

    assert!(
        !roll_is_live_withheld(RollCheck {
            baseline,
            joined_at_ms: joined_at,
            page_te: 2,
            roll_te: 2,
            entry_seq: 51,
            appended_at_ms: roll_at,
            now_ms: roll_at + SKEW_MS,
        }),
        "live roll delivered within the 30 s skew budget must stay clean"
    );
    assert!(
        roll_is_live_withheld(RollCheck {
            baseline,
            joined_at_ms: joined_at,
            page_te: 2,
            roll_te: 2,
            entry_seq: 51,
            appended_at_ms: roll_at,
            now_ms: roll_at + SKEW_MS + 1,
        }),
        "live roll withheld past 30 s on an uninterrupted subscribed session must flag late_roll"
    );
    // Negative control against malicious host backdating `appended_at_ms < baseline.since_ms`.
    assert!(
        roll_is_live_withheld(RollCheck {
            baseline,
            joined_at_ms: joined_at,
            page_te: 2,
            roll_te: 2,
            entry_seq: 51,
            appended_at_ms: baseline_since - 5_000,
            now_ms: baseline_since + SKEW_MS + 1,
        }),
        "live roll after subscribed head_seq backdated before since_ms and withheld > 30 s must still flag late_roll"
    );
}

#[test]
fn record_plain_offline_roll_advances_epoch_without_raising_warning()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture =
        crate::client::native_test_support::account::blocking("group-roll-offline", "local")?;
    let client = &fixture.client;
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = super::super::GroupEngine::new(client, runtime);
    let store = engine.store_handle()?;
    let parts =
        Parts { mls: runtime.mls(), store: &store, root: super::super::join::data_root(client)? };
    let group_id = [51_u8; 32];
    let joined_at = 1_700_000_000_000;
    let mut group = seeded_group(group_id, joined_at);
    store.put_group(&group)?;

    let offline_roll = roll_entry(group_id, 11, joined_at + 60_000, 2);
    let offline_now = joined_at + 4 * 60 * 60 * 1000;
    let mut events = Vec::new();
    let mut offline_pass = ReplayPass {
        live_baseline: None,
        page_te: 2,
        now_ms: offline_now,
        read_prompt: true,
        raised_host_unusual: false,
    };
    record_plain(&parts, &mut group, &offline_roll, &mut offline_pass, &mut events)?;
    store.put_group_progress(&group)?;
    assert!(
        !offline_pass.raised_host_unusual,
        "offline roll catch-up must not mark raised_host_unusual"
    );
    assert_eq!(group.te, 2, "roll payload must advance group token epoch");
    assert_eq!(
        store.privacy(&group_id)?.te,
        2,
        "privacy record must bind to the decoded roll token epoch"
    );
    assert!(
        !presentation::has_host_unusual(&store.group(&group_id)?.expect("test: group row")),
        "offline roll catch-up must not persist host_unusual"
    );
    assert!(
        !store.publications(&group_id)?.iter().any(|pub_row| pub_row.event.kind == "warning"),
        "offline roll catch-up must not emit a warning event"
    );
    Ok(())
}

#[test]
fn record_plain_live_withheld_roll_emits_warning_and_heals_on_timely_roll()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture =
        crate::client::native_test_support::account::blocking("group-roll-withheld", "local")?;
    let client = &fixture.client;
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = super::super::GroupEngine::new(client, runtime);
    let store = engine.store_handle()?;
    let parts =
        Parts { mls: runtime.mls(), store: &store, root: super::super::join::data_root(client)? };
    let group_id = [52_u8; 32];
    let joined_at = 1_700_000_000_000;
    let mut group = seeded_group(group_id, joined_at);
    store.put_group(&group)?;
    let mut events = Vec::new();
    let baseline = Some(LiveBaseline { head_seq: 11, since_ms: joined_at });

    let live_roll_at = joined_at + 10_000;
    let withheld_now = live_roll_at + SKEW_MS + 1;
    let withheld_roll = roll_entry(group_id, 12, live_roll_at, 3);
    let mut withheld_pass = ReplayPass {
        live_baseline: baseline,
        page_te: 3,
        now_ms: withheld_now,
        read_prompt: true,
        raised_host_unusual: false,
    };
    record_plain(&parts, &mut group, &withheld_roll, &mut withheld_pass, &mut events)?;
    store.put_group_progress(&group)?;
    assert!(withheld_pass.raised_host_unusual, "live withheld roll must set raised_host_unusual");
    let warning_pubs: Vec<_> = store
        .publications(&group_id)?
        .into_iter()
        .filter(|pub_row| pub_row.event.kind == "warning")
        .collect();
    assert_eq!(warning_pubs.len(), 1, "expected one active warning publication");
    assert_eq!(
        warning_pubs[0].event.body,
        Some(
            json!({ "code": "host_unusual", "params": { "kind": "late_roll" }, "cleared": false })
        ),
        "warning publication must announce cleared=false for late_roll"
    );
    store.clear_publications(&group_id)?;

    let healthy_roll_at = withheld_now + 60_000;
    let healthy_roll = roll_entry(group_id, 13, healthy_roll_at, 4);
    let mut healthy_pass = ReplayPass {
        live_baseline: baseline,
        page_te: 4,
        now_ms: healthy_roll_at + 120,
        read_prompt: true,
        raised_host_unusual: false,
    };
    record_plain(&parts, &mut group, &healthy_roll, &mut healthy_pass, &mut events)?;
    store.put_group_progress(&group)?;
    assert!(!healthy_pass.raised_host_unusual, "timely roll must not raise host_unusual");
    assert!(!presentation::has_host_unusual(&store.group(&group_id)?.expect("test: group row")));
    let cleared_pubs: Vec<_> = store
        .publications(&group_id)?
        .into_iter()
        .filter(|pub_row| pub_row.event.kind == "warning")
        .collect();
    assert_eq!(cleared_pubs.len(), 1, "expected one cleared warning publication");
    assert_eq!(
        cleared_pubs[0].event.body,
        Some(json!({ "code": "host_unusual", "params": { "kind": "late_roll" }, "cleared": true })),
        "recovery must emit warning cleared=true"
    );
    Ok(())
}

#[test]
fn malformed_roll_fails_closed_and_same_turn_or_stalled_read_roll_never_erases_warning()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = crate::client::native_test_support::account::blocking(
        "group-roll-negative-controls",
        "local",
    )?;
    let client = &fixture.client;
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = super::super::GroupEngine::new(client, runtime);
    let store = engine.store_handle()?;
    let parts =
        Parts { mls: runtime.mls(), store: &store, root: super::super::join::data_root(client)? };
    let group_id = [53_u8; 32];
    let joined_at = 1_700_000_000_000;
    let mut group = seeded_group(group_id, joined_at);
    let warned_at = joined_at + 10_000;
    presentation::raise_host_unusual(&store, &mut group, "late_reply", warned_at)?;
    store.put_group(&group)?;

    // 1. Malformed RollPayload must fail closed with bad_request and leave active warning intact.
    let mut malformed = roll_entry(group_id, 11, warned_at + 5_000, 2);
    malformed.envelope.payload = vec![0xff];
    let mut events = Vec::new();
    let mut pass = ReplayPass {
        live_baseline: None,
        page_te: 2,
        now_ms: warned_at + 5_100,
        read_prompt: true,
        raised_host_unusual: false,
    };
    let err = record_plain(&parts, &mut group, &malformed, &mut pass, &mut events)
        .expect_err("malformed RollPayload must fail closed");
    assert!(matches!(err, SdkError::Mls { code: "bad_request", .. }), "got: {err:?}");
    assert!(presentation::has_host_unusual(&group), "malformed roll must not clear host_unusual");

    // 2. Timely Roll in the exact same `now_ms` turn or on a non-prompt read must not erase warning.
    let timely = roll_entry(group_id, 11, warned_at, 2);
    let mut same_turn_pass = ReplayPass {
        live_baseline: None,
        page_te: 2,
        now_ms: warned_at,
        read_prompt: true,
        raised_host_unusual: false,
    };
    record_plain(&parts, &mut group, &timely, &mut same_turn_pass, &mut events)?;
    assert!(
        presentation::has_host_unusual(&group),
        "same-turn timely Roll at identical now_ms must not erase warning"
    );
    let later_timely = roll_entry(group_id, 12, warned_at + 1_000, 3);
    let mut slow_read_pass = ReplayPass {
        live_baseline: None,
        page_te: 3,
        now_ms: warned_at + 1_200,
        read_prompt: false,
        raised_host_unusual: false,
    };
    record_plain(&parts, &mut group, &later_timely, &mut slow_read_pass, &mut events)?;
    assert!(
        presentation::has_host_unusual(&group),
        "timely Roll fetched over a stalled read RPC must not erase warning"
    );
    Ok(())
}
