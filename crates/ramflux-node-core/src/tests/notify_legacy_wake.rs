// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Retired wake payloads in the current WAL cannot enter the provider path.
use super::*;
use crate::test_support::notification_authority::NativeScenario;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

fn raw_pending(store: &NotifyRedbStore) -> usize {
    store.notify_wal_pending_counts(20).iter().map(|shard| shard.counts.raw_wake_count).sum()
}

#[test]
fn legacy_pending_wakes_cannot_bypass_new_provider_policy() -> TestResult {
    let temp = tempfile::TempDir::new()?;
    let scenario = NativeScenario::new_with_wal(temp.path())?;
    let (caller, target, mut signed) = scenario.call_wake()?;
    let now = now_unix_seconds();
    signed.body.class = ramflux_protocol::WakeClass::Message;
    signed.body.call_intent_digest = None;
    signed.body.expires_at = now + 600;
    signed.signature = ramflux_crypto::sign_canonical_bytes_with_device_branch(
        &ramflux_protocol::wake_signing_bytes(&signed.body)?,
        &caller.branch,
    );
    let projected = crate::project_wake_v2(&signed, now)?;
    let current =
        scenario.notify.queue_wake_for_async_accept(&target.target, &projected, now, false)?;
    let old = notification_wake("legacy-sentinel-wal", 30);
    scenario.notify.queue_wake_for_async_accept(&target.target, &old, now, false)?;
    let old_raw =
        serde_json::to_vec(&serde_json::json!({"wake": old, "device_delivery_id": target.target}))?;
    let new_raw = serde_json::to_vec(
        &serde_json::json!({"signed_wake": signed, "device_delivery_id": target.target}),
    )?;
    scenario.notify.queue_raw_wakes_for_async_accept_batch(vec![(old_raw, now), (new_raw, now)])?;
    drop(scenario);
    let scenario = NativeScenario::new_with_wal(temp.path())?;
    assert_eq!(raw_pending(&scenario.notify), 2, "current WAL failed to retain both raw fixtures");
    assert_eq!(
        scenario.notify.drop_legacy_pending_wakes()?,
        2,
        "old decoded and raw payloads must close"
    );
    drop(scenario);
    let reopened = NativeScenario::new_with_wal(temp.path())?;
    let state = reopened.notify.load_state()?.ok_or("test: recovered queue missing")?;
    assert!(state.entry("legacy-sentinel-wal").is_none(), "retired wake payload survived reopen");
    let retained = state.entry(&current.queue_id).ok_or("test: current message missing")?;
    assert_eq!(
        retained.expires_at, current.expires_at,
        "cleanup extended the current message deadline"
    );
    assert_eq!(retained.status, NotifyQueueStatus::Pending, "cleanup closed current work");
    assert_eq!(
        raw_pending(&reopened.notify),
        1,
        "cleanup must retain the current signed raw payload"
    );
    assert_eq!(
        state.push_routes(&target.target, now).len(),
        1,
        "cleanup removed the native encrypted route"
    );
    assert!(
        state.provider_credential("apns").is_some(),
        "cleanup removed the independent credential"
    );
    Ok(())
}

#[test]
fn offline_wake_burst_supersedes_pending_wal_releases_work_charges_and_keeps_call_slot_cap()
-> TestResult {
    let temp = tempfile::TempDir::new()?;
    let scenario = NativeScenario::new_with_wal(temp.path())?;
    let (_caller, target, template) = scenario.call_wake()?;
    let now = now_unix_seconds();

    // 1. Positive control: Admit and enqueue 420 distinct signed `WakeV2` `Message` wakes to the
    //    same recipient root (> 340, which previously exhausted the 2048-unit root budget with
    //    `SendAuthorityError::Capacity` / `"call_authority_capacity"` and left 339+ open WAL rows).
    let mut admitted_ids = Vec::with_capacity(420);
    for idx in 0..420_u32 {
        let mut signed = template.clone();
        let mut id_bytes = [0_u8; 16];
        id_bytes[..4].copy_from_slice(&idx.to_le_bytes());
        id_bytes[4] = 0xA5;
        signed.body.wake_id = ramflux_protocol::encode_base64url(id_bytes);
        signed.body.class = ramflux_protocol::WakeClass::Message;
        signed.body.call_intent_digest = None;
        signed.body.source_event_id = format!("msg-{idx}");
        signed.body.created_at = now;
        signed.body.expires_at = now + 86_400;
        signed.signature = ramflux_crypto::sign_canonical_bytes_with_seed(
            &ramflux_protocol::wake_signing_bytes(&signed.body)?,
            [73; 32],
        );
        let projected = crate::project_wake_v2(&signed, now)?;
        let deadline = scenario
            .notify
            .claim_signed_wake(&signed, projected.absolute_expires_at)?
            .ok_or("wake claim unexpectedly terminal")?;
        assert_eq!(deadline, projected.absolute_expires_at);
        scenario.notify.queue_wake_for_async_accept(&target.target, &projected, now, false)?;
        admitted_ids.push((signed, projected));
    }

    // Collapsible `WakeV2` superseding MUST collapse 420 pending WAL entries down to 1 active row!
    let pending_wal_entries: usize = scenario
        .notify
        .notify_wal_pending_counts(4096)
        .iter()
        .map(|shard| shard.counts.queue_entry_count)
        .sum();
    assert_eq!(
        pending_wal_entries, 1,
        "420 unattempted collapsible WakeV2 message wakes for one device must collapse to 1 pending WAL entry"
    );
    let newest_id = &admitted_ids.last().ok_or("empty")?.0.body.wake_id;
    let pending = scenario.notify.pending_entries_without_attempts(10)?;
    assert_eq!(pending.len(), 1);
    assert_eq!(&pending[0].queue_id, newest_id);

    // Negative control A: Replay/dedup memory (`"wake:*"`) in `NOTIFY_WAKE_LEDGER` MUST remain
    // active for superseded wakes — a conflicting mutation with a superseded `wake_id` fails closed!
    let (mut conflicting_replay, _) = admitted_ids[0].clone();
    conflicting_replay.body.expires_at = now + 1_200;
    conflicting_replay.signature = ramflux_crypto::sign_canonical_bytes_with_seed(
        &ramflux_protocol::wake_signing_bytes(&conflicting_replay.body)?,
        [73; 32],
    );
    assert!(
        scenario.notify.claim_signed_wake(&conflicting_replay, now + 1_200).is_err(),
        "superseded wake_id must retain replay/dedup conflict protection until retain_until"
    );

    // Policy-withheld (`Muted`) wake settlement MUST close the remaining active WAL entry too!
    scenario.notify.set_device_policy(
        &target.target,
        "acct-group-1",
        crate::DeviceClass::Desktop,
        true,
    )?;
    assert_eq!(scenario.notify.policy_gate(&pending[0])?, crate::PolicyGate::Withheld);
    let after_mute_entries: usize = scenario
        .notify
        .notify_wal_pending_counts(4096)
        .iter()
        .map(|shard| shard.counts.queue_entry_count)
        .sum();
    assert_eq!(after_mute_entries, 0, "muted/withheld wake must leave pending_wal_entries");
    Ok(())
}

#[test]
fn multishard_raw_wake_withholding_and_call_slot_cap_remain_enforced() -> TestResult {
    let temp = tempfile::TempDir::new()?;
    let scenario = NativeScenario::new_with_wal(temp.path())?;
    let (_caller, target, template) = scenario.call_wake()?;
    let now = now_unix_seconds();

    scenario.notify.set_device_policy(
        &target.target,
        "acct-group-1",
        crate::DeviceClass::Desktop,
        true,
    )?;

    // Multi-shard RawWake settlement & retention reconciliation check (`P1-1`):
    // (a) `policy_gate` (`Withheld`) locates and closes `raw_wakes_by_id` across shards;
    // (b) `sweep_retention` collapses duplicate unattempted `RawWake`s in `raw_wakes_by_id` to 1!
    let mut raw_signed = template.clone();
    raw_signed.body.wake_id = ramflux_protocol::encode_base64url([0x7E_u8; 16]);
    raw_signed.body.class = ramflux_protocol::WakeClass::Message;
    raw_signed.body.call_intent_digest = None;
    raw_signed.body.source_event_id = "msg-raw-muted".into();
    raw_signed.body.created_at = now;
    raw_signed.body.expires_at = now + 86_400;
    raw_signed.signature = ramflux_crypto::sign_canonical_bytes_with_seed(
        &ramflux_protocol::wake_signing_bytes(&raw_signed.body)?,
        [73; 32],
    );
    let raw_bytes = serde_json::to_vec(
        &serde_json::json!({"signed_wake": raw_signed, "device_delivery_id": target.target}),
    )?;
    scenario.notify.queue_raw_wakes_for_async_accept_shard_batch(0, vec![(raw_bytes, now)])?;
    assert_eq!(raw_pending(&scenario.notify), 1);
    let raw_candidates = scenario.notify.pending_entries_without_attempts(10)?;
    assert_eq!(raw_candidates.len(), 1);
    assert_eq!(scenario.notify.policy_gate(&raw_candidates[0])?, crate::PolicyGate::Withheld);
    assert_eq!(
        raw_pending(&scenario.notify),
        0,
        "muted RawWake must be settled and closed across WAL shards on PolicyGate::Withheld"
    );

    scenario.notify.set_device_policy(
        &target.target,
        "acct-group-1",
        crate::DeviceClass::Desktop,
        false,
    )?;
    let mut dup_raws = Vec::new();
    for tag in [0x71_u8, 0x72_u8] {
        let mut s = template.clone();
        s.body.wake_id = ramflux_protocol::encode_base64url([tag; 16]);
        s.body.class = ramflux_protocol::WakeClass::Message;
        s.body.call_intent_digest = None;
        s.body.source_event_id = format!("msg-raw-dup-{tag}");
        s.body.created_at = now;
        s.body.expires_at = now + 86_400;
        s.signature = ramflux_crypto::sign_canonical_bytes_with_seed(
            &ramflux_protocol::wake_signing_bytes(&s.body)?,
            [73; 32],
        );
        dup_raws.push((
            serde_json::to_vec(
                &serde_json::json!({"signed_wake": s, "device_delivery_id": target.target}),
            )?,
            now,
        ));
    }
    scenario.notify.queue_raw_wakes_for_async_accept_shard_batch(0, dup_raws)?;
    assert_eq!(raw_pending(&scenario.notify), 2);
    let _ = scenario.notify.sweep_retention(now + 120)?;
    assert_eq!(
        raw_pending(&scenario.notify),
        1,
        "duplicate collapsible RawWakes must collapse to 1 active row during sweep_retention"
    );

    // Negative control B: Per-call slot budget (`16` notify units / `128 KiB`) MUST still fail
    // closed with `SendAuthorityError::Capacity` when overcharged!
    let root =
        ramflux_protocol::parse_qualified_device_id(&target.target)?.ok_or("qualified target")?.0;
    let slot_db = redb::Database::create(temp.path().join("slot_budget.redb"))?;
    let tx = slot_db.begin_write()?;
    let over_slot = crate::send_authority::charge_resource(
        &tx,
        &root,
        Some("test-call-slot-cap"),
        true,
        "call-over-cap",
        (1024, 17),
    );
    assert!(
        matches!(over_slot, Err(crate::send_authority::SendAuthorityError::Capacity)),
        "per-call notify slot unit cap (16 units) must remain strictly enforced, got {over_slot:?}"
    );
    tx.abort()?;

    Ok(())
}
