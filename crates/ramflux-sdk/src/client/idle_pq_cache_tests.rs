// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Eight-device Born-PQ idle cache hit, dirty-view gating, steady-state zero-write-transaction
//! short-circuit, and adversarial negative-control sensitivity proofs.

use crate::bus::readers::AccountReaders;
use crate::client::identity_authority::NativeOperation;
use crate::client::native_test_support::{Fixture, TestResult, watchdog};
use crate::prelude::*;
use serde_json::json;

async fn multi_device_fixture(
    prefix: &str,
    sibling_count: usize,
) -> TestResult<(Fixture, Vec<Fixture>)> {
    let mut primary = Box::pin(Fixture::new(&format!("{prefix}-primary"))).await?;
    let mut siblings = Vec::with_capacity(sibling_count);
    for idx in 1..=sibling_count {
        let sibling = Box::pin(
            primary.enroll_sibling(&format!("{prefix}-sib-{idx}"), &format!("sibling-{idx}")),
        )
        .await?;
        siblings.push(sibling);
    }
    Ok((primary, siblings))
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn eight_device_custody_and_disk_authority_caches_hit_across_advancing_time_and_fail_closed_on_mutations()
-> TestResult {
    watchdog::within(async {
        let (mut primary, _siblings) = multi_device_fixture("pq-cache-8dev", 6).await?;
        let local = primary.client.owned_device_identity()?;
        let anchor = local.root_commitment().to_owned();
        let custody_key = format!("identity/custody/{anchor}");
        let db = primary.client.account_db()?;
        let raw_before =
            db.actor_state_raw(&custody_key)?.ok_or("missing Born-PQ custody actor state")?;
        assert!(
            raw_before.len() > 70_000,
            "Born-PQ custody state must carry real PQ material (got {} bytes)",
            raw_before.len()
        );

        let t0 = crate::custody::network_now()?;
        primary.client.verified_authority_cache.borrow_mut().clear_for_test();
        primary.client.verified_durable_authority.borrow_mut().clear_for_test();

        // Initial cold warm-up populates both caches (1 DB JSON parse + 1 ML-DSA-65 verify + 1 disk decode).
        let initial = primary
            .client
            .current_custody_authority(&anchor, t0)?
            .ok_or("initial custody authority missing")?;
        assert_eq!(initial.envelope().body.devices.len(), 7);
        assert!(primary.client.owned_custody_floor_mismatch(&anchor, &initial, t0)?.is_none());
        let warm_stats = primary.client.verified_authority_cache.borrow().stats();
        assert_eq!(warm_stats.parses, 1, "cold load must parse RetainedAuthority once");
        assert_eq!(warm_stats.verifications, 1, "cold load must verify ML-DSA-65 once");
        assert_eq!(
            primary.client.verified_durable_authority.borrow().stats(),
            (0, 1),
            "cold disk load must decode and verify authority.json once"
        );

        primary.client.verified_authority_cache.borrow_mut().reset_stats();
        primary.client.verified_durable_authority.borrow_mut().reset_stats();

        // Positive Control 1: 30 consecutive calls across advancing Unix seconds (t0 + 1 ..= t0 + 30)
        // perform 0 JSON parses, 0 ML-DSA-65 re-verifications, 0 SQLite VM steps on L1 hits, and 0 disk decodes.
        for delta in 1..=30_u64 {
            let at = t0.saturating_add(delta);
            let (loaded, vm_steps) = db.measure_sqlite_vm_steps(|| {
                let auth = primary.client.current_custody_authority(&anchor, at)?;
                let floor = primary.client.custody_epoch_floor(&anchor)?;
                Ok::<_, SdkError>((auth, floor))
            })?;
            let (auth, floor) = loaded?;
            let auth = auth.ok_or("cached authority missing")?;
            assert_eq!(auth.envelope().body.devices.len(), 7);
            assert!(floor.is_some());
            assert_eq!(
                vm_steps, 0,
                "L1 writer-stamp hit must execute 0 SQLite VM instructions (delta={delta})"
            );
            assert!(primary.client.owned_custody_floor_mismatch(&anchor, &auth, at)?.is_none());
        }
        let steady_stats = primary.client.verified_authority_cache.borrow().stats();
        assert_eq!(steady_stats.parses, 0, "steady-state advancing clock must not re-parse 200 KB JSON");
        assert_eq!(
            steady_stats.verifications, 0,
            "steady-state advancing clock must not re-verify 8-device ML-DSA-65"
        );
        assert_eq!(steady_stats.l1_hits, 30);
        assert_eq!(
            primary.client.verified_durable_authority.borrow().stats(),
            (30, 0),
            "steady-state owned_custody_floor_mismatch must hit disk-stamped PublicAuthorityCache 30/30 times"
        );

        // Positive Control 2: Unrelated AccountDb mutation advances WriterStamp -> hits L2 raw BLAKE3
        // with 0 JSON parses and 0 ML-DSA-65 verifications, then refreshes L1 WriterStamp.
        db.persist_actor_state("test/unrelated-progress", &42_u64)?;
        primary.client.verified_authority_cache.borrow_mut().reset_stats();
        let _ = primary
            .client
            .current_custody_authority(&anchor, t0.saturating_add(31))?
            .ok_or("L2 authority missing")?;
        let l2_stats = primary.client.verified_authority_cache.borrow().stats();
        assert_eq!(l2_stats.l2_hits, 1, "unrelated DB write must hit L2 raw-byte hash");
        assert_eq!(l2_stats.parses, 0, "L2 raw-byte hash hit must not deserialize 200 KB JSON");
        assert_eq!(l2_stats.verifications, 0, "L2 hit must not re-run ML-DSA-65 verification");

        // Negative Control 1 (Backwards clock below verified_at fails closed into fresh verify_record):
        assert!(
            primary.client.current_custody_authority(&anchor, 0).is_err(),
            "clock before issued_at must miss cache and fail closed with future-event rejection"
        );

        // Negative Control 2 (Enrolling the 8th device mutates both AccountDb custody and on-disk authority.json;
        // both caches must immediately invalidate, re-parse/verify, and expose the new 8-device epoch):
        let old_epoch = initial.envelope().body.device_set_epoch;
        primary.client.verified_authority_cache.borrow_mut().reset_stats();
        primary.client.verified_durable_authority.borrow_mut().reset_stats();
        let _eighth = Box::pin(primary.enroll_sibling("pq-cache-8dev-sib-7", "sibling-7")).await?;

        let t_after = crate::custody::network_now()?.max(t0.saturating_add(35));
        let refreshed = primary
            .client
            .current_custody_authority(&anchor, t_after)?
            .ok_or("8-device authority missing")?;
        assert_eq!(refreshed.envelope().body.devices.len(), 8);
        assert!(refreshed.envelope().body.device_set_epoch > old_epoch);
        let post_enroll_stats = primary.client.verified_authority_cache.borrow().stats();
        assert!(post_enroll_stats.parses >= 1, "mutated custody row must force fresh JSON parse");
        assert!(
            post_enroll_stats.verifications >= 1,
            "mutated custody row must force fresh ML-DSA-65 verification"
        );
        assert!(
            primary
                .client
                .owned_custody_floor_mismatch(&anchor, &refreshed, t_after)?
                .is_none()
        );
        assert!(
            primary.client.verified_durable_authority.borrow().stats().1 >= 1,
            "updated on-disk authority.json must force PublicAuthorityCache reload"
        );

        // Negative Control 3 (Stale 7-device custody vs newer 8-device on-disk authority.json must trigger
        // owned_custody_floor_mismatch instead of returning a false cache match):
        let mismatch = primary
            .client
            .owned_custody_floor_mismatch(&anchor, &initial, t_after)?
            .ok_or("stale 7-device record against 8-device disk authority must report mismatch")?;
        assert_eq!(mismatch.envelope().body.devices.len(), 8);
        primary.client.require_native_operation(&local, NativeOperation::Sync)?;

        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn eight_device_account_view_dirty_gate_skips_noop_background_captures_and_tracks_every_state_change()
-> TestResult {
    watchdog::within(async {
        let (primary, _siblings) = multi_device_fixture("view-gate-8dev", 7).await?;
        let id = "view-gate-8dev";
        let reference = primary.client.owned_device_identity()?;
        let anchor = primary.manifest.principal_commitment.clone();
        let account = LocalBusAccountState::disconnected(primary.client, primary.config, anchor);
        let mut state = LocalBusDaemonState {
            account_index: None,
            nodes: crate::node::NodeStore::default(),
            config: LocalBusConfig::new(primary.root.0.join("bus.sock"), &primary.root.0),
            accounts: BTreeMap::from([(id.to_owned(), account)]),
            active_account_id: None,
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        };

        let pool = {
            let acct = state.accounts.get(id).ok_or("account")?;
            AccountReaders::start(acct.client.account_db()?, Some(reference))?
        };
        pool.set_account_view(&state, id)?;
        assert_eq!(pool.view_capture_count(), 1);

        let devices_resp = pool
            .request(LocalBusFrame::request(
                "dev-list-1",
                Some(id.to_owned()),
                "device",
                "device.list",
                json!({}),
            ))
            .await?;
        assert_eq!(
            devices_resp["devices"].as_array().map(Vec::len),
            Some(8),
            "published AccountView must include all 8 enrolled devices"
        );

        // Positive Control: 25 consecutive no-op background passes must perform 0 AccountView::capture rebuilds.
        for _ in 0..25 {
            assert!(
                !pool.set_account_view_if_changed(&state, id)?,
                "unchanged state must short-circuit AccountView::capture"
            );
        }
        assert_eq!(pool.view_capture_count(), 1);

        // Negative Control A: AccountDb mutation immediately invalidates AccountViewStamp and rebuilds view.
        {
            let acct = state.accounts.get(id).ok_or("account")?;
            acct.client
                .account_db()?
                .persist_actor_state("account/node-id", &"node-after-db-mutation")?;
        }
        assert!(
            pool.set_account_view_if_changed(&state, id)?,
            "AccountDb write must trigger AccountView::capture"
        );
        assert_eq!(pool.view_capture_count(), 2);
        let status_resp = pool
            .request(LocalBusFrame::request(
                "acct-status-1",
                Some(id.to_owned()),
                "account",
                "account.status",
                json!({}),
            ))
            .await?;
        assert_eq!(status_resp["node_id"], "node-after-db-mutation");
        assert!(!pool.set_account_view_if_changed(&state, id)?);
        assert_eq!(pool.view_capture_count(), 2);

        // Negative Control B: In-memory account state mutation (including timeout / connection_race /
        // last_seen_inbox_seq without any SQLite write) immediately invalidates AccountViewStamp.
        {
            let acct = state.accounts.get_mut(id).ok_or("account")?;
            acct.gateway_config.connection_race = crate::ConnectionRace::Serial;
        }
        assert!(
            pool.set_account_view_if_changed(&state, id)?,
            "in-memory gateway_config change must trigger AccountView::capture"
        );
        assert_eq!(pool.view_capture_count(), 3);
        assert!(!pool.set_account_view_if_changed(&state, id)?);
        assert_eq!(pool.view_capture_count(), 3);

        // Negative Control C: Second same-process AccountDb writer handle committing a write
        // immediately advances the shared AccountWriter.mutation_epoch and invalidates handle #1's
        // WriterStamp and AccountViewStamp!
        {
            let acct = state.accounts.get(id).ok_or("account")?;
            let db1 = acct.client.account_db()?;
            let before_stamp = db1.exclusive_writer_stamp().ok_or("expected exclusive stamp")?;
            let index = acct.client.account_index()?;
            let db2 = AccountDb::open(index, &db1.local_account_id, &db1.copy_current_key())?;
            db2.persist_actor_state("account/node-id", &"node-from-second-writer")?;
            let after_stamp = db1.exclusive_writer_stamp().ok_or("expected exclusive stamp")?;
            assert_ne!(
                before_stamp, after_stamp,
                "same-process second AccountDb writer commit must advance shared AccountWriter mutation_epoch"
            );
        }
        assert!(
            pool.set_account_view_if_changed(&state, id)?,
            "second same-process writer commit must invalidate AccountViewStamp on primary writer"
        );
        assert_eq!(pool.view_capture_count(), 4);
        let status_resp2 = pool
            .request(LocalBusFrame::request(
                "acct-status-2",
                Some(id.to_owned()),
                "account",
                "account.status",
                json!({}),
            ))
            .await?;
        assert_eq!(status_resp2["node_id"], "node-from-second-writer");

        pool.stop().await;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn eight_device_steady_state_self_sync_and_contact_backfill_execute_zero_write_transactions()
-> TestResult {
    watchdog::within(async {
        let (primary, _siblings) = multi_device_fixture("backfill-8dev", 7).await?;
        let peer = Box::pin(Fixture::new("backfill-8dev-peer")).await?;

        // Populate both a real SelfSync register and an accepted contact link so neither path is
        // trivially empty.
        primary.client.change_self_sync(
            "conv-steady-8dev",
            ramflux_protocol::message::SelfSync {
                operation: 6,
                mute: true,
                ..Default::default()
            },
        )?;
        primary.client.persist_identity_directory(&peer.manifest)?;
        let own_root = primary.client.owned_device_identity()?.root_commitment().to_owned();
        primary.client.establish_friend_link(
            "link-steady-1",
            &own_root,
            &peer.manifest.principal_commitment,
        )?;

        // Settle initial contact + block + history + self-sync bootstrap passes
        // (pass 1 scans restrictions, pass 2 stages accepted contacts).
        let mut initial_staged = 0;
        for _ in 0..3 {
            initial_staged += primary.client.stage_contact_backfill_batch()?;
        }
        assert_eq!(initial_staged, 1, "initial passes must stage the new accepted contact once");
        assert_eq!(primary.client.stage_contact_backfill_batch()?, 0);
        assert!(primary.client.contact_backfill_complete()?);
        assert!(primary.client.prepare_self_sync_repair(&primary.config)?.is_none());

        let db = primary.client.account_db()?;

        // Positive Control: 20 consecutive steady-state `prepare_self_sync_repair` and
        // `stage_contact_backfill_batch` + `contact_backfill_complete` ticks must execute
        // ZERO SQLite write-transaction commits and ZERO SQLite VM steps!
        let (steady_res, commits) = db.reject_next_sqlite_commit(|| -> Result<u64, SdkError> {
            let (step_res, vm_steps) = db.measure_sqlite_vm_steps(|| -> Result<(), SdkError> {
                for _ in 0..20 {
                    assert!(primary.client.prepare_self_sync_repair(&primary.config)?.is_none());
                    assert_eq!(primary.client.stage_contact_backfill_batch()?, 0);
                    assert!(primary.client.contact_backfill_complete()?);
                    assert_eq!(primary.client.own_contact_unreachable_sibling_epoch()?, None);
                }
                Ok(())
            })?;
            step_res?;
            Ok(vm_steps)
        })?;
        let vm_steps = steady_res?;
        assert_eq!(
            commits, 0,
            "20 steady-state 8-device backfill + self-sync repair ticks must perform 0 SQLite commits"
        );
        assert_eq!(
            vm_steps, 0,
            "20 steady-state 8-device backfill + self-sync repair ticks must perform 0 SQLite VM steps"
        );

        // Negative Control: Adding a second accepted contact immediately breaks the steady-state
        // short-circuit, resets/advances contact backfill, and commits the new staged own-device copy!
        let peer2 = Box::pin(Fixture::new("backfill-8dev-peer-2")).await?;
        primary.client.persist_identity_directory(&peer2.manifest)?;
        primary.client.establish_friend_link(
            "link-steady-2",
            &own_root,
            &peer2.manifest.principal_commitment,
        )?;
        primary.client.mark_own_contact_backfill_dirty()?;
        assert!(!primary.client.contact_backfill_complete()?);
        let mut dirty_staged = 0;
        for _ in 0..3 {
            dirty_staged += primary.client.stage_contact_backfill_batch()?;
        }
        assert_eq!(
            dirty_staged, 2,
            "dirty contact backfill must break steady-state short-circuit and stage accepted contacts"
        );
        assert_eq!(primary.client.stage_contact_backfill_batch()?, 0);
        assert!(primary.client.contact_backfill_complete()?);
        assert!(primary.client.prepare_self_sync_repair(&primary.config)?.is_none());

        // Returns to 0 commits and 0 VM steps once re-settled.
        let (re_settled, post_commits) = db.reject_next_sqlite_commit(|| {
            db.measure_sqlite_vm_steps(|| -> Result<(), SdkError> {
                assert!(primary.client.prepare_self_sync_repair(&primary.config)?.is_none());
                assert_eq!(primary.client.stage_contact_backfill_batch()?, 0);
                Ok(())
            })
        })?;
        let (inner_ok, post_vm_steps) = re_settled?;
        inner_ok?;
        assert_eq!(post_commits, 0);
        assert_eq!(post_vm_steps, 0);

        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn eight_device_cached_pins_and_steady_manifest_refresh_execute_zero_writes_and_detect_mutations()
-> TestResult {
    watchdog::within(async {
        let (primary, _siblings) = multi_device_fixture("manifest-dedup-8dev", 7).await?;
        let peer = Box::pin(Fixture::new("manifest-dedup-8dev-peer")).await?;
        let own_root = primary.client.owned_device_identity()?.root_commitment().to_owned();
        let peer_root = peer.manifest.principal_commitment.clone();
        let t0 = crate::custody::network_now()?;

        // 1. Precomputed object_hash pin check positive + negative control.
        let (own_verified, own_hash) = primary
            .client
            .current_custody_authority_with_hash(&own_root, t0)?
            .ok_or("own verified authority")?;
        let mut pins = ramflux_crypto::custody::AuthorityPins::default();
        pins.observe(&own_verified)?;
        pins.require_current_with_object_hash(&own_verified, &own_hash)?;
        assert!(
            pins.require_current_with_object_hash(&own_verified, "tampered-object-hash").is_err(),
            "negative control: mismatched precomputed object_hash must fail closed"
        );

        // 2. Initial manifest observation & acceptance populates DB + 30s freshness window.
        let first_instant = std::time::Instant::now();
        let stamped_own = primary.manifest.clone().fetched_from(first_instant);
        let _ = primary.client.accept_fetched_device_manifest(
            stamped_own,
            &own_root,
            "own_device_message",
        )?;
        let stamped_peer = peer.manifest.clone().fetched_from(first_instant);
        let _ = primary.client.accept_fetched_device_manifest(
            stamped_peer,
            &peer_root,
            "head_refresh",
        )?;

        let db = primary.client.account_db()?;
        let stamp_before = db.exclusive_writer_stamp().ok_or("writer stamp")?;

        // Positive Control: Repeated own + peer manifest acceptance & head-refresh persistence
        // within the 30s freshness window must execute ZERO SQLite commits, preserve WriterStamp
        // (keeping L1 caches hot), and still advance in-memory `observed_since`!
        let later_instant = std::time::Instant::now();
        let (dedup_res, dedup_commits) = db.reject_next_sqlite_commit(|| -> Result<(), SdkError> {
            for _ in 0..10 {
                let _ = primary.client.accept_fetched_device_manifest(
                    primary.manifest.clone().fetched_from(later_instant),
                    &own_root,
                    "own_device_message",
                )?;
                primary.client.persist_fetched_identity_directory_at(
                    &peer.manifest,
                    later_instant,
                )?;
            }
            Ok(())
        })?;
        dedup_res?;
        assert_eq!(
            dedup_commits, 0,
            "steady-state unchanged manifest refreshes within 30s must execute 0 SQLite commits"
        );
        assert_eq!(db.exclusive_writer_stamp(), Some(stamp_before));
        assert!(
            primary
                .client
                .native_head_freshness
                .borrow()
                .observed_since(&peer_root, later_instant),
            "deduplicated head refresh must still advance process-local observed_since clock"
        );

        // Negative Control A: Expiring/clearing the 30s persisted dedup window forces a real DB
        // persistence transaction on the next refresh.
        primary.client.native_head_freshness.borrow_mut().clear_persisted_for_test();
        primary.client.persist_fetched_identity_directory_at(
            &peer.manifest,
            std::time::Instant::now(),
        )?;
        let stamp_after_expiry = db.exclusive_writer_stamp().ok_or("writer stamp after expiry")?;
        assert_ne!(
            stamp_before, stamp_after_expiry,
            "negative control: expired 30s dedup window must run full persistence and advance WriterStamp"
        );

        // Negative Control B: Enrolling a new sibling on `peer` changes the manifest bytes and
        // epoch; even inside the 30s window, `persist_fetched_identity_directory_at` MUST detect
        // the change, persist the new 2-device manifest, and advance WriterStamp!
        let mut peer_mut = peer;
        let _peer_sib =
            Box::pin(peer_mut.enroll_sibling("manifest-dedup-peer-sib", "tablet")).await?;
        let stamp_before_peer_change =
            db.exclusive_writer_stamp().ok_or("writer stamp before peer change")?;
        primary.client.persist_fetched_identity_directory_at(
            &peer_mut.manifest,
            std::time::Instant::now(),
        )?;
        let stamp_after_peer_change =
            db.exclusive_writer_stamp().ok_or("writer stamp after peer change")?;
        assert_ne!(
            stamp_before_peer_change, stamp_after_peer_change,
            "negative control: changed peer manifest within 30s must immediately persist"
        );
        let stored_peer = db
            .load_actor_state::<crate::prekey::SdkDeviceManifestResponse>(&format!(
                "identity/manifest-root/{peer_root}"
            ))?
            .ok_or("stored peer manifest")?;
        assert_eq!(stored_peer.devices.len(), 2);

        Ok(())
    })
    .await?
}
