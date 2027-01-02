// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Large deferred rescan (> 20s sync budget across 34 entries) watchdog progress renewal,
//! incremental durable cursor checkpointing, and real `AccountRuntime` mailbox admission fairness.

use super::*;
use crate::bus::actor::AccountCommand;
use crate::bus::command_admission::CommandAdmission;
use crate::bus::connection_manager::{AccountWork, receive::test_pass_anchored_until_stalled};
use crate::bus::contact_backpressure::Backpressure;
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

#[tokio::test(flavor = "current_thread")]
async fn thirty_four_deferred_rescan_entries_exceeding_sync_budget_advance_cursor_and_yield_to_foreground_commands()
-> Case {
    LocalSet::new()
        .run_until(Box::pin(crate::bus::connection_manager::tests::watchdog_for(
            WATCHDOG_WALL,
            Box::pin(rescan_progress_and_foreground_fairness_case()),
        )))
        .await
}

async fn rescan_progress_and_foreground_fairness_case() -> Case {
    let mut fixture = Box::pin(Fixture::new("rescan-fairness-34")).await?;
    let gateway = Arc::clone(&fixture.gateway);
    let mut runtime = start_runtime(&mut fixture).await?;
    let (commands_tx, commands_rx) = tokio::sync::mpsc::channel(16);
    runtime.receiver = commands_rx;
    let (outbound_tx, _outbound_rx) = tokio::sync::mpsc::channel(32);

    fill_sealed(&mut fixture, 1, 34).await?;
    let dm_conv = super::super::fixture::direct_conversation(&account_of(&runtime)?.client)?;

    let target = account_of(&runtime)?.target_delivery_id.clone();
    let checkpoint = crate::dm::gateway_receive_cursor_checkpoint_name(&target);
    let now = crate::time::now_unix_timestamp();

    // 1. Adversarial Negative + Positive Control for incremental `advance_scan_cursor` durability:
    {
        let account = account_of(&runtime)?;
        let mut bp = Backpressure::test_seed_due_floor(&account.client, 1, now + 3600)?;
        let initial = bp.scan_cursor(&account.client, 34, now)?;
        assert_eq!(
            initial,
            Some((0, 34)),
            "negative control: un-advanced scan cursor starts from floor - 1 (0)"
        );
        bp.test_note_pending_seq(&account.client, 3)?;
        bp.advance_scan_cursor(&account.client, 16)?;

        let mut reloaded = Backpressure::load(&account.client, now)?;
        assert_eq!(
            reloaded.scan_cursor(&account.client, 34, now)?,
            Some((16, 34)),
            "interrupted rescan must resume from durably committed batch cursor 16 instead of livelocking at 0"
        );
        reloaded.scanned(&account.client, Some(34), 18, now)?;
        assert_eq!(
            reloaded.test_floor(),
            Some(3),
            "finishing remaining range after mid-page interruption must preserve earliest deferred floor"
        );

        let mut full_rescan = Backpressure::test_seed_due_floor(&account.client, 1, now + 3600)?;
        assert_eq!(full_rescan.scan_cursor(&account.client, 34, now)?, Some((0, 34)));
        account.client.set_projection_checkpoint(&checkpoint, "34")?;
    }

    // 2. Negative Control A (Watchdog Sensitivity Proof) + Negative Control B (5s Residence Fence):
    tokio::time::pause();
    {
        let (progress, observed) = crate::bus::connection_manager::receive::Progress::start();
        let stalled_started = tokio::time::Instant::now();
        let stalled = crate::bus::connection_manager::receive::test_until_stalled_probe(
            Duration::from_secs(20),
            observed,
            progress,
        )
        .await;
        assert!(
            stalled.is_err(),
            "negative control: non-advancing rescan must still fail closed with Elapsed at 20s"
        );
        assert!(
            stalled_started.elapsed() >= Duration::from_secs(20)
                && stalled_started.elapsed() <= Duration::from_millis(20_050),
            "expected ~20s stall elapsed, got {:?}",
            stalled_started.elapsed()
        );

        // Negative Control B: An unserviced foreground command left queued in `AccountRuntime`
        // without actor turn execution for 5s MUST fail with `SdkError::AccountCommandBackpressure`!
        let default_limits = crate::bus::runtime_limits::RuntimeTimeouts::default();
        let expired_admission =
            Arc::new(CommandAdmission::new(tokio::time::Instant::now(), &default_limits));
        let (_expired_tx, expired_rx) = tokio::sync::oneshot::channel();
        tokio::time::advance(default_limits.network_wait + Duration::from_millis(5)).await;
        let expired_outcome = expired_admission.response(expired_rx).await;
        assert!(
            matches!(expired_outcome, Err(SdkError::AccountCommandBackpressure)),
            "negative control: unserviced queued command must expire with AccountCommandBackpressure at 5s"
        );
    }

    // 3. End-to-End 34-entry Rescan (> 20s total duration) + Real `AccountRuntime` Mailbox Commands:
    //    - `sync_budget = 20s`; each of the 34 rescan entries advances virtual time by `800ms`
    //      (`34 * 800ms = 27.2s > 20.0s` sync budget!).
    //    - Every 6 rescan entries, enqueue a REAL `AccountCommand` (`"message.read"`) into
    //      `runtime.receiver` (`commands_tx`) + `runtime.command_waiting`, then drive the real
    //      `runtime.prepare_until_command()` -> `runtime.queued_command(&mut checkpoints)` ->
    //      `runtime.apply(cmd)` -> `admission.response(reply_rx)`!
    let handle = account_of(&runtime)?.connection.clone().ok_or("handle")?;
    let generation = handle.generation();
    let work = runtime.connection_sender.clone();
    let sync_budget = Duration::from_secs(20);
    let foreground_limits = crate::bus::runtime_limits::RuntimeTimeouts::default();
    let pass_started = tokio::time::Instant::now();

    let mut pass = tokio::task::spawn_local(async move {
        test_pass_anchored_until_stalled(
            &handle,
            &work,
            generation,
            ReceiveTrigger::Tick,
            sync_budget,
            Duration::from_secs(8),
        )
        .await
    });

    let mut apply_steps = 0usize;
    let mut observed_mid_cursors = Vec::new();
    let mut foreground_served = 0usize;
    let mut checkpoints = 0_u8;

    loop {
        tokio::select! {
            biased;
            outcome = &mut pass => {
                let inner = outcome?.map_err(|_| "rescan hit false deadline_expired (Elapsed)")?;
                let (more, paused) = inner?;
                assert!(!more, "single-page 34-entry rescan must drain with no remaining pages");
                assert!(!paused, "rescan must complete without pausing");
                break;
            }
            item = runtime.recv_connection_work() => {
                let item = item.ok_or("connection_work closed")?;
                let is_apply = matches!(&item, AccountWork::ApplyPage { .. })
                    || matches!(
                        &item,
                        AccountWork::Stamped { work, .. } if matches!(**work, AccountWork::ApplyPage { .. })
                    );
                if is_apply && apply_steps.is_multiple_of(6) && apply_steps > 0 {
                    // Enqueue a real foreground command BEFORE applying this 800ms rescan entry
                    // so the command genuinely waits across a real rescan item turn!
                    let admitted_at = tokio::time::Instant::now();
                    let admission = Arc::new(CommandAdmission::new(admitted_at, &foreground_limits));
                    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                    runtime.command_waiting.fetch_add(1, Ordering::AcqRel);
                    // Reset transient host generation to None to exercise `refresh_transient_host`
                    // foreground-command deferral inside `prepare_until_command`!
                    runtime.transient = super::super::super::TransientHost::default();
                    commands_tx.send(AccountCommand {
                        admission: Some(Arc::clone(&admission)),
                        private: None,
                        request: LocalBusFrame::request(
                            format!("fg-read-{apply_steps}"),
                            Some("sender".into()),
                            "conversation",
                            "message.read",
                            serde_json::json!({ "conversation_id": dm_conv }),
                        ),
                        connection_id: 1,
                        topics: BTreeSet::new(),
                        attended: true,
                        nodes: None,
                        outbound: outbound_tx.clone().into(),
                        reply: Some(reply_tx),
                    }).await?;

                    apply_steps += 1;
                    tokio::time::advance(Duration::from_millis(800)).await;
                    runtime.apply_connection_work(item).await?;

                    // Drive the real AccountRuntime turn loop (`prepare_until_command` ->
                    // `queued_command` -> `apply`) and verify `admission.response(reply_rx)`!
                    let prepared = Box::pin(runtime.prepare_until_command()).await?;
                    assert!(prepared.is_some(), "AccountRuntime prepare_until_command must stay open");
                    assert!(
                        runtime.transient.generation.is_none(),
                        "prepare_until_command must defer refresh_transient_host while a foreground command is waiting"
                    );
                    let taken = runtime
                        .queued_command(&mut checkpoints)
                        .ok_or("waiting foreground command must bypass 8-checkpoint gate")?;
                    assert!(
                        !Box::pin(runtime.apply(taken)).await?,
                        "message.read must not stop actor"
                    );
                    while !runtime.publications.is_empty() {
                        runtime.advance_publications()?;
                        tokio::task::yield_now().await;
                    }
                    let actor_reply = admission.response(reply_rx).await?;
                    assert!(
                        actor_reply.body["messages"].is_array() || actor_reply.body.is_object(),
                        "real foreground message.read command must return valid body during 34-entry rescan"
                    );
                    assert!(
                        admitted_at.elapsed() < foreground_limits.network_wait,
                        "real foreground command residence ({:?}) must stay strictly below 5s",
                        admitted_at.elapsed()
                    );
                    assert_eq!(
                        runtime.command_waiting.load(Ordering::Acquire),
                        0,
                        "note_command_taken must decrement command_waiting back to 0"
                    );
                    let idle_prepared = Box::pin(runtime.prepare_until_command()).await?;
                    assert!(idle_prepared.is_some(), "idle prepare_until_command must stay open");
                    assert!(
                        runtime.transient.generation.is_some(),
                        "next idle prepare_until_command must refresh transient host generation once foreground queue drains"
                    );
                    foreground_served += 1;
                } else {
                    if is_apply {
                        apply_steps += 1;
                        tokio::time::advance(Duration::from_millis(800)).await;
                    }
                    runtime.apply_connection_work(item).await?;
                }

                if let Some((mid_cursor, mid_until)) = Backpressure::load(&account_of(&runtime)?.client, now)?
                    .scan_cursor(&account_of(&runtime)?.client, 34, now)?
                    && mid_cursor > 0
                    && mid_until == 34
                    && observed_mid_cursors.last().copied() != Some(mid_cursor)
                {
                    observed_mid_cursors.push(mid_cursor);
                }
            }
            () = poll_spawned() => {}
        }
    }

    assert!(
        pass_started.elapsed() >= Duration::from_secs(25),
        "rescan pass must genuinely span > 20s sync budget (elapsed = {:?})",
        pass_started.elapsed()
    );
    assert_eq!(apply_steps, 34, "all 34 deferred rescan entries must be applied in one pass");
    assert!(
        observed_mid_cursors.len() >= 6,
        "incremental batch commits must advance durable scan.cursor multiple times mid-page, saw {observed_mid_cursors:?}"
    );
    assert_eq!(
        foreground_served, 5,
        "all 5 real mailbox foreground commands must succeed through AccountRuntime with 0 backpressure"
    );
    assert!(
        Backpressure::load(&account_of(&runtime)?.client, now)?.is_drained(),
        "Backpressure scan must drain cleanly once all 34 entries finish"
    );
    assert_eq!(snap(&runtime)?.cursor, 34, "receive ledger cursor must settle all 34 entries");
    assert!(snap(&runtime)?.intents.is_empty(), "no unacknowledged ledger intents may remain");
    assert!(
        gateway.lock().map_err(|_| "gateway")?.resumes.contains(&0),
        "rescan must issue authoritative Resume from floor cursor 0"
    );

    runtime.stop_connection().await;
    drop(runtime);
    std::fs::remove_dir_all(fixture.root)?;
    Ok(())
}
