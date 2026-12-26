// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Eight-device background task-courier backfill `EnsureDm` anchor deduplication, foreground
//! `JobRow::Approval` / `JobRow::Ack` queue isolation, and `ActiveReceivePass` yield tests.

use super::eight_device_ack_and_seal::{
    AbortOnDrop, DelayedOfflineSiblingGateway, enroll_routed_sibling, mint_presence_proof,
    native_with_device, purge_prior_event_forwards,
};
use super::*;
use crate::bus::connection_manager::{AccountWork, ConnectionEvent};
use serde_json::json;
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eight_device_backfill_deduplicates_ensure_dm_yields_to_active_receive_and_never_blocks_approval()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(
        eight_device_backfill_receive_yield_body(),
    ))
    .await
    .map_err(|_| invalid("test: eight-device backfill receive-yield closeout exceeded watchdog"))?
}

#[allow(clippy::too_many_lines)]
async fn eight_device_backfill_receive_yield_body() -> Result<(), SdkError> {
    let mut alice_primary = native_with_device("alice", "00_offline_prefix_1", "alice").await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 228)).await?;
    let bob_manifest = bob.manifest()?;
    let mut offline_siblings = Vec::new();
    offline_siblings.push(
        enroll_routed_sibling(&mut alice_primary, "alice_off_2", "00_offline_prefix_2").await?,
    );
    let alice_epoch2_manifest = offline_siblings[0].manifest()?;
    for client in [&alice_primary.client, &offline_siblings[0].client] {
        client.persist_observed_identity_directory_now(&alice_epoch2_manifest)?;
        client.persist_observed_identity_directory_now(&bob_manifest)?;
    }
    bob.client.persist_observed_identity_directory_now(&alice_epoch2_manifest)?;
    bob.client.persist_observed_identity_directory_now(&bob_manifest)?;
    crate::client::native_test_support::mls::ensure_dm_cohort(
        &bob.client,
        &[&alice_primary.client, &offline_siblings[0].client],
    )?;
    for idx in 3..=7 {
        offline_siblings.push(
            enroll_routed_sibling(
                &mut alice_primary,
                &format!("alice_off_{idx}"),
                &format!("00_offline_prefix_{idx}"),
            )
            .await?,
        );
    }
    let mut alice_online =
        enroll_routed_sibling(&mut alice_primary, "alice", "zz_online_desktop_8").await?;
    let alice_manifest = alice_online.manifest()?;
    assert_eq!(alice_manifest.devices.len(), 8, "alice must have 8 signed devices");

    let directory = Directory::new(&alice_online, &bob).await?;
    let human_root = alice_manifest.principal_commitment.clone();
    let agent_root = bob_manifest.principal_commitment.clone();
    let dm = ramflux_protocol::message::dm_scope::derive(&human_root, &agent_root)
        .map_err(|error| invalid(&error.to_string()))?;

    for client in std::iter::once(&alice_primary.client)
        .chain(offline_siblings.iter().map(|s| &s.client))
        .chain(std::iter::once(&alice_online.client))
    {
        client.persist_observed_identity_directory_now(&alice_manifest)?;
        client.persist_observed_identity_directory_now(&bob_manifest)?;
        client.establish_friend_link("link:alice-bob", &human_root, &agent_root)?;
        client.account_db()?.persist_client_record(
            "identity",
            "bob",
            &json!({
                "principal_id": "bob",
                "contact_identity_commitment": agent_root,
                "kind": "headless_ai"
            }),
        )?;
        client.account_db()?.persist_client_record(
            "conversation",
            &dm,
            &json!({
                "id": dm,
                "kind": "direct",
                "group_id": null,
                "participants": ["alice", "bob"],
                "participant_roots": [human_root, agent_root],
            }),
        )?;
    }
    {
        let bob_client = &bob.client;
        bob_client.persist_observed_identity_directory_now(&alice_manifest)?;
        bob_client.persist_observed_identity_directory_now(&bob_manifest)?;
        bob_client.establish_friend_link("link:alice-bob", &agent_root, &human_root)?;
        bob_client.account_db()?.persist_client_record(
            "identity",
            "alice",
            &json!({
                "principal_id": "alice",
                "contact_identity_commitment": human_root,
                "kind": "human"
            }),
        )?;
        bob_client.account_db()?.persist_client_record(
            "conversation",
            &dm,
            &json!({
                "id": dm,
                "kind": "direct",
                "group_id": null,
                "participants": ["bob", "alice"],
                "participant_roots": [agent_root, human_root],
            }),
        )?;
    }
    {
        let mut late_joiners = Vec::with_capacity(6);
        for sib in &offline_siblings[1..] {
            late_joiners.push(&sib.client);
        }
        late_joiners.push(&alice_online.client);
        crate::client::native_test_support::mls::add_dm_cohort(
            &alice_primary.client,
            &[&bob.client],
            &late_joiners,
        )?;
    }

    let mut state = super::state(&mut alice_online, &mut bob, &directory)?;
    let alice_online_target = state.accounts["alice"].gateway_config.target_delivery_id.clone();
    let bob_target = state.accounts["bob"].gateway_config.target_delivery_id.clone();

    directory.reinstall_session(&mut state, "alice")?;
    super::message(&mut state, "run-8dev-backfill-receive-yield-prompt").await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == bob_target {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }

    let decision_id = "dec-8dev-backfill-yield-1";
    let task_hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.prx.task.v1",
        &ramflux_protocol::canonical_json_bytes(&(&dm, decision_id))?,
    );
    let task_id = format!("prx-{task_hash}");
    let args_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let (outbound, _outbound_rx) = tokio::sync::mpsc::channel(16);
    let mut conn = crate::bus::state::LocalBusConnectionState::new(1, outbound);
    let _ = crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
        &super::request(
            "bob",
            "mcp.server.add",
            json!({
                "server_id": "ramflux-prx-bridge",
                "command": "prx-http-approval-bridge",
                "tool_name": "prx_pending_approval",
                "capability": "external_tool_invoke",
                "tool_scope": "prx_pending_approval",
                "risk_level": "high"
            }),
        ),
        &mut state,
        &mut conn,
    )?;
    let started = crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
        &super::request(
            "bob",
            "mcp.tool.started",
            json!({
                "server_id": "ramflux-prx-bridge",
                "tool_name": "prx_pending_approval",
                "arguments": {
                    "decision_id": decision_id,
                    "pending_tool": "shell.exec",
                    "arguments_summary": {
                        "account_id": "bob",
                        "conversation_id": dm,
                        "message_id": "msg-8dev-r227-1",
                        "turn_id": "turn-8dev-r227-1",
                        "approval_id": decision_id,
                        "pending_tool": "shell.exec",
                        "arguments_summary": {"cmd": "ls"},
                        "args_hash": args_hash,
                        "risk": "high",
                        "deadline_ms": null
                    },
                    "effect": "high",
                    "call_digest": args_hash,
                    "deadline_ms": null
                },
                "operation_origin": "ai_mcp"
            }),
        ),
        &mut state,
        &mut conn,
    )?
    .response_body;
    let native_approval_id = started["approval"]["approval_id"]
        .as_str()
        .ok_or_else(|| invalid("approval_id"))?
        .to_owned();
    let grant_id = started["approval"]["details"]["requested_grant_id"]
        .as_str()
        .map_or_else(|| format!("grant_{native_approval_id}"), str::to_owned);

    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prop-r227-8dev-v1",
                "assignee": "bob",
                "title": "shell.exec",
                "steps": [{"id": "approval", "title": "shell.exec", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == alice_online_target {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "alice")?;
    let accept_proof = mint_presence_proof(&mut state, "alice", &task_id)?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "alice",
            "task.accept",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "version": 2,
                "presence_proof": accept_proof
            }),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == bob_target {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.update",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "needs-me-r227-8dev-v3",
                "version": 3,
                "state": "needs_me",
                "steps": [{
                    "id": "approval",
                    "title": "shell.exec",
                    "state": "needs_me",
                    "needs_me": {
                        "kind": "approval",
                        "grant_id": grant_id
                    }
                }]
            }),
        ),
        &mut state,
    )
    .await?;

    // Stage two 8-device `EventForwardJob` backfill rows (`v1` and `v3`) plus one 8-device
    // `JobRow::Approval` foreground control row on `bob`.
    let now_unix = crate::time::now_unix_timestamp();
    let (forward_key_1, forward_key_3, approval_key) = {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        purge_prior_event_forwards(bob_account.client.account_db()?)?;
        let history = bob_account.client.task_history(&dm, &task_id)?;
        let v1_carrier =
            history.events.first().ok_or_else(|| invalid("missing v1 task event"))?.carrier.clone();
        let v3_carrier =
            history.events.last().ok_or_else(|| invalid("missing v3 task event"))?.carrier.clone();
        let fk1 = "task/forward/event/r227-v1".to_owned();
        let fk3 = "task/forward/event/r227-v3".to_owned();
        {
            let db = bob_account.client.account_db()?;
            db.persist_actor_state(
                &fk1,
                &crate::client::task::control::EventForwardJob {
                    carrier_base64: ramflux_protocol::encode_base64url(&v1_carrier.bytes()?),
                    attempts: 0,
                    next_at: 0,
                    created_at: now_unix,
                },
            )?;
            db.persist_actor_state(
                &fk3,
                &crate::client::task::control::EventForwardJob {
                    carrier_base64: ramflux_protocol::encode_base64url(&v3_carrier.bytes()?),
                    attempts: 0,
                    next_at: 0,
                    created_at: now_unix,
                },
            )?;
        }
        crate::bus::dispatch::task_approval::prepare_queue(bob_account);
        let appr_keys =
            bob_account.client.account_db()?.actor_state_key_page("task/approval_out/", 8)?;
        assert_eq!(appr_keys.len(), 1, "expected 1 queued JobRow::Approval");
        (fk1, fk3, appr_keys[0].clone())
    };

    let captured_online = Arc::new(Mutex::new(Vec::new()));
    let (handle, mut session_events) = {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        if let Some(old) = bob_account.connection.take() {
            old.stop().await;
        }
        bob_account.install_test_session(GatewaySessionEngine::with_test_transport(
            bob_account.gateway_config.clone(),
            Box::new(DelayedOfflineSiblingGateway {
                captured_online: Arc::clone(&captured_online),
                stalled_submits: Arc::default(),
                records: vec![alice_manifest.clone(), bob_manifest.clone()],
                online_target: alice_online_target.clone(),
                slow_devices: BTreeSet::new(),
                slow_targets: BTreeSet::new(),
                hold_slow_submits: false,
                release_slow: Arc::new(tokio::sync::Notify::new()),
                next_seq: 800,
                responses: VecDeque::new(),
            }),
        ));
        bob_account.ensure_gateway_live().await?;
        let handle = bob_account
            .connection
            .as_ref()
            .ok_or_else(|| invalid("bob connection handle"))?
            .clone();
        (handle.clone(), handle.events())
    };
    while session_events.try_recv().is_ok() {}

    // 1. Negative Control (Principal Material Failure Deduplication):
    //    When `AccountWork::EnsureDm` fails with `NetworkingPending` on an 8-device target set,
    //    `seal_reachable_drafts` must record `(commitment, route)` in `failed_material_scopes`
    //    and dispatch `EnsureDm` ONLY ONCE (not 8 times!).
    let fail_ensure_dm_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let item_fail =
            crate::bus::task_courier_queue::item(&state.accounts["bob"], &approval_key, now_unix)?
                .ok_or_else(|| invalid("approval item for negative control"))?;
        let (work_tx, mut work_rx) = tokio::sync::mpsc::channel(16);
        let context = handle.test_context_with_work(work_tx.clone());
        let writer = crate::bus::couriers::writer::Writer::new(work_tx, context.generation);
        let manifests = vec![alice_manifest.clone(), bob_manifest.clone()];
        let fail_counter = Arc::clone(&fail_ensure_dm_calls);
        let pass_fut = async {
            let res = crate::bus::task_courier_apply::background::test_run_single_pass(
                &context,
                &writer,
                item_fail,
                crate::bus::task_courier::Preparation::Ready {
                    manifests,
                    fetched_after: std::time::Instant::now(),
                },
            )
            .await;
            drop(writer);
            drop(context);
            res
        };
        let writer_fut = async {
            let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
            while let Some(work) = work_rx.recv().await {
                match work {
                    AccountWork::Courier(step) => step.apply(bob_account),
                    AccountWork::EnsureDm { reply, .. } => {
                        fail_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let _ = reply.send(Err(SdkError::NetworkingPending));
                    }
                    _ => {}
                }
            }
            Ok::<_, SdkError>(())
        };
        let (pass_res, writer_res) = tokio::join!(pass_fut, writer_fut);
        writer_res?;
        assert!(!pass_res?, "failed EnsureDm must defer the plan");
        assert_eq!(
            fail_ensure_dm_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "negative control: failing principal EnsureDm must short-circuit remaining 7 sibling devices in 1 call"
        );
        // Reset approval row retry counters for the live worker concurrency proof.
        let db = state.accounts["bob"].client.account_db()?;
        let mut row = db
            .load_actor_state::<serde_json::Value>(&approval_key)?
            .ok_or_else(|| invalid("approval row after negative control"))?;
        row["attempts"] = json!(0);
        row["next_at"] = json!(0);
        db.persist_actor_state(&approval_key, &row)?;
    }

    // 2. Live `background::run` Concurrency, `EnsureDm` Success Deduplication (`24 -> 3`),
    //    & `ActiveReceivePass` Non-Starvation Proof:
    let (completed_tx, mut completed_rx) = tokio::sync::mpsc::channel(16);
    {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        bob_account.test_task_deliveries_applied = Some(completed_tx);
    }
    let item_fk1 =
        crate::bus::task_courier_queue::item(&state.accounts["bob"], &forward_key_1, now_unix)?
            .ok_or_else(|| invalid("item fk1"))?;
    let item_fk3 =
        crate::bus::task_courier_queue::item(&state.accounts["bob"], &forward_key_3, now_unix)?
            .ok_or_else(|| invalid("item fk3"))?;
    let item_appr =
        crate::bus::task_courier_queue::item(&state.accounts["bob"], &approval_key, now_unix)?
            .ok_or_else(|| invalid("item appr"))?;

    let active_receive = handle.enter_receive_pass();
    assert!(handle.is_receive_pass_active(), "ActiveReceivePass must mark receive pass active");

    let (queue, receivers) = crate::bus::task_courier_apply::background::Queue::new();
    let session_gen = handle.generation();
    let ready = || crate::bus::task_courier::Preparation::Ready {
        manifests: vec![alice_manifest.clone(), bob_manifest.clone()],
        fetched_after: std::time::Instant::now(),
    };
    // Enqueue TWO 8-device background backfills AHEAD of the foreground approval!
    queue.enqueue(item_fk1, ready(), session_gen);
    queue.enqueue(item_fk3, ready(), session_gen);
    queue.enqueue(item_appr, ready(), session_gen);

    let (work_tx, mut work_rx) = tokio::sync::mpsc::channel(32);
    let worker_ctx = handle.test_context_with_work(work_tx.clone());
    let (stop_writer_tx, mut stop_writer_rx) = tokio::sync::oneshot::channel::<()>();
    let ensure_dm_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ensure_dm_counter = Arc::clone(&ensure_dm_calls);

    let worker_task = AbortOnDrop(tokio::spawn(crate::bus::task_courier_apply::background::run(
        worker_ctx,
        work_tx.into(),
        Arc::new(receivers),
    )));

    let test_assertions = async {
        // While `ActiveReceivePass` is held:
        // (a) `CallClass::Bulk` `Resume` RPC on `SessionHost` completes immediately with 0 contention.
        let resumed_entries = handle
            .call(
                move |engine| Box::pin(engine.resume_authoritative_after(0, 64)),
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await?;
        assert_eq!(resumed_entries.len(), 0);

        // (b) Foreground `JobRow::Approval` bypasses both queued `EventForward` backfills and
        //     completes all 8 device targets using only ONE `EnsureDm` call (`8 -> 1`).
        let first_completed = completed_rx
            .recv()
            .await
            .ok_or_else(|| invalid("expected foreground approval completion during receive"))?;
        assert_eq!(
            first_completed, approval_key,
            "foreground JobRow::Approval must bypass queued EventForward backfills while ActiveReceivePass is active"
        );
        assert_eq!(
            ensure_dm_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "8-device JobRow::Approval must deduplicate EnsureDm to 1 call per principal (not 8)"
        );
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            completed_rx.try_recv().is_err(),
            "negative control: background EventForward jobs must stay yielded while ActiveReceivePass is held"
        );
        assert_eq!(
            captured_online.lock().map_err(|_| invalid("captured_online poisoned"))?.len(),
            1,
            "only the 1 foreground Approval envelope for zz_online_desktop_8 may submit during ActiveReceivePass"
        );

        // (c) Dropping `ActiveReceivePass` wakes the single-lane backfill worker immediately;
        //     both 8-device `EventForward` jobs finish cleanly with 1 `EnsureDm` each (`24 -> 3` total).
        drop(active_receive);
        assert!(!handle.is_receive_pass_active());

        let second_completed = completed_rx
            .recv()
            .await
            .ok_or_else(|| invalid("expected first EventForward completion after receive idle"))?;
        let third_completed = completed_rx
            .recv()
            .await
            .ok_or_else(|| invalid("expected second EventForward completion after receive idle"))?;
        assert_eq!(
            BTreeSet::from([second_completed, third_completed]),
            BTreeSet::from([forward_key_1.clone(), forward_key_3.clone()]),
            "both yielded EventForward backfills must complete once ActiveReceivePass finishes"
        );
        assert_eq!(
            ensure_dm_calls.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "three 8-device plans (24 target drafts for alice) must issue only 3 total EnsureDm calls (1 per plan)"
        );
        assert_eq!(
            captured_online.lock().map_err(|_| invalid("captured_online poisoned"))?.len(),
            3,
            "zz_online_desktop_8 must receive 1 Approval + 2 EventForward envelopes across the 3 plans"
        );
        let _ = stop_writer_tx.send(());
        Ok::<_, SdkError>(())
    };

    let writer_loop = async {
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_writer_rx => break,
                maybe_work = work_rx.recv() => {
                    let Some(work) = maybe_work else { break };
                    match work {
                        AccountWork::Courier(step) => step.apply(bob_account),
                        AccountWork::EnsureDm { reply, .. } => {
                            ensure_dm_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let _ = reply.send(Ok(()));
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok::<_, SdkError>(())
    };

    let (assert_res, writer_res) = tokio::join!(test_assertions, writer_loop);
    writer_res?;
    assert_res?;
    drop(worker_task);

    while let Ok(ev) = session_events.try_recv() {
        assert!(
            !matches!(ev, ConnectionEvent::Disconnected { .. }),
            "background backfill yield must trigger zero SessionClient disconnects, saw {ev:?}"
        );
    }
    assert_eq!(
        state.accounts["bob"]
            .client
            .account_db()?
            .actor_state_key_page("task/approval_out/", 8)?
            .len(),
        0
    );
    assert_eq!(
        state.accounts["bob"]
            .client
            .account_db()?
            .actor_state_key_page("task/forward/event/", 8)?
            .len(),
        0
    );

    handle.stop().await;
    Ok(())
}
