// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Inline `grant.approve` / `grant.deny` auto-`task.resolve` convergence and pre-Ack / post-Ack
//! idempotent follow-up `task.resolve` tests with adversarial negative controls.

use super::*;
use serde_json::json;

async fn enroll_routed_sibling(
    primary: &mut Fixture,
    account_label: &str,
    device_id: &str,
) -> Result<Fixture, SdkError> {
    let Some(native) = primary.native.as_mut() else {
        return Err(invalid("primary native fixture missing"));
    };
    std::mem::swap(&mut primary.client, &mut native.client);
    let result = Box::pin(native.enroll_sibling(account_label, device_id)).await;
    std::mem::swap(&mut primary.client, &mut native.client);
    let mut sibling_native =
        result.map_err(|error| invalid(&format!("enroll_sibling failed: {error}")))?;
    let sibling_client = std::mem::take(&mut sibling_native.client);
    Ok(Fixture {
        root: sibling_native.root.0.clone(),
        client: sibling_client,
        id: account_label.to_owned(),
        native: Some(Box::new(sibling_native)),
    })
}

fn mint_presence_proof(
    state: &mut LocalBusDaemonState,
    who: &str,
    reference: &str,
) -> Result<String, SdkError> {
    let minted = crate::bus::dispatch::notification_class::dispatch(
        &super::request(
            who,
            "account.presence.note",
            json!({
                "reference": reference,
                "decision": "approved"
            }),
        ),
        state,
    )?
    .response_body;
    minted["presence_proof"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("missing presence_proof"))
}

#[tokio::test]
async fn inline_grant_approve_and_deny_auto_resolve_needs_me_task_and_accept_idempotent_followup_resolve()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(
        inline_grant_approve_and_deny_body(),
    ))
    .await
    .map_err(|_| invalid("test: inline grant approve/deny auto-resolve exceeded watchdog"))?
}

#[allow(clippy::too_many_lines)]
async fn inline_grant_approve_and_deny_body() -> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 241)).await?;
    let _offline_prefix_1 =
        enroll_routed_sibling(&mut alice, "alice_offline_1", "00_offline_prefix_1").await?;
    let _offline_prefix_2 =
        enroll_routed_sibling(&mut alice, "alice_offline_2", "00_offline_prefix_2").await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 251)).await?;
    let directory = Directory::new(&alice, &bob).await?;
    let mut state = super::state(&mut alice, &mut bob, &directory)?;
    let _entry = super::pending(&mut state, &directory).await?;
    super::contact(&mut state, "bob", "contact.accept", json!({"principal_id": "alice"})).await?;
    directory.reinstall_session(&mut state, "bob")?;
    super::flush(&mut state, "bob").await?;
    directory.reinstall_session(&mut state, "alice")?;
    directory.reinstall_session(&mut state, "bob")?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "alice")?;
    directory.reinstall_session(&mut state, "bob")?;
    let dm = super::direct_thread(&state)?;
    let human_root = super::r2::root(&state, "alice")?;
    let agent_root = super::r2::root(&state, "bob")?;
    for (who, peer, own_root, peer_root) in
        [("alice", "bob", &human_root, &agent_root), ("bob", "alice", &agent_root, &human_root)]
    {
        super::account(&state, who)?.account_db()?.persist_client_record(
            "conversation",
            &dm,
            &json!({
                "id": dm,
                "kind": "direct",
                "group_id": null,
                "participants": [who, peer],
                "participant_roots": [own_root, peer_root],
            }),
        )?;
    }
    for who in ["alice", "bob"] {
        if let Some(mut bob_id) =
            super::account(&state, who)?.account_db()?.client_record("identity", "bob")?
        {
            bob_id["kind"] = json!("headless_ai");
            super::account(&state, who)?
                .account_db()?
                .persist_client_record("identity", "bob", &bob_id)?;
        }
    }

    let (outbound, _rx) = tokio::sync::mpsc::channel(16);
    let mut conn = crate::bus::state::LocalBusConnectionState::new(1, outbound);

    crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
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

    let args_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let started = crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
        &super::request(
            "bob",
            "mcp.tool.started",
            json!({
                "server_id": "ramflux-prx-bridge",
                "tool_name": "prx_pending_approval",
                "arguments": {
                    "decision_id": "dec-inline-approve-1",
                    "pending_tool": "shell.exec",
                    "arguments_summary": {
                        "account_id": "bob",
                        "conversation_id": dm,
                        "message_id": "msg-inline-1",
                        "turn_id": "turn-inline-1",
                        "approval_id": "dec-inline-approve-1",
                        "pending_tool": "shell.exec",
                        "arguments_summary": {"cmd": "echo ok"},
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

    // 1. Drive task `proposed` (v1) -> `accepted` (v2) -> `needs_me` (v3) + TaskApprovalRequest to alice.
    let task_id = "task-inline-grant-approve";
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prx-inline-propose-1",
                "assignee": "bob",
                "title": "shell.exec",
                "steps": [{"id": "approval", "title": "shell.exec", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "alice")?;
    let accept_proof = mint_presence_proof(&mut state, "alice", task_id)?;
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
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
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
                "message_id": "prx-inline-needs-me-3",
                "version": 3,
                "state": "needs_me",
                "steps": [{
                    "id": "approval",
                    "title": "shell.exec",
                    "state": "needs_me",
                    "needs_me": {"kind": "approval", "grant_id": grant_id}
                }]
            }),
        ),
        &mut state,
    )
    .await?;
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }

    let approvals = super::account(&state, "alice")?.task_remote_approvals()?;
    let scoped_id = approvals
        .iter()
        .find_map(|row| {
            (row["task_binding"]["task_id"] == json!(task_id))
                .then(|| row["approval_id"].as_str().map(str::to_owned))
                .flatten()
        })
        .ok_or_else(|| invalid("missing task_approval_<request_id> on alice"))?;
    assert!(scoped_id.starts_with("task_approval_"));

    // 2. Positive 1 (iOS / Android single-call inline TaskCard): call ONLY `grant.approve` +
    // `settle_inline_task_resolve` (exact `daemon.rs` pipeline) without calling `task.resolve`!
    directory.reinstall_session(&mut state, "alice")?;
    let grant_proof = mint_presence_proof(&mut state, "alice", &scoped_id)?;
    let approve_frame = super::request(
        "alice",
        "grant.approve",
        json!({
            "approval_id": scoped_id,
            "presence_proof": grant_proof
        }),
    );
    crate::bus::dispatch::grant_mcp::dispatch_grant_bus_request(
        &approve_frame,
        &mut state,
        &mut conn,
    )?;
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::task_approval::settle_inline_task_resolve(&approve_frame, &mut state)
        .await?;
    assert_eq!(
        super::account(&state, "alice")?.account_db()?.task_state_usage("task/local_pending/")?.0,
        1,
        "settle_inline_task_resolve must stage exactly 1 local_pending resolution intent before Control::Ack"
    );

    // 3. Pre-Ack window (Desktop 2-call race ~1ms before bob's Control::Ack arrives):
    // 3a. Conflicting `"deny"` BEFORE Control::Ack MUST fail closed (`DecisionConsumed`)!
    let pre_ack_conflict = crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "alice",
            "task.resolve",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "desktop-preack-conflict-deny",
                "step_id": "approval",
                "base_revision": 3,
                "target": {"kind": "approval", "grant_id": grant_id},
                "decision_id": scoped_id,
                "decision": "deny"
            }),
        ),
        &mut state,
    )
    .await
    .err();
    assert!(
        matches!(
            pre_ack_conflict,
            Some(SdkError::TaskRefused { reason: crate::TaskRefusalCode::DecisionConsumed, .. })
        ),
        "negative control: pre-Ack conflicting deny must fail closed with DecisionConsumed: {pre_ack_conflict:?}"
    );

    // 3b. Matching `"resume"` BEFORE Control::Ack returns idempotent pending response WITHOUT
    // minting a duplicate second `task/local_pending/` row!
    let pre_ack_followup = crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "alice",
            "task.resolve",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "desktop-preack-followup-resume",
                "step_id": "approval",
                "base_revision": 3,
                "target": {"kind": "approval", "grant_id": grant_id},
                "decision_id": scoped_id,
                "decision": "resume"
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(pre_ack_followup["accepted"], json!(false));
    assert_eq!(pre_ack_followup["pending"], json!(true));
    assert_eq!(
        super::account(&state, "alice")?.account_db()?.task_state_usage("task/local_pending/")?.0,
        1,
        "pre-Ack idempotent task.resolve must not stage a duplicate second local_pending row"
    );

    // 4. Verify `task_approval_transport::prepared_drafts` on alice's REAL queued
    // `TaskApprovalDecision` Job places peer `bob` (`own == false`) at `drafts[0]`
    // strictly ahead of alice's 2 offline own siblings, while still failing closed
    // when the target recipient has no active peer route!
    {
        let alice_manifest = directory
            .records
            .lock()
            .map_err(|_| invalid("directory lock"))?
            .iter()
            .find(|record| record.principal_id == "alice")
            .cloned()
            .ok_or_else(|| invalid("alice manifest"))?;
        let bob_manifest = directory
            .records
            .lock()
            .map_err(|_| invalid("directory lock"))?
            .iter()
            .find(|record| record.principal_id == "bob")
            .cloned()
            .ok_or_else(|| invalid("bob manifest"))?;
        let alice_account = state.accounts.get_mut("alice").ok_or_else(|| invalid("alice"))?;
        let decision_jobs = alice_account
            .client
            .account_db()?
            .task_record_page::<crate::client::task::approval::Job>(
                "task/approval_decision_out/",
                "task/approval_decision_out/",
                10,
            )?;
        let (_, decision_job) =
            decision_jobs.first().ok_or_else(|| invalid("missing queued decision Job"))?;
        let decision_bytes = decision_job.packet.bytes()?;
        alice_account
            .task_prepared_manifests
            .insert(alice_manifest.principal_commitment.clone(), alice_manifest);
        alice_account
            .task_prepared_manifests
            .insert(bob_manifest.principal_commitment.clone(), bob_manifest);
        alice_account.task_prepared_only = true;
        let approval_drafts_res = crate::bus::dispatch::task_approval_transport::prepared_drafts(
            alice_account,
            &dm,
            decision_job.packet.recipient(),
            &decision_bytes,
        );
        let missing_route_res = crate::bus::dispatch::task_approval_transport::prepared_drafts(
            alice_account,
            &dm,
            "missing-peer-principal",
            &decision_bytes,
        );
        alice_account.task_prepared_manifests.clear();
        alice_account.task_prepared_only = false;
        let approval_drafts = approval_drafts_res?;
        assert_eq!(
            approval_drafts.len(),
            3,
            "expected peer bob + 2 own siblings in approval drafts"
        );
        let first_draft = approval_drafts.first().ok_or_else(|| invalid("empty drafts"))?;
        assert!(
            !first_draft.target.own,
            "peer target must be drafts[0] ahead of offline own siblings, got own=true device={}",
            first_draft.target.device
        );
        assert!(
            approval_drafts.iter().skip(1).all(|draft| draft.target.own),
            "own sibling copies must follow peer drafts"
        );
        assert!(
            missing_route_res.is_err(),
            "negative control: missing peer route must fail closed even when own siblings exist"
        );
    }

    // Deliver signed decision + auto-dispatched task.resolve to bob (agent) -> bob moves to
    // `running` AND sends Control::Ack back to alice!
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("alice").ok_or_else(|| invalid("alice"))?,
    )
    .await?;
    directory.reinstall_session(&mut state, "bob")?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
    )
    .await?;
    let bob_after = super::account(&state, "bob")?.task_get(Some(&dm), task_id)?;
    assert_eq!(
        bob_after["state"],
        json!("running"),
        "single-call grant.approve must auto-dispatch task.resolve and transition bob to running: {bob_after}"
    );
    assert!(
        state.accounts["bob"].mcp_grants.contains_key(&grant_id),
        "single-call grant.approve must deliver verified MCP grant to bob"
    );

    // Verify `task_transport::prepared::controls(..., Mode::Ack)` on bob's REAL queued AckJob
    // places the originating requester device at `drafts[0]` ahead of ASCII-earlier offline siblings!
    {
        let mut peer_manifest = directory
            .records
            .lock()
            .map_err(|_| invalid("directory lock"))?
            .iter()
            .find(|record| record.principal_id == "alice")
            .cloned()
            .ok_or_else(|| invalid("alice manifest"))?;
        peer_manifest.devices.sort_by(|left, right| left.device_id.cmp(&right.device_id));
        assert_eq!(
            peer_manifest.devices.first().map(|d| d.device_id.as_str()),
            Some("00_offline_prefix_1"),
            "precondition: offline prefix sibling must sort ahead of online requester device"
        );
        let own_manifest = directory
            .records
            .lock()
            .map_err(|_| invalid("directory lock"))?
            .iter()
            .find(|record| record.principal_id == "bob")
            .cloned()
            .ok_or_else(|| invalid("bob manifest"))?;
        let bob_account = state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?;
        let ack_jobs = bob_account
            .client
            .account_db()?
            .task_record_page::<crate::client::task::control::AckJob>(
                "task/ack/",
                "task/ack/",
                10,
            )?;
        let (_, ack_job) = ack_jobs.first().ok_or_else(|| invalid("missing queued AckJob"))?;
        let ack_carrier = ack_job.ack.original()?;
        let originating_device_id = ack_carrier.device_id.clone();
        assert_ne!(originating_device_id, "00_offline_prefix_1");
        let thread = bob_account
            .client
            .account_db()?
            .client_record("conversation", &dm)?
            .ok_or_else(|| invalid("bob conversation"))?;
        bob_account
            .task_prepared_manifests
            .insert(own_manifest.principal_commitment.clone(), own_manifest);
        bob_account
            .task_prepared_manifests
            .insert(peer_manifest.principal_commitment.clone(), peer_manifest);
        bob_account.task_prepared_only = true;
        let drafts_res = crate::bus::dispatch::task_transport::prepared::controls(
            bob_account,
            &ack_carrier,
            &thread,
            crate::bus::dispatch::task_transport::Mode::Ack(&ack_job.ack),
        );
        bob_account.task_prepared_manifests.clear();
        bob_account.task_prepared_only = false;
        let drafts = drafts_res?;
        assert_eq!(drafts.len(), 3, "all enrolled requester devices must be planned");
        assert_eq!(
            drafts[0].target.device, originating_device_id,
            "Mode::Ack must place the originating requester device at drafts[0] ahead of ASCII-earlier offline siblings"
        );
    }

    // Deliver bob's Control::Ack frames back to alice so alice's local_pending settles into history.events!
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task_transport::drain_confirmations_at(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
        now_unix_timestamp(),
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    assert_eq!(
        super::account(&state, "alice")?.task_get(Some(&dm), task_id)?["state"],
        json!("running"),
        "alice must settle to running upon receiving Control::Ack"
    );

    // 5. Post-Ack idempotent follow-up `task.resolve` from requester succeeds (`accepted == true`)!
    let post_ack_followup = crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "alice",
            "task.resolve",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "desktop-postack-followup-resume",
                "step_id": "approval",
                "base_revision": 3,
                "target": {"kind": "approval", "grant_id": grant_id},
                "decision_id": scoped_id,
                "decision": "resume"
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(post_ack_followup["accepted"], json!(true));
    assert_eq!(post_ack_followup["pending"], json!(false));

    // 6. Negative controls post-Ack:
    // 6a. Non-requester (`bob`, assignee) calling `task.resolve` MUST fail closed (`ActorNotAllowed`)!
    let wrong_actor = crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.resolve",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "bob-unauthorized-resolve",
                "step_id": "approval",
                "base_revision": 3,
                "target": {"kind": "approval", "grant_id": grant_id},
                "decision_id": native_approval_id,
                "decision": "resume"
            }),
        ),
        &mut state,
    )
    .await
    .err();
    assert!(
        matches!(
            wrong_actor,
            Some(SdkError::TaskRefused { reason: crate::TaskRefusalCode::NotRequester, .. })
        ),
        "negative control: non-requester calling task.resolve must fail NotRequester: {wrong_actor:?}"
    );

    // 6b. Conflicting `"deny"` post-Ack MUST fail closed (`DecisionConsumed`)!
    let post_ack_conflict = crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "alice",
            "task.resolve",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "desktop-postack-conflict-deny",
                "step_id": "approval",
                "base_revision": 3,
                "target": {"kind": "approval", "grant_id": grant_id},
                "decision_id": scoped_id,
                "decision": "deny"
            }),
        ),
        &mut state,
    )
    .await
    .err();
    assert!(
        matches!(
            post_ack_conflict,
            Some(SdkError::TaskRefused { reason: crate::TaskRefusalCode::DecisionConsumed, .. })
        ),
        "negative control: post-Ack conflicting deny must fail closed with DecisionConsumed: {post_ack_conflict:?}"
    );

    // 7. Positive 3 (iOS / Android single-call inline `grant.deny` without `task.resolve`):
    let deny_started = crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
        &super::request(
            "bob",
            "mcp.tool.started",
            json!({
                "server_id": "ramflux-prx-bridge",
                "tool_name": "prx_pending_approval",
                "arguments": {
                    "decision_id": "dec-inline-deny-2",
                    "pending_tool": "shell.exec",
                    "arguments_summary": {
                        "account_id": "bob",
                        "conversation_id": dm,
                        "message_id": "msg-inline-2",
                        "turn_id": "turn-inline-2",
                        "approval_id": "dec-inline-deny-2",
                        "pending_tool": "shell.exec",
                        "arguments_summary": {"cmd": "rm -rf /"},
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
    let deny_native_id = deny_started["approval"]["approval_id"]
        .as_str()
        .ok_or_else(|| invalid("deny approval_id"))?
        .to_owned();
    let deny_grant_id = deny_started["approval"]["details"]["requested_grant_id"]
        .as_str()
        .map_or_else(|| format!("grant_{deny_native_id}"), str::to_owned);
    let deny_task_id = "task-inline-grant-deny";
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": deny_task_id,
                "message_id": "prx-inline-propose-2",
                "assignee": "bob",
                "title": "shell.exec",
                "steps": [{"id": "approval", "title": "shell.exec", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "alice",
            "task.accept",
            json!({"conversation_id": dm, "task_id": deny_task_id, "version": 2}),
        ),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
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
                "task_id": deny_task_id,
                "message_id": "prx-inline-needs-me-deny-3",
                "version": 3,
                "state": "needs_me",
                "steps": [{
                    "id": "approval",
                    "title": "shell.exec",
                    "state": "needs_me",
                    "needs_me": {"kind": "approval", "grant_id": deny_grant_id}
                }]
            }),
        ),
        &mut state,
    )
    .await?;
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    let deny_scoped_id = super::account(&state, "alice")?
        .task_remote_approvals()?
        .iter()
        .find_map(|row| {
            (row["task_binding"]["task_id"] == json!(deny_task_id))
                .then(|| row["approval_id"].as_str().map(str::to_owned))
                .flatten()
        })
        .ok_or_else(|| invalid("missing deny task_approval_<request_id> on alice"))?;
    let deny_frame = super::request(
        "alice",
        "grant.deny",
        json!({"approval_id": deny_scoped_id, "reason": "user_denied"}),
    );
    crate::bus::dispatch::grant_mcp::dispatch_grant_bus_request(
        &deny_frame,
        &mut state,
        &mut conn,
    )?;
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::task_approval::settle_inline_task_resolve(&deny_frame, &mut state)
        .await?;
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("alice").ok_or_else(|| invalid("alice"))?,
    )
    .await?;
    directory.reinstall_session(&mut state, "bob")?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
    )
    .await?;
    let bob_denied = super::account(&state, "bob")?.task_get(Some(&dm), deny_task_id)?;
    assert_ne!(
        bob_denied["state"],
        json!("needs_me"),
        "single-call grant.deny must auto-resolve task out of needs_me: {bob_denied}"
    );
    assert!(
        !state.accounts["bob"].mcp_grants.contains_key(&deny_grant_id),
        "denied approval must never install MCP grant on bob"
    );
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task_transport::drain_confirmations_at(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
        now_unix_timestamp(),
    )
    .await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    let followup_deny = crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "alice",
            "task.resolve",
            json!({
                "conversation_id": dm,
                "task_id": deny_task_id,
                "message_id": "desktop-followup-deny-1",
                "step_id": "approval",
                "base_revision": 3,
                "target": {"kind": "approval", "grant_id": deny_grant_id},
                "decision_id": deny_scoped_id,
                "decision": "deny"
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(followup_deny["accepted"], json!(true));
    Ok(())
}
