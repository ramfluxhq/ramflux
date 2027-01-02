// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Multi-device task approval, immediate reaction read-model projection, document attachment
//! projection, and online secondary contact-request visibility regressions.

#![allow(clippy::too_many_lines)]

use super::*;
use crate::attachment_send::listener::Listener;
use ramflux_protocol::large_attachment::QualifiedOwner;
use serde_json::{Value, json};

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

async fn publish_routed_layer_four(fixture: &mut Fixture) -> Result<(), SdkError> {
    let Some(native) = fixture.native.as_mut() else {
        return Err(invalid("native fixture missing"));
    };
    std::mem::swap(&mut fixture.client, &mut native.client);
    let result = Box::pin(
        crate::client::native_test_support::activation_send::tests::publish_layer_four(native),
    )
    .await;
    std::mem::swap(&mut fixture.client, &mut native.client);
    result.map_err(|error| invalid(&format!("publish_layer_four failed: {error}")))
}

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

fn request_with_operation(
    account_id: &str,
    sdk_api: &str,
    method: &str,
    operation_id: &str,
    body: Value,
) -> LocalBusFrame {
    let mut frame = super::request(account_id, method, body);
    frame.sdk_api = sdk_api.to_owned();
    frame.operation_id = Some(operation_id.to_owned());
    frame
}

#[tokio::test]
async fn multidevice_bridge_task_proposal_accept_needs_me_and_decide_lifecycle()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(
        multidevice_bridge_task_proposal_accept_needs_me_and_decide_lifecycle_body(),
    ))
    .await
    .map_err(|_| invalid("test: bridge task lifecycle exceeded watchdog"))?
}

async fn multidevice_bridge_task_proposal_accept_needs_me_and_decide_lifecycle_body()
-> Result<(), SdkError> {
    // Human account has an offline unjoined sibling device in its published manifest!
    let mut human = Box::pin(Fixture::native_named("alice", 141)).await?;
    let _offline_sibling =
        enroll_routed_sibling(&mut human, "alice_offline_phone", "alice_phone_hist").await?;
    let mut agent = Box::pin(Fixture::native_named("bob", 151)).await?;
    let directory = Directory::new(&human, &agent).await?;
    let mut state = super::state(&mut human, &mut agent, &directory)?;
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
    // Mark bob's identity row on alice/bob as headless_ai so resolve_agent_anchor resolves bob's anchor.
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

    // 1. Agent registers MCP bridge tool & starts tool approval.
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

    let decision_id = "dec-r10-approve-1";
    let task_hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.prx.task.v1",
        &ramflux_protocol::canonical_json_bytes(&(&dm, decision_id))?,
    );
    let task_id = format!("prx-{task_hash}");
    let args_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
                        "message_id": "msg-turn-1",
                        "turn_id": "turn-1",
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
    assert_eq!(started["status"], "approval_required");
    let native_approval_id = started["approval"]["approval_id"]
        .as_str()
        .ok_or_else(|| invalid("approval_id"))?
        .to_owned();
    let grant_id = started["approval"]["details"]["requested_grant_id"]
        .as_str()
        .map_or_else(|| format!("grant_{native_approval_id}"), str::to_owned);

    // 2. Agent proposes task (v1) and publishes pending approval WITHOUT explicit "agent" field.
    directory.reinstall_session(&mut state, "bob")?;
    let proposed = crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": "prx-propose-r10-1",
                "assignee": "bob",
                "title": "shell.exec",
                "steps": [{
                    "id": "approval",
                    "title": "shell.exec",
                    "state": "proposed"
                }]
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(proposed["accepted"], true);

    let published = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "bob",
            "agent.approval.publish",
            json!({
                "approval_id": decision_id,
                "conversation_id": dm,
                "session": dm,
                "source": "prx",
                "status": "pending",
                "tool": "shell.exec",
                "preview": "shell.exec",
                "bridge_binding": {
                    "native_approval_id": native_approval_id,
                    "task_id": task_id,
                    "step_id": "approval"
                }
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(
        published["agent"],
        json!(agent_root),
        "published agent.approval record must populate non-empty agent anchor"
    );
    super::account(&state, "alice")?
        .account_db()?
        .persist_actor_state(&format!("agent-approval/{decision_id}"), &published)?;

    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }

    // 3. Human clicks AcceptTaskProposal -> task.accept WITH presence_proof (must strip cleanly!).
    directory.reinstall_session(&mut state, "alice")?;
    let accept_proof = mint_presence_proof(&mut state, "alice", &task_id)?;
    let accepted = crate::bus::dispatch::task::dispatch_task(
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
    .await?
    .response_body;
    assert_eq!(accepted["accepted"], true);
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }

    // 4. Agent open_needs_me -> task.update (v3, needs_me) tolerates offline unjoined human sibling
    // and immediately queues task_approval_out.
    directory.reinstall_session(&mut state, "bob")?;
    let updated = crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.update",
            json!({
                "conversation_id": dm,
                "task_id": task_id,
                "message_id": format!("prx-task-{task_id}-3"),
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
    .await?
    .response_body;
    assert_eq!(updated["accepted"], true);
    assert!(
        super::account(&state, "bob")?.account_db()?.task_state_usage("task/approval_out/")?.0 >= 1,
        "task.update(needs_me) must immediately queue task/approval_out/"
    );

    // Deliver v3 task carrier + task_approval request to online human device.
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
    )
    .await?;
    directory.reinstall_session(&mut state, "alice")?;
    directory.reinstall_session(&mut state, "bob")?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }

    // Negative control 1: contradictory approved=true + decision="denied" must fail closed.
    let contradictory = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({
                "approval_id": decision_id,
                "approved": true,
                "decision": "denied"
            }),
        ),
        &mut state,
    )
    .await;
    assert!(
        contradictory.is_err(),
        "negative control: contradictory approved/decision fields must fail closed"
    );

    // Negative control 2: approved=true without presence_proof must fail closed and leave NeedsMe intact.
    let missing_proof = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({
                "approval_id": decision_id,
                "approved": true
            }),
        ),
        &mut state,
    )
    .await;
    assert!(
        missing_proof.is_err(),
        "negative control: approving authority card without presence_proof must fail closed"
    );
    assert_eq!(
        super::account(&state, "alice")?.task_get(Some(&dm), &task_id)?["state"],
        json!("needs_me")
    );

    // Positive proof: Approve via boolean `approved: true` + valid presence_proof resolves NeedsMe to v4!
    directory.reinstall_session(&mut state, "alice")?;
    let decide_proof = mint_presence_proof(&mut state, "alice", decision_id)?;
    let decided = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({
                "approval_id": decision_id,
                "approved": true,
                "presence_proof": decide_proof
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(decided["decision"], json!("approved"));

    // Deliver approval decision + task.resolve back to agent and prove executor transitions to
    // `running` and mints the verified single-use MCP grant.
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
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
    )
    .await?;
    assert_eq!(
        super::account(&state, "bob")?.task_get(Some(&dm), &task_id)?["state"],
        json!("running"),
        "agent executor must transition NeedsMe task to running upon receiving TaskResolve"
    );
    assert!(
        state.accounts["bob"].mcp_grants.contains_key(&grant_id),
        "agent must mint verified single-use MCP grant after Approve"
    );

    // 5. Positive proof for Deny (`approved: false`) BEFORE task_approval_* arrives at v2 (running):
    // must cleanly cancel the task instead of returning InboundPending/ValidationFailed!
    let deny_id = "dec-r10-deny-1";
    let deny_hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.prx.task.v1",
        &ramflux_protocol::canonical_json_bytes(&(&dm, deny_id))?,
    );
    let deny_task_id = format!("prx-{deny_hash}");
    let deny_started = crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
        &super::request(
            "bob",
            "mcp.tool.started",
            json!({
                "server_id": "ramflux-prx-bridge",
                "tool_name": "prx_pending_approval",
                "arguments": {
                    "decision_id": deny_id,
                    "pending_tool": "shell.exec",
                    "arguments_summary": {
                        "account_id": "bob",
                        "conversation_id": dm,
                        "message_id": "msg-turn-2",
                        "turn_id": "turn-2",
                        "approval_id": deny_id,
                        "pending_tool": "shell.exec",
                        "arguments_summary": {"cmd": "rm"},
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
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": deny_task_id,
                "message_id": "prx-propose-r10-2",
                "assignee": "bob",
                "title": "shell.exec",
                "steps": [{"id": "approval", "title": "shell.exec", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await?;
    let deny_card = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "bob",
            "agent.approval.publish",
            json!({
                "approval_id": deny_id,
                "conversation_id": dm,
                "session": dm,
                "source": "prx",
                "status": "pending",
                "tool": "shell.exec",
                "preview": "shell.exec",
                "bridge_binding": {
                    "native_approval_id": deny_native_id,
                    "task_id": deny_task_id,
                    "step_id": "approval"
                }
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    super::account(&state, "alice")?
        .account_db()?
        .persist_actor_state(&format!("agent-approval/{deny_id}"), &deny_card)?;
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
    directory.reinstall_session(&mut state, "alice")?;
    let _ = super::frames(&directory)?;
    let denied_res = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({
                "approval_id": deny_id,
                "approved": false
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(denied_res["decision"], json!("denied"));
    assert_eq!(
        super::account(&state, "alice")?.task_get(Some(&dm), &deny_task_id)?["state"],
        json!("cancelled"),
        "Deny (approved=false) while awaiting courier packet must cancel task cleanly"
    );

    // 6. Round-11 P0 regression + negative controls: clicking `Approve` (`approved: true`) in the
    // drawer while the bound bridge task is still `proposed` (`version == 1`, BEFORE `TaskApprovalRequest`
    // courier packet exists!) must consume `presence_proof`, dispatch `task.accept`, return `Ok`
    // (`decision: "approved", status: "pending"`) instead of `InboundPending`/`ValidationFailed`,
    // refuse subsequent `Deny` with `approval_already_decided`, and auto-settle `decide_task_approval`
    // + `task.resolve` as soon as the agent opens `needs_me` and delivers `TaskApprovalRequest`.
    let pre_id = "dec-r11-preapprove-1";
    let pre_hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.prx.task.v1",
        &ramflux_protocol::canonical_json_bytes(&(&dm, pre_id))?,
    );
    let pre_task_id = format!("prx-{pre_hash}");
    let pre_started = crate::bus::dispatch::grant_mcp::dispatch_mcp_bus_request(
        &super::request(
            "bob",
            "mcp.tool.started",
            json!({
                "server_id": "ramflux-prx-bridge",
                "tool_name": "prx_pending_approval",
                "arguments": {
                    "decision_id": pre_id,
                    "pending_tool": "shell.exec",
                    "arguments_summary": {
                        "account_id": "bob",
                        "conversation_id": dm,
                        "message_id": "msg-turn-3",
                        "turn_id": "turn-3",
                        "approval_id": pre_id,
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
    let pre_native_id = pre_started["approval"]["approval_id"]
        .as_str()
        .ok_or_else(|| invalid("pre approval_id"))?
        .to_owned();
    let pre_grant_id = format!("grant_{pre_native_id}");
    directory.reinstall_session(&mut state, "bob")?;
    crate::bus::dispatch::task::dispatch_task(
        &super::request(
            "bob",
            "task.propose",
            json!({
                "conversation_id": dm,
                "task_id": pre_task_id,
                "message_id": "prx-propose-r11-3",
                "assignee": "bob",
                "title": "shell.exec",
                "steps": [{"id": "approval", "title": "shell.exec", "state": "proposed"}]
            }),
        ),
        &mut state,
    )
    .await?;
    let pre_card = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "bob",
            "agent.approval.publish",
            json!({
                "approval_id": pre_id,
                "conversation_id": dm,
                "session": dm,
                "source": "prx",
                "status": "pending",
                "tool": "shell.exec",
                "preview": "shell.exec",
                "bridge_binding": {
                    "native_approval_id": pre_native_id,
                    "task_id": pre_task_id,
                    "step_id": "approval"
                }
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    super::account(&state, "alice")?
        .account_db()?
        .persist_actor_state(&format!("agent-approval/{pre_id}"), &pre_card)?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["alice"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "alice", &frame).await?;
        }
    }
    assert_eq!(
        super::account(&state, "alice")?.task_get(Some(&dm), &pre_task_id)?["state"],
        json!("proposed"),
        "precondition: bridge task is still proposed when user opens drawer"
    );

    // Negative control A: drawer Approve on proposed bridge task without presence_proof must fail closed.
    directory.reinstall_session(&mut state, "alice")?;
    let pre_no_proof = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({"approval_id": pre_id, "approved": true}),
        ),
        &mut state,
    )
    .await;
    assert!(
        pre_no_proof.is_err(),
        "negative control: proposed bridge Approve without presence_proof must fail closed"
    );
    assert_eq!(
        super::account(&state, "alice")?.task_get(Some(&dm), &pre_task_id)?["state"],
        json!("proposed"),
        "rejected Approve must not accept proposed task"
    );

    // Positive proof: drawer Approve with presence_proof succeeds immediately (`Ok`, zero ValidationFailed)!
    let pre_proof = mint_presence_proof(&mut state, "alice", pre_id)?;
    directory.reinstall_session(&mut state, "alice")?;
    let pre_decided = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({
                "approval_id": pre_id,
                "approved": true,
                "presence_proof": pre_proof
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(pre_decided["decision"], json!("approved"));
    assert_eq!(pre_decided["status"], json!("pending"));
    assert_eq!(
        super::account(&state, "alice")?.task_get(Some(&dm), &pre_task_id)?["state"],
        json!("running"),
        "proposed bridge Approve must automatically accept proposal to version 2"
    );

    // Negative control B: flipping decision to Deny after pre-approval must fail with approval_already_decided.
    let flip_deny_err = crate::bus::dispatch::agent_activity::dispatch(
        &super::request(
            "alice",
            "agent.approval.decide",
            json!({"approval_id": pre_id, "approved": false}),
        ),
        &mut state,
    )
    .await
    .err();
    assert!(
        matches!(flip_deny_err, Some(SdkError::LocalBusRefused { ref code, .. }) if code == "approval_already_decided"),
        "negative control: conflicting Deny after pre-approval must return approval_already_decided, got {flip_deny_err:?}"
    );

    // Deliver task.accept to bob (agent), open `needs_me` (v3), and drive TaskApprovalRequest to alice.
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
                "task_id": pre_task_id,
                "message_id": "prx-needs-me-r11-3",
                "version": 3,
                "state": "needs_me",
                "steps": [{
                    "id": "approval",
                    "title": "shell.exec",
                    "state": "needs_me",
                    "needs_me": {"kind": "approval", "grant_id": pre_grant_id}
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

    // Auto-settle pre-approved decision on alice and deliver signed MCP grant + task.resolve to bob!
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::agent_approval::settle_preapproved(&mut state, "alice").await?;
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
    crate::bus::dispatch::task_approval::drive(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
    )
    .await?;
    assert_eq!(
        super::account(&state, "bob")?.task_get(Some(&dm), &pre_task_id)?["state"],
        json!("running"),
        "pre-approved bridge task must auto-resolve NeedsMe to running without a second user click"
    );
    assert!(
        state.accounts["bob"].mcp_grants.contains_key(&pre_grant_id),
        "agent must receive verified MCP grant from pre-approved drawer decision"
    );
    Ok(())
}

#[tokio::test]
async fn multidevice_reaction_projects_mine_immediately_under_full_own_copy_queue()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(
        multidevice_reaction_projects_mine_immediately_body(),
    ))
    .await
    .map_err(|_| invalid("test: multidevice reaction test exceeded watchdog"))?
}

async fn multidevice_reaction_projects_mine_immediately_body() -> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 161)).await?;
    let _alice_sibling = enroll_routed_sibling(&mut alice, "alice_tablet", "alice_tab").await?;
    let mut bob = Box::pin(Fixture::native_named("bob", 171)).await?;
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
    let alice_root = super::r2::root(&state, "alice")?;
    let bob_root = super::r2::root(&state, "bob")?;
    for (who, peer, own_root, peer_root) in
        [("alice", "bob", &alice_root, &bob_root), ("bob", "alice", &bob_root, &alice_root)]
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

    let (outbound, _rx) = tokio::sync::mpsc::channel(16);
    let mut conn = crate::bus::state::LocalBusConnectionState::new(1, outbound);

    // Send a generated DM message from alice to bob.
    directory.reinstall_session(&mut state, "alice")?;
    let sent = crate::prelude::dispatch_local_bus_request(
        &request_with_operation(
            "alice",
            "conversation",
            "conversation.send",
            "op-r10-msg-1",
            json!({
                "conversation_id": dm,
                "text": "hello reaction read model"
            }),
        ),
        &mut state,
        &mut conn,
    )
    .await?
    .response_body;
    let message_id = sent["message_id"].as_str().ok_or_else(|| invalid("message_id"))?.to_owned();
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }

    // Pre-saturate alice's `own-device/send/` queue to MAX_PENDING (256) rows!
    {
        let db = super::account(&state, "alice")?.account_db()?;
        let now = now_unix_timestamp();
        for idx in 0..256 {
            db.persist_actor_state(
                &format!("own-device/send/fill-{idx:03}"),
                &json!({
                    "id": format!("fill-{idx:03}"),
                    "conversation_id": dm,
                    "created_at": now,
                    "attempts": 1,
                    "next_at": now + 600,
                    "targets": {},
                    "payload": {"kind": "sent", "body_base64": ""}
                }),
            )?;
        }
    }

    // Call conversation.react on multi-device alice while own-device/send/ is 256/256 full!
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::conversation_mutation::execute(
        &request_with_operation(
            "alice",
            "conversation",
            "conversation.react",
            "op-r10-react-1",
            json!({
                "conversation_id": dm,
                "message_id": message_id,
                "token": "👍",
                "remove": false
            }),
        ),
        state.accounts.get_mut("alice").ok_or_else(|| invalid("alice"))?,
    )
    .await?;

    // Immediately query message.read (`generated_message_view_page`): reactions must NOT be empty
    // and `mine` must be `true`!
    let alice_page = super::account(&state, "alice")?.generated_message_view_page(&dm, None, 20)?;
    let alice_msg = alice_page
        .messages
        .iter()
        .find(|row| row.id == message_id)
        .ok_or_else(|| invalid("alice message view"))?;
    assert_eq!(
        alice_msg.reactions.len(),
        1,
        "local reaction must be immediately visible in message.read even when own-device queue is full"
    );
    assert_eq!(alice_msg.reactions[0].token, "👍");
    assert_eq!(alice_msg.reactions[0].count, 1);
    assert!(alice_msg.reactions[0].mine, "author's own reaction must project mine=true");

    // Negative control 1: Deliver alice's reaction to bob; bob's read model must project mine=false!
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }
    let bob_page = super::account(&state, "bob")?.generated_message_view_page(&dm, None, 20)?;
    let bob_msg = bob_page
        .messages
        .iter()
        .find(|row| row.id == message_id)
        .ok_or_else(|| invalid("bob message view"))?;
    assert_eq!(bob_msg.reactions.len(), 1);
    assert_eq!(bob_msg.reactions[0].token, "👍");
    assert_eq!(bob_msg.reactions[0].count, 1);
    assert!(
        !bob_msg.reactions[0].mine,
        "negative control: peer's reaction must project mine=false on non-author"
    );

    // Negative control 2: Removing reaction (`remove: true`) immediately clears it from alice's read model.
    directory.reinstall_session(&mut state, "alice")?;
    crate::bus::dispatch::conversation_mutation::execute(
        &request_with_operation(
            "alice",
            "conversation",
            "conversation.react",
            "op-r10-react-remove-1",
            json!({
                "conversation_id": dm,
                "message_id": message_id,
                "token": "👍",
                "remove": true
            }),
        ),
        state.accounts.get_mut("alice").ok_or_else(|| invalid("alice"))?,
    )
    .await?;
    let after_remove =
        super::account(&state, "alice")?.generated_message_view_page(&dm, None, 20)?;
    let after_msg = after_remove
        .messages
        .iter()
        .find(|row| row.id == message_id)
        .ok_or_else(|| invalid("alice message view after remove"))?;
    assert!(
        after_msg.reactions.is_empty(),
        "negative control: remove=true must clear reaction immediately in message.read"
    );
    Ok(())
}

#[tokio::test]
async fn dm_pdf_zero_dimensions_projects_bubble_and_headless_agent_imports_without_prior_enable()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(
        Box::pin(dm_pdf_and_headless_import_body()),
    )
    .await
    .map_err(|_| invalid("test: dm pdf & headless import test exceeded watchdog"))?
}

async fn dm_pdf_and_headless_import_body() -> Result<(), SdkError> {
    let mut human = Box::pin(Fixture::native_named("alice", 181)).await?;
    let mut agent = Box::pin(Fixture::native_named("bob", 191)).await?;
    publish_routed_layer_four(&mut human).await?;
    publish_routed_layer_four(&mut agent).await?;
    let directory = Directory::new(&human, &agent).await?;
    let mut state = super::state(&mut human, &mut agent, &directory)?;
    let _entry = super::pending(&mut state, &directory).await?;
    super::contact(&mut state, "bob", "contact.accept", json!({"principal_id": "alice"})).await?;
    super::flush(&mut state, "bob").await?;
    for frame in super::frames(&directory)? {
        super::deliver(&mut state, "alice", &frame).await?;
    }
    let dm = super::direct_thread(&state)?;
    let alice_root = super::r2::root(&state, "alice")?;
    let bob_root = super::r2::root(&state, "bob")?;
    for (who, peer, own_root, peer_root) in
        [("alice", "bob", &alice_root, &bob_root), ("bob", "alice", &bob_root, &alice_root)]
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
        super::account(&state, who)?
            .account_db()?
            .persist_actor_state("account/node-id", &"node-a")?;
        super::account(&state, who)?.pin_contact_home(peer, "node-a")?;
    }

    // Install shared real relay ledger Listener on both sender and receiver.
    let relay_dir = tempfile::tempdir().map_err(SdkError::Io)?;
    let now = u64::try_from(now_unix_timestamp().max(1)).unwrap_or(1);
    let alice_branch = super::account(&state, "alice")?
        .device_branch
        .as_ref()
        .ok_or(SdkError::IdentityRootMissing)?;
    let alice_owner = QualifiedOwner {
        account_anchor: alice_root.clone(),
        device_id: alice_branch.device_id.clone(),
        device_epoch: alice_branch.device_epoch,
        signing_public_key: alice_branch.signing_key.verifying_key().to_bytes(),
        home_node_id: "node-a".into(),
    };
    let bob_branch = super::account(&state, "bob")?
        .device_branch
        .as_ref()
        .ok_or(SdkError::IdentityRootMissing)?;
    let bob_owner = QualifiedOwner {
        account_anchor: bob_root.clone(),
        device_id: bob_branch.device_id.clone(),
        device_epoch: bob_branch.device_epoch,
        signing_public_key: bob_branch.signing_key.verifying_key().to_bytes(),
        home_node_id: "node-a".into(),
    };
    let listener = Arc::new(
        Listener::open_at(relay_dir.path(), alice_owner, now)
            .map_err(|e| invalid(&format!("Listener::open_at: {e}")))?,
    );
    listener.set_reader(bob_owner);
    state.accounts.get_mut("alice").ok_or_else(|| invalid("alice"))?.client.attachment_plane =
        Some(listener.clone());
    state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?.client.attachment_plane =
        Some(listener.clone());

    // Sender (human) enables attachments from node.
    crate::attachment_send::dispatch(
        &super::request("alice", "attachment.enable", json!({"from_node": true})),
        &mut state,
    )
    .await?;

    // Create an isolated HeadlessAi BornAccount to prove ensure_headless_authority auto-bootstraps
    // without prior attachment.enable!
    {
        let mut headless = Box::pin(crate::client::native_test_support::Fixture::headless(
            "qa-bot-attachment",
            "Custodian Human",
        ))
        .await
        .map_err(|e| invalid(&format!("Fixture::headless: {e}")))?;
        headless.client.attachment_plane = Some(listener.clone());
        let mut headless_bus = LocalBusAccountState::disconnected(
            std::mem::take(&mut headless.client),
            headless.config.clone(),
            headless.manifest.principal_commitment.clone(),
        );
        assert!(
            !crate::attachment_send::bus::flag(&headless_bus.client)?,
            "precondition: fresh HeadlessAi account has no attachment.enable config row"
        );
        crate::attachment_send::bus::ensure_headless_authority(&mut headless_bus).await?;
        assert!(
            crate::attachment_send::bus::flag(&headless_bus.client)?,
            "HeadlessAi account must auto-bootstrap relay attachment authority without GUI attachment.enable"
        );
    }

    // Prepare PDF with `width: 0, height: 0, duration_ms: 0` (exact Desktop non-visual document shape).
    let pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    let begun = crate::attachment_send::dispatch(
        &super::request(
            "alice",
            "attachment.prepare.begin",
            json!({
                "operation_id": "op-pdf-prep-1",
                "kind": "dm",
                "peer": "bob",
                "file_name": "report.pdf",
                "mime": "application/pdf"
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    let prepare_id = begun["prepare_id"].as_str().ok_or_else(|| invalid("prepare_id"))?.to_owned();
    let generation = begun["generation"].as_u64().ok_or_else(|| invalid("generation"))?;

    crate::attachment_send::dispatch(
        &super::request(
            "alice",
            "attachment.prepare.chunk",
            json!({
                "prepare_id": prepare_id,
                "generation": generation,
                "offset": 0,
                "data_base64": ramflux_protocol::encode_base64url(pdf_bytes)
            }),
        ),
        &mut state,
    )
    .await?;

    // Negative control: asymmetric partial zero dimensions `(width: 0, height: 480)` MUST fail closed!
    let bad_dims = crate::attachment_send::dispatch(
        &super::request(
            "alice",
            "attachment.prepare.finish",
            json!({
                "prepare_id": prepare_id,
                "generation": generation,
                "plaintext_length": pdf_bytes.len(),
                "plaintext_digest": blake3_hex(pdf_bytes),
                "width": 0,
                "height": 480
            }),
        ),
        &mut state,
    )
    .await
    .map(|res| res.response_body);
    assert!(
        matches!(bad_dims, Err(SdkError::LocalBusRefused { ref code, .. }) if code == "layout_invalid"),
        "negative control: asymmetric (0, 480) dimensions must fail layout_invalid: {bad_dims:?}"
    );

    // Positive proof: symmetric `(width: 0, height: 0, duration_ms: 0)` on PDF normalizes cleanly and finishes!
    let finished = crate::attachment_send::dispatch(
        &super::request(
            "alice",
            "attachment.prepare.finish",
            json!({
                "prepare_id": prepare_id,
                "generation": generation,
                "plaintext_length": pdf_bytes.len(),
                "plaintext_digest": blake3_hex(pdf_bytes),
                "width": 0,
                "height": 0,
                "duration_ms": 0
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    assert_eq!(finished["state"], json!("accepted"));

    let (outbound, _rx) = tokio::sync::mpsc::channel(16);
    let mut conn = crate::bus::state::LocalBusConnectionState::new(1, outbound);

    // Send 1:1 DM PDF with empty caption `text: ""` and verify sender's `message.read` timeline bubble!
    directory.reinstall_session(&mut state, "alice")?;
    let sent_pdf = crate::prelude::dispatch_local_bus_request(
        &request_with_operation(
            "alice",
            "conversation",
            "conversation.send",
            "op-r10-send-pdf-1",
            json!({
                "conversation_id": dm,
                "text": "",
                "prepares": [{"prepare_id": prepare_id}]
            }),
        ),
        &mut state,
        &mut conn,
    )
    .await?
    .response_body;
    let pdf_msg_id =
        sent_pdf["message_id"].as_str().ok_or_else(|| invalid("pdf message_id"))?.to_owned();

    let sender_page =
        super::account(&state, "alice")?.generated_message_view_page(&dm, None, 20)?;
    let pdf_bubble = sender_page
        .messages
        .iter()
        .find(|row| row.id == pdf_msg_id)
        .ok_or_else(|| invalid("sender PDF MessageView bubble missing"))?;
    assert_eq!(pdf_bubble.state, "content");
    assert_eq!(pdf_bubble.kind, "message");
    let Some(ramflux_protocol::message::content::Value::Message(body)) =
        pdf_bubble.content.as_ref().and_then(|c| c.value.as_ref())
    else {
        return Err(invalid("expected Message content on PDF bubble"));
    };
    assert_eq!(body.media.len(), 1);
    assert_eq!(body.media[0].mime_type, "application/pdf");
    assert_eq!(body.media[0].file_name.as_deref(), Some("report.pdf"));

    // Deliver to receiver and verify full attachment.import decrypts exact PDF bytes!
    crate::attachment_send::dispatch(
        &super::request("bob", "attachment.enable", json!({"from_node": true})),
        &mut state,
    )
    .await?;
    for frame in super::frames(&directory)? {
        super::deliver(&mut state, "bob", &frame).await?;
    }
    let import_begun = crate::attachment_send::dispatch(
        &super::request(
            "bob",
            "attachment.import.begin",
            json!({
                "operation_id": "op-bob-import-pdf-1",
                "message_id": pdf_msg_id,
                "index": 0
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    let import_id =
        import_begun["import_id"].as_str().ok_or_else(|| invalid("import_id"))?.to_owned();
    let import_gen =
        import_begun["generation"].as_u64().ok_or_else(|| invalid("import generation"))?;
    crate::bus::account_runtime::attachment_sends::complete_fixture_import(
        state.accounts.get_mut("bob").ok_or_else(|| invalid("bob"))?,
    )
    .await;
    let mut ready_gen = import_gen;
    for _ in 0..200 {
        let status = crate::attachment_send::dispatch(
            &super::request("bob", "attachment.import.status", json!({"import_id": import_id})),
            &mut state,
        )
        .await?
        .response_body;
        if status["state"] == json!("ready") {
            if let Some(generation) = status["generation"].as_u64() {
                ready_gen = generation;
            }
            break;
        }
        tokio::task::yield_now().await;
    }
    let read_chunk = crate::attachment_send::dispatch(
        &super::request(
            "bob",
            "attachment.import.read",
            json!({
                "import_id": import_id,
                "generation": ready_gen,
                "offset": 0,
                "max_bytes": 4096
            }),
        ),
        &mut state,
    )
    .await?
    .response_body;
    let imported_bytes = ramflux_protocol::decode_base64url(
        read_chunk["bytes"]
            .as_str()
            .or_else(|| read_chunk["data_base64"].as_str())
            .ok_or_else(|| invalid(&format!("missing read_chunk bytes: {read_chunk}")))?,
    )
    .map_err(|_| invalid("decode imported pdf"))?;
    assert_eq!(imported_bytes, pdf_bytes, "receiver must decrypt bit-identical PDF bytes");
    Ok(())
}

#[tokio::test]
async fn online_secondary_desktop_surfaces_pending_inbound_contact_request_while_primary_offline()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(
        online_secondary_inbound_contact_request_body(),
    ))
    .await
    .map_err(|_| invalid("test: online secondary contact request test exceeded watchdog"))?
}

async fn online_secondary_inbound_contact_request_body() -> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 201)).await?;
    let mut bob_primary = Box::pin(Fixture::native_named("bob", 211)).await?;
    let mut bob_desktop =
        enroll_routed_sibling(&mut bob_primary, "bob", "bob_desktop_secondary").await?;
    assert!(
        !bob_desktop.client.signs_contact_consent_locally()?,
        "precondition: secondary Desktop must not hold primary consent-signing authority"
    );

    // Build directory with alice and bob's multi-device manifest, mounting ONLY bob_desktop online!
    let directory = Directory::new(&alice, &bob_desktop).await?;
    let mut state = super::state(&mut alice, &mut bob_desktop, &directory)?;
    let alice_root = super::r2::root(&state, "alice")?;

    // Even if auto_accept policy is configured on the secondary Desktop, it lacks PrimaryVault
    // so it must keep the inbound stranger request in `"pending"` state without forging an unsigned accept!
    super::contact(
        &mut state,
        "bob",
        "contact.requests.policy.set",
        json!({"contact_requests": "auto_accept"}),
    )
    .await?;

    assert!(
        super::account(&state, "bob")?.admit_stranger_welcome(&alice_root)?,
        "online authorized secondary Desktop must admit before_consent stranger Welcome"
    );

    // Stranger alice sends friend request; bob_primary is completely offline — deliver frames
    // ONLY to bob_desktop's target_delivery_id!
    directory.reinstall_session(&mut state, "alice")?;
    super::contact(
        &mut state,
        "alice",
        "contact.add",
        json!({"principal_id": "bob", "note": "HELLO_ONLINE_SECONDARY"}),
    )
    .await?;
    let secondary_delivery_id = state.accounts["bob"].gateway_config.target_delivery_id.clone();
    let outbound_frames = super::frames(&directory)?;
    assert!(
        outbound_frames.iter().any(|frame| frame.target_delivery_id == secondary_delivery_id),
        "sender must deliver friend request frame to online secondary Desktop"
    );
    for frame in &outbound_frames {
        if frame.target_delivery_id == secondary_delivery_id {
            directory.reinstall_session(&mut state, "bob")?;
            super::deliver(&mut state, "bob", frame).await?;
        }
    }

    // Negative control: unaccepted stranger DM message is still held before consent on secondary Desktop!
    directory.reinstall_session(&mut state, "alice")?;
    super::message(&mut state, "held-before-primary-consent").await?;
    for entry in super::frames(&directory)? {
        if entry.target_delivery_id == secondary_delivery_id {
            directory.reinstall_session(&mut state, "bob")?;
            assert!(
                super::deliver(&mut state, "bob", &entry).await?.plaintext.is_none(),
                "negative control: pre-consent DM chat message must remain held on secondary Desktop"
            );
        }
    }
    assert_eq!(
        super::account(&state, "bob")?.direct_messages(&super::direct_thread(&state)?)?.len(),
        0,
        "negative control: unaccepted stranger DM must not project into secondary timeline"
    );

    let listed = super::contact(&mut state, "bob", "contact.requests.list", json!({})).await?;
    let inbound = listed["inbound"]
        .as_array()
        .or_else(|| listed["requests"].as_array())
        .ok_or_else(|| invalid(&format!("unexpected contact.requests.list shape: {listed}")))?;
    let matching = inbound
        .iter()
        .find(|row| {
            row["root_commitment"] == json!(alice_root)
                || row["contact_identity_commitment"] == json!(alice_root)
        })
        .ok_or_else(|| {
            invalid(&format!(
                "inbound friend request missing on online secondary Desktop: {listed}"
            ))
        })?;
    assert_eq!(
        matching["state"],
        json!("pending"),
        "online secondary Desktop must surface inbound friend request as pending without unsigned auto-accept"
    );
    assert!(
        !super::account(&state, "bob")?.friend_link_peer_is_accepted(&alice_root)?,
        "negative control: secondary Desktop must not mark friend link accepted before primary signs consent"
    );

    // Negative control: blocking stranger on secondary Desktop closes stranger_welcome_admissible.
    super::account(&state, "bob")?.account_db()?.decide_contact_request(
        &alice_root,
        "inbound",
        matching["request_id"].as_str().ok_or_else(|| invalid("request_id"))?,
        "blocked",
        now_unix_timestamp(),
    )?;
    assert!(
        !super::account(&state, "bob")?.stranger_welcome_admissible(&alice_root)?,
        "negative control: blocked stranger must be refused by stranger_welcome_admissible on secondary"
    );
    Ok(())
}

#[tokio::test]
async fn online_secondary_with_stale_unconsented_outbound_still_surfaces_pending_inbound_request()
-> Result<(), SdkError> {
    crate::client::native_test_support::watchdog::within(Box::pin(
        online_secondary_stale_outbound_inbound_request_body(),
    ))
    .await
    .map_err(|_| invalid("test: secondary stale outbound inbound request exceeded watchdog"))?
}

async fn online_secondary_stale_outbound_inbound_request_body() -> Result<(), SdkError> {
    let mut alice = Box::pin(Fixture::native_named("alice", 221)).await?;
    let mut bob_primary = Box::pin(Fixture::native_named("bob", 231)).await?;
    let mut bob_desktop = enroll_routed_sibling(&mut bob_primary, "bob", "bob_desktop_h5").await?;
    let directory = Directory::new(&alice, &bob_desktop).await?;
    let mut state = super::state(&mut alice, &mut bob_desktop, &directory)?;
    let alice_root = super::r2::root(&state, "alice")?;
    let bob_root = super::r2::root(&state, "bob")?;

    // Reproduce exact warm h5 `qa-desktop-5` state: a pre-existing local `friend_link` (`accepted`)
    // plus an unsigned `"outbound"` `"pending"` ContactRequestRecord created before PrimaryRequired
    // gated secondary `contact.add`, with `updated_at` in the future relative to Alice's `issued_at`.
    let now = now_unix_timestamp();
    {
        let bob_client = super::account(&state, "bob")?;
        bob_client.establish_friend_link("link:stale-secondary-out", &bob_root, &alice_root)?;
        bob_client.account_db()?.persist_contact_request(
            &ramflux_storage::ContactRequestRecord {
                contact_identity_commitment: alice_root.clone(),
                direction: "outbound".into(),
                request_id: "req-stale-out-1".into(),
                principal_id: "alice".into(),
                link_id: "link:stale-secondary-out".into(),
                state: "pending".into(),
                request_json: b"{}".to_vec(),
                expires_at: now.saturating_add(86_400),
                updated_at: now.saturating_add(600),
            },
        )?;
        assert!(
            bob_client.has_unconsented_secondary_outbound(&alice_root)?,
            "precondition: secondary holds unconsented local outbound pending row"
        );
        assert!(
            !bob_client.peer_has_effective_consent(&alice_root)?,
            "precondition: unconsented secondary outbound row must not masquerade as primary consent"
        );
    }

    // Alice (primary mobile device) sends `contact.add` to Bob while Bob's primary phone is offline.
    super::contact(&mut state, "alice", "contact.add", json!({"principal_id": "bob"})).await?;
    directory.reinstall_session(&mut state, "alice")?;
    super::flush(&mut state, "alice").await?;
    for frame in super::frames(&directory)? {
        if frame.target_delivery_id == state.accounts["bob"].gateway_config.target_delivery_id {
            super::deliver(&mut state, "bob", &frame).await?;
        }
    }

    // Bob's online secondary Desktop must surface BOTH the new Inbound Pending request AND the
    // existing Outbound Pending row (never dropping via `friend_link_decided_at` or auto-swallowing
    // into `"accepted"` via unsigned `reciprocal`!).
    let listed = super::contact(&mut state, "bob", "contact.requests.list", json!({})).await?;
    let requests = listed["requests"]
        .as_array()
        .ok_or_else(|| invalid(&format!("missing requests array: {listed}")))?;
    let inbound_row = requests
        .iter()
        .find(|row| {
            row["direction"] == json!("inbound") && row["root_commitment"] == json!(alice_root)
        })
        .ok_or_else(|| {
            invalid(&format!(
                "inbound pending request from Alice missing on secondary Desktop with stale outbound row: {listed}"
            ))
        })?;
    assert_eq!(
        inbound_row["state"],
        json!("pending"),
        "inbound request must remain pending and visible on secondary Desktop"
    );

    // Negative control: secondary Desktop still refuses `contact.accept` without PrimaryVault.
    let accept_err = super::contact(
        &mut state,
        "bob",
        "contact.accept",
        json!({"request_id": inbound_row["request_id"]}),
    )
    .await;
    assert!(
        matches!(accept_err, Err(SdkError::PairingCode("PrimaryRequired"))),
        "negative control: secondary Desktop without PrimaryVault must return PrimaryRequired on contact.accept, got {accept_err:?}"
    );
    Ok(())
}
