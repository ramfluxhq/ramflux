// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The approval courier feeds the existing MCP validator before an executor can resume.
use super::*;
use crate::bus::runtime_tests;
use crate::client::task::Delivery;
use ramflux_protocol::{
    NeedsMe, TaskDecision, TaskEvent, TaskEventBody, TaskResolve, TaskStart, TaskStatus, TaskStep,
    TaskUpdate,
};
use std::sync::Arc;
fn native_account(
    root: ramflux_test_support::TestPath,
    id: &str,
) -> Result<LocalBusAccountState, Box<dyn std::error::Error>> {
    Ok(crate::client::native_test_support::Fixture::blocking_with_principal_at(
        root,
        id,
        &format!("device-{id}"),
        id,
    )?
    .into_bus())
}
#[test]
fn a_remote_requester_approval_round_trip_is_accepted_by_mcp_before_the_agent_resumes()
-> Result<(), Box<dyn std::error::Error>> {
    let root = runtime_tests::root("task-approval-mcp");
    let mut agent = native_account(root.child("agent"), "agent")?;
    let human = native_account(root.child("human"), "human")?;
    open_task(&human, &agent)?;
    let arguments = json!({"command":"echo approved"});
    let hash = ramflux_protocol::hash_base64url(
        ramflux_protocol::domain::MCP_GRANT,
        &ramflux_protocol::canonical_json_bytes(&arguments)?,
    );
    agent.mcp_pending_approvals.insert("approval".into(),LocalMcpApprovalRecord {approval_id:"approval".into(),server_id:"shell".into(),tool_name:"run".into(),capability:McpCapability::RunShell,risk_level:RiskLevel::High,tool_scope:None,confirmation_mode:"remote_app".into(),expires_at:now_unix_timestamp()+300,status:"pending".into(),details:json!({"requested_grant_id":"grant","arguments":arguments,"arguments_hash":hash,"single_use":true,"full_delegation":false})});
    persist_pending_approval(&agent)?;
    queue_requests(&mut agent)?;
    let jobs = agent.client.account_db()?.task_record_page::<Job>(
        "task/approval_out/",
        "task/approval_out/",
        10,
    )?;
    assert_eq!(jobs.len(), 1);
    human.client.accept_task_approval(&jobs[0].1.packet)?;
    let rows = list(&human)?;
    assert_eq!(rows.len(), 1);
    let id = rows[0]["approval_id"].as_str().ok_or("id")?;
    human.client.decide_task_approval(id, true)?;
    let decisions = human.client.account_db()?.task_record_page::<Job>(
        "task/approval_decision_out/",
        "task/approval_decision_out/",
        10,
    )?;
    agent.client.accept_task_approval(&decisions[0].1.packet)?;
    apply_decisions(&mut agent)?;
    assert_applied_approval_is_not_reloaded(&mut agent)?;
    let grant = agent.mcp_grants.get("grant").ok_or("MCP grant not accepted")?;
    assert!(grant.signing_body.task_binding.is_some());
    assert_eq!(grant.signed_by_device_id, "device-human");
    let body = TaskResolve {
        task_id: "task".into(),
        base_revision: 2,
        step_id: "step".into(),
        target: NeedsMe::Approval { grant_id: "grant".into() },
        decision_id: "approval".into(),
        decision: TaskDecision::Resume,
    };
    let d = human.client.device_branch.as_ref().ok_or("device")?;
    let c = human.client.sign_task_event(
        TaskEvent::new(
            "thread".into(),
            TaskEventBody::Resolve(body),
            sdk_device_signed_fields(&d.device_id, ""),
        )?,
        "resolve".into(),
        None,
    )?;
    assert!(
        agent
            .client
            .project_task_message(
                &Delivery {
                    conversation: "thread",
                    message: "resolve",
                    principal: "human",
                    device: &d.device_id,
                    at: now_unix_timestamp()
                },
                &c.bytes()?
            )?
            .ok_or("resolve")?
            .accepted
    );
    assert_eq!(agent.client.task_get(Some("thread"), "task")?["version"], 3);
    agent.client.account_db()?.set_mcp_grant_revoked("grant")?;
    let id = decisions[0].1.packet.id()?;
    agent.client.account_db()?.delete_task_state(&key("approval_applied", &id))?;
    agent.client.account_db()?.delete_task_state(&key("approval_receipt", &id))?;
    agent
        .client
        .account_db()?
        .persist_actor_state(&key("approval_source", &id), &jobs[0].1.packet)?;
    agent
        .client
        .account_db()?
        .persist_actor_state(&key("approval_decision_in", &id), &decisions[0].1.packet)?;
    apply_decisions(&mut agent)?;
    assert!(
        agent.mcp_grants.get("grant").ok_or("consumed grant")?.state.revoked,
        "recovery cannot re-enable a consumed grant"
    );
    drop(agent);
    drop(human);
    Ok(())
}

fn persist_pending_approval(
    agent: &LocalBusAccountState,
) -> Result<(), Box<dyn std::error::Error>> {
    let approval = agent.mcp_pending_approvals.get("approval").ok_or("pending approval")?;
    agent.client.account_db()?.persist_client_record(
        "approval",
        "approval",
        &serde_json::to_value(approval)?,
    )?;
    Ok(())
}

fn assert_applied_approval_is_not_reloaded(
    agent: &mut LocalBusAccountState,
) -> Result<(), Box<dyn std::error::Error>> {
    apply_decisions(agent)?;
    super::super::grant_mcp::hydrate_local_mcp_state(agent)?;
    assert!(
        !agent.mcp_pending_approvals.contains_key("approval"),
        "an applied remote approval must not be resurrected by a durable reload"
    );
    let row = agent
        .client
        .account_db()?
        .client_record("approval", "approval")?
        .ok_or("approval directory row")?;
    assert_eq!(row["status"], "approved");
    Ok(())
}

fn open_task(
    human: &LocalBusAccountState,
    agent: &LocalBusAccountState,
) -> Result<(), Box<dyn std::error::Error>> {
    for (local, remote) in [(agent, human), (human, agent)] {
        local.client.persist_observed_identity_directory_now(
            &crate::client::task::tests::own::manifest(&remote.client)?,
        )?;
        local.client.account_db()?.persist_client_record(
            "conversation",
            "thread",
            &json!({"kind":"direct","participants":["human","agent"]}),
        )?;
    }
    let bodies = [
        TaskEventBody::Start(TaskStart {
            task_id: "task".into(),
            conversation_id: "thread".into(),
            requester: "human".into(),
            assignee: "agent".into(),
            text: "Inspect".into(),
            constraints: None,
        }),
        TaskEventBody::Update(TaskUpdate {
            task_id: "task".into(),
            version: 2,
            state: TaskStatus::NeedsMe,
            steps: vec![TaskStep {
                id: "step".into(),
                title: "Run".into(),
                state: TaskStatus::NeedsMe,
                needs_me: Some(NeedsMe::Approval { grant_id: "grant".into() }),
            }],
            result_ref: None,
            result_summary: None,
        }),
    ];
    for (i, body) in bodies.into_iter().enumerate() {
        let author = if i == 0 { &human } else { &agent };
        let d = author.client.device_branch.as_ref().ok_or("device")?;
        let c = author.client.sign_task_event(
            TaskEvent::new("thread".into(), body, sdk_device_signed_fields(&d.device_id, ""))?,
            format!("event-{i}"),
            None,
        )?;
        for local in [human, agent] {
            assert!(
                local
                    .client
                    .project_task_message(
                        &Delivery {
                            conversation: "thread",
                            message: &c.message_id,
                            principal: &c.principal_id,
                            device: &c.device_id,
                            at: now_unix_timestamp()
                        },
                        &c.bytes()?
                    )?
                    .ok_or("projection")?
                    .accepted
            );
        }
    }

    Ok(())
}

fn stage_remote_shell_decision(
    agent: &mut LocalBusAccountState,
    human: &LocalBusAccountState,
) -> Result<(String, Job), Box<dyn std::error::Error>> {
    let arguments = json!({"command":"echo partial-submitted"});
    let hash = ramflux_protocol::hash_base64url(
        ramflux_protocol::domain::MCP_GRANT,
        &ramflux_protocol::canonical_json_bytes(&arguments)?,
    );
    agent.mcp_pending_approvals.insert(
        "approval".into(),
        LocalMcpApprovalRecord {
            approval_id: "approval".into(),
            server_id: "shell".into(),
            tool_name: "run".into(),
            capability: McpCapability::RunShell,
            risk_level: RiskLevel::High,
            tool_scope: None,
            confirmation_mode: "remote_app".into(),
            expires_at: now_unix_timestamp() + 300,
            status: "pending".into(),
            details: json!({
                "requested_grant_id": "grant",
                "arguments": arguments,
                "arguments_hash": hash,
                "single_use": true,
                "full_delegation": false
            }),
        },
    );
    persist_pending_approval(agent)?;
    queue_requests(agent)?;
    let jobs = agent.client.account_db()?.task_record_page::<Job>(
        "task/approval_out/",
        "task/approval_out/",
        10,
    )?;
    let (_, req_job) = jobs.first().ok_or("missing request job")?;
    human.client.accept_task_approval(&req_job.packet)?;
    let rows = list(human)?;
    let scoped = rows.first().and_then(|r| r["approval_id"].as_str()).ok_or("approval_id")?;
    human.client.decide_task_approval(scoped, true)?;
    let decisions = human.client.account_db()?.task_record_page::<Job>(
        "task/approval_decision_out/",
        "task/approval_decision_out/",
        10,
    )?;
    Ok(decisions.first().cloned().ok_or("missing decision job")?)
}

#[test]
fn record_delivery_false_preserves_submitted_receipt_across_offline_sibling_retries_and_retires_at_exhaustion()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::client::task::approval_retention::{DeliveryReason, DeliveryState};

    let root = runtime_tests::root("task-approval-partial-submitted");
    let mut agent = native_account(root.child("agent"), "agent")?;
    let human = native_account(root.child("human"), "human")?;
    open_task(&human, &agent)?;
    let (storage, decision_job) = stage_remote_shell_decision(&mut agent, &human)?;
    let raw_id = decision_job.packet.id()?;
    let now = now_unix_timestamp();

    // Negative control: while peer has NOT yet received the decision (`Pending`), failed
    // courier passes record `Pending(TransportUnavailable)` and then `Failed(RetryExhausted)` at 8.
    let mut unsubmitted = decision_job.clone();
    record_delivery(&human, &storage, &mut unsubmitted, false, now)?;
    let pending_receipt =
        human.client.task_approval_receipt(&raw_id)?.ok_or("pending receipt missing")?;
    assert_eq!(pending_receipt.delivery_state, DeliveryState::Pending);
    assert_eq!(pending_receipt.reason_code, Some(DeliveryReason::TransportUnavailable));
    unsubmitted.attempts = 7;
    record_delivery(&human, &storage, &mut unsubmitted, false, now)?;
    let exhausted_receipt =
        human.client.task_approval_receipt(&raw_id)?.ok_or("exhausted receipt missing")?;
    assert_eq!(exhausted_receipt.delivery_state, DeliveryState::Failed);
    assert_eq!(exhausted_receipt.reason_code, Some(DeliveryReason::RetryExhausted));

    // Positive proof: once `record_partial_delivery` marks the decision `Submitted` (online
    // peer delivered while offline own siblings defer), subsequent `record_delivery(..., false)`
    // passes across attempts 1..=8 NEVER regress `Submitted` back to `Pending` or `Failed`,
    // and attempt 8 retires `approval_decision_out` cleanly.
    human.client.account_db()?.persist_actor_state(&storage, &decision_job)?;
    let submitted_receipt = human.client.record_task_approval_delivery(
        &decision_job.packet,
        DeliveryState::Submitted,
        None,
    )?;
    let submitted_rev = submitted_receipt.revision;
    let mut partial = decision_job;
    for expected_attempt in 1..=8_u32 {
        record_delivery(&human, &storage, &mut partial, false, now)?;
        assert_eq!(partial.attempts, expected_attempt);
        let current =
            human.client.task_approval_receipt(&raw_id)?.ok_or("submitted receipt lost")?;
        assert_eq!(
            current.delivery_state,
            DeliveryState::Submitted,
            "attempt {expected_attempt} regressed Submitted receipt"
        );
        assert_eq!(current.reason_code, None);
        assert_eq!(
            current.revision, submitted_rev,
            "attempt {expected_attempt} emitted spurious receipt revision bump"
        );
        if expected_attempt < 8 {
            assert!(
                human.client.account_db()?.actor_state_exists(&storage)?,
                "own-sibling retry row must remain queued before attempt 8"
            );
        } else {
            assert!(
                !human.client.account_db()?.actor_state_exists(&storage)?,
                "attempt 8 must retire approval_decision_out cleanly once peer was already Submitted"
            );
        }
    }

    drop(agent);
    drop(human);
    Ok(())
}

#[path = "task_approval_r5.rs"]
mod r5;
