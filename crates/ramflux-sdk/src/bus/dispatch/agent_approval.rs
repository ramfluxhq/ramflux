// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Admission and human decisions for bridge cards backed by native MCP task requests.
use crate::client::{
    agent_activity::approval::{self, Binding, field},
    task::approval_retention::{DeliveryState, Receipt},
};
use crate::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const PREAPPROVED_PREFIX: &str = "agent-approval-preapproved/";

#[derive(Clone, Deserialize, Serialize)]
struct PreapprovedBridge {
    decider_account_id: String,
    binding: Binding,
}

fn preapproved_key(approval_id: &str) -> String {
    format!("{PREAPPROVED_PREFIX}{approval_id}")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    #[serde(rename = "native_approval_id")]
    native: String,
    #[serde(rename = "task_id")]
    task: String,
    #[serde(rename = "step_id")]
    step: String,
}

pub(super) fn prepare(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    mut record: Value,
) -> Result<Value, SdkError> {
    let account_id = request_account_id(request)?;
    let account = local_bus_account_mut(state, account_id)?;
    let id = field(&record, "approval_id")?;
    let existing =
        account.client.account_db()?.load_actor_state::<Value>(&format!("agent-approval/{id}"))?;
    let stored_binding = existing.as_ref().map(approval::binding).transpose()?.flatten();
    let binding = if let Some(binding) = stored_binding {
        if let Some(claim) = request.body.get("bridge_binding") {
            validate_claim(&binding, &decode_claim(claim)?)?;
        }
        binding
    } else if let Some(claim) = request.body.get("bridge_binding") {
        source_binding(account, account_id, &decode_claim(claim)?, &mut record)?
    } else {
        if request.body.get("outcome").is_some() {
            return Err(crate::client::task::invalid("bridge outcome has no admitted binding"));
        }
        return Ok(record);
    };
    if binding.account_id != account_id
        || field(&record, "approval_id")? != binding.approval_id
        || field(&record, "conversation_id")? != binding.conversation_id
    {
        return Err(crate::client::task::invalid("bridge card scope changed"));
    }
    if let Some(old) = existing.as_ref().filter(|row| row.get("outcome").is_some()) {
        return Ok(old.clone());
    }
    if let Some(old) = &existing {
        for key in ["tool", "preview", "risk"] {
            if let Some(value) = old.get(key) {
                record[key] = value.clone();
            }
        }
    }
    record
        .as_object_mut()
        .ok_or_else(|| crate::client::task::invalid("bridge record missing"))?
        .remove("decision");
    if request.body.get("outcome").is_none()
        && record.get("status").and_then(Value::as_str) != Some("pending")
    {
        return Err(crate::client::task::invalid("bridge card must be pending until its outcome"));
    }
    record["bridge_binding"] = serde_json::to_value(&binding)?;
    record["expires_at_ms"] = json!(binding.deadline_ms);
    if request.body.get("outcome").is_some() {
        close(&account.client, &binding, &request.body, &mut record)?;
    } else if let Some(choice) = existing.as_ref().and_then(|row| row.get("decision")) {
        record["decision"] = choice.clone();
    }
    Ok(record)
}

fn source_binding(
    account: &LocalBusAccountState,
    account_id: &str,
    claim: &Claim,
    record: &mut Value,
) -> Result<Binding, SdkError> {
    let native = account
        .mcp_pending_approvals
        .get(&claim.native)
        .ok_or_else(|| crate::client::task::invalid("bridge native approval missing"))?;
    let binding = Binding::from_pending(account_id, native, &claim.task, &claim.step)?;
    let arguments = native
        .details
        .get("arguments")
        .ok_or_else(|| crate::client::task::invalid("bridge preview missing"))?;
    let raw_tool = field(arguments, "pending_tool")?;
    let label: String = raw_tool
        .chars()
        .take(128)
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') { c } else { '_' })
        .collect();
    record["tool"] = json!(label);
    let summary = arguments
        .pointer("/arguments_summary/arguments_summary")
        .ok_or_else(|| crate::client::task::invalid("bridge argument preview missing"))?;
    let preview = format!("{label}: {}", serde_json::to_string(summary)?);
    record["preview"] =
        json!(super::agent_activity::preview_text(&json!({"preview":preview}), "preview", 512)?);
    record["risk"] = arguments.pointer("/arguments_summary/risk").cloned().unwrap_or(Value::Null);
    let task = account.client.task_get(Some(&binding.conversation_id), &binding.task_id)?;
    let principal =
        &account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?.principal_id;
    if task.get("assignee").and_then(Value::as_str) != Some(principal.as_str())
        || !task.get("steps").and_then(Value::as_array).is_some_and(|steps| {
            steps.iter().any(|step| {
                step.get("id").and_then(Value::as_str) == Some(binding.step_id.as_str())
            })
        })
    {
        return Err(crate::client::task::invalid("bridge task does not match native source"));
    }
    Ok(binding)
}

fn decode_claim(value: &Value) -> Result<Claim, SdkError> {
    Ok(serde_json::from_value(value.clone())?)
}
fn validate_claim(binding: &Binding, claim: &Claim) -> Result<(), SdkError> {
    if binding.native_approval_id != claim.native
        || binding.task_id != claim.task
        || binding.step_id != claim.step
    {
        return Err(crate::client::task::invalid("bridge binding is immutable"));
    }
    Ok(())
}

fn close(
    client: &RamfluxClient,
    binding: &Binding,
    body: &Value,
    record: &mut Value,
) -> Result<(), SdkError> {
    let outcome = field(body, "outcome")?;
    if !matches!(outcome, "approved" | "denied" | "expired" | "cancelled")
        || body.get("status").and_then(Value::as_str) != Some("decided")
    {
        return Err(crate::client::task::invalid("invalid bridge outcome"));
    }
    let decided_at = body
        .get("decided_at")
        .and_then(Value::as_u64)
        .filter(|at| *at > 0 && *at <= 9_007_199_254_740_991)
        .ok_or_else(|| crate::client::task::invalid("bridge closure time missing"))?;
    let reason = body.get("reason").and_then(Value::as_str);
    let code = body.get("error_code").and_then(Value::as_str);
    match (reason, code) {
        (Some("host_decision" | "deadline" | "request_refused"), None) => (),
        (None, Some(code))
            if outcome == "cancelled"
                && !code.is_empty()
                && code.len() <= 256
                && code
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte)) => {}
        _ => return Err(crate::client::task::invalid("bridge closure cause invalid")),
    }
    let receipt = binding.receipt(client)?;
    let human = matches!(outcome, "approved" | "denied");
    let decider = if human {
        human_decider(client, binding, outcome, body, receipt.as_ref())?
    } else {
        if body.get("decider").is_some_and(|value| !value.is_null()) {
            return Err(crate::client::task::invalid("nonhuman closure cannot name a decider"));
        }
        Value::Null
    };
    if let Some(row) = receipt {
        record["decision"] = json!(if row.approved { "approved" } else { "denied" });
    }
    record["outcome"] = json!(outcome);
    record["reason"] = json!(reason);
    record["error_code"] = json!(code);
    record["decided_at"] = json!(decided_at);
    record["decider"] = decider;
    client.account_db()?.remove_actor_state(&preapproved_key(&binding.approval_id))?;
    Ok(())
}

fn human_decider(
    client: &RamfluxClient,
    binding: &Binding,
    outcome: &str,
    body: &Value,
    receipt: Option<&Receipt>,
) -> Result<Value, SdkError> {
    let row = receipt
        .filter(|row| {
            row.delivery_state == DeliveryState::Applied
                && row.approved == (outcome == "approved")
                && row.decider_principal_id == row.binding.requester
        })
        .ok_or_else(|| {
            crate::client::task::invalid("bridge outcome lacks an applied native decision")
        })?;
    let task = client.task_get(Some(&binding.conversation_id), &binding.task_id)?;
    if task.pointer("/actors/requester/actor_kind_verified").and_then(Value::as_bool) != Some(true)
        || task.pointer("/actors/requester/actor_kind").and_then(Value::as_str) != Some("human")
    {
        return Err(crate::client::task::invalid("bridge decider is not a verified human"));
    }
    let actual = approval::decider(row);
    if body.get("decider") != Some(&actual) {
        return Err(crate::client::task::invalid("bridge decider differs from admitted signer"));
    }
    Ok(actual)
}

pub(super) async fn decide_bound(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account: &str,
    record: &mut Value,
) -> Result<bool, SdkError> {
    let Some(binding) = approval::binding(record)? else {
        return Ok(false);
    };
    let decision = super::agent_activity::parse_decision(&request.body)?;
    let client = &local_bus_account(state, account)?.client;
    let repeated = record.get("decision").and_then(Value::as_str);
    let receipt = binding.receipt(client)?;
    let stored =
        receipt.as_ref().map(|row| if row.approved { "approved" } else { "denied" }).or(repeated);
    if stored.is_some_and(|old| old != decision) {
        return Err(super::agent_activity::refused(
            "approval_already_decided",
            &binding.approval_id,
            stored,
            None,
        ));
    }
    if receipt.is_none() && binding.deadline_ms.is_some_and(deadline_expired) {
        return Err(super::agent_activity::refused(
            "approval_expired",
            &binding.approval_id,
            None,
            Some("expired"),
        ));
    }
    let native = match binding.requester_id(client) {
        Ok(native) => native,
        Err(SdkError::InboundPending(reason)) => {
            if advance_proposed_bridge_task(request, state, account, &binding, decision, record)
                .await?
            {
                return Ok(true);
            }
            return Err(SdkError::InboundPending(reason));
        }
        Err(other) => return Err(other),
    };
    let client = &local_bus_account(state, account)?.client;
    let preapproved = client
        .account_db()?
        .load_actor_state::<PreapprovedBridge>(&preapproved_key(&binding.approval_id))?
        .is_some_and(|saved| saved.decider_account_id == account && saved.binding == binding);
    client
        .account_db()?
        .write_transaction(|| {
            if decision == "approved" && receipt.is_none() && !preapproved {
                super::notification_class::require_approved_proof(
                    client,
                    account,
                    &binding.approval_id,
                    &request.body,
                )?;
            }
            // The native entry signs and admits the task decision, preserving its first signer.
            client.decide_task_approval(&native, decision == "approved")?;
            Ok::<_, SdkError>(())
        })
        .map_err(|error| match error {
            SdkError::TaskRefused { reason: crate::TaskRefusalCode::DecisionConsumed, .. } => {
                super::agent_activity::refused(
                    "approval_already_decided",
                    &binding.approval_id,
                    stored,
                    None,
                )
            }
            other => other,
        })?;
    resolve_native(request, state, &binding, decision == "approved").await?;
    local_bus_account(state, account)?
        .client
        .account_db()?
        .remove_actor_state(&preapproved_key(&binding.approval_id))?;
    record["decision"] = json!(decision);
    record["source"] = json!("owner");
    // A human choice precedes the one terminal peer outcome.
    record["status"] = json!("pending");
    Ok(true)
}

async fn advance_proposed_bridge_task(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account: &str,
    binding: &Binding,
    decision: &str,
    record: &mut Value,
) -> Result<bool, SdkError> {
    let client = &local_bus_account(state, account)?.client;
    let Ok(task) = client.task_get(Some(&binding.conversation_id), &binding.task_id) else {
        return Ok(false);
    };
    let task_state = task.get("state").and_then(Value::as_str);
    let task_version = task.get("version").and_then(Value::as_u64);
    if decision == "denied" {
        if matches!(task_state, Some("cancelled" | "failed")) {
            record["decision"] = json!("denied");
            record["source"] = json!("owner");
            record["status"] = json!("pending");
            return Ok(true);
        }
        if matches!(task_state, Some("running" | "needs_me"))
            && let Some(version) = task_version
        {
            let hash = ramflux_protocol::hash_base64url(
                "ramflux.agent.bridge.task.cancel.v1",
                &ramflux_protocol::canonical_json_bytes(&(
                    &binding.approval_id,
                    &binding.task_id,
                    version,
                ))?,
            );
            let mut frame = request.clone();
            frame.sdk_api = "task".into();
            frame.method = "task.cancel".into();
            frame.body = json!({
                "conversation_id": binding.conversation_id,
                "task_id": binding.task_id,
                "message_id": format!("bridge-cancel-{hash}"),
                "base_revision": version,
            });
            super::task::dispatch_task(&frame, state).await?;
            record["decision"] = json!("denied");
            record["source"] = json!("owner");
            record["status"] = json!("pending");
            return Ok(true);
        }
    }
    if decision == "approved" {
        return approve_pending_bridge_task(
            request,
            state,
            account,
            binding,
            (task_state, task_version),
            record,
        )
        .await;
    }
    if task_state != Some("proposed") || task_version != Some(1) {
        return Ok(false);
    }
    let hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.bridge.task.proposal.v1",
        &ramflux_protocol::canonical_json_bytes(&(&binding.approval_id, &binding.task_id, false))?,
    );
    let mut frame = request.clone();
    frame.sdk_api = "task".into();
    frame.method = "task.decline".into();
    frame.body = json!({
        "conversation_id": binding.conversation_id,
        "task_id": binding.task_id,
        "message_id": format!("bridge-decline-{hash}"),
        "version": 2,
    });
    super::task::dispatch_task(&frame, state).await?;
    record["decision"] = json!("denied");
    record["source"] = json!("owner");
    record["status"] = json!("pending");
    Ok(true)
}

async fn approve_pending_bridge_task(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account: &str,
    binding: &Binding,
    (task_state, task_version): (Option<&str>, Option<u64>),
    record: &mut Value,
) -> Result<bool, SdkError> {
    if !matches!(task_state, Some("proposed" | "running" | "needs_me")) {
        return Ok(false);
    }
    let pre_key = preapproved_key(&binding.approval_id);
    let already_preapproved = {
        let client = &local_bus_account(state, account)?.client;
        let saved = record.get("decision").and_then(Value::as_str) == Some("approved")
            && client.account_db()?.load_actor_state::<PreapprovedBridge>(&pre_key)?.is_some_and(
                |saved| saved.decider_account_id == account && saved.binding == *binding,
            );
        if !saved {
            super::notification_class::verify_approved_proof_present(
                client,
                account,
                &binding.approval_id,
                &request.body,
            )?;
        }
        saved
    };
    if task_state == Some("proposed") && task_version == Some(1) {
        let hash = ramflux_protocol::hash_base64url(
            "ramflux.agent.bridge.task.proposal.v1",
            &ramflux_protocol::canonical_json_bytes(&(
                &binding.approval_id,
                &binding.task_id,
                true,
            ))?,
        );
        let mut frame = request.clone();
        frame.sdk_api = "task".into();
        frame.method = "task.accept".into();
        frame.body = json!({
            "conversation_id": binding.conversation_id,
            "task_id": binding.task_id,
            "message_id": format!("bridge-accept-{hash}"),
            "version": 2,
        });
        super::task::dispatch_task(&frame, state).await?;
    }
    {
        let account_state = local_bus_account(state, account)?;
        let client = &account_state.client;
        client.account_db()?.write_transaction(|| {
            if !already_preapproved {
                super::notification_class::require_approved_proof(
                    client,
                    account,
                    &binding.approval_id,
                    &request.body,
                )?;
            }
            client.account_db()?.persist_actor_state(
                &pre_key,
                &PreapprovedBridge {
                    decider_account_id: account.to_owned(),
                    binding: binding.clone(),
                },
            )?;
            Ok::<_, SdkError>(())
        })?;
        account_state.signal_task_courier();
    }
    record["decision"] = json!("approved");
    record["source"] = json!("owner");
    record["status"] = json!("pending");
    Ok(true)
}

fn remove_preapproved_row(
    state: &LocalBusDaemonState,
    account_id: &str,
    key: &str,
) -> Result<(), SdkError> {
    if let Some(account) = state.accounts.get(account_id) {
        account.client.account_db()?.remove_actor_state(key)?;
    }
    Ok(())
}

/// Settle pre-authorized drawer approvals whose `TaskApprovalRequest` arrived after `task.accept`.
pub(crate) async fn settle_preapproved(
    state: &mut LocalBusDaemonState,
    account_id: &str,
) -> Result<(), SdkError> {
    let keys = {
        let Some(account) = state.accounts.get(account_id) else { return Ok(()) };
        let Ok(db) = account.client.account_db() else { return Ok(()) };
        db.actor_state_key_page(PREAPPROVED_PREFIX, 16)?
    };
    for key in keys {
        settle_one_preapproved(state, account_id, &key).await?;
    }
    Ok(())
}

fn card_still_preapproved(client: &RamfluxClient, binding: &Binding) -> Result<bool, SdkError> {
    let card_key = format!("agent-approval/{}", binding.approval_id);
    let Some(card) = client.account_db()?.load_actor_state::<Value>(&card_key)? else {
        return Ok(false);
    };
    let open_outcome = card.get("outcome").is_none_or(Value::is_null);
    let approved = card.get("decision").and_then(Value::as_str) == Some("approved");
    Ok(open_outcome && approved && approval::binding(&card)?.as_ref() == Some(binding))
}

async fn settle_one_preapproved(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    key: &str,
) -> Result<(), SdkError> {
    let Some(saved) = ({
        let Some(account) = state.accounts.get(account_id) else { return Ok(()) };
        account.client.account_db()?.load_actor_state::<PreapprovedBridge>(key)?
    }) else {
        return Ok(());
    };
    let binding = saved.binding;
    if saved.decider_account_id != account_id
        || binding.account_id.is_empty()
        || binding.deadline_ms.is_some_and(deadline_expired)
    {
        return remove_preapproved_row(state, account_id, key);
    }
    let (state_str, already_resumed) = {
        let Some(account) = state.accounts.get(account_id) else { return Ok(()) };
        let client = &account.client;
        if !card_still_preapproved(client, &binding)? {
            return remove_preapproved_row(state, account_id, key);
        }
        if let Ok(task) = client.task_get(Some(&binding.conversation_id), &binding.task_id)
            && matches!(
                task.get("state").and_then(Value::as_str),
                Some("cancelled" | "failed" | "declined" | "completed")
            )
        {
            return remove_preapproved_row(state, account_id, key);
        }
        let native = match binding.requester_id(client) {
            Err(SdkError::InboundPending(_)) => return Ok(()),
            Err(_) => return remove_preapproved_row(state, account_id, key),
            Ok(native) => native,
        };
        if binding.receipt(client)?.is_none() {
            if let Err(error) = client.decide_task_approval(&native, true) {
                tracing::debug!(
                    %error,
                    approval_id = %binding.approval_id,
                    "preapproved bridge native grant signature deferred"
                );
                return Ok(());
            }
            account.signal_task_courier();
        }
        let task = client.task_get(Some(&binding.conversation_id), &binding.task_id).ok();
        let state_str =
            task.as_ref().and_then(|t| t.get("state").and_then(Value::as_str)).map(str::to_owned);
        let resumed = state_str.as_deref() == Some("running")
            && binding.receipt(client)?.is_some_and(|receipt| {
                task.as_ref()
                    .and_then(|t| t.get("version").and_then(Value::as_u64))
                    .is_some_and(|v| v > receipt.binding.opening_revision)
            });
        (state_str, resumed)
    };
    if already_resumed {
        return remove_preapproved_row(state, account_id, key);
    }
    if state_str.as_deref() == Some("needs_me") {
        let frame = LocalBusFrame::request(
            format!("preapproved-{}", binding.approval_id),
            Some(account_id.to_owned()),
            "task",
            "task.resolve",
            json!({}),
        );
        match resolve_native(&frame, state, &binding, true).await {
            Ok(()) => remove_preapproved_row(state, account_id, key)?,
            Err(error) => tracing::debug!(
                %error,
                approval_id = %binding.approval_id,
                "preapproved bridge task.resolve deferred"
            ),
        }
    }
    Ok(())
}

async fn resolve_native(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    binding: &Binding,
    approved: bool,
) -> Result<(), SdkError> {
    let client = &local_bus_account(state, request_account_id(request)?)?.client;
    let receipt = binding
        .receipt(client)?
        .ok_or_else(|| crate::client::task::invalid("native decision receipt missing"))?;
    let task = client.task_get(Some(&binding.conversation_id), &binding.task_id)?;
    // A retry after its canonical resolution does not author a second task event.
    if task.get("state").and_then(Value::as_str) != Some("needs_me") {
        return Ok(());
    }
    let hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.bridge.task.resolve.v1",
        &ramflux_protocol::canonical_json_bytes(&(
            &binding.approval_id,
            &receipt.request_id,
            approved,
        ))?,
    );
    let mut frame = request.clone();
    frame.method = "task.resolve".into();
    frame.sdk_api = "task".into();
    frame.body = json!({
        "conversation_id":binding.conversation_id,"task_id":binding.task_id,
        "message_id":format!("bridge-resolve-{hash}"),"step_id":binding.step_id,
        "base_revision":receipt.binding.opening_revision,
        "target":{"kind":"approval","grant_id":binding.grant_id},
        "decision_id":format!("task_approval_{}",receipt.request_id),
        "decision":if approved {"resume"} else {"deny"}
    });
    // The ordinary task path signs the requester event and waits for executor evidence.
    super::task::dispatch_task(&frame, state).await?;
    Ok(())
}

fn deadline_expired(deadline: u64) -> bool {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(true, |elapsed| elapsed.as_millis() >= u128::from(deadline))
}
