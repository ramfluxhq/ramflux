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
#[serde(deny_unknown_fields)]
struct PreapprovedBridge {
    decider_account_id: String,
    binding: Binding,
    approved: bool,
}

fn preapproved_key(approval_id: &str) -> String {
    format!("{PREAPPROVED_PREFIX}{approval_id}")
}

fn verify_bridge_scope(
    client: &RamfluxClient,
    account: &str,
    binding: &Binding,
) -> Result<(), SdkError> {
    if binding.account_id.is_empty() || binding.account_id == account {
        return Err(crate::client::task::invalid("bridge card account mismatch"));
    }
    if client.born_v3_account.as_ref().map(|born| born.record().body.principal_kind)
        != Some(ramflux_protocol::PrincipalKind::Human)
    {
        return Err(crate::client::task::invalid(
            "bridge decisions require an authenticated human account",
        ));
    }
    let local_principal = client
        .device_branch
        .as_ref()
        .map(|b| b.principal_id.as_str())
        .or_else(|| {
            client.born_v3_account.as_ref().map(|born| born.record().body.principal_id.as_str())
        })
        .ok_or(SdkError::IdentityRootMissing)?;
    let db = client.account_db()?;
    let Some(thread) = db.client_record("conversation", &binding.conversation_id)? else {
        return Err(crate::client::task::invalid("bridge conversation missing"));
    };
    let Some(participants) = thread.get("participants").and_then(Value::as_array) else {
        return Err(crate::client::task::invalid("bridge conversation participants missing"));
    };
    let peers: Vec<&str> =
        participants.iter().filter_map(Value::as_str).filter(|id| *id != local_principal).collect();
    if thread.get("kind").and_then(Value::as_str) != Some("direct")
        || peers.len() != 1
        || !participants.iter().any(|p| p.as_str() == Some(local_principal))
    {
        return Err(crate::client::task::invalid("bridge conversation participant mismatch"));
    }
    let own_anchor = client.own_account_anchor()?;
    let peer_root = db
        .client_record("identity", peers[0])?
        .and_then(|row| {
            row.get("contact_identity_commitment").and_then(Value::as_str).map(str::to_owned)
        })
        .or_else(|| {
            thread
                .get("participant_roots")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .find(|root| *root != own_anchor)
                .map(str::to_owned)
        })
        .ok_or_else(|| crate::client::task::invalid("bridge peer root unavailable"))?;
    ramflux_protocol::message::dm_scope::validate_direct(
        &binding.conversation_id,
        &own_anchor,
        &peer_root,
    )
    .map_err(|_| crate::client::task::invalid("bridge conversation root mismatch"))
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
    if let Some(old) =
        existing.as_ref().filter(|row| row.get("outcome").is_some_and(|v| !v.is_null()))
    {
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

fn check_predecision_guard(
    client: &RamfluxClient,
    account: &str,
    binding: &Binding,
    record: &Value,
    decision: &str,
) -> Result<Option<PreapprovedBridge>, SdkError> {
    verify_bridge_scope(client, account, binding)?;
    let saved_pre = client
        .account_db()?
        .load_actor_state::<PreapprovedBridge>(&preapproved_key(&binding.approval_id))?;
    if let Some(ref saved) = saved_pre
        && (saved.decider_account_id != account || &saved.binding != binding)
    {
        return Err(crate::client::task::invalid("predecided bridge binding mismatch"));
    }
    let repeated = record.get("decision").and_then(Value::as_str);
    let receipt = binding.receipt(client)?;
    let pre_choice =
        saved_pre.as_ref().map(|saved| if saved.approved { "approved" } else { "denied" });
    let stored = receipt
        .as_ref()
        .map(|row| if row.approved { "approved" } else { "denied" })
        .or(repeated)
        .or(pre_choice);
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
    Ok(saved_pre)
}

pub(super) fn verify_record_bridge_scope(
    client: &RamfluxClient,
    account: &str,
    record: &Value,
) -> Result<(), SdkError> {
    if let Some(binding) = approval::binding(record)? {
        verify_bridge_scope(client, account, &binding)?;
    }
    Ok(())
}

pub(super) fn row_has_human_or_terminal_decision(row: &Value) -> bool {
    row.get("status").and_then(Value::as_str) != Some("pending")
        || row.get("decision").and_then(Value::as_str).is_some_and(|d| !d.is_empty())
        || row.get("outcome").is_some_and(|v| !v.is_null())
        || row.get("cause").and_then(Value::as_str).is_some_and(|c| !c.is_empty())
}

pub(super) fn row_deadline_expired(
    row: &Value,
    unix_secs: i64,
    epoch_millis: u64,
) -> Result<bool, SdkError> {
    let rfc_expired =
        row.get("expires_at").and_then(Value::as_str).filter(|s| !s.is_empty()).is_some_and(|at| {
            crate::client::agent_activity::approval_expired(at, unix_secs) == Some(true)
        });
    let ms_expired = row
        .get("expires_at_ms")
        .and_then(Value::as_u64)
        .is_some_and(|deadline| epoch_millis >= deadline);
    let binding_expired = approval::binding(row)?
        .and_then(|b| b.deadline_ms)
        .is_some_and(|deadline| epoch_millis >= deadline);
    Ok(rfc_expired || ms_expired || binding_expired)
}

fn row_lacks_any_deadline(row: &Value, binding: &Binding) -> bool {
    binding.deadline_ms.is_none()
        && row.get("expires_at_ms").is_none_or(Value::is_null)
        && row.get("expires_at").and_then(Value::as_str).is_none_or(str::is_empty)
}

pub(super) fn build_expired_closure(row: &Value) -> Value {
    let mut closed = row.clone();
    closed["status"] = json!("decided");
    if closed.get("decision").and_then(Value::as_str).is_none_or(str::is_empty) {
        closed["decision"] = json!("denied");
    }
    closed["cause"] = json!("expired");
    if closed.get("bridge_binding").is_some() && closed.get("outcome").is_none_or(Value::is_null) {
        closed["outcome"] = json!("expired");
    }
    closed["source"] = json!("device");
    closed
}

/// Pure read-only reconciliation (zero database writes).
pub(super) fn compute_reconciled_row(
    client: &RamfluxClient,
    account: &str,
    row: &Value,
    unix_secs: i64,
    epoch_millis: u64,
) -> Result<Option<Value>, SdkError> {
    if row.get("status").and_then(Value::as_str) != Some("pending")
        || row.get("outcome").is_some_and(|v| !v.is_null())
    {
        return Ok(None);
    }
    let binding = approval::binding(row)?;
    if let Some(ref b) = binding
        && verify_bridge_scope(client, account, b).is_err()
    {
        return Ok(None);
    }
    let local_decision = row.get("decision").and_then(Value::as_str).filter(|s| !s.is_empty());
    let Some(binding) = binding else {
        if local_decision.is_none() && row_deadline_expired(row, unix_secs, epoch_millis)? {
            return Ok(Some(build_expired_closure(row)));
        }
        return Ok(None);
    };
    let receipt = binding.receipt(client)?;
    let receipt_choice = receipt.as_ref().map(|r| if r.approved { "approved" } else { "denied" });
    let native_pkt_state = if local_decision.is_none() && receipt_choice.is_none() {
        client.inspect_bridge_native_packet_state(&binding, unix_secs)?
    } else {
        None
    };
    let pkt_choice = match native_pkt_state {
        Some(crate::client::task::BridgeNativePacketState::Decided { approved }) => {
            Some(if approved { "approved" } else { "denied" })
        }
        _ => None,
    };
    let stored_choice = local_decision.or(receipt_choice).or(pkt_choice);
    let native_pkt_expired =
        matches!(native_pkt_state, Some(crate::client::task::BridgeNativePacketState::Expired));
    if stored_choice.is_none()
        && (row_deadline_expired(row, unix_secs, epoch_millis)? || native_pkt_expired)
    {
        return Ok(Some(build_expired_closure(row)));
    }
    compute_reconciled_bridge_task_state(client, row, &binding, stored_choice, unix_secs)
}

fn compute_reconciled_bridge_task_state(
    client: &RamfluxClient,
    row: &Value,
    binding: &Binding,
    stored_choice: Option<&str>,
    unix_secs: i64,
) -> Result<Option<Value>, SdkError> {
    const ORPHAN_DEADLINELESS_GRACE_SECS: i64 = 3_600;
    let had_local_owner_decision =
        row.get("decision").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
            && row.get("source").and_then(Value::as_str) == Some("owner");
    let task = client.task_get(Some(&binding.conversation_id), &binding.task_id)?;
    if !task.is_null() {
        let task_state = task.get("state").and_then(Value::as_str);
        let step_state = task
            .get("steps")
            .and_then(Value::as_array)
            .and_then(|steps| {
                steps.iter().find(|s| s.get("id").and_then(Value::as_str) == Some(&binding.step_id))
            })
            .and_then(|s| s.get("state").and_then(Value::as_str));
        let is_terminal = !matches!(task_state, Some("proposed" | "running" | "needs_me"))
            || matches!(step_state, Some("done" | "failed" | "cancelled"));
        if is_terminal {
            let final_decision = stored_choice.unwrap_or(
                if task_state == Some("done") || step_state == Some("done") {
                    "approved"
                } else {
                    "denied"
                },
            );
            let final_outcome =
                if stored_choice.is_none() && matches!(task_state, Some("cancelled" | "failed")) {
                    "cancelled"
                } else {
                    final_decision
                };
            let mut closed = row.clone();
            closed["status"] = json!("decided");
            closed["decision"] = json!(final_decision);
            closed["outcome"] = json!(final_outcome);
            if final_outcome == "cancelled" {
                closed["cause"] = json!("cancelled");
            }
            if !had_local_owner_decision {
                closed["source"] = json!("device");
            }
            return Ok(Some(closed));
        }
        let resolved_choice = match stored_choice {
            Some(c) => Some(c),
            None => client
                .inspect_bridge_task_resolve(binding)?
                .map(|approved| if approved { "approved" } else { "denied" }),
        };
        if let Some(choice) = resolved_choice
            && row.get("decision").and_then(Value::as_str).is_none_or(str::is_empty)
        {
            let mut updated = row.clone();
            updated["decision"] = json!(choice);
            updated["source"] = json!("device");
            return Ok(Some(updated));
        }
        return Ok(None);
    }
    if let Some(choice) = stored_choice
        && row.get("decision").and_then(Value::as_str).is_none_or(str::is_empty)
    {
        let mut updated = row.clone();
        updated["decision"] = json!(choice);
        updated["source"] = json!("device");
        return Ok(Some(updated));
    }
    // Only legacy deadline-less rows (`deadline_ms == None` and no `expires_at*`) whose prompt
    // message is over 1 hour old (or whose requester lookup permanently failed) are orphaned.
    if stored_choice.is_none() && row_lacks_any_deadline(row, binding) {
        let req_lookup = binding.requester_id(client);
        let permanent_err =
            matches!(req_lookup, Err(ref e) if !matches!(e, SdkError::InboundPending(_)));
        let age_orphaned = matches!(req_lookup, Err(SdkError::InboundPending(_)))
            && client.account_db()?.direct_message_by_id(&binding.message_id)?.is_some_and(|msg| {
                msg.created_at > 0
                    && unix_secs.saturating_sub(msg.created_at) > ORPHAN_DEADLINELESS_GRACE_SECS
            });
        if permanent_err || age_orphaned {
            let mut closed = row.clone();
            closed["status"] = json!("decided");
            closed["decision"] = json!("denied");
            closed["outcome"] = json!("cancelled");
            closed["cause"] = json!("orphaned");
            closed["source"] = json!("device");
            return Ok(Some(closed));
        }
    }
    Ok(None)
}

pub(super) fn persist_reconciled_row(
    state: &mut LocalBusDaemonState,
    account: &str,
    state_kind: &str,
    reconciled: &Value,
) -> Result<(), SdkError> {
    if reconciled.get("status").and_then(Value::as_str) == Some("decided")
        && let Some(binding) = approval::binding(reconciled)?
    {
        remove_preapproved_row(state, account, &preapproved_key(&binding.approval_id))?;
    }
    let _ = super::agent_activity::commit_one(state, account, state_kind, reconciled.clone())?;
    Ok(())
}

pub(super) fn is_row_pending_human_decision(
    client: &RamfluxClient,
    account: &str,
    row: &Value,
    unix_secs: i64,
    epoch_millis: u64,
) -> Result<bool, SdkError> {
    if row_has_human_or_terminal_decision(row)
        || row_deadline_expired(row, unix_secs, epoch_millis)?
    {
        return Ok(false);
    }
    Ok(!compute_reconciled_row(client, account, row, unix_secs, epoch_millis)?
        .is_some_and(|next| row_has_human_or_terminal_decision(&next)))
}

fn local_authenticated_device_id(client: &RamfluxClient) -> Option<&str> {
    client
        .device_branch
        .as_ref()
        .map(|d| d.device_id.as_str())
        .or_else(|| client.born_v3_account.as_ref().and_then(|born| born.local_device_id().ok()))
}

fn local_device_bridge_choice(
    client: &RamfluxClient,
    account: &str,
    binding: &Binding,
) -> Result<Option<&'static str>, SdkError> {
    if let Some(saved) = client
        .account_db()?
        .load_actor_state::<PreapprovedBridge>(&preapproved_key(&binding.approval_id))?
        .filter(|saved| saved.decider_account_id == account && saved.binding == *binding)
    {
        return Ok(Some(if saved.approved { "approved" } else { "denied" }));
    }
    let local_dev = local_authenticated_device_id(client);
    if let Some(receipt) =
        binding.receipt(client)?.filter(|r| local_dev == Some(r.decider_device_id.as_str()))
    {
        return Ok(Some(if receipt.approved { "approved" } else { "denied" }));
    }
    Ok(None)
}

fn settle_reconciled_before_decide(
    state: &mut LocalBusDaemonState,
    account: &str,
    binding: &Binding,
    decision: &str,
    record: &mut Value,
) -> Result<Option<bool>, SdkError> {
    let had_local_device_choice =
        local_device_bridge_choice(&local_bus_account(state, account)?.client, account, binding)?;
    let unix_secs = crate::time::now_unix_timestamp();
    let epoch_millis = super::agent_activity::current_epoch_millis();
    let Some(reconciled) = compute_reconciled_row(
        &local_bus_account(state, account)?.client,
        account,
        record,
        unix_secs,
        epoch_millis,
    )?
    else {
        if had_local_device_choice.is_none()
            && let Some(stored) =
                record.get("decision").and_then(Value::as_str).filter(|s| !s.is_empty())
        {
            let cause =
                record.get("outcome").or_else(|| record.get("cause")).and_then(Value::as_str);
            return Err(super::agent_activity::refused(
                "approval_already_decided",
                &binding.approval_id,
                Some(stored),
                cause,
            ));
        }
        return Ok(None);
    };
    let state_kind = format!("agent-approval/{}", binding.approval_id);
    persist_reconciled_row(state, account, &state_kind, &reconciled)?;
    let stored = reconciled.get("decision").and_then(Value::as_str);
    let cause =
        reconciled.get("outcome").or_else(|| reconciled.get("cause")).and_then(Value::as_str);
    if cause == Some("expired") {
        return Err(super::agent_activity::refused(
            "approval_expired",
            &binding.approval_id,
            stored,
            Some("expired"),
        ));
    }
    if had_local_device_choice == Some(decision) && !matches!(cause, Some("cancelled" | "orphaned"))
    {
        *record = reconciled;
        return Ok(Some(true));
    }
    Err(super::agent_activity::refused(
        "approval_already_decided",
        &binding.approval_id,
        stored,
        cause,
    ))
}

fn close_stale_native_error(
    state: &mut LocalBusDaemonState,
    account: &str,
    binding: &Binding,
    record: &Value,
    error: SdkError,
) -> Result<bool, SdkError> {
    let state_kind = format!("agent-approval/{}", binding.approval_id);
    match &error {
        SdkError::LocalBusRefused { code, .. } if code == "approval_expired" => {
            remove_preapproved_row(state, account, &preapproved_key(&binding.approval_id))?;
            let closed = build_expired_closure(record);
            let _ = super::agent_activity::commit_one(state, account, &state_kind, closed)?;
            Err(super::agent_activity::refused(
                "approval_expired",
                &binding.approval_id,
                record.get("decision").and_then(Value::as_str),
                Some("expired"),
            ))
        }
        SdkError::LocalBusRefused { code, .. } if code == "approval_not_found" => {
            remove_preapproved_row(state, account, &preapproved_key(&binding.approval_id))?;
            let mut closed = record.clone();
            closed["status"] = json!("decided");
            closed["decision"] = json!("denied");
            closed["outcome"] = json!("cancelled");
            closed["cause"] = json!("orphaned");
            closed["source"] = json!("device");
            let _ = super::agent_activity::commit_one(state, account, &state_kind, closed)?;
            Err(super::agent_activity::refused(
                "approval_already_decided",
                &binding.approval_id,
                Some("denied"),
                Some("orphaned"),
            ))
        }
        SdkError::LocalBusRefused { code, .. } if code == "approval_already_decided" => {
            let mut closed = record.clone();
            closed["status"] = json!("decided");
            if closed.get("decision").and_then(Value::as_str).is_none_or(str::is_empty) {
                closed["decision"] = json!("denied");
            }
            closed["source"] = json!("device");
            let _ = super::agent_activity::commit_one(state, account, &state_kind, closed)?;
            Err(error)
        }
        _ => Err(error),
    }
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
    verify_bridge_scope(&local_bus_account(state, account)?.client, account, &binding)?;
    if let Some(settled) =
        settle_reconciled_before_decide(state, account, &binding, decision, record)?
    {
        return Ok(settled);
    }
    let saved_pre = match check_predecision_guard(
        &local_bus_account(state, account)?.client,
        account,
        &binding,
        record,
        decision,
    ) {
        Ok(saved) => saved,
        Err(err) => {
            return close_stale_native_error(state, account, &binding, record, err);
        }
    };
    let native = match binding.requester_id(&local_bus_account(state, account)?.client) {
        Ok(native) => native,
        Err(SdkError::InboundPending(reason)) => {
            if advance_proposed_bridge_task(request, state, account, &binding, decision, record)
                .await?
            {
                return Ok(true);
            }
            return Err(SdkError::InboundPending(reason));
        }
        Err(other) => {
            return close_stale_native_error(state, account, &binding, record, other);
        }
    };
    if let Err(err) = sign_native_bridge_decision(
        state,
        NativeBridgeSign {
            request,
            account,
            binding: &binding,
            record,
            decision,
            saved_pre,
            native: &native,
        },
    ) {
        return close_stale_native_error(state, account, &binding, record, err);
    }
    if let Err(err) = resolve_native(request, state, &binding, decision == "approved").await {
        match err {
            SdkError::TaskRefused {
                reason:
                    crate::TaskRefusalCode::Terminal
                    | crate::TaskRefusalCode::NotFound
                    | crate::TaskRefusalCode::StaleRevision
                    | crate::TaskRefusalCode::DecisionConsumed,
                ..
            } => {}
            other => return Err(other),
        }
    }
    finalize_bound_decision_record(state, account, &binding, decision, record)?;
    Ok(true)
}

struct NativeBridgeSign<'a> {
    request: &'a LocalBusFrame,
    account: &'a str,
    binding: &'a Binding,
    record: &'a Value,
    decision: &'a str,
    saved_pre: Option<PreapprovedBridge>,
    native: &'a str,
}

fn sign_native_bridge_decision(
    state: &LocalBusDaemonState,
    sign: NativeBridgeSign<'_>,
) -> Result<(), SdkError> {
    let preapproved = sign.record.get("decision").and_then(Value::as_str) == Some("approved")
        && sign.saved_pre.is_some_and(|saved| {
            saved.decider_account_id == sign.account
                && saved.binding == *sign.binding
                && saved.approved
        });
    let client = &local_bus_account(state, sign.account)?.client;
    let receipt = sign.binding.receipt(client)?;
    let local_dev = local_authenticated_device_id(client);
    let local_approved_receipt = receipt
        .as_ref()
        .is_some_and(|r| r.approved && local_dev == Some(r.decider_device_id.as_str()));
    let stored = receipt
        .as_ref()
        .map(|row| if row.approved { "approved" } else { "denied" })
        .or_else(|| sign.record.get("decision").and_then(Value::as_str));
    client
        .account_db()?
        .write_transaction(|| {
            if sign.decision == "approved" && !local_approved_receipt && !preapproved {
                super::notification_class::require_approved_proof(
                    client,
                    sign.account,
                    &sign.binding.approval_id,
                    &sign.request.body,
                )?;
            }
            // The native entry signs and admits the task decision, preserving its first signer.
            client.decide_task_approval(sign.native, sign.decision == "approved")?;
            Ok::<_, SdkError>(())
        })
        .map_err(|error| match error {
            SdkError::TaskRefused {
                reason:
                    crate::TaskRefusalCode::DecisionConsumed
                    | crate::TaskRefusalCode::DecisionMismatch,
                ..
            } => super::agent_activity::refused(
                "approval_already_decided",
                &sign.binding.approval_id,
                stored,
                None,
            ),
            other => other,
        })
}

fn finalize_bound_decision_record(
    state: &LocalBusDaemonState,
    account: &str,
    binding: &Binding,
    decision: &str,
    record: &mut Value,
) -> Result<(), SdkError> {
    let (keep_predecision, task_terminal) = {
        let client = &local_bus_account(state, account)?.client;
        let task = client.task_get(Some(&binding.conversation_id), &binding.task_id)?;
        let keep = task.is_null() || task.get("state").and_then(Value::as_str) == Some("proposed");
        let terminal = !task.is_null()
            && !matches!(
                task.get("state").and_then(Value::as_str),
                Some("proposed" | "running" | "needs_me")
            );
        (keep, terminal)
    };
    if keep_predecision {
        persist_predecision(state, account, binding, decision == "approved")?;
    } else {
        remove_preapproved_row(state, account, &preapproved_key(&binding.approval_id))?;
    }
    record["decision"] = json!(decision);
    record["source"] = json!("owner");
    record["status"] = json!(if task_terminal { "decided" } else { "pending" });
    if task_terminal && record.get("outcome").is_none_or(Value::is_null) {
        record["outcome"] = json!(decision);
    }
    Ok(())
}

fn persist_predecision(
    state: &LocalBusDaemonState,
    account: &str,
    binding: &Binding,
    approved: bool,
) -> Result<(), SdkError> {
    let account_state = local_bus_account(state, account)?;
    account_state.client.account_db()?.persist_actor_state(
        &preapproved_key(&binding.approval_id),
        &PreapprovedBridge {
            decider_account_id: account.to_owned(),
            binding: binding.clone(),
            approved,
        },
    )?;
    account_state.signal_task_courier();
    Ok(())
}

async fn dispatch_bridge_proposal_decision(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    binding: &Binding,
    approved: bool,
) -> Result<(), SdkError> {
    let hash = ramflux_protocol::hash_base64url(
        "ramflux.agent.bridge.task.proposal.v1",
        &ramflux_protocol::canonical_json_bytes(&(
            &binding.approval_id,
            &binding.task_id,
            approved,
        ))?,
    );
    let mut frame = request.clone();
    frame.sdk_api = "task".into();
    frame.method = if approved { "task.accept".into() } else { "task.decline".into() };
    frame.body = json!({
        "conversation_id": binding.conversation_id,
        "task_id": binding.task_id,
        "message_id": format!("bridge-{}-{hash}", if approved { "accept" } else { "decline" }),
        "version": 2,
    });
    super::task::dispatch_task(&frame, state).await?;
    Ok(())
}

async fn dispatch_bridge_cancel(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    binding: &Binding,
    version: u64,
) -> Result<(), SdkError> {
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
    Ok(())
}

async fn advance_proposed_bridge_task(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account: &str,
    binding: &Binding,
    decision: &str,
    record: &mut Value,
) -> Result<bool, SdkError> {
    let (task_absent, task_state, task_version) = {
        let client = &local_bus_account(state, account)?.client;
        let task = client.task_get(Some(&binding.conversation_id), &binding.task_id)?;
        (
            task.is_null(),
            task.get("state").and_then(Value::as_str).map(str::to_owned),
            task.get("version").and_then(Value::as_u64),
        )
    };
    if decision == "approved" {
        return approve_pending_bridge_task(
            request,
            state,
            account,
            binding,
            (task_absent, task_state.as_deref(), task_version),
            record,
        )
        .await;
    }
    if decision != "denied" {
        return Ok(false);
    }
    if task_absent {
        persist_predecision(state, account, binding, false)?;
    } else if matches!(task_state.as_deref(), Some("cancelled" | "failed" | "declined")) {
        remove_preapproved_row(state, account, &preapproved_key(&binding.approval_id))?;
    } else if matches!(task_state.as_deref(), Some("running" | "needs_me"))
        && let Some(version) = task_version
    {
        dispatch_bridge_cancel(request, state, binding, version).await?;
        persist_predecision(state, account, binding, false)?;
    } else if task_state.as_deref() == Some("proposed") && task_version == Some(1) {
        dispatch_bridge_proposal_decision(request, state, binding, false).await?;
        persist_predecision(state, account, binding, false)?;
    } else {
        return Ok(false);
    }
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
    (task_absent, task_state, task_version): (bool, Option<&str>, Option<u64>),
    record: &mut Value,
) -> Result<bool, SdkError> {
    if !task_absent && !matches!(task_state, Some("proposed" | "running" | "needs_me")) {
        return Ok(false);
    }
    let pre_key = preapproved_key(&binding.approval_id);
    let already_preapproved = {
        let client = &local_bus_account(state, account)?.client;
        let saved = record.get("decision").and_then(Value::as_str) == Some("approved")
            && client.account_db()?.load_actor_state::<PreapprovedBridge>(&pre_key)?.is_some_and(
                |saved| {
                    saved.decider_account_id == account
                        && saved.binding == *binding
                        && saved.approved
                },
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
        dispatch_bridge_proposal_decision(request, state, binding, true).await?;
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
                    approved: true,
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

pub(crate) fn has_pending_predecisions(state: &LocalBusDaemonState, account_id: &str) -> bool {
    state
        .accounts
        .get(account_id)
        .and_then(|account| account.client.account_db().ok())
        .and_then(|db| db.actor_state_key_page(PREAPPROVED_PREFIX, 1).ok())
        .is_some_and(|keys| !keys.is_empty())
}

/// Settle pre-decided drawer approvals/denials whose `TaskProposal` or `TaskApprovalRequest` arrived late.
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

fn card_still_predecided(
    client: &RamfluxClient,
    binding: &Binding,
    approved: bool,
) -> Result<bool, SdkError> {
    let card_key = format!("agent-approval/{}", binding.approval_id);
    let Some(card) = client.account_db()?.load_actor_state::<Value>(&card_key)? else {
        return Ok(false);
    };
    let open_outcome = card.get("outcome").is_none_or(Value::is_null);
    let expected = if approved { "approved" } else { "denied" };
    let matches_decision = card.get("decision").and_then(Value::as_str) == Some(expected);
    Ok(open_outcome && matches_decision && approval::binding(&card)?.as_ref() == Some(binding))
}

async fn settle_one_preapproved(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    key: &str,
) -> Result<(), SdkError> {
    let saved = {
        let Some(account) = state.accounts.get(account_id) else { return Ok(()) };
        match account.client.account_db()?.load_actor_state::<PreapprovedBridge>(key) {
            Ok(Some(saved)) => saved,
            Ok(None) => return Ok(()),
            Err(StorageError::Serde(_)) => return remove_preapproved_row(state, account_id, key),
            Err(error) => return Err(error.into()),
        }
    };
    let binding = saved.binding;
    if saved.decider_account_id != account_id
        || binding.account_id == account_id
        || binding.account_id.is_empty()
        || binding.deadline_ms.is_some_and(deadline_expired)
    {
        return remove_preapproved_row(state, account_id, key);
    }
    {
        let Some(account) = state.accounts.get(account_id) else { return Ok(()) };
        let client = &account.client;
        if verify_bridge_scope(client, account_id, &binding).is_err()
            || !card_still_predecided(client, &binding, saved.approved)?
        {
            return remove_preapproved_row(state, account_id, key);
        }
    }
    if !saved.approved {
        return settle_one_predenied(state, account_id, key, &binding).await;
    }
    settle_one_preapproved_grant(state, account_id, key, &binding).await
}

async fn settle_one_predenied(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    key: &str,
    binding: &Binding,
) -> Result<(), SdkError> {
    let (task_absent, task_state, task_version, has_native, decision_submitted) = {
        let Some(account) = state.accounts.get(account_id) else { return Ok(()) };
        let client = &account.client;
        let task = client.task_get(Some(&binding.conversation_id), &binding.task_id)?;
        let task_absent = task.is_null();
        let task_state = task.get("state").and_then(Value::as_str).map(str::to_owned);
        let task_version = task.get("version").and_then(Value::as_u64);
        let has_native = match binding.requester_id(client) {
            Ok(native) => {
                if binding.receipt(client)?.is_none() {
                    if let Err(error) = client.decide_task_approval(&native, false) {
                        tracing::debug!(
                            %error,
                            approval_id = %binding.approval_id,
                            "predenied bridge native denial signature deferred"
                        );
                        return Ok(());
                    }
                    account.signal_task_courier();
                }
                true
            }
            Err(SdkError::InboundPending(_)) => false,
            Err(_) => return remove_preapproved_row(state, account_id, key),
        };
        let submitted = account.engine.is_some()
            || binding.receipt(client)?.is_some_and(|receipt| {
                matches!(receipt.delivery_state, DeliveryState::Submitted | DeliveryState::Applied)
            });
        if has_native && !submitted {
            account.signal_task_courier();
        }
        (task_absent, task_state, task_version, has_native, submitted)
    };
    if matches!(
        task_state.as_deref(),
        Some("cancelled" | "failed" | "declined" | "done" | "completed")
    ) {
        return remove_preapproved_row(state, account_id, key);
    }
    if task_absent {
        return Ok(());
    }
    let frame = LocalBusFrame::request(
        format!("predenied-{}", binding.approval_id),
        Some(account_id.to_owned()),
        "task",
        "task.resolve",
        json!({}),
    );
    if has_native && task_state.as_deref() == Some("needs_me") {
        if !decision_submitted {
            return Ok(());
        }
        match resolve_native(&frame, state, binding, false).await {
            Ok(()) => return remove_preapproved_row(state, account_id, key),
            Err(error) => {
                tracing::debug!(%error, approval_id = %binding.approval_id, "predenied bridge task.resolve deferred");
                return Ok(());
            }
        }
    }
    if task_state.as_deref() == Some("proposed") && task_version == Some(1) {
        match dispatch_bridge_proposal_decision(&frame, state, binding, false).await {
            Ok(()) => remove_preapproved_row(state, account_id, key)?,
            Err(error) => tracing::debug!(
                %error,
                approval_id = %binding.approval_id,
                "predenied bridge task.decline deferred"
            ),
        }
    } else if matches!(task_state.as_deref(), Some("running" | "needs_me"))
        && let Some(version) = task_version
    {
        match dispatch_bridge_cancel(&frame, state, binding, version).await {
            Ok(()) => remove_preapproved_row(state, account_id, key)?,
            Err(error) => tracing::debug!(
                %error,
                approval_id = %binding.approval_id,
                "predenied bridge task.cancel deferred"
            ),
        }
    }
    Ok(())
}

async fn settle_one_preapproved_grant(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    key: &str,
    binding: &Binding,
) -> Result<(), SdkError> {
    let accept_proposal = {
        let Some(account) = state.accounts.get(account_id) else { return Ok(()) };
        let client = &account.client;
        let task = client.task_get(Some(&binding.conversation_id), &binding.task_id)?;
        if matches!(
            task.get("state").and_then(Value::as_str),
            Some("cancelled" | "failed" | "declined" | "done" | "completed")
        ) {
            return remove_preapproved_row(state, account_id, key);
        }
        task.get("state").and_then(Value::as_str) == Some("proposed")
            && task.get("version").and_then(Value::as_u64) == Some(1)
    };
    if accept_proposal {
        let frame = LocalBusFrame::request(
            format!("preapproved-accept-{}", binding.approval_id),
            Some(account_id.to_owned()),
            "task",
            "task.accept",
            json!({}),
        );
        if let Err(error) = dispatch_bridge_proposal_decision(&frame, state, binding, true).await {
            tracing::debug!(
                %error,
                approval_id = %binding.approval_id,
                "preapproved bridge task.accept deferred"
            );
            return Ok(());
        }
    }
    let (state_str, already_resumed, decision_submitted) = {
        let Some(account) = state.accounts.get(account_id) else { return Ok(()) };
        let client = &account.client;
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
        let receipt = binding.receipt(client)?;
        let submitted = account.engine.is_some()
            || receipt.as_ref().is_some_and(|row| {
                matches!(row.delivery_state, DeliveryState::Submitted | DeliveryState::Applied)
            });
        if !submitted {
            account.signal_task_courier();
        }
        let task = client.task_get(Some(&binding.conversation_id), &binding.task_id).ok();
        let state_str =
            task.as_ref().and_then(|t| t.get("state").and_then(Value::as_str)).map(str::to_owned);
        let resumed = state_str.as_deref() == Some("running")
            && receipt.is_some_and(|row| {
                task.as_ref()
                    .and_then(|t| t.get("version").and_then(Value::as_u64))
                    .is_some_and(|v| v > row.binding.opening_revision)
            });
        (state_str, resumed, submitted)
    };
    if already_resumed {
        return remove_preapproved_row(state, account_id, key);
    }
    if state_str.as_deref() == Some("needs_me") && decision_submitted {
        let frame = LocalBusFrame::request(
            format!("preapproved-{}", binding.approval_id),
            Some(account_id.to_owned()),
            "task",
            "task.resolve",
            json!({}),
        );
        match resolve_native(&frame, state, binding, true).await {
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
