// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-authorized task authoring; ingress is a typed local request, never a peer event map.
use crate::client::task::invalid;
use crate::prelude::*;
use ramflux_protocol::{
    TaskAccept, TaskCancel, TaskDecline, TaskEvent, TaskEventBody, TaskProposal, TaskResolve,
    TaskStart, TaskUpdate,
};
use serde_json::{Value, json};

pub(crate) async fn dispatch_task(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    dispatch_task_inner(request, state).await.map_err(|error| match error {
        SdkError::Json(_) => invalid("invalid task request shape"),
        other => other,
    })
}
async fn dispatch_task_inner(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let id = request_account_id(request)?;
    if request.method == "task.accept" {
        super::notification_class::gate_task_accept(request, state)?;
    }
    if matches!(request.method.as_str(), "task.get" | "task.list") {
        return Ok(local_bus_ok(read_task(&local_bus_account(state, id)?.client, request)?));
    }
    if request.method == "task.decision.prove" {
        return prove_decision(request, state);
    }
    let account = local_bus_account_mut(state, id)?;
    let device = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    let principal = device.principal_id.clone();
    let conversation = if let Some(conversation) = request.body["conversation_id"].as_str() {
        conversation.to_owned()
    } else if !matches!(request.method.as_str(), "task.start" | "task.propose") {
        account.client.task_get(None, required(&request.body, "task_id")?)?["conversation_id"]
            .as_str()
            .ok_or_else(|| {
                crate::task_refusal::refused(crate::TaskRefusalCode::NotFound, "task not found")
            })?
            .to_owned()
    } else {
        return Err(invalid("task conversation_id required"));
    };
    let task_id = request.body["task_id"]
        .as_str()
        .map_or_else(crate::new_surface_message_id, |id| Ok(id.to_owned()))?;
    let mut body = request.body.clone();
    let object = body.as_object_mut().ok_or_else(|| invalid("task request must be an object"))?;
    object.remove("message_id");
    object.remove("presence_proof");
    if object.contains_key("proposal_id") {
        return Err(invalid("proposal acceptance uses task.accept {task_id,version}"));
    }
    object.remove("decision_proof_base64");
    let message = request.body["message_id"]
        .as_str()
        .map_or_else(crate::new_surface_message_id, |id| Ok(id.to_owned()))?;
    object.insert("task_id".into(), json!(task_id));
    if request.method == "task.cancel" {
        normalize_cancel_revision(&account.client, &conversation, &task_id, &mut body);
    }
    if request.method == "task.resolve" {
        let step_id = required(&body, "step_id")?.to_owned();
        let decision = account.client.canonical_task_approval_decision(
            required(&body, "decision_id")?,
            &conversation,
            &task_id,
            &step_id,
        )?;
        body["decision_id"] = json!(decision);
    }
    let event = build_event(request, &principal, body)?;
    if let TaskEventBody::Resolve(ref resolve) = event
        && let Some(existing) =
            account.client.existing_task_resolution(&principal, &conversation, resolve)?
    {
        return Ok(local_bus_ok(existing));
    }
    let event =
        TaskEvent::new(conversation, event, sdk_device_signed_fields(&device.device_id, ""))
            .map_err(|error| crate::task_refusal::protocol(&error))?;
    let carrier = account.client.sign_task_event(
        event,
        message,
        request.body["decision_proof_base64"].as_str().map(str::to_owned),
    )?;
    if account.client.task_delivery_receipt(&carrier)?.is_none() {
        if matches!(carrier.event()?.event(), TaskEventBody::Resolve(_)) {
            account.client.preflight_task_intent(&carrier)?;
        } else {
            account.client.preflight_task(&carrier)?;
        }
    }
    let response = super::task_transport::send(account, &carrier).await?;
    super::task_approval::prepare_queue(account);
    Ok(local_bus_ok(response))
}

fn normalize_cancel_revision(
    client: &RamfluxClient,
    conversation: &str,
    task_id: &str,
    body: &mut Value,
) {
    let observed =
        client.task_get(Some(conversation), task_id).ok().and_then(|view| view["version"].as_u64());
    if let Some(object) = body.as_object_mut() {
        if !object.contains_key("base_revision") && !object.contains_key("version") {
            if let Some(version) = observed {
                object.insert("base_revision".into(), json!(version));
            }
        } else if !object.contains_key("base_revision")
            && let Some(passed) = object.get("version").and_then(Value::as_u64)
            && let Some(version) = observed
            && passed == version.saturating_add(1)
        {
            object.insert("version".into(), json!(version));
        }
    }
}
pub(crate) fn read_task(
    client: &RamfluxClient,
    request: &LocalBusFrame,
) -> Result<Value, SdkError> {
    match request.method.as_str() {
        "task.get" => client.task_get(
            request.body["conversation_id"].as_str(),
            required(&request.body, "task_id")?,
        ),
        "task.list" => client.task_list(
            required(&request.body, "conversation_id")?,
            request.body["state"].as_str(),
            request.body["cursor"].as_str().unwrap_or(""),
            request.body["limit"]
                .as_u64()
                .map(u32::try_from)
                .transpose()
                .map_err(|_| invalid("invalid task list limit"))?
                .unwrap_or(50),
        ),
        _ => Err(invalid("unsupported task read")),
    }
}
fn required<'a>(body: &'a Value, name: &str) -> Result<&'a str, SdkError> {
    body[name]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| invalid(format!("task {name} required")))
}

fn prove_decision(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    use crate::client::task::decision::Evidence;
    use ramflux_protocol::NeedsMe;
    let account = local_bus_account(state, request_account_id(request)?)?;
    let conversation = required(&request.body, "conversation_id")?;
    let resolution: TaskResolve = serde_json::from_value(request.body["resolution"].clone())?;
    let evidence = match &resolution.target {
        NeedsMe::Approval { .. } if resolution.decision == ramflux_protocol::TaskDecision::Deny => {
            Evidence::Denied {
                record: Box::new(
                    account
                        .client
                        .account_db()?
                        .load_actor_state(&format!("mcp/denied/{}", resolution.decision_id))?
                        .ok_or_else(|| invalid("verified task MCP denial not found"))?,
                ),
            }
        }
        NeedsMe::Approval { grant_id } => Evidence::Grant {
            record: Box::new(
                account
                    .mcp_grants
                    .get(grant_id)
                    .cloned()
                    .ok_or_else(|| invalid("verified task MCP grant not found"))?,
            ),
        },
        NeedsMe::Choice { surface_id } | NeedsMe::Input { surface_id } => {
            let principal = &account
                .client
                .device_branch
                .as_ref()
                .ok_or(SdkError::IdentityRootMissing)?
                .principal_id;
            Evidence::Surface {
                receipt_base64: account.client.task_surface_receipt(
                    conversation,
                    surface_id,
                    principal,
                    &resolution.decision_id,
                )?,
            }
        }
    };
    let proof = account.client.witness_task_decision(conversation, resolution, evidence)?;
    Ok(local_bus_ok(json!({"decision_proof_base64":proof.encoded()?})))
}

fn build_event(
    request: &LocalBusFrame,
    principal: &str,
    mut body: Value,
) -> Result<TaskEventBody, SdkError> {
    let object = body.as_object_mut().ok_or_else(|| invalid("task request must be an object"))?;
    Ok(match request.method.as_str() {
        "task.start" => {
            object.insert("requester".into(), json!(principal));
            TaskEventBody::Start(serde_json::from_value::<TaskStart>(body)?)
        }
        "task.propose" => {
            object.insert("proposer".into(), json!(principal));
            TaskEventBody::Proposal(serde_json::from_value::<TaskProposal>(body)?)
        }
        method => {
            object.remove("conversation_id");
            match method {
                "task.accept" => TaskEventBody::Accept(serde_json::from_value::<TaskAccept>(body)?),
                "task.decline" => {
                    TaskEventBody::Decline(serde_json::from_value::<TaskDecline>(body)?)
                }
                "task.update" => TaskEventBody::Update(serde_json::from_value::<TaskUpdate>(body)?),
                "task.cancel" => {
                    if let Some(version) = object.remove("version")
                        && object.insert("base_revision".into(), version).is_some()
                    {
                        return Err(invalid("specify version or base_revision, not both"));
                    }
                    TaskEventBody::Cancel(serde_json::from_value::<TaskCancel>(body)?)
                }
                "task.resolve" => {
                    TaskEventBody::Resolve(serde_json::from_value::<TaskResolve>(body)?)
                }
                _ => return Err(invalid("unsupported task method")),
            }
        }
    })
}

#[cfg(test)]
#[path = "tests/task_authority.rs"]
mod tests;
