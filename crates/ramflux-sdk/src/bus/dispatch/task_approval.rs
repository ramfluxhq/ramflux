// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded approval courier between task endpoints; MCP remains the capability authority.
use crate::client::task::{
    approval::{Job, Packet, Payload, Request},
    invalid, key,
};
use crate::prelude::*;
use serde_json::{Value, json};

pub(in crate::bus) fn list(account: &LocalBusAccountState) -> Result<Vec<Value>, SdkError> {
    let mut rows = account
        .mcp_pending_approvals
        .values()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()?;
    rows.extend(account.client.task_remote_approvals()?);
    rows.extend(account.client.task_approval_decision_rows()?);
    Ok(rows)
}
pub(super) fn decide(
    request: &LocalBusFrame,
    state: &LocalBusDaemonState,
    account_id: &str,
    approved: bool,
) -> Result<Option<Value>, SdkError> {
    let Some(id) =
        request.body["approval_id"].as_str().filter(|id| id.starts_with("task_approval_"))
    else {
        return Ok(None);
    };
    let account = local_bus_account(state, account_id)?;
    let row = account.client.decide_task_approval(id, approved)?;
    account.signal_task_courier();
    Ok(Some(row))
}

fn is_prx_bridge_task_approval(
    db: &AccountDb,
    raw_id: &str,
    receipt: &crate::client::task::approval_retention::Receipt,
) -> Result<bool, SdkError> {
    if let Some(job) = db.load_actor_state::<Job>(&key("approval_decision_out", raw_id))? {
        let approval = &job.packet.request().approval;
        return Ok(approval.server_id == "ramflux-prx-bridge"
            && approval.tool_name == "prx_pending_approval");
    }
    for namespace in ["approval_decision_in", "approval_in"] {
        if let Some(packet) = db.load_actor_state::<Packet>(&key(namespace, raw_id))? {
            let approval = &packet.request().approval;
            return Ok(approval.server_id == "ramflux-prx-bridge"
                && approval.tool_name == "prx_pending_approval");
        }
    }
    Ok(receipt.binding.task_id.starts_with("prx-") && receipt.binding.step_id == "approval")
}

/// Automatically author the corresponding `task.resolve` event when `grant.approve` / `grant.deny`
/// (or `mcp.approval.granted` / `mcp.approval.denied`) decides a PRX bridge
/// `task_approval_<request_id>` intervention whose local task is still in `needs_me`.
pub(crate) async fn settle_inline_task_resolve(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<(), SdkError> {
    if !matches!(
        request.method.as_str(),
        "grant.approve" | "grant.deny" | "mcp.approval.granted" | "mcp.approval.denied"
    ) {
        return Ok(());
    }
    let Some(scoped) =
        request.body["approval_id"].as_str().filter(|id| id.starts_with("task_approval_"))
    else {
        return Ok(());
    };
    let Some(raw_id) = scoped.strip_prefix("task_approval_") else {
        return Ok(());
    };
    let account_id = request_account_id(request)?;
    let Some(receipt) = ({
        let account = local_bus_account(state, account_id)?;
        let client = &account.client;
        let Some(receipt) = client.task_approval_receipt(raw_id)? else {
            return Ok(());
        };
        let db = client.account_db()?;
        if !is_prx_bridge_task_approval(db, raw_id, &receipt)?
            || db.client_record("conversation", &receipt.binding.conversation_id)?.is_none()
        {
            return Ok(());
        }
        let Ok(task) =
            client.task_get(Some(&receipt.binding.conversation_id), &receipt.binding.task_id)
        else {
            return Ok(());
        };
        if task.get("state").and_then(Value::as_str) != Some("needs_me") {
            return Ok(());
        }
        Some(receipt)
    }) else {
        return Ok(());
    };
    let hash = ramflux_protocol::hash_base64url(
        "ramflux.task.approval.inline_resolve.v1",
        &ramflux_protocol::canonical_json_bytes(&(
            &receipt.binding.task_id,
            &receipt.request_id,
            receipt.approved,
        ))?,
    );
    let mut frame = request.clone();
    frame.sdk_api = "task".into();
    frame.method = "task.resolve".into();
    frame.body = json!({
        "conversation_id": receipt.binding.conversation_id,
        "task_id": receipt.binding.task_id,
        "message_id": format!("inline-resolve-{hash}"),
        "step_id": receipt.binding.step_id,
        "base_revision": receipt.binding.opening_revision,
        "target": { "kind": "approval", "grant_id": receipt.grant_id },
        "decision_id": format!("task_approval_{}", receipt.request_id),
        "decision": if receipt.approved { "resume" } else { "deny" },
    });
    if let Err(error) = super::task::dispatch_task(&frame, state).await {
        tracing::debug!(
            %error,
            approval_id = %scoped,
            "inline grant task.resolve deferred"
        );
    }
    Ok(())
}
#[cfg(test)]
pub(crate) async fn drive(account: &mut LocalBusAccountState) -> Result<usize, SdkError> {
    drive_at(account, now_unix_timestamp()).await
}

#[cfg(test)]
pub(super) async fn drive_at(
    account: &mut LocalBusAccountState,
    now: i64,
) -> Result<usize, SdkError> {
    prepare_queue(account);
    drive_queued_at(account, now).await
}

pub(crate) fn prepare_queue(account: &mut LocalBusAccountState) {
    if let Err(error) = apply_decisions(account) {
        tracing::warn!(%error,"task approval decision scan deferred");
    }
    if let Err(error) = cleanup(account) {
        tracing::warn!(%error,"task approval cleanup deferred");
    }
    if let Err(error) = queue_requests(account) {
        tracing::warn!(%error,"task approval request admission deferred; decision courier continues");
    }
}

pub(in crate::bus) fn apply_pending_inbound_decisions(account: &mut LocalBusAccountState) {
    let has_inbound = account
        .client
        .account_db()
        .ok()
        .and_then(|db| db.actor_state_key_page("task/approval_decision_in/", 1).ok())
        .is_some_and(|keys| !keys.is_empty());
    if has_inbound && let Err(error) = apply_decisions(account) {
        tracing::warn!(%error, "task approval inbound decision apply deferred");
    }
}

#[cfg(test)]
async fn drive_queued_at(account: &mut LocalBusAccountState, now: i64) -> Result<usize, SdkError> {
    let mut rows = account.client.account_db()?.task_record_page::<Value>(
        "task/approval_decision_out/",
        "task/approval_decision_out/",
        65,
    )?;
    rows.extend(account.client.account_db()?.task_record_page::<Value>(
        "task/approval_out/",
        "task/approval_out/",
        65,
    )?);
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    super::task_transport::rotate_to_cursor(&mut rows, account.task_approval_cursor);
    let mut sent = 0;
    let mut started = 0;
    for (storage, row) in rows {
        let Some(mut job) = crate::error_policy::task_scan(
            &storage,
            serde_json::from_value::<Job>(row).map_err(SdkError::from),
        )?
        else {
            continue;
        };
        if job.next_at > now || job.packet.deadline() <= now || job.attempts >= 8 {
            continue;
        }
        let Some(bytes) = crate::error_policy::task_scan(&storage, job.packet.bytes())? else {
            continue;
        };
        if started >= 2 {
            break;
        }
        started += 1;
        let request = job.packet.request();
        let result = super::task_approval_transport::send_for_task(
            account,
            &request.binding.conversation_id,
            Some(&request.binding.task_id),
            job.packet.recipient(),
            &bytes,
        )
        .await;
        account.task_approval_cursor = account.task_approval_cursor.wrapping_add(1);
        if matches!(&result, Ok(super::task_transport::Preparation::Deferred)) {
            tokio::task::yield_now().await;
            continue;
        }
        if let Err(error) = &result {
            tracing::debug!(%error, job = %storage, "task approval transport attempt deferred");
        }
        crate::error_policy::task_scan(
            &storage,
            record_delivery(
                account,
                &storage,
                &mut job,
                matches!(&result, Ok(super::task_transport::Preparation::Ready(()))),
                now,
            ),
        )?;
        if matches!(&result, Ok(super::task_transport::Preparation::Ready(()))) {
            sent += 1;
        }
        tokio::task::yield_now().await;
    }
    Ok(sent)
}
fn queue_requests(account: &mut LocalBusAccountState) -> Result<(), SdkError> {
    let local = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?.clone();
    let pending = account.mcp_pending_approvals.values().cloned().collect::<Vec<_>>();
    if pending.is_empty() {
        return Ok(());
    }
    let mut cursor = "task/view/".to_owned();
    let mut made = 0;
    for _ in 0..10 {
        let rows =
            account.client.account_db()?.task_record_page::<Value>("task/view/", &cursor, 101)?;
        let done = rows.len() < 101;
        for (row_key, row) in rows {
            cursor = row_key;
            let result = (|| {
                if row["assignee"] != local.principal_id {
                    return Ok(());
                }
                let Some(conv) = row["conversation_id"].as_str() else { return Ok(()) };
                let Some(id) = row["task_id"].as_str() else { return Ok(()) };
                let history = account.client.task_history(conv, id)?;
                let state = history.state()?;
                let Some(task) = state.task() else { return Ok(()) };
                for step in &task.steps {
                    let Some(ramflux_protocol::NeedsMe::Approval { grant_id }) = &step.needs_me
                    else {
                        continue;
                    };
                    let binding = account.client.task_approval_binding(
                        conv,
                        id,
                        &step.id,
                        step.needs_me.as_ref().ok_or_else(|| invalid("approval target missing"))?,
                    )?;
                    if binding.executor_device_id != local.device_id {
                        continue;
                    }
                    let Some(mut approval) = pending
                        .iter()
                        .find(|a| {
                            a.details["requested_grant_id"].as_str() == Some(grant_id.as_str())
                                || format!("grant_{}", a.approval_id) == *grant_id
                        })
                        .cloned()
                    else {
                        continue;
                    };
                    if approval.expires_at <= now_unix_timestamp() {
                        continue;
                    }
                    approval.details["task_binding"] = serde_json::to_value(&binding)?;
                    approval.details["single_use"] = json!(true);
                    approval.details["full_delegation"] = json!(false);
                    let body = super::grant_mcp::mcp_grant_signing_body(account, &approval)?;
                    let packet = account.client.sign_task_approval(Payload::Request {
                        request: Box::new(Request {
                            binding,
                            approval: approval.clone(),
                            grant_body: body,
                        }),
                    })?;
                    let source_key = key("approval_source", &packet.id()?);
                    if account.client.account_db()?.actor_state_exists(&source_key)?
                        || account.client.task_approval_receipt(&packet.id()?)?.is_some()
                    {
                        continue;
                    }
                    let queued = account.client.account_db()?.write_transaction(|| {
                        account.client.queue_task_approval(&packet)?;
                        account.client.remember_task_approval_source(&packet)?;
                        Ok::<_, SdkError>(())
                    });
                    match queued {
                        Ok(()) => {}
                        Err(SdkError::TaskRefused {
                            reason: crate::TaskRefusalCode::PeerQuotaExhausted,
                            ..
                        }) => continue,
                        Err(error) => return Err(error),
                    }
                    account.mcp_pending_approvals.insert(approval.approval_id.clone(), approval);
                    made += 1;
                    if made >= 2 {
                        return Ok(());
                    }
                }
                Ok::<_, SdkError>(())
            })();
            crate::error_policy::task_scan(&cursor, result)?;
            if made >= 2 {
                return Ok(());
            }
        }
        if done {
            break;
        }
    }
    Ok(())
}
#[path = "task_approval_apply.rs"]
mod apply;
use apply::apply_decisions;
#[path = "task_approval_cleanup.rs"]
mod cleanup;
use cleanup::cleanup;
#[cfg(test)]
#[path = "tests/task_approval.rs"]
mod tests;

pub(in crate::bus) fn record_delivery(
    account: &LocalBusAccountState,
    storage: &str,
    job: &mut Job,
    success: bool,
    now: i64,
) -> Result<(), SdkError> {
    use crate::client::task::approval_retention::{DeliveryReason, DeliveryState};
    job.attempts = job.attempts.saturating_add(1);
    let db = account.client.account_db()?;
    db.write_transaction(|| {
        let decision = matches!(job.packet.payload, Payload::Decision { .. });
        if success {
            if decision {
                account.client.retire_task_approval(&job.packet, DeliveryState::Submitted, None)?;
            }
            db.delete_task_state(storage)?;
        } else {
            job.next_at = now.saturating_add(2_i64.pow(job.attempts.min(6)));
            db.persist_actor_state(storage, job)?;
            if decision {
                let current_state = account
                    .client
                    .task_approval_receipt(&job.packet.id()?)?
                    .map(|receipt| receipt.delivery_state);
                match current_state {
                    Some(DeliveryState::Applied) => {
                        if job.attempts >= 8 {
                            db.delete_task_state(storage)?;
                        }
                    }
                    Some(DeliveryState::Submitted) => {
                        if job.attempts >= 8 {
                            account.client.retire_task_approval(
                                &job.packet,
                                DeliveryState::Submitted,
                                None,
                            )?;
                        }
                    }
                    _ => {
                        account.client.record_task_approval_delivery(
                            &job.packet,
                            if job.attempts >= 8 {
                                DeliveryState::Failed
                            } else {
                                DeliveryState::Pending
                            },
                            Some(if job.attempts >= 8 {
                                DeliveryReason::RetryExhausted
                            } else {
                                DeliveryReason::TransportUnavailable
                            }),
                        )?;
                    }
                }
            }
        }
        Ok(())
    })
}
