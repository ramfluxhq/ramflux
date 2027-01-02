// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local bus methods for live agent progress and a single-tap run approval.
//! The host publishes. The owner's client decides. The first stored decision wins.

use crate::client::agent_activity;
use crate::prelude::*;
use serde_json::{Value, json};

pub(crate) async fn dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    match request.method.as_str() {
        "agent.progress" => progress(request, state),
        "agent.approval.publish" => publish(request, state),
        "agent.approval.decide" => decide(request, state).await,
        "agent.approval.list" => list(request, state),
        other => Err(SdkError::LocalBus(format!("unsupported local bus method: {other}"))),
    }
}

fn progress(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let body = &request.body;
    let kind = required(body, "kind")?;
    if !matches!(kind, "typing" | "delta" | "tool" | "gap" | "final" | "attachment") {
        return Err(field_invalid("kind"));
    }
    if kind == "delta" && body.get("child_run_id").and_then(Value::as_str).is_some() {
        return Ok(local_bus_ok(json!({"ignored": true})));
    }
    let activity = body.get("state").and_then(Value::as_str);
    let terminal = matches!(activity, Some("cancelled" | "interrupted"));
    if kind == "typing"
        && activity.is_some_and(|state| !matches!(state, "thinking" | "provider_waiting"))
        && !terminal
    {
        return Ok(local_bus_ok(json!({"ignored": true})));
    }
    let run_id = required(body, "run_id")?;
    let idx = body.get("idx").and_then(Value::as_u64).ok_or_else(|| field_invalid("idx"))?;
    let conversation_id = body
        .get("conversation_id")
        .and_then(Value::as_str)
        .filter(|value| agent_activity::conversation_ok(value))
        .ok_or_else(|| field_invalid("conversation_id"))?;
    let mut record = json!({
        "conversation_id": conversation_id,
        "session": optional_session(body, "session").unwrap_or(conversation_id),
        "agent": resolve_agent_anchor(
            state,
            &account_id,
            conversation_id,
            optional(body, "agent").unwrap_or(""),
        ),
        "run_id": run_id,
        "idx": idx,
        "kind": kind,
        "source": "prx",
    });
    copy_text(&mut record, body, "text", 4096)?;
    if let Some(tool) = body
        .get("tool")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty() && text.len() <= 512 && !text.chars().any(char::is_control))
    {
        record["tool"] = json!(tool);
    }
    copy_label(&mut record, body, "phase");
    copy_label(&mut record, body, "cause");
    copy_label(&mut record, body, "child_run_id");
    copy_label(&mut record, body, "reason");
    copy_reference(&mut record, body, "tool_call_id")?;
    copy_reference(&mut record, body, "task_id")?;
    copy_reference(&mut record, body, "turn_id")?;
    copy_reference(&mut record, body, "input_message_id")?;
    copy_label(&mut record, body, "error_code");
    copy_text(&mut record, body, "error_message", 4096)?;
    if kind == "attachment" {
        attachment_activity(&mut record, body, activity)?;
    }
    if kind == "typing" && !terminal {
        record["state"] = json!("thinking");
        if activity == Some("provider_waiting") {
            provider_wait_activity(&mut record, body)?;
        }
    }
    if let Some(activity) = activity.filter(|state| matches!(*state, "cancelled" | "interrupted")) {
        record["state"] = json!(activity);
    }
    if matches!(kind, "tool" | "final") && matches!(activity, Some("done" | "failed")) {
        record["state"] = json!(activity);
    }
    let slot = idx % u64::from(MAX_SLOTS);
    let state_kind = format!("agent-progress/{run_id}/{kind}/{slot}");
    finish(
        state,
        &account_id,
        &state_kind,
        record,
        json!({"run_id": run_id, "idx": idx, "kind": kind}),
    )
}

fn attachment_activity(
    record: &mut Value,
    body: &Value,
    activity: Option<&str>,
) -> Result<(), SdkError> {
    let code = required(body, "code")?;
    if activity != Some("refused")
        || !matches!(
            code,
            "attachment_size_mismatch"
                | "attachment_digest_mismatch"
                | "attachment_name_invalid"
                | "attachment_file_refused"
        )
    {
        return Err(field_invalid("code"));
    }
    record["state"] = json!("refused");
    let object = body
        .get("object_id")
        .and_then(Value::as_str)
        .filter(|value| {
            !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
        })
        .ok_or_else(|| field_invalid("object_id"))?;
    record["object_id"] = json!(object);
    record["code"] = json!(code);
    if let Some(index) = body.get("attachment_index") {
        record["attachment_index"] =
            json!(index.as_u64().ok_or_else(|| field_invalid("attachment_index"))?);
    }
    Ok(())
}

fn provider_wait_activity(record: &mut Value, body: &Value) -> Result<(), SdkError> {
    let wait_ms =
        body.get("wait_ms").and_then(Value::as_u64).ok_or_else(|| field_invalid("wait_ms"))?;
    let retry_at =
        body.get("retry_at").and_then(Value::as_str).ok_or_else(|| field_invalid("retry_at"))?;
    let instant =
        ::time::OffsetDateTime::parse(retry_at, &::time::format_description::well_known::Rfc3339)
            .map_err(|_| field_invalid("retry_at"))?;
    if instant.offset() != ::time::UtcOffset::UTC {
        return Err(field_invalid("retry_at"));
    }
    record["state"] = json!("provider_waiting");
    record["wait_ms"] = json!(wait_ms);
    record["retry_at"] = json!(retry_at);
    Ok(())
}

fn publish(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let mut record = approval_record(&request.body, "prx")?;
    let conversation_id = record
        .get("conversation_id")
        .and_then(Value::as_str)
        .filter(|value| agent_activity::conversation_ok(value))
        .ok_or_else(|| field_invalid("conversation_id"))?
        .to_owned();
    let current_agent = optional(&record, "agent").unwrap_or("").to_owned();
    record["agent"] =
        json!(resolve_agent_anchor(state, &account_id, &conversation_id, &current_agent,));
    let record = super::agent_approval::prepare(request, state, record)?;
    let id = required(&record, "approval_id")?;
    let state_kind = format!("agent-approval/{id}");
    finish(state, &account_id, &state_kind, record.clone(), record)
}

pub(super) fn parse_decision(body: &Value) -> Result<&'static str, SdkError> {
    let explicit = match body.get("decision") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_str() {
            Some("approved") => Some("approved"),
            Some("denied") => Some("denied"),
            _ => return Err(field_invalid("decision")),
        },
    };
    let flag = match body.get("approved") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_bool() {
            Some(true) => Some("approved"),
            Some(false) => Some("denied"),
            None => return Err(field_invalid("approved")),
        },
    };
    match (explicit, flag) {
        (Some(left), Some(right)) if left != right => Err(field_invalid("decision")),
        (Some(decision), _) | (None, Some(decision)) => Ok(decision),
        (None, None) => Err(field_invalid("decision")),
    }
}

fn resolve_agent_anchor(
    state: &LocalBusDaemonState,
    account_id: &str,
    conversation_id: &str,
    current: &str,
) -> String {
    if !current.is_empty() {
        return current.to_owned();
    }
    let Ok(account) = local_bus_account(state, account_id) else {
        return String::new();
    };
    if account.client.born_v3_account.as_ref().is_some_and(|born| {
        born.record().body.principal_kind == ramflux_protocol::PrincipalKind::HeadlessAi
    }) && let Ok(anchor) = account.client.own_account_anchor()
        && !anchor.is_empty()
    {
        return anchor;
    }
    if let Ok(db) = account.client.account_db()
        && let Ok(Some(thread)) = db.client_record("conversation", conversation_id)
        && let Some(participants) = thread.get("participants").and_then(Value::as_array)
    {
        for principal in participants.iter().filter_map(Value::as_str) {
            if let Ok(Some(identity)) = db.client_record("identity", principal)
                && matches!(
                    identity.get("kind").and_then(Value::as_str),
                    Some("headless_ai" | "bot" | "workflow")
                )
                && let Some(anchor) = identity
                    .get("contact_identity_commitment")
                    .and_then(Value::as_str)
                    .filter(|anchor| !anchor.is_empty())
            {
                return anchor.to_owned();
            }
        }
    }
    account.client.own_account_anchor().unwrap_or_default()
}

pub(super) fn current_epoch_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

async fn decide(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let id = required(&request.body, "approval_id")?;
    let decision = parse_decision(&request.body)?;
    let state_kind = format!("agent-approval/{id}");
    let existing = {
        let client = &local_bus_account_mut(state, &account_id)?.client;
        client.account_db()?.load_actor_state::<Value>(&state_kind)?
    };
    let Some(existing) = existing else {
        return Err(refused("approval_not_found", id, None, None));
    };
    super::agent_approval::verify_record_bridge_scope(
        &local_bus_account(state, &account_id)?.client,
        &account_id,
        &existing,
    )?;
    // A stored decision wins over the expiry clock. Another tap with a conflicting choice sees
    // `approval_already_decided`, while a card closed by deadline expiry sees `approval_expired`.
    if existing.get("status").and_then(Value::as_str) == Some("decided") {
        let stored_decision = existing.get("decision").and_then(Value::as_str);
        let cause =
            existing.get("outcome").or_else(|| existing.get("cause")).and_then(Value::as_str);
        let is_local_owner_choice = existing.get("source").and_then(Value::as_str) == Some("owner")
            && !matches!(cause, Some("expired" | "cancelled" | "orphaned"));
        if is_local_owner_choice && stored_decision == Some(decision) {
            return Ok(local_bus_ok(existing));
        }
        if cause == Some("expired") {
            return Err(refused("approval_expired", id, stored_decision, Some("expired")));
        }
        return Err(refused("approval_already_decided", id, stored_decision, cause));
    }
    let unix_secs = crate::time::now_unix_timestamp();
    let epoch_millis = current_epoch_millis();
    if existing.get("decision").and_then(Value::as_str).is_none_or(str::is_empty)
        && super::agent_approval::row_deadline_expired(&existing, unix_secs, epoch_millis)?
    {
        let expired = super::agent_approval::build_expired_closure(&existing);
        super::agent_approval::persist_reconciled_row(state, &account_id, &state_kind, &expired)?;
        return Err(refused(
            "approval_expired",
            id,
            existing.get("decision").and_then(Value::as_str),
            Some("expired"),
        ));
    }
    let mut record = existing;
    if super::agent_approval::decide_bound(request, state, &account_id, &mut record).await? {
        return finish(state, &account_id, &state_kind, record.clone(), record);
    }
    if decision == "approved" {
        super::notification_class::require_approved_proof(
            &local_bus_account(state, &account_id)?.client,
            &account_id,
            id,
            &request.body,
        )?;
    }
    record["status"] = json!("decided");
    record["decision"] = json!(decision);
    record["source"] = json!("owner");
    record.as_object_mut().ok_or_else(|| field_invalid("record"))?.remove("cause");
    finish(state, &account_id, &state_kind, record.clone(), record)
}

fn list(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let unix_secs = crate::time::now_unix_timestamp();
    let epoch_millis = current_epoch_millis();
    if request.body.get("approval_id").is_some() {
        let id = required(&request.body, "approval_id")?;
        let key = format!("agent-approval/{id}");
        let mut row = local_bus_account(state, &account_id)?
            .client
            .account_db()?
            .load_actor_state::<Value>(&key)?;
        if let Some(current) = row.as_ref()
            && let Some(reconciled) = super::agent_approval::compute_reconciled_row(
                &local_bus_account(state, &account_id)?.client,
                &account_id,
                current,
                unix_secs,
                epoch_millis,
            )?
        {
            super::agent_approval::persist_reconciled_row(state, &account_id, &key, &reconciled)?;
            row = Some(reconciled);
        }
        return Ok(local_bus_ok(json!({"approvals":row.into_iter().collect::<Vec<_>>()})));
    }
    let include_decided = match request.body.get("include_decided") {
        None => false,
        Some(value) => value.as_bool().ok_or_else(|| field_invalid("include_decided"))?,
    };
    let keys = local_bus_account(state, &account_id)?
        .client
        .account_db()?
        .actor_state_key_page("agent-approval/", 256)?;
    let mut approvals = Vec::new();
    for key in keys {
        let Some(mut row) = local_bus_account(state, &account_id)?
            .client
            .account_db()?
            .load_actor_state::<Value>(&key)?
        else {
            continue;
        };
        if let Some(reconciled) = super::agent_approval::compute_reconciled_row(
            &local_bus_account(state, &account_id)?.client,
            &account_id,
            &row,
            unix_secs,
            epoch_millis,
        )? {
            super::agent_approval::persist_reconciled_row(state, &account_id, &key, &reconciled)?;
            row = reconciled;
        }
        let pending_for_human = !super::agent_approval::row_has_human_or_terminal_decision(&row)
            && !super::agent_approval::row_deadline_expired(&row, unix_secs, epoch_millis)?;
        if include_decided || pending_for_human {
            approvals.push(row);
        }
    }
    Ok(local_bus_ok(json!({"approvals": approvals})))
}

pub(in crate::bus) fn replayed_owner_copy(
    state: &LocalBusDaemonState,
    account_id: &str,
    request: &LocalBusFrame,
) -> Result<Option<Box<super::super::actor::OwnerActivity>>, SdkError> {
    let state_kind = match request.method.as_str() {
        "agent.approval.publish" => {
            let Some(id) = optional(&request.body, "approval_id") else { return Ok(None) };
            format!("agent-approval/{id}")
        }
        "agent.progress" => {
            let Some(run_id) = optional(&request.body, "run_id") else { return Ok(None) };
            let Some(kind) = optional(&request.body, "kind") else { return Ok(None) };
            let Some(idx) = request.body.get("idx").and_then(Value::as_u64) else {
                return Ok(None);
            };
            let slot = idx % u64::from(MAX_SLOTS);
            format!("agent-progress/{run_id}/{kind}/{slot}")
        }
        _ => return Ok(None),
    };
    let Some(owner) = owner_id(state, account_id)? else {
        return Ok(None);
    };
    let Some(record) =
        local_bus_account(state, account_id)?.client.account_db()?.load_actor_state(&state_kind)?
    else {
        return Ok(None);
    };
    Ok(Some(Box::new(owner_activity(state, account_id, &owner, &state_kind, record)?)))
}

fn finish(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    state_kind: &str,
    record: Value,
    response_body: Value,
) -> Result<LocalBusDispatchResult, SdkError> {
    let owner = owner_id(state, account_id)?;
    let mut result = local_bus_ok(response_body);
    if !commit_one(state, account_id, state_kind, record.clone())? {
        return Ok(result);
    }
    if let Some(owner) = owner {
        result.owner_copy =
            Some(Box::new(owner_activity(state, account_id, &owner, state_kind, record)?));
    }
    Ok(result)
}

/// The human custodian of a headless agent. `Ok(None)` is an account with no owner copy.
fn owner_id(state: &LocalBusDaemonState, account_id: &str) -> Result<Option<String>, SdkError> {
    let Some(born) = local_bus_account(state, account_id)?.client.born_v3_account.as_ref() else {
        return Ok(None);
    };
    if born.record().body.principal_kind != ramflux_protocol::PrincipalKind::HeadlessAi {
        return Ok(None);
    }
    match born.custodian_account_id() {
        Some(id) if !id.is_empty() && id != account_id => Ok(Some(id.to_owned())),
        _ => {
            tracing::warn!(
                account_id,
                reason_code = "owner_missing",
                "agent activity owner copy was not stored"
            );
            Err(owner_missing())
        }
    }
}

pub(super) fn commit_one(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    state_kind: &str,
    record: Value,
) -> Result<bool, SdkError> {
    let client = &local_bus_account_mut(state, account_id)?.client;
    let Some(stored) = agent_activity::commit(client, state_kind, record)? else {
        return Ok(false);
    };
    let _ = agent_activity::fan_out(client, state_kind, &stored);
    Ok(true)
}

/// The owner copy, with the owner-agent conversation. The owner's actor commits it.
fn owner_activity(
    state: &LocalBusDaemonState,
    agent_id: &str,
    owner_id: &str,
    state_kind: &str,
    mut record: Value,
) -> Result<super::super::actor::OwnerActivity, SdkError> {
    let scope = owner_scope(state, agent_id, owner_id)?;
    let object = record.as_object_mut().ok_or_else(|| field_invalid("record"))?;
    object.insert("conversation_id".to_owned(), json!(scope));
    Ok(super::super::actor::OwnerActivity {
        owner_id: owner_id.to_owned(),
        state_kind: state_kind.to_owned(),
        record,
    })
}

fn owner_scope(
    state: &LocalBusDaemonState,
    agent_id: &str,
    owner_id: &str,
) -> Result<String, SdkError> {
    let agent = match local_bus_account(state, agent_id)?.client.own_account_anchor() {
        Ok(anchor) => anchor,
        Err(error) => return Err(noted("owner_scope_unavailable", owner_id, error)),
    };
    let now = match super::super::custody_setup::now() {
        Ok(now) => now,
        Err(error) => return Err(noted("owner_scope_unavailable", owner_id, error)),
    };
    let owner = match crate::custody::load_account(&state.config.data_root, owner_id, now) {
        Ok(owner) => owner,
        Err(error) => return Err(noted("owner_scope_unavailable", owner_id, error)),
    };
    match crate::custody::agent_creation::expected_scope(
        &owner.record().body.account_anchor,
        &agent,
    ) {
        Ok(scope) => Ok(scope),
        Err(error) => Err(noted("owner_scope_unavailable", owner_id, error)),
    }
}

fn noted(reason: &'static str, owner_id: &str, error: SdkError) -> SdkError {
    tracing::warn!(
        %error,
        owner_id,
        reason_code = reason,
        "agent activity owner copy was not stored"
    );
    error
}

fn owner_missing() -> SdkError {
    SdkError::LocalBusRefused {
        code: "owner_missing".into(),
        message: "owner_missing".into(),
        body: Box::new(json!({"reason_code":"owner_missing"})),
    }
}

fn approval_record(body: &Value, source: &str) -> Result<Value, SdkError> {
    if body.get("source").and_then(Value::as_str) != Some(source) {
        return Err(field_invalid("source"));
    }
    let status = required(body, "status")?;
    if status != "pending" && status != "decided" && status != "unknown" {
        return Err(field_invalid("status"));
    }
    let decision = optional(body, "decision");
    if status == "decided" && !decision.is_some_and(decision_token) && body.get("outcome").is_none()
    {
        return Err(field_invalid("decision"));
    }
    let approval_id = required(body, "approval_id")?;
    let conversation_id = body
        .get("conversation_id")
        .and_then(Value::as_str)
        .filter(|value| agent_activity::conversation_ok(value))
        .ok_or_else(|| field_invalid("conversation_id"))?;
    let mut record = json!({
        "approval_id": approval_id,
        "conversation_id": conversation_id,
        "session": optional_session(body, "session").unwrap_or(conversation_id),
        "agent": optional(body, "agent").unwrap_or(""),
        "status": status,
        "source": source,
        "tool": preview_text(body, "tool", 128)?,
        "preview": preview_text(body, "preview", 512)?,
        "expires_at": expiry_text(body)?,
    });
    if let Some(run_id) = optional(body, "run_id") {
        record["run_id"] = json!(run_id);
    }
    if let Some(decision) = decision {
        record["decision"] = json!(decision);
    }
    if let Some(cause) = optional(body, "cause") {
        record["cause"] = json!(cause);
    } else if decision == Some("expired") {
        record["cause"] = json!("expired");
    }
    Ok(record)
}

fn copy_text(record: &mut Value, body: &Value, key: &str, max: usize) -> Result<(), SdkError> {
    let Some(text) = body.get(key).and_then(Value::as_str) else {
        return Ok(());
    };
    if text
        .chars()
        .any(|character| !matches!(character, '\n' | '\r' | '\t') && character.is_control())
    {
        return Err(field_invalid(key));
    }
    record[key] = json!(cap_bytes(text, max));
    Ok(())
}

fn copy_label(record: &mut Value, body: &Value, key: &str) {
    if let Some(text) = optional(body, key) {
        record[key] = json!(text);
    }
}

fn copy_reference(record: &mut Value, body: &Value, key: &str) -> Result<(), SdkError> {
    if let Some(value) = body.get(key) {
        let id = value
            .as_str()
            .filter(|id| !id.is_empty() && id.len() <= 512 && !id.chars().any(char::is_control))
            .ok_or_else(|| field_invalid(key))?;
        record[key] = json!(id);
    }
    Ok(())
}

pub(super) fn preview_text(body: &Value, key: &str, max: usize) -> Result<String, SdkError> {
    let Some(text) = body.get(key).and_then(Value::as_str) else {
        return Ok(String::new());
    };
    if text.chars().any(char::is_control) {
        return Err(field_invalid(key));
    }
    Ok(cap_bytes(text, max))
}

fn expiry_text(body: &Value) -> Result<String, SdkError> {
    let Some(text) = body.get("expires_at").and_then(Value::as_str) else {
        return Ok(String::new());
    };
    if text.is_empty() {
        return Ok(String::new());
    }
    let legal = text.len() <= 40
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b':' | b'T' | b'Z' | b'+' | b'.')
        });
    if legal { Ok(text.to_owned()) } else { Err(field_invalid("expires_at")) }
}

fn required<'a>(body: &'a Value, key: &str) -> Result<&'a str, SdkError> {
    optional(body, key).ok_or_else(|| field_invalid(key))
}

fn optional<'a>(body: &'a Value, key: &str) -> Option<&'a str> {
    body.get(key).and_then(Value::as_str).filter(|text| id_ok(text))
}

fn optional_session<'a>(body: &'a Value, key: &str) -> Option<&'a str> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|text| id_ok(text) || agent_activity::conversation_ok(text))
}

fn id_ok(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 512
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn cap_bytes(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("").to_owned()
}

/// A stored decision id. Only `approved` is approved; every other id is not.
fn decision_token(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn field_invalid(key: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: "field_invalid".into(),
        message: "field_invalid".into(),
        body: Box::new(json!({"reason_code":"field_invalid","details":{"cause":key}})),
    }
}

pub(crate) fn refused(
    code: &str,
    approval_id: &str,
    decision: Option<&str>,
    cause: Option<&str>,
) -> SdkError {
    SdkError::LocalBusRefused {
        code: code.into(),
        message: code.into(),
        body: Box::new(json!({
            "reason_code": code,
            "details": {"approval_id": approval_id, "decision": decision, "cause": cause}
        })),
    }
}

const MAX_SLOTS: u16 = 128;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::native_test_support::people::native_person;

    #[test]
    fn expired_approvals_hide_from_pending_list_and_return_approval_expired_on_decide()
    -> Result<(), Box<dyn std::error::Error>> {
        let human = native_person("approval-owner", "primary")?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async move {
            let root = ramflux_test_support::TestPath::new()
                .expect("test: allocate fixture directory")
                .child(format!("agent-approval-expiry-{}", std::process::id()));
            let config = LocalBusConfig::new(root.join("bus.sock"), &root);
            let mut state = LocalBusDaemonState {
                account_index: None,
                nodes: crate::node::NodeStore::default(),
                config,
                accounts: BTreeMap::new(),
                active_account_id: None,
                attended_accounts: BTreeSet::new(),
                subscribers: BTreeMap::new(),
            };
            state.accounts.insert("approval-owner".to_owned(), human);
            let dm = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";

            for (id, expires_at) in
                [("app-expired", "2020-01-01T00:00:00Z"), ("app-live", "2099-01-01T00:00:00Z")]
            {
                let pub_req = LocalBusFrame::request(
                    id,
                    Some("approval-owner".into()),
                    "agent",
                    "agent.approval.publish",
                    json!({
                        "source": "prx",
                        "status": "pending",
                        "approval_id": id,
                        "conversation_id": dm,
                        "tool": "shell.exec",
                        "preview": "ls",
                        "expires_at": expires_at,
                    }),
                );
                dispatch(&pub_req, &mut state).await?;
            }

            let pending_only = dispatch(
                &LocalBusFrame::request(
                    "list-pending",
                    Some("approval-owner".into()),
                    "agent",
                    "agent.approval.list",
                    json!({"include_decided": false}),
                ),
                &mut state,
            )
            .await?
            .response_body;
            let ids: Vec<&str> = pending_only["approvals"]
                .as_array()
                .expect("test: approvals array")
                .iter()
                .filter_map(|row| row["approval_id"].as_str())
                .collect();
            assert_eq!(
                ids,
                vec!["app-live"],
                "expired pending cards must not appear as active pending"
            );

            // Negative control: include_decided=true still returns both historical and live rows.
            let all = dispatch(
                &LocalBusFrame::request(
                    "list-all",
                    Some("approval-owner".into()),
                    "agent",
                    "agent.approval.list",
                    json!({"include_decided": true}),
                ),
                &mut state,
            )
            .await?
            .response_body;
            assert_eq!(
                all["approvals"].as_array().expect("test: all approvals").len(),
                2,
                "negative control: include_decided=true must return both rows"
            );

            // Deciding the expired row must return approval_expired on both first and repeated conflicting taps.
            for choice in ["approved", "approved"] {
                let Err(err) = dispatch(
                    &LocalBusFrame::request(
                        "decide-exp",
                        Some("approval-owner".into()),
                        "agent",
                        "agent.approval.decide",
                        json!({"approval_id": "app-expired", "decision": choice}),
                    ),
                    &mut state,
                )
                .await
                else {
                    panic!("test: expired card must refuse approval");
                };
                assert!(
                    matches!(&err, SdkError::LocalBusRefused { code, .. } if code == "approval_expired"),
                    "expected approval_expired on repeated tap, got {err:?}"
                );
            }
            Ok(())
        })
    }

    #[test]
    fn verify_approved_proof_present_prechecks_without_burning_single_use_note()
    -> Result<(), Box<dyn std::error::Error>> {
        let human = native_person("approval-owner-proof", "primary")?;
        let root = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!("agent-approval-proof-{}", std::process::id()));
        let config = LocalBusConfig::new(root.join("bus.sock"), &root);
        let mut state = LocalBusDaemonState {
            account_index: None,
            nodes: crate::node::NodeStore::default(),
            config,
            accounts: BTreeMap::new(),
            active_account_id: None,
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        };
        state.accounts.insert("approval-owner-proof".to_owned(), human);
        let minted = super::super::notification_class::dispatch(
            &LocalBusFrame::request(
                "mint-1",
                Some("approval-owner-proof".into()),
                "account",
                "account.presence.note",
                json!({"reference": "app-live"}),
            ),
            &state,
        )?
        .response_body;
        let proof = minted["presence_proof"].as_str().expect("test: minted proof");
        let owner_client = &state.accounts.get("approval-owner-proof").expect("test: owner").client;
        assert!(
            super::super::notification_class::verify_approved_proof_present(
                owner_client,
                "approval-owner-proof",
                "app-live",
                &json!({}),
            )
            .is_err(),
            "negative control: missing presence_proof must fail precheck"
        );
        assert!(
            super::super::notification_class::verify_approved_proof_present(
                owner_client,
                "approval-owner-proof",
                "other-ref",
                &json!({"presence_proof": proof}),
            )
            .is_err(),
            "negative control: wrong reference must fail precheck"
        );
        super::super::notification_class::verify_approved_proof_present(
            owner_client,
            "approval-owner-proof",
            "app-live",
            &json!({"presence_proof": proof}),
        )?;
        super::super::notification_class::require_approved_proof(
            owner_client,
            "approval-owner-proof",
            "app-live",
            &json!({"presence_proof": proof}),
        )?;
        assert!(
            super::super::notification_class::verify_approved_proof_present(
                owner_client,
                "approval-owner-proof",
                "app-live",
                &json!({"presence_proof": proof}),
            )
            .is_err(),
            "consumed single-use note must fail subsequent precheck"
        );
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bridge_decisions_and_stale_terminal_expired_or_orphan_rows_converge_immediately()
    -> Result<(), Box<dyn std::error::Error>> {
        let human = native_person("owner-human", "desktop")?;
        let bot = native_person("hosted-bot", "agent-host")?;
        let intruder = native_person("foreign-intruder", "phone")?;
        crate::client::native_test_support::people::install_native_directories(&[
            &human, &bot, &intruder,
        ])?;

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async move {
            let human_anchor = human.client.own_account_anchor()?;
            let bot_anchor = bot.client.own_account_anchor()?;
            let intruder_anchor = intruder.client.own_account_anchor()?;
            let dm = ramflux_protocol::message::dm_scope::derive(&human_anchor, &bot_anchor)?;
            let human_principal = human.gateway_config.principal_id.clone();
            let bot_principal = bot.gateway_config.principal_id.clone();
            let intruder_principal = intruder.gateway_config.principal_id.clone();

            human.client.account_db()?.persist_client_record(
                "conversation",
                &dm,
                &json!({
                    "id": dm,
                    "kind": "direct",
                    "group_id": Value::Null,
                    "participants": [human_principal, bot_principal],
                    "participant_roots": [human_anchor, bot_anchor],
                }),
            )?;
            intruder.client.account_db()?.persist_client_record(
                "conversation",
                &dm,
                &json!({
                    "id": dm,
                    "kind": "direct",
                    "group_id": Value::Null,
                    "participants": [intruder_principal, bot_principal],
                    "participant_roots": [intruder_anchor, bot_anchor],
                }),
            )?;

            let root = ramflux_test_support::TestPath::new()
                .expect("test: allocate fixture directory")
                .child(format!("agent-approval-reconcile-{}", std::process::id()));
            let config = LocalBusConfig::new(root.join("bus.sock"), &root);
            let mut state = LocalBusDaemonState {
                account_index: None,
                nodes: crate::node::NodeStore::default(),
                config,
                accounts: BTreeMap::new(),
                active_account_id: Some("owner-human".into()),
                attended_accounts: BTreeSet::new(),
                subscribers: BTreeMap::new(),
            };
            state.accounts.insert("owner-human".into(), human);
            state.accounts.insert("hosted-bot".into(), bot);
            state.accounts.insert("foreign-intruder".into(), intruder);

            let make_bridge_card = |approval_id: &str, msg_id: &str, deadline_ms: Value| {
                let task_id = format!(
                    "prx-{}",
                    ramflux_protocol::hash_base64url(
                        "ramflux.agent.prx.task.v1",
                        &ramflux_protocol::canonical_json_bytes(&(&dm, approval_id))
                            .expect("test: canonical json"),
                    )
                );
                let card = json!({
                    "approval_id": approval_id,
                    "conversation_id": dm,
                    "session": dm,
                    "source": "prx",
                    "status": "pending",
                    "tool": "shell.exec",
                    "preview": "shell.exec: ls -la",
                    "expires_at": "",
                    "expires_at_ms": deadline_ms,
                    "bridge_binding": {
                        "account_id": "hosted-bot",
                        "conversation_id": dm,
                        "message_id": msg_id,
                        "turn_id": format!("turn-{approval_id}"),
                        "approval_id": approval_id,
                        "native_approval_id": format!("native-{approval_id}"),
                        "task_id": task_id,
                        "step_id": "approval",
                        "grant_id": format!("grant_native-{approval_id}"),
                        "arguments_hash": "11".repeat(32),
                        "deadline_ms": deadline_ms,
                    }
                });
                (task_id, card)
            };

            // 1. Live bridge cards (including a long-running >2h turn prompt message with a valid
            //    future `deadline_ms` before `TaskProposal(v1)` lands!):
            let future_ms = current_epoch_millis().saturating_add(300_000);
            let two_hours_ago = crate::time::now_unix_timestamp().saturating_sub(7_200);
            let (_, live_allow_card) =
                make_bridge_card("live-allow-1", "msg-long-turn-1", json!(future_ms));
            let (_, live_deny_card) = make_bridge_card("live-deny-2", "msg-deny-2", json!(future_ms));
            {
                let db = state.accounts["owner-human"].client.account_db()?;
                db.import_direct_message_projection(ramflux_storage::DirectMessageWrite {
                    conversation_id: &dm,
                    message_id: "msg-long-turn-1",
                    sender_id: "dev-human",
                    encrypted_body: b"ciphertext",
                    metadata: &ramflux_storage::MessageMetadata::default(),
                    created_at: two_hours_ago,
                })?;
                db.persist_actor_state("agent-approval/live-allow-1", &live_allow_card)?;
                db.persist_actor_state("agent-approval/live-deny-2", &live_deny_card)?;
                state.accounts["hosted-bot"]
                    .client
                    .account_db()?
                    .persist_actor_state("agent-approval/live-allow-1", &live_allow_card)?;
            }

            // Calling `agent.approval.list` on the bot account itself must never close its row.
            let _ = dispatch(
                &LocalBusFrame::request(
                    "bot-list",
                    Some("hosted-bot".into()),
                    "agent",
                    "agent.approval.list",
                    json!({}),
                ),
                &mut state,
            )
            .await?;
            let bot_row: Value = state.accounts["hosted-bot"]
                .client
                .account_db()?
                .load_actor_state("agent-approval/live-allow-1")?
                .ok_or("bot row")?;
            assert_eq!(bot_row["status"], json!("pending"));

            // Long-running turn (>2h prompt message) with valid future `deadline_ms` MUST stay pending!
            let initial_pending = dispatch(
                &LocalBusFrame::request(
                    "list-0",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.list",
                    json!({}),
                ),
                &mut state,
            )
            .await?
            .response_body;
            assert_eq!(initial_pending["approvals"].as_array().ok_or("arr")?.len(), 2);

            // Negative control: Approve without presence_proof fails closed and keeps card pending!
            assert!(
                dispatch(
                    &LocalBusFrame::request(
                        "allow-no-proof",
                        Some("owner-human".into()),
                        "agent",
                        "agent.approval.decide",
                        json!({"approval_id": "live-allow-1", "approved": true}),
                    ),
                    &mut state,
                )
                .await
                .is_err(),
                "negative control: missing presence_proof must fail closed"
            );
            let still_two = dispatch(
                &LocalBusFrame::request(
                    "list-still-2",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.list",
                    json!({}),
                ),
                &mut state,
            )
            .await?
            .response_body;
            assert_eq!(still_two["approvals"].as_array().ok_or("arr")?.len(), 2);

            // Positive control 1A: Approve with valid presence_proof immediately drops from pending list & notification.items!
            let proof = super::super::notification_class::dispatch(
                &LocalBusFrame::request(
                    "mint-allow-1",
                    Some("owner-human".into()),
                    "account",
                    "account.presence.note",
                    json!({"reference": "live-allow-1"}),
                ),
                &state,
            )?
            .response_body["presence_proof"]
                .as_str()
                .ok_or("proof")?
                .to_owned();
            let decided_allow = dispatch(
                &LocalBusFrame::request(
                    "allow-1",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.decide",
                    json!({"approval_id": "live-allow-1", "approved": true, "presence_proof": proof}),
                ),
                &mut state,
            )
            .await?
            .response_body;
            assert_eq!(decided_allow["decision"], json!("approved"));
            assert_eq!(decided_allow["status"], json!("pending"));

            // Positive control 1B: Deny immediately drops from pending list & notification.items!
            let decided_deny = dispatch(
                &LocalBusFrame::request(
                    "deny-2",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.decide",
                    json!({"approval_id": "live-deny-2", "approved": false}),
                ),
                &mut state,
            )
            .await?
            .response_body;
            assert_eq!(decided_deny["decision"], json!("denied"));

            let after_decisions = dispatch(
                &LocalBusFrame::request(
                    "list-after-live",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.list",
                    json!({}),
                ),
                &mut state,
            )
            .await?
            .response_body;
            assert_eq!(
                after_decisions["approvals"].as_array().ok_or("arr")?,
                &Vec::<Value>::new(),
                "human-decided bridge cards must immediately vanish from default agent.approval.list"
            );
            let stamp_before_notif =
                state.accounts["owner-human"].client.account_db()?.exclusive_writer_stamp();
            let notif_items = super::super::notification_class::dispatch(
                &LocalBusFrame::request(
                    "notif-after-live",
                    Some("owner-human".into()),
                    "account",
                    "notification.items",
                    json!({}),
                ),
                &state,
            )?
            .response_body;
            assert_eq!(
                state.accounts["owner-human"].client.account_db()?.exclusive_writer_stamp(),
                stamp_before_notif,
                "read-only notification.items must perform zero SQLite mutations"
            );
            assert_eq!(
                notif_items["items"].as_array().ok_or("notif items")?,
                &Vec::<Value>::new(),
                "human-decided bridge cards must immediately vanish from notification.items"
            );
            let full_history = dispatch(
                &LocalBusFrame::request(
                    "list-include-decided",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.list",
                    json!({"include_decided": true}),
                ),
                &mut state,
            )
            .await?
            .response_body;
            assert_eq!(full_history["approvals"].as_array().ok_or("arr")?.len(), 2);

            // 2. Stale/zombie bridge cards (retired failed task, cancelled task, done task without
            //    local proof, expired deadline_ms, and >1h deadline-less orphaned message):
            let (failed_task, failed_card) =
                make_bridge_card("zombie-failed-task", "msg-failed", Value::Null);
            let (cancelled_task, cancelled_card) =
                make_bridge_card("zombie-cancelled-task", "msg-cancelled", Value::Null);
            let (done_task, done_card) =
                make_bridge_card("zombie-done-no-proof", "msg-done", Value::Null);
            let (_, exp_bridge_card) =
                make_bridge_card("bridge-expired-ms", "msg-exp", json!(1_000_u64));
            let (_, orphan_card) =
                make_bridge_card("bridge-orphan-old", "msg-old-orphan", Value::Null);
            let (click_task, click_zombie_card) =
                make_bridge_card("click-before-list-cancelled", "msg-click-zombie", Value::Null);
            {
                let db = state.accounts["owner-human"].client.account_db()?;
                for (tid, st) in [
                    (&failed_task, "failed"),
                    (&cancelled_task, "cancelled"),
                    (&done_task, "done"),
                    (&click_task, "cancelled"),
                ] {
                    db.persist_actor_state(
                        &crate::client::task::scoped("view", &dm, tid)?,
                        &json!({
                            "task_id": tid,
                            "conversation_id": dm,
                            "assignee": bot_principal,
                            "title": "shell.exec",
                            "version": 4,
                            "state": st,
                            "accepted": true,
                            "steps": [{"id": "approval", "title": "shell.exec", "state": st}]
                        }),
                    )?;
                }
                db.import_direct_message_projection(ramflux_storage::DirectMessageWrite {
                    conversation_id: &dm,
                    message_id: "msg-old-orphan",
                    sender_id: "dev-human",
                    encrypted_body: b"ciphertext",
                    metadata: &ramflux_storage::MessageMetadata::default(),
                    created_at: two_hours_ago,
                })?;
                db.persist_actor_state("agent-approval/zombie-failed-task", &failed_card)?;
                db.persist_actor_state("agent-approval/zombie-cancelled-task", &cancelled_card)?;
                db.persist_actor_state("agent-approval/zombie-done-no-proof", &done_card)?;
                db.persist_actor_state("agent-approval/bridge-expired-ms", &exp_bridge_card)?;
                db.persist_actor_state("agent-approval/bridge-orphan-old", &orphan_card)?;
                db.persist_actor_state(
                    "agent-approval/click-before-list-cancelled",
                    &click_zombie_card,
                )?;
                state.accounts["foreign-intruder"].client.account_db()?.persist_actor_state(
                    "agent-approval/click-before-list-cancelled",
                    &click_zombie_card,
                )?;
            }

            // Negative control: cross-account intruder cannot decide or mutate even a terminal bridge card!
            assert!(
                dispatch(
                    &LocalBusFrame::request(
                        "intruder-decide",
                        Some("foreign-intruder".into()),
                        "agent",
                        "agent.approval.decide",
                        json!({"approval_id": "click-before-list-cancelled", "approved": false}),
                    ),
                    &mut state,
                )
                .await
                .is_err(),
                "negative control: cross-account intruder must fail closed on dm_scope"
            );

            // Negative control: calling `approved: true` without presence_proof on an already-`done`
            // task with no local owner decision MUST NOT return proofless Ok — it returns
            // `approval_already_decided` while persisting `status: "decided"` in AccountDb!
            let done_proofless_err = dispatch(
                &LocalBusFrame::request(
                    "done-no-proof",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.decide",
                    json!({"approval_id": "zombie-done-no-proof", "approved": true}),
                ),
                &mut state,
            )
            .await
            .err()
            .ok_or("proofless approve on already-done task must refuse")?;
            assert!(
                matches!(done_proofless_err, SdkError::LocalBusRefused { ref code, .. } if code == "approval_already_decided")
            );
            let stored_done: Value = state.accounts["owner-human"]
                .client
                .account_db()?
                .load_actor_state("agent-approval/zombie-done-no-proof")?
                .ok_or("stored done row")?;
            assert_eq!(stored_done["status"], json!("decided"));

            // Direct human click (`Approve` or `Deny`) on terminal cancelled card BEFORE `list` runs:
            // returns `approval_already_decided` AND permanently transitions DB row to `status: "decided"`!
            let zombie_approve_err = dispatch(
                &LocalBusFrame::request(
                    "zombie-approve",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.decide",
                    json!({"approval_id": "click-before-list-cancelled", "approved": true}),
                ),
                &mut state,
            )
            .await
            .err()
            .ok_or("expected approval_already_decided on cancelled task")?;
            assert!(
                matches!(zombie_approve_err, SdkError::LocalBusRefused { ref code, .. } if code == "approval_already_decided")
            );
            let stored_click_zombie: Value = state.accounts["owner-human"]
                .client
                .account_db()?
                .load_actor_state("agent-approval/click-before-list-cancelled")?
                .ok_or("stored click zombie")?;
            assert_eq!(stored_click_zombie["status"], json!("decided"));

            // Now call `agent.approval.list` (`include_decided: false`) -> ALL remaining zombie cards
            // self-heal to `status: "decided"` in SQLite and return `0` pending approvals!
            let healed_list = dispatch(
                &LocalBusFrame::request(
                    "list-healed",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.list",
                    json!({}),
                ),
                &mut state,
            )
            .await?
            .response_body;
            assert_eq!(
                healed_list["approvals"].as_array().ok_or("arr")?,
                &Vec::<Value>::new(),
                "all terminal-task, expired-ms, and orphaned bridge cards must auto-converge to 0 pending rows"
            );
            for zombie_id in [
                "zombie-failed-task",
                "zombie-cancelled-task",
                "bridge-expired-ms",
                "bridge-orphan-old",
            ] {
                let row: Value = state.accounts["owner-human"]
                    .client
                    .account_db()?
                    .load_actor_state(&format!("agent-approval/{zombie_id}"))?
                    .ok_or("zombie row")?;
                assert_eq!(
                    row["status"],
                    json!("decided"),
                    "{zombie_id} must be permanently tombstoned as status='decided' in AccountDb"
                );
            }

            // Negative control (two-step `list` -> proofless `decide` on sibling-decided non-terminal
            // `"pending"` bridge card): a sibling-synced `"approved"` decision without local
            // `PreapprovedBridge` or local-device `Receipt` must refuse proofless `decide`!
            let (_, mut sibling_pending_card) =
                make_bridge_card("sibling-approved-nonterminal", "msg-sib", json!(future_ms));
            sibling_pending_card["decision"] = json!("approved");
            sibling_pending_card["source"] = json!("device");
            state.accounts["owner-human"]
                .client
                .account_db()?
                .persist_actor_state("agent-approval/sibling-approved-nonterminal", &sibling_pending_card)?;
            let after_sib_list = dispatch(
                &LocalBusFrame::request(
                    "list-sib",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.list",
                    json!({}),
                ),
                &mut state,
            )
            .await?
            .response_body;
            assert_eq!(after_sib_list["approvals"].as_array().ok_or("arr")?.len(), 0);
            let sib_proofless = dispatch(
                &LocalBusFrame::request(
                    "decide-sib-proofless",
                    Some("owner-human".into()),
                    "agent",
                    "agent.approval.decide",
                    json!({"approval_id": "sibling-approved-nonterminal", "approved": true}),
                ),
                &mut state,
            )
            .await
            .err()
            .ok_or("sibling-decided non-terminal card must refuse proofless local decide")?;
            assert!(
                matches!(sib_proofless, SdkError::LocalBusRefused { ref code, .. } if code == "approval_already_decided")
            );
            Ok(())
        })
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn real_unix_socket_rfd_daemon_and_restart_clear_decided_and_zombie_bridge_approvals()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::LocalBusClient;
        use crate::platform::listener::BusListener;

        let bot_fixture = native_person("socket-bot", "agent-host")?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async move {
            let root = ramflux_test_support::TestPath::new()
                .expect("test: allocate rfd socket root")
                .child(format!("rfd-approval-socket-{}", std::process::id()));
            std::fs::create_dir_all(&root)?;
            let vault = std::sync::Arc::new(crate::custody::tests::TestVault::default());
            let alice_anchor = {
                let now = crate::custody::network_now()?;
                let mut input = crate::custody::tests::input("alice");
                input.principal_id = "alice".into();
                input.device_id = "device-alice".into();
                let mut ceremony = crate::custody::CreationCeremony::begin(&root, input, now)?;
                let phrase = ceremony.show_once()?;
                let positions = ceremony.hidden_challenge()?;
                let created = ceremony.confirm(
                    &crate::custody::tests::words(&phrase, positions)?,
                    vault.as_ref(),
                    now,
                )?;
                let anchor = created.record().body.account_anchor.clone();
                let mut client = RamfluxClient::new();
                client.open_account_index(&root)?;
                client.seal_new_account_data("alice", &anchor, b"actor-test-secret")?;
                client.unlock_account("alice", b"actor-test-secret")?;
                client.initialize_born_v3_branch("device-alice", vault.clone()).await?;
                crate::custody::tests::mark_live(&root, "alice", now)?;
                anchor
            };
            let bot_anchor = bot_fixture.client.own_account_anchor()?;
            let dm = ramflux_protocol::message::dm_scope::derive(&alice_anchor, &bot_anchor)?;

            // Daemon instance #1: live Unix domain socket + real Supervisor + AccountActor.
            let sock1 = root.join("rfd1.sock");
            let listener1 = tokio::net::UnixListener::bind(&sock1)?;
            let bus_listener1 = crate::platform::listener::UnixBusListener::from_bound(listener1, &sock1);
            let owner1 = bus_listener1.owner()?;
            let mut cfg1 = LocalBusConfig::new(&sock1, &root);
            cfg1.custody_vault = Some(vault.clone());
            let supervisor1 = crate::bus::supervisor::Supervisor::new(cfg1)?;
            let (stop1, rx1) = tokio::sync::watch::channel(false);
            let server1 = crate::bus::connection::accept(bus_listener1, owner1, supervisor1, rx1);

            let client_flow1 = async {
                let mut bus = LocalBusClient::connect(&sock1).await?;
                bus.request(
                    Some("alice".to_owned()),
                    "account",
                    "account.unlock",
                    json!({"passphrase": "actor-test-secret"}),
                )
                .await?;
                let status = bus
                    .request(Some("alice".to_owned()), "account", "account.status", json!({}))
                    .await?;
                let alice_principal =
                    status["principal_id"].as_str().ok_or("alice principal_id")?.to_owned();
                bus.request(
                    Some("alice".to_owned()),
                    "agent",
                    "agent.approval.publish",
                    json!({
                        "source": "prx",
                        "status": "pending",
                        "approval_id": "rfd-live-allow",
                        "conversation_id": dm,
                        "tool": "shell.exec",
                        "preview": "pwd",
                        "expires_at": "2099-01-01T00:00:00Z",
                    }),
                )
                .await?;
                let listed = bus
                    .request(Some("alice".to_owned()), "agent", "agent.approval.list", json!({}))
                    .await?;
                assert_eq!(listed["approvals"].as_array().ok_or("approvals")?.len(), 1);

                // Negative control over real Unix socket: missing presence_proof fails closed.
                assert!(
                    bus.request(
                        Some("alice".to_owned()),
                        "agent",
                        "agent.approval.decide",
                        json!({"approval_id": "rfd-live-allow", "approved": true}),
                    )
                    .await
                    .is_err()
                );

                let note = bus
                    .request(
                        Some("alice".to_owned()),
                        "account",
                        "account.presence.note",
                        json!({"reference": "rfd-live-allow"}),
                    )
                    .await?;
                let proof = note["presence_proof"].as_str().ok_or("proof")?;
                bus.request(
                    Some("alice".to_owned()),
                    "agent",
                    "agent.approval.decide",
                    json!({
                        "approval_id": "rfd-live-allow",
                        "approved": true,
                        "presence_proof": proof,
                    }),
                )
                .await?;
                let after = bus
                    .request(Some("alice".to_owned()), "agent", "agent.approval.list", json!({}))
                    .await?;
                assert_eq!(
                    after["approvals"].as_array().ok_or("approvals")?,
                    &Vec::<Value>::new(),
                    "decided approval must vanish immediately over real rfd LocalBus socket"
                );
                stop1.send(true)?;
                Ok::<String, Box<dyn std::error::Error>>(alice_principal)
            };
            let local1 = tokio::task::LocalSet::new();
            let (srv1_res, cli1_res) =
                Box::pin(local1.run_until(async { tokio::join!(server1, client_flow1) })).await;
            srv1_res?;
            let alice_principal = cli1_res?;

            // Seed a post-restart zombie `bridge_binding` card (expired deadline_ms) directly into
            // Alice's encrypted AccountDb while daemon #1 is stopped, then boot Daemon instance #2!
            {
                let mut offline = RamfluxClient::new();
                offline.open_account_index(&root)?;
                offline.unlock_account("alice", b"actor-test-secret")?;
                offline.account_db()?.persist_client_record(
                    "conversation",
                    &dm,
                    &json!({
                        "id": dm,
                        "kind": "direct",
                        "group_id": Value::Null,
                        "participants": [alice_principal, bot_fixture.gateway_config.principal_id],
                        "participant_roots": [alice_anchor, bot_anchor],
                    }),
                )?;
                offline.account_db()?.persist_actor_state(
                    "agent-approval/rfd-restart-zombie",
                    &json!({
                        "approval_id": "rfd-restart-zombie",
                        "conversation_id": dm,
                        "session": dm,
                        "source": "prx",
                        "status": "pending",
                        "tool": "shell.exec",
                        "preview": "rm -rf /tmp/x",
                        "expires_at": "",
                        "expires_at_ms": 1_000_u64,
                        "bridge_binding": {
                            "account_id": "bot-after-restart",
                            "conversation_id": dm,
                            "message_id": "msg-z",
                            "turn_id": "turn-z",
                            "approval_id": "rfd-restart-zombie",
                            "native_approval_id": "nat-z",
                            "task_id": "prx-z",
                            "step_id": "approval",
                            "grant_id": "grant_nat-z",
                            "arguments_hash": "22".repeat(32),
                            "deadline_ms": 1_000_u64,
                        }
                    }),
                )?;
            }

            let sock2 = root.join("rfd2.sock");
            let listener2 = tokio::net::UnixListener::bind(&sock2)?;
            let bus_listener2 = crate::platform::listener::UnixBusListener::from_bound(listener2, &sock2);
            let owner2 = bus_listener2.owner()?;
            let mut cfg2 = LocalBusConfig::new(&sock2, &root);
            cfg2.custody_vault = Some(vault);
            let supervisor2 = crate::bus::supervisor::Supervisor::new(cfg2)?;
            let (stop2, rx2) = tokio::sync::watch::channel(false);
            let server2 = crate::bus::connection::accept(bus_listener2, owner2, supervisor2, rx2);

            let client_flow2 = async {
                let mut bus = LocalBusClient::connect(&sock2).await?;
                bus.request(
                    Some("alice".to_owned()),
                    "account",
                    "account.unlock",
                    json!({"passphrase": "actor-test-secret"}),
                )
                .await?;
                let pending_after_restart = bus
                    .request(Some("alice".to_owned()), "agent", "agent.approval.list", json!({}))
                    .await?;
                assert_eq!(
                    pending_after_restart["approvals"].as_array().ok_or("approvals")?,
                    &Vec::<Value>::new(),
                    "restarted rfd daemon must auto-tombstone zombie bridge_binding row to 0 pending"
                );
                let history = bus
                    .request(
                        Some("alice".to_owned()),
                        "agent",
                        "agent.approval.list",
                        json!({"include_decided": true}),
                    )
                    .await?;
                let z = history["approvals"]
                    .as_array()
                    .ok_or("history")?
                    .iter()
                    .find(|r| r["approval_id"] == "rfd-restart-zombie")
                    .ok_or("zombie in history")?;
                assert_eq!(z["status"], json!("decided"));
                assert_eq!(z["outcome"], json!("expired"));
                stop2.send(true)?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let local2 = tokio::task::LocalSet::new();
            let (srv2_res, cli2_res) =
                Box::pin(local2.run_until(async { tokio::join!(server2, client_flow2) })).await;
            srv2_res?;
            cli2_res?;
            Ok(())
        })
    }
}
