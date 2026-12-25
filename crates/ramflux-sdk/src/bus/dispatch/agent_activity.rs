// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local bus methods for live agent progress and a single-tap run approval.
//! The host publishes. The owner's client decides. The first stored decision wins.

use crate::client::agent_activity::{self, approval_expired};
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

fn client<'a>(
    request: &LocalBusFrame,
    state: &'a mut LocalBusDaemonState,
) -> Result<&'a RamfluxClient, SdkError> {
    Ok(&local_bus_account_mut(state, request_account_id(request)?)?.client)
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
    // A stored decision wins over the expiry clock. Another tap with a conflicting choice sees
    // `approval_already_decided`, while a card closed by deadline expiry sees `approval_expired`.
    if existing.get("status").and_then(Value::as_str) == Some("decided") {
        let stored_decision = existing.get("decision").and_then(Value::as_str);
        if stored_decision == Some(decision) {
            return Ok(local_bus_ok(existing));
        }
        if existing.get("outcome").or_else(|| existing.get("cause")).and_then(Value::as_str)
            == Some("expired")
        {
            return Err(refused("approval_expired", id, stored_decision, Some("expired")));
        }
        return Err(refused(
            "approval_already_decided",
            id,
            stored_decision,
            existing.get("outcome").or_else(|| existing.get("cause")).and_then(Value::as_str),
        ));
    }
    if let Some(expires_at) = existing.get("expires_at").and_then(Value::as_str)
        && approval_expired(expires_at, crate::time::now_unix_timestamp()) == Some(true)
    {
        if existing.get("bridge_binding").is_none() {
            let mut expired = existing.clone();
            expired["status"] = json!("decided");
            expired["decision"] = json!("denied");
            expired["cause"] = json!("expired");
            expired["source"] = json!("device");
            commit_one(state, &account_id, &state_kind, expired)?;
        }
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
    let client = client(request, state)?;
    if request.body.get("approval_id").is_some() {
        let id = required(&request.body, "approval_id")?;
        let row =
            client.account_db()?.load_actor_state::<Value>(&format!("agent-approval/{id}"))?;
        return Ok(local_bus_ok(json!({"approvals":row.into_iter().collect::<Vec<_>>()})));
    }
    let include_decided = match request.body.get("include_decided") {
        None => false,
        Some(value) => value.as_bool().ok_or_else(|| field_invalid("include_decided"))?,
    };
    let unix_secs = crate::time::now_unix_timestamp();
    let epoch_millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
    let mut approvals = Vec::new();
    for key in client.account_db()?.actor_state_keys("agent-approval/")? {
        if approvals.len() >= 256 {
            break;
        }
        let Some(row) = client.account_db()?.load_actor_state::<Value>(&key)? else {
            continue;
        };
        let is_pending = row.get("status").and_then(Value::as_str) == Some("pending");
        let expired = row
            .get("expires_at")
            .and_then(Value::as_str)
            .is_some_and(|at| approval_expired(at, unix_secs) == Some(true))
            || row
                .get("expires_at_ms")
                .and_then(Value::as_u64)
                .is_some_and(|deadline| epoch_millis >= deadline);
        if include_decided || (is_pending && !expired) {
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

fn commit_one(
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
}
