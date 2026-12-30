// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Phone notification classes and the single-use presence proof for an authority approval.
//! Category and risk come from the row kind and `McpCapability::default_risk`. Preview text,
//! a `risk` field, and any other body text do not change them.

use crate::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const PRESENCE_TTL_S: i64 = 60;
const MAX_ITEMS: usize = 256;
const MAX_NOTES: usize = 32;
const PRESENCE_PREFIX: &str = "notification/presence/";
const PROOF_BYTES: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RiskClass {
    Low,
    Authority,
}

struct Item {
    category: &'static str,
    risk: &'static str,
    expires_at: Value,
    reference: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PresenceNote {
    account_id: String,
    reference: String,
    decision: String,
    issued_at: i64,
    consumed: bool,
}

/// Reads `notification.items` or mints `account.presence.note`.
///
/// # Errors
/// Returns a local-bus refusal for a bad reference, or a storage error.
pub(crate) fn dispatch(
    request: &LocalBusFrame,
    state: &LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    match request.method.as_str() {
        "notification.items" => items(request, state),
        "account.presence.note" => mint(request, state),
        other => Err(SdkError::LocalBus(format!("unsupported local bus method: {other}"))),
    }
}

/// `agent.approval.decide` of `approved`. Those rows are always authority.
///
/// # Errors
/// `presence_required` when the proof is missing, replayed, foreign, expired, or bound to
/// another reference. The caller must not store a decision after this error.
pub(crate) fn verify_approved_proof_present(
    client: &RamfluxClient,
    account_id: &str,
    reference: &str,
    body: &Value,
) -> Result<(), SdkError> {
    let Some(proof) = body.get("presence_proof").and_then(Value::as_str) else {
        return Err(presence_required(reference));
    };
    let Some(key) = proof_key(proof) else {
        return Err(presence_required(reference));
    };
    let db = client.account_db()?;
    let Some(note) = db.load_actor_state::<PresenceNote>(&key)? else {
        return Err(presence_required(reference));
    };
    let now = crate::time::now_unix_timestamp();
    if note.account_id != account_id
        || note.reference != reference
        || note.decision != "approved"
        || note.consumed
        || note_expired(note.issued_at, now)
    {
        return Err(presence_required(reference));
    }
    Ok(())
}

pub(crate) fn require_approved_proof(
    client: &RamfluxClient,
    account_id: &str,
    reference: &str,
    body: &Value,
) -> Result<(), SdkError> {
    let Some(proof) = body.get("presence_proof").and_then(Value::as_str) else {
        return Err(presence_required(reference));
    };
    let Some(key) = proof_key(proof) else {
        return Err(presence_required(reference));
    };
    let db = client.account_db()?;
    let Some(mut note) = db.load_actor_state::<PresenceNote>(&key)? else {
        return Err(presence_required(reference));
    };
    let now = crate::time::now_unix_timestamp();
    if note.account_id != account_id
        || note.reference != reference
        || note.decision != "approved"
        || note.consumed
        || note_expired(note.issued_at, now)
    {
        return Err(presence_required(reference));
    }
    note.consumed = true;
    db.persist_actor_state(&key, &note)?;
    Ok(())
}

/// `grant.approve` requires a proof only when the pending approval classifies as authority.
///
/// # Errors
/// `presence_required` when an authority approval has no usable proof. A low approval,
/// or an id this account is not holding, returns `Ok` so the existing decide path can refuse it.
pub(crate) fn gate_grant_approve(
    request: &LocalBusFrame,
    state: &LocalBusDaemonState,
    account_id: &str,
) -> Result<(), SdkError> {
    let Some(reference) = request.body.get("approval_id").and_then(Value::as_str) else {
        return Ok(());
    };
    let account = local_bus_account(state, account_id)?;
    let Some(risk) = approval_risk(account, reference)? else {
        return Ok(());
    };
    if risk == RiskClass::Authority {
        require_approved_proof(&account.client, account_id, reference, &request.body)?;
    }
    Ok(())
}

/// `task.accept` requires a proof only for an authority item. An open proposal is low.
///
/// # Errors
/// `presence_required` when that item is authority and the proof does not verify.
pub(crate) fn gate_task_accept(
    request: &LocalBusFrame,
    state: &LocalBusDaemonState,
) -> Result<(), SdkError> {
    let account_id = request_account_id(request)?;
    let Some(task_id) = request.body.get("task_id").and_then(Value::as_str) else {
        return Ok(());
    };
    if !reference_ok(task_id) {
        return Ok(());
    }
    let client = &local_bus_account(state, account_id)?.client;
    if accept_needs_proof(client, task_id)? {
        require_approved_proof(client, account_id, task_id, &request.body)?;
    }
    Ok(())
}

fn items(
    request: &LocalBusFrame,
    state: &LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    let client = &local_bus_account(state, account_id)?.client;
    let pending = pending_items(client, account_id)?;
    let Some(reference) = request.body.get("reference").and_then(Value::as_str) else {
        let listed = pending.iter().map(item_value).collect::<Vec<_>>();
        return Ok(local_bus_ok(json!({"items": listed})));
    };
    if !reference_ok(reference) {
        return Err(field_invalid("reference"));
    }
    if let Some(item) = pending.iter().find(|item| item.reference == reference) {
        return Ok(local_bus_ok(with_items(&item_value(item))));
    }
    Ok(local_bus_ok(json!({"category": "terminal", "reference": reference, "items": []})))
}

fn mint(
    request: &LocalBusFrame,
    state: &LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let Some(reference) = request.body.get("reference").and_then(Value::as_str) else {
        return Err(field_invalid("reference"));
    };
    if !reference_ok(reference) {
        return Err(field_invalid("reference"));
    }
    let client = &local_bus_account(state, &account_id)?.client;
    let now = crate::time::now_unix_timestamp();
    let db = client.account_db()?;
    trim_notes(db, now)?;
    let mut bytes = [0_u8; PROOF_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| SdkError::CustodyRandomUnavailable)?;
    let proof = hex_encode(&bytes);
    let note = PresenceNote {
        account_id,
        reference: reference.to_owned(),
        decision: "approved".to_owned(),
        issued_at: now,
        consumed: false,
    };
    db.persist_actor_state(&presence_key(&proof), &note)?;
    let expires_at = now.checked_add(PRESENCE_TTL_S).ok_or(SdkError::CustodyExpired)?;
    Ok(local_bus_ok(json!({
        "presence_proof": proof,
        "expires_at": expires_at,
        "reference": reference,
        "decision": "approved",
    })))
}

fn pending_items(client: &RamfluxClient, account_id: &str) -> Result<Vec<Item>, SdkError> {
    let mut items = Vec::new();
    push_agent_approvals(client, account_id, &mut items)?;
    if items.len() < MAX_ITEMS {
        push_directory(client, &mut items)?;
    }
    if items.len() < MAX_ITEMS {
        push_tasks(client, &mut items)?;
    }
    Ok(items)
}

fn is_conversation_archived(db: &AccountDb, row: &Value) -> bool {
    for key in ["conversation_id", "conversationId", "group_id", "groupId"] {
        if let Some(id) = row.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()) {
            if ramflux_protocol::message::dm_scope::is_notepad_id(id) {
                return true;
            }
            if db.peek_conversation_list_state(id).is_ok_and(|s| s.archived) {
                return true;
            }
            if !id.starts_with("mls:")
                && db.peek_conversation_list_state(&format!("mls:{id}")).is_ok_and(|s| s.archived)
            {
                return true;
            }
        }
    }
    false
}

fn push_agent_approvals(
    client: &RamfluxClient,
    account_id: &str,
    items: &mut Vec<Item>,
) -> Result<(), SdkError> {
    let now = crate::time::now_unix_timestamp();
    let now_ms = super::agent_activity::current_epoch_millis();
    let db = client.account_db()?;
    for key in db.actor_state_key_page("agent-approval/", 256)? {
        if items.len() >= MAX_ITEMS {
            break;
        }
        let Some(row) = db.load_actor_state::<Value>(&key)? else {
            continue;
        };
        if !super::agent_approval::is_row_pending_human_decision(
            client, account_id, &row, now, now_ms,
        )? {
            continue;
        }
        if is_conversation_archived(db, &row) {
            continue;
        }
        let Some(reference) = row.get("approval_id").and_then(Value::as_str) else {
            continue;
        };
        if !reference_ok(reference) {
            continue;
        }
        items.push(Item {
            category: "approval",
            risk: "authority",
            expires_at: row.get("expires_at").cloned().unwrap_or_else(|| json!("")),
            reference: reference.to_owned(),
        });
    }
    Ok(())
}

fn push_directory(client: &RamfluxClient, items: &mut Vec<Item>) -> Result<(), SdkError> {
    let db = client.account_db()?;
    for row in client.task_remote_approvals()? {
        if items.len() >= MAX_ITEMS {
            break;
        }
        if is_conversation_archived(db, &row) {
            continue;
        }
        let Some(reference) = row.get("approval_id").and_then(Value::as_str) else {
            continue;
        };
        if !reference_ok(reference) {
            continue;
        }
        items.push(Item {
            category: "approval",
            risk: risk_name(directory_risk(&row)),
            expires_at: row.get("expires_at").cloned().unwrap_or(Value::Null),
            reference: reference.to_owned(),
        });
    }
    Ok(())
}

fn push_tasks(client: &RamfluxClient, items: &mut Vec<Item>) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let mut after = "task/view/".to_owned();
    for _ in 0..10 {
        let rows = db.task_record_page::<Value>("task/view/", &after, 101)?;
        let done = rows.len() < 101;
        for (key, row) in rows {
            after = key;
            if items.len() >= MAX_ITEMS {
                return Ok(());
            }
            if !open_proposal(&row) {
                continue;
            }
            if is_conversation_archived(db, &row) {
                continue;
            }
            let Some(reference) = row.get("task_id").and_then(Value::as_str) else {
                continue;
            };
            if !reference_ok(reference) {
                continue;
            }
            items.push(Item {
                category: "task",
                risk: "low",
                expires_at: json!(""),
                reference: reference.to_owned(),
            });
        }
        if done {
            break;
        }
    }
    Ok(())
}

fn approval_risk(
    account: &LocalBusAccountState,
    reference: &str,
) -> Result<Option<RiskClass>, SdkError> {
    if let Some(row) = account.client.task_remote_approval_by_id(reference)? {
        return Ok(Some(directory_risk(&row)));
    }
    if let Some(pending) = account.mcp_pending_approvals.get(reference) {
        return Ok(Some(risk_of(&pending.capability.default_risk())));
    }
    Ok(None)
}

/// Directory rows publish `risk_level` from `default_risk()`. Only `Low` stays low.
fn directory_risk(row: &Value) -> RiskClass {
    if row.get("risk_level").and_then(Value::as_str) == Some("low") {
        RiskClass::Low
    } else {
        RiskClass::Authority
    }
}

fn risk_of(level: &RiskLevel) -> RiskClass {
    match level {
        RiskLevel::Low => RiskClass::Low,
        RiskLevel::Medium | RiskLevel::High | RiskLevel::Critical => RiskClass::Authority,
    }
}

const fn risk_name(risk: RiskClass) -> &'static str {
    match risk {
        RiskClass::Low => "low",
        RiskClass::Authority => "authority",
    }
}

fn accept_needs_proof(client: &RamfluxClient, task_id: &str) -> Result<bool, SdkError> {
    let Some(row) = find_task(client, task_id)? else {
        return Ok(false);
    };
    Ok(open_proposal(&row) && classified_task_risk(&row) == RiskClass::Authority)
}

/// An open `task.propose` or `task.update` is low. The row is accepted so title and text
/// cannot be treated as unread; they are not part of the class.
const fn classified_task_risk(_row: &Value) -> RiskClass {
    RiskClass::Low
}

fn find_task(client: &RamfluxClient, task_id: &str) -> Result<Option<Value>, SdkError> {
    let db = client.account_db()?;
    let mut after = "task/view/".to_owned();
    let mut found = None;
    for _ in 0..10 {
        let rows = db.task_record_page::<Value>("task/view/", &after, 101)?;
        let done = rows.len() < 101;
        for (key, row) in rows {
            after = key;
            if row.get("task_id").and_then(Value::as_str) == Some(task_id) {
                if found.is_some() {
                    return Ok(None);
                }
                found = Some(row);
            }
        }
        if done {
            break;
        }
    }
    Ok(found)
}

fn open_proposal(row: &Value) -> bool {
    row.get("state").and_then(Value::as_str) == Some("proposed")
        && row.get("accepted").and_then(Value::as_bool) != Some(true)
}

fn trim_notes(db: &AccountDb, now: i64) -> Result<(), SdkError> {
    let keys = db.actor_state_keys(PRESENCE_PREFIX)?;
    if keys.len() < MAX_NOTES {
        return Ok(());
    }
    let mut stale = Vec::new();
    let mut live = Vec::new();
    for key in keys {
        match db.load_actor_state::<PresenceNote>(&key)? {
            Some(note) if !note.consumed && !note_expired(note.issued_at, now) => {
                live.push((note.issued_at, key));
            }
            _ => stale.push(key),
        }
    }
    for key in stale {
        db.remove_actor_state(&key)?;
    }
    if live.len() < MAX_NOTES {
        return Ok(());
    }
    live.sort_by_key(|(issued, _)| *issued);
    let drop_count = live.len() - (MAX_NOTES - 1);
    for (_, key) in live.into_iter().take(drop_count) {
        db.remove_actor_state(&key)?;
    }
    Ok(())
}

fn note_expired(issued_at: i64, now: i64) -> bool {
    issued_at.checked_add(PRESENCE_TTL_S).is_none_or(|deadline| now > deadline)
}

fn with_items(item: &Value) -> Value {
    let mut body = item.clone();
    if let Some(map) = body.as_object_mut() {
        map.insert("items".to_owned(), json!([item]));
    }
    body
}

fn item_value(item: &Item) -> Value {
    json!({
        "category": item.category,
        "risk": item.risk,
        "expires_at": item.expires_at,
        "reference": item.reference,
    })
}

fn proof_key(proof: &str) -> Option<String> {
    if proof.len() == PROOF_BYTES * 2
        && proof.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        Some(presence_key(proof))
    } else {
        None
    }
}

fn presence_key(proof: &str) -> String {
    format!("{PRESENCE_PREFIX}{proof}")
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(hex_nibble(HEX, byte >> 4));
        out.push(hex_nibble(HEX, byte & 0x0f));
    }
    out
}

fn hex_nibble(hex: &[u8], nibble: u8) -> char {
    match hex.get(usize::from(nibble)) {
        Some(byte) => char::from(*byte),
        None => '0',
    }
}

fn reference_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn field_invalid(key: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: "field_invalid".into(),
        message: "field_invalid".into(),
        body: Box::new(json!({"reason_code":"field_invalid","details":{"cause":key}})),
    }
}

fn presence_required(reference: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: "presence_required".into(),
        message: "presence_required".into(),
        body: Box::new(json!({
            "reason_code": "presence_required",
            "details": {"reference": reference}
        })),
    }
}
