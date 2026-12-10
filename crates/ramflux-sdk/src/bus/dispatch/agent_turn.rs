// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Owner or conversation member asks the agent host to stop one running turn.
use super::agent_prx::field_invalid;
use super::daemon::{local_bus_account, local_bus_account_mut, local_bus_ok};
use crate::prelude::*;
use serde_json::{Value, json};

pub(crate) fn dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let caller = request_account_id(request)?.to_owned();
    let agent_id = required(&request.body, "agent_account_id")?.to_owned();
    let conversation = required_conversation(&request.body)?;
    let turn_id = optional_turn(&request.body)?;
    if request.body.get("report").and_then(Value::as_str) == Some("no_running_turn") {
        if caller != agent_id {
            return Err(SdkError::LocalBus("agent_turn_stop_refused".into()));
        }
        let kind = stop_kind(&conversation, "result");
        let record = json!({
            "agent_account_id": agent_id,
            "conversation_id": conversation,
            "turn_id": turn_id,
            "stopped": false,
            "reason": "no_running_turn",
            "report": "no_running_turn",
        });
        let agent = local_bus_account_mut(state, &agent_id)?;
        agent.client.account_db()?.persist_actor_state(&kind, &record)?;
        return Ok(local_bus_ok(json!({"stopped": false, "reason": "no_running_turn"})));
    }
    if !allowed(state, &caller, &agent_id, &conversation)? {
        return Err(SdkError::LocalBus("agent_turn_stop_refused".into()));
    }
    let kind = stop_kind(&conversation, "ask");
    let mut record = json!({
        "agent_account_id": agent_id,
        "conversation_id": conversation,
        "source": "owner",
    });
    if let Some(turn_id) = &turn_id {
        record["turn_id"] = json!(turn_id);
    }
    let agent = local_bus_account_mut(state, &agent_id)?;
    agent.client.account_db()?.persist_actor_state(&kind, &record)?;
    Ok(local_bus_ok(json!({"stopped": true, "conversation_id": conversation, "turn_id": turn_id})))
}

fn stop_kind(conversation: &str, tag: &str) -> String {
    format!(
        "agent-turn-stop/{tag}-{}-{}",
        crate::time::now_unix_timestamp(),
        ramflux_protocol::hash_hex("ramflux.agent.bridge.stop.v1", conversation.as_bytes())
            .get(..12)
            .unwrap_or("0")
    )
}

fn allowed(
    state: &LocalBusDaemonState,
    caller: &str,
    agent_id: &str,
    conversation: &str,
) -> Result<bool, SdkError> {
    let agent = local_bus_account(state, agent_id)?;
    let custodian = agent
        .client
        .born_v3_account
        .as_ref()
        .and_then(|account| account.custodian_account_id())
        .map(str::to_owned);
    if custodian.as_deref() == Some(caller) {
        return Ok(true);
    }
    let caller_account = local_bus_account(state, caller)?;
    let principal = caller_account
        .client
        .born_v3_account
        .as_ref()
        .map(|account| account.record().body.principal_id.clone());
    let Some(principal) = principal else { return Ok(false) };
    let row = caller_account.client.account_db()?.client_record("conversation", conversation)?;
    Ok(row.is_some_and(|row| listed(&row, &principal)))
}

fn listed(row: &Value, principal: &str) -> bool {
    ["participants", "members"].into_iter().any(|key| {
        row.get(key)
            .and_then(Value::as_array)
            .is_some_and(|rows| rows.iter().any(|item| item.as_str() == Some(principal)))
    })
}

fn required<'a>(body: &'a Value, key: &str) -> Result<&'a str, SdkError> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|text| id_ok(text))
        .ok_or_else(|| field_invalid(key))
}

fn required_conversation(body: &Value) -> Result<String, SdkError> {
    let text = body
        .get("conversation_id")
        .and_then(Value::as_str)
        .ok_or_else(|| field_invalid("conversation_id"))?;
    if !conversation_ok(text) {
        return Err(field_invalid("conversation_id"));
    }
    Ok(text.to_owned())
}

fn optional_turn(body: &Value) -> Result<Option<String>, SdkError> {
    let Some(text) = body.get("turn_id").and_then(Value::as_str) else { return Ok(None) };
    let legal = (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'));
    if !legal {
        return Err(field_invalid("turn_id"));
    }
    Ok(Some(text.to_owned()))
}

fn conversation_ok(value: &str) -> bool {
    if id_ok(value) {
        return true;
    }
    let Some(rest) = value.strip_prefix("dm:") else { return false };
    rest.len() == 43
        && rest.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn id_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}
