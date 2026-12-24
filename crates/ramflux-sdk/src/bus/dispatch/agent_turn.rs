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
        let record = json!({
            "agent_account_id": agent_id,
            "conversation_id": conversation,
            "turn_id": turn_id,
            "stopped": false,
            "reason": "no_running_turn",
            "report": "no_running_turn",
        });
        let agent = local_bus_account_mut(state, &agent_id)?;
        persist_stop_record(agent.client.account_db()?, &conversation, "result", &record)?;
        return Ok(local_bus_ok(json!({"stopped": false, "reason": "no_running_turn"})));
    }
    if !allowed(state, &caller, &agent_id, &conversation)? {
        return Err(SdkError::LocalBus("agent_turn_stop_refused".into()));
    }
    let mut record = json!({
        "agent_account_id": agent_id,
        "conversation_id": conversation,
        "source": "owner",
    });
    if let Some(turn_id) = &turn_id {
        record["turn_id"] = json!(turn_id);
    }
    let agent = local_bus_account_mut(state, &agent_id)?;
    persist_stop_record(agent.client.account_db()?, &conversation, "ask", &record)?;
    Ok(local_bus_ok(json!({"stopped": true, "conversation_id": conversation, "turn_id": turn_id})))
}

const MAX_STOP_RECORDS: usize = 64;

fn persist_stop_record(
    db: &AccountDb,
    conversation: &str,
    tag: &str,
    record: &Value,
) -> Result<(), SdkError> {
    let hash = ramflux_protocol::hash_hex("ramflux.agent.bridge.stop.v1", conversation.as_bytes());
    let suffix = hash.get(..12).unwrap_or("0");
    db.write_transaction(|| {
        let seq = db.load_actor_state::<u64>("agent-turn-stop-seq")?.unwrap_or(0).saturating_add(1);
        db.persist_actor_state("agent-turn-stop-seq", &seq)?;
        let keys = db.actor_state_keys("agent-turn-stop/")?;
        if keys.len() >= MAX_STOP_RECORDS {
            for stale in keys.iter().take(keys.len().saturating_sub(MAX_STOP_RECORDS - 1)) {
                db.remove_actor_state(stale)?;
            }
        }
        let kind = format!("agent-turn-stop/{tag}-{seq:016x}-{suffix}");
        db.persist_actor_state(&kind, record)?;
        Ok::<_, SdkError>(())
    })
}

fn allowed(
    state: &LocalBusDaemonState,
    caller: &str,
    agent_id: &str,
    conversation: &str,
) -> Result<bool, SdkError> {
    if caller == agent_id {
        return Ok(true);
    }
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
    let born = caller_account.client.born_v3_account.as_ref();
    let principal = born.map(|account| account.record().body.principal_id.clone());
    let anchor = born.map(|account| account.record().body.account_anchor.clone());
    let Some(principal) = principal else { return Ok(false) };
    let row = caller_account.client.account_db()?.client_record("conversation", conversation)?;
    if row.is_some_and(|row| listed(&row, &principal)) {
        return Ok(true);
    }
    let mut slot = None;
    if let Ok(group_id) = crate::mls::group::parse_id(conversation)
        && let Ok(runtime) = agent.client.mls_runtime(&mut slot)
        && let Ok(members) = crate::mls::group::GroupEngine::new(&agent.client, runtime)
            .members_json(&group_id, None, Some(3_000))
    {
        let matched = members.get("members").and_then(Value::as_array).is_some_and(|rows| {
            rows.iter().any(|member| {
                ["account_anchor", "root_commitment", "principal_id"].into_iter().any(|key| {
                    member
                        .get(key)
                        .and_then(Value::as_str)
                        .is_some_and(|val| val == principal || anchor.as_deref() == Some(val))
                })
            })
        });
        if matched {
            return Ok(true);
        }
    }
    Ok(false)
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

pub(in crate::bus) fn conversation_ok(value: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::native_test_support::people::native_person;

    #[test]
    fn same_second_stop_requests_preserve_distinct_journal_keys_and_enforce_authorization()
    -> Result<(), Box<dyn std::error::Error>> {
        let agent_fixture = native_person("agent-stop-target", "agent-primary")?;
        let stranger_fixture = native_person("stranger-caller", "stranger-primary")?;
        let root = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!("agent-turn-stop-{}", std::process::id()));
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
        state.accounts.insert("agent-stop-target".to_owned(), agent_fixture);
        state.accounts.insert("stranger-caller".to_owned(), stranger_fixture);
        let dm = "dm:dZJZneH8KvI1gUEhTdk_GFxprXrAMZGXppGU8nEXBI4";

        // Negative control: an unrelated account not in the conversation is refused and writes 0 rows.
        let unauthorized = LocalBusFrame::request(
            "stop-stranger",
            Some("stranger-caller".into()),
            "agent",
            "agent.turn.stop",
            json!({
                "agent_account_id": "agent-stop-target",
                "conversation_id": dm,
                "turn_id": "turn-1",
            }),
        );
        assert!(
            dispatch(&unauthorized, &mut state).is_err(),
            "unrelated account must be refused from stopping agent turns"
        );
        assert_eq!(
            state
                .accounts
                .get("agent-stop-target")
                .expect("test: agent account")
                .client
                .account_db()?
                .actor_state_keys("agent-turn-stop/")?
                .len(),
            0,
            "refused stop call must not persist any actor_state row"
        );

        // Two rapid authorized stop calls within the same second must allocate distinct monotonic keys.
        for turn in ["turn-1", "turn-2"] {
            let ask = LocalBusFrame::request(
                turn,
                Some("agent-stop-target".into()),
                "agent",
                "agent.turn.stop",
                json!({
                    "agent_account_id": "agent-stop-target",
                    "conversation_id": dm,
                    "turn_id": turn,
                }),
            );
            let res = dispatch(&ask, &mut state)?.response_body;
            assert_eq!(res["stopped"], true, "authorized stop ask must succeed");
        }
        let keys = state
            .accounts
            .get("agent-stop-target")
            .expect("test: agent account")
            .client
            .account_db()?
            .actor_state_keys("agent-turn-stop/")?;
        assert_eq!(
            keys.len(),
            2,
            "back-to-back stop requests in the same second must not collide on timestamp keys"
        );
        Ok(())
    }
}
