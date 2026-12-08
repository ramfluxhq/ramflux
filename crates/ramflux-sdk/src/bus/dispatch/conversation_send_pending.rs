// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Read of unfinished `conversation.send` operations that still hold prepared attachments.
//! Closing the app connection drains the upload worker. Nothing here starts it again.

use super::conversation_send::client_message_id;
use crate::attachment_send::send_journal::SendRecord;
use crate::prelude::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const DEFAULT_LIMIT: usize = 64;
const PREFIX: &str = "conversation-send/";

/// Lists unfinished prepare sends. Output carries the private intent.
///
/// # Errors
/// Returns an invalid query, a storage error, or a missing account.
pub(in crate::bus) fn pending(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    let account = local_bus_account(state, account_id)?;
    let body = list(&account.client, account_id, &request.body, &account.attachment_send.live)?;
    Ok(local_bus_ok(body))
}

fn list(
    client: &RamfluxClient,
    account_id: &str,
    query: &Value,
    live: &BTreeSet<String>,
) -> Result<Value, SdkError> {
    let (limit, mut after) = parse_query(query)?;
    let db = client.account_db()?;
    let mut sends = Vec::new();
    let mut next_cursor = None;
    loop {
        let keys = db.actor_state_key_page_after(PREFIX, &after, 64)?;
        if keys.is_empty() {
            break;
        }
        let page_end = keys.last().cloned().unwrap_or_default();
        for key in keys {
            after.clone_from(&key);
            let Some(record) = db.load_actor_state::<SendRecord>(&key)? else {
                continue;
            };
            let Some(row) = project(account_id, &record, live)? else {
                continue;
            };
            sends.push(row);
            if sends.len() == limit {
                next_cursor = Some(key);
                return Ok(json!({"sends": sends, "next_cursor": next_cursor}));
            }
        }
        if page_end.is_empty() {
            break;
        }
    }
    Ok(json!({"sends": sends, "next_cursor": next_cursor}))
}

fn project(
    account_id: &str,
    record: &SendRecord,
    live: &BTreeSet<String>,
) -> Result<Option<Value>, SdkError> {
    if record.completed {
        return Ok(None);
    }
    let Some(phase) = record.phase.pending_name() else {
        return Ok(None);
    };
    let Some(operation) = record.operation_id.as_deref() else {
        return Ok(None);
    };
    let Some(intent) = record.intent.as_ref() else {
        return Ok(None);
    };
    let Some(view) = intent_view(&intent.body) else {
        return Ok(None);
    };
    if view.prepares.is_empty() {
        return Ok(None);
    }
    let mut row = json!({
        "operation_id": operation,
        "client_message_id": client_message_id(account_id, operation)?,
        "phase": phase,
        "drain_paused": record.paused,
        "live": live.contains(operation),
        "expires_at": record.expires_at,
        "intent": {
            "conversation_id": view.conversation_id,
            "text": view.text,
            "prepares": view.prepares,
        },
    });
    if let Some(group) = view.group_id {
        row["intent"]["group_id"] = json!(group);
    }
    Ok(Some(row))
}

struct IntentView {
    conversation_id: String,
    text: String,
    prepares: Vec<Value>,
    group_id: Option<String>,
}

fn intent_view(body: &str) -> Option<IntentView> {
    let value: Value = serde_json::from_str(body).ok()?;
    let conversation_id = value.get("conversation_id")?.as_str()?.to_owned();
    let text = value.get("text").and_then(Value::as_str).unwrap_or_default().to_owned();
    let prepares = value
        .get("prepares")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|row| {
                    row.get("prepare_id")
                        .and_then(Value::as_str)
                        .map(|id| json!({"prepare_id": id}))
                })
                .collect()
        })
        .unwrap_or_default();
    let group_id = value.get("group_id").and_then(Value::as_str).map(str::to_owned);
    Some(IntentView { conversation_id, text, prepares, group_id })
}

fn parse_query(body: &Value) -> Result<(usize, String), SdkError> {
    let Some(object) = body.as_object() else {
        return Err(invalid("conversation.send.pending body must be an object"));
    };
    for key in object.keys() {
        if key != "limit" && key != "cursor" {
            return Err(invalid("conversation.send.pending has an unknown field"));
        }
    }
    let limit = match object.get("limit") {
        None | Some(Value::Null) => DEFAULT_LIMIT,
        Some(value) => {
            let limit = value.as_u64().ok_or_else(|| invalid("limit must be an integer"))?;
            if !(1..=64).contains(&limit) {
                return Err(invalid("limit must be from 1 to 64"));
            }
            usize::try_from(limit).map_err(|_| invalid("limit must be from 1 to 64"))?
        }
    };
    let cursor = match object.get("cursor") {
        None | Some(Value::Null) => String::new(),
        Some(value) => {
            let cursor = value.as_str().ok_or_else(|| invalid("cursor must be a string"))?;
            if !cursor.starts_with(PREFIX) || cursor.len() > 128 {
                return Err(invalid("cursor is outside the send journal"));
            }
            cursor.to_owned()
        }
    };
    Ok((limit, cursor))
}

fn invalid(message: &str) -> SdkError {
    crate::bindings::AdapterError::new(
        crate::bindings::GeneratedErrorCode::InvalidArgument,
        message,
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::super::conversation_send::{complete_intent, reserve_intent};
    use super::*;
    use crate::attachment_send::send_journal;

    fn account(
        root: &std::path::Path,
        name: &str,
    ) -> Result<crate::bus::state::LocalBusAccountState, SdkError> {
        crate::bus::runtime_tests::account(
            root,
            name,
            None,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
    }

    #[test]
    fn pending_lists_only_unfinished_prepare_sends() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let opened = account(root.path(), "pending")?;
        opened.client.set_offline_retention_secs(3_600)?;
        let plain = json!({"conversation_id":"thread","text":"hello"});
        reserve_intent(&opened.client, "plain", &plain)?;
        let marked = json!({
            "conversation_id":"thread",
            "text":"photo",
            "prepares":[{"prepare_id":"prep-1"}],
            "group_id":"group-1"
        });
        let before = crate::time::now_unix_timestamp();
        reserve_intent(&opened.client, "marked", &marked)?;
        reserve_intent(&opened.client, "marked", &marked)?;
        let stored = opened
            .client
            .account_db()?
            .load_actor_state::<SendRecord>(&send_journal::key("marked"))?
            .ok_or("stored send")?;
        assert!(stored.expires_at >= before.saturating_add(86_400), "prepare send outlives 24h");
        assert!(stored.intent.is_some(), "fingerprinted body is stored");
        assert_eq!(stored.operation_id.as_deref(), Some("marked"));
        let plain_row = opened
            .client
            .account_db()?
            .load_actor_state::<SendRecord>(&send_journal::key("plain"))?
            .ok_or("plain send")?;
        assert!(plain_row.intent.is_none(), "a send without prepares stores no body");
        let mut live = BTreeSet::new();
        live.insert("marked".to_owned());
        let page = list(&opened.client, "pending", &json!({"limit": 1}), &live)?;
        let sends = page["sends"].as_array().ok_or("sends")?;
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0]["operation_id"], "marked");
        assert_eq!(sends[0]["phase"], "reserved");
        assert_eq!(sends[0]["drain_paused"], json!(false));
        assert_eq!(sends[0]["live"], json!(true));
        assert_eq!(sends[0]["intent"]["text"], "photo");
        assert_eq!(sends[0]["intent"]["prepares"][0]["prepare_id"], "prep-1");
        assert_eq!(sends[0]["intent"]["group_id"], "group-1");
        assert_eq!(sends[0]["client_message_id"], client_message_id("pending", "marked")?);
        complete_intent(&opened.client, "marked")?;
        let done = opened
            .client
            .account_db()?
            .load_actor_state::<SendRecord>(&send_journal::key("marked"))?
            .ok_or("completed")?;
        assert!(done.completed && done.intent.is_none(), "completion drops the private body");
        let empty = list(&opened.client, "pending", &json!({}), &BTreeSet::new())?;
        assert_eq!(empty["sends"].as_array().map(Vec::len), Some(0));
        assert!(empty["next_cursor"].is_null());
        Ok(())
    }

    #[test]
    fn retiring_every_prepare_drops_the_intent() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let opened = account(root.path(), "retire")?;
        let body = json!({
            "conversation_id":"thread",
            "text":"two",
            "prepares":[{"prepare_id":"a"},{"prepare_id":"b"}]
        });
        reserve_intent(&opened.client, "both", &body)?;
        send_journal::retire_intent(&opened.client, "both", |id| Ok(id == "a"))?;
        let kept = opened
            .client
            .account_db()?
            .load_actor_state::<SendRecord>(&send_journal::key("both"))?
            .ok_or("kept")?;
        assert!(kept.intent.is_some(), "one live prepare keeps the intent");
        send_journal::retire_intent(&opened.client, "both", |_| Ok(true))?;
        let cleared = opened
            .client
            .account_db()?
            .load_actor_state::<SendRecord>(&send_journal::key("both"))?
            .ok_or("cleared")?;
        assert!(cleared.intent.is_none() && cleared.fingerprint == kept.fingerprint);
        Ok(())
    }

    #[test]
    fn cursor_walks_every_unfinished_prepare_send() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let opened = account(root.path(), "page")?;
        for name in ["one", "two", "three"] {
            reserve_intent(
                &opened.client,
                name,
                &json!({"conversation_id":"thread","text":name,"prepares":[{"prepare_id":name}]}),
            )?;
        }
        let mut seen = BTreeSet::new();
        let mut cursor = Value::Null;
        for _ in 0..4 {
            let page = list(
                &opened.client,
                "page",
                &json!({"limit": 1, "cursor": cursor}),
                &BTreeSet::new(),
            )?;
            if let Some(row) = page["sends"].as_array().and_then(|rows| rows.first()) {
                seen.insert(row["operation_id"].as_str().unwrap_or_default().to_owned());
            }
            cursor = page["next_cursor"].clone();
            if cursor.is_null() {
                break;
            }
        }
        assert_eq!(seen, BTreeSet::from(["one".into(), "two".into(), "three".into()]));
        Ok(())
    }
}
