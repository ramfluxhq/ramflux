// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Session-level conversation controls: `conversation.archive` / `group.archive`,
//! `conversation.hide` / `group.hide`, `conversation.pin` / `group.pin`, and
//! `conversation.purge` / `group.purge`.

use crate::mls::group::GroupEngine;
use crate::mls::group::store::Store as GroupStore;
use crate::prelude::*;
use crate::push_keyset::unix_millis_now;
use ramflux_protocol::message::self_sync::Operation;
use serde_json::{Value, json};

#[derive(Clone)]
enum ResolvedTarget {
    Direct {
        caller_conversation_id: String,
    },
    Group {
        caller_conversation_id: String,
        storage_key: String,
        group_id_b64: String,
        raw_group_id: [u8; 32],
    },
}

impl ResolvedTarget {
    fn storage_key(&self) -> &str {
        match self {
            Self::Direct { caller_conversation_id } => caller_conversation_id.as_str(),
            Self::Group { storage_key, .. } => storage_key.as_str(),
        }
    }

    fn caller_conversation_id(&self) -> &str {
        match self {
            Self::Direct { caller_conversation_id }
            | Self::Group { caller_conversation_id, .. } => caller_conversation_id.as_str(),
        }
    }

    fn group_id_b64(&self) -> Option<&str> {
        match self {
            Self::Direct { .. } => None,
            Self::Group { group_id_b64, .. } => Some(group_id_b64.as_str()),
        }
    }
}

fn bad_field(field: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: "InvalidArgument".to_owned(),
        message: format!("invalid or missing {field}"),
        body: Box::new(json!({ "field": field })),
    }
}

fn check_allowed_fields(body: &Value, allowed: &[&str]) -> Result<(), SdkError> {
    let Some(map) = body.as_object() else {
        return Err(bad_field("body"));
    };
    for key in map.keys() {
        if key != "account_id" && !allowed.contains(&key.as_str()) {
            return Err(bad_field(key));
        }
    }
    Ok(())
}

fn req_nonempty_str<'a>(body: &'a Value, field: &'static str) -> Result<&'a str, SdkError> {
    body.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        .ok_or_else(|| bad_field(field))
}

fn req_bool(body: &Value, field: &'static str) -> Result<bool, SdkError> {
    body.get(field).and_then(Value::as_bool).ok_or_else(|| bad_field(field))
}

fn resolve_target(
    client: &RamfluxClient,
    method: &str,
    body: &Value,
) -> Result<ResolvedTarget, SdkError> {
    if method.starts_with("group.") {
        let gid_text = req_nonempty_str(body, "group_id")?;
        let raw_group_id = crate::mls::group::parse_id(gid_text)?;
        let group_id_b64 = crate::mls::group::b64_id(&raw_group_id);
        let storage_key = format!("mls:{group_id_b64}");
        return Ok(ResolvedTarget::Group {
            caller_conversation_id: storage_key.clone(),
            storage_key,
            group_id_b64,
            raw_group_id,
        });
    }

    let raw_cid = req_nonempty_str(body, "conversation_id")?;
    if let Some(stripped) = raw_cid.strip_prefix("mls:") {
        let raw_group_id = crate::mls::group::parse_id(stripped)?;
        let group_id_b64 = crate::mls::group::b64_id(&raw_group_id);
        let storage_key = format!("mls:{group_id_b64}");
        return Ok(ResolvedTarget::Group {
            caller_conversation_id: raw_cid.to_owned(),
            storage_key,
            group_id_b64,
            raw_group_id,
        });
    }

    if ramflux_protocol::message::dm_scope::is_notepad_id(raw_cid) {
        let own = client.own_account_anchor()?;
        if ramflux_protocol::message::dm_scope::validate_notepad(raw_cid, &own) != Ok(true) {
            return Err(bad_field("conversation_id"));
        }
        let _ = client.ensure_notepad_conversation_record()?;
        return Ok(ResolvedTarget::Direct { caller_conversation_id: raw_cid.to_owned() });
    }

    if !raw_cid.starts_with(ramflux_protocol::message::dm_scope::PREFIX)
        && let Ok(raw_group_id) = crate::mls::group::parse_id(raw_cid)
    {
        let db = client.account_db()?;
        let is_dm_record = db.client_record("conversation", raw_cid)?.is_some();
        let store = GroupStore::open(db.mls_kv());
        let is_known_group = store.group(&raw_group_id)?.is_some()
            || store.index_ids()?.contains(&raw_group_id)
            || !is_dm_record;
        if is_known_group {
            let group_id_b64 = crate::mls::group::b64_id(&raw_group_id);
            let storage_key = format!("mls:{group_id_b64}");
            return Ok(ResolvedTarget::Group {
                caller_conversation_id: raw_cid.to_owned(),
                storage_key,
                group_id_b64,
                raw_group_id,
            });
        }
    }

    Ok(ResolvedTarget::Direct { caller_conversation_id: raw_cid.to_owned() })
}

fn list_state_response(db: &AccountDb, target: &ResolvedTarget) -> Result<Value, SdkError> {
    let state = db.peek_conversation_list_state(target.storage_key())?;
    let (muted, mute_until) = db.conversation_mute_fields(state.mute_until);
    let mut out = json!({
        "conversation_id": target.caller_conversation_id(),
        "archived": state.archived,
        "pinned": state.pin_order.is_some(),
        "pin_order": state.pin_order,
        "muted": muted,
        "mute_until": mute_until,
        "hidden": state.hidden_at.is_some(),
        "hidden_at": state.hidden_at,
        "cleared_at": state.cleared_at,
    });
    if let Some(gid) = target.group_id_b64()
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("group_id".to_owned(), json!(gid));
    }
    Ok(out)
}

pub(crate) async fn dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    match request.method.as_str() {
        "conversation.archive" | "group.archive" => {
            dispatch_archive(request, state, &account_id).await
        }
        "conversation.hide" | "group.hide" => dispatch_hide(request, state, &account_id),
        "conversation.pin" | "group.pin" => dispatch_pin(request, state, &account_id),
        "conversation.purge" | "group.purge" => dispatch_purge(request, state, &account_id).await,
        other => Err(SdkError::LocalBus(format!("unsupported conversation control: {other}"))),
    }
}

fn dispatch_pin(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let id_field =
        if request.method.starts_with("group.") { "group_id" } else { "conversation_id" };
    check_allowed_fields(&request.body, &[id_field, "pinned", "pin_order"])?;
    let pinned = req_bool(&request.body, "pinned")?;
    let pin_order = match request.body.get("pin_order") {
        None | Some(Value::Null) => None,
        Some(value) => {
            Some(value.as_i64().filter(|v| *v >= 0).ok_or_else(|| bad_field("pin_order"))?)
        }
    };
    let account = local_bus_account_mut(state, account_id)?;
    let target = resolve_target(&account.client, &request.method, &request.body)?;
    let db = account.client.account_db()?;
    if pinned {
        db.pin_conversation(target.storage_key(), pin_order.unwrap_or_else(now_unix_timestamp))?;
    } else {
        let _ = db.conversation_list_state(target.storage_key())?;
        db.unpin_conversation(target.storage_key())?;
    }
    let response = list_state_response(db, &target)?;
    Ok(local_bus_ok(response))
}

async fn dispatch_archive(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let id_field =
        if request.method.starts_with("group.") { "group_id" } else { "conversation_id" };
    check_allowed_fields(&request.body, &[id_field, "archived"])?;
    let archived = req_bool(&request.body, "archived")?;
    let account = local_bus_account_mut(state, account_id)?;
    let target = resolve_target(&account.client, &request.method, &request.body)?;
    account.client.set_conversation_archived(target.storage_key(), archived)?;
    account.client.commit_list_state_sync(
        target.storage_key(),
        if archived { Operation::ArchiveSet } else { Operation::ArchiveClear },
    );

    if let ResolvedTarget::Group { raw_group_id, .. } = &target {
        let now_ms = unix_millis_now().unwrap_or(0);
        let config = account.gateway_config.clone();
        let mut slot = None;
        if let Ok(runtime) = account.client.mls_runtime(&mut slot) {
            let engine = GroupEngine::new(&account.client, runtime);
            let _ = engine.sync_archive_route(raw_group_id, &config, archived, now_ms).await;
        }
    }

    let response = list_state_response(account.client.account_db()?, &target)?;
    Ok(local_bus_ok(response))
}

fn dispatch_hide(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let id_field =
        if request.method.starts_with("group.") { "group_id" } else { "conversation_id" };
    check_allowed_fields(&request.body, &[id_field, "hidden"])?;
    let hidden = req_bool(&request.body, "hidden")?;
    let account = local_bus_account_mut(state, account_id)?;
    let target = resolve_target(&account.client, &request.method, &request.body)?;
    let db = account.client.account_db()?;
    if hidden {
        db.hide_conversation_at(target.storage_key(), now_unix_timestamp())?;
        account.client.commit_list_state_sync(target.storage_key(), Operation::HideSet);
    } else {
        let _ = db.conversation_list_state(target.storage_key())?;
        let _ = db.unhide_conversation(target.storage_key())?;
        account.client.commit_list_state_sync(target.storage_key(), Operation::HideClear);
    }
    let response = list_state_response(db, &target)?;
    Ok(local_bus_ok(response))
}

async fn dispatch_purge(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let id_field =
        if request.method.starts_with("group.") { "group_id" } else { "conversation_id" };
    check_allowed_fields(&request.body, &[id_field])?;
    let now = now_unix_timestamp();

    let (target, messages_erased, objects_erased, bytes_erased, was_archived_group) = {
        let account = local_bus_account_mut(state, account_id)?;
        let target = resolve_target(&account.client, &request.method, &request.body)?;
        match &target {
            ResolvedTarget::Direct { caller_conversation_id }
                if ramflux_protocol::message::dm_scope::is_notepad_id(caller_conversation_id) =>
            {
                let (messages_erased, objects_erased, bytes_erased) =
                    purge_notepad(account, caller_conversation_id)?;
                (target, messages_erased, objects_erased, bytes_erased, None)
            }
            ResolvedTarget::Direct { caller_conversation_id } => {
                let (messages_erased, objects_erased, bytes_erased) =
                    purge_direct(account, caller_conversation_id, now)?;
                (target, messages_erased, objects_erased, bytes_erased, None)
            }
            ResolvedTarget::Group { storage_key, raw_group_id, .. } => {
                let raw_id = *raw_group_id;
                let was_archived = account
                    .client
                    .account_db()?
                    .peek_conversation_list_state(storage_key)?
                    .archived;
                let mut slot = None;
                let runtime = account.client.mls_runtime(&mut slot)?;
                let engine = GroupEngine::new(&account.client, runtime);
                let (messages_erased, objects_erased, bytes_erased) =
                    engine.purge_local_history(&raw_id)?;
                account.client.account_db()?.purge_conversation_list_state(storage_key, now)?;
                let _ = account.client.erase_self_sync_conversation(storage_key);
                let _ = account.client.recreate_self_sync_conversation(storage_key);
                (
                    target,
                    messages_erased,
                    objects_erased,
                    bytes_erased,
                    was_archived.then_some(raw_id),
                )
            }
        }
    };

    if let Some(raw_group_id) = was_archived_group {
        let account = local_bus_account_mut(state, account_id)?;
        let now_ms = unix_millis_now().unwrap_or(0);
        let config = account.gateway_config.clone();
        let mut slot = None;
        if let Ok(runtime) = account.client.mls_runtime(&mut slot) {
            let engine = GroupEngine::new(&account.client, runtime);
            let _ = engine.sync_archive_route(&raw_group_id, &config, false, now_ms).await;
        }
    }

    if let ResolvedTarget::Direct { caller_conversation_id } = &target
        && !ramflux_protocol::message::dm_scope::is_notepad_id(caller_conversation_id)
    {
        crate::prx_owner::erase_if_configured(
            state.config.prx_client().as_deref(),
            &local_bus_account(state, account_id)?.client,
            &state.config.data_root,
            caller_conversation_id,
        )
        .await;
    }

    let is_notepad = matches!(
        &target,
        ResolvedTarget::Direct { caller_conversation_id }
            if ramflux_protocol::message::dm_scope::is_notepad_id(caller_conversation_id)
    );
    let mut response = json!({
        "conversation_id": target.caller_conversation_id(),
        "messages_erased": messages_erased,
        "objects_erased": objects_erased,
        "bytes_erased": bytes_erased,
        "cleared_at": now,
    });
    if is_notepad && let Some(obj) = response.as_object_mut() {
        obj.insert("cleared".to_owned(), json!(true));
        obj.insert("purged".to_owned(), json!(true));
        obj.insert("hidden".to_owned(), json!(false));
    }
    if let Some(gid) = target.group_id_b64()
        && let Some(obj) = response.as_object_mut()
    {
        obj.insert("group_id".to_owned(), json!(gid));
    }
    Ok(local_bus_ok(response))
}

fn purge_direct(
    account: &LocalBusAccountState,
    conversation_id: &str,
    now: i64,
) -> Result<(usize, usize, u64), SdkError> {
    let db = account.client.account_db()?;
    let now_u64 = crate::attachment_send::unix_now()?;
    db.write_transaction(|| {
        let existing_messages = db.direct_messages(conversation_id)?;
        let mut previews = Vec::new();
        for row in &existing_messages {
            previews.extend(super::object_erasure::preview(db, &row.message_id)?);
            crate::attachment_send::fence_deleted(db, &row.message_id, now_u64)?;
            crate::client::voice_played::clear_dm_played(db, conversation_id, &row.message_id)?;
        }
        crate::client::voice_transcript::clear_conversation_transcripts(db, conversation_id)?;
        let messages_erased = db.purge_direct_conversation_history(conversation_id, now)?;
        let (objects_erased, bytes_erased) = super::object_erasure::confirm_counts(db, &previews)?;
        let _ = account.client.erase_self_sync_conversation(conversation_id);
        let _ = account.client.recreate_self_sync_conversation(conversation_id);
        Ok((messages_erased, objects_erased, bytes_erased))
    })
}

fn purge_notepad(
    account: &LocalBusAccountState,
    conversation_id: &str,
) -> Result<(usize, usize, u64), SdkError> {
    let db = account.client.account_db()?;
    let now_u64 = crate::attachment_send::unix_now()?;
    let result = db.write_transaction(|| {
        let existing_messages = db.direct_messages(conversation_id)?;
        let mut previews = Vec::new();
        for row in &existing_messages {
            previews.extend(super::object_erasure::preview(db, &row.message_id)?);
            crate::attachment_send::fence_deleted(db, &row.message_id, now_u64)?;
            crate::client::voice_played::clear_dm_played(db, conversation_id, &row.message_id)?;
        }
        crate::client::voice_transcript::clear_conversation_transcripts(db, conversation_id)?;
        let (messages_erased, _) = db.purge_notepad_history_through_hlc(conversation_id, None)?;
        let (objects_erased, bytes_erased) = super::object_erasure::confirm_counts(db, &previews)?;
        account.client.scrub_notepad_pending_edits(conversation_id, None)?;
        Ok::<_, SdkError>((messages_erased, objects_erased, bytes_erased))
    })?;
    account.client.commit_notepad_clear_sync(conversation_id)?;
    if let Some(conn) = &account.connection {
        conn.wake_couriers();
    }
    Ok(result)
}
