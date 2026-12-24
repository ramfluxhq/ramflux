// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Ordered mutation execution, durable retry receipts and control state commits.

use super::actor::{AccountCommand, ActorResponse};
use crate::prelude::*;

pub(super) async fn execute(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    command: &AccountCommand,
) -> Result<ActorResponse, SdkError> {
    if let Some(account) = state.accounts.get_mut(account_id) {
        account.last_command_replay = super::state::CommandReplay::Fresh;
    }
    if let Some(response) = super::generated_typing::execute(state, account_id, command).await? {
        return Ok(response);
    }
    let needs_network = state.accounts.get(account_id).is_some_and(|account| {
        super::method_table::account_requires_network(&command.request, account)
    });
    super::read_model::validate(&command.request)?;
    // A cold account can admit a read to its mailbox before its reader pool exists.
    // Once restored, use the same read dispatcher as the warm-pool path.
    if super::readers::is_reader_request(&command.request.method) {
        return Ok(ActorResponse {
            body: super::readers::read_account(state, account_id, &command.request)?,
            events: Vec::new(),
            nodes: None,
            owner_copy: None,
        });
    }
    let mut connection =
        LocalBusConnectionState::new(command.connection_id, command.outbound.clone());
    connection.topics.clone_from(&command.topics);
    let intent = super::mutation_intent::MutationIntent::new(&command.request)?;
    let key = intent.key;
    let _live = intent.enter(account_id)?;
    if let Some(body) = state
        .accounts
        .get(account_id)
        .map(|account| account.client.account_db().and_then(|db| intent.lookup(db)))
        .transpose()?
        .flatten()
    {
        return replay_response(state, account_id, &command.request, body);
    }
    prepare_execution_network(state, account_id, &command.request, needs_network).await?;
    if let Some(response) = accept_send(state, account_id, command, &intent)? {
        return Ok(response);
    }
    if let Some(body) = state
        .accounts
        .get(account_id)
        .map(|account| account.client.account_db().and_then(|db| intent.reserve(db)))
        .transpose()?
        .flatten()
    {
        return replay_response(state, account_id, &command.request, body);
    }
    note_command_scope(state, account_id, command);
    bind_operation_objects(state, account_id, key, &command.request.body)?;
    let snapshot = state
        .accounts
        .get_mut(account_id)
        .map(|account| super::control_state::snapshot(account, &command.request))
        .transpose()?
        .flatten();
    let result = match Box::pin(dispatch_local_bus_request(
        &command.request,
        state,
        &mut connection,
    ))
    .await
    {
        Ok(result) => result,
        Err(SdkError::ObjectErased) => {
            if let (Some(key), Some(account)) = (key, state.accounts.get(account_id)) {
                account
                    .client
                    .account_db()?
                    .complete_operation(key, &serde_json::json!({"object_erased":true}))?;
            }
            return Err(SdkError::ObjectErased);
        }
        Err(error) => {
            release_on_pre_effect_refusal(state, account_id, key, intent.resumes, &error);
            return Err(error);
        }
    };
    if let Some(account) = state.accounts.get(account_id) {
        super::read_model::capture(account, &command.request, &result.response_body)?;
    }
    if let (Some(snapshot), Some(account)) = (snapshot, state.accounts.get_mut(account_id)) {
        super::control_state::commit(account, snapshot)?;
    }
    complete_operation(state, account_id, key, &command.request, &result.response_body)?;
    let mut events = connection.drain_events();
    if let Some(event) = result.event {
        events.push(event);
    }
    if let Some(account) = state.accounts.get(account_id) {
        super::journal::capture_events(&account.client, &events)?;
    }
    Ok(ActorResponse {
        body: result.response_body,
        events,
        nodes: response_nodes(state, command),
        owner_copy: result.owner_copy,
    })
}

fn response_nodes(
    state: &LocalBusDaemonState,
    command: &AccountCommand,
) -> Option<crate::node::NodeStore> {
    let changed = command.nodes.as_ref().is_none_or(|before| {
        before.profiles != state.nodes.profiles
            || before.default_node_id != state.nodes.default_node_id
    });
    (command.request.method.starts_with("node.") || changed).then(|| state.nodes.clone())
}

/// The command's node view and attention, as every executed command records them.
fn note_command_scope(state: &mut LocalBusDaemonState, account_id: &str, command: &AccountCommand) {
    if let Some(nodes) = &command.nodes {
        state.nodes = nodes.clone();
    }
    if command.attended {
        state.attended_accounts.insert(account_id.to_owned());
    } else {
        state.attended_accounts.remove(account_id);
    }
}

/// What one accept transaction produced.
enum Accepted {
    /// The operation completed earlier: its stored response.
    Replayed(serde_json::Value),
    /// An object the send names is erased; the operation is completed as such.
    Erased,
    /// The send is queued for the account runtime's seal.
    Queued {
        response: serde_json::Value,
        row: Option<super::dispatch::conversation_flight::Queued>,
        events: Vec<LocalBusFrame>,
    },
}

/// A `conversation.send` that the account runtime seals later is accepted in one writer
/// transaction: the operation reservation, the send receipt and queued row, the operation
/// completion, and the journal of the outbox rows pending at that point with the retention
/// pass. The reply then waits for that one commit; the journaled events reach the subscription
/// router after it and before the reply, as for every command. `None` when the send takes the
/// ordinary path: it is sealed now, or a check refuses it there.
///
/// # Errors
/// Storage errors roll the whole accept back; nothing of it is durable.
fn accept_send(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    command: &AccountCommand,
    intent: &super::mutation_intent::MutationIntent<'_>,
) -> Result<Option<ActorResponse>, SdkError> {
    let request = &command.request;
    if request.method != "conversation.send" {
        return Ok(None);
    }
    let Some(account) = state.accounts.get(account_id) else { return Ok(None) };
    let Some(journal) = account.send_flight.journal.clone() else { return Ok(None) };
    let mut clock = super::dispatch::conversation_send::Clock::start();
    let Some(send) = super::dispatch::conversation_send::acceptable(request, account)? else {
        return Ok(None);
    };
    clock.mark("checks");
    let db = account.client.account_db()?;
    let accepted = db.write_transaction(|| {
        clock.mark("begin");
        if let Some(body) = intent.reserve(db)? {
            return Ok::<_, SdkError>(Accepted::Replayed(body));
        }
        if let Some(key) = intent.key {
            match db.bind_operation_objects(key, &request.body) {
                Ok(()) => {}
                Err(StorageError::ObjectErased) => {
                    db.complete_operation(key, &serde_json::json!({"object_erased":true}))?;
                    return Ok(Accepted::Erased);
                }
                Err(error) => return Err(error.into()),
            }
        }
        clock.mark("reserve");
        let (response, row) = super::dispatch::conversation_send::accept_writes(
            account,
            request,
            &send,
            super::dispatch::conversation_send::Sweep::AfterReply,
        )?;
        clock.mark("accept");
        if let Some(key) = intent.key {
            db.complete_operation(key, &response)?;
        }
        clock.mark("complete");
        let events =
            super::events::journal_page_in_transaction(&account.client, account_id, request)?;
        clock.mark("journal");
        super::journal::retention(db)?;
        clock.mark("retention");
        Ok(Accepted::Queued { response, row, events })
    })?;
    clock.mark("commit");
    let (response, row, events) = match accepted {
        Accepted::Replayed(body) => {
            if let Some(account) = state.accounts.get_mut(account_id) {
                account.last_command_replay = super::state::CommandReplay::Replayed;
            }
            return Ok(Some(ActorResponse {
                body,
                events: Vec::new(),
                nodes: None,
                owner_copy: None,
            }));
        }
        Accepted::Erased => return Err(SdkError::ObjectErased),
        Accepted::Queued { response, row, events } => (response, row, events),
    };
    // The accept is committed: its queued row is picked up below whatever the handoff gives.
    // The events stay durable in the journal for the next subscriber read.
    if let Err(error) =
        super::events::hand_off_committed(&account.client, account_id, &journal, events)
    {
        tracing::warn!(%error, "accepted send events not handed over");
    }
    clock.mark("handoff");
    clock.log("send_accept");
    note_command_scope(state, account_id, command);
    if let Some(account) = state.accounts.get_mut(account_id) {
        account.send_flight.queued.extend(row);
        account.send_flight.accepted.sweep_due = true;
        account.send_flight.accepted.published = true;
    }
    Ok(Some(ActorResponse { body: response, events: Vec::new(), nodes: None, owner_copy: None }))
}

fn complete_operation(
    state: &LocalBusDaemonState,
    account_id: &str,
    key: Option<&str>,
    request: &LocalBusFrame,
    body: &serde_json::Value,
) -> Result<(), SdkError> {
    if let (Some(key), Some(account)) = (key, state.accounts.get(account_id)) {
        let pending_media = super::publication_wait::carries_group_media(request)
            && !matches!(
                body.get("state").and_then(serde_json::Value::as_str),
                Some("sent" | "failed")
            );
        let pending_group_send = request.method == "group.send"
            && matches!(
                body.get("state").and_then(serde_json::Value::as_str),
                Some("queued" | "delayed_privacy")
            );
        let pending_delete = request.method == "group.message.delete"
            && body.get("state").and_then(serde_json::Value::as_str) != Some("deleted");
        let pending_dm_prepare = request.method == "conversation.send"
            && matches!(
                body.get("delivery_state").and_then(serde_json::Value::as_str),
                Some("pending" | "failed")
            )
            && !body.get("deliveries").and_then(serde_json::Value::as_array).is_some_and(|rows| {
                rows.iter().any(|row| {
                    row.get("state").and_then(serde_json::Value::as_str) == Some("submitted")
                })
            });
        if !pending_media && !pending_group_send && !pending_delete && !pending_dm_prepare {
            account.client.account_db()?.complete_operation(key, body)?;
        }
    }
    Ok(())
}

async fn prepare_execution_network(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    request: &LocalBusFrame,
    needs_network: bool,
) -> Result<(), SdkError> {
    if needs_network && request.method != "object.fetch" {
        let account = local_bus_account_mut(state, account_id)?;
        account.ensure_gateway_live().await?;
    }
    if super::method_table::classify(&request.method)
        .is_some_and(|entry| entry.class == super::method_table::MethodClass::LocalFirst)
    {
        let account = local_bus_account(state, account_id)?;
        super::dispatch::object::prepare_local_first_network(account, request)?;
    }
    Ok(())
}

fn replay_response(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    request: &LocalBusFrame,
    body: serde_json::Value,
) -> Result<ActorResponse, SdkError> {
    if let Some(account) = state.accounts.get_mut(account_id) {
        account.last_command_replay = super::state::CommandReplay::Replayed;
    }
    let owner_copy =
        super::dispatch::agent_activity::replayed_owner_copy(state, account_id, request)?;
    Ok(ActorResponse { body, events: Vec::new(), nodes: None, owner_copy })
}

fn release_on_pre_effect_refusal(
    state: &LocalBusDaemonState,
    account_id: &str,
    key: Option<&str>,
    resumes: bool,
    error: &SdkError,
) {
    if !resumes
        && is_pre_effect_refusal(error)
        && let (Some(key), Some(account)) = (key, state.accounts.get(account_id))
        && let Ok(db) = account.client.account_db()
    {
        let _ = db.release_pending_operation(key);
    }
}

fn is_pre_effect_refusal(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::LocalBusRefused { .. }
            | SdkError::GeneratedApi(_)
            | SdkError::GeneratedRefused { .. }
            | SdkError::LocalBus(_)
            | SdkError::AccountNotOpen(_)
            | SdkError::AccountDbNotUnlocked
            | SdkError::AccountCommandBackpressure
    )
}

fn bind_operation_objects(
    state: &LocalBusDaemonState,
    account_id: &str,
    key: Option<&str>,
    body: &serde_json::Value,
) -> Result<(), SdkError> {
    if let (Some(key), Some(account)) = (key, state.accounts.get(account_id)) {
        let db = account.client.account_db()?;
        if let Err(error) = db.bind_operation_objects(key, body) {
            if matches!(error, StorageError::ObjectErased) {
                db.complete_operation(key, &serde_json::json!({"object_erased":true}))?;
            }
            return Err(error.into());
        }
    }
    Ok(())
}
