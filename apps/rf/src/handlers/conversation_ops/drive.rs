// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Call the existing conversation bus methods. Typing stays in its own module.

use super::super::{LocalBusClient, RfError, print_json};
use super::output;
use super::typing;
use crate::cli::{
    ConversationAction, ConversationCommand, ConversationDelete, ConversationEdit,
    ConversationReact, ConversationSend, ConversationText,
};
use ramflux_sdk::LocalBusFrame;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) async fn handle(socket: PathBuf, command: ConversationCommand) -> Result<(), RfError> {
    if let Some(refusal) = typing_preflight(&command) {
        return print_json(&refusal);
    }
    let mut bus = LocalBusClient::connect(socket).await?;
    match command.action {
        ConversationAction::Send(send) => send_text(&mut bus, send).await,
        ConversationAction::Reply(text) => mutate(&mut bus, "conversation.reply", text).await,
        ConversationAction::Edit(edit) => edit_text(&mut bus, edit).await,
        ConversationAction::React(react) => react_to(&mut bus, react).await,
        ConversationAction::Delete(delete) => delete_message(&mut bus, delete).await,
        ConversationAction::Typing(command) => typing::handle(&mut bus, command).await,
    }
}

fn typing_preflight(command: &ConversationCommand) -> Option<Value> {
    let ConversationAction::Typing(typing_command) = &command.action else {
        return None;
    };
    typing::preflight(typing_command)
}

/// How long `send` waits for a queued send's final state: the daemon's command deadline.
const SEND_DEADLINE: std::time::Duration = std::time::Duration::from_secs(25);
/// Wait between two reads of a queued send's state.
const SEND_POLL: std::time::Duration = std::time::Duration::from_millis(100);

async fn send_text(bus: &mut LocalBusClient, send: ConversationSend) -> Result<(), RfError> {
    let started = std::time::Instant::now();
    let body = json!({"conversation_id": send.conversation, "text": send.text});
    let mut value = call(
        bus,
        &send.account,
        "conversation.send",
        Some(send.operation_id.clone()),
        body.clone(),
    )
    .await?;
    // A queued send answers `pending`/`submitting`. The same operation replays its recorded
    // state without sending again, so read it until the send's final state or the deadline.
    // A refused read (the daemon busy with its authority, say) keeps the last state.
    while output::submitting(&value) && started.elapsed() < SEND_DEADLINE {
        tokio::time::sleep(SEND_POLL).await;
        let read = call(
            bus,
            &send.account,
            "conversation.send",
            Some(send.operation_id.clone()),
            body.clone(),
        )
        .await?;
        if read.get("ok").and_then(Value::as_bool) == Some(true) {
            value = read;
        }
    }
    if output::submitting(&value) {
        // The daemon keeps sending after this deadline. The same operation id reads its outcome
        // (a replay never sends again); a new one would send the message a second time.
        return Err(still_submitting(value, &send.operation_id));
    }
    print_json(&value)?;
    // Accepted Add waits retain pending JSON; refused and failed deliveries fail the process.
    if let Some(reason) = output::send_failure(&value) {
        return Err(RfError::Message(reason));
    }
    Ok(())
}

/// Prints a send still submitting at the CLI deadline with its operation id, and the refusal
/// that tells the caller to rerun with that id.
fn still_submitting(mut value: Value, operation_id: &str) -> RfError {
    if let Some(object) = value.as_object_mut() {
        object.insert("operation_id".to_owned(), json!(operation_id));
    }
    if let Err(error) = print_json(&value) {
        return error;
    }
    RfError::Message(format!(
        "send still submitting after {}s and continues in the daemon; rerun with \
         --operation-id {operation_id} to read its outcome (a new operation id sends it again)",
        SEND_DEADLINE.as_secs()
    ))
}

async fn edit_text(bus: &mut LocalBusClient, edit: ConversationEdit) -> Result<(), RfError> {
    let value = call(
        bus,
        &edit.account,
        "conversation.edit",
        Some(edit.operation_id),
        json!({
            "conversation_id": edit.conversation,
            "message_id": edit.message,
            "text": edit.text,
            "expected_revision": edit.expected_revision,
        }),
    )
    .await?;
    print_json(&value)
}

async fn mutate(
    bus: &mut LocalBusClient,
    method: &str,
    text: ConversationText,
) -> Result<(), RfError> {
    let value = call(
        bus,
        &text.account,
        method,
        Some(text.operation_id),
        json!({
            "conversation_id": text.conversation,
            "message_id": text.message,
            "text": text.text,
        }),
    )
    .await?;
    print_json(&value)
}

async fn react_to(bus: &mut LocalBusClient, react: ConversationReact) -> Result<(), RfError> {
    let value = call(
        bus,
        &react.account,
        "conversation.react",
        Some(react.operation_id),
        json!({
            "conversation_id": react.conversation,
            "message_id": react.message,
            "token": react.token,
            "remove": react.remove,
        }),
    )
    .await?;
    print_json(&value)
}

async fn delete_message(
    bus: &mut LocalBusClient,
    delete: ConversationDelete,
) -> Result<(), RfError> {
    let value = call(
        bus,
        &delete.account,
        "conversation.delete",
        Some(delete.operation_id),
        json!({
            "conversation_id": delete.conversation,
            "message_id": delete.message,
            "scope": delete.scope.as_wire(),
        }),
    )
    .await?;
    print_json(&value)
}

pub(super) async fn call(
    bus: &mut LocalBusClient,
    account: &str,
    method: &str,
    operation_id: Option<String>,
    body: Value,
) -> Result<Value, RfError> {
    let sdk_api = if method.starts_with("conversation.") {
        "conversation"
    } else if method == "bus.subscribe" {
        "stream"
    } else {
        "message"
    };
    let mut frame =
        LocalBusFrame::request(request_id(), Some(account.to_owned()), sdk_api, method, body);
    frame.operation_id = operation_id;
    let response = bus.request_frame_response(frame).await?;
    Ok(output::outcome(method, &response))
}

fn request_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("rf-conv-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}
