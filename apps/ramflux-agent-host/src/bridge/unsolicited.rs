// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Membership-checked admission of peer-initiated turns, without inventing a user message.
use super::{
    engine::attach,
    outbox::{Journal, State, Turn, TurnPhase},
    wire,
};
use crate::{Checkpoint, Error, Result, RfdBus, participant};
use serde_json::{Value, json};
use std::collections::VecDeque;

pub(super) fn handles(method: &str) -> bool {
    method.starts_with("reply.")
        || matches!(
            method,
            "turn.status" | "tool.event" | "attachment.refused" | "attachment.fetch"
        )
}

pub(super) async fn admit(journal: &Journal, method: &str, params: &Value) -> Result<()> {
    if !handles(method) {
        return Ok(());
    }
    let mut reason = "other";
    let result = admit_inner(journal, params, &mut reason).await;
    let outcome = match &result {
        Ok(true) => "admitted",
        Ok(false) => "duplicate",
        Err(_) => "refused",
    };
    log_frame(method, params, outcome, reason);
    result.map(|_| ())
}

async fn admit_inner(journal: &Journal, params: &Value, reason: &mut &'static str) -> Result<bool> {
    let conversation = wire::field(params, "conversation_id")?;
    let turn = wire::field(params, "turn_id")?;
    if turn.len() > 128
        || !turn.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(Error::EngineRejected);
    }
    let key = State::key(conversation, turn);
    let state = journal.snapshot()?;
    if state.turns.contains_key(&key) || state.retired.contains_key(&key) {
        return Ok(false);
    }
    // RF input turns use this namespace. A late reply cannot become a new peer turn after erasure.
    if turn.starts_with("m.") {
        *reason = "m_prefix";
        return Err(Error::Unauthorized);
    }
    if !state.peer_features.contains("bridge_v1") {
        *reason = "no_bridge_v1";
        return Err(Error::Unauthorized);
    }
    let socket = journal.rfd_socket.as_deref().ok_or_else(|| {
        *reason = "no_rfd_socket";
        Error::Unauthorized
    })?;
    let mut bus = RfdBus::connect(socket, &state.account).await?;
    let mut identity = Checkpoint::default();
    *reason = "identity";
    participant::identity(&mut bus, &mut identity, &state.account).await?;
    *reason = "other";
    let Some(row) = participant::conversation(&mut bus, &identity, conversation).await? else {
        *reason = "conversation_absent";
        return Err(Error::Unauthorized);
    };
    let kind = if row["group_id"].is_string() { "group" } else { "dm" };
    let message = format!("prx-{}", wire::digest(&json!([state.account, conversation, turn]))?);
    let files = attach::admit_unsolicited(&mut bus, identity, conversation, turn, &message).await?;
    let mut inserted = false;
    journal.update(|state| {
        if state.turns.contains_key(&key) || state.retired.contains_key(&key) { return Ok(()); }
        state.next_input = state.next_input.checked_add(1).ok_or(Error::Storage)?;
        state.files.insert(key.clone(), files);
        state.turns.insert(key, Turn {
            id: turn.into(), ordinal: state.next_input, conversation: conversation.into(),
            message: message.clone(),
            group_post: None,
            request: json!({"conversation_id":conversation,"turn_id":turn,"message_id":message,"chat":{"kind":kind},"_host_unsolicited":true}),
            accepted: true,
            forwarded: true, text: String::new(), outputs: VecDeque::new(), next_output: 0,
            phase: TurnPhase::Running, saw_final: false, mentions: Vec::new(),
        });
        inserted = true;
        Ok(())
    })?;
    Ok(inserted)
}

/// Metadata only: conversation identifiers are hashed; payloads and error bodies stay private.
pub(super) fn log_frame(method: &str, params: &Value, outcome: &str, reason: &str) {
    let conversation = params.get("conversation_id").and_then(Value::as_str).map(|id| {
        ramflux_protocol::hash_base64url(
            "ramflux.agent.bridge.delivery-conversation.v1",
            id.as_bytes(),
        )
    });
    let turn = params
        .get("turn_id")
        .and_then(Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 128
                && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        })
        .unwrap_or("<invalid>");
    let unknown_turn = !handles(method);
    let method = method.chars().take(64).collect::<String>();
    tracing::info!(
        target: "ramflux_agent_host::bridge::delivery",
        method, conversation_id_hash = conversation.as_deref().unwrap_or("<absent>"),
        turn_id = turn, outcome, reason, unknown_turn, "bridge frame admission"
    );
}

/// Called only on a refused receive path; resolving an approval without a live turn is valid.
pub(super) fn log_unknown(journal: &Journal, method: &str, params: &Value) {
    if handles(method) {
        return;
    }
    if let (Ok(conversation), Ok(turn), Ok(state)) =
        (wire::field(params, "conversation_id"), wire::field(params, "turn_id"), journal.snapshot())
    {
        let key = State::key(conversation, turn);
        if !state.turns.contains_key(&key) && !state.retired.contains_key(&key) {
            log_frame(method, params, "refused", "other");
        }
    }
}
