// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Membership-checked admission of peer-initiated turns, without inventing a user message.
use super::{
    engine::attach,
    outbox::{Journal, State, Turn, TurnPhase},
    wire,
};
use crate::{Checkpoint, Error, Result, RfdBus, participant};
use serde_json::{Value, json};
use std::collections::VecDeque;

pub(super) async fn admit(journal: &Journal, method: &str, params: &Value) -> Result<()> {
    if !(method.starts_with("reply.")
        || matches!(
            method,
            "turn.status" | "tool.event" | "attachment.refused" | "attachment.fetch"
        ))
    {
        return Ok(());
    }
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
        return Ok(());
    }
    // RF input turns use this namespace. A late reply cannot become a new peer turn after erasure.
    if turn.starts_with("m.") {
        return Err(Error::Unauthorized);
    }
    if !state.peer_features.contains("bridge_v1") {
        return Err(Error::Unauthorized);
    }
    let socket = journal.rfd_socket.as_deref().ok_or(Error::Unauthorized)?;
    let mut bus = RfdBus::connect(socket, &state.account).await?;
    let mut identity = Checkpoint::default();
    participant::identity(&mut bus, &mut identity, &state.account).await?;
    if participant::conversation(&mut bus, &identity, conversation).await?.is_none() {
        return Err(Error::Unauthorized);
    }
    let message = format!("prx-{}", wire::digest(&json!([state.account, conversation, turn]))?);
    let files = attach::admit_unsolicited(&mut bus, identity, conversation, turn, &message).await?;
    journal.update(|state| {
        if state.turns.contains_key(&key) || state.retired.contains_key(&key) { return Ok(()); }
        state.next_input = state.next_input.checked_add(1).ok_or(Error::Storage)?;
        state.files.insert(key.clone(), files);
        state.turns.insert(key, Turn {
            id: turn.into(), ordinal: state.next_input, conversation: conversation.into(),
            message: message.clone(),
            request: json!({"conversation_id":conversation,"turn_id":turn,"message_id":message,"_host_unsolicited":true}),
            accepted: true,
            forwarded: true, text: String::new(), outputs: VecDeque::new(), next_output: 0,
            phase: TurnPhase::Running, saw_final: false,
        });
        Ok(())
    })
}
