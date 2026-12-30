// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Shared checkpoint transactions: inbound receipts, ordered replies and exact output handoff.
use super::{engine::attach, progress, surface, surface::StagedCard, wire};
#[path = "activity.rs"]
mod activity;
use crate::{Checkpoint, CheckpointStore, EngineEvent, EngineFailure, Error, Intent, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex},
};

const SCHEMA: &str = "ramflux.agent.bridge.v1";
const RETENTION_MS: u64 = 24 * 60 * 60 * 1000;
// A byte budget, not a per-conversation busy/queue limit. Exhaustion stops before ACK.
const MAX_ENGINE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplyOutput {
    pub index: usize,
    pub text: String,
    pub failure: Option<EngineFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<StagedCard>,
    /// Requested anchors, filtered against the current roster only when the reply is sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<String>,
}
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum TurnPhase {
    Queued,
    Running,
    Terminal,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Turn {
    pub id: String,
    pub ordinal: u64,
    pub conversation: String,
    pub message: String,
    /// Native group source, including when `message` is a synthetic edit identity.
    pub group_post: Option<String>,
    pub request: Value,
    pub accepted: bool,
    pub forwarded: bool,
    pub text: String,
    pub outputs: VecDeque<ReplyOutput>,
    pub next_output: usize,
    pub phase: TurnPhase,
    pub saw_final: bool,
    /// Joined like `text`: nonfinal segments contribute to the next final message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<String>,
}
impl Turn {
    pub(super) fn group(&self) -> bool {
        self.request.pointer("/chat/kind").and_then(Value::as_str) == Some("group")
    }
    pub(super) fn context_input(&self) -> bool {
        self.group()
            && self.request.pointer("/chat/mentioned").and_then(Value::as_bool) == Some(false)
    }
    pub(super) fn unsolicited(&self) -> bool {
        self.request.get("_host_unsolicited").and_then(Value::as_bool) == Some(true)
    }

    pub(super) fn attachment_notice(&mut self, reason: EngineFailure) -> Result<()> {
        self.output(String::new(), Some(reason))
    }
    pub(super) fn attachment_refusal(&mut self, index: usize, reason: EngineFailure) {
        self.outputs.push_back(ReplyOutput {
            index,
            text: String::new(),
            failure: Some(reason),
            card: None,
            mentions: Vec::new(),
        });
        self.outputs.make_contiguous().sort_by_key(|output| output.index);
    }
    pub(super) fn reject_attachment(&mut self, reason: Option<EngineFailure>) -> Result<()> {
        self.text.clear();
        self.mentions.clear();
        if let Some(reason) = reason {
            self.output(String::new(), Some(reason))?;
        }
        Ok(())
    }

    pub(super) fn is_terminal(&self) -> bool {
        self.phase == TurnPhase::Terminal
    }
    fn output(&mut self, text: String, failure: Option<EngineFailure>) -> Result<()> {
        let index = self.next_output;
        self.next_output = index.checked_add(1).ok_or(Error::Limit)?;
        self.outputs.push_back(ReplyOutput {
            index,
            text,
            failure,
            card: None,
            mentions: Vec::new(),
        });
        Ok(())
    }
    fn output_reply(&mut self, text: String, mentions: Vec<String>) -> Result<()> {
        self.output(text, None)?;
        self.outputs.back_mut().ok_or(Error::State)?.mentions = mentions;
        Ok(())
    }
    fn output_card(&mut self, card: StagedCard) -> Result<()> {
        let index = self.next_output;
        self.next_output = index.checked_add(1).ok_or(Error::Limit)?;
        self.outputs.push_back(ReplyOutput {
            index,
            text: String::new(),
            failure: None,
            card: Some(card),
            mentions: Vec::new(),
        });
        Ok(())
    }
    pub(super) fn approval_failure(
        &mut self,
        boundary: usize,
        reason: EngineFailure,
    ) -> Result<()> {
        let reason = self
            .outputs
            .iter()
            .filter(|output| output.index >= boundary)
            .find_map(|output| output.failure.clone())
            .unwrap_or(reason);
        self.outputs.retain(|output| output.index < boundary);
        self.text.clear();
        self.mentions.clear();
        self.output(String::new(), Some(reason))
    }
    pub(super) fn finish(&mut self, code: &str) -> Result<()> {
        if self.is_terminal() {
            return Ok(());
        }
        self.phase = TurnPhase::Terminal;
        self.text.clear();
        if matches!(code, "done" | "cancelled" | "turn_aborted" | "agent_updated")
            || code == "bridge_lost" && self.saw_final
        {
            return Ok(());
        }
        let failure = match code {
            "bridge_lost" => EngineFailure::BridgeLost,
            "prx_restarted" => EngineFailure::PrxRestarted,
            _ => EngineFailure::Rejected,
        };
        self.output(String::new(), Some(failure))
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    key: String,
    hash: String,
    turn: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReactionReceipt {
    pub key: String,
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<String>,
    pub at_ms: u64,
    pub result: Value,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Retired {
    pub conversation: String,
    at_ms: u64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lifecycle {
    pub key: String,
    pub method: String,
    pub params: Value,
    pub ordinal: u64,
    pub accepted: bool,
    /// A terminal peer refusal is not an erasure receipt and must remain retained.
    pub refused_code: Option<i64>,
    pub deletes: bool,
    pub control_kind: String,
}
impl Lifecycle {
    pub(super) fn pending(&self) -> bool {
        !self.accepted && self.refused_code.is_none()
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    pub schema: String,
    pub account: String,
    pub turns: BTreeMap<String, Turn>,
    pub files: BTreeMap<String, attach::TurnFiles>,
    pub next_input: u64,
    pub approvals: super::approval::State,
    pub lifecycle: VecDeque<Lifecycle>,
    pub next_lifecycle: u64,
    receipts: VecDeque<Receipt>,
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    pub(super) reaction_receipts: VecDeque<ReactionReceipt>,
    terminal_requests: VecDeque<Receipt>,
    progress: VecDeque<Value>,
    outbound: VecDeque<Outbound>,
    next_progress: u64,
    task_version: BTreeMap<String, u64>,
    open_tools: BTreeMap<String, Value>,
    #[serde(skip)]
    pub(super) peer_features: BTreeSet<String>,
    stop_notices: VecDeque<Value>,

    pub(super) retired: BTreeMap<String, Retired>,
    // A connection-local gate; turn phase and admission facts themselves remain durable.
    #[serde(skip)]
    recovery_armed: bool,
    // Accepted turns inherited from before the current `bridge.hello` handshake.
    #[serde(skip)]
    pub(super) pre_recovery_turns: BTreeSet<String>,
    // In-memory streaming text deltas for active Aura voice call TTS playback.
    #[serde(skip)]
    pub(super) speech_deltas: VecDeque<crate::SpeechDelta>,
    // In-flight `reply.react` idempotency reservations (`key -> request_hash`).
    #[serde(skip)]
    pub(super) in_flight_reactions: BTreeMap<String, String>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Outbound {
    key: String,
    method: String,
    params: Value,
    sent: bool,
}
impl State {
    pub(super) fn key(conversation: &str, turn: &str) -> String {
        format!("{}:{conversation}{turn}", conversation.len())
    }
    pub(super) fn new(account: &str) -> Self {
        Self {
            schema: SCHEMA.into(),
            account: account.into(),
            turns: BTreeMap::new(),
            files: BTreeMap::new(),
            next_input: 0,
            approvals: super::approval::State::default(),
            lifecycle: VecDeque::new(),
            next_lifecycle: 0,
            receipts: VecDeque::new(),
            reaction_receipts: VecDeque::new(),
            terminal_requests: VecDeque::new(),
            progress: VecDeque::new(),
            outbound: VecDeque::new(),
            next_progress: 0,
            task_version: BTreeMap::new(),
            open_tools: BTreeMap::new(),
            peer_features: BTreeSet::new(),
            stop_notices: VecDeque::new(),
            retired: BTreeMap::new(),
            recovery_armed: false,
            pre_recovery_turns: BTreeSet::new(),
            speech_deltas: VecDeque::new(),
            in_flight_reactions: BTreeMap::new(),
        }
    }
    pub(super) fn restore(value: &Value, account: &str) -> Result<Self> {
        let mut state: Self = serde_json::from_value(value.clone()).map_err(|_| Error::State)?;
        if state.schema != SCHEMA || state.account != account {
            return Err(Error::State);
        }
        if state.lifecycle.len() > 256 {
            return Err(Error::State);
        }
        let mut highest = 0_u64;
        for row in &state.lifecycle {
            if row.key.is_empty()
                || row.key.len() > 256
                || row.ordinal == 0
                || !matches!(row.method.as_str(), "inbound.message_deleted" | "inbound.control")
                || !row.params.is_object()
                || row.refused_code.is_some_and(|code| !matches!(code, -32601 | -32602))
                || row.accepted && row.refused_code.is_some()
            {
                return Err(Error::State);
            }
            highest = highest.max(row.ordinal);
        }
        state.next_lifecycle = state.next_lifecycle.max(highest);
        for (key, turn) in &state.turns {
            if *key != Self::key(&turn.conversation, &turn.id)
                || turn.request.get("turn_id").and_then(Value::as_str) != Some(turn.id.as_str())
                || turn.request.get("conversation_id").and_then(Value::as_str)
                    != Some(turn.conversation.as_str())
                || turn.request.get("message_id").and_then(Value::as_str)
                    != Some(turn.message.as_str())
                || turn.text.len() > crate::config::MAX_TEXT_BYTES
                || turn.conversation.is_empty()
                || turn.message.is_empty()
                || (turn.context_input()
                    && turn
                        .group_post
                        .as_deref()
                        .is_none_or(|post| post.is_empty() || post.len() > 1024))
                || turn.ordinal > state.next_input
                || turn.mentions.len() > super::mentions::MAX_MENTIONS
                || turn.outputs.iter().any(|reply| {
                    reply.text.len() > crate::config::MAX_TEXT_BYTES
                        || reply.mentions.len() > super::mentions::MAX_MENTIONS
                        || reply.index >= turn.next_output
                })
            {
                return Err(Error::State);
            }
        }
        state.approvals.validate(account)?;
        state.approvals.disconnect(&mut state.turns)?;
        state.value()?;
        Ok(state)
    }
    pub(super) fn value(&self) -> Result<Value> {
        let value = serde_json::to_value(self).map_err(|_| Error::State)?;
        if serde_json::to_vec(&value).map_err(|_| Error::State)?.len() > MAX_ENGINE_BYTES {
            return Err(Error::Storage);
        }
        Ok(value)
    }
    fn prune(&mut self) {
        self.approvals.retain_turns(|conversation, id| {
            let key = Self::key(conversation, id);
            self.turns.contains_key(&key)
        });
        let now = crate::bus::now_ms();
        self.retired.retain(|_, old| now.saturating_sub(old.at_ms) < RETENTION_MS);
        self.files.retain(|id, files| {
            files.retained() || self.turns.contains_key(id) || self.retired.contains_key(id)
        });
        self.receipts.retain(|receipt| {
            self.turns.contains_key(&receipt.turn) || self.retired.contains_key(&receipt.turn)
        });
        self.reaction_receipts.retain(|receipt| match receipt.turn.as_deref() {
            Some(turn) => self.turns.contains_key(turn) || self.retired.contains_key(turn),
            None => now.saturating_sub(receipt.at_ms) < RETENTION_MS,
        });
        while self.reaction_receipts.len() > 256 {
            self.reaction_receipts.pop_front();
        }
        self.terminal_requests.retain(|receipt| {
            self.turns.contains_key(&receipt.turn) || self.retired.contains_key(&receipt.turn)
        });
    }
    #[cfg(test)]
    pub(super) fn events(&self) -> Vec<EngineEvent> {
        self.events_with_custodian(None)
    }
    pub(super) fn events_with_custodian(
        &self,
        custodian: Option<&crate::CustodianApprovalScope>,
    ) -> Vec<EngineEvent> {
        let mut turns: Vec<_> = self.turns.iter().collect();
        turns.sort_by_key(|(_, turn)| turn.ordinal);
        let outputs = turns
            .into_iter()
            .filter_map(|(id, turn)| {
                if turn.context_input() {
                    return None;
                }
                if self.approvals.blocks_output(
                    &turn.conversation,
                    &turn.message,
                    turn.outputs.front().map(|output| output.index),
                ) {
                    return None;
                }
                let file_index = self.files.get(id).and_then(attach::TurnFiles::next_index);
                if file_index.is_some_and(|index| {
                    turn.outputs.front().is_none_or(|output| output.index > index)
                }) {
                    return None;
                }
                if let Some(output) = turn.outputs.front() {
                    Some(if let Some(card) = &output.card {
                        EngineEvent::Intents {
                            conversation_id: turn.conversation.clone(),
                            message_id: turn.message.clone(),
                            intents: vec![card.intent()],
                        }
                    } else if let Some(reason) = &output.failure {
                        if self.approvals.closes_failure(&turn.conversation, &turn.message, reason)
                        {
                            EngineEvent::Intents {
                                conversation_id: turn.conversation.clone(),
                                message_id: turn.message.clone(),
                                intents: Vec::new(),
                            }
                        } else {
                            EngineEvent::VisibleFailure {
                                conversation_id: turn.conversation.clone(),
                                message_id: turn.message.clone(),
                                reason: reason.clone(),
                            }
                        }
                    } else {
                        EngineEvent::Intents {
                            conversation_id: turn.conversation.clone(),
                            message_id: turn.message.clone(),
                            intents: vec![Intent::ReplyText(output.text.clone())],
                        }
                    })
                } else if turn.is_terminal() {
                    Some(EngineEvent::Intents {
                        conversation_id: turn.conversation.clone(),
                        message_id: turn.message.clone(),
                        intents: Vec::new(),
                    })
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        let mut events = self.approvals.events_with_turns(&self.account, &self.turns, custodian);
        events.extend(outputs);
        events
    }
    pub(super) fn complete(&mut self, conversation: &str, message: &str) {
        let Some(id) = self
            .turns
            .iter()
            .find(|(_, turn)| turn.conversation == conversation && turn.message == message)
            .map(|(id, _)| id.clone())
        else {
            return;
        };
        if let Some(turn) = self.turns.get_mut(&id) {
            turn.outputs.pop_front();
            if !turn.is_terminal() || !turn.outputs.is_empty() {
                return;
            }
        }
        self.turns.remove(&id);
        self.retired
            .insert(id, Retired { conversation: conversation.into(), at_ms: crate::bus::now_ms() });
    }
    pub(super) fn cancel(&mut self, conversation: &str) -> Result<()> {
        self.approvals.cancel_conversation(conversation);
        let ids: Vec<_> = self
            .turns
            .iter()
            .filter(|(_, turn)| turn.conversation == conversation)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.cancel_one(&id)?;
        }
        Ok(())
    }
    pub(super) fn cancel_one(&mut self, id: &str) -> Result<()> {
        if let Some(turn) =
            self.turns.get(id).filter(|turn| !turn.is_terminal() && !turn.context_input())
        {
            let params = serde_json::json!({
                "conversation_id": turn.conversation, "turn_id": turn.id,
                "state": "failed", "error": {"code":"cancelled"}
            });
            self.close_tools(&params)?;
            self.note_activity("turn.status", &params)?;
        }
        if let Some(turn) = self.turns.remove(id) {
            if !turn.is_terminal() {
                self.approvals.cancel_turn(&turn.conversation, &turn.id);
            }
            self.retired.insert(
                id.into(),
                Retired { conversation: turn.conversation, at_ms: crate::bus::now_ms() },
            );
        }
        Ok(())
    }
    fn scope(&self, params: &Value) -> Result<Option<&Turn>> {
        let conversation = wire::field(params, "conversation_id")?;
        let id = wire::field(params, "turn_id")?;
        let key = Self::key(conversation, id);
        match self.turns.get(&key) {
            Some(turn) if turn.conversation == conversation => Ok(Some(turn)),
            None if self
                .retired
                .get(&key)
                .is_some_and(|known| known.conversation == conversation) =>
            {
                Ok(None)
            }
            _ => Err(Error::Unauthorized),
        }
    }
    pub(super) fn check_file_key(&self, id: &str, key: &str, hash: &str) -> Result<()> {
        if self.receipts.iter().any(|receipt| receipt.key == key)
            || self.reaction_receipts.iter().any(|receipt| receipt.key == key)
            || self.in_flight_reactions.contains_key(key)
            || self.files.iter().any(|(known, files)| {
                files.reply_hash(key).is_some_and(|old| known != id || old != hash)
            })
        {
            return Err(Error::EngineRejected);
        }
        Ok(())
    }
    pub(super) fn has_non_reaction_key_conflict(&self, key: &str) -> bool {
        self.receipts.iter().any(|receipt| receipt.key == key)
            || self.files.values().any(|files| files.reply_hash(key).is_some())
    }
    pub(super) fn duplicate(&self, params: &Value) -> Result<bool> {
        let key = wire::field(params, "idempotency_key")?;
        if self.files.values().any(|files| files.reply_hash(key).is_some())
            || self.reaction_receipts.iter().any(|receipt| receipt.key == key)
            || self.in_flight_reactions.contains_key(key)
        {
            return Err(Error::EngineRejected);
        }
        let hash = wire::digest(params)?;
        match self.receipts.iter().find(|old| old.key == key) {
            Some(old) if old.hash == hash => Ok(true),
            Some(_) => Err(Error::EngineRejected),
            None => Ok(false),
        }
    }
    fn remember(&mut self, params: &Value) -> Result<()> {
        self.receipts.push_back(Receipt {
            key: wire::field(params, "idempotency_key")?.into(),
            hash: wire::digest(params)?,
            turn: Self::key(
                wire::field(params, "conversation_id")?,
                wire::field(params, "turn_id")?,
            ),
        });
        Ok(())
    }
    fn reply(&mut self, params: &Value) -> Result<()> {
        let reply: TextSegment =
            serde_json::from_value(params.clone()).map_err(|_| Error::EngineRejected)?;
        if self.duplicate(params)? {
            return Ok(());
        }
        self.scope(params)?;
        let key = Self::key(&reply.conversation_id, &reply.turn_id);
        let turn = self.turns.get_mut(&key).ok_or(Error::Unauthorized)?;
        let mentions = super::mentions::joined(turn, reply.mentions.as_ref())?;
        if turn.is_terminal()
            || turn.conversation != reply.conversation_id
            || reply.idempotency_key.len() > 256
            || reply.reply_to.as_ref().is_some_and(|target| target != &turn.message)
        {
            return Err(Error::EngineRejected);
        }
        let text = wire::inert_text(&reply.text);
        if turn
            .text
            .len()
            .checked_add(text.len())
            .is_none_or(|size| size > crate::config::MAX_TEXT_BYTES)
        {
            return Err(Error::Limit);
        }
        turn.text.push_str(&text);
        turn.mentions = mentions;
        turn.phase = TurnPhase::Running;
        let turn_message = turn.message.clone();
        if reply.final_ {
            turn.saw_final = true;
            let text = std::mem::take(&mut turn.text);
            let mentions = std::mem::take(&mut turn.mentions);
            if !text.is_empty() {
                turn.output_reply(text, mentions)?;
            }
        }
        if !text.is_empty() || reply.final_ {
            if self.speech_deltas.len() >= 1024 {
                self.speech_deltas.pop_front();
            }
            self.speech_deltas.push_back(crate::SpeechDelta {
                conversation_id: reply.conversation_id.clone(),
                turn_id: reply.turn_id.clone(),
                message_id: turn_message,
                text_delta: text,
                is_final: reply.final_,
            });
        }
        self.remember(params)
    }

    fn observe(&mut self, params: &Value) -> Result<()> {
        let conversation = wire::field(params, "conversation_id")?;
        let id = wire::field(params, "turn_id")?;
        let key = Self::key(conversation, id);
        self.pre_recovery_turns.remove(&key);
        let Some(current) = self.turns.get_mut(&key) else { return Ok(()) };
        if !current.is_terminal() {
            current.phase = TurnPhase::Running;
        }
        let ordinal = current.ordinal;
        let unsolicited = current.unsolicited();
        let mut closed = Vec::new();
        for older in self.turns.values_mut() {
            if self.recovery_armed
                // Only user inputs share PRX's serial conversation queue.
                && !unsolicited
                && !older.unsolicited()
                && older.conversation == conversation
                && older.ordinal < ordinal
                && older.accepted
                && older.phase == TurnPhase::Running
                && !older.saw_final
            {
                older.finish("prx_restarted")?;
                self.approvals.terminal(&older.conversation, &older.id, "prx_restarted")?;
                closed.push(serde_json::json!({"conversation_id":older.conversation,"turn_id":older.id,"state":"failed","error":{"code":"prx_restarted"}}));
            }
        }
        for params in closed {
            self.close_tools(&params)?;
            self.note_activity("turn.status", &params)?;
        }
        Ok(())
    }

    fn note_activity(&mut self, method: &str, params: &Value) -> Result<()> {
        if method == "reply.task_update" && !self.fresh_task(params) {
            return Ok(());
        }
        let idx = self.next_progress;
        self.next_progress = self.next_progress.saturating_add(1);
        if let Some(mut body) = progress::observe(method, params, idx) {
            self.decorate_activity(params, &mut body)?;
            self.track_tool(params, &body)?;
            // The engine byte quota bounds the queue without losing tool closures.
            self.progress.push_back(body);
        }
        if let Some(card) = surface::stage(method, params) {
            let id =
                Self::key(wire::field(params, "conversation_id")?, wire::field(params, "turn_id")?);
            self.turns.get_mut(&id).ok_or(Error::State)?.output_card(card)?;
        }
        Ok(())
    }
    fn fresh_task(&mut self, params: &Value) -> bool {
        let version = params.get("version").and_then(Value::as_u64).unwrap_or(0);
        let task = params.get("task_id").and_then(Value::as_str).unwrap_or("");
        let turn = params.get("turn_id").and_then(Value::as_str).unwrap_or("");
        let conversation = params.get("conversation_id").and_then(Value::as_str).unwrap_or("");
        let key = Self::key(&Self::key(conversation, turn), task);
        if self.task_version.get(&key).is_some_and(|seen| *seen >= version) {
            return false;
        }
        self.task_version.insert(key.clone(), version);
        if self.task_version.len() > 256 {
            let discard = self.task_version.keys().find(|item| item.as_str() != key).cloned();
            if let Some(discard) = discard {
                self.task_version.remove(&discard);
            }
        }
        true
    }
    fn running_key(&self, conversation: &str, turn_id: Option<&str>) -> Option<String> {
        self.turns
            .iter()
            .find(|(_, turn)| {
                turn.conversation == conversation
                    && turn.phase == TurnPhase::Running
                    && turn_id.is_none_or(|want| want == turn.id.as_str())
            })
            .map(|(id, _)| id.clone())
    }
    fn enqueue_outbound(&mut self, method: &str, key: String, params: Value) -> Result<()> {
        if self.outbound.iter().any(|item| item.key == key) {
            return Ok(());
        }
        if self.outbound.len() >= 32 {
            return Err(Error::Limit);
        }
        self.outbound.push_back(Outbound { key, method: method.into(), params, sent: false });
        Ok(())
    }

    fn receive(&mut self, method: &str, params: &Value) -> Result<()> {
        if (method.starts_with("reply.") || matches!(method, "tool.event" | "attachment.refused"))
            && self.closed(params)?
        {
            return Ok(());
        }
        if method == "turn.status"
            && params.get("state").and_then(Value::as_str) == Some("provider_waiting")
        {
            wire::provider_wait(params)?;
        }
        if method == "attachment.refused" {
            wire::attachment_refusal(params)?;
        }
        if method == "approval.resolved" {
            self.approvals.resolve(params)?;
            return self.observe(params);
        }
        if method == "turn.status"
            && matches!(params.get("state").and_then(Value::as_str), Some("done" | "failed"))
        {
            let conversation = wire::field(params, "conversation_id")?;
            let turn = wire::field(params, "turn_id")?;
            self.pre_recovery_turns.remove(&Self::key(conversation, turn));
            let code = if params.get("state").and_then(Value::as_str) == Some("failed") {
                params
                    .pointer("/error/code")
                    .and_then(Value::as_str)
                    .ok_or(Error::EngineRejected)?
            } else {
                "done"
            };
            self.close_tools(params)?;
            let known = self.approvals.terminal(conversation, turn, code)?;
            if known && !self.turns.contains_key(&Self::key(conversation, turn)) {
                return Ok(());
            }
        }
        if method == "reply.text" {
            self.reply(params)?;
            return self.observe(params);
        }
        let Some(turn) = self.scope(params)? else { return Ok(()) };
        let id =
            Self::key(wire::field(params, "conversation_id")?, wire::field(params, "turn_id")?);
        if !turn.is_terminal() {
            if method == "reply.typing" {
                self.note_activity(method, params)?;
            } else if method.starts_with("reply.") {
                if !self.duplicate(params)? {
                    self.remember(params)?;
                    self.note_activity(method, params)?;
                }
            } else if method == "approval.request" {
                let turn = self.turns.get(&id).ok_or(Error::State)?;
                let message = turn.message.clone();
                let boundary = turn.next_output;
                self.approvals.receive(
                    &self.account,
                    &message,
                    boundary,
                    super::approval::Request::parse(params)?,
                )?;
            } else if method == "turn.status" {
                self.apply_status(params)?;
            } else {
                self.note_activity(method, params)?;
            }
        }
        self.observe(params)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextSegment {
    conversation_id: String,
    turn_id: String,
    text: String,
    #[serde(rename = "final")]
    final_: bool,
    reply_to: Option<String>,
    idempotency_key: String,
    mentions: Option<Value>,
}

pub(super) struct Journal {
    pub state: Mutex<State>,
    pub store: Arc<CheckpointStore>,
    fault: Mutex<Option<i64>>,
    pub files: attach::Queue,
    pub(super) rfd_socket: Option<std::path::PathBuf>,
    custodian: Mutex<Option<crate::CustodianApprovalScope>>,
}
impl Journal {
    pub(super) fn new(state: State, store: Arc<CheckpointStore>) -> Result<Self> {
        store.save_engine(state.value()?)?;
        let objects = attach::Objects::new(store.directory(), &state.account)?;
        {
            let retained =
                state.files.values().flat_map(attach::TurnFiles::retained_objects).collect();
            objects.sweep(&retained)?;
        }
        let files = attach::Queue::new(objects);
        Ok(Self {
            state: Mutex::new(state),
            store,
            fault: Mutex::new(None),
            files,
            rfd_socket: None,
            custodian: Mutex::new(None),
        })
    }
    pub(super) fn set_custodian(&self, scope: crate::CustodianApprovalScope) -> Result<()> {
        *self.custodian.lock().map_err(|_| Error::Storage)? = Some(scope);
        Ok(())
    }
    pub(super) fn custodian(&self) -> Result<Option<crate::CustodianApprovalScope>> {
        Ok(self.custodian.lock().map_err(|_| Error::Storage)?.clone())
    }
    pub(super) fn fail(&self, code: i64) {
        if let Ok(mut fault) = self.fault.lock() {
            *fault = Some(code);
        }
    }
    pub(super) fn healthy(&self) -> Result<()> {
        if let Some(code) = *self.fault.lock().map_err(|_| Error::Storage)? {
            return Err(if code == 0 { Error::Storage } else { Error::BridgeRefused { code } });
        }
        Ok(())
    }
    pub(super) fn snapshot(&self) -> Result<State> {
        self.healthy()?;
        Ok(self.state.lock().map_err(|_| Error::Storage)?.clone())
    }
    pub(super) fn update<T>(&self, change: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        let mut state = self.state.lock().map_err(|_| Error::Storage)?;
        let mut next = state.clone();
        next.prune();
        let result = change(&mut next)?;
        self.store.save_engine(next.value()?).inspect_err(|_| self.fail(0))?;
        *state = next;
        Ok(result)
    }
    pub(super) fn handoff(
        &self,
        conversation: &str,
        message: &str,
        checkpoint: &Checkpoint,
    ) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Error::Storage)?;
        let mut next = state.clone();
        next.complete(conversation, message);
        self.store.save_combined(checkpoint, next.value()?)?;
        *state = next;
        Ok(())
    }
    pub(super) fn complete(&self, conversation: &str, message: &str) -> Result<()> {
        self.update(|state| {
            state.complete(conversation, message);
            Ok(())
        })
    }
    pub(super) fn receive(&self, method: &str, params: &Value) -> Result<()> {
        self.update(|state| state.receive(method, params))
    }
    pub(super) fn receive_request(
        &self,
        id: &wire::Id,
        method: &str,
        params: &Value,
    ) -> Result<()> {
        if method != "turn.status"
            || !matches!(params.get("state").and_then(Value::as_str), Some("done" | "failed"))
        {
            return self.receive(method, params);
        }
        let key = serde_json::to_string(id).map_err(|_| Error::State)?;
        let hash = wire::digest(params)?;
        let turn =
            State::key(wire::field(params, "conversation_id")?, wire::field(params, "turn_id")?);
        self.update(|state| {
            if let Some(old) = state.terminal_requests.iter().find(|old| old.key == key) {
                return if old.hash == hash && old.turn == turn {
                    Ok(())
                } else {
                    Err(Error::EngineRejected)
                };
            }
            state.receive(method, params)?;
            state.terminal_requests.push_back(Receipt { key, hash, turn });
            Ok(())
        })
    }
    pub(super) fn disconnected(&self) -> Result<()> {
        self.update(|state| state.approvals.disconnect(&mut state.turns))
    }
    pub(super) fn release_approval_outcomes(&self) -> Result<()> {
        let waiting =
            self.state.lock().map_err(|_| Error::Storage)?.approvals.has_unacked_outcomes();
        if !waiting {
            return Ok(());
        }
        self.update(|state| {
            state.approvals.release_outcomes();
            Ok(())
        })
    }
    pub(super) fn begin_recovery(&self) -> Result<()> {
        const MIN_REAL_EPOCH_MS: u64 = 1_000_000_000_000;
        let now_ms = crate::bus::now_ms();
        self.update(|state| {
            state.recovery_armed = true;
            for item in &mut state.outbound {
                item.sent = false;
            }
            let stale_unaccepted: Vec<String> = state
                .turns
                .iter()
                .filter(|(_, turn)| {
                    !turn.accepted
                        && !turn.is_terminal()
                        && !turn.context_input()
                        && turn.request.get("timestamp_ms").and_then(Value::as_u64).is_some_and(
                            |ts| {
                                ts >= MIN_REAL_EPOCH_MS
                                    && now_ms.saturating_sub(ts)
                                        > crate::runner::STALE_CATCHUP_TURN_MS
                            },
                        )
                })
                .map(|(key, _)| key.clone())
                .collect();
            for key in stale_unaccepted {
                if let Some(files) = state.files.get_mut(&key) {
                    files.abort();
                }
                state.cancel_one(&key)?;
            }
            state.pre_recovery_turns = state
                .turns
                .iter()
                .filter(|(_, turn)| turn.accepted && !turn.is_terminal())
                .map(|(key, _)| key.clone())
                .collect();
            // Stored observations from a dead session need no replay to reach the card.
            state.approvals.release_outcomes();
            Ok(())
        })
    }

    pub(super) fn has_pre_recovery_turns(&self) -> Result<bool> {
        Ok(!self.state.lock().map_err(|_| Error::Storage)?.pre_recovery_turns.is_empty())
    }

    pub(super) fn retire_silent_recovery_orphans(&self) -> Result<usize> {
        if !self.has_pre_recovery_turns()? {
            return Ok(0);
        }
        self.update(|state| {
            let keys: Vec<String> = state.pre_recovery_turns.iter().cloned().collect();
            let mut retired = 0usize;
            let mut closed = Vec::new();
            for key in keys {
                let Some(turn) = state.turns.get(&key) else {
                    state.pre_recovery_turns.remove(&key);
                    continue;
                };
                if turn.is_terminal() {
                    state.pre_recovery_turns.remove(&key);
                    continue;
                }
                if state.approvals.has_open_turn_approval(&turn.conversation, &turn.id) {
                    continue;
                }
                let conversation = turn.conversation.clone();
                let turn_id = turn.id.clone();
                if let Some(turn) = state.turns.get_mut(&key) {
                    turn.finish("prx_restarted")?;
                }
                state.approvals.terminal(&conversation, &turn_id, "prx_restarted")?;
                closed.push((key.clone(), conversation, turn_id));
                state.pre_recovery_turns.remove(&key);
                retired = retired.saturating_add(1);
            }
            for (turn_key, conversation, turn_id) in closed {
                let params = serde_json::json!({
                    "conversation_id": conversation,
                    "turn_id": turn_id,
                    "state": "failed",
                    "error": {"code": "prx_restarted"},
                });
                state.close_tools(&params)?;
                state.note_activity("turn.status", &params)?;
                if state.outbound.len() < 32 {
                    let cancel_key = format!(
                        "rf:stale:{}",
                        ramflux_protocol::hash_base64url(
                            "ramflux.agent.bridge.stale-recovery.v1",
                            turn_key.as_bytes()
                        )
                    );
                    let cancel_params = serde_json::json!({
                        "conversation_id": params["conversation_id"],
                        "turn_id": params["turn_id"],
                        "reason": "stale_recovery",
                        "idempotency_key": cancel_key,
                    });
                    let _ = state.enqueue_outbound("turn.cancel", cancel_key, cancel_params);
                }
            }
            Ok(retired)
        })
    }
    // JSON-RPC errors consume PRX's replay entry too. Persist a typed refusal then ACK {}.
    pub(super) fn refuse_reply(&self, params: &Value) -> Result<()> {
        self.update(|state| {
            if let (Ok(conversation), Ok(id)) =
                (wire::field(params, "conversation_id"), wire::field(params, "turn_id"))
                && let Some(turn) = state.turns.get_mut(&State::key(conversation, id))
                && turn.conversation == conversation
            {
                turn.finish("invalid_reply")?;
            }
            Ok(())
        })
    }
    pub(super) fn conversations(&self) -> Result<Vec<String>> {
        Ok(self
            .snapshot()?
            .turns
            .values()
            .map(|turn| turn.conversation.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect())
    }
    pub(super) fn reply_index(&self, conversation: &str, message: &str) -> Result<usize> {
        Ok(self
            .snapshot()?
            .turns
            .values()
            .find(|turn| turn.conversation == conversation && turn.message == message)
            .and_then(|turn| turn.outputs.front())
            .map_or(0, |reply| reply.index))
    }
    pub(super) fn reply_mentions(&self, conversation: &str, message: &str) -> Result<Vec<String>> {
        Ok(self
            .snapshot()?
            .turns
            .values()
            .find(|turn| turn.conversation == conversation && turn.message == message)
            .and_then(|turn| turn.outputs.front())
            .map_or_else(Vec::new, |reply| reply.mentions.clone()))
    }
    pub(super) fn enqueue_lifecycle(
        &self,
        method: &str,
        params: Value,
        key: String,
        deletes: bool,
        control_kind: &str,
    ) -> Result<()> {
        self.update(|state| {
            if let Some(old) = state.lifecycle.iter().find(|row| row.key == key) {
                return if old.method == method && old.params == params {
                    Ok(())
                } else {
                    Err(Error::EngineRejected)
                };
            }
            while state.lifecycle.len() >= 256 {
                let Some(index) = state.lifecycle.iter().position(|row| row.accepted) else {
                    return Err(Error::Limit);
                };
                state.lifecycle.remove(index);
            }
            state.next_lifecycle = state.next_lifecycle.checked_add(1).ok_or(Error::Limit)?;
            state.lifecycle.push_back(Lifecycle {
                key,
                method: method.into(),
                params,
                ordinal: state.next_lifecycle,
                accepted: false,
                refused_code: None,
                deletes,
                control_kind: control_kind.into(),
            });
            Ok(())
        })
    }
    pub(super) fn accept_lifecycle(&self, key: &str) -> Result<()> {
        self.update(|state| {
            let row = state.lifecycle.iter_mut().find(|row| row.key == key).ok_or(Error::State)?;
            if row.refused_code.is_some() {
                return Err(Error::State);
            }
            row.accepted = true;
            Ok(())
        })
    }
    pub(super) fn refuse_lifecycle(&self, key: &str, code: i64) -> Result<bool> {
        self.update(|state| {
            if !matches!(code, -32601 | -32602) {
                return Err(Error::State);
            }
            let row = state.lifecycle.iter_mut().find(|row| row.key == key).ok_or(Error::State)?;
            if row.accepted {
                return Err(Error::State);
            }
            if row.refused_code.is_some() {
                return Ok(false);
            }
            row.refused_code = Some(code);
            Ok(true)
        })
    }
    pub(super) fn lifecycle_accepted(&self, key: &str) -> Result<bool> {
        Ok(self.snapshot()?.lifecycle.iter().any(|row| row.key == key && row.accepted))
    }
    pub(super) fn needs_agent_online(&self) -> Result<bool> {
        let state = self.snapshot()?;
        let offline = state
            .lifecycle
            .iter()
            .filter(|row| row.control_kind == "agent_offline")
            .map(|row| row.ordinal)
            .max();
        let online = state
            .lifecycle
            .iter()
            .filter(|row| row.control_kind == "agent_online")
            .map(|row| row.ordinal)
            .max();
        Ok(offline.is_some_and(|off| online.is_none_or(|on| on < off)))
    }

    pub(super) fn pending_progress(&self) -> Result<Vec<Value>> {
        Ok(self.snapshot()?.progress.into_iter().collect())
    }
    pub(super) fn acknowledge_progress(&self, note: &Value) -> Result<()> {
        self.update(|state| {
            if state.progress.front() != Some(note) {
                return Err(Error::State);
            }
            state.progress.pop_front();
            Ok(())
        })
    }
    pub(super) fn queue_cancel(&self, conversation: &str, turn_id: Option<&str>) -> Result<bool> {
        self.update(|state| {
            let Some(turn_key) = state.running_key(conversation, turn_id) else { return Ok(false) };
            let key = format!(
                "rf:stop:{}",
                ramflux_protocol::hash_base64url(
                    "ramflux.agent.bridge.stop.v1",
                    turn_key.as_bytes()
                )
            );
            let id = state.turns.get(&turn_key).ok_or(Error::State)?.id.clone();
            let params = serde_json::json!({
                "conversation_id": conversation,
                "turn_id": id,
                "reason": "user_stop",
                "idempotency_key": key,
            });
            state.enqueue_outbound("turn.cancel", key, params)?;
            Ok(true)
        })
    }
    pub(super) fn queue_surface_action(&self, params: Value) -> Result<()> {
        let key = wire::field(&params, "idempotency_key")?.to_owned();
        self.update(|state| state.enqueue_outbound("inbound.surface_action", key, params))
    }
    pub(super) fn running_turn(&self, conversation: &str) -> Result<Option<String>> {
        let state = self.snapshot()?;
        Ok(state
            .running_key(conversation, None)
            .and_then(|key| state.turns.get(&key).map(|turn| turn.id.clone())))
    }
    pub(super) fn next_outbound(&self) -> Result<Option<(String, String, Value)>> {
        self.update(|state| {
            let Some(item) = state.outbound.iter_mut().find(|item| !item.sent) else {
                return Ok(None);
            };
            item.sent = true;
            Ok(Some((item.key.clone(), item.method.clone(), item.params.clone())))
        })
    }
    pub(super) fn settle_outbound(&self, key: &str, stopped: Option<bool>) -> Result<()> {
        self.update(|state| {
            let notice = state.outbound.iter().find(|item| item.key == key).and_then(|item| {
                if item.method != "turn.cancel" || stopped != Some(false) {
                    return None;
                }
                let conversation = item.params.get("conversation_id")?.as_str()?.to_owned();
                let turn_id = item.params.get("turn_id").and_then(Value::as_str).map(str::to_owned);
                Some(serde_json::json!({
                    "conversation_id": conversation,
                    "turn_id": turn_id,
                    "stopped": false,
                    "reason": "no_running_turn",
                }))
            });
            state.outbound.retain(|item| item.key != key);
            if let Some(notice) = notice {
                if state.stop_notices.len() >= 32 {
                    state.stop_notices.pop_front();
                }
                state.stop_notices.push_back(notice);
            }
            Ok(())
        })
    }
    pub(super) fn take_stop_notices(&self) -> Result<Vec<Value>> {
        self.update(|state| Ok(state.stop_notices.drain(..).collect()))
    }
    pub(super) fn take_speech_deltas(&self) -> Result<Vec<crate::SpeechDelta>> {
        let mut guard = self.state.lock().map_err(|_| Error::Storage)?;
        Ok(guard.speech_deltas.drain(..).collect())
    }
    pub(super) fn record_reaction(
        &self,
        turn_key: Option<&str>,
        receipt: Option<ReactionReceipt>,
    ) -> Result<()> {
        self.update(|state| {
            if let Some(turn_key) = turn_key {
                state.pre_recovery_turns.remove(turn_key);
                if let Some(turn) = state.turns.get_mut(turn_key)
                    && !turn.is_terminal()
                {
                    turn.phase = TurnPhase::Running;
                }
            }
            if let Some(receipt) = receipt {
                state.in_flight_reactions.remove(&receipt.key);
                if !state.reaction_receipts.iter().any(|old| old.key == receipt.key) {
                    while state.reaction_receipts.len() >= 256 {
                        state.reaction_receipts.pop_front();
                    }
                    state.reaction_receipts.push_back(receipt);
                }
            }
            Ok(())
        })
    }
    pub(super) fn release_reaction_in_flight(&self, key: Option<&str>) {
        let Some(key) = key else {
            return;
        };
        let _ = self.update(|state| {
            state.in_flight_reactions.remove(key);
            Ok(())
        });
    }
}
