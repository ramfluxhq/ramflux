// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Shared checkpoint transactions: inbound receipts, ordered replies and exact output handoff.
use super::wire;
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
    pub request: Value,
    pub accepted: bool,
    pub text: String,
    pub outputs: VecDeque<ReplyOutput>,
    pub next_output: usize,
    pub phase: TurnPhase,
    pub saw_final: bool,
}
impl Turn {
    pub(super) fn is_terminal(&self) -> bool {
        self.phase == TurnPhase::Terminal
    }
    fn output(&mut self, text: String, failure: Option<EngineFailure>) -> Result<()> {
        let index = self.next_output;
        self.next_output = index.checked_add(1).ok_or(Error::Limit)?;
        self.outputs.push_back(ReplyOutput { index, text, failure });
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
        self.phase = TurnPhase::Terminal;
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
pub(super) struct Retired {
    pub conversation: String,
    at_ms: u64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    pub schema: String,
    pub account: String,
    pub turns: BTreeMap<String, Turn>,
    pub next_input: u64,
    pub approvals: super::approval::State,
    receipts: VecDeque<Receipt>,
    terminal_requests: VecDeque<Receipt>,
    pub(super) retired: BTreeMap<String, Retired>,
    // A connection-local gate; turn phase and admission facts themselves remain durable.
    #[serde(skip)]
    recovery_armed: bool,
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
            next_input: 0,
            approvals: super::approval::State::default(),
            receipts: VecDeque::new(),
            terminal_requests: VecDeque::new(),
            retired: BTreeMap::new(),
            recovery_armed: false,
        }
    }
    pub(super) fn restore(value: &Value, account: &str) -> Result<Self> {
        let mut state: Self = serde_json::from_value(value.clone()).map_err(|_| Error::State)?;
        if state.schema != SCHEMA || state.account != account {
            return Err(Error::State);
        }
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
                || turn.ordinal > state.next_input
                || turn.outputs.iter().any(|reply| {
                    reply.text.len() > crate::config::MAX_TEXT_BYTES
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
        self.receipts.retain(|receipt| {
            self.turns.contains_key(&receipt.turn) || self.retired.contains_key(&receipt.turn)
        });
        self.terminal_requests.retain(|receipt| {
            self.turns.contains_key(&receipt.turn) || self.retired.contains_key(&receipt.turn)
        });
    }
    pub(super) fn events(&self) -> Vec<EngineEvent> {
        let mut turns: Vec<_> = self.turns.values().collect();
        turns.sort_by_key(|turn| turn.ordinal);
        turns
            .into_iter()
            .filter_map(|turn| {
                if self.approvals.blocks_output(&turn.conversation, &turn.message, turn.outputs.front().map(|output| output.index)) { return None; }
                if let Some(output) = turn.outputs.front() {
                    Some(if let Some(reason) = &output.failure {
                        EngineEvent::VisibleFailure {
                            conversation_id: turn.conversation.clone(),
                            message_id: turn.message.clone(),
                            reason: reason.clone(),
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
            .collect()
    }
    fn complete(&mut self, conversation: &str, message: &str) {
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
    pub(super) fn cancel(&mut self, conversation: &str) {
        self.approvals.cancel_conversation(conversation);
        let ids: Vec<_> = self
            .turns
            .iter()
            .filter(|(_, turn)| turn.conversation == conversation)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.cancel_one(&id);
        }
    }
    pub(super) fn cancel_one(&mut self, id: &str) {
        if let Some(turn) = self.turns.remove(id) {
            if !turn.is_terminal() {
                self.approvals.cancel_turn(&turn.conversation, &turn.id);
            }
            self.retired.insert(
                id.into(),
                Retired { conversation: turn.conversation, at_ms: crate::bus::now_ms() },
            );
        }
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
    fn duplicate(&self, params: &Value) -> Result<bool> {
        let key = wire::field(params, "idempotency_key")?;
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
        turn.phase = TurnPhase::Running;
        if reply.final_ {
            turn.saw_final = true;
            let text = std::mem::take(&mut turn.text);
            if !text.is_empty() {
                turn.output(text, None)?;
            }
        }
        self.remember(params)
    }

    fn observe(&mut self, params: &Value) -> Result<()> {
        let conversation = wire::field(params, "conversation_id")?;
        let id = wire::field(params, "turn_id")?;
        let key = Self::key(conversation, id);
        let Some(current) = self.turns.get_mut(&key) else { return Ok(()) };
        if !current.is_terminal() {
            current.phase = TurnPhase::Running;
        }
        let ordinal = current.ordinal;
        for older in self.turns.values_mut() {
            if self.recovery_armed
                && older.conversation == conversation
                && older.ordinal < ordinal
                && older.accepted
                && older.phase == TurnPhase::Running
                && !older.saw_final
            {
                older.finish("prx_restarted")?;
                self.approvals.terminal(&older.conversation, &older.id, "prx_restarted")?;
            }
        }
        Ok(())
    }

    fn receive(&mut self, method: &str, params: &Value) -> Result<()> {
        if method == "approval.resolved" {
            self.approvals.resolve(params, &mut self.turns)?;
            return self.observe(params);
        }
        if method == "turn.status" && params.get("state").and_then(Value::as_str) == Some("failed") {
            let conversation = wire::field(params, "conversation_id")?;
            let turn = wire::field(params, "turn_id")?;
            let known = self.approvals.terminal(conversation, turn, params.pointer("/error/code").and_then(Value::as_str).unwrap_or("unknown"))?;
            if known && !self.turns.contains_key(&Self::key(conversation, turn)) { return Ok(()); }
        }
        if method == "reply.text" {
            self.reply(params)?;
            return self.observe(params);
        }
        let Some(turn) = self.scope(params)? else { return Ok(()) };
        let id =
            Self::key(wire::field(params, "conversation_id")?, wire::field(params, "turn_id")?);
        if !turn.is_terminal() {
            if method.starts_with("reply.") {
                if !self.duplicate(params)? {
                    self.remember(params)?;
                }
            } else if method == "approval.request" {
                let turn = self.turns.get(&id).ok_or(Error::State)?;
                let message = turn.message.clone();
                let boundary = turn.next_output;
                self.approvals.receive(&self.account, &message, boundary, super::approval::Request::parse(params)?)?;
            } else if method == "turn.status" {
                let status = params.get("state").and_then(Value::as_str).unwrap_or("unknown");
                let turn = self.turns.get_mut(&id).ok_or(Error::State)?;
                match status {
                    "started" | "thinking" | "tool_running" | "awaiting_approval" => {
                        turn.phase = TurnPhase::Running;
                    }
                    "done" => turn.finish("done")?,
                    "failed" => turn.finish(
                        params.pointer("/error/code").and_then(Value::as_str).unwrap_or("unknown"),
                    )?,
                    _ => turn.finish("unknown")?,
                }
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
}

pub(super) struct Journal {
    pub state: Mutex<State>,
    pub store: Arc<CheckpointStore>,
    fault: Mutex<Option<i64>>,
}
impl Journal {
    pub(super) fn new(state: State, store: Arc<CheckpointStore>) -> Result<Self> {
        store.save_engine(state.value()?)?;
        Ok(Self { state: Mutex::new(state), store, fault: Mutex::new(None) })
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
        let waiting = self.state.lock().map_err(|_| Error::Storage)?.approvals.has_unacked_outcomes();
        if !waiting { return Ok(()); }
        self.update(|state| { state.approvals.release_outcomes(); Ok(()) })
    }
    pub(super) fn begin_recovery(&self) -> Result<()> {
        self.update(|state| {
            state.recovery_armed = true;
            // Stored observations from a dead session need no replay to reach the card.
            state.approvals.release_outcomes();
            Ok(())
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
}
