// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Shared checkpoint transactions: inbound receipts, ordered replies and exact output handoff.
use super::{progress, surface, surface::StagedCard, wire};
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
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub(super) struct Turn {
    pub ordinal: u64,
    pub conversation: String,
    pub message: String,
    pub request: Value,
    pub accepted: bool,
    pub started: bool,
    pub lost: bool,
    pub text: String,
    pub outputs: VecDeque<ReplyOutput>,
    pub next_output: usize,
    pub terminal: bool,
    pub saw_final: bool,
}
impl Turn {
    fn output(&mut self, text: String, failure: Option<EngineFailure>) -> Result<()> {
        let index = self.next_output;
        self.next_output = index.checked_add(1).ok_or(Error::Limit)?;
        self.outputs.push_back(ReplyOutput { index, text, failure, card: None });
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
        });
        Ok(())
    }
    pub(super) fn finish(&mut self, code: &str) -> Result<()> {
        if self.terminal {
            return Ok(());
        }
        self.terminal = true;
        self.text.clear();
        if matches!(code, "done" | "cancelled" | "turn_aborted")
            || code == "bridge_lost" && self.saw_final
        {
            return Ok(());
        }
        let failure =
            if code == "bridge_lost" { EngineFailure::BridgeLost } else { EngineFailure::Rejected };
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
    receipts: VecDeque<Receipt>,
    pub(super) retired: BTreeMap<String, Retired>,
    #[serde(default)]
    progress: VecDeque<Value>,
    #[serde(default)]
    outbound: VecDeque<Outbound>,
    #[serde(default)]
    next_progress: u64,
    #[serde(default)]
    task_version: BTreeMap<String, u64>,
    #[serde(default)]
    stop_notices: VecDeque<Value>,
    #[serde(default)]
    user_stops: BTreeSet<String>,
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
    pub(super) fn new(account: &str) -> Self {
        Self {
            schema: SCHEMA.into(),
            account: account.into(),
            turns: BTreeMap::new(),
            next_input: 0,
            receipts: VecDeque::new(),
            retired: BTreeMap::new(),
            progress: VecDeque::new(),
            outbound: VecDeque::new(),
            next_progress: 0,
            task_version: BTreeMap::new(),
            stop_notices: VecDeque::new(),
            user_stops: BTreeSet::new(),
        }
    }
    pub(super) fn restore(value: &Value, account: &str) -> Result<Self> {
        let mut state: Self = serde_json::from_value(value.clone()).map_err(|_| Error::State)?;
        if state.schema != SCHEMA || state.account != account {
            return Err(Error::State);
        }
        for turn in state.turns.values_mut() {
            if turn.text.len() > crate::config::MAX_TEXT_BYTES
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
            turn.lost |= turn.accepted && turn.started && !turn.terminal;
        }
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
        let now = crate::bus::now_ms();
        self.retired.retain(|_, old| now.saturating_sub(old.at_ms) < RETENTION_MS);
        self.receipts.retain(|receipt| {
            self.turns.contains_key(&receipt.turn) || self.retired.contains_key(&receipt.turn)
        });
    }
    pub(super) fn events(&self) -> Vec<EngineEvent> {
        let mut turns: Vec<_> = self.turns.values().collect();
        turns.sort_by_key(|turn| turn.ordinal);
        turns
            .into_iter()
            .filter_map(|turn| {
                if let Some(output) = turn.outputs.front() {
                    Some(if let Some(card) = &output.card {
                        EngineEvent::Intents {
                            conversation_id: turn.conversation.clone(),
                            message_id: turn.message.clone(),
                            intents: vec![card.intent()],
                        }
                    } else if let Some(reason) = &output.failure {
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
                } else if turn.terminal {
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
            if !turn.terminal || !turn.outputs.is_empty() {
                return;
            }
        }
        self.turns.remove(&id);
        self.retired
            .insert(id, Retired { conversation: conversation.into(), at_ms: crate::bus::now_ms() });
    }
    fn scope(&self, params: &Value) -> Result<Option<&Turn>> {
        let conversation = wire::field(params, "conversation_id")?;
        let id = wire::field(params, "turn_id")?;
        match self.turns.get(id) {
            Some(turn) if turn.conversation == conversation => Ok(Some(turn)),
            None if self
                .retired
                .get(id)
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
            turn: wire::field(params, "turn_id")?.into(),
        });
        Ok(())
    }
    fn reply(&mut self, params: &Value) -> Result<()> {
        let reply: Reply =
            serde_json::from_value(params.clone()).map_err(|_| Error::EngineRejected)?;
        if self.duplicate(params)? {
            return Ok(());
        }
        self.scope(params)?;
        let turn = self.turns.get_mut(&reply.turn_id).ok_or(Error::Unauthorized)?;
        if turn.terminal
            || turn.conversation != reply.conversation_id
            || reply.idempotency_key.len() > 256
            || reply.target.as_ref().is_some_and(|target| target != &turn.message)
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
        turn.started = true;
        if reply.final_ {
            turn.saw_final = true;
            let text = std::mem::take(&mut turn.text);
            if !text.is_empty() {
                turn.output(text, None)?;
            }
        }
        self.remember(params)
    }
    fn note_activity(&mut self, method: &str, params: &Value) -> Result<()> {
        if method == "reply.task_update" && !self.fresh_task(params) {
            return Ok(());
        }
        let user_stop = method == "turn.status" && self.take_user_stop(params);
        let idx = self.next_progress;
        self.next_progress = self.next_progress.saturating_add(1);
        if let Some(body) = progress::observe(method, params, idx, user_stop) {
            if self.progress.len() >= 64 {
                self.progress.pop_front();
            }
            self.progress.push_back(body);
        }
        if let Some(card) = surface::stage(method, params) {
            let id = wire::field(params, "turn_id")?.to_owned();
            self.turns.get_mut(&id).ok_or(Error::State)?.output_card(card)?;
        }
        Ok(())
    }
    fn take_user_stop(&mut self, params: &Value) -> bool {
        let Ok(id) = wire::field(params, "turn_id") else { return false };
        let code = params.pointer("/error/code").and_then(Value::as_str);
        let state = params.get("state").and_then(Value::as_str);
        state == Some("failed") && code == Some("cancelled") && self.user_stops.remove(id)
    }
    /// Later `reply.task_update` versions win. An older version is ignored.
    fn fresh_task(&mut self, params: &Value) -> bool {
        let version = params.get("version").and_then(Value::as_u64).unwrap_or(0);
        let task = params.get("task_id").and_then(Value::as_str).unwrap_or("");
        let turn = params.get("turn_id").and_then(Value::as_str).unwrap_or("");
        let key = format!("{turn}:{task}");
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
    fn running_id(&self, conversation: &str, turn_id: Option<&str>) -> Option<String> {
        self.turns
            .iter()
            .find(|(id, turn)| {
                turn.conversation == conversation
                    && turn.accepted
                    && turn.started
                    && !turn.terminal
                    && turn_id.is_none_or(|want| want == id.as_str())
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
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    conversation_id: String,
    turn_id: String,
    text: String,
    #[serde(rename = "final")]
    final_: bool,
    #[serde(rename = "reply_to")]
    target: Option<String>,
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
        self.update(|state| {
            if method == "reply.text" {
                return state.reply(params);
            }
            let id = wire::field(params, "turn_id")?.to_owned();
            let terminal = match state.scope(params)? {
                Some(turn) => turn.terminal,
                None => return Ok(()),
            };
            if terminal {
                return Ok(());
            }
            if method == "reply.typing" {
                return state.note_activity(method, params);
            }
            if method.starts_with("reply.") {
                if state.duplicate(params)? {
                    return Ok(());
                }
                state.remember(params)?;
                return state.note_activity(method, params);
            }
            state.note_activity(method, params)?;
            if method == "turn.status" {
                let status = wire::field(params, "state")?;
                let code =
                    params.pointer("/error/code").and_then(Value::as_str).unwrap_or("unknown");
                let turn = state.turns.get_mut(&id).ok_or(Error::State)?;
                match status {
                    "started" | "thinking" | "tool_running" | "awaiting_approval" => {
                        turn.started = true;
                    }
                    "done" => turn.finish("done")?,
                    "failed" => turn.finish(code)?,
                    _ => turn.finish("unknown")?,
                }
            }
            Ok(())
        })
    }
    pub(super) fn take_progress(&self) -> Result<Vec<Value>> {
        self.update(|state| Ok(state.progress.drain(..).collect()))
    }
    /// Queue `turn.cancel` for the one running turn. A queued or finished turn is left alone.
    pub(super) fn queue_cancel(&self, conversation: &str, turn_id: Option<&str>) -> Result<bool> {
        self.update(|state| {
            let Some(id) = state.running_id(conversation, turn_id) else { return Ok(false) };
            let key = format!(
                "rf:stop:{}",
                ramflux_protocol::hash_base64url("ramflux.agent.bridge.stop.v1", id.as_bytes())
            );
            let params = serde_json::json!({
                "conversation_id": conversation,
                "turn_id": id,
                "reason": "user_stop",
                "idempotency_key": key,
            });
            state.enqueue_outbound("turn.cancel", key, params)?;
            state.user_stops.insert(id);
            Ok(true)
        })
    }
    pub(super) fn queue_surface_action(&self, params: Value) -> Result<()> {
        let key = wire::field(&params, "idempotency_key")?.to_owned();
        self.update(|state| state.enqueue_outbound("inbound.surface_action", key, params))
    }
    pub(super) fn running_turn(&self, conversation: &str) -> Result<Option<String>> {
        Ok(self.snapshot()?.running_id(conversation, None))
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
    /// `stopped == Some(false)` is PRX `{ok:false}`: no running turn was cancelled.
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
    // JSON-RPC errors consume PRX's replay entry too. Persist a typed refusal then ACK {}.
    pub(super) fn refuse_reply(&self, params: &Value) -> Result<()> {
        self.update(|state| {
            if let (Ok(conversation), Ok(id)) =
                (wire::field(params, "conversation_id"), wire::field(params, "turn_id"))
                && let Some(turn) = state.turns.get_mut(id)
                && turn.conversation == conversation
            {
                turn.finish("invalid_reply")?;
            }
            Ok(())
        })
    }
    pub(super) fn disconnected(&self) -> Result<()> {
        self.update(|state| {
            for turn in state.turns.values_mut() {
                turn.lost |= turn.accepted && turn.started && !turn.terminal;
            }
            for item in &mut state.outbound {
                item.sent = false;
            }
            Ok(())
        })
    }
    pub(super) fn replay_barrier(&self) -> Result<()> {
        self.update(|state| {
            for turn in state.turns.values_mut().filter(|turn| turn.lost && !turn.terminal) {
                turn.finish("bridge_lost")?;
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
