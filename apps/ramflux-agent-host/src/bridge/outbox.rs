// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Shared checkpoint transactions: inbound receipts, ordered replies and exact output handoff.
use super::{engine::attach, wire};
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
pub(super) enum Recovery {
    Unstarted,
    Started,
    Lost,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Turn {
    pub ordinal: u64,
    pub conversation: String,
    pub message: String,
    pub request: Value,
    pub accepted: bool,
    pub recovery: Recovery,
    pub text: String,
    pub outputs: VecDeque<ReplyOutput>,
    pub next_output: usize,
    pub terminal: bool,
    pub saw_final: bool,
}
impl Turn {
    pub(super) fn attachment_notice(&mut self, reason: EngineFailure) -> Result<()> {
        self.output(String::new(), Some(reason))
    }
    pub(super) fn attachment_refusal(&mut self, index: usize, reason: EngineFailure) {
        self.outputs.push_back(ReplyOutput { index, text: String::new(), failure: Some(reason) });
        self.outputs.make_contiguous().sort_by_key(|output| output.index);
    }
    pub(super) fn reject_attachment(&mut self, reason: Option<EngineFailure>) -> Result<()> {
        self.terminal = true;
        self.text.clear();
        if let Some(reason) = reason {
            self.output(String::new(), Some(reason))?;
        }
        Ok(())
    }
    fn output(&mut self, text: String, failure: Option<EngineFailure>) -> Result<()> {
        let index = self.next_output;
        self.next_output = index.checked_add(1).ok_or(Error::Limit)?;
        self.outputs.push_back(ReplyOutput {
            index,
            text,
            failure,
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
        let failure = if code == "bridge_lost" {
            EngineFailure::BridgeLost
        } else {
            EngineFailure::Rejected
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
    pub files: BTreeMap<String, attach::TurnFiles>,
    pub next_input: u64,
    receipts: VecDeque<Receipt>,
    pub(super) retired: BTreeMap<String, Retired>,
}
impl State {
    pub(super) fn new(account: &str) -> Self {
        Self {
            schema: SCHEMA.into(),
            account: account.into(),
            turns: BTreeMap::new(),
            files: BTreeMap::new(),
            next_input: 0,
            receipts: VecDeque::new(),
            retired: BTreeMap::new(),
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
            if turn.accepted && turn.recovery == Recovery::Started && !turn.terminal {
                turn.recovery = Recovery::Lost;
            }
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
        self.retired
            .retain(|_, old| now.saturating_sub(old.at_ms) < RETENTION_MS);
        self.files.retain(|id, files| {
            files.retained() || self.turns.contains_key(id) || self.retired.contains_key(id)
        });
        self.receipts.retain(|receipt| {
            self.turns.contains_key(&receipt.turn) || self.retired.contains_key(&receipt.turn)
        });
    }
    pub(super) fn events(&self) -> Vec<EngineEvent> {
        let mut turns: Vec<_> = self.turns.iter().collect();
        turns.sort_by_key(|(_, turn)| turn.ordinal);
        turns
            .into_iter()
            .filter_map(|(id, turn)| {
                let file_index = self.files.get(id).and_then(attach::TurnFiles::next_index);
                if file_index.is_some_and(|index| {
                    turn.outputs
                        .front()
                        .is_none_or(|output| output.index > index)
                }) {
                    return None;
                }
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
        self.retired.insert(
            id,
            Retired {
                conversation: conversation.into(),
                at_ms: crate::bus::now_ms(),
            },
        );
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
    pub(super) fn check_file_key(&self, id: &str, key: &str, hash: &str) -> Result<()> {
        if self.receipts.iter().any(|receipt| receipt.key == key)
            || self.files.iter().any(|(known, files)| {
                files
                    .reply_hash(key)
                    .is_some_and(|old| known != id || old != hash)
            })
        {
            return Err(Error::EngineRejected);
        }
        Ok(())
    }
    fn duplicate(&self, params: &Value) -> Result<bool> {
        let key = wire::field(params, "idempotency_key")?;
        if self
            .files
            .values()
            .any(|files| files.reply_hash(key).is_some())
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
        let turn = self
            .turns
            .get_mut(&reply.turn_id)
            .ok_or(Error::Unauthorized)?;
        if turn.terminal
            || turn.conversation != reply.conversation_id
            || reply.idempotency_key.len() > 256
            || reply
                .in_reply_to
                .as_ref()
                .is_some_and(|target| target != &turn.message)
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
        turn.recovery = Recovery::Started;
        if reply.final_ {
            turn.saw_final = true;
            let text = std::mem::take(&mut turn.text);
            if !text.is_empty() {
                turn.output(text, None)?;
            }
        }
        self.remember(params)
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
    in_reply_to: Option<String>,
    idempotency_key: String,
}

pub(super) struct Journal {
    pub state: Mutex<State>,
    pub store: Arc<CheckpointStore>,
    fault: Mutex<Option<i64>>,
    pub files: attach::Queue,
}
impl Journal {
    pub(super) fn new(state: State, store: Arc<CheckpointStore>) -> Result<Self> {
        store.save_engine(state.value()?)?;
        let files = attach::Queue::default();
        for turn in state.files.values() {
            files.set_policy(turn.policy)?;
        }
        Ok(Self {
            state: Mutex::new(state),
            store,
            fault: Mutex::new(None),
            files,
        })
    }
    pub(super) fn fail(&self, code: i64) {
        if let Ok(mut fault) = self.fault.lock() {
            *fault = Some(code);
        }
    }
    pub(super) fn healthy(&self) -> Result<()> {
        if let Some(code) = *self.fault.lock().map_err(|_| Error::Storage)? {
            return Err(if code == 0 {
                Error::Storage
            } else {
                Error::BridgeRefused { code }
            });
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
        self.store
            .save_engine(next.value()?)
            .inspect_err(|_| self.fail(0))?;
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
            let Some(turn) = state.scope(params)? else {
                return Ok(());
            };
            let id = wire::field(params, "turn_id")?.to_owned();
            if turn.terminal {
                return Ok(());
            }
            if method.starts_with("reply.") {
                if !state.duplicate(params)? {
                    state.remember(params)?;
                }
                return Ok(()); // Text is the only R1 timeline representation; surfaces are mirrors.
            }
            if method == "turn.status" {
                let status = wire::field(params, "state")?;
                let turn = state.turns.get_mut(&id).ok_or(Error::State)?;
                match status {
                    "started" | "thinking" | "tool_running" | "awaiting_approval" => {
                        turn.recovery = Recovery::Started;
                    }
                    "done" => turn.finish("done")?,
                    "failed" => {
                        if let Some(files) = state.files.get_mut(&id) {
                            files.abort();
                        }
                        turn.finish(
                            params
                                .pointer("/error/code")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown"),
                        )?;
                    }
                    _ => turn.finish("unknown")?,
                }
            }
            Ok(())
        })
    }
    // Persist the typed refusal before completing the RPC. P-4 returns an error;
    // text replies consume their replay entry with an empty success result.
    pub(super) fn refuse_reply(&self, params: &Value) -> Result<()> {
        self.update(|state| {
            if let (Ok(conversation), Ok(id)) = (
                wire::field(params, "conversation_id"),
                wire::field(params, "turn_id"),
            ) && let Some(turn) = state.turns.get_mut(id)
                && turn.conversation == conversation
            {
                if let Some(files) = state.files.get_mut(id) {
                    files.abort();
                }
                turn.finish("invalid_reply")?;
            }
            Ok(())
        })
    }
    pub(super) fn disconnected(&self) -> Result<()> {
        self.update(|state| {
            for turn in state.turns.values_mut() {
                if turn.accepted && turn.recovery == Recovery::Started && !turn.terminal {
                    turn.recovery = Recovery::Lost;
                }
            }
            Ok(())
        })
    }
    pub(super) fn replay_barrier(&self) -> Result<()> {
        self.update(|state| {
            for turn in state
                .turns
                .values_mut()
                .filter(|turn| turn.recovery == Recovery::Lost && !turn.terminal)
            {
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
