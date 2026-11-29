// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Engine integration; socket acknowledgements and RFD output have independent lifecycles.
use super::{
    conn, map_in,
    outbox::{Journal, State, Turn},
    wire,
};
use crate::{
    BridgeConfig, Checkpoint, CheckpointStore, ConversationInput, EngineEvent, EngineInput,
    EngineProvider, Error, Intent, Result,
};
use serde_json::{Value, json};
use std::sync::Arc;

pub struct BridgeEngine {
    config: BridgeConfig,
    account: String,
    handed: Option<(String, String)>,
    restored: State,
    journal: Option<Arc<Journal>>,
    sender: Option<Value>,
    facts: Option<(Value, Option<String>)>,
    task: Option<tokio::task::JoinHandle<()>>,
}
impl BridgeEngine {
    /// # Errors
    /// Rejects an invalid account identifier or non-absolute socket path.
    pub fn new(config: &BridgeConfig, account: &str) -> Result<Self> {
        if !config.socket.is_absolute()
            || account.is_empty()
            || account.len() > 256
            || wire::inert_text(account) != account
        {
            return Err(Error::Config);
        }
        Ok(Self {
            config: config.clone(),
            account: account.into(),
            handed: None,
            restored: State::new(account),
            journal: None,
            sender: None,
            facts: None,
            task: None,
        })
    }
    fn queue_lifecycle(
        &self,
        method: &str,
        params: Value,
        key: String,
        deletes: bool,
        kind: &str,
    ) -> Result<()> {
        let params = wire::neutralize(params);
        self.journal()?.enqueue_lifecycle(method, params, key, deletes, kind)
    }
    async fn wait_lifecycle(&self, key: &str) -> Result<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(9);
        loop {
            if self.journal()?.lifecycle_accepted(key)? {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                eprintln!("agent bridge lifecycle was not accepted before the request budget");
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    fn journal(&self) -> Result<&Arc<Journal>> {
        self.journal.as_ref().ok_or(Error::State)
    }
    fn identity(input: &ConversationInput<'_>) -> String {
        let message = input.message_id;
        if !message.is_empty()
            && message.len() <= 126
            && message.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        {
            return format!("m.{message}");
        }
        format!(
            "m.{}",
            ramflux_protocol::hash_base64url("ramflux.agent.bridge.turn.v1", message.as_bytes())
        )
    }
    /// Stop the owned socket task and release its checkpoint reference.
    pub async fn shutdown(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}
impl Drop for BridgeEngine {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}
impl EngineProvider for BridgeEngine {
    fn attach_checkpoint(&mut self, store: Arc<CheckpointStore>) -> Result<()> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::State)?;
        let journal = Arc::new(Journal::new(self.restored.clone(), store)?);
        self.task = Some(tokio::spawn(conn::run(
            self.config.clone(),
            self.account.clone(),
            Arc::clone(&journal),
        )));
        self.journal = Some(journal);
        Ok(())
    }
    fn dm_text_only(&self) -> bool {
        true
    }
    fn bridge_lifecycle(&self) -> bool {
        true
    }
    fn set_inbound_facts(&mut self, chat: Value, reply_to: Option<String>) -> Result<()> {
        if !matches!(chat.get("kind").and_then(Value::as_str), Some("dm" | "group")) {
            return Err(Error::EngineRejected);
        }
        self.facts = Some((chat, reply_to));
        Ok(())
    }
    fn set_sender(&mut self, sender: Value) -> Result<()> {
        wire::field(&sender, "principal_id")?;
        wire::field(&sender, "device_id")?;
        if !matches!(sender.get("kind").and_then(Value::as_str), Some("human" | "headless_ai")) {
            return Err(Error::Unauthorized);
        }
        self.sender = Some(sender);
        Ok(())
    }
    fn intents(&mut self, _input: &ConversationInput<'_>) -> Result<Vec<Intent>> {
        Err(Error::State)
    }
    #[allow(clippy::unused_async_trait_impl)]
    async fn submit(&mut self, input: EngineInput<'_>, now_ms: u64) -> Result<Vec<EngineEvent>> {
        if input.conversation.text.len() > crate::config::MAX_TEXT_BYTES {
            return Err(Error::EngineRejected);
        }
        let facts = self.facts.take();
        if facts.is_none() && input.chat_kind == "group" {
            return Err(Error::EngineRejected);
        }
        let mut sender = self.sender.take().ok_or(Error::Unauthorized)?;
        let fields = sender.as_object_mut().ok_or(Error::State)?;
        let timestamp =
            fields.remove("timestamp_ms").and_then(|value| value.as_u64()).unwrap_or(now_ms);
        fields.insert("display_name".into(), json!(input.sender_display_name));
        let id = Self::identity(&input.conversation);
        let conversation = input.conversation.conversation_id;
        let message = input.conversation.message_id;
        let idempotency = format!("rf:{}", id.strip_prefix("m.").ok_or(Error::State)?);
        let (chat, reply_to) = facts.unwrap_or_else(|| {
            (
                json!({"conversation_id":conversation,"kind":"dm","member_count":2,"mentioned":input.mentioned}),
                None,
            )
        });
        let mut request = json!({
            "conversation_id":conversation,"message_id":message,"sender":sender,
            "chat":chat,
            "text":input.conversation.text,"timestamp_ms":timestamp,"turn_id":id,
            "idempotency_key":idempotency,
        });
        if let Some(reply_to) = reply_to {
            request["reply_to"] = json!(reply_to);
        }
        let request = wire::neutralize(request);
        self.journal()?.healthy()?;
        self.journal()?.update(|state| {
            if let Some(old) = state.turns.get(&id) {
                return if old.conversation == conversation && old.message == message {
                    Ok(())
                } else {
                    Err(Error::EngineRejected)
                };
            }
            if let Some(old) = state.retired.get(&id) {
                return if old.conversation == conversation {
                    Ok(())
                } else {
                    Err(Error::EngineRejected)
                };
            }
            state.next_input = state.next_input.checked_add(1).ok_or(Error::Limit)?;
            state.turns.insert(
                id,
                Turn {
                    ordinal: state.next_input,
                    conversation: conversation.into(),
                    message: message.into(),
                    request,
                    accepted: false,
                    started: false,
                    lost: false,
                    text: String::new(),
                    outputs: std::collections::VecDeque::default(),
                    next_output: 0,
                    terminal: false,
                    saw_final: false,
                },
            );
            Ok(())
        })?;
        Ok(Vec::new())
    }
    #[allow(clippy::unused_async_trait_impl)]
    async fn poll(&mut self, _now_ms: u64) -> Result<Vec<EngineEvent>> {
        Ok(self.journal()?.snapshot()?.events())
    }
    fn restore(&mut self, state: Option<&Value>) -> Result<()> {
        if self.journal.is_some() {
            return Err(Error::State);
        }
        if let Some(value) = state {
            self.restored = State::restore(value, &self.account)?;
        }
        Ok(())
    }
    fn checkpoint(&self) -> Result<Option<Value>> {
        let state = match &self.journal {
            Some(journal) => journal.snapshot()?,
            None => self.restored.clone(),
        };
        Ok(Some(state.value()?))
    }
    fn reply_index(&self, conversation: &str, message: &str) -> Result<usize> {
        self.journal()?.reply_index(conversation, message)
    }
    fn prepare_output(
        &mut self,
        conversation: &str,
        message: &str,
        state: &Checkpoint,
    ) -> Result<bool> {
        self.journal()?.handoff(conversation, message, state)?;
        self.handed = Some((conversation.into(), message.into()));
        Ok(true)
    }
    fn acknowledge(&mut self, event: &EngineEvent) -> Result<()> {
        match event {
            EngineEvent::Intents { conversation_id, message_id, .. }
            | EngineEvent::VisibleFailure { conversation_id, message_id, .. } => {
                if self.handed.as_ref().is_some_and(|(conversation, message)| {
                    conversation == conversation_id && message == message_id
                }) {
                    self.handed = None;
                    Ok(())
                } else {
                    self.journal()?.complete(conversation_id, message_id)
                }
            }
            EngineEvent::ApprovalRequired { .. } => Err(Error::State),
        }
    }
    fn active_conversations(&self) -> Vec<String> {
        self.journal.as_ref().and_then(|journal| journal.conversations().ok()).unwrap_or_default()
    }
    #[allow(clippy::unused_async_trait_impl)]
    async fn delete_message(
        &mut self,
        conversation_id: &str,
        message_id: &str,
        deleted_by: &Value,
        now_ms: u64,
    ) -> Result<()> {
        let key = map_in::delete_key(&self.account, conversation_id, message_id)?;
        let params = map_in::delete_params(conversation_id, message_id, deleted_by, now_ms, &key)?;
        self.queue_lifecycle("inbound.message_deleted", params, key, true, "")
    }
    async fn bridge_control(
        &mut self,
        conversation_id: &str,
        kind: &str,
        now_ms: u64,
        seq: u64,
    ) -> Result<()> {
        let key = map_in::control_key(&self.account, conversation_id, kind, seq)?;
        let params = map_in::control_params(conversation_id, kind, now_ms, &key)?;
        self.queue_lifecycle("inbound.control", params, key.clone(), false, kind)?;
        if kind == "agent_offline" {
            self.wait_lifecycle(&key).await?;
        }
        Ok(())
    }
    async fn bridge_online_after_unlock(&mut self, now_ms: u64) -> Result<()> {
        if self.journal()?.needs_agent_online()? {
            let account = self.account.clone();
            self.bridge_control(&account, "agent_online", now_ms, 0).await?;
        }
        Ok(())
    }
    #[allow(clippy::unused_async_trait_impl)]
    async fn cancel(&mut self, conversation: &str) -> Result<()> {
        self.journal()?.update(|state| {
            state.turns.retain(|_, turn| turn.conversation != conversation);
            Ok(())
        })
    }
}
