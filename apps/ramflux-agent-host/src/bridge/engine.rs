// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Engine integration; socket acknowledgements and RFD output have independent lifecycles.
use super::{
    conn,
    outbox::{Journal, State, Turn},
    wire,
};
use crate::{
    BridgeConfig, Checkpoint, CheckpointStore, ConversationInput, EngineEvent, EngineInput,
    EngineProvider, Error, Intent, Result,
};
use serde_json::{Value, json};
use std::{collections::VecDeque, sync::Arc};

pub struct BridgeEngine {
    config: BridgeConfig,
    account: String,
    handed: Option<(String, String)>,
    restored: State,
    journal: Option<Arc<Journal>>,
    sender: Option<Value>,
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
            task: None,
        })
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
    fn submit_input(&mut self, input: &EngineInput<'_>, now_ms: u64) -> Result<Vec<EngineEvent>> {
        if self.task.is_none() {
            return Err(Error::Config);
        }
        if input.chat_kind == "group"
            || input.conversation.text.len() > crate::config::MAX_TEXT_BYTES
        {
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
        let request = wire::neutralize(json!({
            "conversation_id":conversation,"message_id":message,"sender":sender,
            "chat":{"conversation_id":conversation,"kind":"dm","member_count":2,"mentioned":input.mentioned},
            "text":input.conversation.text,"timestamp_ms":timestamp,"turn_id":id,
            "idempotency_key":idempotency,
        }));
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
                    outputs: VecDeque::new(),
                    next_output: 0,
                    terminal: false,
                    saw_final: false,
                },
            );
            Ok(())
        })?;
        Ok(Vec::new())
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
        self.journal = Some(journal);
        Ok(())
    }
    fn signed_bridge_approvals(&self) -> bool {
        true
    }
    fn configure_authorization(
        &mut self,
        record: &ramflux_protocol::message::AgentRecord,
    ) -> Result<()> {
        let policy = (|| {
            let policy = record.config.as_ref().ok_or(Error::Config)?;
            if record.lifecycle != "U" || policy.enabled != Some(true) {
                return Err(Error::Unauthorized);
            }
            match policy.autonomy.as_str() {
                "full" => Ok(crate::BridgeAuthorization::Full),
                "supervised" => Ok(crate::BridgeAuthorization::Supervised),
                _ => Err(Error::Config),
            }
        })();
        if self.task.is_some()
            && policy
                .as_ref()
                .is_ok_and(|authorization| *authorization == self.config.authorization)
        {
            return Ok(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
            self.journal()?.disconnected()?;
        }
        let authorization = policy?;
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::State)?;
        self.config.authorization = authorization;
        self.task = Some(runtime.spawn(conn::run(
            self.config.clone(),
            self.account.clone(),
            Arc::clone(self.journal()?),
        )));
        Ok(())
    }
    fn approval_result(&self, scope: (&str, &str, &str)) -> Result<Option<bool>> {
        self.journal()?.approval_result(scope)
    }
    fn decide_task<'a>(
        &'a mut self,
        scope: (&'a str, &'a str, &'a str),
        approved: bool,
        task: &'a Value,
        grants: &'a Value,
        now_ms: u64,
    ) -> impl std::future::Future<Output = Result<()>> + 'a {
        let result = self.journal().and_then(|journal| {
            // A signed denial cancels until the SDK exposes its actual signer.
            if approved {
                journal.choose_task(scope, task, grants, now_ms)
            } else {
                journal.cancel_approval(scope)
            }
        });
        std::future::ready(result)
    }
    fn decide<'a>(
        &'a mut self,
        conversation: &'a str,
        message: &'a str,
        decision: &'a str,
        approved: bool,
        _now_ms: u64,
    ) -> impl std::future::Future<Output = Result<()>> + 'a {
        let result = if approved {
            Err(Error::Unauthorized)
        } else {
            self.journal()
                .and_then(|journal| journal.cancel_approval((conversation, message, decision)))
        };
        std::future::ready(result)
    }
    fn dm_text_only(&self) -> bool {
        true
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
    fn submit<'a>(
        &'a mut self,
        input: EngineInput<'a>,
        now_ms: u64,
    ) -> impl std::future::Future<Output = Result<Vec<EngineEvent>>> + 'a {
        std::future::ready(self.submit_input(&input, now_ms))
    }
    fn poll(&mut self, now_ms: u64) -> impl std::future::Future<Output = Result<Vec<EngineEvent>>> {
        let result = self.journal().and_then(|journal| {
            journal.refresh_approvals(now_ms)?;
            let mut events = journal.snapshot()?.events();
            events.extend(journal.approval_events()?);
            Ok(events)
        });
        std::future::ready(result)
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
            EngineEvent::ApprovalRequired { decision_id, .. } => self.journal()?.update(|state| {
                state.approvals.acknowledge(decision_id);
                Ok(())
            }),
        }
    }
    fn active_conversations(&self) -> Vec<String> {
        self.journal.as_ref().and_then(|journal| journal.conversations().ok()).unwrap_or_default()
    }
    fn cancel<'a>(
        &'a mut self,
        conversation: &'a str,
    ) -> impl std::future::Future<Output = Result<()>> + 'a {
        let result = self.journal().and_then(|journal| {
            journal.update(|state| {
                state.cancel(conversation);
                Ok(())
            })
        });
        std::future::ready(result)
    }
}
