// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Engine integration; socket acknowledgements and RFD output have independent lifecycles.
#[path = "attach.rs"]
pub(super) mod attach;
use super::surface;
use super::{
    conn, map_in,
    objects::Objects,
    outbox::{Journal, State, Turn, TurnPhase},
    wire,
};
use crate::{
    BridgeConfig, Checkpoint, CheckpointStore, ConversationInput, EngineEvent, EngineInput,
    EngineProvider, Error, Intent, Result,
};
use ramflux_protocol::SurfaceAction;
use serde_json::{Value, json};
use std::{collections::VecDeque, sync::Arc};

pub struct BridgeEngine {
    config: BridgeConfig,
    account: String,
    handed: Option<(String, String)>,
    restored: State,
    journal: Option<Arc<Journal>>,
    objects: Option<Arc<Objects>>,
    sender: Option<Value>,
    facts: Option<InboundFacts>,
    context_attachments: Vec<Value>,
    custodian: Option<crate::CustodianApprovalScope>,
    task: Option<tokio::task::JoinHandle<()>>,
}
struct InboundFacts {
    chat: Value,
    reply_to: Option<String>,
    group_sequence: Option<u64>,
    group_post: Option<String>,
}
impl BridgeEngine {
    /// Conversion service for the authenticated attachment dispatch adapter.
    /// # Errors
    /// Returns a startup error until the account checkpoint is attached.
    pub fn attachment_service(&self) -> Result<attach::Service> {
        Ok(attach::Service::new(&self.account, &self.journal()?.files.objects))
    }

    /// # Errors
    /// Rejects an invalid account identifier, non-absolute or unrepresentable socket path.
    pub fn new(config: &BridgeConfig, account: &str) -> Result<Self> {
        if !config.socket.is_absolute()
            || account.is_empty()
            || account.len() > 256
            || wire::inert_text(account) != account
        {
            return Err(Error::Config);
        }
        crate::config::validate_bridge_socket(&config.socket)?;
        Ok(Self {
            config: config.clone(),
            account: account.into(),
            handed: None,
            restored: State::new(account),
            journal: None,
            objects: None,
            sender: None,
            facts: None,
            context_attachments: Vec::new(),
            custodian: None,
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
    pub(super) fn identity(input: &ConversationInput<'_>) -> Result<String> {
        let message = input.message_id;
        if !message.is_empty()
            && message.len() <= 126
            && message.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        {
            return Ok(format!("m.{message}"));
        }
        Ok(format!("m.{}", super::hash::sha256_hex(message.as_bytes())?))
    }
    /// The current account's private P-6 directory.
    /// # Errors
    /// Requires an attached checkpoint and an unchanged, private directory.
    pub fn bridge_object_dir(&self) -> Result<&std::path::Path> {
        let objects = self.objects.as_ref().ok_or(Error::State)?;
        objects.validate()?;
        Ok(objects.path())
    }
    /// Copy a P-6 object in bounded chunks into the attachment pipeline's staging destination.
    /// The caller must discard staging on any error and commit it only after this succeeds.
    /// # Errors
    /// Rejects path segments, symlinks, non-files, foreign ownership and size or digest mismatches.
    pub fn copy_bridge_object(
        &self,
        object_name: &str,
        size: u64,
        sha256: &str,
        writer: &mut impl std::io::Write,
    ) -> Result<()> {
        self.objects.as_ref().ok_or(Error::State)?.copy_verified(object_name, size, sha256, writer)
    }
    fn stage_input(
        &mut self,
        input: &EngineInput<'_>,
        now_ms: u64,
        files: Option<attach::TurnFiles>,
        refusal_note: Option<&str>,
    ) -> Result<Vec<EngineEvent>> {
        let context_attachments = std::mem::take(&mut self.context_attachments);
        if self.task.is_none() {
            return Err(Error::Config);
        }
        if input.conversation.text.len() > crate::config::MAX_TEXT_BYTES {
            return Err(Error::EngineRejected);
        }
        let facts = self.facts.take();
        if facts.is_none() && input.chat_kind == "group" {
            return Err(Error::EngineRejected);
        }
        let source = self.sender.take().ok_or(Error::Unauthorized)?;
        let timestamp = source.get("timestamp_ms").and_then(Value::as_u64).unwrap_or(now_ms);
        let mut sender = map_in::sender_body(&source)?;
        let fields = sender.as_object_mut().ok_or(Error::State)?;
        fields.insert("display_name".into(), json!(input.sender_display_name));
        let id = Self::identity(&input.conversation)?;
        let conversation = input.conversation.conversation_id;
        let message = input.conversation.message_id;
        let idempotency = format!("rf:{}", id.strip_prefix("m.").ok_or(Error::State)?);
        let InboundFacts { chat, reply_to, group_post, .. } = facts.unwrap_or_else(|| InboundFacts {
            chat: json!({"conversation_id":conversation,"kind":"dm","member_count":2,"mentioned":input.mentioned}),
            reply_to: None, group_sequence: None, group_post: None,
        });
        let mut request = json!({
            "conversation_id":conversation,"message_id":message,"sender":sender,
            "chat":chat,"text":input.conversation.text,"timestamp_ms":timestamp,"turn_id":id,
            "idempotency_key":idempotency,
        });
        if let Some(reply_to) = reply_to {
            request["reply_to"] = json!(reply_to);
        }
        if let Some(note) = refusal_note {
            request["text"] = json!(format!("{}\n\n{note}", input.conversation.text));
        }
        if let Some(files) = &files {
            request["attachments"] = json!(files.wire());
        } else if input.chat_kind == "group" && !input.mentioned && !context_attachments.is_empty()
        {
            request["attachments"] = json!(context_attachments);
        }
        let request = wire::neutralize(request);
        let key = State::key(conversation, &id);
        self.journal()?.healthy()?;
        self.journal()?.update(|state| {
            if let Some(old) = state.turns.get(&key) {
                return if old.conversation == conversation && old.message == message {
                    Ok(())
                } else {
                    Err(Error::EngineRejected)
                };
            }
            if let Some(old) = state.retired.get(&key) {
                return if old.conversation == conversation {
                    Ok(())
                } else {
                    Err(Error::EngineRejected)
                };
            }
            state.next_input = state.next_input.checked_add(1).ok_or(Error::Storage)?;
            if input.chat_kind == "group" && !input.mentioned {
                state.bound_context(request.to_string().len())?;
            }
            if let Some(files) = files {
                state.files.insert(key.clone(), files);
            }
            state.turns.insert(
                key,
                Turn {
                    id,
                    ordinal: state.next_input,
                    conversation: conversation.into(),
                    message: message.into(),
                    group_post,
                    request,
                    accepted: false,
                    forwarded: false,
                    text: String::new(),
                    outputs: VecDeque::new(),
                    next_output: 0,
                    phase: TurnPhase::Queued,
                    saw_final: false,
                    mentions: Vec::new(),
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
    fn unsolicited(&self, conversation: &str, message: &str) -> Result<bool> {
        Ok(self.journal()?.snapshot()?.turns.values().any(|turn| {
            turn.conversation == conversation && turn.message == message && turn.unsolicited()
        }))
    }
    fn attach_checkpoint(
        &mut self,
        store: Arc<CheckpointStore>,
        socket: &std::path::Path,
    ) -> Result<()> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::State)?;
        super::objects::validate_location(
            store.state_path(),
            &self.account,
            &self.config.workspace_dir,
        )?;
        let objects = Arc::new(Objects::create(store.state_path(), &self.account)?);
        let mut journal = Journal::new(self.restored.clone(), store)?;
        journal.rfd_socket = Some(socket.to_path_buf());
        if let Some(custodian) = &self.custodian {
            journal.set_custodian(custodian.clone())?;
        }
        let journal = Arc::new(journal);
        self.objects = Some(objects);
        self.journal = Some(journal);
        Ok(())
    }
    fn is_bridge(&self) -> bool {
        true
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
            Arc::clone(self.objects.as_ref().ok_or(Error::State)?),
        )));
        Ok(())
    }
    fn configure_custodian_scope(&mut self, scope: crate::CustodianApprovalScope) -> Result<()> {
        if scope.owner_principal_id.is_empty()
            || scope.owner_anchor.is_empty()
            || scope.dm_conversation_id.is_empty()
        {
            return Err(Error::Config);
        }
        if let Some(journal) = &self.journal {
            journal.set_custodian(scope.clone())?;
        }
        self.custodian = Some(scope);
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
        let result = self
            .journal()
            .and_then(|journal| journal.choose_task(scope, approved, task, grants, now_ms));
        std::future::ready(result)
    }
    fn decide<'a>(
        &'a mut self,
        conversation: &'a str,
        message: &'a str,
        decision: &'a str,
        approved: bool,
        now_ms: u64,
    ) -> impl std::future::Future<Output = Result<()>> + 'a {
        let result = if approved {
            Err(Error::Unauthorized)
        } else {
            self.journal().and_then(|journal| {
                journal.cancel_approval((conversation, message, decision), now_ms)
            })
        };
        std::future::ready(result)
    }
    fn dm_text_only(&self) -> bool {
        true
    }
    fn bridge_lifecycle(&self) -> bool {
        true
    }
    fn set_inbound_facts(
        &mut self,
        chat: Value,
        reply_to: Option<String>,
        group_sequence: Option<u64>,
        group_post: Option<String>,
    ) -> Result<()> {
        if !matches!(chat.get("kind").and_then(Value::as_str), Some("dm" | "group")) {
            return Err(Error::EngineRejected);
        }
        self.facts = Some(InboundFacts { chat, reply_to, group_sequence, group_post });
        self.context_attachments.clear();
        Ok(())
    }
    fn set_context_attachments(&mut self, files: &[Value]) -> Result<()> {
        self.context_attachments = attach::context_metadata(files)?;
        Ok(())
    }
    fn drop_unsent_group_context(&mut self, group: &str, post: &str) -> Result<()> {
        let count = self.journal()?.update(|state| state.drop_unsent_group_context(group, post))?;
        if count > 0 {
            eprintln!("agent bridge context dropped count={count} reason=deleted_source");
        }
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
    fn action(&mut self, _input: &crate::ActionInput<'_>) -> Result<Vec<Intent>> {
        Ok(Vec::new())
    }
    fn pending_progress(&mut self) -> Result<Vec<serde_json::Value>> {
        self.journal()?.pending_progress()
    }
    fn acknowledge_progress(&mut self, note: &Value) -> Result<()> {
        self.journal()?.acknowledge_progress(note)
    }
    fn take_stop_notices(&mut self) -> Result<Vec<serde_json::Value>> {
        self.journal()?.take_stop_notices()
    }
    fn take_speech_deltas(&mut self) -> Result<Vec<crate::SpeechDelta>> {
        self.journal()?.take_speech_deltas()
    }
    fn forward_surface_action(
        &mut self,
        action: &SurfaceAction,
        principal: &str,
        device: &str,
        prx_surface_id: &str,
    ) -> Result<()> {
        if principal.is_empty() || device.is_empty() || prx_surface_id.is_empty() {
            return Err(Error::Unauthorized);
        }
        let turn = self.journal()?.running_turn(action.conversation_id())?;
        let message = format!(
            "a.{}",
            ramflux_protocol::hash_base64url(
                "ramflux.agent.bridge.action.v1",
                format!("{}:{}:{}", action.conversation_id(), prx_surface_id, action.action_id())
                    .as_bytes(),
            )
        );
        let params = surface::action_params(
            action,
            principal,
            device,
            prx_surface_id,
            turn.as_deref(),
            &message,
        );
        self.journal()?.queue_surface_action(params)
    }
    fn stop_turn<'a>(
        &'a mut self,
        conversation: &'a str,
        turn_id: Option<&'a str>,
    ) -> impl std::future::Future<Output = Result<bool>> + 'a {
        std::future::ready(
            self.journal().and_then(|journal| journal.queue_cancel(conversation, turn_id)),
        )
    }

    fn accepts_attachments(&self) -> bool {
        true
    }
    async fn submit_with_bus(
        &mut self,
        bus: &mut impl crate::AgentBus,
        identity: &Checkpoint,
        input: EngineInput<'_>,
        now_ms: u64,
    ) -> Result<Vec<EngineEvent>> {
        let id = Self::identity(&input.conversation)?;
        let key = State::key(input.conversation.conversation_id, &id);
        let state = self.journal()?.snapshot()?;
        if state.turns.contains_key(&key) || state.retired.contains_key(&key) {
            return Ok(Vec::new());
        }
        if input.chat_kind == "group" && !input.mentioned {
            // Runner already read the visible current group row. Context has no file authority.
            return self.stage_input(&input, now_ms, None, None);
        }
        let files = match attach::admit(
            bus,
            identity,
            &input,
            attach::SourceContext {
                sender: self.sender.as_ref(),
                group_sequence: self.facts.as_ref().and_then(|facts| facts.group_sequence),
            },
            &id,
            &self.journal()?.files,
        )
        .await
        {
            Ok(files) => files,
            Err(error) if attach::retryable(&error) || error.stops_host() => return Err(error),
            Err(_) if input.chat_kind == "group" => {
                let note = attach::refused_group_text(
                    bus,
                    &input,
                    attach::SourceContext {
                        sender: self.sender.as_ref(),
                        group_sequence: self.facts.as_ref().and_then(|facts| facts.group_sequence),
                    },
                )
                .await?;
                return self.stage_input(&input, now_ms, None, Some(&note));
            }
            Err(Error::Unauthorized) => return Ok(Vec::new()),
            Err(error) => {
                return Ok(vec![EngineEvent::VisibleFailure {
                    conversation_id: input.conversation.conversation_id.into(),
                    message_id: input.conversation.message_id.into(),
                    reason: attach::failure(&error).ok_or(Error::State)?,
                }]);
            }
        };
        self.stage_input(&input, now_ms, Some(files), None)
    }
    async fn poll_with_bus(
        &mut self,
        bus: &mut impl crate::AgentBus,
        now_ms: u64,
    ) -> Result<Vec<EngineEvent>> {
        attach::drive(bus, self.journal()?).await?;
        self.poll(now_ms).await
    }

    fn submit(
        &mut self,
        input: EngineInput<'_>,
        now_ms: u64,
    ) -> impl std::future::Future<Output = Result<Vec<EngineEvent>>> {
        std::future::ready(if self.task.is_none() {
            Err(Error::Config)
        } else {
            self.stage_input(&input, now_ms, None, None)
        })
    }
    fn poll(&mut self, now_ms: u64) -> impl std::future::Future<Output = Result<Vec<EngineEvent>>> {
        std::future::ready(self.journal().and_then(|journal| {
            journal.refresh_approvals(now_ms)?;
            attach::events(Ok(journal))
        }))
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
    fn reply_mentions(&self, conversation: &str, message: &str) -> Result<Vec<String>> {
        self.journal()?.reply_mentions(conversation, message)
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
            EngineEvent::ApprovalResolved { conversation_id, message_id, decision_id, .. } => {
                self.journal()?.update(|state| {
                    state.approvals.acknowledge_resolution((
                        conversation_id,
                        message_id,
                        decision_id,
                    ))
                })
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
    fn delete_message<'a>(
        &'a mut self,
        conversation_id: &'a str,
        message_id: &'a str,
        deleted_by: &'a Value,
        now_ms: u64,
    ) -> impl std::future::Future<Output = Result<()>> + 'a {
        std::future::ready((|| {
            let key = map_in::delete_key(&self.account, conversation_id, message_id)?;
            let params =
                map_in::delete_params(conversation_id, message_id, deleted_by, now_ms, &key)?;
            self.journal()?.update(|state| {
                let keys = state
                    .turns
                    .iter()
                    .filter(|(_, turn)| {
                        turn.conversation == conversation_id && turn.message == message_id
                    })
                    .map(|(key, _)| key.clone())
                    .collect::<Vec<_>>();
                for key in keys {
                    if let Some(files) = state.files.get_mut(&key) {
                        files.abort();
                    }
                    state.cancel_one(&key)?;
                }
                Ok(())
            })?;
            self.queue_lifecycle("inbound.message_deleted", params, key, true, "")
        })())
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
    fn cancel(&mut self, conversation: &str) -> impl std::future::Future<Output = Result<()>> {
        std::future::ready(self.journal().and_then(|journal| {
            journal.update(|state| {
                let keys: Vec<_> = state
                    .turns
                    .iter()
                    .filter(|(_, turn)| turn.conversation == conversation)
                    .map(|(key, _)| key.clone())
                    .collect();
                for key in keys {
                    if let Some(files) = state.files.get_mut(&key) {
                        files.abort();
                    }
                }
                state.cancel(conversation)
            })
        }))
    }
}
