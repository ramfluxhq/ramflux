// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain
//! Sequential bounded event application with write-ahead output and durable cursor recovery.
use crate::checkpoint::Pending;
use crate::loop_guard::{AuthorKind, Verdict};
use crate::{
    AgentBus, Checkpoint, CheckpointStore, Config, ConversationInput, EngineEvent, EngineInput,
    EngineProvider, Error, InboundDisposition, Intent, Result, participant,
};
use ramflux_sdk::{LocalBusFrame, LocalBusFrameKind};
use serde_json::json;
use std::collections::VecDeque;

const DEFERRED_EVENT_CAP: usize = 32;

pub struct AgentHost<E> {
    pub(crate) config: Config,
    /// Human account that owns this agent, when `account.status` names a different custodian.
    owner_account: Option<String>,
    pub(crate) engine: E,
    pub(crate) store: std::sync::Arc<CheckpointStore>,
    pub(crate) state: Checkpoint,
    pub(crate) held_owner: Vec<crate::runner_retry::HeldOwner>,
    /// Events that arrived while a submit retry still owns an earlier bus sequence.
    deferred_events: VecDeque<LocalBusFrame>,
    loop_guard: crate::loop_guard::LoopGuard,
    /// This account's roster anchor in MLS groups; stable for the account, read once.
    group_anchor: Option<String>,
}
struct GroupInbound<'a> {
    conversation_id: &'a str,
    message_id: &'a str,
    own_anchor: &'a str,
    now_ms: u64,
}
struct IntentDelivery<'a> {
    conversation_id: &'a str,
    message_id: &'a str,
    intents: Vec<Intent>,
    seq: u64,
}
impl<E: EngineProvider> AgentHost<E> {
    /// # Errors
    /// Rejects invalid configuration, corrupt state or exhausted persisted bounds.
    pub fn new(config: Config, mut engine: E) -> Result<Self> {
        config.validate()?;
        let store = std::sync::Arc::new(CheckpointStore::new(config.state_file.clone())?);
        let mut state = store.load()?;
        if let Some(engine) = config.engine.as_ref().and_then(crate::EngineConfig::prx) {
            let maximum =
                crate::bus::now_ms().saturating_add(engine.approval_timeout_s.saturating_mul(1000));
            for bridge in state.approvals.values_mut() {
                bridge.deadline_ms =
                    Some(bridge.deadline_ms.map_or(maximum, |deadline| deadline.min(maximum)));
            }
        }
        engine.restore(state.engine.as_ref())?;
        state.engine = engine.checkpoint()?;
        if !crate::runner_approval::valid(&state, engine.signed_bridge_approvals())
            || state.handled_actions.len() > 2048
            || state.pending.as_ref().is_some_and(|p| {
                !matches!(
                    p.method.as_str(),
                    "message.submit"
                        | "conversation.send"
                        | "group.send"
                        | "surface.send"
                        | "surface.resync"
                ) || p.remaining.len() > 95
                    || p.remaining.iter().any(|o| {
                        !matches!(o.method.as_str(), "surface.send" | "message.submit")
                            || o.body["conversation_id"] != p.conversation_id
                    })
                    || p.body[if p.method == "group.send" { "group_id" } else { "conversation_id" }]
                        != p.conversation_id
            })
        {
            return Err(Error::State);
        }
        engine.attach_checkpoint(std::sync::Arc::clone(&store), &config.socket)?;
        Ok(Self {
            config,
            owner_account: None,
            engine,
            store,
            state,
            held_owner: Vec::new(),
            deferred_events: VecDeque::new(),
            loop_guard: crate::loop_guard::LoopGuard::default(),
            group_anchor: None,
        })
    }
    pub(crate) fn save_state(&mut self) -> Result<()> {
        self.state.engine = self.engine.checkpoint()?;
        self.store.save(&self.state)
    }
    pub(crate) fn save_engine_state_if_changed(&mut self) -> Result<()> {
        let engine = self.engine.checkpoint()?;
        if self.state.engine != engine {
            self.state.engine = engine;
            self.store.save(&self.state)?;
        }
        Ok(())
    }
    pub(crate) fn commit_submission_seqs(&mut self) -> Result<()> {
        let committed = self.engine.take_committed_seqs();
        if committed.is_empty() {
            return Ok(());
        }
        for seq in committed {
            self.state.cursor = Some(self.state.cursor.map_or(seq, |cursor| cursor.max(seq)));
        }
        self.save_state()
    }
    #[must_use]
    pub const fn checkpoint(&self) -> &Checkpoint {
        &self.state
    }

    /// The human custodian, when this agent account names one.
    #[must_use]
    pub fn owner_account(&self) -> Option<&str> {
        self.owner_account.as_deref()
    }

    /// Cancels every stored PRX run by its session and run id.
    ///
    /// A locked account makes the next `start` return [`Error::IdentityLost`] before
    /// `account.locked` is applied, so the process exit calls this as well.
    ///
    /// # Errors
    /// Returns a provider or checkpoint error. A remote cancel that cannot be confirmed is not an error.
    pub async fn cancel_live_runs(&mut self) -> Result<()> {
        let conversations = self.engine.active_conversations();
        for conversation_id in &conversations {
            self.engine.cancel(conversation_id).await?;
        }
        self.state.approvals.clear();
        self.save_state()
    }

    /// Posts one owner approval decision. The agent bus is not required.
    ///
    /// # Errors
    /// Returns a transport failure. A coded PRX refusal is `Ok`.
    pub async fn post_owner_decision(&mut self, event: &LocalBusFrame) -> Result<()> {
        crate::runner_run_approval::post_owner_decision(&mut self.engine, event).await
    }

    /// Bind the headless identity and replay from the last durably applied cursor.
    /// # Errors
    /// Rejects revoked/human accounts, unavailable snapshots, stream gaps and state I/O failures.
    pub async fn start(&mut self, bus: &mut impl AgentBus) -> Result<()> {
        self.owner_account =
            participant::identity(bus, &mut self.state, &self.config.account_id).await?;
        self.initialize_approval_policy(bus).await?;
        self.engine.bridge_online_after_unlock(crate::bus::now_ms()).await?;
        let topics = json!([
            "message.received",
            "message.updated",
            "conversation.changed",
            "group.event",
            "device.changed",
            "identity.device_branch.revoked",
            "surface.changed",
            "task.changed",
            "account.locked",
            "agent.approval",
            "agent.turn.stop"
        ]);
        let subscription = bus
            .request("bus.subscribe", json!({"topics":topics,"since_seq":self.state.cursor}), None)
            .await;
        let ack = match subscription {
            Ok(ack) => ack,
            Err(Error::Resync) => {
                // Unavailable history is not replayed as commands. Reload current authorization,
                // capture a fresh head and tail from it; pending output is recovered separately.
                self.state.cursor = None;
                bus.request("bus.subscribe", json!({"topics":topics}), None).await?
            }
            Err(error) => return Err(error),
        };
        if self.state.cursor.is_none() {
            self.state.cursor = Some(ack["head_seq"].as_u64().ok_or(Error::State)?);
        }
        participant::snapshot(bus, "conversation.directory", "conversations").await?;
        self.save_state()?;
        self.recover_pending(bus).await
    }

    /// Process one event. Sequence jumps are legal because the subscription filters topics.
    /// # Errors
    /// Rejects stream lag, foreign frames, invalid provider outputs, or failed durable delivery.
    pub async fn apply(
        &mut self,
        bus: &mut impl AgentBus,
        event: LocalBusFrame,
        now_ms: u64,
    ) -> Result<()> {
        if event.kind == LocalBusFrameKind::Event && event.method == "stream.lagged" {
            return Err(Error::Resync);
        }
        if event.account_id.as_deref() != Some(&self.config.account_id)
            || event.kind != LocalBusFrameKind::Event
        {
            eprintln!("agent host ignored an unscoped or non-event frame");
            return Ok(());
        }
        let Some(seq) = event.seq else {
            eprintln!("agent host ignored an event without a sequence");
            return Ok(());
        };
        if self.state.cursor.is_some_and(|cursor| seq <= cursor) {
            return Ok(());
        }
        if event.method == "account.locked" {
            let account = self.config.account_id.clone();
            self.engine.bridge_control(&account, "agent_offline", now_ms, seq).await?;
        }
        if event.method == "account.locked"
            || event.method == "identity.device_branch.revoked"
                && event.body["device_id"] == self.state.device_id
        {
            for conversation_id in self.engine.active_conversations() {
                self.engine.cancel(&conversation_id).await?;
            }
            self.state.approvals.clear();
            self.save_state()?;
            return Err(Error::IdentityLost);
        }
        let result = self.apply_event(bus, &event, seq, now_ms).await;
        self.finish_event(result, &event, seq)
    }
    async fn apply_event(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        if self.state.pending.is_some() {
            self.recover_pending(bus).await?;
            if self.state.cursor.is_some_and(|cursor| seq <= cursor) {
                return Ok(());
            }
        }
        if matches!(event.method.as_str(), "device.changed" | "identity.device_branch.revoked") {
            participant::identity(bus, &mut self.state, &self.config.account_id).await?;
        }
        if event.method == "message.updated" {
            // An edit is not a new turn. Only a deleted row erases the provider copy.
            self.erase_deleted_message(bus, event, now_ms).await?;
        }
        if matches!(event.method.as_str(), "message.received") {
            self.message(bus, event, seq, now_ms).await?;
        }
        if event.method == "group.event" {
            self.group_event(bus, event, seq, now_ms).await?;
        }
        if event.method == "surface.changed" {
            self.surface_action(bus, event, seq).await?;
        }
        if event.method == "agent.turn.stop"
            && event.body.get("report").and_then(|value| value.as_str()) != Some("no_running_turn")
        {
            let conversation =
                event.body.get("conversation_id").and_then(|value| value.as_str()).unwrap_or("");
            if !conversation.is_empty() {
                let turn = event.body.get("turn_id").and_then(|value| value.as_str());
                if !self.engine.stop_turn(conversation, turn).await? {
                    publish_stop_miss(bus, &self.config.account_id, conversation, turn).await?;
                }
            }
        }
        if event.method == "conversation.changed" {
            self.cancel_removed_conversations(bus, seq, now_ms).await?;
        }
        crate::runner_run_approval::forward(bus, &mut self.engine, event).await?;
        if self.engine.cursor_held(seq) {
            self.save_state()?;
            return Ok(());
        }
        self.state.cursor = Some(seq);
        self.save_state()
    }
    async fn message(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        let metadata = &event.body["message"];
        let conversation_id = participant::field(metadata, "conversation_id")?;
        let message_id = participant::field(metadata, "message_id")?;
        if metadata["deleted"] == true {
            return self.forget_message(bus, conversation_id, message_id, now_ms).await;
        }
        participant::identity(bus, &mut self.state, &self.config.account_id).await?;
        let Some(conversation) =
            participant::conversation(bus, &self.state, conversation_id).await?
        else {
            return Ok(());
        };
        let Some(message) = crate::message_input::read(bus, conversation_id, message_id).await?
        else {
            return Ok(());
        };
        if let (Some(window), Some(sent)) =
            (self.engine.dedup_window_ms(), message["hlc_ms"].as_u64())
            && now_ms.saturating_sub(sent) > window
        {
            eprintln!("agent host skipped a message older than the PRX dedup window");
            return Ok(());
        }
        let text = message["text"].as_str().ok_or(Error::MalformedField("text"))?;
        let sender_display_name = participant::sender_display_name(bus, &message).await?;
        let mentioned = participant::mentions_self(bus, &self.state, &message).await?;
        if self.engine.inbound_disposition(conversation_id, message_id)
            == InboundDisposition::Settled
        {
            return Ok(());
        }
        if self.engine.is_bridge() {
            if !self.engine.accepts_attachments()
                && message
                    .pointer("/content/message/media")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|media| !media.is_empty())
            {
                return self
                    .handle_engine_events(
                        bus,
                        vec![EngineEvent::VisibleFailure {
                            conversation_id: conversation_id.into(),
                            message_id: message_id.into(),
                            reason: crate::EngineFailure::Rejected,
                        }],
                        seq,
                        now_ms,
                    )
                    .await;
            }
            self.set_bridge_sender(bus, &conversation, &message).await?;
        }
        self.set_bridge_facts(bus, conversation_id, &conversation, &message, mentioned).await?;
        let events = self
            .engine
            .submit_with_bus(
                bus,
                &self.state,
                EngineInput {
                    conversation: ConversationInput { conversation_id, message_id, text },
                    sender_display_name: &sender_display_name,
                    chat_kind: "direct",
                    mentioned,
                },
                now_ms,
            )
            .await?;
        self.engine.bind_submission_seq(conversation_id, message_id, seq);
        self.save_state()?;
        self.handle_engine_events(bus, events, seq, now_ms).await
    }

    /// `group.event`: a text post from another member becomes an inbound turn; any other
    /// membership or state change re-checks whether this agent is still in its groups.
    async fn group_event(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        match event.body["kind"].as_str() {
            Some("post") => self.group_post(bus, event, seq, now_ms).await,
            Some("read" | "post_state") => Ok(()),
            _ => {
                self.group_departure(bus, event, seq, now_ms).await?;
                self.cancel_removed_conversations(bus, seq, now_ms).await
            }
        }
    }

    /// Membership can end before this group has ever started a bridge turn.
    async fn group_departure(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        let own_departure = event.body["kind"] == "dissolved"
            || event.body["kind"] == "membership"
                && event.body["body"]["changes"].as_array().is_some_and(|changes| {
                    changes.iter().any(|change| {
                        change["is_me"] == true
                            && matches!(
                                change["change"].as_str(),
                                Some("removed" | "banned" | "device_removed" | "left")
                            )
                    })
                });
        if !own_departure || !self.engine.bridge_lifecycle() {
            return Ok(());
        }
        let group = participant::field(&event.body, "group_id")?;
        if participant::conversation(bus, &self.state, group).await?.is_none() {
            self.engine.bridge_control(group, "agent_revoked", now_ms, seq).await?;
            self.engine.cancel(group).await?;
            self.state.approvals.remove(group);
            self.save_state()?;
        }
        Ok(())
    }

    async fn group_post(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        let post = &event.body["post"];
        if post["kind"] != "text" || post["author"]["is_me"] == true {
            return Ok(());
        }
        let group_id = participant::field(&event.body, "group_id")?;
        let post_id = participant::field(post, "post_id")?;
        let text = post["body"]
            .as_str()
            .filter(|text| !text.is_empty())
            .ok_or(Error::MalformedField("text"))?;
        if text.len() > crate::config::MAX_TEXT_BYTES {
            return Ok(());
        }
        let author = participant::field(&post["author"], "anchor")?;
        participant::identity(bus, &mut self.state, &self.config.account_id).await?;
        let Some(conversation) = participant::conversation(bus, &self.state, group_id).await?
        else {
            return Ok(());
        };
        if let (Some(window), Some(sent)) =
            (self.engine.dedup_window_ms(), post["appended_at"].as_u64())
            && now_ms.saturating_sub(sent) > window
        {
            eprintln!("agent host skipped a message older than the PRX dedup window");
            return Ok(());
        }
        if self.engine.inbound_disposition(group_id, post_id) == InboundDisposition::Settled
            || self.engine.dm_text_only() && !self.engine.bridge_lifecycle()
        {
            return Ok(());
        }
        let anchor = self.group_self_anchor(bus, group_id).await?;
        let mentioned = participant::group_mentions(post, &anchor);
        let reply_author = participant::group_reply_author(bus, group_id, post, &anchor).await?;
        // The stored shape the bridge helpers read: reply target id and its author anchor.
        let message = json!({
            "id": post_id, "text": text, "log_seq": post["log_seq"],
            "content": {"message": {"reply_to": post["reply_to"].as_str().filter(|id| !id.is_empty()).map(|id| json!({"id": id, "author_anchor": reply_author}))}},
        });
        if self.engine.bridge_lifecycle()
            && !crate::bridge::map_in::group_forward(mentioned, reply_author.as_deref(), &anchor)
        {
            // Not for this agent, but a human message still ends agent chains.
            if participant::group_author_kind(post) == AuthorKind::Human {
                self.loop_guard.human_message(group_id);
            }
            return Ok(());
        }
        let inbound = GroupInbound {
            conversation_id: group_id,
            message_id: post_id,
            own_anchor: &anchor,
            now_ms,
        };
        if !self.group_loop_admit(post, author, &inbound) {
            return Ok(());
        }
        if self.engine.is_bridge() {
            self.engine.set_sender(participant::group_post_sender(post)?)?;
        }
        self.set_bridge_facts(bus, group_id, &conversation, &message, mentioned).await?;
        let sender_display_name = participant::group_display_name(post);
        let events = self
            .engine
            .submit_with_bus(
                bus,
                &self.state,
                EngineInput {
                    conversation: ConversationInput {
                        conversation_id: group_id,
                        message_id: post_id,
                        text,
                    },
                    sender_display_name: &sender_display_name,
                    chat_kind: "group",
                    mentioned,
                },
                now_ms,
            )
            .await?;
        self.engine.bind_submission_seq(group_id, post_id, seq);
        self.save_state()?;
        self.handle_engine_events(bus, events, seq, now_ms).await
    }

    async fn group_self_anchor(
        &mut self,
        bus: &mut impl AgentBus,
        group_id: &str,
    ) -> Result<String> {
        if let Some(anchor) = &self.group_anchor {
            return Ok(anchor.clone());
        }
        let anchor = participant::group_self_anchor(bus, group_id).await?;
        self.group_anchor = Some(anchor.clone());
        Ok(anchor)
    }

    /// Agent-to-agent loop guard for a group post that would be forwarded. Blocked posts stay in
    /// the group; they are only not forwarded to the engine.
    fn group_loop_admit(
        &mut self,
        post: &serde_json::Value,
        author: &str,
        inbound: &GroupInbound<'_>,
    ) -> bool {
        match participant::group_author_kind(post) {
            AuthorKind::Human => {
                self.loop_guard.human_message(inbound.conversation_id);
                true
            }
            AuthorKind::Agent => {
                let admission = self.loop_guard.admit(
                    inbound.conversation_id,
                    inbound.own_anchor,
                    author,
                    inbound.message_id,
                    inbound.now_ms,
                );
                if admission.verdict == Verdict::Forward {
                    return true;
                }
                eprintln!(
                    "agent host loop_guard blocked a group forward: reason={} conversation={} own_anchor={} peer_anchor={} hops={} window={}",
                    admission.verdict.reason(),
                    inbound.conversation_id,
                    inbound.own_anchor,
                    author,
                    admission.hops,
                    admission.window,
                );
                false
            }
        }
    }

    async fn set_bridge_facts(
        &mut self,
        bus: &mut impl AgentBus,
        conversation_id: &str,
        conversation: &serde_json::Value,
        message: &serde_json::Value,
        mentioned: bool,
    ) -> Result<()> {
        if !self.engine.bridge_lifecycle() {
            return Ok(());
        }
        let count = Self::member_count(conversation)?;
        let title = conversation["title"].as_str().filter(|title| !title.is_empty());
        let wire_kind = if conversation["group_id"].is_string() { "group" } else { "dm" };
        let wire_mentioned = if wire_kind == "group" {
            let anchor = self.group_self_anchor(bus, conversation_id).await?;
            crate::bridge::map_in::group_forward(
                mentioned,
                crate::bridge::map_in::reply_author(message),
                &anchor,
            )
        } else {
            mentioned
        };
        let chat = crate::bridge::map_in::chat_body(
            wire_kind,
            conversation_id,
            title,
            count,
            wire_mentioned,
        )?;
        let sequence = if wire_kind == "group" { message["log_seq"].as_u64() } else { None };
        self.engine.set_inbound_facts(
            chat,
            crate::bridge::map_in::reply_message_id(message),
            sequence,
        )
    }

    async fn set_bridge_sender(
        &mut self,
        bus: &mut impl AgentBus,
        conversation: &serde_json::Value,
        message: &serde_json::Value,
    ) -> Result<()> {
        let sender = participant::bridge_sender(bus, message).await?;
        let principal = participant::field(&sender, "principal_id")?;
        if !conversation["group_id"].is_string()
            && (conversation["participants"].as_array().is_none_or(|members| members.len() != 2)
                || !participant::array_has(&conversation["participants"], principal))
        {
            return Err(Error::Unauthorized);
        }
        self.engine.set_sender(sender)?;
        Ok(())
    }

    async fn erase_deleted_message(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
        now_ms: u64,
    ) -> Result<()> {
        let metadata = &event.body["message"];
        if metadata["deleted"] == true {
            let conversation_id = participant::field(metadata, "conversation_id")?;
            let message_id = participant::field(metadata, "message_id")?;
            return self.forget_message(bus, conversation_id, message_id, now_ms).await;
        }
        if event.body.get("message").is_none() {
            let Some(conversation_id) = event.body["conversation_id"].as_str() else {
                return Ok(());
            };
            let Some(message_id) = event.body["message_id"].as_str() else { return Ok(()) };
            if conversation_id.is_empty() || message_id.is_empty() {
                return Ok(());
            }
            return self.forget_message(bus, conversation_id, message_id, now_ms).await;
        }
        Ok(())
    }

    async fn forget_message(
        &mut self,
        bus: &mut impl AgentBus,
        conversation_id: &str,
        message_id: &str,
        now_ms: u64,
    ) -> Result<()> {
        if self.engine.bridge_lifecycle() {
            match self.deletion_actor(bus, conversation_id, message_id).await? {
                Some(sender) => {
                    self.engine
                        .delete_message(conversation_id, message_id, &sender, now_ms)
                        .await?;
                }
                None => eprintln!("agent host skipped a bridge delete without a sender"),
            }
            return Ok(());
        }
        self.engine.erase_history(conversation_id).await
    }

    async fn deletion_actor(
        &mut self,
        bus: &mut impl AgentBus,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<Option<serde_json::Value>> {
        let detail = bus
            .request(
                "message.read",
                serde_json::json!({"conversation_id":conversation_id,"message_id":message_id}),
                None,
            )
            .await?;
        let Some(message) = detail.get("message").filter(|row| row.is_object()) else {
            return Ok(None);
        };
        let author = message.get("author");
        let has_principal = author
            .and_then(|row| row.get("account_anchor"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|id| !id.is_empty());
        let has_device = author
            .and_then(|row| row.get("device_id"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|id| !id.is_empty());
        if !has_principal || !has_device {
            return Ok(None);
        }
        Ok(Some(participant::bridge_sender(bus, message).await?))
    }

    fn member_count(conversation: &serde_json::Value) -> Result<u32> {
        let len = if conversation["group_id"].is_string() {
            conversation["member_count"]
                .as_u64()
                .and_then(|count| usize::try_from(count).ok())
                .ok_or(Error::State)?
        } else {
            conversation
                .get("participants")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len)
                .ok_or(Error::State)?
        };
        if len == 0 || len > 100_000 {
            return Err(Error::Limit);
        }
        u32::try_from(len).map_err(|_| Error::Limit)
    }

    pub(crate) async fn handle_engine_events(
        &mut self,
        bus: &mut impl AgentBus,
        events: Vec<EngineEvent>,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        for event in events {
            let acknowledged = event.clone();
            match event {
                EngineEvent::Intents { conversation_id, message_id, intents } => {
                    self.handle_engine_intents(
                        bus,
                        IntentDelivery {
                            conversation_id: &conversation_id,
                            message_id: &message_id,
                            intents,
                            seq,
                        },
                        now_ms,
                    )
                    .await?;
                }
                EngineEvent::ApprovalResolved { .. } => {
                    self.apply_approval_outcome(bus, &acknowledged).await?;
                }
                EngineEvent::VisibleFailure { .. } => {
                    self.emit_engine_failure(bus, &acknowledged, seq, now_ms).await?;
                }
                EngineEvent::ApprovalRequired {
                    conversation_id,
                    message_id,
                    decision_id,
                    approval,
                } => {
                    let start = async {
                        if !self.engine.signed_bridge_approvals()
                            || self
                                .prepare_bridge_approval_receipt(
                                    bus,
                                    &conversation_id,
                                    None,
                                    now_ms,
                                )
                                .await?
                        {
                            self.complete_resumed_task(bus, &conversation_id, true).await?;
                        }
                        self.start_approval(
                            bus,
                            crate::runner_approval::ApprovalRequest {
                                conversation_id,
                                message_id,
                                decision_id,
                                approval,
                                now_ms,
                            },
                        )
                        .await
                    }
                    .await;
                    let started = match start {
                        Ok(started) => started,
                        Err(error) if error.stops_host() => return Err(error),
                        Err(_) => {
                            self.refuse_approval_event(bus, &acknowledged, seq, now_ms).await?;
                            continue;
                        }
                    };
                    if !started && !self.engine.signed_bridge_approvals() {
                        let EngineEvent::ApprovalRequired { conversation_id, message_id, .. } =
                            &acknowledged
                        else {
                            return Err(Error::State);
                        };
                        self.emit_intents(
                            bus,
                            IntentDelivery {
                                conversation_id,
                                message_id,
                                intents: vec![Intent::ReplyText(
                                    "A fresh human approval is required; the operation was not run."
                                        .into(),
                                )],
                                seq,
                            },
                        )
                        .await?;
                    }
                }
            }
            self.engine.acknowledge(&acknowledged)?;
            self.save_state()?;
        }
        Ok(())
    }

    async fn handle_engine_intents(
        &mut self,
        bus: &mut impl AgentBus,
        delivery: IntentDelivery<'_>,
        now_ms: u64,
    ) -> Result<()> {
        let bridge = self.engine.signed_bridge_approvals();
        let conversation = delivery.conversation_id;
        if bridge
            && self
                .prepare_bridge_approval_receipt(
                    bus,
                    delivery.conversation_id,
                    Some(delivery.message_id),
                    now_ms,
                )
                .await?
        {
            self.complete_resumed_task(bus, delivery.conversation_id, true).await?;
        }
        if !delivery.intents.is_empty() {
            self.emit_intents(bus, delivery).await?;
        }
        if !bridge {
            self.complete_resumed_task(bus, conversation, true).await?;
        }
        Ok(())
    }

    async fn refuse_approval_event(
        &mut self,
        bus: &mut impl AgentBus,
        event: &EngineEvent,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        let EngineEvent::ApprovalRequired { conversation_id, message_id, decision_id, .. } = event
        else {
            return Err(Error::State);
        };
        let failure =
            self.abandon_approval(conversation_id, message_id, decision_id, now_ms).await?;
        // Persist retirement before any output RPC can fail or require reconnect.
        self.engine.acknowledge(event)?;
        self.save_state()?;
        self.emit_engine_failure(bus, &failure, seq, now_ms).await
    }

    async fn emit_engine_failure(
        &mut self,
        bus: &mut impl AgentBus,
        event: &EngineEvent,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        let EngineEvent::VisibleFailure { conversation_id, message_id, reason } = event else {
            return Err(Error::State);
        };
        let bridge = self.engine.signed_bridge_approvals();
        let pending_approval = self
            .state
            .approvals
            .get(conversation_id)
            .is_some_and(|approval| approval.message_id == *message_id);
        if bridge
            && *reason != crate::EngineFailure::Busy
            && self
                .prepare_bridge_approval_receipt(bus, conversation_id, Some(message_id), now_ms)
                .await?
        {
            self.complete_resumed_task(bus, conversation_id, false).await?;
        }
        if bridge
            && (pending_approval && *reason != crate::EngineFailure::Busy
                || matches!(
                    reason,
                    crate::EngineFailure::ApprovalUnavailable
                        | crate::EngineFailure::ApprovalTimeout
                        | crate::EngineFailure::ApprovalDeclined
                ))
        {
            // Bridge approval closures are delivered by their existing card-update event.
            return Ok(());
        }
        self.emit_intents(
            bus,
            IntentDelivery {
                conversation_id,
                message_id,
                intents: vec![Intent::ReplyText(reason.reply().into())],
                seq,
            },
        )
        .await?;
        if !bridge && *reason != crate::EngineFailure::Busy {
            self.complete_resumed_task(bus, conversation_id, false).await?;
        }
        Ok(())
    }

    async fn cancel_removed_conversations(
        &mut self,
        bus: &mut impl AgentBus,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        let conversations = self.engine.active_conversations();
        for conversation_id in conversations {
            if participant::conversation(bus, &self.state, &conversation_id).await?.is_none() {
                if self.engine.bridge_lifecycle() {
                    self.engine
                        .bridge_control(&conversation_id, "agent_revoked", now_ms, seq)
                        .await?;
                } else {
                    self.engine.erase_history(&conversation_id).await?;
                }
                self.engine.cancel(&conversation_id).await?;
                self.state.approvals.remove(&conversation_id);
            }
        }
        self.save_state()
    }

    async fn emit_intents(
        &mut self,
        bus: &mut impl AgentBus,
        delivery: IntentDelivery<'_>,
    ) -> Result<()> {
        let IntentDelivery { conversation_id, message_id, intents, seq } = delivery;
        participant::identity(bus, &mut self.state, &self.config.account_id).await?;
        let Some(conversation) =
            participant::conversation(bus, &self.state, conversation_id).await?
        else {
            self.engine.cancel(conversation_id).await?;
            self.state.approvals.remove(conversation_id);
            return self.save_state();
        };
        let unsolicited = self.engine.unsolicited(conversation_id, message_id)?;
        let group = conversation["group_id"].is_string();
        if group && !matches!(intents.as_slice(), [Intent::ReplyText(_)]) {
            eprintln!("agent host dropped a non-text output for a group");
            return Ok(());
        }
        let message = if group || unsolicited {
            serde_json::Value::Null
        } else {
            let Some(message) =
                crate::message_input::read(bus, conversation_id, message_id).await?
            else {
                return Ok(());
            };
            message
        };
        let plan = if matches!(intents.first(), Some(Intent::CreateSurface(_))) {
            match crate::surface_plan::SurfacePlan::new(conversation_id, &intents) {
                Ok(plan) => Some(plan),
                Err(Error::SurfaceRefused(reason)) => {
                    self.state.last_refusal = Some(crate::OutputRefusal {
                        conversation_id: conversation_id.into(),
                        surface_id: intents.first().and_then(Intent::surface_id).map(str::to_owned),
                        reason,
                    });
                    return self.store.save(&self.state);
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let mut outputs = if let [Intent::ReplyText(text)] = intents.as_slice() {
            if text.is_empty() || text.len() > crate::config::MAX_TEXT_BYTES {
                return Err(Error::Limit);
            }
            let index = self.engine.reply_index(conversation_id, message_id)?;
            if unsolicited {
                participant::unsolicited_outputs(
                    &self.state,
                    conversation_id,
                    message_id,
                    text,
                    index,
                    group,
                )?
            } else if group {
                participant::group_outputs(&self.state, conversation_id, message_id, text, index)?
            } else {
                participant::reply_outputs(bus, &self.state, &conversation, &message, text, index)
                    .await?
            }
        } else {
            if !matches!(intents.first(), Some(Intent::CreateSurface(_))) {
                return Err(Error::State);
            }
            crate::runner_output::surface_outputs(
                conversation_id,
                &intents,
                &ramflux_protocol::SurfaceState::default(),
            )?
        };
        if serde_json::to_vec(&outputs).map_err(|_| Error::State)?.len()
            > if self.engine.is_bridge() { 48 * 1024 * 1024 } else { 262_144 }
        {
            return Err(Error::Limit);
        }
        let first = outputs.remove(0);
        self.state.pending = Some(Pending {
            seq,
            conversation_id: conversation_id.into(),
            method: first.method,
            operation_id: first.operation_id,
            body: first.body,
            remaining: outputs,
            action: None,
            plan,
            needs_rederive: None,
        });
        if !self.engine.prepare_output(conversation_id, message_id, &self.state)? {
            self.save_state()?;
        }
        self.recover_pending(bus).await?;
        Ok(())
    }
    /// Receive metadata events and periodically ask rfd to drain its authenticated inbox.
    /// # Errors
    /// Returns on stream loss/revocation so the caller can reconnect or stop without acting.
    pub async fn run(&mut self, bus: &mut impl AgentBus) -> Result<()> {
        self.run_paired(bus, &mut None::<crate::RfdBus>).await
    }

    /// Same loop as [`Self::run`], plus the human owner's approval journal.
    /// An owner decision is posted on `bus` (the agent), not on the owner socket.
    ///
    /// # Errors
    /// Returns on stream loss or revocation so the caller can reconnect or stop.
    pub async fn run_paired<O: AgentBus>(
        &mut self,
        bus: &mut impl AgentBus,
        owner: &mut Option<O>,
    ) -> Result<()> {
        // A reconnect replays from the cursor, so a previous attempt's buffer must not apply twice.
        self.deferred_events.clear();
        let mut tick =
            tokio::time::interval(std::time::Duration::from_millis(self.config.poll_interval_ms));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate interval tick; ordinary events can arrive before the first poll.
        tick.tick().await;
        loop {
            tokio::select! {
                event = bus.next_event() => {
                    self.accept_bus_event(bus, event?).await?;
                }
                event = owner_event(owner) => {
                    if let Some(frame) = event {
                        let frame = frame?;
                        if frame.kind == LocalBusFrameKind::Event && frame.method == "stream.lagged"
                        {
                            return Err(Error::Resync);
                        }
                        match crate::runner_run_approval::forward(bus, &mut self.engine, &frame).await
                        {
                            Ok(()) => {}
                            Err(error) if error.stops_host() => return Err(error),
                            Err(Error::RateLimited { retry_after_ms }) => {
                                self.hold_owner(frame, retry_after_ms);
                            }
                            Err(error) => {
                                eprintln!("prx approval forward deferred: {error}");
                                self.hold_owner(frame, 3_000);
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    let now_ms = crate::bus::now_ms();
                    self.flush_held_owner(bus).await?;
                    if self.engine.job_poll_ready() {
                        self.poll(bus, now_ms).await?;
                    } else {
                        // A parked submit still retries here. Job status stays on its own gap.
                        self.poll_with(bus, now_ms, false).await?;
                    }
                    self.drain_deferred(bus).await?;
                }
            }
        }
    }

    async fn accept_bus_event(
        &mut self,
        bus: &mut impl AgentBus,
        event: LocalBusFrame,
    ) -> Result<()> {
        if event.seq.is_some_and(|seq| self.engine.defer_while_held(seq)) {
            if self.deferred_events.len() >= DEFERRED_EVENT_CAP {
                self.deferred_events.clear();
                eprintln!("agent host deferred event queue is full; reconnecting to replay");
                return Err(Error::Bus);
            }
            self.deferred_events.push_back(event);
            return Ok(());
        }
        self.apply(bus, event, crate::bus::now_ms()).await?;
        self.drain_deferred(bus).await
    }

    async fn drain_deferred(&mut self, bus: &mut impl AgentBus) -> Result<()> {
        loop {
            let blocked = self
                .deferred_events
                .front()
                .and_then(|event| event.seq)
                .is_some_and(|seq| self.engine.defer_while_held(seq));
            if blocked {
                return Ok(());
            }
            let Some(event) = self.deferred_events.pop_front() else {
                return Ok(());
            };
            self.apply(bus, event, crate::bus::now_ms()).await?;
        }
    }
}

/// Tails the owner journal from the start so a decision made before this socket attached is posted.
///
/// # Errors
/// Returns a bus failure. A pruned cursor resubscribes at the current head.
pub async fn subscribe_owner(owner: &mut impl AgentBus) -> Result<()> {
    let topics = json!(["agent.approval"]);
    match owner.request("bus.subscribe", json!({"topics": topics, "since_seq": 0}), None).await {
        Ok(_) => Ok(()),
        Err(Error::Resync) => {
            owner.request("bus.subscribe", json!({"topics": topics}), None).await?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

pub(crate) async fn publish_stop_miss(
    bus: &mut impl AgentBus,
    agent: &str,
    conversation: &str,
    turn: Option<&str>,
) -> Result<()> {
    let mut body = json!({
        "agent_account_id": agent,
        "conversation_id": conversation,
        "report": "no_running_turn",
    });
    if let Some(turn) = turn {
        body["turn_id"] = json!(turn);
    }
    match bus.request("agent.turn.stop", body, None).await {
        Ok(_) => Ok(()),
        Err(error) if error.stops_host() || matches!(error, Error::Bus | Error::Resync) => {
            Err(error)
        }
        Err(error) => {
            eprintln!("agent turn stop result was not published: {error}");
            Ok(())
        }
    }
}

async fn owner_event<O: AgentBus>(owner: &mut Option<O>) -> Option<Result<LocalBusFrame>> {
    if let Some(owner) = owner.as_mut() {
        Some(owner.next_event().await)
    } else {
        std::future::pending::<()>().await;
        None
    }
}
