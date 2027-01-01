// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC
//! Sequential bounded event application with write-ahead output and durable cursor recovery.
use crate::checkpoint::Pending;
use crate::{
    AgentBus, Checkpoint, CheckpointStore, Config, ConversationInput, EngineEvent, EngineInput,
    EngineProvider, Error, InboundDisposition, Intent, Result, participant,
};
use ramflux_sdk::{LocalBusFrame, LocalBusFrameKind};
use serde_json::json;
use std::collections::VecDeque;

const DEFERRED_EVENT_CAP: usize = 32;
pub(crate) const STALE_CATCHUP_TURN_MS: u64 = 180_000;
const POLL_BACKOFF_MIN_BASE_MS: u64 = 500;
const POLL_BACKOFF_CAP_MS: u64 = 30_000;

/// Exponential backoff with deterministic bounded jitter (+/-20%) for transient `message.receive`
/// refusals (`NetworkingPending`, `account_command_backpressure`, `Busy`, `Unavailable`).
#[derive(Clone, Debug, Default)]
pub(crate) struct PollBackoff {
    failures: u32,
    not_before_ms: u64,
    last_reason: Option<&'static str>,
}

impl PollBackoff {
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn failures(&self) -> u32 {
        self.failures
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn not_before_ms(&self) -> u64 {
        self.not_before_ms
    }

    #[must_use]
    pub(crate) const fn is_active_at(&self, now_ms: u64) -> bool {
        self.failures > 0 && now_ms < self.not_before_ms
    }

    pub(crate) fn reset(&mut self) {
        self.failures = 0;
        self.not_before_ms = 0;
        self.last_reason = None;
    }

    pub(crate) fn record_transient(
        &mut self,
        poll_interval_ms: u64,
        now_ms: u64,
        account_id: &str,
        reason: &'static str,
    ) -> u64 {
        self.failures = self.failures.saturating_add(1);
        self.last_reason = Some(reason);
        let base_ms = poll_interval_ms.max(POLL_BACKOFF_MIN_BASE_MS);
        let shift = self.failures.saturating_sub(1).min(6);
        let raw_ms = base_ms.saturating_mul(1_u64 << shift).min(POLL_BACKOFF_CAP_MS);
        let permille = deterministic_jitter_permille(account_id, self.failures, now_ms);
        let jittered_ms = (raw_ms.saturating_mul(permille) / 1_000)
            .clamp(POLL_BACKOFF_MIN_BASE_MS / 2, POLL_BACKOFF_CAP_MS);
        self.not_before_ms = now_ms.saturating_add(jittered_ms);
        jittered_ms
    }
}

fn deterministic_jitter_permille(account_id: &str, failures: u32, now_ms: u64) -> u64 {
    let mut z = 0x9e37_79b9_7f4a_7c15_u64 ^ now_ms ^ (u64::from(failures) << 32);
    for &byte in account_id.as_bytes() {
        z ^= u64::from(byte);
        z = z.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    // Maps uniformly onto [800, 1200] permille (+/- 20% jitter).
    800 + (z % 401)
}

pub struct AgentHost<E> {
    pub(crate) config: Config,
    /// Human account that owns this agent, when `account.status` names a different custodian.
    pub(crate) owner_account: Option<String>,
    /// Verified custodian principal, anchor and 1:1 DM scope for group tool approvals.
    pub(crate) custodian_scope: Option<crate::CustodianApprovalScope>,
    pub(crate) engine: E,
    pub(crate) store: std::sync::Arc<CheckpointStore>,
    pub(crate) state: Checkpoint,
    pub(crate) held_owner: Vec<crate::runner_retry::HeldOwner>,
    /// Events that arrived while a submit retry still owns an earlier bus sequence.
    deferred_events: VecDeque<LocalBusFrame>,
    pub(crate) loop_guard: crate::loop_guard::LoopGuard,
    /// This account's roster anchor in MLS groups; stable for the account, read once.
    pub(crate) group_anchor: Option<String>,
    /// Last timestamp when detached `prx-*` approval tasks were swept against `state.approvals`.
    pub(crate) last_orphan_task_sweep_ms: Option<u64>,
    /// Journal head observed at `bus.subscribe` time; pre-connect events (`seq <= head`) skip stale turns.
    pub(crate) catchup_head_seq: Option<u64>,
    /// First real epoch-ms observed after `start()`, fencing stale offline Gateway inbox backlog.
    pub(crate) session_started_ms: Option<u64>,
    /// `(decision_id, first_seen_ms)` when a resolved task first awaited an in-flight signed packet.
    pub(crate) resolved_awaiting_signature_ms: std::collections::BTreeMap<String, (String, u64)>,
    /// Optional override for the local Aura voice-host Unix Domain Socket.
    pub(crate) aura_socket: Option<std::path::PathBuf>,
    /// Active real-time full-duplex Aura voice call bridge state.
    pub(crate) voice: crate::voice_call::VoiceCallManager,
    /// Transient `NetworkingPending` / `account_command_backpressure` poll backoff state.
    pub(crate) poll_backoff: PollBackoff,
}
struct IntentDelivery<'a> {
    conversation_id: &'a str,
    message_id: &'a str,
    intents: Vec<Intent>,
    seq: u64,
}
struct TextReply<'a> {
    conversation_id: &'a str,
    message_id: &'a str,
    text: &'a str,
    group: bool,
    unsolicited: bool,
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
            custodian_scope: None,
            engine,
            store,
            state,
            held_owner: Vec::new(),
            deferred_events: VecDeque::new(),
            loop_guard: crate::loop_guard::LoopGuard::default(),
            group_anchor: None,
            last_orphan_task_sweep_ms: None,
            catchup_head_seq: None,
            session_started_ms: None,
            resolved_awaiting_signature_ms: std::collections::BTreeMap::new(),
            aura_socket: None,
            voice: crate::voice_call::VoiceCallManager::default(),
            poll_backoff: PollBackoff::default(),
        })
    }

    pub(crate) fn is_stale_catchup_message(
        &self,
        seq: u64,
        sent_ms: Option<u64>,
        now_ms: u64,
    ) -> bool {
        const MIN_REAL_EPOCH_MS: u64 = 1_000_000_000_000;
        let Some(sent) = sent_ms.filter(|sent| *sent >= MIN_REAL_EPOCH_MS) else {
            return false;
        };
        if now_ms < MIN_REAL_EPOCH_MS {
            return false;
        }
        let pre_connect = self.catchup_head_seq.is_some_and(|head| seq <= head)
            || self.session_started_ms.is_some_and(|started| sent < started);
        let anchor_ms = self.session_started_ms.unwrap_or(now_ms);
        pre_connect && anchor_ms.saturating_sub(sent) > STALE_CATCHUP_TURN_MS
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

    /// Mutable access to the underlying provider engine.
    pub fn engine_mut(&mut self) -> &mut E {
        &mut self.engine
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
        self.voice.close_active().await;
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
        self.voice.close_active().await;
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
            "account.networking.changed",
            "agent.approval",
            "agent.turn.stop",
            "call.changed"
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
        let head_seq = ack["head_seq"].as_u64().ok_or(Error::State)?;
        self.catchup_head_seq = Some(head_seq);
        self.session_started_ms = None;
        self.poll_backoff.reset();
        if self.state.cursor.is_none() {
            self.state.cursor = Some(head_seq);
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
        if now_ms >= 1_000_000_000_000 && self.session_started_ms.is_none() {
            self.session_started_ms = Some(now_ms);
        }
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
            self.voice.close_active().await;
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
        if event.method == "account.networking.changed" {
            let live = event
                .body
                .get("state")
                .or_else(|| event.body.get("networking"))
                .and_then(serde_json::Value::as_str)
                == Some("live");
            if live {
                self.poll_backoff.reset();
            }
        } else if matches!(
            event.method.as_str(),
            "message.received"
                | "group.event"
                | "surface.changed"
                | "task.changed"
                | "agent.approval"
        ) {
            self.poll_backoff.reset();
        }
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
        if event.method == "task.changed" && !self.state.approvals.is_empty() {
            let approval_events = self.drive_approvals(bus, now_ms).await?;
            self.handle_engine_events(bus, approval_events, seq, now_ms).await?;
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
        if event.method == "call.changed" {
            self.handle_call_changed(bus, event).await?;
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
        if self.state.approvals.contains_key(conversation_id) {
            let approval_events = self.drive_approvals(bus, now_ms).await?;
            self.handle_engine_events(bus, approval_events, seq, now_ms).await?;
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
        if self.is_stale_catchup_message(seq, message["hlc_ms"].as_u64(), now_ms) {
            eprintln!("agent host skipped a stale pre-reconnect message older than 180s");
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

    pub(crate) async fn set_bridge_facts(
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
            None,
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
                    let approval_tool = approval.tool.clone();
                    let approval_conv = conversation_id.clone();
                    let approval_dec = decision_id.clone();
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
                    if started {
                        self.notify_voice_approval_required(
                            &approval_conv,
                            &approval_dec,
                            &approval_tool,
                        );
                    }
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
        if crate::voice_call::is_voice_turn_message(delivery.message_id) {
            self.flush_voice_speech_deltas()?;
            self.handle_voice_turn_intents(
                delivery.conversation_id,
                delivery.message_id,
                &delivery.intents,
            );
            if !bridge {
                self.complete_resumed_task(bus, conversation, true).await?;
            }
            return Ok(());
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
        if crate::voice_call::is_voice_turn_message(message_id) {
            self.handle_voice_turn_failure(conversation_id, message_id, &reason.reply());
            if !bridge && *reason != crate::EngineFailure::Busy {
                self.complete_resumed_task(bus, conversation_id, false).await?;
            }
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

    pub(crate) async fn cancel_removed_conversations(
        &mut self,
        bus: &mut impl AgentBus,
        seq: u64,
        now_ms: u64,
    ) -> Result<()> {
        if let Some((active_call_id, active_conv_id)) = self.voice.active_call_and_conversation()
            && participant::conversation(bus, &self.state, &active_conv_id).await?.is_none()
        {
            self.voice.close_active().await;
            let _ = bus.request("call.hangup", json!({"call_id": active_call_id}), None).await;
        }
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

    async fn text_outputs(
        &mut self,
        bus: &mut impl AgentBus,
        reply: TextReply<'_>,
        conversation: &serde_json::Value,
        message: &serde_json::Value,
    ) -> Result<Vec<crate::checkpoint::Output>> {
        let TextReply { conversation_id, message_id, text, group, unsolicited } = reply;
        let index = self.engine.reply_index(conversation_id, message_id)?;
        if !group && !unsolicited {
            return participant::reply_outputs(
                bus,
                &self.state,
                conversation,
                message,
                text,
                index,
            )
            .await;
        }
        let mentions = if group {
            self.group_reply_mentions(bus, conversation_id, message_id).await?
        } else {
            Vec::new()
        };
        let (state, mentions) = (&self.state, mentions.as_slice());
        if unsolicited {
            let group = group.then_some(mentions);
            participant::unsolicited_outputs(state, conversation_id, message_id, text, index, group)
        } else {
            participant::group_outputs(state, conversation_id, message_id, text, index, mentions)
        }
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
            let reply = TextReply { conversation_id, message_id, text, group, unsolicited };
            self.text_outputs(bus, reply, &conversation, &message).await?
        } else if matches!(intents.first(), Some(Intent::CreateSurface(_))) {
            crate::runner_output::surface_outputs(
                conversation_id,
                &intents,
                &ramflux_protocol::SurfaceState::default(),
            )?
        } else if let Some(surface_id) = intents.first().and_then(Intent::surface_id) {
            self.existing_surface_outputs(bus, conversation_id, surface_id, &intents).await?
        } else {
            return Err(Error::State);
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

    async fn existing_surface_outputs(
        &self,
        bus: &mut impl AgentBus,
        conversation_id: &str,
        surface_id: &str,
        intents: &[Intent],
    ) -> Result<Vec<crate::checkpoint::Output>> {
        let view = bus
            .request(
                "surface.get",
                serde_json::json!({
                    "surface_id": surface_id,
                    "conversation_id": conversation_id,
                    "author_principal_id": self.state.principal_id,
                }),
                None,
            )
            .await?;
        if view.is_null() {
            return Err(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotFound));
        }
        if view["conversation_id"] != conversation_id
            || view["author_principal_id"] != self.state.principal_id
        {
            return Err(Error::Unauthorized);
        }
        if view["executor_device_id"] != self.state.device_id || view["is_action_executor"] != true
        {
            return Err(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotActionExecutor));
        }
        if view["out_of_sync"] == true {
            return Err(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::OutOfSync));
        }
        let initial = crate::runner_output::state_from_view(conversation_id, &view)?;
        crate::runner_output::surface_outputs(conversation_id, intents, &initial)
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
            // Keep the owner recovery RPC alive while agent events and polling make progress.
            // Cancelling it on every agent event would repeatedly abandon a journal page.
            let event = {
                let mut event = Box::pin(owner_event(owner));
                loop {
                    tokio::select! {
                        event = bus.next_event() => {
                            self.accept_bus_event(bus, event?).await?;
                        }
                        Some(signal) = self.voice.next_signal() => {
                            self.process_voice_signal(bus, signal, crate::bus::now_ms()).await?;
                        }
                        event = &mut event => break event,
                        _ = tick.tick() => {
                            let now_ms = crate::bus::now_ms();
                            if self.poll_backoff.is_active_at(now_ms) {
                                self.flush_held_posts().await?;
                            } else {
                                self.flush_held_owner(bus).await?;
                            }
                            if self.engine.job_poll_ready() {
                                self.poll(bus, now_ms).await?;
                            } else {
                                self.poll_with(bus, now_ms, false).await?;
                            }
                            self.drain_deferred(bus).await?;
                        }
                    }
                }
            };
            if let Some(frame) = event {
                let frame = frame?;
                match crate::runner_run_approval::forward(bus, &mut self.engine, &frame).await {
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

#[cfg(test)]
mod poll_backoff_tests {
    use super::*;
    use crate::bus::PollInboxOutcome;
    use crate::{Config, RuleEngine};
    use std::collections::VecDeque;

    struct ScriptedPollBus {
        poll_outcomes: VecDeque<Result<PollInboxOutcome>>,
        poll_calls: usize,
        request_calls: Vec<String>,
    }

    impl ScriptedPollBus {
        fn new(outcomes: impl IntoIterator<Item = Result<PollInboxOutcome>>) -> Self {
            Self {
                poll_outcomes: outcomes.into_iter().collect(),
                poll_calls: 0,
                request_calls: Vec::new(),
            }
        }
    }

    impl AgentBus for ScriptedPollBus {
        fn request(
            &mut self,
            method: &str,
            _body: serde_json::Value,
            _operation: Option<&str>,
        ) -> impl std::future::Future<Output = Result<serde_json::Value>> {
            self.request_calls.push(method.to_owned());
            std::future::ready(Ok(json!({
                "account_id": "agent-backoff-test",
                "device_id": "dev-1",
                "conversations": [],
                "head_seq": 1,
            })))
        }

        fn poll_inbox_receive(
            &mut self,
        ) -> impl std::future::Future<Output = Result<PollInboxOutcome>> {
            self.poll_calls += 1;
            std::future::ready(
                self.poll_outcomes.pop_front().unwrap_or(Ok(PollInboxOutcome::Ready)),
            )
        }

        fn next_event(&mut self) -> impl std::future::Future<Output = Result<LocalBusFrame>> {
            std::future::pending()
        }
    }

    fn test_host(dir: &std::path::Path) -> Result<AgentHost<RuleEngine>> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::Storage)?;
        }
        let config = Config {
            socket: dir.join("rfd.sock"),
            account_id: "agent-backoff-test".into(),
            state_file: dir.join("agent-state.json"),
            poll_interval_ms: 500,
            max_pending_turns: 4,
            engine: None,
            rules: vec![crate::Rule {
                pattern: "ping".into(),
                reply: "pong".into(),
                surface: None,
            }],
        };
        let engine = RuleEngine::new(&config)?;
        AgentHost::new(config, engine)
    }

    #[test]
    fn poll_backoff_scales_exponentially_with_bounded_jitter_and_caps_at_thirty_seconds() {
        let mut backoff = PollBackoff::default();
        let expected_raw = [500_u64, 1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000];
        let mut now_ms = 1_780_000_000_000_u64;
        for (idx, raw) in expected_raw.into_iter().enumerate() {
            let delay = backoff.record_transient(200, now_ms, "agent-1", "NetworkingPending");
            let low = (raw * 800 / 1_000).max(POLL_BACKOFF_MIN_BASE_MS / 2);
            let high = (raw * 1_200 / 1_000).min(POLL_BACKOFF_CAP_MS);
            assert!(
                (low..=high).contains(&delay),
                "step {}: delay {delay}ms outside jittered window [{low}..={high}]ms",
                idx + 1
            );
            assert_eq!(backoff.failures(), u32::try_from(idx + 1).unwrap_or(0));
            assert!(backoff.is_active_at(now_ms + delay - 1));
            assert!(!backoff.is_active_at(now_ms + delay));
            now_ms += delay + 10;
        }

        // Deterministic jitter spreads across distinct accounts at the same timestamp.
        let mut a = PollBackoff::default();
        let mut b = PollBackoff::default();
        let da = a.record_transient(1_000, 1_780_000_050_000, "agent-alpha", "NetworkingPending");
        let db = b.record_transient(1_000, 1_780_000_050_000, "agent-bravo", "NetworkingPending");
        assert_ne!(da, db, "jitter must desynchronize concurrent agent hosts on reconnect");
    }

    #[tokio::test]
    async fn offline_and_backpressure_polls_skip_redundant_bus_rpcs_reset_on_live_and_propagate_fatal()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut host = test_host(dir.path())?;
        let mut bus = ScriptedPollBus::new([
            Ok(PollInboxOutcome::Backoff("NetworkingPending")),
            Ok(PollInboxOutcome::Backoff("account_command_backpressure")),
            Ok(PollInboxOutcome::Ready),
            Ok(PollInboxOutcome::Backoff("NetworkingPending")),
            Err(Error::IdentityLost),
        ]);

        let t0 = 1_780_000_000_000_u64;
        host.poll(&mut bus, t0).await?;
        assert_eq!(bus.poll_calls, 1);
        assert_eq!(host.poll_backoff.failures(), 1);
        let wake_1 = host.poll_backoff.not_before_ms();
        assert!(wake_1 > t0);

        // Polling inside the active backoff window must issue ZERO bus RPCs!
        host.poll(&mut bus, wake_1 - 1).await?;
        assert_eq!(bus.poll_calls, 1, "active backoff window must suppress poll_inbox_receive");
        assert!(bus.request_calls.is_empty(), "backed-off tick must not queue follow-up bus RPCs");

        // Next due tick hits account_command_backpressure -> failures advances to 2.
        host.poll(&mut bus, wake_1).await?;
        assert_eq!(bus.poll_calls, 2);
        assert_eq!(host.poll_backoff.failures(), 2);
        let wake_2 = host.poll_backoff.not_before_ms();

        // A ready poll clears backoff immediately.
        host.poll(&mut bus, wake_2).await?;
        assert_eq!(bus.poll_calls, 3);
        assert_eq!(host.poll_backoff.failures(), 0);

        // Re-enter backoff, then verify `account.networking.changed` -> `"live"` resets immediately!
        host.poll(&mut bus, wake_2 + 100).await?;
        assert_eq!(host.poll_backoff.failures(), 1);
        let mut net_live = LocalBusFrame::request(
            "ev-net",
            Some("agent-backoff-test".into()),
            "v1",
            "account.networking.changed",
            json!({ "state": "live" }),
        );
        net_live.kind = LocalBusFrameKind::Event;
        net_live.seq = Some(2);
        host.apply(&mut bus, net_live, wake_2 + 150).await?;
        assert_eq!(
            host.poll_backoff.failures(),
            0,
            "live networking event must immediately clear poll_backoff"
        );

        // NEGATIVE CONTROL: Fatal IdentityLost (`AccountLocked`) is never masked by backoff!
        let err = host
            .poll(&mut bus, wake_2 + 151)
            .await
            .expect_err("IdentityLost must halt host immediately");
        assert!(matches!(err, Error::IdentityLost));
        Ok(())
    }
}
