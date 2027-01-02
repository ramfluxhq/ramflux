// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Typed rule planning and detached-provider events with human approval metadata.
use crate::{Config, Error, Result, Rule};
use ramflux_protocol::{
    AppendText, CATALOG_ID, DeleteSurface, EVENT_SCHEMA, EventFrame, Mutation, MutationMessage,
    SurfaceAction, SurfaceSnapshot, SurfaceState,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::borrow::Cow;
use std::fmt::Write as _;
use std::future::Future;

#[derive(Clone, Default, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Bounded failure classes; bridge failure notes are explicitly supplied by the peer.
pub enum EngineFailure {
    /// A bounded bridge failure note explicitly supplied by the peer.
    ProviderFailure {
        code: String,
        message: String,
    },
    AttachmentTooLarge,
    AttachmentInvalid,
    BridgeLost,
    PrxRestarted,
    #[default]
    Rejected,
    Busy,
    RequestTimeout,
    TurnTimeout,
    ApprovalUnavailable,
    ApprovalTimeout,
    ApprovalDeclined,
    /// PRX HTTP 429 `agent_busy`. `retry_after_secs` is the `Retry-After` delta-seconds header.
    AgentBusy {
        retry_after_secs: Option<u64>,
    },
    /// PRX HTTP 429 `agent_budget_exhausted`. `retry_after_secs` is the `Retry-After` header.
    AgentBudgetExhausted {
        retry_after_secs: Option<u64>,
    },
    /// PRX stayed unreachable until the submit retry deadline.
    PrxUnreachable,
    /// The user message is over PRX's 64 KiB `message` limit. Nothing was submitted.
    MessageTooLarge,
}
impl EngineFailure {
    /// Short visible status, or a bounded and inert bridge failure note.
    #[must_use]
    pub fn reply(&self) -> Cow<'static, str> {
        match self {
            Self::ProviderFailure { message, .. } => Cow::Owned(message.clone()),
            Self::AttachmentTooLarge => {
                Cow::Borrowed("Attachment not delivered. [attachment_too_large]")
            }
            Self::AttachmentInvalid => {
                Cow::Borrowed("Attachment not delivered. [attachment_invalid]")
            }
            Self::PrxRestarted => Cow::Borrowed(
                "The agent engine restarted before the turn completed. [prx_restarted]",
            ),
            Self::BridgeLost => Cow::Borrowed(
                "The agent bridge disconnected before the turn completed. [bridge_lost]",
            ),
            Self::Rejected => {
                Cow::Borrowed("The agent engine could not complete this request. [engine_rejected]")
            }
            Self::Busy => Cow::Borrowed(
                "The agent is waiting for the current turn or approval. [engine_busy]",
            ),
            Self::RequestTimeout => {
                Cow::Borrowed("The engine request timed out. [engine_request_timeout]")
            }
            Self::TurnTimeout => Cow::Borrowed("The agent turn timed out. [engine_turn_timeout]"),
            Self::ApprovalUnavailable => {
                Cow::Borrowed("The approval is expired or unavailable. [approval_unavailable]")
            }
            Self::ApprovalTimeout => {
                Cow::Borrowed("The approval request timed out. [approval_timeout]")
            }
            Self::ApprovalDeclined => {
                Cow::Borrowed("The requested operation was declined. [approval_declined]")
            }
            Self::AgentBusy { retry_after_secs } => admission_reply(
                "The agent is at its concurrency limit.",
                "agent_busy",
                *retry_after_secs,
            ),
            Self::AgentBudgetExhausted { retry_after_secs } => admission_reply(
                "The agent is over its daily cost limit.",
                "agent_budget_exhausted",
                *retry_after_secs,
            ),
            Self::PrxUnreachable => {
                Cow::Borrowed("The agent could not reach the engine. [prx_unreachable]")
            }
            Self::MessageTooLarge => Cow::Borrowed(
                "This message is over the 64 KiB limit and was not sent. [message_too_large]",
            ),
        }
    }
}

/// What an inbound message is relative to provider work already in the checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundDisposition {
    /// No parked or settled turn for this message.
    Fresh,
    /// The turn is waiting to be accepted by PRX.
    Parked,
    /// PRX already accepted the turn, or the host already recorded a terminal failure.
    Settled,
}

fn admission_reply(lead: &str, code: &str, retry_after_secs: Option<u64>) -> Cow<'static, str> {
    match retry_after_secs {
        Some(seconds) => Cow::Owned(format!("{lead} Retry after {seconds}s. [{code}]")),
        None => Cow::Owned(format!("{lead} [{code}]")),
    }
}

/// Authoritative, redacted PRX decision metadata bound into the human grant.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EngineApproval {
    pub tool: String,
    pub arguments_summary: serde_json::Value,
    pub effect: String,
    pub call_digest: String,
    pub deadline_ms: Option<u64>,
}

pub struct ConversationInput<'a> {
    pub conversation_id: &'a str,
    pub message_id: &'a str,
    pub text: &'a str,
}
pub struct EngineInput<'a> {
    pub conversation: ConversationInput<'a>,
    pub sender_display_name: &'a str,
    pub chat_kind: &'a str,
    pub mentioned: bool,
}
/// An action already accepted by rfd, plus the latest explicitly read surface snapshot.
pub struct ActionInput<'a> {
    pub action: &'a SurfaceAction,
    pub snapshot: &'a SurfaceSnapshot,
    pub closed: bool,
}
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Intent {
    ReplyText(String),
    CreateSurface(SurfaceSnapshot),
    AppendText(AppendText),
    ReplaceSurface(SurfaceSnapshot),
    CloseSurface(DeleteSurface),
}
impl Intent {
    pub(crate) fn surface_id(&self) -> Option<&str> {
        Some(match self {
            Self::ReplyText(_) => return None,
            Self::CreateSurface(s) | Self::ReplaceSurface(s) => &s.surface_id,
            Self::AppendText(a) => &a.surface_id,
            Self::CloseSurface(c) => &c.surface_id,
        })
    }
    pub(crate) fn frame(
        &self,
        conversation: &str,
        state: &SurfaceState,
    ) -> Result<(EventFrame, SurfaceState)> {
        if let Self::ReplaceSurface(snapshot) = self {
            let mut frame = state.resync_frame().map_err(|_| Error::State)?;
            frame.surface_version = state.version().checked_add(1).ok_or(Error::Limit)?;
            frame.new_surface_hash = String::new();
            frame.fallback_text = Some(snapshot.fallback_text.clone());
            frame.final_ = Some(snapshot.final_.clone());
            frame.closed = Some(snapshot.closed);
            frame.metadata.clone_from(&snapshot.metadata);
            frame.resync = Some(ramflux_protocol::Resync {
                a2ui: MutationMessage::new(Mutation::CreateSurface(snapshot.create())),
            });
            return state.prepare_event_and_apply(frame).map_err(|error| match error {
                ramflux_protocol::SurfaceReject::Limit => Error::Limit,
                _ => Error::State,
            });
        }
        let mut frame = EventFrame {
            schema: EVENT_SCHEMA.into(),
            conversation_id: conversation.into(),
            surface_version: state.version().checked_add(1).ok_or(Error::Limit)?,
            base_surface_hash: state.hash().map(str::to_owned),
            new_surface_hash: String::new(),
            fallback_text: None,
            close_reason: None,
            a2ui: None,
            append_text: None,
            resync: None,
            final_: None,
            closed: None,
            metadata: None,
        };
        match self {
            Self::CreateSurface(s) => {
                frame.a2ui = Some(MutationMessage::new(Mutation::CreateSurface(s.create())));
                frame.fallback_text = Some(s.fallback_text.clone());
            }
            Self::AppendText(a) => frame.append_text = Some(a.clone()),
            Self::CloseSurface(c) => {
                frame.a2ui = Some(MutationMessage::new(Mutation::DeleteSurface(c.clone())));
            }
            Self::ReplyText(_) | Self::ReplaceSurface(_) => return Err(Error::State),
        }
        state.prepare_event_and_apply(frame).map_err(|error| match error {
            ramflux_protocol::SurfaceReject::Limit => Error::Limit,
            _ => Error::State,
        })
    }
}
/// Reported tool-approval outcome; it does not itself grant execution authority.
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EngineApprovalOutcome {
    Approved,
    Denied,
    Expired,
    Cancelled,
}

/// Verified human custodian identity and direct conversation scope for group tool approvals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodianApprovalScope {
    pub owner_principal_id: String,
    pub owner_anchor: String,
    pub dm_conversation_id: String,
}

/// Identity copied from an SDK-admitted human decision, never from a peer outcome.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EngineApprovalDecider {
    pub principal_id: String,
    pub device_id: String,
}

#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineEvent {
    Intents {
        conversation_id: String,
        message_id: String,
        intents: Vec<Intent>,
    },
    ApprovalRequired {
        conversation_id: String,
        message_id: String,
        decision_id: String,
        approval: EngineApproval,
    },
    ApprovalResolved {
        conversation_id: String,
        message_id: String,
        decision_id: String,
        tool: String,
        outcome: EngineApprovalOutcome,
        reason: String,
        error_code: Option<String>,
        decided_at: u64,
        decider: Option<EngineApprovalDecider>,
    },
    VisibleFailure {
        conversation_id: String,
        message_id: String,
        reason: EngineFailure,
    },
}
/// One `POST /api/sessions/{id}/approvals/{approval_id}` outcome.
/// `code: None` is HTTP 200. A `Some` code is a typed PRX refusal.
pub struct RunApprovalPost {
    pub approval_id: String,
    pub run_id: String,
    pub decision: String,
    pub code: Option<String>,
    pub cause: Option<String>,
}

/// Real-time text delta emitted by a streaming provider (`reply.text`) for live TTS playback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpeechDelta {
    pub conversation_id: String,
    pub turn_id: String,
    pub message_id: String,
    pub text_delta: String,
    pub is_final: bool,
}

pub trait EngineProvider {
    /// Whether this output belongs to a peer-initiated turn rather than an RF input.
    /// # Errors
    /// Returns a checkpoint failure.
    fn unsolicited(&self, _conversation: &str, _message: &str) -> Result<bool> {
        Ok(false)
    }

    /// Submit with the account bus when the provider converts authenticated media.
    /// # Errors
    /// Returns admission, identity or provider failures.
    fn submit_with_bus<'a>(
        &'a mut self,
        _bus: &'a mut impl crate::AgentBus,
        _identity: &'a crate::Checkpoint,
        input: EngineInput<'a>,
        now_ms: u64,
    ) -> impl Future<Output = Result<Vec<EngineEvent>>> + 'a {
        self.submit(input, now_ms)
    }
    /// Drive queued file conversion outside the socket reader.
    /// # Errors
    /// Returns identity, storage or bus failures requiring host recovery.
    fn poll_with_bus<'a>(
        &'a mut self,
        _bus: &'a mut impl crate::AgentBus,
        now_ms: u64,
    ) -> impl Future<Output = Result<Vec<EngineEvent>>> + 'a {
        self.poll(now_ms)
    }
    /// Whether this provider admits authenticated attachments.
    fn accepts_attachments(&self) -> bool {
        false
    }
    /// Attach the existing checkpoint before starting background engine work.
    /// # Errors
    /// Returns a durable-state or engine startup refusal.
    fn attach_checkpoint(
        &mut self,
        _store: std::sync::Arc<crate::CheckpointStore>,
        _socket: &std::path::Path,
    ) -> Result<()> {
        Ok(())
    }
    /// Whether this provider uses the independent bridge journal rather than HTTP job pacing.
    fn is_bridge(&self) -> bool {
        false
    }
    /// Whether this provider accepts only authenticated direct text input.
    fn dm_text_only(&self) -> bool {
        false
    }
    /// Supply the authenticated sender projection without changing rule-engine inputs.
    /// # Errors
    /// Rejects malformed identity context.
    fn set_sender(&mut self, _sender: serde_json::Value) -> Result<()> {
        Ok(())
    }
    /// Stable output ordinal within one input turn.
    /// # Errors
    /// Returns a checkpoint error when the engine cannot read its output journal.
    fn reply_index(&self, _conversation: &str, _message: &str) -> Result<usize> {
        Ok(0)
    }
    /// Mentions asked for by the reply that [`Self::reply_index`] names, not yet roster-checked.
    /// # Errors
    /// Returns a checkpoint error when the engine cannot read its output journal.
    fn reply_mentions(&self, _conversation: &str, _message: &str) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    /// Atomically transfer a durable engine event into the runner's exact write-ahead output.
    /// # Errors
    /// Returns a checkpoint failure; false requests the ordinary runner save path.
    fn prepare_output(
        &mut self,
        _conversation: &str,
        _message: &str,
        _state: &crate::Checkpoint,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Window in milliseconds after which the provider no longer deduplicates a resubmitted
    /// message; older messages must not be submitted again. `None` means no such limit.
    #[must_use]
    fn dedup_window_ms(&self) -> Option<u64> {
        None
    }
    /// Whether a conversation has provider work that needs a busy hint rather than a new turn.
    #[must_use]
    fn is_busy(&self, _conversation_id: &str) -> bool {
        false
    }
    /// # Errors
    /// Reports provider failures without exposing input text.
    fn intents(&mut self, input: &ConversationInput<'_>) -> Result<Vec<Intent>>;
    /// Submit one accepted inbound message without waiting for a remote model turn.
    ///
    /// # Errors
    /// Rejects invalid provider state or exhausted bounds.
    fn submit<'a>(
        &'a mut self,
        input: EngineInput<'a>,
        _now_ms: u64,
    ) -> impl Future<Output = Result<Vec<EngineEvent>>> + 'a {
        async move {
            let conversation_id = input.conversation.conversation_id.to_owned();
            let message_id = input.conversation.message_id.to_owned();
            let intents = self.intents(&input.conversation)?;
            Ok((!intents.is_empty())
                .then_some(EngineEvent::Intents { conversation_id, message_id, intents })
                .into_iter()
                .collect())
        }
    }
    /// Poll detached provider work.
    ///
    /// # Errors
    /// Rejects corrupt provider state or exhausted bounds.
    fn poll(&mut self, _now_ms: u64) -> impl Future<Output = Result<Vec<EngineEvent>>> {
        async { Ok(Vec::new()) }
    }
    /// `false` while this engine must not spend another job-status request.
    /// Engines that do not share a remote quota stay ready on every call.
    fn job_poll_ready(&self) -> bool {
        true
    }
    /// `true` while an inbound turn is waiting to be accepted by the provider.
    #[must_use]
    fn has_parked_submit(&self) -> bool {
        false
    }
    /// Retry parked submits without spending a job-status request.
    ///
    /// # Errors
    /// Rejects corrupt provider state or exhausted bounds.
    fn poll_parked(&mut self, _now_ms: u64) -> impl Future<Output = Result<Vec<EngineEvent>>> {
        async { Ok(Vec::new()) }
    }
    /// Classify an inbound message against durable provider work.
    #[must_use]
    fn inbound_disposition(&self, _conversation_id: &str, _message_id: &str) -> InboundDisposition {
        InboundDisposition::Fresh
    }
    /// Attach the bus sequence to a turn parked by the submit that just ran.
    fn bind_submission_seq(&mut self, _conversation_id: &str, _message_id: &str, _seq: u64) {}
    /// `true` while a parked submit must keep this bus sequence uncommitted.
    #[must_use]
    fn cursor_held(&self, _seq: u64) -> bool {
        false
    }
    /// `true` when this later bus sequence should wait until the parked submit settles.
    #[must_use]
    fn defer_while_held(&self, _seq: u64) -> bool {
        false
    }
    /// Bus sequences whose parked submits were accepted or terminally failed since the last take.
    #[must_use]
    fn take_committed_seqs(&mut self) -> Vec<u64> {
        Vec::new()
    }
    /// Apply a human-authenticated approval decision.
    ///
    /// # Errors
    /// Rejects unknown or stale provider decisions.
    fn decide<'a>(
        &'a mut self,
        _conversation_id: &'a str,
        _message_id: &'a str,
        _decision_id: &'a str,
        _approved: bool,
        _now_ms: u64,
    ) -> impl Future<Output = Result<()>> + 'a {
        async { Err(Error::State) }
    }
    /// Whether decisions require the accepted RF grant and task provenance.
    fn signed_bridge_approvals(&self) -> bool {
        false
    }
    /// Recorded bridge receipt: accepted, unavailable, or still awaiting a decision/receipt.
    /// # Errors
    /// Returns a checkpoint read failure.
    fn approval_result(&self, _scope: (&str, &str, &str)) -> Result<Option<bool>> {
        Ok(None)
    }
    /// Apply a signed-task decision with its authenticated RF read projections.
    /// # Errors
    /// Rejects mismatched grants, actors, expired requests or unavailable waiters.
    fn decide_task<'a>(
        &'a mut self,
        scope: (&'a str, &'a str, &'a str),
        approved: bool,
        _task: &'a serde_json::Value,
        _grants: &'a serde_json::Value,
        now_ms: u64,
    ) -> impl Future<Output = Result<()>> + 'a {
        self.decide(scope.0, scope.1, scope.2, approved, now_ms)
    }
    /// Install current owner-read agent policy before the bridge socket starts.
    /// # Errors
    /// Rejects missing, readonly or disabled agent policy.
    fn configure_authorization(
        &mut self,
        _record: &ramflux_protocol::message::AgentRecord,
    ) -> Result<()> {
        Ok(())
    }
    /// Bind the verified human custodian and 1:1 owner-agent DM scope for group tool approvals.
    /// # Errors
    /// Rejects empty or malformed custodian identifiers.
    fn configure_custodian_scope(&mut self, _scope: CustodianApprovalScope) -> Result<()> {
        Ok(())
    }
    /// Cancel detached work after conversation access is removed.
    ///
    /// # Errors
    /// Reports only invalid local provider state; remote cancellation is best effort.
    fn cancel<'a>(
        &'a mut self,
        _conversation_id: &'a str,
    ) -> impl Future<Output = Result<()>> + 'a {
        async { Ok(()) }
    }
    /// Queue a bridge `turn.cancel` for the one running turn in `conversation_id`.
    /// `turn_id` limits the stop to that turn. A turn that has not started is left queued.
    ///
    /// # Errors
    /// Rejects corrupt provider state. `Ok(false)` means nothing was running.
    fn stop_turn<'a>(
        &'a mut self,
        _conversation_id: &'a str,
        _turn_id: Option<&'a str>,
    ) -> impl Future<Output = Result<bool>> + 'a {
        async { Ok(false) }
    }
    /// Drain `agent.progress` bodies produced since the last poll.
    ///
    /// # Errors
    /// Rejects corrupt provider state.
    fn pending_progress(&mut self) -> Result<Vec<serde_json::Value>> {
        Ok(Vec::new())
    }
    /// Acknowledge one progress row only after the SDK accepted it.
    /// # Errors
    /// Returns a durable-state failure.
    fn acknowledge_progress(&mut self, _note: &serde_json::Value) -> Result<()> {
        Ok(())
    }

    /// `{stopped:false, reason:"no_running_turn"}` notices from `turn.cancel`.
    ///
    /// # Errors
    /// Rejects corrupt provider state.
    fn take_stop_notices(&mut self) -> Result<Vec<serde_json::Value>> {
        Ok(Vec::new())
    }
    /// Real-time streaming speech deltas emitted by the provider since the last drain.
    ///
    /// # Errors
    /// Rejects corrupt provider state.
    fn take_speech_deltas(&mut self) -> Result<Vec<SpeechDelta>> {
        Ok(Vec::new())
    }
    /// Forward one accepted surface action to the bridge. The default provider keeps it local.
    ///
    /// # Errors
    /// Rejects an action the provider cannot address.
    fn forward_surface_action(
        &mut self,
        _action: &SurfaceAction,
        _principal: &str,
        _device: &str,
        _prx_surface_id: &str,
    ) -> Result<()> {
        Ok(())
    }
    /// Restore provider-owned durable state from the agent-host checkpoint.
    ///
    /// # Errors
    /// Rejects state belonging to another provider or invalid bounded data.
    fn restore(&mut self, state: Option<&serde_json::Value>) -> Result<()> {
        if state.is_some_and(|state| !state.is_null()) {
            return Err(Error::State);
        }
        Ok(())
    }
    /// Return provider state suitable for the token-free host checkpoint.
    ///
    /// # Errors
    /// Rejects state that cannot be serialized safely.
    fn checkpoint(&self) -> Result<Option<serde_json::Value>> {
        Ok(None)
    }
    /// Conversations with provider sessions or detached work that require revocation cleanup.
    #[must_use]
    fn active_conversations(&self) -> Vec<String> {
        Vec::new()
    }
    /// Retire one durably handled provider event.
    ///
    /// # Errors
    /// Rejects an acknowledgement that conflicts with provider state.
    fn acknowledge(&mut self, _event: &EngineEvent) -> Result<()> {
        Ok(())
    }
    /// Erase every agent's turns in the provider session mapped to this conversation.
    /// The default provider has no session.
    ///
    /// # Errors
    /// Rejects only corrupt local provider state. A remote refusal is not fatal.
    fn erase_history<'a>(
        &'a mut self,
        _conversation_id: &'a str,
    ) -> impl Future<Output = Result<()>> + 'a {
        async { Ok(()) }
    }
    /// Bridge engines record deletion and presence on the socket. Other engines do not.
    fn bridge_lifecycle(&self) -> bool {
        false
    }
    /// Chat projection consumed by the next `submit`. Engines that ignore it return success.
    ///
    /// # Errors
    /// Rejects a projection this engine cannot store.
    fn set_inbound_facts(
        &mut self,
        _chat: serde_json::Value,
        _reply_to: Option<String>,
        _group_sequence: Option<u64>,
        _group_post: Option<String>,
    ) -> Result<()> {
        Ok(())
    }
    /// Metadata for the next group context input, without file authority.
    ///
    /// # Errors
    /// Rejects metadata that cannot be represented within the bridge bounds.
    fn set_context_attachments(&mut self, _files: &[serde_json::Value]) -> Result<()> {
        Ok(())
    }
    /// Discard context not yet forwarded for an authenticated group tombstone.
    ///
    /// # Errors
    /// Returns a durable queue failure. No remote deletion is emitted.
    fn drop_unsent_group_context(&mut self, _group: &str, _post: &str) -> Result<()> {
        Ok(())
    }
    /// Queue `inbound.message_deleted`. The default engine has no bridge socket.
    ///
    /// # Errors
    /// Rejects a sender or checkpoint the bridge cannot store.
    fn delete_message<'a>(
        &'a mut self,
        _conversation_id: &'a str,
        _message_id: &'a str,
        _deleted_by: &'a serde_json::Value,
        _now_ms: u64,
    ) -> impl Future<Output = Result<()>> + 'a {
        async { Ok(()) }
    }
    /// Queue `inbound.control`. `agent_offline` waits out the request budget before returning.
    ///
    /// # Errors
    /// Rejects an unknown kind or a checkpoint failure.
    fn bridge_control<'a>(
        &'a mut self,
        _conversation_id: &'a str,
        _kind: &'a str,
        _now_ms: u64,
        _seq: u64,
    ) -> impl Future<Output = Result<()>> + 'a {
        async { Ok(()) }
    }
    /// Queue `agent_online` when offline is still the newest presence row.
    ///
    /// # Errors
    /// Rejects a checkpoint failure.
    fn bridge_online_after_unlock(
        &mut self,
        _now_ms: u64,
    ) -> impl Future<Output = Result<()>> + '_ {
        async { Ok(()) }
    }
    /// Post one owner decision for a PRX run approval.
    ///
    /// # Errors
    /// The default provider has no PRX client.
    fn post_run_approval<'a>(
        &'a mut self,
        _session: &'a str,
        _approval_id: &'a str,
        _decision: &'a str,
    ) -> impl Future<Output = Result<RunApprovalPost>> + 'a {
        async { Err(Error::EngineRejected) }
    }
    /// # Errors
    /// Rejects invalid plans. The default provider has no action behavior.
    fn action(&mut self, _input: &ActionInput<'_>) -> Result<Vec<Intent>> {
        Ok(Vec::new())
    }
}
pub struct RuleEngine {
    rules: Vec<Rule>,
}
impl RuleEngine {
    /// # Errors
    /// Rejects configurations exceeding the host's finite rule/reply bounds.
    pub fn new(config: &Config) -> Result<Self> {
        config.validate()?;
        Ok(Self { rules: config.rules.clone() })
    }
}
impl EngineProvider for RuleEngine {
    fn intents(&mut self, input: &ConversationInput<'_>) -> Result<Vec<Intent>> {
        let Some(rule) = self.rules.iter().find(|rule| input.text.trim() == rule.pattern) else {
            return Ok(Vec::new());
        };
        let Some(surface) = &rule.surface else {
            return Ok(vec![Intent::ReplyText(rule.reply.clone())]);
        };
        let random = ramflux_sdk::new_surface_message_id().map_err(|_| Error::State)?;
        let suffix = random.bytes().try_fold(String::new(), |mut suffix, byte| {
            write!(suffix, "{byte:02x}").map_err(|_| Error::State)?;
            Ok::<_, Error>(suffix)
        })?;
        let id = format!("agent_{suffix}");
        let mut components = vec![
            json!({"id":"root","component":"Column","children":["reply","result"]}),
            json!({"id":"reply","component":"Text","text":{"@path":"/reply"}}),
            json!({"id":"result","component":"Text","text":{"@path":"/result"}}),
        ];
        let mut children = vec![json!("reply"), json!("result")];
        for (index, choice) in surface.choices.iter().enumerate() {
            let button = format!("choice{index}");
            let label = format!("label{index}");
            children.push(json!(button));
            components.push(json!({"id":button,"component":"Button","child":label,"action":{"event":{"name":choice.id,"context":{"decision":choice.id}}}}));
            components.push(json!({"id":label,"component":"Text","text":choice.label}));
        }
        let root = components
            .first_mut()
            .and_then(serde_json::Value::as_object_mut)
            .ok_or(Error::State)?;
        root.insert("children".into(), json!(children));
        let content = SurfaceSnapshot {
            surface_id: id.clone(),
            catalog_id: CATALOG_ID.into(),
            fallback_text: rule.reply.clone(),
            metadata: None,
            components,
            data_model: json!({"reply":"","result":"","rule":rule.pattern,"agent_host":"ramflux.agent.rule.v1"}),
            final_: Vec::new(),
            closed: false,
        };
        let mut intents = vec![Intent::CreateSurface(content)];
        let mut parts = chunks(&rule.reply, surface.chunk_bytes);
        if parts.is_empty() {
            parts.push("");
        }
        for (index, part) in parts.iter().enumerate() {
            intents.push(Intent::AppendText(AppendText {
                surface_id: id.clone(),
                path: "/reply".into(),
                delta: (*part).into(),
                final_: index + 1 == parts.len(),
            }));
        }
        if surface.choices.is_empty() {
            intents.push(Intent::CloseSurface(DeleteSurface { surface_id: id }));
        }
        Ok(intents)
    }
    fn action(&mut self, input: &ActionInput<'_>) -> Result<Vec<Intent>> {
        if input.closed
            || input.snapshot.catalog_id != CATALOG_ID
            || input.snapshot.data_model.get("agent_host").and_then(serde_json::Value::as_str)
                != Some("ramflux.agent.rule.v1")
        {
            return Ok(Vec::new());
        }
        let Some(rule) = self.rules.iter().find(|rule| {
            input.snapshot.data_model.get("rule").and_then(serde_json::Value::as_str)
                == Some(rule.pattern.as_str())
        }) else {
            return Ok(Vec::new());
        };
        let Some(surface) = &rule.surface else {
            return Ok(Vec::new());
        };
        let Some(choice) =
            surface.choices.iter().find(|choice| choice.id == input.action.action_id())
        else {
            return Ok(Vec::new());
        };
        let result = format!("You chose {}.", choice.label);
        let mut snapshot = input.snapshot.clone();
        let root = snapshot
            .components
            .iter_mut()
            .find(|c| c.get("id").and_then(serde_json::Value::as_str) == Some("root"))
            .ok_or(Error::State)?;
        if let Some(map) = root.as_object_mut() {
            map.insert("children".into(), json!(["reply", "result"]));
        }
        snapshot.components.retain(|c| {
            matches!(
                c.get("id").and_then(serde_json::Value::as_str),
                Some("root" | "reply" | "result")
            )
        });
        let model = snapshot.data_model.as_object_mut().ok_or(Error::State)?;
        model.insert("result".into(), json!(result));
        snapshot.fallback_text = result;
        let mut intents = if &snapshot == input.snapshot {
            Vec::new()
        } else {
            vec![Intent::ReplaceSurface(snapshot)]
        };
        if surface.close_on_action {
            intents.push(Intent::CloseSurface(DeleteSurface {
                surface_id: input.snapshot.surface_id.clone(),
            }));
        }
        Ok(intents)
    }
}

pub(crate) fn chunks(text: &str, bytes: usize) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut tail = text;
    while !tail.is_empty() {
        let mut end = tail.len().min(bytes.max(4));
        while !tail.is_char_boundary(end) {
            end -= 1;
        }
        parts.push(&tail[..end]);
        tail = &tail[end..];
    }
    parts
}

#[cfg(test)]
mod surface_intent_tests {
    use super::*;

    #[test]
    fn replacement_hash_uses_the_canonical_pruned_component_order()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let snapshot = SurfaceSnapshot {
            surface_id: "surface".into(),
            catalog_id: CATALOG_ID.into(),
            fallback_text: "Working".into(),
            metadata: None,
            components: vec![
                json!({"id":"root","component":"Column","children":["label"]}),
                json!({"id":"label","component":"Text","text":{"@path":"/text"}}),
            ],
            data_model: json!({"text":"old"}),
            final_: Vec::new(),
            closed: false,
        };
        let (frame, prepared) =
            Intent::CreateSurface(snapshot).frame("conversation", &SurfaceState::default())?;
        let initial = SurfaceState::default()
            .apply(&ramflux_protocol::SurfaceEvent::from_wire_bytes(&frame.wire_bytes()?)?)?;
        assert_eq!(prepared, initial, "prepared create must match independent wire admission");
        let mut replacement = initial.content().ok_or("initial snapshot")?.clone();
        replacement.components.reverse();
        replacement
            .data_model
            .as_object_mut()
            .ok_or("model object")?
            .insert("text".into(), json!("new"));
        let (frame, prepared) =
            Intent::ReplaceSurface(replacement).frame("conversation", &initial)?;
        let committed = initial
            .apply(&ramflux_protocol::SurfaceEvent::from_wire_bytes(&frame.wire_bytes()?)?)?;
        assert_eq!(
            prepared, committed,
            "prepared replacement must match independent wire admission"
        );
        assert_eq!(
            committed.content().ok_or("replacement")?.data_model.get("text"),
            Some(&json!("new")),
            "unordered component definitions must not produce an invalid replacement commitment"
        );
        assert_eq!(
            committed.hash(),
            Some(frame.new_surface_hash.as_str()),
            "the sender and recipient hash the same canonical signed base"
        );
        Ok(())
    }
}
