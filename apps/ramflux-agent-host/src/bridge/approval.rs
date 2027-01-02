// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Turn-bound bridge approvals and their durable, single-choice decision outbox.
use super::wire;
use crate::{EngineApprovalOutcome, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The expiry is a protocol value: null means the PRX ask has no expiry.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub conversation_id: String,
    pub turn_id: String,
    pub approval_id: String,
    pub tool_name: String,
    pub arguments_redacted: Value,
    pub args_hash: String,
    pub risk: String,
    pub expires_at_ms: Option<u64>,
    pub rationale: Option<String>,
}

impl Request {
    pub(super) fn parse(params: &Value) -> Result<Self> {
        let request: Self =
            serde_json::from_value(params.clone()).map_err(|_| Error::EngineRejected)?;
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<()> {
        if !identifier(&self.conversation_id)
            || !identifier(&self.turn_id)
            || !identifier(&self.approval_id)
            || !identifier(&self.tool_name)
            || self.args_hash.len() != 64
            || !self.args_hash.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            || !matches!(self.risk.as_str(), "low" | "medium" | "high")
        {
            return Err(Error::EngineRejected);
        }
        Ok(())
    }

    pub(super) fn expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|deadline| now_ms >= deadline)
    }

    /// Bind the complete remote operation identity into the fresh RF grant.
    /// Redacted arguments are a preview; the remote full-argument hash is authoritative.
    fn grant_arguments(&self, account: &str, message: &str, task_conversation: &str) -> Value {
        json!({
            "account_id":account,
            "conversation_id":task_conversation,
            "message_id":message,
            "turn_id":self.turn_id,
            "approval_id":self.approval_id,
            "pending_tool":self.tool_name,
            "arguments_summary":self.arguments_redacted,
            "args_hash":self.args_hash,
            "risk":self.risk,
            "deadline_ms":self.expires_at_ms,
        })
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Sender {
    pub principal_id: String,
    pub device_id: String,
    pub kind: String,
    pub display_name: Option<String>,
    pub trust: String,
    pub is_self: bool,
}

impl Sender {
    fn valid_human(&self) -> bool {
        identifier(&self.principal_id)
            && identifier(&self.device_id)
            && self.kind == "human"
            && self.trust == "verified"
    }

    /// Read provenance from an SDK-accepted grant returned by authenticated `grant.list`.
    /// Signature and task evidence admission remain the existing SDK's responsibility.
    pub(super) fn from_grant(
        record: &ramflux_sdk::LocalMcpGrantRecord,
        binding: &GrantBinding,
        task: &Value,
        conversation: &str,
        now_ms: u64,
        expected_hash: &str,
    ) -> Result<Self> {
        let body = &record.signing_body;
        let bound = body.task_binding.as_ref().ok_or(Error::Unauthorized)?;
        let now = i64::try_from(now_ms / 1000).map_err(|_| Error::State)?;
        let requester = task.pointer("/actors/requester").ok_or(Error::Unauthorized)?;
        let decision = task.get("approval_decisions").and_then(Value::as_array).and_then(|rows| {
            rows.iter().find(|row| {
                row.get("grant_id").and_then(Value::as_str) == Some(binding.grant.as_str())
                    && row.get("status").and_then(Value::as_str) == Some("approved")
                    && row.get("decision_id").and_then(Value::as_str)
                        == Some(body.approval_id.as_str())
                    && row.pointer("/task_binding/task_id").and_then(Value::as_str)
                        == Some(binding.task.as_str())
                    && row.pointer("/task_binding/step_id").and_then(Value::as_str)
                        == Some(binding.step.as_str())
            })
        });
        if decision.is_none()
            || !binding.valid()
            || record.grant_id != binding.grant
            || body.grant_id != binding.grant
            || body.server_id != crate::runner_approval::MCP_SERVER_ID
            || body.tool_name != crate::runner_approval::MCP_TOOL_NAME
            || record.state.server_id != body.server_id
            || record.state.tool_name != body.tool_name
            || record.state.tool_scope != body.tool_scope
            || record.state.registry_hash != body.registry_hash
            || record.state.tool_manifest_set_hash != body.tool_manifest_set_hash
            || record.state.full_delegation
            || !record.state.allowed_capabilities.contains(&body.capability)
            || bound.conversation_id != conversation
            || bound.task_id != binding.task
            || bound.step_id != binding.step
            || task.get("task_id").and_then(Value::as_str) != Some(binding.task.as_str())
            || task.get("conversation_id").and_then(Value::as_str) != Some(conversation)
            || task.get("assignee").and_then(Value::as_str) != Some(bound.assignee.as_str())
            || requester.get("principal_id").and_then(Value::as_str)
                != Some(bound.requester.as_str())
            || requester.get("actor_kind_verified").and_then(Value::as_bool) != Some(true)
            || requester.get("actor_kind").and_then(Value::as_str) != Some("human")
            || !body.single_use
            || body.full_delegation
            || body.arguments_hash.as_deref() != Some(expected_hash)
            || body.expires_at <= now
            || record.state.expires_at <= now
            || record.state.revoked
            || record.signature.is_empty()
        {
            return Err(Error::Unauthorized);
        }
        let actor = Self {
            principal_id: bound.requester.clone(),
            device_id: record.signed_by_device_id.clone(),
            kind: "human".into(),
            trust: "verified".into(),
            is_self: false,
            display_name: None,
        };
        if !actor.valid_human() {
            return Err(Error::Unauthorized);
        }
        Ok(actor)
    }
}

impl Sender {
    fn from_receipt(
        row: &Value,
        binding: &GrantBinding,
        task: &Value,
        conversation: &str,
        now_ms: u64,
        hash: &str,
    ) -> Result<Self> {
        let requester = task.pointer("/actors/requester").ok_or(Error::Unauthorized)?;
        let bound = row.get("task_binding").ok_or(Error::Unauthorized)?;
        let actor = Self {
            principal_id: wire::field(
                row.get("decider").ok_or(Error::Unauthorized)?,
                "principal_id",
            )?
            .into(),
            device_id: wire::field(row.get("decider").ok_or(Error::Unauthorized)?, "device_id")?
                .into(),
            kind: "human".into(),
            trust: "verified".into(),
            is_self: false,
            display_name: None,
        };
        let now = i64::try_from(now_ms / 1000).map_err(|_| Error::State)?;
        if row.get("status").and_then(Value::as_str) != Some("denied")
            || row.get("delivery_state").and_then(Value::as_str) != Some("applied")
            || row.get("reason_code") != Some(&Value::Null)
            || row.get("arguments_hash").and_then(Value::as_str) != Some(hash)
            || row.get("expires_at").and_then(Value::as_i64).is_none_or(|at| at <= now)
            || row.get("grant_id").and_then(Value::as_str) != Some(binding.grant.as_str())
            || bound.get("conversation_id").and_then(Value::as_str) != Some(conversation)
            || bound.get("task_id").and_then(Value::as_str) != Some(binding.task.as_str())
            || bound.get("step_id").and_then(Value::as_str) != Some(binding.step.as_str())
            || bound.get("requester").and_then(Value::as_str) != Some(actor.principal_id.as_str())
            || task.get("conversation_id").and_then(Value::as_str) != Some(conversation)
            || task.get("assignee") != bound.get("assignee")
            || requester.get("principal_id").and_then(Value::as_str)
                != Some(actor.principal_id.as_str())
            || requester.get("actor_kind_verified").and_then(Value::as_bool) != Some(true)
            || requester.get("actor_kind").and_then(Value::as_str) != Some("human")
            || !actor.valid_human()
        {
            return Err(Error::Unauthorized);
        }
        Ok(actor)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Choice {
    Approved,
    Denied,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct GrantBinding {
    #[serde(rename = "task_id")]
    pub task: String,
    #[serde(rename = "step_id")]
    pub step: String,
    #[serde(rename = "grant_id")]
    pub grant: String,
}

impl GrantBinding {
    fn valid(&self) -> bool {
        identifier(&self.task) && identifier(&self.step) && identifier(&self.grant)
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    pub conversation_id: String,
    pub approval_id: String,
    #[serde(rename = "decision")]
    pub choice: Choice,
    pub grant_id: String,
    pub decided_by: Sender,
    pub decided_at_ms: u64,
    pub idempotency_key: String,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Pending,
    Ready,
    Matched,
    Unavailable,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    pub request: Request,
    pub message_id: String,
    reply_boundary: usize,
    ordinal: u64,
    fingerprint: String,
    binding: Option<GrantBinding>,
    decision: Option<Decision>,
    phase: Phase,
    announced: bool,
}

impl Pending {
    pub(super) fn waiting(&self) -> bool {
        self.phase == Phase::Pending
    }

    pub(super) fn bind(&mut self, binding: GrantBinding) -> Result<()> {
        if !binding.valid() || self.phase != Phase::Pending {
            return Err(Error::State);
        }
        if let Some(old) = &self.binding {
            return if old == &binding { Ok(()) } else { Err(Error::Unauthorized) };
        }
        self.binding = Some(binding);
        Ok(())
    }

    /// Called only after the existing signed-task path verifies a fresh bound decision.
    /// A display-only `agent.approval` row must not call this method on its own.
    pub(super) fn choose(
        &mut self,
        binding: &GrantBinding,
        choice: Choice,
        actor: Sender,
        now_ms: u64,
    ) -> Result<()> {
        if self.binding.as_ref() != Some(binding) || !actor.valid_human() {
            return Err(Error::Unauthorized);
        }
        if self.phase == Phase::Unavailable {
            return Err(Error::EngineRejected);
        }
        if let Some(old) = &self.decision {
            return if old.choice == choice && old.decided_by == actor {
                Ok(())
            } else {
                Err(Error::EngineRejected)
            };
        }
        if self.phase != Phase::Pending || self.request.expired(now_ms) {
            return Err(Error::EngineRejected);
        }
        let key = wire::digest(&json!({
            "request":self.fingerprint,"grant_id":binding.grant,
            "decision":choice,"decided_by":actor,
        }))?;
        self.decision = Some(Decision {
            conversation_id: self.request.conversation_id.clone(),
            approval_id: self.request.approval_id.clone(),
            choice,
            grant_id: binding.grant.clone(),
            decided_by: actor,
            decided_at_ms: now_ms,
            idempotency_key: key,
        });
        self.phase = Phase::Ready;
        Ok(())
    }

    pub(super) fn outgoing(&self) -> Option<&Decision> {
        (self.phase == Phase::Ready).then_some(self.decision.as_ref()).flatten()
    }

    fn receipt(&mut self, result: &Value) -> Result<()> {
        if result.get("ok").and_then(Value::as_bool) == Some(false) {
            self.phase = Phase::Unavailable;
            return Ok(());
        }
        if self.phase == Phase::Unavailable {
            return Ok(());
        }
        if self.phase == Phase::Matched {
            return if result.get("ok").and_then(Value::as_bool) == Some(true) {
                Ok(())
            } else {
                Err(Error::EngineRejected)
            };
        }
        if self.phase != Phase::Ready {
            return Err(Error::State);
        }
        self.phase = match result.get("ok").and_then(Value::as_bool) {
            Some(true) => Phase::Matched,
            Some(false) => Phase::Unavailable,
            None => return Err(Error::EngineRejected),
        };
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolutionFrame {
    conversation_id: String,
    turn_id: String,
    approval_id: String,
    outcome: EngineApprovalOutcome,
    reason: String,
}

fn parse_resolution(params: &Value) -> Result<ResolutionFrame> {
    let frame: ResolutionFrame =
        serde_json::from_value(params.clone()).map_err(|_| Error::EngineRejected)?;
    if !identifier(&frame.conversation_id)
        || !identifier(&frame.turn_id)
        || !identifier(&frame.approval_id)
        || !matches!(frame.reason.as_str(), "host_decision" | "deadline" | "request_refused")
    {
        return Err(Error::EngineRejected);
    }
    Ok(frame)
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Resolution {
    outcome: EngineApprovalOutcome,
    reason: String,
    error_code: Option<String>,
    decided_at: u64,
    ready: bool,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Chosen {
    choice: Choice,
    decider: crate::EngineApprovalDecider,
}

impl Chosen {
    fn from_decision(decision: &Decision) -> Self {
        Self {
            choice: decision.choice,
            decider: crate::EngineApprovalDecider {
                principal_id: decision.decided_by.principal_id.clone(),
                device_id: decision.decided_by.device_id.clone(),
            },
        }
    }

    fn decider_for(&self, outcome: EngineApprovalOutcome) -> Option<crate::EngineApprovalDecider> {
        match (self.choice, outcome) {
            (Choice::Approved, EngineApprovalOutcome::Approved)
            | (Choice::Denied, EngineApprovalOutcome::Denied) => Some(self.decider.clone()),
            _ => None,
        }
    }
}

/// Minimal card facts survive turn handoff; grant bodies and argument previews do not.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Card {
    conversation: String,
    turn: String,
    message: String,
    tool: String,
    ordinal: u64,
    chosen: Option<Chosen>,
    resolution: Option<Resolution>,
    announced: bool,
}

impl Card {
    fn validate(&self, next: u64) -> Result<()> {
        if !identifier(&self.conversation)
            || !identifier(&self.turn)
            || !identifier(&self.message)
            || !identifier(&self.tool)
            || self.ordinal == 0
            || self.ordinal > next
            || self.announced && self.resolution.as_ref().is_none_or(|resolution| !resolution.ready)
            || self.resolution.as_ref().is_some_and(|resolution| {
                !identifier(&resolution.reason)
                    || resolution.decided_at == 0
                    || resolution.decided_at > 9_007_199_254_740_991
                    || resolution.error_code.as_ref().is_some_and(|code| {
                        *code != resolution.reason
                            || resolution.outcome != EngineApprovalOutcome::Cancelled
                    })
                    || matches!(
                        resolution.outcome,
                        EngineApprovalOutcome::Approved | EngineApprovalOutcome::Denied
                    ) && self
                        .chosen
                        .as_ref()
                        .and_then(|chosen| chosen.decider_for(resolution.outcome))
                        .is_none()
            })
            || self.chosen.as_ref().is_some_and(|chosen| {
                !identifier(&chosen.decider.principal_id) || !identifier(&chosen.decider.device_id)
            })
        {
            return Err(Error::State);
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cancellation {
    pub conversation: String,
    pub turn: String,
}

/// Serialized inside the bridge's existing atomic checkpoint transaction.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    pending: BTreeMap<String, Pending>,
    next: u64,
    cancellations: BTreeMap<String, Cancellation>,
    cards: BTreeMap<String, Card>,
}

impl State {
    /// Validate restored data before exposing any decision to the socket writer.
    pub(super) fn validate(&self, account: &str) -> Result<()> {
        if !identifier(account) {
            return Err(Error::State);
        }
        if self.cancellations.iter().any(|(key, scope)| {
            !identifier(&scope.turn)
                || !identifier(&scope.conversation)
                || *key != super::outbox::State::key(&scope.conversation, &scope.turn)
        }) {
            return Err(Error::State);
        }
        for (id, card) in &self.cards {
            if !identifier(id) {
                return Err(Error::State);
            }
            card.validate(self.next)?;
        }
        let mut ordinals = BTreeSet::new();
        for (id, pending) in &self.pending {
            pending.request.validate()?;
            let card = self.cards.get(id).ok_or(Error::State)?;
            if card.conversation != pending.request.conversation_id
                || card.turn != pending.request.turn_id
                || card.message != pending.message_id
                || card.ordinal != pending.ordinal
                || card.chosen != pending.decision.as_ref().map(Chosen::from_decision)
            {
                return Err(Error::State);
            }
            let fingerprint = wire::digest(&json!({
                "account":account,"message":pending.message_id,"request":pending.request,
            }))?;
            if pending.ordinal == 0
                || pending.ordinal > self.next
                || !ordinals.insert(pending.ordinal)
                || *id != pending.request.approval_id
                || !identifier(&pending.message_id)
                || pending.fingerprint != fingerprint
                || pending.binding.as_ref().is_some_and(|binding| !binding.valid())
                || matches!(pending.phase, Phase::Ready | Phase::Matched)
                    && pending.decision.is_none()
                || pending.phase == Phase::Pending && pending.decision.is_some()
            {
                return Err(Error::State);
            }
            if let Some(decision) = &pending.decision {
                let binding = pending.binding.as_ref().ok_or(Error::State)?;
                let expected = wire::digest(&json!({
                    "request":pending.fingerprint,"grant_id":binding.grant,
                    "decision":decision.choice,"decided_by":decision.decided_by,
                }))?;
                if decision.conversation_id != pending.request.conversation_id
                    || decision.approval_id != *id
                    || decision.grant_id != binding.grant
                    || !decision.decided_by.valid_human()
                    || pending.request.expired(decision.decided_at_ms)
                    || decision.idempotency_key != expected
                {
                    return Err(Error::State);
                }
            }
        }
        Ok(())
    }

    /// The transport persists the enclosing journal before acknowledging the request.
    pub(super) fn receive(
        &mut self,
        account: &str,
        message: &str,
        reply_boundary: usize,
        request: Request,
    ) -> Result<()> {
        request.validate()?;
        if self.cards.get(&request.approval_id).is_some_and(|card| card.resolution.is_some()) {
            return Ok(());
        }
        if !identifier(account) || !identifier(message) {
            return Err(Error::EngineRejected);
        }
        let fingerprint = wire::digest(&json!({
            "account":account,"message":message,"request":request,
        }))?;
        if let Some(old) = self.pending.get(&request.approval_id) {
            return if old.fingerprint == fingerprint { Ok(()) } else { Err(Error::Unauthorized) };
        }
        if self.cards.contains_key(&request.approval_id) {
            return Err(Error::EngineRejected);
        }
        self.next = self.next.checked_add(1).ok_or(Error::Limit)?;
        self.cards.insert(
            request.approval_id.clone(),
            Card {
                conversation: request.conversation_id.clone(),
                turn: request.turn_id.clone(),
                message: message.into(),
                tool: request.tool_name.clone(),
                ordinal: self.next,
                chosen: None,
                resolution: None,
                announced: false,
            },
        );
        self.pending.insert(
            request.approval_id.clone(),
            Pending {
                request,
                message_id: message.into(),
                reply_boundary,
                ordinal: self.next,
                fingerprint,
                binding: None,
                decision: None,
                phase: Phase::Pending,
                announced: false,
            },
        );
        Ok(())
    }

    pub(super) fn events_with_turns(
        &self,
        account: &str,
        turns: &BTreeMap<String, super::outbox::Turn>,
        custodian: Option<&crate::CustodianApprovalScope>,
    ) -> Vec<crate::EngineEvent> {
        let mut cards: Vec<_> = self
            .cards
            .iter()
            .filter(|(_, card)| {
                card.resolution.as_ref().is_some_and(|resolution| resolution.ready)
                    && !card.announced
            })
            .collect();
        cards.sort_by_key(|(_, card)| card.ordinal);
        let mut events = Vec::new();
        for (id, card) in cards {
            if let Some(resolution) = &card.resolution {
                events.push(crate::EngineEvent::ApprovalResolved {
                    conversation_id: card.conversation.clone(),
                    message_id: card.message.clone(),
                    decision_id: id.clone(),
                    tool: card.tool.clone(),
                    outcome: resolution.outcome,
                    reason: resolution.reason.clone(),
                    error_code: resolution.error_code.clone(),
                    decided_at: resolution.decided_at,
                    decider: card
                        .chosen
                        .as_ref()
                        .and_then(|chosen| chosen.decider_for(resolution.outcome)),
                });
            }
        }
        events.extend(self.request_events(account, turns, custodian));
        events
    }

    pub(super) fn has_unacked_outcomes(&self) -> bool {
        self.cards
            .values()
            .any(|card| card.resolution.as_ref().is_some_and(|resolution| !resolution.ready))
    }

    pub(super) fn release_outcomes(&mut self) {
        for (id, card) in &mut self.cards {
            if let Some(resolution) = &mut card.resolution {
                resolution.ready = true;
                if self.pending.get(id).is_some_and(|pending| !pending.announced) {
                    card.announced = true;
                }
            }
        }
    }

    pub(super) fn acknowledge_resolution(&mut self, scope: (&str, &str, &str)) -> Result<()> {
        let Some(card) = self.cards.get_mut(scope.2) else {
            return Ok(());
        };
        if card.conversation != scope.0 || card.message != scope.1 {
            return Err(Error::Unauthorized);
        }
        card.announced = true;
        Ok(())
    }

    pub(super) fn resolve(&mut self, params: &Value) -> Result<()> {
        let frame = parse_resolution(params)?;
        let Some(card) = self.cards.get_mut(&frame.approval_id) else {
            return Ok(());
        };
        if card.conversation != frame.conversation_id || card.turn != frame.turn_id {
            return Err(Error::Unauthorized);
        }
        if card.resolution.is_some() {
            return Ok(());
        }
        if matches!(frame.outcome, EngineApprovalOutcome::Approved | EngineApprovalOutcome::Denied)
            && card.chosen.as_ref().and_then(|chosen| chosen.decider_for(frame.outcome)).is_none()
        {
            return Err(Error::Unauthorized);
        }
        card.resolution = Some(Resolution {
            outcome: frame.outcome,
            reason: frame.reason,
            error_code: None,
            decided_at: crate::bus::now_ms(),
            ready: false,
        });
        if let Some(pending) = self.pending.get_mut(&frame.approval_id) {
            if matches!(
                frame.outcome,
                EngineApprovalOutcome::Approved | EngineApprovalOutcome::Denied
            ) {
                // A peer outcome can confirm only the already verified, durably chosen grant.
                if pending.phase == Phase::Ready {
                    pending.phase = Phase::Matched;
                }
            } else {
                pending.phase = Phase::Unavailable;
            }
        }
        Ok(())
    }

    pub(super) fn terminal(&mut self, conversation: &str, turn: &str, code: &str) -> Result<bool> {
        if !identifier(code) {
            return Err(Error::EngineRejected);
        }
        let mut known = false;
        for (id, card) in &mut self.cards {
            if card.conversation != conversation || card.turn != turn {
                continue;
            }
            known = true;
            if card.resolution.is_none() {
                card.resolution = Some(Resolution {
                    outcome: EngineApprovalOutcome::Cancelled,
                    reason: code.into(),
                    error_code: Some(code.into()),
                    decided_at: crate::bus::now_ms(),
                    ready: false,
                });
                if let Some(pending) = self.pending.get_mut(id) {
                    pending.phase = Phase::Unavailable;
                }
            }
        }
        Ok(known)
    }

    fn request_events(
        &self,
        account: &str,
        turns: &BTreeMap<String, super::outbox::Turn>,
        custodian: Option<&crate::CustodianApprovalScope>,
    ) -> Vec<crate::EngineEvent> {
        let mut blocked: BTreeSet<_> = self
            .pending
            .values()
            .filter(|pending| {
                pending.phase == Phase::Ready || pending.waiting() && pending.announced
            })
            .map(|pending| pending.request.conversation_id.clone())
            .collect();
        let mut pending: Vec<_> = self
            .pending
            .values()
            .filter(|pending| pending.waiting() && !pending.announced)
            .collect();
        pending.sort_by_key(|pending| pending.ordinal);
        pending
            .into_iter()
            .filter_map(|pending| {
                let turn = turns.get(&super::outbox::State::key(
                    &pending.request.conversation_id,
                    &pending.request.turn_id,
                ))?;
                let task_conversation = if turn.group() {
                    custodian?.dm_conversation_id.as_str()
                } else {
                    pending.request.conversation_id.as_str()
                };
                if !blocked.insert(pending.request.conversation_id.clone()) {
                    return None;
                }
                Some(crate::EngineEvent::ApprovalRequired {
                    conversation_id: pending.request.conversation_id.clone(),
                    message_id: pending.message_id.clone(),
                    decision_id: pending.request.approval_id.clone(),
                    approval: pending.request.engine_approval(
                        account,
                        &pending.message_id,
                        task_conversation,
                    ),
                })
            })
            .collect()
    }

    pub(super) fn blocks_output(
        &self,
        conversation: &str,
        message: &str,
        index: Option<usize>,
    ) -> bool {
        self.pending.values().any(|pending| {
            pending.request.conversation_id == conversation
                && pending.message_id == message
                && matches!(pending.phase, Phase::Pending | Phase::Ready)
                && index.is_none_or(|index| index >= pending.reply_boundary)
        })
    }

    pub(super) fn closes_failure(
        &self,
        conversation: &str,
        message: &str,
        failure: &crate::EngineFailure,
    ) -> bool {
        self.cards.values().any(|card| {
            card.conversation == conversation
                && card.message == message
                && card.resolution.as_ref().is_some_and(|resolution| {
                    resolution.outcome == EngineApprovalOutcome::Expired
                        && *failure == crate::EngineFailure::ApprovalTimeout
                        || resolution.error_code.as_deref().is_some_and(|code| match code {
                            "bridge_lost" => *failure == crate::EngineFailure::BridgeLost,
                            "prx_restarted" => *failure == crate::EngineFailure::PrxRestarted,
                            _ => *failure == crate::EngineFailure::Rejected,
                        })
                })
        })
    }

    pub(super) fn acknowledge(&mut self, id: &str) {
        // The runner may already have retired this turn while refusing a stale grant.
        if let Some(pending) = self.pending.get_mut(id) {
            pending.announced = true;
        }
    }

    pub(super) fn disconnect(
        &mut self,
        turns: &mut BTreeMap<String, super::outbox::Turn>,
    ) -> Result<()> {
        for pending in self.pending.values_mut() {
            if matches!(pending.phase, Phase::Pending | Phase::Ready) {
                pending.phase = Phase::Unavailable;
                if let Some(turn) = turns.get_mut(&super::outbox::State::key(
                    &pending.request.conversation_id,
                    &pending.request.turn_id,
                )) {
                    turn.approval_failure(
                        pending.reply_boundary,
                        crate::EngineFailure::BridgeLost,
                    )?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn get_mut(&mut self, approval: &str) -> Result<&mut Pending> {
        self.pending.get_mut(approval).ok_or(Error::EngineRejected)
    }

    pub(super) fn outgoing(&self) -> impl Iterator<Item = (&Request, &Decision)> {
        self.pending
            .values()
            .filter_map(|pending| pending.outgoing().map(|decision| (&pending.request, decision)))
    }

    pub(super) fn has_open_turn_approval(&self, conversation: &str, turn: &str) -> bool {
        self.pending.values().any(|pending| {
            pending.request.conversation_id == conversation
                && pending.request.turn_id == turn
                && matches!(pending.phase, Phase::Pending | Phase::Ready)
        })
    }

    fn schedule_cancel(&mut self, conversation: &str, turn: &str) {
        self.cancellations.insert(
            super::outbox::State::key(conversation, turn),
            Cancellation { conversation: conversation.into(), turn: turn.into() },
        );
    }

    pub(super) fn cancel_turn(&mut self, conversation: &str, turn: &str) {
        for pending in self.pending.values_mut() {
            if pending.request.conversation_id == conversation && pending.request.turn_id == turn {
                pending.phase = Phase::Unavailable;
            }
        }
        self.cancellations.insert(
            super::outbox::State::key(conversation, turn),
            Cancellation { conversation: conversation.into(), turn: turn.into() },
        );
    }
    pub(super) fn cancellations(&self) -> impl Iterator<Item = (&String, &Cancellation)> {
        self.cancellations.iter()
    }
    pub(super) fn cancelled(&mut self, turn: &str) {
        self.cancellations.remove(turn);
    }

    pub(super) fn cancel_conversation(&mut self, conversation: &str) {
        for pending in self.pending.values_mut() {
            if pending.request.conversation_id == conversation {
                pending.phase = Phase::Unavailable;
            }
        }
    }

    pub(super) fn retain_turns(&mut self, mut active: impl FnMut(&str, &str) -> bool) {
        self.pending.retain(|_, pending| {
            active(&pending.request.conversation_id, &pending.request.turn_id)
        });
        self.cards.retain(|_, card| !card.announced || active(&card.conversation, &card.turn));
    }
}

fn identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
}

impl Request {
    fn engine_approval(
        &self,
        account: &str,
        message: &str,
        task_conversation: &str,
    ) -> crate::EngineApproval {
        crate::EngineApproval {
            tool: self.tool_name.clone(),
            arguments_summary: self.grant_arguments(account, message, task_conversation),
            effect: self.risk.clone(),
            call_digest: self.args_hash.clone(),
            deadline_ms: self.expires_at_ms,
        }
    }
}

impl super::outbox::Journal {
    pub(super) fn cancel_approval(&self, scope: (&str, &str, &str), now_ms: u64) -> Result<()> {
        self.update(|state| {
            let Some(pending) = state.approvals.pending.get(scope.2) else {
                return Ok(());
            };
            if pending.request.conversation_id != scope.0 || pending.message_id != scope.1 {
                return Err(Error::Unauthorized);
            }
            let unannounced = !pending.announced;
            let expired = pending.request.expired(now_ms);
            let turn = pending.request.turn_id.clone();
            state.cancel_one(&super::outbox::State::key(scope.0, &turn))?;
            if (unannounced || expired)
                && let Some(card) = state.approvals.cards.get_mut(scope.2)
            {
                let decided_at = now_ms.max(1);
                let resolution = card.resolution.get_or_insert_with(|| {
                    if expired {
                        Resolution {
                            outcome: EngineApprovalOutcome::Expired,
                            reason: "deadline".into(),
                            error_code: None,
                            decided_at,
                            ready: true,
                        }
                    } else {
                        Resolution {
                            outcome: EngineApprovalOutcome::Cancelled,
                            reason: "cancelled".into(),
                            error_code: Some("cancelled".into()),
                            decided_at: crate::bus::now_ms().max(1),
                            ready: true,
                        }
                    }
                });
                resolution.ready = true;
                card.announced = true;
            }
            Ok(())
        })
    }

    pub(super) fn approval_result(&self, scope: (&str, &str, &str)) -> Result<Option<bool>> {
        let state = self.snapshot()?;
        Ok(state
            .approvals
            .pending
            .get(scope.2)
            .filter(|pending| {
                pending.request.conversation_id == scope.0 && pending.message_id == scope.1
            })
            .and_then(|pending| match pending.phase {
                Phase::Matched => {
                    pending.decision.as_ref().map(|decision| decision.choice == Choice::Approved)
                }
                Phase::Unavailable => Some(false),
                Phase::Pending | Phase::Ready => None,
            }))
    }

    pub(super) fn refresh_approvals(&self, now_ms: u64) -> Result<()> {
        let due = self
            .state
            .lock()
            .map_err(|_| Error::Storage)?
            .approvals
            .pending
            .values()
            .any(|pending| pending.waiting() && pending.request.expired(now_ms));
        if !due {
            return Ok(());
        }
        self.update(|state| {
            let mut expired_entries = Vec::new();
            for (id, pending) in &mut state.approvals.pending {
                if pending.waiting() && pending.request.expired(now_ms) {
                    pending.phase = Phase::Unavailable;
                    expired_entries.push((
                        id.clone(),
                        pending.request.conversation_id.clone(),
                        pending.request.turn_id.clone(),
                        pending.reply_boundary,
                        pending.announced,
                    ));
                }
            }
            for (id, conversation, turn_id, reply_boundary, announced) in expired_entries {
                if let Some(turn) =
                    state.turns.get_mut(&super::outbox::State::key(&conversation, &turn_id))
                {
                    turn.approval_failure(reply_boundary, crate::EngineFailure::ApprovalTimeout)?;
                }
                state.approvals.schedule_cancel(&conversation, &turn_id);
                if let Some(card) = state.approvals.cards.get_mut(&id) {
                    let resolution = card.resolution.get_or_insert_with(|| Resolution {
                        outcome: EngineApprovalOutcome::Expired,
                        reason: "deadline".into(),
                        error_code: None,
                        decided_at: now_ms.max(1),
                        ready: true,
                    });
                    resolution.ready = true;
                    if !announced {
                        card.announced = true;
                    }
                }
            }
            Ok(())
        })
    }

    pub(super) fn approval_receipt(&self, id: &str, result: &Value) -> Result<()> {
        self.update(|state| {
            let Some(pending) = state.approvals.pending.get_mut(id) else {
                return Ok(());
            };
            let was_ready = pending.phase == Phase::Ready;
            pending.receipt(result)?;
            if was_ready && pending.phase == Phase::Unavailable {
                let reason = if pending.request.expired(crate::bus::now_ms()) {
                    crate::EngineFailure::ApprovalTimeout
                } else {
                    crate::EngineFailure::ApprovalUnavailable
                };
                if let Some(turn) = state.turns.get_mut(&super::outbox::State::key(
                    &pending.request.conversation_id,
                    &pending.request.turn_id,
                )) {
                    turn.approval_failure(pending.reply_boundary, reason)?;
                }
                let conversation = pending.request.conversation_id.clone();
                let turn = pending.request.turn_id.clone();
                state.approvals.schedule_cancel(&conversation, &turn);
            }
            if result.get("ok").and_then(Value::as_bool) == Some(false)
                && let Some(pending) = state.approvals.pending.get(id)
            {
                let expired = pending.request.expired(crate::bus::now_ms());
                let params = json!({"conversation_id":pending.request.conversation_id,
                    "turn_id":pending.request.turn_id,"approval_id":id,
                    "outcome":if expired { "expired" } else { "cancelled" },
                    "reason":if expired { "deadline" } else { "request_refused" }});
                state.approvals.resolve(&params)?;
                state.approvals.release_outcomes();
            }
            Ok(())
        })
    }

    pub(super) fn reject_unsent_approval(&self, id: &str) -> Result<()> {
        self.approval_receipt(id, &json!({"ok":false}))
    }

    pub(super) fn choose_task(
        &self,
        scope: (&str, &str, &str),
        approved: bool,
        task: &Value,
        grants: &Value,
        now_ms: u64,
    ) -> Result<()> {
        let custodian = self.custodian()?;
        let matched = self.update(|state| {
            let pending = state.approvals.get_mut(scope.2)?;
            if pending.request.conversation_id != scope.0 || pending.message_id != scope.1 {
                return Err(Error::Unauthorized);
            }
            let choice = if approved { Choice::Approved } else { Choice::Denied };
            if let Some(decision) = &pending.decision {
                if decision.choice != choice {
                    return Err(Error::EngineRejected);
                }
                return match pending.phase {
                    Phase::Matched => Ok(true),
                    Phase::Ready => Err(Error::EngineUnavailable),
                    Phase::Unavailable | Phase::Pending => Err(Error::EngineRejected),
                };
            }
            let turn = state
                .turns
                .get(&super::outbox::State::key(
                    &pending.request.conversation_id,
                    &pending.request.turn_id,
                ))
                .ok_or(Error::EngineRejected)?;
            if turn.is_terminal() {
                return Err(Error::EngineRejected);
            }
            let (task_conversation, expected_principal) = if turn.group() {
                let custodian = custodian.as_ref().ok_or(Error::Unauthorized)?;
                (custodian.dm_conversation_id.as_str(), custodian.owner_principal_id.as_str())
            } else {
                let sender = turn
                    .request
                    .pointer("/sender/principal_id")
                    .and_then(Value::as_str)
                    .ok_or(Error::Unauthorized)?;
                (scope.0, sender)
            };
            let context = TaskChoice {
                account: &state.account,
                scope,
                task_conversation,
                task,
                grants,
                now_ms,
                approved,
            };
            let (binding, actor) = context.authority(&pending.request)?;
            if actor.principal_id != expected_principal {
                return Err(Error::Unauthorized);
            }
            pending.bind(binding.clone())?;
            pending.choose(&binding, choice, actor, now_ms)?;
            let chosen = pending.decision.as_ref().map(Chosen::from_decision);
            state.approvals.cards.get_mut(scope.2).ok_or(Error::State)?.chosen = chosen;
            Ok(false)
        })?;
        if matched { Ok(()) } else { Err(Error::EngineUnavailable) }
    }
}

struct TaskChoice<'a> {
    account: &'a str,
    scope: (&'a str, &'a str, &'a str),
    task_conversation: &'a str,
    task: &'a Value,
    grants: &'a Value,
    now_ms: u64,
    approved: bool,
}
impl TaskChoice<'_> {
    fn authority(&self, request: &Request) -> Result<(GrantBinding, Sender)> {
        let task_id = format!(
            "prx-{}",
            ramflux_protocol::hash_base64url(
                "ramflux.agent.prx.task.v1",
                &ramflux_protocol::canonical_json_bytes(&(self.task_conversation, self.scope.2))
                    .map_err(|_| Error::State)?
            )
        );
        if self.task.get("task_id").and_then(Value::as_str) != Some(task_id.as_str()) {
            return Err(Error::Unauthorized);
        }
        let status = if self.approved { "approved" } else { "denied" };
        let matching_binding = self
            .task
            .get("approval_decisions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|row| {
                row.pointer("/task_binding/task_id").and_then(Value::as_str)
                    == Some(task_id.as_str())
                    && row.pointer("/task_binding/step_id").and_then(Value::as_str)
                        == Some("approval")
            })
            .collect::<Vec<_>>();
        if matching_binding.is_empty() {
            return Err(Error::ApprovalAuthorityPending);
        }
        let row = matching_binding
            .into_iter()
            .find(|row| row.get("status").and_then(Value::as_str) == Some(status))
            .ok_or(Error::Unauthorized)?;
        let binding = GrantBinding {
            task: task_id,
            step: "approval".into(),
            grant: wire::field(row, "grant_id")?.into(),
        };
        let approval = request.engine_approval(self.account, self.scope.1, self.task_conversation);
        let arguments = crate::runner_approval::grant_arguments(self.scope.2, &approval);
        let hash = ramflux_protocol::hash_base64url(
            ramflux_protocol::domain::MCP_GRANT,
            &ramflux_protocol::canonical_json_bytes(&arguments).map_err(|_| Error::State)?,
        );
        let actor = if self.approved {
            self.approved_actor(&binding, &hash)?
        } else {
            Sender::from_receipt(
                row,
                &binding,
                self.task,
                self.task_conversation,
                self.now_ms,
                &hash,
            )?
        };
        Ok((binding, actor))
    }

    fn approved_actor(&self, binding: &GrantBinding, hash: &str) -> Result<Sender> {
        let record = self
            .grants
            .get("grants")
            .and_then(Value::as_array)
            .and_then(|rows| {
                rows.iter().find(|row| {
                    row.get("grant_id").and_then(Value::as_str) == Some(binding.grant.as_str())
                })
            })
            .ok_or(Error::ApprovalAuthorityPending)?;
        let record: ramflux_sdk::LocalMcpGrantRecord =
            serde_json::from_value(record.clone()).map_err(|_| Error::Unauthorized)?;
        Sender::from_grant(&record, binding, self.task, self.task_conversation, self.now_ms, hash)
    }
}
