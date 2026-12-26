// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Human-authenticated Ramflux task bridge for remote PRX approval decisions.
use crate::checkpoint::{ApprovalBridge, ApprovalPhase};
use crate::{
    AgentBus, AgentHost, EngineApproval, EngineEvent, EngineFailure, EngineProvider, Error, Result,
};
use serde_json::{Value, json};

const MAX_APPROVALS: usize = 64;
pub(crate) const MCP_SERVER_ID: &str = "ramflux-prx-bridge";
pub(crate) const MCP_TOOL_NAME: &str = "prx_pending_approval";

pub(crate) struct ApprovalRequest {
    pub(crate) conversation_id: String,
    pub(crate) message_id: String,
    pub(crate) decision_id: String,
    pub(crate) approval: EngineApproval,
    pub(crate) now_ms: u64,
}

impl<E: EngineProvider> AgentHost<E> {
    pub(crate) async fn initialize_approval_policy(
        &mut self,
        bus: &mut impl AgentBus,
    ) -> Result<()> {
        let signed_bridge = self.engine.signed_bridge_approvals();
        if !signed_bridge && (self.owner_account().is_none() || !self.config.socket.exists()) {
            return Ok(());
        }
        let own =
            crate::participant::directory_find(bus, "identity.directory", "identities", |row| {
                row.get("is_self").and_then(Value::as_bool) == Some(true)
                    && row.get("principal_id").and_then(Value::as_str)
                        == Some(self.state.principal_id.as_str())
            })
            .await?
            .ok_or(Error::IdentityLost)?;
        let anchor = field(&own, "contact_identity_commitment")?.to_owned();
        if !anchor.is_empty() {
            self.state.agent_anchor.clone_from(&anchor);
        }
        let owner = self.owner_account().ok_or(Error::Unauthorized)?.to_owned();
        let mut owner_bus = crate::RfdBus::connect_owner(&self.config.socket, &owner).await?;
        let owner_status = owner_bus.request("account.status", json!({}), None).await?;
        let (owner_principal_id, owner_anchor) = if let (Some(principal), Some(commitment)) = (
            owner_status.get("principal_id").and_then(Value::as_str).filter(|s| !s.is_empty()),
            owner_status
                .get("principal_commitment")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty()),
        ) {
            (principal.to_owned(), commitment.to_owned())
        } else {
            let owner_self = crate::participant::directory_find(
                &mut owner_bus,
                "identity.directory",
                "identities",
                |row| row.get("is_self").and_then(Value::as_bool) == Some(true),
            )
            .await?
            .ok_or(Error::IdentityLost)?;
            (
                field(&owner_self, "principal_id")?.to_owned(),
                field(&owner_self, "contact_identity_commitment")?.to_owned(),
            )
        };
        let dm_conversation_id =
            ramflux_protocol::message::dm_scope::derive(&owner_anchor, &anchor)
                .map_err(|_| Error::Config)?;
        let custodian =
            crate::CustodianApprovalScope { owner_principal_id, owner_anchor, dm_conversation_id };
        self.engine.configure_custodian_scope(custodian.clone())?;
        self.custodian_scope = Some(custodian);
        if !signed_bridge {
            return Ok(());
        }
        let value = owner_bus.request("agent.get", json!({"agent_anchor":anchor}), None).await?;
        let result: ramflux_protocol::message::AgentConfigResult =
            serde_json::from_value(value).map_err(|_| Error::Config)?;
        let Some(ramflux_protocol::message::agent_config_result::Value::Record(record)) =
            result.value
        else {
            return Err(Error::Config);
        };
        if record.agent_anchor != anchor {
            return Err(Error::Unauthorized);
        }
        self.engine.configure_authorization(&record)
    }

    async fn resolve_task_conversation(
        &mut self,
        bus: &mut impl AgentBus,
        conversation_id: &str,
    ) -> Result<Option<String>> {
        if !crate::participant::is_group_id(conversation_id) {
            return Ok(None);
        }
        if crate::participant::directory_find(
            bus,
            "conversation.directory",
            "conversations",
            |row| {
                row["id"] == conversation_id
                    && row["kind"] == "direct"
                    && row["group_id"].is_null()
                    && row["removed"] != true
                    && row["deleted"] != true
            },
        )
        .await?
        .is_some()
        {
            return Ok(None);
        }
        let scope = self.custodian_scope.as_ref().ok_or(Error::Unauthorized)?.clone();
        let has_dm = crate::participant::directory_find(
            bus,
            "conversation.directory",
            "conversations",
            |row| {
                row["id"] == scope.dm_conversation_id
                    && row["kind"] == "direct"
                    && row["group_id"].is_null()
                    && row["removed"] != true
                    && row["deleted"] != true
            },
        )
        .await?
        .is_some();
        if !has_dm {
            return Err(Error::Unauthorized);
        }
        Ok(Some(scope.dm_conversation_id))
    }

    pub(crate) async fn start_approval(
        &mut self,
        bus: &mut impl AgentBus,
        request: ApprovalRequest,
    ) -> Result<bool> {
        let ApprovalRequest { conversation_id, message_id, decision_id, approval, now_ms } =
            request;
        if let Some(existing) = self.state.approvals.get(&conversation_id) {
            if existing.decision_id == decision_id && existing.message_id == message_id {
                self.ensure_proposal(bus, &conversation_id).await?;
                self.publish_pending_approval(bus, &conversation_id).await?;
                return Ok(true);
            }
            return Err(Error::Limit);
        }
        if !self.engine.signed_bridge_approvals() && self.state.approvals.len() >= MAX_APPROVALS {
            return Err(Error::Limit);
        }
        let task_conversation_id = self.resolve_task_conversation(bus, &conversation_id).await?;
        let effective_task_conv =
            task_conversation_id.as_deref().unwrap_or(conversation_id.as_str());
        let task_hash = ramflux_protocol::hash_base64url(
            "ramflux.agent.prx.task.v1",
            &ramflux_protocol::canonical_json_bytes(&(effective_task_conv, &decision_id))
                .map_err(|_| Error::State)?,
        );
        let task_id = format!("prx-{task_hash}");
        let operation = |kind: &str| {
            ramflux_protocol::hash_base64url(
                "ramflux.agent.prx.operation.v1",
                format!("{kind}:{task_hash}").as_bytes(),
            )
        };
        bus.request(
            "mcp.server.add",
            json!({
                "server_id":MCP_SERVER_ID,
                "command":"prx-http-approval-bridge",
                "tool_name":MCP_TOOL_NAME,
                "capability":"external_tool_invoke",
                "tool_scope":"prx_pending_approval",
                "risk_level":"high"
            }),
            Some(&operation("server")),
        )
        .await?;
        let started = bus
            .request(
                "mcp.tool.started",
                json!({
                    "server_id":MCP_SERVER_ID,
                    "tool_name":MCP_TOOL_NAME,
                    "arguments":grant_arguments(&decision_id, &approval),
                    "operation_origin":"ai_mcp"
                }),
                Some(&operation("approval")),
            )
            .await?;
        if started["status"] != "approval_required" {
            // Standing or stale grants never authorize a fresh PRX decision.
            match self
                .engine
                .decide(&conversation_id, &message_id, &decision_id, false, now_ms)
                .await
            {
                Ok(()) | Err(Error::EngineRejected) => return Ok(false),
                Err(error) if error.stops_host() => return Err(error),
                Err(_) => return Ok(false),
            }
        }
        let grant_request = &started["approval"];
        let approval_id = field(grant_request, "approval_id")?.to_owned();
        let grant_id = grant_request["details"]["requested_grant_id"]
            .as_str()
            .filter(|value| !value.is_empty() && value.len() <= 256)
            .map_or_else(|| format!("grant_{approval_id}"), str::to_owned);
        let bridge = ApprovalBridge {
            conversation_id: conversation_id.clone(),
            task_conversation_id,
            message_id,
            decision_id,
            task_id,
            step_id: "approval".into(),
            pending_tool: safe_tool_label(&approval.tool),
            grant_id,
            approval_id,
            deadline_ms: approval.deadline_ms,
            phase: ApprovalPhase::Proposed,
        };
        self.resolved_awaiting_signature_ms.remove(&conversation_id);
        self.state.approvals.insert(conversation_id.clone(), bridge);
        self.save_state()?;
        self.ensure_proposal(bus, &conversation_id).await?;
        self.publish_pending_approval(bus, &conversation_id).await?;
        Ok(true)
    }

    async fn publish_pending_approval(
        &mut self,
        bus: &mut impl AgentBus,
        conversation: &str,
    ) -> Result<()> {
        if !self.engine.signed_bridge_approvals() {
            return Ok(());
        }
        let bridge = self.state.approvals.get(conversation).ok_or(Error::State)?;
        let mut payload = json!({
            "approval_id":bridge.decision_id,"conversation_id":bridge.task_conversation(),
            "session":bridge.conversation_id,
            "source":"prx","status":"pending","tool":bridge.pending_tool,
            "preview":bridge.pending_tool,
            "bridge_binding":{"native_approval_id":bridge.approval_id,"task_id":bridge.task_id,"step_id":bridge.step_id}
        });
        if !self.state.agent_anchor.is_empty() {
            payload["agent"] = json!(self.state.agent_anchor);
        }
        bus.request(
            "agent.approval.publish",
            payload,
            Some(&task_operation(bridge, "card-pending")),
        )
        .await?;
        Ok(())
    }

    async fn ensure_proposal(
        &mut self,
        bus: &mut impl AgentBus,
        conversation_id: &str,
    ) -> Result<()> {
        let bridge = self.state.approvals.get(conversation_id).ok_or(Error::State)?.clone();
        let view = self.task_view(bus, &bridge).await?;
        if !view.is_null() {
            return validate_task(&view, &bridge, &self.state.principal_id);
        }
        let operation = task_operation(&bridge, "propose");
        bus.request(
            "task.propose",
            json!({
                "conversation_id":bridge.task_conversation(),
                "task_id":bridge.task_id,
                "message_id":format!("prx-propose-{operation}"),
                "assignee":self.state.principal_id,
                "title":bridge.pending_tool,
                "steps":[{
                    "id":bridge.step_id,
                    "title":bridge.pending_tool,
                    "state":"proposed"
                }]
            }),
            Some(&operation),
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn drive_approvals(
        &mut self,
        bus: &mut impl AgentBus,
        now_ms: u64,
    ) -> Result<Vec<EngineEvent>> {
        let bridges = self.state.approvals.values().cloned().collect::<Vec<_>>();
        let mut events = Vec::new();
        for bridge in bridges {
            match self.drive_approval(bus, &bridge, now_ms).await {
                Ok(mut ready) => events.append(&mut ready),
                Err(error) if error.stops_host() => return Err(error),
                Err(error @ (Error::Bus | Error::Resync | Error::AccountRestorePending)) => {
                    return Err(error);
                }
                Err(_) => {
                    let failure = self
                        .abandon_approval(
                            &bridge.conversation_id,
                            &bridge.message_id,
                            &bridge.decision_id,
                            now_ms,
                        )
                        .await?;
                    self.engine.acknowledge(&failure)?;
                    self.save_state()?;
                    events.push(failure);
                }
            }
        }
        self.sweep_orphan_prx_tasks(bus, now_ms).await?;
        Ok(events)
    }

    async fn sweep_orphan_prx_tasks(&mut self, bus: &mut impl AgentBus, now_ms: u64) -> Result<()> {
        const SWEEP_INTERVAL_MS: u64 = 60_000;
        const MAX_DIRECT_CONVERSATIONS: usize = 32;
        if (!self.engine.signed_bridge_approvals()
            && self.config.engine.as_ref().and_then(crate::EngineConfig::prx).is_none())
            || self.state.principal_id.is_empty()
        {
            return Ok(());
        }
        if self
            .last_orphan_task_sweep_ms
            .is_some_and(|last| now_ms >= last && now_ms.saturating_sub(last) < SWEEP_INTERVAL_MS)
        {
            return Ok(());
        }
        self.last_orphan_task_sweep_ms = Some(now_ms);
        let mut conversations = std::collections::BTreeSet::new();
        if let Some(scope) = &self.custodian_scope
            && !scope.dm_conversation_id.is_empty()
        {
            conversations.insert(scope.dm_conversation_id.clone());
        }
        match bus.request("conversation.directory", json!({}), None).await {
            Ok(directory) => {
                if let Some(rows) = directory["conversations"].as_array() {
                    for row in rows {
                        if conversations.len() >= MAX_DIRECT_CONVERSATIONS {
                            break;
                        }
                        if row["kind"] == "direct"
                            && let Some(id) = row["id"].as_str().filter(|id| !id.is_empty())
                        {
                            conversations.insert(id.to_owned());
                        }
                    }
                }
            }
            Err(error) if error.stops_host() => return Err(error),
            Err(_) => {}
        }
        let active_tasks = self
            .state
            .approvals
            .values()
            .map(|bridge| bridge.task_id.clone())
            .collect::<std::collections::BTreeSet<_>>();
        for conversation_id in conversations {
            let page = match bus
                .request(
                    "task.list",
                    json!({"conversation_id": conversation_id, "limit": 100}),
                    None,
                )
                .await
            {
                Ok(page) => page,
                Err(error) if error.stops_host() => return Err(error),
                Err(_) => continue,
            };
            let Some(tasks) = page["tasks"].as_array() else {
                continue;
            };
            for view in tasks {
                self.retire_orphan_prx_task(bus, &conversation_id, view, &active_tasks).await?;
            }
        }
        Ok(())
    }

    async fn retire_orphan_prx_task(
        &mut self,
        bus: &mut impl AgentBus,
        conversation_id: &str,
        view: &Value,
        active_tasks: &std::collections::BTreeSet<String>,
    ) -> Result<()> {
        let Some(task_id) = view["task_id"].as_str().filter(|id| id.starts_with("prx-")) else {
            return Ok(());
        };
        if active_tasks.contains(task_id)
            || view["assignee"].as_str() != Some(self.state.principal_id.as_str())
            || !matches!(view["state"].as_str(), Some("running" | "needs_me"))
        {
            return Ok(());
        }
        let Some(version) = view["version"].as_u64().and_then(|v| v.checked_add(1)) else {
            return Ok(());
        };
        let Some(old_steps) = view["steps"].as_array() else {
            return Ok(());
        };
        let mut steps = Vec::with_capacity(old_steps.len());
        for step in old_steps {
            if matches!(step["state"].as_str(), Some("done" | "failed" | "cancelled")) {
                steps.push(step.clone());
            } else {
                let (Some(id), Some(title)) = (step["id"].as_str(), step["title"].as_str()) else {
                    return Ok(());
                };
                steps.push(json!({"id": id, "title": title, "state": "failed"}));
            }
        }
        let operation = ramflux_protocol::hash_base64url(
            "ramflux.agent.prx.task.operation.v1",
            format!("{task_id}:orphan-failed:{version}").as_bytes(),
        );
        match bus
            .request(
                "task.update",
                json!({
                    "conversation_id": conversation_id,
                    "task_id": task_id,
                    "message_id": format!("prx-orphan-{operation}"),
                    "version": version,
                    "state": "failed",
                    "steps": steps,
                    "result_summary": "Detached PRX approval task retired"
                }),
                Some(&operation),
            )
            .await
        {
            Ok(_) | Err(Error::SurfaceRefused(_)) => Ok(()),
            Err(error) if error.stops_host() => Err(error),
            Err(_) => Ok(()),
        }
    }

    async fn drive_approval(
        &mut self,
        bus: &mut impl AgentBus,
        bridge: &ApprovalBridge,
        now_ms: u64,
    ) -> Result<Vec<EngineEvent>> {
        let mut events = Vec::new();
        let view = self.task_view(bus, bridge).await?;
        if view.is_null() {
            if bridge.phase == ApprovalPhase::Proposed {
                self.ensure_proposal(bus, &bridge.conversation_id).await?;
                return Ok(events);
            }
            return Err(Error::State);
        }
        validate_task(&view, bridge, &self.state.principal_id)?;
        let bridge_result = if self.engine.signed_bridge_approvals() {
            self.engine.approval_result((
                &bridge.conversation_id,
                &bridge.message_id,
                &bridge.decision_id,
            ))?
        } else {
            None
        };
        if bridge.phase != ApprovalPhase::Resuming
            && bridge_result != Some(true)
            && bridge.deadline_ms.is_some_and(|deadline| now_ms >= deadline)
        {
            self.resolved_awaiting_signature_ms.remove(&bridge.conversation_id);
            self.decline_bridge(bridge, now_ms).await?;
            if self.engine.signed_bridge_approvals() {
                self.publish_bridge_closure(bus, bridge, true, now_ms).await?;
            }
            if self.state.approvals.contains_key(&bridge.conversation_id) {
                self.fail_approval(bus, bridge, &view, EngineFailure::ApprovalTimeout, &mut events)
                    .await?;
            } else {
                events.push(EngineEvent::VisibleFailure {
                    conversation_id: bridge.conversation_id.clone(),
                    message_id: bridge.message_id.clone(),
                    reason: EngineFailure::ApprovalTimeout,
                });
            }
            return Ok(events);
        }
        if self.engine.signed_bridge_approvals() && bridge_result == Some(false) {
            return Ok(events);
        }
        if bridge.phase != ApprovalPhase::Resuming && terminal(&view) {
            self.drive_terminal_approval(bus, bridge, &view, now_ms, &mut events).await?;
            return Ok(events);
        }
        match bridge.phase {
            ApprovalPhase::Proposed => {
                if awaiting_decision(&view, bridge) {
                    self.mark_awaiting_decision(&bridge.conversation_id)?;
                } else if view["state"] == "running" {
                    self.open_needs_me(bus, bridge, &view).await?;
                }
            }
            ApprovalPhase::AwaitingDecision if resolved(&view, bridge) => {
                self.drive_resolved_approval(bus, bridge, &view, now_ms, &mut events).await?;
            }
            ApprovalPhase::AwaitingDecision | ApprovalPhase::Resuming => {}
        }
        Ok(events)
    }

    async fn drive_terminal_approval(
        &mut self,
        bus: &mut impl AgentBus,
        bridge: &ApprovalBridge,
        view: &Value,
        now_ms: u64,
        events: &mut Vec<EngineEvent>,
    ) -> Result<()> {
        if self.engine.signed_bridge_approvals()
            && decision(view, bridge).is_ok_and(|approved| !approved)
        {
            match self
                .engine
                .decide_task(
                    (&bridge.conversation_id, &bridge.message_id, &bridge.decision_id),
                    false,
                    view,
                    &Value::Null,
                    now_ms,
                )
                .await
            {
                Ok(()) => {
                    self.fail_approval(bus, bridge, view, EngineFailure::ApprovalDeclined, events)
                        .await?;
                }
                Err(Error::EngineUnavailable | Error::EngineTimeout) => {}
                Err(error) => return Err(error),
            }
        } else {
            self.retire_terminal_approval(bus, bridge, view, now_ms, events).await?;
        }
        Ok(())
    }

    fn signed_decision_within_arrival_window(
        &mut self,
        bridge: &ApprovalBridge,
        now_ms: u64,
    ) -> bool {
        const FALLBACK_ARRIVAL_GRACE_MS: u64 = 30_000;
        let entry = self
            .resolved_awaiting_signature_ms
            .entry(bridge.conversation_id.clone())
            .or_insert_with(|| (bridge.decision_id.clone(), now_ms));
        if entry.0 != bridge.decision_id {
            *entry = (bridge.decision_id.clone(), now_ms);
        }
        let first_seen = entry.1;
        match bridge.deadline_ms {
            Some(deadline) => now_ms < deadline,
            None => now_ms < first_seen.saturating_add(FALLBACK_ARRIVAL_GRACE_MS),
        }
    }

    async fn drive_resolved_approval(
        &mut self,
        bus: &mut impl AgentBus,
        bridge: &ApprovalBridge,
        view: &Value,
        now_ms: u64,
        events: &mut Vec<EngineEvent>,
    ) -> Result<()> {
        let approved = match decision_or_pending(view, bridge) {
            Ok(approved) => approved,
            Err(Error::ApprovalAuthorityPending) => {
                if self.signed_decision_within_arrival_window(bridge, now_ms) {
                    return Ok(());
                }
                self.resolved_awaiting_signature_ms.remove(&bridge.conversation_id);
                if self.engine.signed_bridge_approvals() {
                    self.decline_bridge(bridge, now_ms).await?;
                }
                self.fail_approval(bus, bridge, view, EngineFailure::ApprovalUnavailable, events)
                    .await?;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let grants = if self.engine.signed_bridge_approvals() && approved {
            bus.request("grant.list", json!({}), None).await?
        } else {
            Value::Null
        };
        match self
            .engine
            .decide_task(
                (&bridge.conversation_id, &bridge.message_id, &bridge.decision_id),
                approved,
                view,
                &grants,
                now_ms,
            )
            .await
        {
            Ok(()) if approved => {
                self.resolved_awaiting_signature_ms.remove(&bridge.conversation_id);
                if let Some(saved) = self.state.approvals.get_mut(&bridge.conversation_id) {
                    saved.phase = ApprovalPhase::Resuming;
                }
                self.save_state()?;
            }
            Ok(()) => {
                self.resolved_awaiting_signature_ms.remove(&bridge.conversation_id);
                self.fail_approval(bus, bridge, view, EngineFailure::ApprovalDeclined, events)
                    .await?;
            }
            Err(Error::ApprovalAuthorityPending) => {
                if self.signed_decision_within_arrival_window(bridge, now_ms) {
                    return Ok(());
                }
                self.resolved_awaiting_signature_ms.remove(&bridge.conversation_id);
                if self.engine.signed_bridge_approvals() {
                    self.decline_bridge(bridge, now_ms).await?;
                }
                self.fail_approval(bus, bridge, view, EngineFailure::ApprovalUnavailable, events)
                    .await?;
            }
            Err(Error::EngineUnavailable | Error::EngineTimeout | Error::RateLimited { .. }) => {}
            Err(error) if error.stops_host() => return Err(error),
            Err(_) => {
                self.resolved_awaiting_signature_ms.remove(&bridge.conversation_id);
                if self.engine.signed_bridge_approvals() {
                    self.decline_bridge(bridge, now_ms).await?;
                }
                self.fail_approval(bus, bridge, view, EngineFailure::ApprovalUnavailable, events)
                    .await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn abandon_approval(
        &mut self,
        conversation_id: &str,
        message_id: &str,
        decision_id: &str,
        now_ms: u64,
    ) -> Result<EngineEvent> {
        if let Err(error) =
            self.engine.decide(conversation_id, message_id, decision_id, false, now_ms).await
            && error.stops_host()
        {
            return Err(error);
        }
        if let Some(bridge) = self.state.approvals.remove(conversation_id)
            && bridge.decision_id != decision_id
        {
            self.decline_bridge(&bridge, now_ms).await?;
        }
        if !self.engine.signed_bridge_approvals()
            && let Err(error) = self.engine.cancel(conversation_id).await
            && error.stops_host()
        {
            return Err(error);
        }
        self.resolved_awaiting_signature_ms.remove(conversation_id);
        self.save_state()?;
        Ok(EngineEvent::VisibleFailure {
            conversation_id: conversation_id.into(),
            message_id: message_id.into(),
            reason: EngineFailure::ApprovalUnavailable,
        })
    }

    async fn retire_terminal_approval(
        &mut self,
        bus: &mut impl AgentBus,
        bridge: &ApprovalBridge,
        view: &Value,
        now_ms: u64,
        events: &mut Vec<EngineEvent>,
    ) -> Result<()> {
        let denied = decision(view, bridge).is_ok_and(|approved| !approved);
        self.decline_bridge(bridge, now_ms).await?;
        if !denied {
            if self.engine.signed_bridge_approvals() {
                self.publish_bridge_closure(bus, bridge, false, now_ms).await?;
            } else if let Err(error) = self.engine.cancel(&bridge.conversation_id).await
                && error.stops_host()
            {
                return Err(error);
            }
        }
        self.resolved_awaiting_signature_ms.remove(&bridge.conversation_id);
        self.state.approvals.remove(&bridge.conversation_id);
        self.save_state()?;
        if denied {
            events.push(EngineEvent::VisibleFailure {
                conversation_id: bridge.conversation_id.clone(),
                message_id: bridge.message_id.clone(),
                reason: EngineFailure::ApprovalDeclined,
            });
        }
        Ok(())
    }

    async fn fail_approval(
        &mut self,
        bus: &mut impl AgentBus,
        bridge: &ApprovalBridge,
        view: &Value,
        reason: EngineFailure,
        events: &mut Vec<EngineEvent>,
    ) -> Result<()> {
        if let Err(error) =
            self.update_task(bus, bridge, view, "failed", reason.reply().as_ref()).await
        {
            match error {
                Error::SurfaceRefused(refusal) => {
                    // A signed task can refuse terminalization while a human step is open.
                    // Never turn that permanent refusal into a host-wide reconnect loop.
                    self.state.last_refusal = Some(crate::OutputRefusal {
                        conversation_id: bridge.conversation_id.clone(),
                        surface_id: None,
                        reason: refusal,
                    });
                }
                error => return Err(error),
            }
        }
        self.resolved_awaiting_signature_ms.remove(&bridge.conversation_id);
        self.state.approvals.remove(&bridge.conversation_id);
        self.save_state()?;
        events.push(EngineEvent::VisibleFailure {
            conversation_id: bridge.conversation_id.clone(),
            message_id: bridge.message_id.clone(),
            reason,
        });
        Ok(())
    }

    async fn open_needs_me(
        &mut self,
        bus: &mut impl AgentBus,
        bridge: &ApprovalBridge,
        view: &Value,
    ) -> Result<()> {
        if awaiting_decision(view, bridge) {
            return self.mark_awaiting_decision(&bridge.conversation_id);
        }
        let next_version = view["version"]
            .as_u64()
            .filter(|version| *version >= 2)
            .and_then(|version| version.checked_add(1))
            .ok_or(Error::State)?;
        bus.request(
            "task.update",
            task_update_from_view(
                bridge,
                view,
                next_version,
                "needs_me",
                Some(&bridge.grant_id),
                None,
            ),
            Some(&task_operation(bridge, "needs-me")),
        )
        .await?;
        self.mark_awaiting_decision(&bridge.conversation_id)
    }

    fn mark_awaiting_decision(&mut self, conversation_id: &str) -> Result<()> {
        let saved = self.state.approvals.get_mut(conversation_id).ok_or(Error::State)?;
        saved.phase = ApprovalPhase::AwaitingDecision;
        self.save_state()
    }

    pub(crate) async fn prepare_bridge_approval_receipt(
        &mut self,
        bus: &mut impl AgentBus,
        conversation: &str,
        message: Option<&str>,
        now_ms: u64,
    ) -> Result<bool> {
        if !self.engine.signed_bridge_approvals() {
            return Ok(false);
        }
        let Some(bridge) = self
            .state
            .approvals
            .get(conversation)
            .filter(|bridge| message.is_none_or(|message| bridge.message_id == message))
            .cloned()
        else {
            return Ok(false);
        };
        match self.engine.approval_result((
            &bridge.conversation_id,
            &bridge.message_id,
            &bridge.decision_id,
        ))? {
            Some(true) => {
                if bridge.phase != ApprovalPhase::Resuming {
                    self.state.approvals.get_mut(conversation).ok_or(Error::State)?.phase =
                        ApprovalPhase::Resuming;
                    self.save_state()?;
                }
                Ok(true)
            }
            Some(false) => {
                let expired = bridge.deadline_ms.is_some_and(|deadline| now_ms >= deadline);
                self.publish_bridge_closure(bus, &bridge, expired, now_ms).await?;
                if self.state.approvals.contains_key(conversation) {
                    let view = self.task_view(bus, &bridge).await?;
                    if view.is_null()
                        || validate_task(&view, &bridge, &self.state.principal_id).is_err()
                    {
                        self.state.approvals.remove(conversation);
                        self.save_state()?;
                    } else {
                        let reason = if expired {
                            EngineFailure::ApprovalTimeout
                        } else {
                            EngineFailure::ApprovalUnavailable
                        };
                        let mut notice = Vec::new();
                        // The engine already owns the timeline outcome; retire only the RF task here.
                        self.fail_approval(bus, &bridge, &view, reason, &mut notice).await?;
                    }
                }
                Ok(false)
            }
            None => Ok(bridge.phase == ApprovalPhase::Resuming),
        }
    }

    async fn publish_bridge_closure(
        &mut self,
        bus: &mut impl AgentBus,
        bridge: &ApprovalBridge,
        expired: bool,
        decided_at: u64,
    ) -> Result<()> {
        let (outcome, reason, error_code) = if expired {
            (crate::EngineApprovalOutcome::Expired, "deadline", None)
        } else {
            (crate::EngineApprovalOutcome::Cancelled, "cancelled", Some("cancelled"))
        };
        let event = EngineEvent::ApprovalResolved {
            conversation_id: bridge.conversation_id.clone(),
            message_id: bridge.message_id.clone(),
            decision_id: bridge.decision_id.clone(),
            tool: bridge.pending_tool.clone(),
            outcome,
            reason: reason.to_owned(),
            error_code: error_code.map(str::to_owned),
            decided_at: decided_at.max(1),
            decider: None,
        };
        self.apply_approval_outcome(bus, &event).await
    }

    pub(crate) async fn apply_approval_outcome(
        &mut self,
        bus: &mut impl AgentBus,
        event: &EngineEvent,
    ) -> Result<()> {
        let EngineEvent::ApprovalResolved {
            conversation_id,
            decision_id,
            tool,
            outcome,
            reason,
            error_code,
            decided_at,
            decider,
            ..
        } = event
        else {
            return Err(Error::State);
        };
        let human_decision = matches!(
            outcome,
            crate::EngineApprovalOutcome::Approved | crate::EngineApprovalOutcome::Denied
        );
        if human_decision && decider.is_none() {
            return Err(Error::Unauthorized);
        }
        let summary = match outcome {
            crate::EngineApprovalOutcome::Approved => "approved",
            crate::EngineApprovalOutcome::Denied => "denied",
            crate::EngineApprovalOutcome::Expired => "expired",
            crate::EngineApprovalOutcome::Cancelled => "cancelled",
        };
        let operation = ramflux_protocol::hash_base64url(
            "ramflux.agent.bridge.approval.outcome.v1",
            &ramflux_protocol::canonical_json_bytes(&(
                conversation_id,
                decision_id,
                outcome,
                reason,
                error_code,
                decided_at,
                decider,
            ))
            .map_err(|_| Error::State)?,
        );
        let task_conversation = self
            .state
            .approvals
            .get(conversation_id)
            .map(|bridge| bridge.task_conversation().to_owned())
            .or_else(|| {
                crate::participant::is_group_id(conversation_id)
                    .then(|| {
                        self.custodian_scope.as_ref().map(|scope| scope.dm_conversation_id.clone())
                    })
                    .flatten()
            })
            .unwrap_or_else(|| conversation_id.clone());
        let mut publish_body = json!({
            "approval_id":decision_id,"conversation_id":task_conversation,"session":conversation_id,
            "source":"prx","status":"decided","outcome":outcome,
            "decision":human_decision.then_some(outcome),
            "reason":error_code.is_none().then_some(reason),"error_code":error_code,
            "decided_at":decided_at,"decider":decider,
            "tool":safe_tool_label(tool),"preview":summary
        });
        if !self.state.agent_anchor.is_empty() {
            publish_body["agent"] = json!(self.state.agent_anchor);
        }
        // Update the admitted pending record; the peer observation never mints a grant.
        if let Err(error) =
            bus.request("agent.approval.publish", publish_body, Some(&operation)).await
        {
            match error {
                Error::SurfaceRefused(refusal) => {
                    // An approval that failed admission before its pending card was stored has no
                    // admitted binding in rfd. Retire locally so permanent validation refusals do
                    // not block subsequent turns in a reconnect loop.
                    eprintln!(
                        "agent host retired unadmitted or refused approval outcome ({decision_id}): {refusal:?}"
                    );
                    self.state.last_refusal = Some(crate::OutputRefusal {
                        conversation_id: conversation_id.clone(),
                        surface_id: None,
                        reason: refusal,
                    });
                }
                error => return Err(error),
            }
        }
        self.retire_approval_outcome(bus, event).await
    }

    async fn retire_approval_outcome(
        &mut self,
        bus: &mut impl AgentBus,
        event: &EngineEvent,
    ) -> Result<()> {
        let EngineEvent::ApprovalResolved {
            conversation_id, message_id, decision_id, outcome, ..
        } = event
        else {
            return Err(Error::State);
        };
        if *outcome == crate::EngineApprovalOutcome::Approved {
            return Ok(());
        }
        let Some(bridge) = self
            .state
            .approvals
            .get(conversation_id)
            .filter(|bridge| bridge.message_id == *message_id && bridge.decision_id == *decision_id)
            .cloned()
        else {
            return Ok(());
        };
        let view = self.task_view(bus, &bridge).await?;
        if !view.is_null() && validate_task(&view, &bridge, &self.state.principal_id).is_ok() {
            let failure = match outcome {
                crate::EngineApprovalOutcome::Denied => EngineFailure::ApprovalDeclined,
                crate::EngineApprovalOutcome::Expired => EngineFailure::ApprovalTimeout,
                crate::EngineApprovalOutcome::Cancelled
                | crate::EngineApprovalOutcome::Approved => EngineFailure::ApprovalUnavailable,
            };
            // Closing the card emits its existing update event, never a new chat-text intent.
            let mut ignored_notice = Vec::new();
            self.fail_approval(bus, &bridge, &view, failure, &mut ignored_notice).await?;
        } else {
            self.state.approvals.remove(conversation_id);
            self.save_state()?;
        }
        Ok(())
    }

    pub(crate) async fn complete_resumed_task(
        &mut self,
        bus: &mut impl AgentBus,
        conversation_id: &str,
        succeeded: bool,
    ) -> Result<()> {
        let Some(bridge) = self.state.approvals.get(conversation_id).cloned() else {
            return Ok(());
        };
        if bridge.phase != ApprovalPhase::Resuming {
            return Ok(());
        }
        let view = self.task_view(bus, &bridge).await?;
        self.update_task(
            bus,
            &bridge,
            &view,
            if succeeded { "done" } else { "failed" },
            if succeeded { "done" } else { "failed" },
        )
        .await?;
        self.state.approvals.remove(conversation_id);
        self.save_state()
    }

    async fn update_task(
        &mut self,
        bus: &mut impl AgentBus,
        bridge: &ApprovalBridge,
        view: &Value,
        state: &str,
        summary: &str,
    ) -> Result<()> {
        if terminal(view) {
            return Ok(());
        }
        let version =
            view["version"].as_u64().ok_or(Error::State)?.checked_add(1).ok_or(Error::Limit)?;
        let operation = task_operation(bridge, state);
        let mut body = task_update_from_view(bridge, view, version, state, None, Some(summary));
        body["message_id"] = json!(format!("prx-update-{operation}"));
        bus.request("task.update", body, Some(&operation)).await?;
        Ok(())
    }

    async fn decline_bridge(&mut self, bridge: &ApprovalBridge, now_ms: u64) -> Result<()> {
        match self
            .engine
            .decide(&bridge.conversation_id, &bridge.message_id, &bridge.decision_id, false, now_ms)
            .await
        {
            Err(error) if error.stops_host() => Err(error),
            Ok(()) | Err(_) => Ok(()),
        }
    }

    async fn task_view(
        &mut self,
        bus: &mut impl AgentBus,
        bridge: &ApprovalBridge,
    ) -> Result<Value> {
        bus.request(
            "task.get",
            json!({"conversation_id":bridge.task_conversation(),"task_id":bridge.task_id}),
            None,
        )
        .await
    }
}

pub(crate) fn valid(state: &crate::Checkpoint, signed_bridge: bool) -> bool {
    (signed_bridge || state.approvals.len() <= MAX_APPROVALS)
        && state.approvals.iter().all(|(conversation, bridge)| {
            conversation == &bridge.conversation_id
                && bridge
                    .task_conversation_id
                    .as_deref()
                    .is_none_or(|value| !value.is_empty() && value.len() <= 1024)
                && [
                    bridge.conversation_id.as_str(),
                    bridge.message_id.as_str(),
                    bridge.decision_id.as_str(),
                    bridge.task_id.as_str(),
                    bridge.step_id.as_str(),
                    bridge.pending_tool.as_str(),
                    bridge.grant_id.as_str(),
                    bridge.approval_id.as_str(),
                ]
                .into_iter()
                .all(|value| !value.is_empty() && value.len() <= 1024)
        })
}

pub(crate) fn grant_arguments(decision: &str, approval: &EngineApproval) -> Value {
    json!({"decision_id":decision,"pending_tool":approval.tool,
        "arguments_summary":approval.arguments_summary,"effect":approval.effect,
        "call_digest":approval.call_digest,"deadline_ms":approval.deadline_ms})
}

fn validate_task(view: &Value, bridge: &ApprovalBridge, principal_id: &str) -> Result<()> {
    if view["conversation_id"] != bridge.task_conversation()
        || view["task_id"] != bridge.task_id
        || view["assignee"] != principal_id
    {
        return Err(Error::State);
    }
    Ok(())
}

fn resolved(view: &Value, bridge: &ApprovalBridge) -> bool {
    view["version"].as_u64().is_some_and(|version| version >= 4)
        && view["state"] == "running"
        && view["steps"].as_array().is_some_and(|steps| {
            steps.iter().any(|step| step["id"] == bridge.step_id && step["needs_me"].is_null())
        })
}

fn awaiting_decision(view: &Value, bridge: &ApprovalBridge) -> bool {
    view["version"].as_u64().is_some_and(|version| version >= 3)
        && view["state"] == "needs_me"
        && view["steps"].as_array().is_some_and(|steps| {
            steps.iter().any(|step| {
                step["id"] == bridge.step_id
                    && step["needs_me"]["kind"] == "approval"
                    && step["needs_me"]["grant_id"] == bridge.grant_id
            })
        })
}

fn decision_or_pending(view: &Value, bridge: &ApprovalBridge) -> Result<bool> {
    let matching = view["approval_decisions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| {
            row["task_binding"]["task_id"] == bridge.task_id
                && row["task_binding"]["step_id"] == bridge.step_id
        })
        .collect::<Vec<_>>();
    if matching.is_empty() {
        return Err(Error::ApprovalAuthorityPending);
    }
    matching
        .into_iter()
        .find(|row| row["grant_id"] == bridge.grant_id)
        .and_then(|row| match row["status"].as_str() {
            Some("approved") => Some(true),
            Some("denied") => Some(false),
            _ => None,
        })
        .ok_or(Error::State)
}

fn decision(view: &Value, bridge: &ApprovalBridge) -> Result<bool> {
    decision_or_pending(view, bridge).map_err(|_| Error::State)
}

fn terminal(view: &Value) -> bool {
    matches!(view["state"].as_str(), Some("done" | "failed" | "cancelled"))
}

fn existing_step_title(view: &Value, step_id: &str) -> Option<String> {
    view["steps"]
        .as_array()?
        .iter()
        .find(|step| step["id"].as_str() == Some(step_id))?
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|title| !title.is_empty())
        .map(str::to_owned)
}

fn task_update_from_view(
    bridge: &ApprovalBridge,
    view: &Value,
    version: u64,
    state: &str,
    grant_id: Option<&str>,
    result_summary: Option<&str>,
) -> Value {
    let fallback_title = safe_tool_label(&bridge.pending_tool);
    let title = existing_step_title(view, &bridge.step_id).unwrap_or(fallback_title);
    let mut target_step = json!({
        "id": bridge.step_id,
        "title": title,
        "state": state
    });
    if let Some(grant_id) = grant_id {
        target_step["needs_me"] = json!({"kind": "approval", "grant_id": grant_id});
    }
    let mut steps = Vec::new();
    let mut replaced = false;
    if let Some(existing) = view["steps"].as_array() {
        for old in existing {
            if old["id"].as_str() == Some(bridge.step_id.as_str()) {
                steps.push(target_step.clone());
                replaced = true;
            } else if matches!(old["state"].as_str(), Some("done" | "failed" | "cancelled"))
                || !matches!(state, "done" | "failed")
            {
                steps.push(old.clone());
            } else if let (Some(id), Some(old_title)) =
                (old["id"].as_str(), old["title"].as_str().map(str::trim).filter(|s| !s.is_empty()))
            {
                steps.push(json!({"id": id, "title": old_title, "state": state}));
            } else {
                steps.push(old.clone());
            }
        }
    }
    if !replaced {
        steps.push(target_step);
    }
    let mut body = json!({
        "conversation_id": bridge.task_conversation(),
        "task_id": bridge.task_id,
        "message_id": format!("prx-task-{}-{version}", bridge.task_id),
        "version": version,
        "state": state,
        "steps": steps
    });
    if let Some(summary) = result_summary {
        body["result_summary"] = json!(summary);
    }
    body
}

fn task_operation(bridge: &ApprovalBridge, kind: &str) -> String {
    ramflux_protocol::hash_base64url(
        "ramflux.agent.prx.task.operation.v1",
        format!("{}:{kind}", bridge.task_id).as_bytes(),
    )
}

fn safe_tool_label(value: &str) -> String {
    let label = value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || "._:/ -".contains(*character))
        .take(96)
        .collect::<String>();
    let trimmed = label.trim();
    if trimmed.is_empty() { "prx.tool".into() } else { trimmed.to_owned() }
}

fn field<'a>(value: &'a Value, name: &'static str) -> Result<&'a str> {
    value[name]
        .as_str()
        .filter(|field| !field.is_empty() && field.len() <= 1024)
        .ok_or(Error::MalformedField(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, ConversationInput, Intent, Rule};
    use ramflux_sdk::LocalBusFrame;
    use std::os::unix::fs::PermissionsExt;

    #[derive(Default)]
    struct TestEngine {
        decisions: Vec<(String, String, bool)>,
        signed_bridge: bool,
        require_grant_in_list: bool,
    }

    impl EngineProvider for TestEngine {
        fn signed_bridge_approvals(&self) -> bool {
            self.signed_bridge
        }

        fn intents(&mut self, _input: &ConversationInput<'_>) -> Result<Vec<Intent>> {
            Ok(Vec::new())
        }

        fn decide_task<'a>(
            &'a mut self,
            scope: (&'a str, &'a str, &'a str),
            approved: bool,
            task: &'a Value,
            grants: &'a Value,
            now_ms: u64,
        ) -> impl std::future::Future<Output = Result<()>> + 'a {
            if self.require_grant_in_list && approved {
                let grant_id = task["approval_decisions"]
                    .as_array()
                    .and_then(|rows| rows.first())
                    .and_then(|row| row["grant_id"].as_str());
                let present = grant_id.is_some_and(|wanted| {
                    grants["grants"]
                        .as_array()
                        .is_some_and(|rows| rows.iter().any(|row| row["grant_id"] == wanted))
                });
                if !present {
                    return std::future::ready(Err(Error::ApprovalAuthorityPending));
                }
            }
            self.decisions.push((scope.0.into(), scope.2.into(), approved));
            let _ = now_ms;
            std::future::ready(Ok(()))
        }

        fn decide<'a>(
            &'a mut self,
            conversation_id: &'a str,
            _message_id: &'a str,
            decision_id: &'a str,
            approved: bool,
            _now_ms: u64,
        ) -> impl std::future::Future<Output = Result<()>> + 'a {
            self.decisions.push((conversation_id.into(), decision_id.into(), approved));
            std::future::ready(Ok(()))
        }
    }

    #[derive(Default)]
    struct TestBus {
        task: Value,
        grants: Value,
        standing_grant: bool,
        requests: Vec<(String, Value)>,
        replies: Vec<Value>,
        removed: bool,
        custom_conversations: Option<Vec<Value>>,
        refuse_method: Option<&'static str>,
        transient_bus_method: Option<&'static str>,
    }

    impl TestBus {
        fn apply_task_update(&mut self, body: Value) -> Result<Value> {
            let blocked_by_needs_me = self.task["steps"].as_array().is_some_and(|old_steps| {
                old_steps.iter().filter(|s| !s["needs_me"].is_null()).any(|old| {
                    let Some(new) = body["steps"].as_array().and_then(|steps| {
                        steps.iter().find(|candidate| candidate["id"] == old["id"])
                    }) else {
                        return true;
                    };
                    if new == old {
                        return false;
                    }
                    !(body["state"] == "failed"
                        && new["needs_me"].is_null()
                        && (new["state"] == "failed" || new["state"] == "cancelled")
                        && new["title"] == old["title"])
                })
            });
            if self.task["state"] == "proposed" || blocked_by_needs_me {
                return Err(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotPermitted));
            }
            let assignee = self.task["assignee"].clone();
            let decisions = self.task["approval_decisions"].clone();
            self.task = body;
            self.task["assignee"] = assignee;
            self.task["approval_decisions"] = decisions;
            Ok(json!({"accepted":true}))
        }

        fn respond(&mut self, method: &str, body: Value) -> Result<Value> {
            self.requests.push((method.into(), body.clone()));
            if self.transient_bus_method == Some(method) {
                return Err(Error::Bus);
            }
            if self.refuse_method == Some(method) {
                return Err(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotPermitted));
            }
            Ok(match method {
                "mcp.server.add" | "agent.approval.publish" | "agent.progress" => {
                    json!({"accepted":true})
                }
                "grant.list" => {
                    if self.grants.is_null() {
                        json!({"grants": []})
                    } else {
                        self.grants.clone()
                    }
                }
                "mcp.tool.started" if self.standing_grant => {
                    json!({"status":"ok","standing_approval_id":"standing"})
                }
                "mcp.tool.started" => json!({
                    "status":"approval_required",
                    "approval":{
                        "approval_id":"approval-1",
                        "details":{"requested_grant_id":"grant-1"}
                    }
                }),
                "task.get" => {
                    if self.task["task_id"] == body["task_id"] {
                        self.task.clone()
                    } else {
                        Value::Null
                    }
                }
                "task.list" => {
                    let tasks = if !self.task.is_null()
                        && self.task["conversation_id"] == body["conversation_id"]
                    {
                        vec![self.task.clone()]
                    } else {
                        Vec::new()
                    };
                    json!({"tasks": tasks, "next_cursor": null})
                }
                "task.propose" => {
                    self.task = json!({
                        "conversation_id":body["conversation_id"],
                        "task_id":body["task_id"],
                        "assignee":body["assignee"],
                        "version":1,
                        "state":"proposed",
                        "steps":body["steps"],
                        "approval_decisions":[]
                    });
                    json!({"accepted":true})
                }
                "task.update" => self.apply_task_update(body)?,
                "account.status" => {
                    json!({"principal_id":"agent-principal","client_mode":"headless_ai","local_device_authorized":true})
                }
                "device.list" => {
                    json!({"principal_id":"agent-principal","local_device_id":"agent-device","devices":[{"device_id":"agent-device"}]})
                }
                "identity.directory" => {
                    json!({"identities":[{"principal_id":"agent-principal","is_self":true,"kind":"headless_ai"},{"principal_id":"human-principal","kind":"human","contact_identity_commitment":"human-commitment","devices":[{"device_id":"human-device","target_delivery_id":"human-target"}]}],"next_cursor":null})
                }
                "conversation.directory" if self.removed => {
                    json!({"conversations":[],"next_cursor":null})
                }
                "conversation.directory" if self.custom_conversations.is_some() => {
                    json!({"conversations":self.custom_conversations.clone().unwrap_or_default(),"next_cursor":null})
                }
                "conversation.directory" => {
                    json!({"conversations":[{"id":"conversation","kind":"direct","participants":["agent-principal","human-principal"]},{"id":"other","kind":"direct","participants":["agent-principal","human-principal"]}],"next_cursor":null})
                }
                "message.read" => {
                    json!({"schema":ramflux_sdk::typed_read_model::READ_MODEL_SCHEMA,"snapshot_sequence":11,
                        "message":{"id":body["message_id"],"conversation_id":body["conversation_id"],
                            "hlc_ms":90_u64,"revision":1_u64,
                            "is_own":false,"state":"content","kind":"message","text":"hello",
                            "author":{"account_anchor":"human-commitment","device_id":"human-device","device_epoch":1},
                            "content":{"message":{"text":"hello"}}}})
                }
                "attachment.limits" => {
                    json!({"max_file_bytes":1_048_576_u64,"max_files":4_u64})
                }
                "message.receive" => json!({}),
                "message.submit" => {
                    self.replies.push(body);
                    json!({"accepted":true})
                }
                _ => return Err(Error::Unauthorized),
            })
        }
    }

    impl AgentBus for TestBus {
        fn request(
            &mut self,
            method: &str,
            body: Value,
            _operation: Option<&str>,
        ) -> impl std::future::Future<Output = Result<Value>> {
            std::future::ready(self.respond(method, body))
        }

        async fn next_event(&mut self) -> Result<LocalBusFrame> {
            std::future::pending().await
        }
    }

    fn host()
    -> std::result::Result<(tempfile::TempDir, AgentHost<TestEngine>), Box<dyn std::error::Error>>
    {
        let root = tempfile::tempdir()?;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
        let config = Config {
            socket: root.path().join("rfd.sock"),
            state_file: root.path().join("state.json"),
            account_id: "agent".into(),
            rules: vec![Rule { pattern: "unused".into(), reply: "unused".into(), surface: None }],
            engine: None,
            poll_interval_ms: 250,
            max_pending_turns: 8,
        };
        let mut host = AgentHost::new(config, TestEngine::default())?;
        host.state.principal_id = "agent-principal".into();
        Ok((root, host))
    }

    #[tokio::test]
    async fn signed_task_decision_is_the_only_path_to_prx_approval()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (_root, mut host) = host()?;
        let mut bus = TestBus::default();
        let started = host
            .start_approval(
                &mut bus,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "message".into(),
                    decision_id: "decision-7".into(),
                    approval: approval("filesystem.write"),
                    now_ms: 10,
                },
            )
            .await?;
        assert!(started);
        let server = bus
            .requests
            .iter()
            .find(|(method, _)| method == "mcp.server.add")
            .ok_or("missing server registration")?;
        assert_eq!(server.1["tool_scope"], "prx_pending_approval");
        let tool = bus
            .requests
            .iter()
            .find(|(method, _)| method == "mcp.tool.started")
            .ok_or("missing tool request")?;
        assert_eq!(tool.1["arguments"]["decision_id"], "decision-7");
        assert_eq!(tool.1["arguments"]["pending_tool"], "filesystem.write");
        assert_eq!(host.engine.decisions, Vec::new());

        bus.task["version"] = json!(2);
        bus.task["state"] = json!("running");
        host.drive_approvals(&mut bus, 20).await?;
        assert_eq!(bus.task["version"], 3);
        assert_eq!(bus.task["steps"][0]["needs_me"]["grant_id"], "grant-1");
        assert_eq!(host.engine.decisions, Vec::new());
        host.state.approvals.get_mut("conversation").ok_or("missing bridge")?.phase =
            ApprovalPhase::Proposed;
        host.drive_approvals(&mut bus, 21).await?;
        assert!(host.state.approvals["conversation"].phase == ApprovalPhase::AwaitingDecision);

        let bridge = host.state.approvals["conversation"].clone();
        bus.task["version"] = json!(4);
        bus.task["state"] = json!("running");
        bus.task["steps"] = json!([{"id":&bridge.step_id,"state":"running"}]);
        bus.task["approval_decisions"] = json!([{
            "grant_id":&bridge.grant_id,
            "status":"approved",
            "task_binding":{"task_id":&bridge.task_id,"step_id":&bridge.step_id}
        }]);
        host.drive_approvals(&mut bus, 30).await?;
        assert_eq!(host.engine.decisions, vec![("conversation".into(), "decision-7".into(), true)]);
        assert!(host.state.approvals["conversation"].phase == ApprovalPhase::Resuming);
        Ok(())
    }

    #[tokio::test]
    async fn standing_grant_never_approves_a_prx_decision()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (_root, mut host) = host()?;
        let mut bus = TestBus { standing_grant: true, ..TestBus::default() };
        let started = host
            .start_approval(
                &mut bus,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "message".into(),
                    decision_id: "decision-8".into(),
                    approval: approval("shell.exec"),
                    now_ms: 10,
                },
            )
            .await?;
        assert!(!started);
        assert_eq!(
            host.engine.decisions,
            vec![("conversation".into(), "decision-8".into(), false)]
        );
        assert!(host.state.approvals.is_empty());
        Ok(())
    }

    fn approval(tool: &str) -> EngineApproval {
        EngineApproval {
            tool: tool.into(),
            arguments_summary: json!({"path":"report.txt"}),
            effect: "file_write".into(),
            call_digest: "abc123".into(),
            deadline_ms: Some(600_010),
        }
    }

    fn prx_host(
        server: &crate::prx_test_support::FakePrx,
    ) -> std::result::Result<
        (tempfile::TempDir, AgentHost<crate::PrxEngine>),
        Box<dyn std::error::Error>,
    > {
        let (root, old) = host()?;
        let mut config = old.config.clone();
        drop(old);
        let token = root.path().join("token");
        std::fs::write(&token, "test-prx-token")?;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
        let prx = crate::PrxConfig {
            base_url: server.base_url.clone(),
            token_file: token,
            session_scope: crate::PrxSessionScope::PerConversation,
            request_timeout_s: 1,
            max_in_flight_per_conversation: 1,
            turn_timeout_s: 120,
            approval_timeout_s: 600,
            agent_name: None,
            erase_session_on_delete: false,
        };
        config.rules.clear();
        config.engine = Some(crate::EngineConfig::Prx { prx: prx.clone() });
        let engine = crate::PrxEngine::new(&prx, 8)?;
        let mut host = AgentHost::new(config, engine)?;
        host.state.principal_id = "agent-principal".into();
        Ok((root, host))
    }

    async fn request_approval(
        host: &mut AgentHost<crate::PrxEngine>,
        bus: &mut TestBus,
    ) -> Result<()> {
        host.engine
            .submit(
                crate::EngineInput {
                    conversation: ConversationInput {
                        conversation_id: "conversation",
                        message_id: "message",
                        text: "hello",
                    },
                    sender_display_name: "Human",
                    chat_kind: "direct",
                    mentioned: false,
                },
                1,
            )
            .await?;
        let events = host.engine.poll(2).await?;
        host.handle_engine_events(bus, events, 1, 2).await?;
        assert_eq!(bus.task["steps"][0]["title"], "filesystem.write");
        let request = bus
            .requests
            .iter()
            .find(|(method, _)| method == "mcp.tool.started")
            .ok_or(Error::State)?;
        assert_eq!(request.1["arguments"]["call_digest"], "abc123");
        assert_eq!(request.1["arguments"]["arguments_summary"]["path"], "report.txt");
        assert_eq!(request.1["arguments"]["effect"], "file_write");
        bus.task["version"] = json!(2);
        bus.task["state"] = json!("running");
        host.drive_approvals(bus, 3).await?;
        Ok(())
    }

    fn human_decision(bus: &mut TestBus, approved: bool) {
        let task = bus.task["task_id"].clone();
        bus.task["version"] = json!(4);
        bus.task["state"] = json!(if approved { "running" } else { "failed" });
        bus.task["steps"] =
            json!([{"id":"approval","state":if approved {"running"} else {"failed"}}]);
        bus.task["approval_decisions"] = json!([{"grant_id":"grant-1","status":if approved {"approved"} else {"denied"},"task_binding":{"task_id":task,"step_id":"approval"}}]);
    }

    #[tokio::test]
    async fn host_decline_and_prx_expiry_retire_bridge_without_overriding_task_authority()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::prx_test_support::{FakePrx, approval_steps, step};
        for timeout in [false, true] {
            let mut steps = approval_steps("1970-01-01T00:00:01Z");
            steps.push(step(
                hyper::Method::DELETE,
                "/api/sessions/conversation/approvals/decision-1",
                hyper::StatusCode::OK,
                json!({}),
            ));
            let server = FakePrx::start(steps).await?;
            let (_root, mut host) = prx_host(&server)?;
            let mut bus = TestBus::default();
            request_approval(&mut host, &mut bus).await?;
            assert_eq!(
                host.state.approvals["conversation"].deadline_ms,
                Some(1000),
                "finite HTTP approval expiry must survive optional-expiry conversion"
            );
            if !timeout {
                human_decision(&mut bus, false);
            }
            let events = host.drive_approvals(&mut bus, if timeout { 1000 } else { 4 }).await?;
            assert_eq!(bus.task["state"], "failed");
            assert!(bus.task["steps"][0]["needs_me"].is_null());
            assert!(host.state.last_refusal.is_none());
            assert!(host.state.approvals.is_empty());
            assert!(
                matches!(events.as_slice(), [EngineEvent::VisibleFailure {reason, ..}] if *reason == if timeout {EngineFailure::ApprovalTimeout} else {EngineFailure::ApprovalDeclined})
            );
            host.handle_engine_events(&mut bus, events, 1, 1000).await?;
            assert_eq!(bus.replies.len(), 1);
            assert!(server.seen().await.iter().any(|r| r.starts_with("DELETE ")));
        }
        Ok(())
    }

    #[tokio::test]
    async fn prx_409_fails_task_and_next_conversation_is_answered()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::prx_test_support::{FakePrx, accepted, approval_steps, step};
        use hyper::{Method, StatusCode};
        let mut steps = approval_steps("1970-01-01T00:05:00Z");
        steps.extend([
            step(Method::POST, "/api/sessions/conversation/approvals/decision-1", StatusCode::CONFLICT, json!({"error":"expired"})),
            step(Method::DELETE, "/api/sessions/conversation/approvals/decision-1", StatusCode::CONFLICT, json!({"error":"expired"})),
            step(Method::POST, "/api/sessions", StatusCode::CREATED, json!({"session_id":"rf-6b0fdd516d927d410a24ad61c2562a55"})),
            step(Method::POST, "/api/sessions/rf-6b0fdd516d927d410a24ad61c2562a55/message?mode=async", StatusCode::ACCEPTED, accepted("job-2")),
            step(Method::GET, "/api/jobs/job-2", StatusCode::OK, json!({"status":"succeeded","http_status":200,"result":{"status":"ok","reply":"other conversation answered"}})),
        ]);
        let server = FakePrx::start(steps).await?;
        let (_root, mut host) = prx_host(&server)?;
        let mut bus = TestBus::default();
        request_approval(&mut host, &mut bus).await?;
        human_decision(&mut bus, true);
        let events = host.drive_approvals(&mut bus, 4).await?;
        assert_eq!(bus.task["state"], "failed");
        assert!(host.state.approvals.is_empty());
        assert!(matches!(
            events.as_slice(),
            [EngineEvent::VisibleFailure { reason: EngineFailure::ApprovalUnavailable, .. }]
        ));
        host.handle_engine_events(&mut bus, events, 1, 4).await?;
        let mut event = LocalBusFrame::request(
            "event",
            Some("agent".into()),
            "stream",
            "message.received",
            json!({"message":{"conversation_id":"other","message_id":"message","sender_id":"human-principal"}}),
        );
        event.kind = ramflux_sdk::LocalBusFrameKind::Event;
        event.seq = Some(2);
        host.apply(&mut bus, event, 2000).await?;
        host.poll(&mut bus, 2001).await?;
        assert_eq!(bus.replies.len(), 2);
        assert_eq!(
            bus.replies[1]["plaintext_body_base64"],
            ramflux_protocol::encode_base64url(b"other conversation answered")
        );
        Ok(())
    }

    #[tokio::test]
    async fn resumed_turn_can_request_a_second_fresh_human_decision()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::prx_test_support::{FakePrx, accepted, approval_steps, approval_view, step};
        use hyper::{Method, StatusCode};
        let mut steps = approval_steps("1970-01-01T00:05:00Z");
        steps.extend([
            step(Method::POST, "/api/sessions/conversation/approvals/decision-1", StatusCode::OK, json!({})),
            step(Method::POST, "/api/sessions/conversation/approvals/decision-1/resume?mode=async", StatusCode::ACCEPTED, accepted("job-2")),
            step(Method::GET, "/api/jobs/job-2", StatusCode::OK, json!({"status":"succeeded","http_status":200,"result":{"status":"awaiting_approval","reply":"no approval needed","decision_id":"decision-2"}})),
            step(Method::GET, "/api/sessions/conversation/approvals/decision-2", StatusCode::OK, approval_view("decision-2", "1970-01-01T00:05:00Z")),
        ]);
        let server = FakePrx::start(steps).await?;
        let (_root, mut host) = prx_host(&server)?;
        let mut bus = TestBus::default();
        request_approval(&mut host, &mut bus).await?;
        let first_task = bus.task["task_id"].clone();
        let config = host.config.clone();
        drop(host);
        let engine = crate::PrxEngine::new(
            config
                .engine
                .as_ref()
                .and_then(crate::EngineConfig::prx)
                .ok_or("missing engine config")?,
            8,
        )?;
        let mut host = AgentHost::new(config, engine)?;
        assert!(host.state.approvals["conversation"].phase == ApprovalPhase::AwaitingDecision);
        assert_eq!(
            host.state.approvals["conversation"].deadline_ms,
            Some(300_000),
            "restored approval must retain the remote finite deadline"
        );
        human_decision(&mut bus, true);
        host.drive_approvals(&mut bus, 4).await?;
        let events = host.engine.poll(5).await?;
        host.handle_engine_events(&mut bus, events, 1, 5).await?;
        assert_ne!(bus.task["task_id"], first_task);
        assert_eq!(host.state.approvals["conversation"].decision_id, "decision-2");
        assert!(host.state.approvals["conversation"].phase == ApprovalPhase::Proposed);
        assert_eq!(
            server
                .seen()
                .await
                .iter()
                .filter(|s| s.starts_with("POST ")
                    && s.contains("approvals/decision-")
                    && !s.contains("resume"))
                .count(),
            1
        );
        assert_eq!(bus.replies, Vec::<Value>::new());
        assert!(server.bodies().await.iter().any(|body| body["approved"] == true));
        Ok(())
    }

    #[tokio::test]
    async fn removal_discovered_before_output_retires_the_local_and_remote_approval()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::prx_test_support::{FakePrx, approval_steps, step};
        let mut steps = approval_steps("1970-01-01T00:05:00Z");
        steps.push(step(
            hyper::Method::DELETE,
            "/api/sessions/conversation/approvals/decision-1",
            hyper::StatusCode::OK,
            json!({}),
        ));
        let server = FakePrx::start(steps).await?;
        let (_root, mut host) = prx_host(&server)?;
        let mut bus = TestBus::default();
        request_approval(&mut host, &mut bus).await?;
        bus.removed = true;
        host.handle_engine_events(
            &mut bus,
            vec![EngineEvent::VisibleFailure {
                conversation_id: "conversation".into(),
                message_id: "message".into(),
                reason: EngineFailure::Rejected,
            }],
            2,
            4,
        )
        .await?;
        assert!(host.state.approvals.is_empty());
        assert_eq!(host.engine.active_conversations(), Vec::<String>::new());
        assert_eq!(bus.replies, Vec::<Value>::new());
        assert!(server.seen().await.iter().any(|s| s.starts_with("DELETE ")));
        Ok(())
    }

    fn recovery_steps() -> Vec<crate::prx_test_support::Step> {
        use crate::prx_test_support::{accepted, approval_steps, step};
        use hyper::{Method, StatusCode};
        let mut steps = approval_steps("1970-01-01T00:05:00Z");
        steps.extend([
            step(Method::DELETE, "/api/sessions/conversation/approvals/decision-1", StatusCode::OK, json!({})),
            step(Method::POST, "/api/sessions", StatusCode::CREATED, json!({"session_id":"rf-6b0fdd516d927d410a24ad61c2562a55"})),
            step(Method::POST, "/api/sessions/rf-6b0fdd516d927d410a24ad61c2562a55/message?mode=async", StatusCode::ACCEPTED, accepted("job-2")),
            step(Method::GET, "/api/jobs/job-2", StatusCode::OK, json!({"status":"succeeded","http_status":200,"result":{"status":"ok","reply":"recovered"}})),
        ]);
        steps
    }

    fn incoming(conversation: &str, message: &str, seq: u64) -> LocalBusFrame {
        let mut event = LocalBusFrame::request(
            "event",
            Some("agent".into()),
            "stream",
            "message.received",
            json!({"message":{"conversation_id":conversation,"message_id":message,"sender_id":"human-principal"}}),
        );
        event.kind = ramflux_sdk::LocalBusFrameKind::Event;
        event.seq = Some(seq);
        event
    }

    async fn assert_recovery(
        host: &mut AgentHost<crate::PrxEngine>,
        bus: &mut TestBus,
        server: &crate::prx_test_support::FakePrx,
    ) -> Result<()> {
        assert!(!host.engine.is_busy("conversation"));
        assert!(host.state.approvals.is_empty());
        let state = host.engine.checkpoint()?.ok_or(Error::State)?;
        assert_eq!(state["completed"], json!({}));
        assert_eq!(state["pending"], json!({}));
        assert!(host.engine.poll(5).await?.is_empty());
        assert!(server.seen().await.iter().any(|r| r.starts_with("DELETE ")));
        host.apply(bus, incoming("other", "message", 10), 2000).await?;
        host.poll(bus, 2001).await?;
        assert_eq!(bus.replies.len(), 2);
        assert_eq!(
            bus.replies[0]["plaintext_body_base64"],
            ramflux_protocol::encode_base64url(
                EngineFailure::ApprovalUnavailable.reply().as_bytes()
            )
        );
        assert_eq!(
            bus.replies[1]["plaintext_body_base64"],
            ramflux_protocol::encode_base64url(b"recovered")
        );
        Ok(())
    }

    #[tokio::test]
    async fn refused_approval_start_is_acknowledged_and_other_conversations_progress()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        for method in ["mcp.server.add", "mcp.tool.started", "task.propose"] {
            let server = crate::prx_test_support::FakePrx::start(recovery_steps()).await?;
            let (_root, mut host) = prx_host(&server)?;
            let mut bus = TestBus { refuse_method: Some(method), ..TestBus::default() };
            host.apply(&mut bus, incoming("conversation", "message", 1), 1).await?;
            host.poll(&mut bus, 2).await?;
            bus.refuse_method = None;
            assert_recovery(&mut host, &mut bus, &server).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn missing_awaiting_task_declines_and_frees_the_conversation()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let server = crate::prx_test_support::FakePrx::start(recovery_steps()).await?;
        let (_root, mut host) = prx_host(&server)?;
        let mut bus = TestBus::default();
        request_approval(&mut host, &mut bus).await?;
        bus.task = Value::Null;
        host.poll(&mut bus, 4).await?;
        assert_recovery(&mut host, &mut bus, &server).await?;
        Ok(())
    }

    #[tokio::test]
    async fn mismatched_task_is_not_mutated_and_its_bridge_is_retired()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let server = crate::prx_test_support::FakePrx::start(recovery_steps()).await?;
        let (_root, mut host) = prx_host(&server)?;
        let mut bus = TestBus::default();
        request_approval(&mut host, &mut bus).await?;
        bus.task["assignee"] = json!("another-agent");
        let before = bus.task.clone();
        host.poll(&mut bus, 4).await?;
        assert_eq!(bus.task, before);
        assert_recovery(&mut host, &mut bus, &server).await?;
        Ok(())
    }

    #[tokio::test]
    async fn busy_hints_bypass_the_reply_interval_without_submitting_another_turn()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use crate::prx_test_support::{FakePrx, accepted, step};
        use hyper::{Method, StatusCode};
        let server = FakePrx::start(vec![
            step(
                Method::POST,
                "/api/sessions",
                StatusCode::CREATED,
                json!({"session_id":"conversation"}),
            ),
            step(
                Method::POST,
                "/api/sessions/conversation/message?mode=async",
                StatusCode::ACCEPTED,
                accepted("job-1"),
            ),
        ])
        .await?;
        let (_root, mut host) = prx_host(&server)?;
        let mut bus = TestBus::default();
        for (index, id) in ["message", "second", "third"].into_iter().enumerate() {
            let seq = u64::try_from(index)? + 1;
            host.apply(&mut bus, incoming("conversation", id, seq), 1000 + seq).await?;
        }
        assert!(host.engine.is_busy("conversation"));
        assert!(host.state.last_refusal.is_none());
        assert_eq!(bus.replies.len(), 2);
        for reply in bus.replies {
            assert_eq!(
                reply["plaintext_body_base64"],
                ramflux_protocol::encode_base64url(EngineFailure::Busy.reply().as_bytes())
            );
        }
        assert_eq!(
            server.seen().await.iter().filter(|r| r.ends_with("message?mode=async")).count(),
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn restored_host_bridge_deadline_is_capped_by_configuration()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let server = crate::prx_test_support::FakePrx::start(recovery_steps()).await?;
        let (_root, mut host) = prx_host(&server)?;
        let mut bus = TestBus::default();
        request_approval(&mut host, &mut bus).await?;
        host.state.approvals.get_mut("conversation").ok_or("bridge")?.deadline_ms = Some(u64::MAX);
        host.save_state()?;
        let config = host.config.clone();
        drop(host);
        let engine = crate::PrxEngine::new(
            config.engine.as_ref().and_then(crate::EngineConfig::prx).ok_or("config")?,
            8,
        )?;
        let before = crate::bus::now_ms();
        let host = AgentHost::new(config, engine)?;
        let deadline =
            host.state.approvals["conversation"].deadline_ms.ok_or("missing HTTP deadline")?;
        assert!(
            deadline >= before + 600_000 && deadline <= crate::bus::now_ms() + 600_000,
            "HTTP recovery must still cap restored deadlines to the configured bound"
        );
        Ok(())
    }

    #[tokio::test]
    async fn group_turn_routes_supervised_approval_task_to_custodian_dm_and_rejects_missing_custodian()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let group_id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let dm_id = "dm:agent-anchor:owner-anchor";

        // Negative control 1: without custodian_scope, fails closed even when a single direct DM exists.
        {
            let (_root, mut unconfigured_host) = host()?;
            let mut single_dm_bus = TestBus {
                custom_conversations: Some(vec![json!({
                    "id": "dm:agent-anchor:stranger-anchor",
                    "kind": "direct",
                    "group_id": null,
                    "participants": ["agent-principal", "stranger-principal"]
                })]),
                ..TestBus::default()
            };
            let err = unconfigured_host
                .start_approval(
                    &mut single_dm_bus,
                    ApprovalRequest {
                        conversation_id: group_id.into(),
                        message_id: "msg-neg".into(),
                        decision_id: "dec-neg".into(),
                        approval: approval("shell.exec"),
                        now_ms: 50,
                    },
                )
                .await
                .err()
                .ok_or("group approval without custodian unexpectedly succeeded")?;
            assert!(matches!(err, Error::Unauthorized), "expected Unauthorized, got {err:?}");
            assert!(unconfigured_host.state.approvals.is_empty());
        }

        // Negative control 2: custodian_scope configured, but custodian DM missing/removed fails before state mutation.
        {
            let (_root, mut missing_dm_host) = host()?;
            missing_dm_host.custodian_scope = Some(crate::CustodianApprovalScope {
                owner_principal_id: "human-principal".into(),
                owner_anchor: "human-commitment".into(),
                dm_conversation_id: dm_id.into(),
            });
            let mut no_custodian_dm_bus = TestBus::default();
            let err = missing_dm_host
                .start_approval(
                    &mut no_custodian_dm_bus,
                    ApprovalRequest {
                        conversation_id: group_id.into(),
                        message_id: "msg-no-dm".into(),
                        decision_id: "dec-no-dm".into(),
                        approval: approval("shell.exec"),
                        now_ms: 60,
                    },
                )
                .await
                .err()
                .ok_or("group approval without active custodian DM unexpectedly succeeded")?;
            assert!(matches!(err, Error::Unauthorized), "expected Unauthorized, got {err:?}");
            assert!(missing_dm_host.state.approvals.is_empty());
        }

        // Positive control: configured custodian_scope + active custodian DM routes task.propose to dm_id.
        let (_root, mut configured_host) = host()?;
        configured_host.custodian_scope = Some(crate::CustodianApprovalScope {
            owner_principal_id: "human-principal".into(),
            owner_anchor: "human-commitment".into(),
            dm_conversation_id: dm_id.into(),
        });
        let mut bus = TestBus {
            custom_conversations: Some(vec![json!({
                "id": dm_id,
                "kind": "direct",
                "group_id": null,
                "participants": ["agent-principal", "human-principal"]
            })]),
            ..TestBus::default()
        };
        let started = configured_host
            .start_approval(
                &mut bus,
                ApprovalRequest {
                    conversation_id: group_id.into(),
                    message_id: "msg-grp-1".into(),
                    decision_id: "dec-grp-1".into(),
                    approval: approval("shell.exec"),
                    now_ms: 100,
                },
            )
            .await?;
        assert!(started);
        let bridge = configured_host
            .state
            .approvals
            .get(group_id)
            .ok_or("group bridge missing under group_id key")?;
        assert_eq!(bridge.conversation_id, group_id);
        assert_eq!(bridge.task_conversation(), dm_id);
        let propose = bus
            .requests
            .iter()
            .find(|(method, _)| method == "task.propose")
            .ok_or("missing task.propose")?;
        assert_eq!(propose.1["conversation_id"], json!(dm_id));
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn signed_bridge_approval_closes_card_and_task_on_expiry_or_turn_failure()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        for expire_by_deadline in [true, false] {
            let root = tempfile::tempdir()?;
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
            let bridge_sock = root.path().join("bridge.sock");
            let listener = UnixListener::bind(&bridge_sock)?;
            std::fs::set_permissions(&bridge_sock, std::fs::Permissions::from_mode(0o600))?;
            let bridge_cfg = crate::BridgeConfig {
                sync: None,
                socket: bridge_sock,
                workspace_dir: root.path().join("prx-ws"),
                authorization: crate::BridgeAuthorization::Supervised,
            };
            std::fs::create_dir(&bridge_cfg.workspace_dir)?;
            let config = Config {
                socket: root.path().join("rfd.sock"),
                state_file: root.path().join("state.json"),
                account_id: "agent".into(),
                rules: Vec::new(),
                engine: Some(crate::EngineConfig::Bridge { bridge: bridge_cfg.clone() }),
                poll_interval_ms: 250,
                max_pending_turns: 8,
            };
            let (asked_tx, asked_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let peer = tokio::spawn(async move {
                let (socket, _) = listener.accept().await?;
                let (reader, mut writer) = socket.into_split();
                let mut lines = BufReader::new(reader).lines();
                let hello_line = lines.next_line().await?.ok_or("missing hello")?;
                let hello_msg: Value = serde_json::from_str(&hello_line)?;
                writer
                    .write_all(
                        format!(
                            "{}\n",
                            json!({"jsonrpc":"2.0","id":hello_msg["id"],"result":{"ok":true,"prx_version":"fixture","effective_autonomy":"supervised","capabilities":["bridge_v1","bridge_multi_account_v1","bridge_reply_attachment_v1","bridge_attachment_verify_v1","bridge_named_agent_v1","bridge_object_ref_v1","bridge_approval_outcome_v1","bridge_agent_runtime_v1"]}})
                        )
                        .as_bytes(),
                    )
                    .await?;
                let mut inbound_seen = false;
                while !inbound_seen {
                    let line = lines.next_line().await?.ok_or("missing inbound")?;
                    let frame: Value = serde_json::from_str(&line)?;
                    let method = frame.get("method").and_then(Value::as_str);
                    if method == Some("inbound.message") {
                        inbound_seen = true;
                        writer
                            .write_all(
                                format!(
                                    "{}\n",
                                    json!({"jsonrpc":"2.0","id":frame["id"],"result":{"ok":true}})
                                )
                                .as_bytes(),
                            )
                            .await?;
                    } else if frame.get("id").is_some() {
                        writer
                            .write_all(
                                format!(
                                    "{}\n",
                                    json!({"jsonrpc":"2.0","id":frame["id"],"result":{"ok":true}})
                                )
                                .as_bytes(),
                            )
                            .await?;
                    }
                }
                writer
                    .write_all(
                        format!(
                            "{}\n",
                            json!({
                                "jsonrpc":"2.0",
                                "id":"ask-1",
                                "method":"approval.request",
                                "params":{
                                    "conversation_id":"conversation",
                                    "turn_id":"m.msg-1",
                                    "approval_id":"dec-bridge-1",
                                    "tool_name":"filesystem.write",
                                    "arguments_redacted":{"path":"out.txt"},
                                    "args_hash":"0000000000000000000000000000000000000000000000000000000000000000",
                                    "risk":"high",
                                    "expires_at_ms":5_000_u64
                                }
                            })
                        )
                        .as_bytes(),
                    )
                    .await?;
                let _ack = lines.next_line().await?.ok_or("missing ask ack")?;
                let _ = asked_tx.send(());
                let _ = release_rx.await;
                if expire_by_deadline {
                    let cancel_line = lines.next_line().await?.ok_or("missing turn.cancel")?;
                    let cancel_msg: Value = serde_json::from_str(&cancel_line)?;
                    assert_eq!(cancel_msg["method"], json!("turn.cancel"));
                    writer
                        .write_all(
                            format!(
                                "{}\n",
                                json!({"jsonrpc":"2.0","id":cancel_msg["id"],"result":{"ok":true}})
                            )
                            .as_bytes(),
                        )
                        .await?;
                } else {
                    writer
                        .write_all(
                            format!(
                                "{}\n",
                                json!({
                                    "jsonrpc":"2.0",
                                    "id":"fail-1",
                                    "method":"turn.status",
                                    "params":{
                                        "conversation_id":"conversation",
                                        "turn_id":"m.msg-1",
                                        "state":"failed",
                                        "error":{"code":"tool_crash"}
                                    }
                                })
                            )
                            .as_bytes(),
                        )
                        .await?;
                    let _fail_ack = lines.next_line().await?.ok_or("missing fail ack")?;
                }
                let _ = done_tx.send(());
                Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
            });

            let engine = crate::BridgeEngine::new(&bridge_cfg, "agent")?;
            let mut host = AgentHost::new(config, engine)?;
            host.state.principal_id = "agent-principal".into();
            host.state.device_id = "agent-device".into();
            host.engine.configure_authorization(&ramflux_protocol::message::AgentRecord {
                lifecycle: "U".into(),
                config: Some(ramflux_protocol::message::AgentConfigData {
                    autonomy: "supervised".into(),
                    enabled: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })?;
            let mut bus = TestBus::default();
            host.apply(&mut bus, incoming("conversation", "msg-1", 1), 100).await?;
            asked_rx.await?;
            for _ in 0..20 {
                host.poll(&mut bus, 200).await?;
                if host.state.approvals.contains_key("conversation") {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(host.state.approvals.contains_key("conversation"));
            bus.task["version"] = json!(2);
            bus.task["state"] = json!("running");
            host.drive_approvals(&mut bus, 300).await?;

            // Negative control: before deadline_ms (5_000) with no turn failure, card and task stay open.
            host.poll(&mut bus, 4_999).await?;
            assert_eq!(bus.task["state"], json!("needs_me"));
            assert!(!bus.task["steps"][0]["needs_me"].is_null());
            assert!(host.state.approvals["conversation"].phase == ApprovalPhase::AwaitingDecision);

            let _ = release_tx.send(());
            if expire_by_deadline {
                host.poll(&mut bus, 5_000).await?;
                done_rx.await?;
            } else {
                done_rx.await?;
                for _ in 0..20 {
                    host.poll(&mut bus, 1_000).await?;
                    if host.state.approvals.is_empty() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            }

            assert!(
                host.state.approvals.is_empty(),
                "bridge approval entry must clear on expiry/turn failure (expire={expire_by_deadline})"
            );
            assert_eq!(bus.task["state"], json!("failed"));
            assert!(bus.task["steps"][0]["needs_me"].is_null());
            let decided_publish = bus
                .requests
                .iter()
                .rev()
                .find(|(method, body)| {
                    method == "agent.approval.publish" && body["status"] == "decided"
                })
                .map(|(_, body)| body)
                .ok_or("missing decided agent.approval.publish")?;
            assert_eq!(decided_publish["approval_id"], json!("dec-bridge-1"));
            assert!(decided_publish["decider"].is_null());
            if expire_by_deadline {
                assert_eq!(decided_publish["outcome"], json!("expired"));
                assert_eq!(decided_publish["reason"], json!("deadline"));
                assert!(decided_publish["error_code"].is_null());
            } else {
                assert_eq!(decided_publish["outcome"], json!("cancelled"));
                assert_eq!(decided_publish["error_code"], json!("tool_crash"));
            }
            host.engine.shutdown().await;
            if let Err(err) = peer.await? {
                return Err(err.to_string().into());
            }
        }
        Ok(())
    }

    struct MultiTaskBus {
        tasks: Vec<Value>,
        updates: Vec<Value>,
    }

    impl AgentBus for MultiTaskBus {
        fn request(
            &mut self,
            method: &str,
            body: Value,
            _operation: Option<&str>,
        ) -> impl std::future::Future<Output = Result<Value>> {
            let response = match method {
                "conversation.directory" => Ok(json!({
                    "conversations": [
                        {"id": "dm-custodian", "kind": "direct", "participants": ["agent-principal", "human-principal"]}
                    ],
                    "next_cursor": null
                })),
                "task.list" => Ok(json!({"tasks": self.tasks.clone(), "next_cursor": null})),
                "task.get" => Ok(self
                    .tasks
                    .iter()
                    .find(|row| row["task_id"] == body["task_id"])
                    .cloned()
                    .unwrap_or(Value::Null)),
                "task.update" => {
                    if let Some(existing) =
                        self.tasks.iter_mut().find(|row| row["task_id"] == body["task_id"])
                    {
                        existing["version"] = body["version"].clone();
                        existing["state"] = body["state"].clone();
                        existing["steps"] = body["steps"].clone();
                    }
                    self.updates.push(body);
                    Ok(json!({"accepted": true}))
                }
                _ => Err(Error::Unauthorized),
            };
            std::future::ready(response)
        }

        async fn next_event(&mut self) -> Result<LocalBusFrame> {
            std::future::pending().await
        }
    }

    fn seeded_multi_task_bus() -> MultiTaskBus {
        MultiTaskBus {
            tasks: vec![
                json!({
                    "conversation_id": "dm-custodian",
                    "task_id": "prx-pIjqmNDlhvyn",
                    "assignee": "agent-principal",
                    "version": 3,
                    "state": "needs_me",
                    "steps": [{"id": "approval", "title": "Approve shell", "state": "needs_me", "needs_me": {"kind": "approval", "grant_id": "grant-old"}}],
                    "approval_decisions": []
                }),
                json!({
                    "conversation_id": "dm-custodian",
                    "task_id": "prx-wr5IKtAtOZ6t",
                    "assignee": "agent-principal",
                    "version": 2,
                    "state": "running",
                    "steps": [{"id": "approval", "title": "Approve read", "state": "running"}],
                    "approval_decisions": []
                }),
                json!({
                    "conversation_id": "dm-custodian",
                    "task_id": "prx-active-1",
                    "assignee": "agent-principal",
                    "version": 3,
                    "state": "needs_me",
                    "steps": [{"id": "approval", "title": "Approve shell", "state": "needs_me", "needs_me": {"kind": "approval", "grant_id": "grant-active"}}],
                    "approval_decisions": []
                }),
                json!({
                    "conversation_id": "dm-custodian",
                    "task_id": "manual-task-1",
                    "assignee": "agent-principal",
                    "version": 2,
                    "state": "running",
                    "steps": [{"id": "step-1", "title": "Manual work", "state": "running"}],
                    "approval_decisions": []
                }),
            ],
            updates: Vec::new(),
        }
    }

    #[tokio::test]
    async fn orphan_prx_task_sweep_retires_detached_needs_me_and_running_without_touching_active()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (_root, mut host) = host()?;
        host.engine.signed_bridge = true;
        host.custodian_scope = Some(crate::CustodianApprovalScope {
            owner_principal_id: "human-principal".into(),
            owner_anchor: "human-anchor".into(),
            dm_conversation_id: "dm-custodian".into(),
        });
        host.state.approvals.insert(
            "dm-custodian".into(),
            ApprovalBridge {
                conversation_id: "dm-custodian".into(),
                task_conversation_id: Some("dm-custodian".into()),
                message_id: "msg-active".into(),
                decision_id: "dec-active".into(),
                task_id: "prx-active-1".into(),
                step_id: "approval".into(),
                pending_tool: "shell".into(),
                grant_id: "grant-active".into(),
                approval_id: "app-active".into(),
                deadline_ms: Some(90_000),
                phase: ApprovalPhase::AwaitingDecision,
            },
        );

        let mut bus = seeded_multi_task_bus();
        host.drive_approvals(&mut bus, 1_000).await?;
        assert_eq!(bus.updates.len(), 2);
        assert_eq!(bus.tasks[0]["state"], json!("failed"));
        assert!(bus.tasks[0]["steps"][0]["needs_me"].is_null());
        assert_eq!(bus.tasks[1]["state"], json!("failed"));
        assert_eq!(bus.tasks[2]["state"], json!("needs_me"));
        assert_eq!(bus.tasks[3]["state"], json!("running"));

        let count_before = bus.updates.len();
        host.drive_approvals(&mut bus, 30_000).await?;
        assert_eq!(bus.updates.len(), count_before);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_needs_me_task_closes_card_and_unblocks_subsequent_turns_with_structured_labels()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (_root, mut host) = host()?;
        host.engine.signed_bridge = true;
        let mut bus = TestBus::default();
        let started = host
            .start_approval(
                &mut bus,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "msg-turn-1".into(),
                    decision_id: "decision-cancel-1".into(),
                    approval: approval("shell.exec"),
                    now_ms: 100,
                },
            )
            .await?;
        assert!(started);

        // Structured tool identifiers without hardcoded English sentence prefixes.
        let propose = bus
            .requests
            .iter()
            .find(|(method, _)| method == "task.propose")
            .ok_or("missing task.propose")?;
        assert_eq!(propose.1["title"], json!("shell.exec"));
        assert_eq!(propose.1["steps"][0]["title"], json!("shell.exec"));
        let pending_card = bus
            .requests
            .iter()
            .find(|(method, body)| {
                method == "agent.approval.publish" && body["status"] == json!("pending")
            })
            .ok_or("missing pending card publish")?;
        assert_eq!(pending_card.1["preview"], json!("shell.exec"));

        // Advance task to NeedsMe (version 3).
        bus.task["version"] = json!(2);
        bus.task["state"] = json!("running");
        host.drive_approvals(&mut bus, 110).await?;
        assert_eq!(bus.task["state"], json!("needs_me"));
        assert_eq!(bus.task["steps"][0]["title"], json!("shell.exec"));

        // Negative control: while NeedsMe is still open, a second distinct turn approval in the
        // same conversation is blocked by the open approval slot.
        let blocked = host
            .start_approval(
                &mut bus,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "msg-turn-2".into(),
                    decision_id: "decision-turn-2".into(),
                    approval: approval("filesystem.read"),
                    now_ms: 120,
                },
            )
            .await;
        assert!(
            matches!(blocked, Err(Error::Limit)),
            "negative control: open uncancelled NeedsMe must hold the conversation slot"
        );

        // Positive proof: requester explicitly cancels the open NeedsMe task.
        bus.task["version"] = json!(4);
        bus.task["state"] = json!("cancelled");
        bus.task["steps"][0]["state"] = json!("cancelled");
        bus.task["steps"][0]["needs_me"] = Value::Null;
        host.drive_approvals(&mut bus, 130).await?;

        assert!(
            host.state.approvals.is_empty(),
            "explicit task.cancel on NeedsMe must immediately retire the approval bridge"
        );
        assert_eq!(
            host.engine.decisions,
            vec![("conversation".into(), "decision-cancel-1".into(), false)],
            "retiring cancelled NeedsMe must cancel the engine approval turn"
        );
        let cancelled_card = bus
            .requests
            .iter()
            .rfind(|(method, body)| {
                method == "agent.approval.publish" && body["status"] == json!("decided")
            })
            .ok_or("missing cancelled card closure")?;
        assert_eq!(cancelled_card.1["outcome"], json!("cancelled"));
        assert_eq!(cancelled_card.1["error_code"], json!("cancelled"));
        assert_eq!(cancelled_card.1["preview"], json!("cancelled"));

        // Subsequent turn in the same conversation immediately succeeds without waiting for timeout.
        bus.task = Value::Null;
        let next_turn = host
            .start_approval(
                &mut bus,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "msg-turn-2".into(),
                    decision_id: "decision-turn-2".into(),
                    approval: approval("filesystem.read"),
                    now_ms: 140,
                },
            )
            .await?;
        assert!(next_turn, "multi-turn conversation must unblock immediately after NeedsMe cancel");
        Ok(())
    }

    #[tokio::test]
    async fn transient_bus_error_preserves_approval_bridge_and_publishes_agent_anchor()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (_dir, mut host_instance) = host()?;
        host_instance.engine.signed_bridge = true;
        host_instance.state.agent_anchor = "anchor-agent-r10".into();
        let mut bus = TestBus::default();
        host_instance
            .start_approval(
                &mut bus,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "msg-transient-1".into(),
                    decision_id: "decision-transient-1".into(),
                    approval: approval("   "),
                    now_ms: 100,
                },
            )
            .await?;
        let pending_card = bus
            .requests
            .iter()
            .find(|(method, body)| {
                method == "agent.approval.publish" && body["status"] == json!("pending")
            })
            .ok_or("missing pending card publish")?;
        assert_eq!(pending_card.1["agent"], json!("anchor-agent-r10"));
        assert_eq!(
            pending_card.1["tool"],
            json!("prx.tool"),
            "whitespace-only tool names must fall back to prx.tool"
        );

        // User accepts proposal (v2, running) with an extra step present in view.
        bus.task["version"] = json!(2);
        bus.task["state"] = json!("running");
        bus.task["steps"] = json!([
            {"id": "prep", "title": "prepare", "state": "done"},
            {"id": "approval", "title": "prx.tool", "state": "proposed"}
        ]);

        // Transient NetworkingPending / Error::Bus during open_needs_me MUST NOT abandon bridge.
        bus.transient_bus_method = Some("task.update");
        let transient = host_instance.drive_approvals(&mut bus, 110).await;
        assert!(matches!(transient, Err(Error::Bus)));
        assert!(
            host_instance.state.approvals.contains_key("conversation"),
            "transient Error::Bus must preserve open ApprovalBridge across reconnects"
        );
        assert!(
            host_instance.engine.decisions.is_empty(),
            "transient Error::Bus must not decline the pending engine approval"
        );

        // Once bus recovers, open_needs_me succeeds on the next poll and preserves both steps.
        bus.transient_bus_method = None;
        host_instance.drive_approvals(&mut bus, 120).await?;
        assert_eq!(bus.task["state"], json!("needs_me"));
        assert_eq!(bus.task["version"], json!(3));
        assert_eq!(bus.task["steps"].as_array().map(Vec::len), Some(2));
        assert_eq!(bus.task["steps"][0]["id"], json!("prep"));
        assert_eq!(bus.task["steps"][1]["id"], json!("approval"));
        assert_eq!(bus.task["steps"][1]["state"], json!("needs_me"));
        assert!(!bus.task["steps"][1]["needs_me"]["grant_id"].is_null());

        // Negative control: permanent refusal on open_needs_me still abandons cleanly.
        let (_dir2, mut host2) = host()?;
        host2.engine.signed_bridge = true;
        let mut bus2 = TestBus::default();
        host2
            .start_approval(
                &mut bus2,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "msg-perm-1".into(),
                    decision_id: "decision-perm-1".into(),
                    approval: approval("shell.exec"),
                    now_ms: 200,
                },
            )
            .await?;
        bus2.task["version"] = json!(2);
        bus2.task["state"] = json!("running");
        bus2.refuse_method = Some("task.update");
        let events = host2.drive_approvals(&mut bus2, 210).await?;
        assert!(
            host2.state.approvals.is_empty(),
            "negative control: permanent SurfaceRefused must retire the bridge instead of looping"
        );
        assert_eq!(events.len(), 1);
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn inline_task_resolve_before_signed_decision_waits_within_deadline_and_fails_closed_on_timeout_or_conflict()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        // 1. Positive control: `settle_inline_task_resolve` updates task to v4 running (`needs_me: null`)
        // 2 poll cycles BEFORE `task_approval_transport` lands the signed `approval_decisions` row.
        // Host must stay in AwaitingDecision without cancelling, then resume once the decision lands.
        let (_dir, mut host_ok) = host()?;
        host_ok.engine.signed_bridge = true;
        host_ok.engine.require_grant_in_list = true;
        let mut bus_ok = TestBus::default();
        host_ok
            .start_approval(
                &mut bus_ok,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "msg-race-1".into(),
                    decision_id: "decision-race-1".into(),
                    approval: approval("shell.exec"),
                    now_ms: 100,
                },
            )
            .await?;
        bus_ok.task["version"] = json!(2);
        bus_ok.task["state"] = json!("running");
        host_ok.drive_approvals(&mut bus_ok, 110).await?;
        assert_eq!(bus_ok.task["state"], json!("needs_me"));

        let bridge = host_ok.state.approvals["conversation"].clone();
        // Inline `task.resolve(resume)` arrives first; `approval_decisions` is still empty.
        bus_ok.task["version"] = json!(4);
        bus_ok.task["state"] = json!("running");
        bus_ok.task["steps"] =
            json!([{"id": &bridge.step_id, "title": "shell.exec", "state": "running"}]);
        bus_ok.task["approval_decisions"] = json!([]);

        let first_events = host_ok.drive_approvals(&mut bus_ok, 200).await?;
        let retry_events = host_ok.drive_approvals(&mut bus_ok, 450).await?;
        assert_eq!(first_events.len() + retry_events.len(), 0);
        assert_eq!(
            host_ok.engine.decisions.len(),
            0,
            "host must not emit premature decline_bridge while signed decision packet is in flight"
        );
        assert!(
            host_ok.state.approvals["conversation"].phase == ApprovalPhase::AwaitingDecision,
            "approval bridge must remain in AwaitingDecision awaiting signed packet"
        );

        // Signed `Payload::Decision` arrives on tick 3 while `grant.list` view lags 1 tick ->
        // still waits cleanly; once `grant.list` publishes `grant_id` on tick 4 -> Resuming!
        bus_ok.task["approval_decisions"] = json!([{
            "grant_id": &bridge.grant_id,
            "status": "approved",
            "task_binding": {"task_id": &bridge.task_id, "step_id": &bridge.step_id}
        }]);
        let lag_events = host_ok.drive_approvals(&mut bus_ok, 600).await?;
        assert_eq!(lag_events.len(), 0);
        assert_eq!(
            host_ok.engine.decisions.len(),
            0,
            "host must also wait while grant.list reader snapshot has not yet materialized grant_id"
        );
        bus_ok.grants = json!({"grants": [{"grant_id": &bridge.grant_id}]});
        let settle_events = host_ok.drive_approvals(&mut bus_ok, 700).await?;
        assert_eq!(settle_events.len(), 0);
        assert_eq!(
            host_ok.engine.decisions,
            vec![("conversation".into(), "decision-race-1".into(), true)]
        );
        assert!(host_ok.state.approvals["conversation"].phase == ApprovalPhase::Resuming);

        // 2. Negative control A: `task.resolve(resume)` arrives without signed decision and clock
        // reaches deadline (or fallback 30s grace when deadline_ms is None) -> fails closed!
        let (_dir_to, mut host_to) = host()?;
        host_to.engine.signed_bridge = true;
        let mut bus_to = TestBus::default();
        let mut no_deadline = approval("shell.exec");
        no_deadline.deadline_ms = None;
        host_to
            .start_approval(
                &mut bus_to,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "msg-timeout-1".into(),
                    decision_id: "decision-timeout-1".into(),
                    approval: no_deadline,
                    now_ms: 1_000,
                },
            )
            .await?;
        bus_to.task["version"] = json!(2);
        bus_to.task["state"] = json!("running");
        host_to.drive_approvals(&mut bus_to, 1_010).await?;
        let bridge_to = host_to.state.approvals["conversation"].clone();
        bus_to.task["version"] = json!(4);
        bus_to.task["state"] = json!("running");
        bus_to.task["steps"] =
            json!([{"id": &bridge_to.step_id, "title": "shell.exec", "state": "running"}]);
        bus_to.task["approval_decisions"] = json!([]);

        // Within 30s grace: still waiting.
        assert_eq!(host_to.drive_approvals(&mut bus_to, 1_500).await?.len(), 0);
        assert_eq!(host_to.engine.decisions.len(), 0);
        // Past 30s grace (1_500 + 30_000 = 31_500) with no signed packet -> fails closed!
        let expired_events = host_to.drive_approvals(&mut bus_to, 31_500).await?;
        assert!(matches!(
            expired_events.as_slice(),
            [EngineEvent::VisibleFailure { reason: EngineFailure::ApprovalUnavailable, .. }]
        ));
        assert_eq!(
            host_to.engine.decisions,
            vec![("conversation".into(), "decision-timeout-1".into(), false)]
        );
        assert_eq!(host_to.state.approvals.len(), 0);
        assert_eq!(bus_to.task["state"], json!("failed"));

        // Follow-up approval in the SAME conversation >30s later (with deadline_ms: None) after
        // an abandoned earlier approval MUST receive a fresh 30s grace window rather than 0ms!
        let mut no_deadline_a = approval("shell.exec");
        no_deadline_a.deadline_ms = None;
        host_to
            .start_approval(
                &mut bus_to,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "msg-timeout-2a".into(),
                    decision_id: "decision-timeout-2a".into(),
                    approval: no_deadline_a.clone(),
                    now_ms: 40_000,
                },
            )
            .await?;
        bus_to.task["version"] = json!(2);
        bus_to.task["state"] = json!("running");
        host_to.drive_approvals(&mut bus_to, 40_010).await?;
        let first_bridge = host_to.state.approvals["conversation"].clone();
        bus_to.task["version"] = json!(4);
        bus_to.task["state"] = json!("running");
        bus_to.task["steps"] =
            json!([{"id": &first_bridge.step_id, "title": "shell.exec", "state": "running"}]);
        bus_to.task["approval_decisions"] = json!([]);
        assert_eq!(host_to.drive_approvals(&mut bus_to, 40_100).await?.len(), 0);
        host_to
            .abandon_approval("conversation", "msg-timeout-2a", "decision-timeout-2a", 40_200)
            .await?;
        host_to.state.approvals.remove("conversation");

        // Second approval >30s later (at t=90_000) in the same conversation must still wait cleanly!
        host_to
            .start_approval(
                &mut bus_to,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "msg-timeout-2b".into(),
                    decision_id: "decision-timeout-2b".into(),
                    approval: no_deadline_a,
                    now_ms: 90_000,
                },
            )
            .await?;
        bus_to.task["version"] = json!(2);
        bus_to.task["state"] = json!("running");
        host_to.drive_approvals(&mut bus_to, 90_010).await?;
        let grace_bridge = host_to.state.approvals["conversation"].clone();
        bus_to.task["version"] = json!(4);
        bus_to.task["state"] = json!("running");
        bus_to.task["steps"] =
            json!([{"id": &grace_bridge.step_id, "title": "shell.exec", "state": "running"}]);
        bus_to.task["approval_decisions"] = json!([]);
        assert_eq!(
            host_to.drive_approvals(&mut bus_to, 90_500).await?.len(),
            0,
            "subsequent decision_id in same conversation must receive a fresh arrival grace window"
        );
        assert!(host_to.state.approvals.contains_key("conversation"));

        // 3. Negative control B: conflicting/mismatched decision row in `approval_decisions`
        // fails closed immediately on the very first tick without waiting for deadline!
        let (_dir_bad, mut host_bad) = host()?;
        host_bad.engine.signed_bridge = true;
        let mut bus_bad = TestBus::default();
        host_bad
            .start_approval(
                &mut bus_bad,
                ApprovalRequest {
                    conversation_id: "conversation".into(),
                    message_id: "msg-conflict-1".into(),
                    decision_id: "decision-conflict-1".into(),
                    approval: approval("shell.exec"),
                    now_ms: 100,
                },
            )
            .await?;
        bus_bad.task["version"] = json!(2);
        bus_bad.task["state"] = json!("running");
        host_bad.drive_approvals(&mut bus_bad, 110).await?;
        let bridge_bad = host_bad.state.approvals["conversation"].clone();
        bus_bad.task["version"] = json!(4);
        bus_bad.task["state"] = json!("running");
        bus_bad.task["steps"] =
            json!([{"id": &bridge_bad.step_id, "title": "shell.exec", "state": "running"}]);
        bus_bad.task["approval_decisions"] = json!([{
            "grant_id": "forged-wrong-grant-id",
            "status": "approved",
            "task_binding": {"task_id": &bridge_bad.task_id, "step_id": &bridge_bad.step_id}
        }]);
        let conflict_events = host_bad.drive_approvals(&mut bus_bad, 120).await?;
        assert!(matches!(
            conflict_events.as_slice(),
            [EngineEvent::VisibleFailure { reason: EngineFailure::ApprovalUnavailable, .. }]
        ));
        assert_eq!(host_bad.state.approvals.len(), 0);
        Ok(())
    }
}
