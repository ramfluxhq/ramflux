// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Owner-authorized group membership changes run on the hosted agent's account actor.

use super::super::actor::ActorResponse;
use super::super::io::request_account_id;
use super::Supervisor;
use crate::prelude::*;
use ramflux_protocol::message::{AgentRecord, agent_config_result};
use serde_json::{Value, json};

impl Supervisor {
    pub(super) async fn agent_group_change(
        &self,
        mut request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        let joining = request.method == "agent.group.join";
        let fields: &[&str] =
            if joining { &["agent_id", "invite"] } else { &["agent_id", "group_id"] };
        closed(&request.body, fields)?;
        let agent = required(&request.body, "agent_id", 256)?.to_owned();
        let body = if joining {
            if request.operation_id.as_deref().is_none_or(|key| key.is_empty() || key.len() > 256)
                || request.deadline_ms.is_none()
            {
                return Err(refused("field_invalid"));
            }
            json!({"link": required(&request.body, "invite", 16_384)?})
        } else {
            json!({"group_id": required(&request.body, "group_id", 64)?})
        };
        let owner = request_account_id(&request)?.to_owned();
        let record = self.agent_group_record(&owner, &agent).await?;
        if joining {
            let access = record.access.ok_or_else(|| refused("access_policy_invalid"))?;
            let allowed = match access.group_inviters.as_str() {
                "owner" | "contacts" | "open" => true,
                "allowlist" => access.allowed_humans.contains(&record.custodian_anchor),
                _ => return Err(refused("access_policy_invalid")),
            };
            if !allowed {
                return Err(refused("group_invite_forbidden"));
            }
        }
        self.admit_app_access(&request)?;
        request.account_id = Some(agent.clone());
        request.method = if joining { "group.join" } else { "group.leave" }.into();
        request.sdk_api = "group".into();
        request.body = body;
        self.admit_app_access(&request)?;
        self.refuse_unusable_agent(&agent)?;
        Box::pin(self.route_account(request, connection)).await
    }

    async fn agent_group_record(&self, owner: &str, agent: &str) -> Result<AgentRecord, SdkError> {
        let root = &self.config.data_root;
        if owner == agent
            || crate::custody::stored_custodian_id(root, agent)?.as_deref() != Some(owner)
        {
            return Err(refused("owner_required"));
        }
        let actor = self
            .accounts
            .borrow()
            .get(owner)
            .cloned()
            .filter(super::super::actor::AccountActor::is_open)
            .ok_or_else(|| self.account_unavailable(owner))?;
        if !self.account_is_open(agent) {
            return Err(self.account_unavailable(agent));
        }
        self.refuse_unusable_agent(agent)?;
        crate::custody::agent_creation::require_agent_operable(root, agent)?;
        let native =
            crate::custody::load_account(root, agent, super::super::custody_setup::now()?)?;
        let anchor = native.record().body.account_anchor.clone();
        let result =
            actor.agent_call(super::super::agent_methods::AgentCall::Record(anchor)).await?;
        let Some(agent_config_result::Value::Record(record)) = result.value else {
            return Err(refused("agent_unknown"));
        };
        if record.lifecycle != crate::agent_record::LIFECYCLE_ACTIVE {
            return Err(refused("agent_retired"));
        }
        Ok(record)
    }
}

fn closed(body: &Value, fields: &[&str]) -> Result<(), SdkError> {
    if body.as_object().is_none_or(|body| body.keys().any(|key| !fields.contains(&key.as_str()))) {
        return Err(refused("field_invalid"));
    }
    Ok(())
}

fn required<'a>(body: &'a Value, name: &str, max: usize) -> Result<&'a str, SdkError> {
    body.get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control))
        .ok_or_else(|| refused("field_invalid"))
}

fn refused(reason: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: reason.to_owned(),
        message: reason.to_owned(),
        body: Box::new(json!({"reason_code": reason, "details": {}})),
    }
}
