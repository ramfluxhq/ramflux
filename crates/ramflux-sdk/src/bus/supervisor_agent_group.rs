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

    pub(super) async fn agent_turn_stop(
        &self,
        mut request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        let caller = request_account_id(&request)?.to_owned();
        let Some(agent_id) = request
            .body
            .get("agent_account_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty() && id.len() <= 512)
            .map(str::to_owned)
        else {
            return Box::pin(self.route_account(request, connection)).await;
        };
        if caller == agent_id {
            return Box::pin(self.route_account(request, connection)).await;
        }
        if request.body.get("report").and_then(Value::as_str) == Some("no_running_turn") {
            return Err(SdkError::LocalBus("agent_turn_stop_refused".into()));
        }
        if !self.account_is_open(&caller) {
            return Err(self.account_unavailable(&caller));
        }
        if !self.account_is_open(&agent_id) {
            return Err(self.account_unavailable(&agent_id));
        }
        let conversation = request
            .body
            .get("conversation_id")
            .and_then(Value::as_str)
            .filter(|value| crate::bus::dispatch::agent_turn::conversation_ok(value))
            .ok_or_else(|| refused("field_invalid"))?
            .to_owned();
        let root = &self.config.data_root;
        let is_custodian =
            crate::custody::stored_custodian_id(root, &agent_id)?.as_deref() == Some(&caller);
        if !is_custodian
            && !self.caller_shares_agent_conversation(&caller, &agent_id, &conversation).await?
        {
            return Err(SdkError::LocalBus("agent_turn_stop_refused".into()));
        }
        self.admit_app_access(&request)?;
        request.account_id = Some(agent_id.clone());
        self.admit_app_access(&request)?;
        self.refuse_unusable_agent(&agent_id)?;
        Box::pin(self.route_account(request, connection)).await
    }

    async fn caller_shares_agent_conversation(
        &self,
        caller: &str,
        agent_id: &str,
        conversation: &str,
    ) -> Result<bool, SdkError> {
        let now = crate::bus::custody_setup::now()?;
        let Ok(caller_native) = crate::custody::load_account(&self.config.data_root, caller, now)
        else {
            return Ok(false);
        };
        let Ok(agent_native) = crate::custody::load_account(&self.config.data_root, agent_id, now)
        else {
            return Ok(false);
        };
        let caller_principal = caller_native.record().body.principal_id.clone();
        let caller_anchor = caller_native.record().body.account_anchor.clone();
        let agent_principal = agent_native.record().body.principal_id.clone();
        let agent_anchor = agent_native.record().body.account_anchor.clone();
        if let Ok(expected) =
            crate::custody::agent_creation::expected_scope(&caller_anchor, &agent_anchor)
            && expected == conversation
        {
            let caller_readers = self
                .accounts
                .borrow()
                .get(caller)
                .and_then(super::super::actor::AccountActor::readers_clone);
            if let Some(readers) = caller_readers
                && let Ok(list) = readers
                    .request(LocalBusFrame::request(
                        "0",
                        Some(caller.to_owned()),
                        "conversation",
                        "conversation.list",
                        json!({}),
                    ))
                    .await
                && conversation_listed(
                    &list,
                    conversation,
                    &[&caller_principal, &agent_principal, &agent_anchor],
                )
            {
                return Ok(true);
            }
        }
        let Some(agent_readers) = self
            .accounts
            .borrow()
            .get(agent_id)
            .and_then(super::super::actor::AccountActor::readers_clone)
        else {
            return Ok(false);
        };
        if let Ok(list) = agent_readers
            .request(LocalBusFrame::request(
                "0",
                Some(agent_id.to_owned()),
                "conversation",
                "conversation.list",
                json!({}),
            ))
            .await
            && conversation_listed(&list, conversation, &[&caller_principal, &caller_anchor])
        {
            return Ok(true);
        }
        if let Ok(group) = agent_readers
            .request(LocalBusFrame::request(
                "0",
                Some(agent_id.to_owned()),
                "group",
                "group.members",
                json!({"group_id": conversation}),
            ))
            .await
            && group_member_listed(&group, &[&caller_anchor, &caller_principal])
        {
            return Ok(true);
        }
        Ok(false)
    }
}

fn conversation_listed(list: &Value, conversation: &str, tokens: &[&str]) -> bool {
    list.get("conversations").and_then(Value::as_array).is_some_and(|rows| {
        rows.iter().any(|row| {
            let id_matches =
                row.get("id").or_else(|| row.get("conversation_id")).and_then(Value::as_str)
                    == Some(conversation);
            id_matches
                && (["participants", "members"].into_iter().any(|key| {
                    row.get(key).and_then(Value::as_array).is_some_and(|items| {
                        items
                            .iter()
                            .any(|item| item.as_str().is_some_and(|value| tokens.contains(&value)))
                    })
                }) || ["peer_principal_id", "peer_account_anchor", "peer_id"].into_iter().any(
                    |key| {
                        row.get(key)
                            .and_then(Value::as_str)
                            .is_some_and(|value| tokens.contains(&value))
                    },
                ))
        })
    })
}

fn group_member_listed(group: &Value, tokens: &[&str]) -> bool {
    group.get("members").and_then(Value::as_array).is_some_and(|rows| {
        rows.iter().any(|row| {
            ["account_anchor", "root_commitment", "principal_id"].into_iter().any(|key| {
                row.get(key).and_then(Value::as_str).is_some_and(|value| tokens.contains(&value))
            })
        })
    })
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
