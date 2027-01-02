// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded task approval read-model scans over private packet keys.
use super::{TaskHistory, approval::Packet, approval::Payload, invalid, key, scoped};
use crate::client::agent_activity::approval::Binding as BridgeBinding;
use crate::{RamfluxClient, SdkError};
use ramflux_protocol::{NeedsMe, TaskDecision, TaskEventBody};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BridgeNativePacketState {
    LivePending,
    Decided { approved: bool },
    Expired,
}

fn packet_matches_bridge_binding(
    packet: &Packet,
    binding: &BridgeBinding,
    local_principal: &str,
) -> bool {
    let req = packet.request();
    req.binding.requester == local_principal
        && req.approval.approval_id == binding.native_approval_id
        && req.grant_body.grant_id == binding.grant_id
        && req.grant_body.arguments_hash.as_deref() == Some(binding.arguments_hash.as_str())
        && req.binding.conversation_id == binding.conversation_id
        && req.binding.task_id == binding.task_id
        && req.binding.step_id == binding.step_id
}

impl RamfluxClient {
    fn local_approval_requester_principal(&self) -> Result<String, SdkError> {
        let db = self.account_db()?;
        self.device_branch
            .as_ref()
            .map(|branch| branch.principal_id.clone())
            .or_else(|| {
                self.born_v3_account.as_ref().map(|born| born.record().body.principal_id.clone())
            })
            .or(db
                .client_record("self", "account")?
                .and_then(|row| row["principal_id"].as_str().map(str::to_owned)))
            .ok_or(SdkError::IdentityRootMissing)
    }

    pub(crate) fn inspect_bridge_task_resolve(
        &self,
        binding: &BridgeBinding,
    ) -> Result<Option<bool>, SdkError> {
        let history_key = scoped("history", &binding.conversation_id, &binding.task_id)?;
        let Some(history) = self.account_db()?.load_actor_state::<TaskHistory>(&history_key)?
        else {
            return Ok(None);
        };
        let expected_target = NeedsMe::Approval { grant_id: binding.grant_id.clone() };
        for accepted in &history.events {
            if let Ok(event) = accepted.carrier.event()
                && let TaskEventBody::Resolve(res) = event.event()
                && res.step_id == binding.step_id
                && res.target == expected_target
            {
                return Ok(Some(res.decision == TaskDecision::Resume));
            }
        }
        Ok(None)
    }

    pub(crate) fn inspect_bridge_native_packet_state(
        &self,
        binding: &BridgeBinding,
        now_unix: i64,
    ) -> Result<Option<BridgeNativePacketState>, SdkError> {
        let local = self.local_approval_requester_principal()?;
        let db = self.account_db()?;
        let mut after = String::new();
        for _ in 0..11 {
            let keys = db.actor_state_key_page_after("task/approval_decision_in/", &after, 101)?;
            if keys.is_empty() {
                break;
            }
            for k in keys {
                after.clone_from(&k);
                if let Some(pkt) = db.load_actor_state::<Packet>(&k)?
                    && packet_matches_bridge_binding(&pkt, binding, &local)
                    && let Payload::Decision { approved, .. } = pkt.payload
                {
                    return Ok(Some(BridgeNativePacketState::Decided { approved }));
                }
            }
        }
        let mut after_in = String::new();
        for _ in 0..11 {
            let keys = db.actor_state_key_page_after("task/approval_in/", &after_in, 101)?;
            if keys.is_empty() {
                break;
            }
            for k in keys {
                after_in.clone_from(&k);
                if let Some(pkt) = db.load_actor_state::<Packet>(&k)?
                    && packet_matches_bridge_binding(&pkt, binding, &local)
                {
                    if let Ok(id) = pkt.id()
                        && let Some(dec_pkt) =
                            db.load_actor_state::<Packet>(&key("approval_decision_in", &id))?
                        && let Payload::Decision { approved, .. } = dec_pkt.payload
                    {
                        return Ok(Some(BridgeNativePacketState::Decided { approved }));
                    }
                    if pkt.deadline() <= now_unix {
                        return Ok(Some(BridgeNativePacketState::Expired));
                    }
                    return Ok(Some(BridgeNativePacketState::LivePending));
                }
            }
        }
        Ok(None)
    }
    pub(crate) fn task_remote_approval_page(
        &self,
        after: &str,
        limit: u32,
    ) -> Result<Vec<(String, Option<Value>)>, SdkError> {
        let db = self.account_db()?;
        // Use both namespace bounds on the primary-key index. Even the final short page
        // must not scan unrelated task or message state after this namespace.
        db.actor_state_key_page_after("task/approval_in/", after, limit.min(101))?
            .into_iter()
            .map(|key| {
                let row = db
                    .load_actor_state::<Packet>(&key)?
                    .map(|packet| self.task_remote_approval_row(&packet))
                    .transpose()?
                    .flatten();
                Ok((key, row))
            })
            .collect()
    }
    pub(crate) fn task_remote_approval_by_id(&self, id: &str) -> Result<Option<Value>, SdkError> {
        let Some(id) = id.strip_prefix("task_approval_") else {
            return Ok(None);
        };
        self.account_db()?
            .load_actor_state::<Packet>(&key("approval_in", id))?
            .map(|packet| self.task_remote_approval_row(&packet))
            .transpose()
            .map(Option::flatten)
    }
    pub(crate) fn task_remote_approvals(&self) -> Result<Vec<Value>, SdkError> {
        let mut result = Vec::new();
        let mut after = String::new();
        let mut scanned = 0;
        loop {
            // Legacy callers get a finite scan; cursor callers advance over skipped rows.
            let page = self.task_remote_approval_page(&after, (1025_u32 - scanned).min(101))?;
            if page.is_empty() {
                break;
            }
            for (key, row) in page {
                scanned += 1;
                if scanned > 1024 {
                    return Err(invalid("legacy approval scan limit; use cursor/limit"));
                }
                after = key;
                if let Some(row) = row {
                    result.push(row);
                }
            }
        }
        Ok(result)
    }
    fn task_remote_approval_row(&self, packet: &Packet) -> Result<Option<Value>, SdkError> {
        let db = self.account_db()?;
        let local = self
            .device_branch
            .as_ref()
            .map(|branch| branch.principal_id.clone())
            .or(db
                .client_record("self", "account")?
                .and_then(|row| row["principal_id"].as_str().map(str::to_owned)))
            .ok_or(SdkError::IdentityRootMissing)?;
        let id = packet.id()?;
        let request = packet.request();
        if request.binding.requester != local
            || packet.deadline() <= crate::time::now_unix_timestamp()
            || db.actor_state_exists(&key("approval_decision_in", &id))?
        {
            return Ok(None);
        }
        let target = NeedsMe::Approval { grant_id: request.grant_body.grant_id.clone() };
        if self
            .task_approval_binding(
                &request.binding.conversation_id,
                &request.binding.task_id,
                &request.binding.step_id,
                &target,
            )
            .ok()
            .as_ref()
            != Some(&request.binding)
        {
            return Ok(None);
        }
        let mut value = serde_json::to_value(&request.approval)?;
        value["confirmation_mode"] = json!("task_requester");
        value["risk_level"] = serde_json::to_value(request.grant_body.capability.default_risk())?;
        value["expires_at"] = json!(packet.deadline());
        value["details"] = json!({"arguments":request.approval.details["arguments"],"arguments_hash":request.grant_body.arguments_hash,"single_use":request.grant_body.single_use,"full_delegation":request.grant_body.full_delegation,"task_binding":request.binding});
        value["approval_id"] = json!(format!("task_approval_{id}"));
        value["id"] = value["approval_id"].clone();
        value["conversation_id"] = json!(request.binding.conversation_id);
        value["decision_id"] = json!(request.approval.approval_id);
        value["task_binding"] = serde_json::to_value(&request.binding)?;
        value["grant_id"] = json!(request.grant_body.grant_id);
        value["details"]["requested_grant_id"] = json!(request.grant_body.grant_id);
        Ok(Some(value))
    }
}
