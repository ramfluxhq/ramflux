// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Immutable bridge-card bindings to the existing native task approval courier.
use crate::client::task::{approval_retention::Receipt, invalid};
use crate::{LocalMcpApprovalRecord, RamfluxClient, SdkError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub account_id: String,
    pub conversation_id: String,
    pub message_id: String,
    pub turn_id: String,
    pub approval_id: String,
    pub native_approval_id: String,
    pub task_id: String,
    pub step_id: String,
    pub grant_id: String,
    pub arguments_hash: String,
    pub deadline_ms: Option<u64>,
}

impl Binding {
    pub(crate) fn from_pending(
        account: &str,
        approval: &LocalMcpApprovalRecord,
        task: &str,
        step: &str,
    ) -> Result<Self, SdkError> {
        let args =
            approval.details.get("arguments").ok_or_else(|| invalid("bridge arguments missing"))?;
        let scope = args.get("arguments_summary").ok_or_else(|| invalid("bridge scope missing"))?;
        let conversation = field(scope, "conversation_id")?;
        let remote = field(scope, "approval_id")?;
        let deadline_ms = match args.get("deadline_ms") {
            Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_u64()
                    .filter(|at| *at <= 9_007_199_254_740_991)
                    .ok_or_else(|| invalid("bridge deadline invalid"))?,
            ),
            None => return Err(invalid("bridge deadline missing")),
        };
        let hash = validate_source(account, approval, task, step, args, scope)?;
        Ok(Self {
            account_id: account.into(),
            conversation_id: conversation.into(),
            message_id: field(scope, "message_id")?.into(),
            turn_id: field(scope, "turn_id")?.into(),
            approval_id: remote.into(),
            native_approval_id: approval.approval_id.clone(),
            task_id: task.into(),
            step_id: step.into(),
            grant_id: approval
                .details
                .get("requested_grant_id")
                .and_then(Value::as_str)
                .map_or_else(|| format!("grant_{}", approval.approval_id), str::to_owned),
            arguments_hash: hash,
            deadline_ms,
        })
    }

    pub(crate) fn receipt(&self, client: &RamfluxClient) -> Result<Option<Receipt>, SdkError> {
        Ok(client.task_approval_decision_receipts()?.into_iter().find(|row| {
            row.approval_id == self.native_approval_id
                && row.grant_id == self.grant_id
                && row.binding.conversation_id == self.conversation_id
                && row.binding.task_id == self.task_id
                && row.binding.step_id == self.step_id
                && row.arguments_hash == self.arguments_hash
        }))
    }

    /// Resolves only SDK-admitted requests or receipts. A card identifier is not authority.
    pub(crate) fn requester_id(&self, client: &RamfluxClient) -> Result<String, SdkError> {
        let principal = client
            .device_branch
            .as_ref()
            .map(|b| b.principal_id.as_str())
            .or_else(|| {
                client.born_v3_account.as_ref().map(|born| born.record().body.principal_id.as_str())
            })
            .ok_or(SdkError::IdentityRootMissing)?;
        if client.born_v3_account.as_ref().map(|born| born.record().body.principal_kind)
            != Some(ramflux_protocol::PrincipalKind::Human)
        {
            return Err(invalid("bridge decisions require an authenticated human account"));
        }
        if let Some(receipt) = self.receipt(client)? {
            if receipt.expires_at <= crate::time::now_unix_timestamp() {
                return Err(crate::bus::dispatch::agent_activity::refused(
                    "approval_expired",
                    &self.approval_id,
                    None,
                    Some("expired"),
                ));
            }
            if receipt.binding.requester != principal {
                return Err(invalid("only task requester may decide a bridge card"));
            }
            return Ok(format!("task_approval_{}", receipt.request_id));
        }
        for row in client.task_remote_approvals()? {
            if row.get("decision_id").and_then(Value::as_str)
                == Some(self.native_approval_id.as_str())
                && row.get("grant_id").and_then(Value::as_str) == Some(self.grant_id.as_str())
                && row.pointer("/details/arguments_hash").and_then(Value::as_str)
                    == Some(self.arguments_hash.as_str())
                && row.pointer("/task_binding/conversation_id").and_then(Value::as_str)
                    == Some(self.conversation_id.as_str())
                && row.pointer("/task_binding/task_id").and_then(Value::as_str)
                    == Some(self.task_id.as_str())
                && row.pointer("/task_binding/step_id").and_then(Value::as_str)
                    == Some(self.step_id.as_str())
            {
                return Ok(field(&row, "approval_id")?.into());
            }
        }
        Err(SdkError::InboundPending("bridge card awaits its admitted native task request".into()))
    }
}

fn validate_source(
    account: &str,
    approval: &LocalMcpApprovalRecord,
    task: &str,
    step: &str,
    args: &Value,
    scope: &Value,
) -> Result<String, SdkError> {
    let conversation = field(scope, "conversation_id")?;
    let remote = field(scope, "approval_id")?;
    let digest = field(scope, "args_hash")?;
    let risk = field(scope, "risk")?;
    let expected_task = format!(
        "prx-{}",
        ramflux_protocol::hash_base64url(
            "ramflux.agent.prx.task.v1",
            &ramflux_protocol::canonical_json_bytes(&(conversation, remote))?
        )
    );
    let hash = ramflux_protocol::hash_base64url(
        ramflux_protocol::domain::MCP_GRANT,
        &ramflux_protocol::canonical_json_bytes(args)?,
    );
    if field(scope, "account_id")? != account
        || task != expected_task
        || step != "approval"
        || field(args, "decision_id")? != remote
        || field(args, "call_digest")? != digest
        || digest.len() != 64
        || !digest.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        || !matches!(risk, "low" | "medium" | "high")
        || field(args, "effect")? != risk
        || field(args, "pending_tool")? != field(scope, "pending_tool")?
        || args.get("deadline_ms") != scope.get("deadline_ms")
        || approval.status != "pending"
        || approval.expires_at <= crate::time::now_unix_timestamp()
        || approval.server_id != "ramflux-prx-bridge"
        || approval.tool_name != "prx_pending_approval"
        || approval.details.get("arguments_hash").and_then(Value::as_str) != Some(hash.as_str())
        || approval.details.get("single_use").and_then(Value::as_bool) != Some(true)
        || approval.details.get("full_delegation").and_then(Value::as_bool) != Some(false)
    {
        return Err(invalid("bridge approval does not match its native request"));
    }
    Ok(hash)
}

pub(crate) fn binding(record: &Value) -> Result<Option<Binding>, SdkError> {
    record
        .get("bridge_binding")
        .map(|value| serde_json::from_value(value.clone()).map_err(SdkError::from))
        .transpose()
}

pub(crate) fn decider(row: &Receipt) -> Value {
    json!({"principal_id":row.decider_principal_id,"device_id":row.decider_device_id})
}

pub(crate) fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str, SdkError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| {
            !text.is_empty() && text.len() <= 1024 && !text.chars().any(char::is_control)
        })
        .ok_or_else(|| invalid(format!("bridge {key} missing or invalid")))
}
