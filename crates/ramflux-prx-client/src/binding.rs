// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Revision-checked bridge binding of an existing named agent. Preserve its full configuration.

use crate::error::{decode_ok, protocol};
use crate::{AGENT_CRUD_V1, AgentName, AgentReadback, Capabilities, PrxClient, PrxError, require};
use reqwest::Method;
use serde_json::{Value, json};

/// A binding and the exact agent configuration/revision from the same read.
pub struct AgentBinding {
    pub agent: AgentReadback,
    pub account_id: Option<String>,
    config: Value,
}

impl AgentBinding {
    fn decode(bytes: &[u8], name: &AgentName) -> Result<Self, PrxError> {
        let agent = AgentReadback::from_body(bytes, name)?;
        let value: Value = decode_ok(bytes)?;
        let config = value
            .get("config")
            .filter(|v| v.is_object())
            .ok_or_else(|| protocol("binding config missing"))?
            .clone();
        let account_id = match config.get("rf_account_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) if valid_account(id) => Some(id.clone()),
            _ => return Err(protocol("invalid bridge account binding")),
        };
        Ok(Self { agent, account_id, config })
    }
}

fn valid_account(id: &str) -> bool {
    !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control)
}

impl PrxClient {
    /// Read the named agent's bridge binding, status and revision together.
    /// # Errors
    /// Returns an unsupported token, transport, API or malformed readback error.
    pub async fn agent_binding(
        &self,
        caps: &Capabilities,
        name: &AgentName,
    ) -> Result<AgentBinding, PrxError> {
        require(caps, AGENT_CRUD_V1)?;
        let path = format!("/api/agents/{}", name.as_str());
        let raw = self.transport.call(Method::GET, &path, None, None).await?;
        AgentBinding::decode(&raw.body, name)
    }

    /// Bind or unbind an existing agent with its observed `If-Match` revision.
    /// Persona, policy, tools, credentials and hierarchy are preserved from that read.
    /// # Errors
    /// Returns a revision conflict, duplicate account refusal, transport or contract error.
    pub async fn bind_agent_account(
        &self,
        caps: &Capabilities,
        current: &AgentBinding,
        account: Option<&str>,
    ) -> Result<AgentBinding, PrxError> {
        require(caps, AGENT_CRUD_V1)?;
        if account.is_some_and(|id| !valid_account(id)) {
            return Err(protocol("invalid bridge account binding"));
        }
        let mut body = current.config.clone();
        let fields = body.as_object_mut().ok_or_else(|| protocol("binding config missing"))?;
        fields.remove("skills_unavailable");
        fields.remove("credential_legacy_inline");
        fields.insert("rf_account_id".into(), json!(account));
        let path = format!("/api/agents/{}", current.agent.name.as_str());
        let raw = self
            .transport
            .call(Method::PUT, &path, Some(current.agent.revision.as_str()), Some(&body))
            .await?;
        let binding = AgentBinding::decode(&raw.body, &current.agent.name)?;
        if binding.account_id.as_deref() != account {
            return Err(protocol("bridge binding write did not match readback"));
        }
        Ok(binding)
    }
}
