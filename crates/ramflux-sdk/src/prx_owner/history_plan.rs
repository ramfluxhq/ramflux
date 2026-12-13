// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Pin erase scopes before background erasure can remove their discovery rows.

use ramflux_prx_client::{
    AGENT_CRUD_V1, AGENT_MAIN_READBACK_V1, AgentName, Capabilities, EraseHistory, ForgetWrites,
    HISTORY_ERASE_V1, MESSAGE_FORGET_WRITES_V1, PrxClient, PrxError, TARGETED_AGENTS_V1, Target,
    require,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    forget: bool,
    scopes: Vec<Scope>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    agent: String,
    incarnation: Option<String>,
    receipt: Option<Value>,
}

pub(super) fn require_capabilities(caps: &Capabilities) -> Result<(), PrxError> {
    for token in [HISTORY_ERASE_V1, TARGETED_AGENTS_V1, AGENT_MAIN_READBACK_V1, AGENT_CRUD_V1] {
        require(caps, token)?;
    }
    Ok(())
}

impl Plan {
    pub(super) fn outcomes(&self) -> impl Iterator<Item = (&str, bool)> {
        self.scopes.iter().map(|scope| (scope.agent.as_str(), scope.receipt.is_some()))
    }

    pub(super) async fn create(
        prx: &PrxClient,
        caps: &Capabilities,
        conversation: &str,
    ) -> Result<Self, PrxError> {
        let rows = prx.session_messages(caps, conversation, None).await?;
        let mut agents = BTreeSet::from([Target::Main]);
        agents.extend(rows.into_iter().map(|row| row.agent));
        let scopes = agents
            .into_iter()
            .map(|agent| Scope {
                agent: match agent {
                    Target::Main => "main".into(),
                    Target::Named(name) => name.as_str().into(),
                },
                incarnation: None,
                receipt: None,
            })
            .collect();
        Ok(Self { forget: caps.has(MESSAGE_FORGET_WRITES_V1), scopes })
    }

    /// Advance one read or erase. The caller journals this step before calling again.
    pub(super) async fn advance(
        &mut self,
        prx: &PrxClient,
        caps: &Capabilities,
        conversation: &str,
        prefix: &str,
    ) -> Result<bool, PrxError> {
        let Some(scope) = self.scopes.iter_mut().find(|scope| scope.receipt.is_none()) else {
            return Ok(false);
        };
        let agent = if scope.agent == "main" {
            Target::Main
        } else {
            Target::Named(AgentName::parse(&scope.agent)?)
        };
        let Some(incarnation) = scope.incarnation.as_deref() else {
            scope.incarnation = Some(match &agent {
                Target::Main => prx.main(caps).await?.incarnation,
                Target::Named(name) => prx.get(caps, name).await?.incarnation,
            });
            return Ok(true);
        };
        let key = format!("{prefix}:{}", scope.agent);
        let receipt = prx
            .erase_agent_history(
                caps,
                &EraseHistory {
                    session_id: conversation,
                    agent: &agent,
                    incarnation,
                    idempotency_key: &key,
                    forget: if self.forget { ForgetWrites::Forget } else { ForgetWrites::Plain },
                },
            )
            .await?;
        scope.receipt = Some(json!({
            "erase_id": receipt.erase_id,
            "generation": receipt.generation,
            "remaining": receipt.remaining,
            "incarnation": receipt.incarnation,
            "session": receipt.scope.session,
            "agent": receipt.scope.agent,
            "scope_incarnation": receipt.scope.incarnation,
        }));
        Ok(true)
    }

    pub(super) fn receipt(&self) -> Option<Value> {
        if self.scopes.is_empty() {
            return None;
        }
        self.scopes
            .iter()
            .map(|scope| scope.receipt.clone())
            .collect::<Option<Vec<_>>>()
            .map(Value::Array)
    }
}
