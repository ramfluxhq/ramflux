// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Durable activity and closure of tool rows at the enclosing turn boundary.
use super::{State, wire};
use crate::{Error, Result};
use serde_json::{Value, json};

impl State {
    pub(super) fn decorate_activity(&self, params: &Value, body: &mut Value) -> Result<()> {
        let key =
            Self::key(wire::field(params, "conversation_id")?, wire::field(params, "turn_id")?);
        if let Some(turn) = self.turns.get(&key) {
            body["turn_id"] = json!(turn.id);
            if !turn.unsolicited() {
                body["input_message_id"] = json!(turn.message);
            }
        }
        if let Some(object) = params.get("object_id").and_then(Value::as_str)
            && let Some(index) = self.files.get(&key).and_then(|files| files.input_index(object))
        {
            body["attachment_index"] = json!(index);
        }
        Ok(())
    }

    pub(in crate::bridge) fn closed(&self, params: &Value) -> Result<bool> {
        let key =
            Self::key(wire::field(params, "conversation_id")?, wire::field(params, "turn_id")?);
        Ok(self.retired.contains_key(&key)
            || self.turns.get(&key).is_some_and(super::Turn::is_terminal))
    }

    pub(super) fn apply_status(&mut self, params: &Value) -> Result<()> {
        self.note_activity("turn.status", params)?;
        let id =
            Self::key(wire::field(params, "conversation_id")?, wire::field(params, "turn_id")?);
        let turn = self.turns.get_mut(&id).ok_or(Error::State)?;
        match wire::field(params, "state")? {
            "started" | "thinking" | "tool_running" | "awaiting_approval" | "provider_waiting" => {
                turn.phase = super::TurnPhase::Running;
            }
            "done" => turn.finish("done")?,
            "failed" => {
                let code = params
                    .pointer("/error/code")
                    .and_then(Value::as_str)
                    .ok_or(Error::EngineRejected)?;
                turn.finish(code)?;
                if !matches!(code, "cancelled" | "turn_aborted" | "agent_updated")
                    && let Some(message) = params
                        .pointer("/error/message")
                        .and_then(Value::as_str)
                        .filter(|text| !text.is_empty())
                    && let Some(output) =
                        turn.outputs.back_mut().filter(|output| output.failure.is_some())
                {
                    output.failure = Some(crate::EngineFailure::ProviderFailure {
                        code: code.into(),
                        message: super::super::progress::cap(&wire::inert_text(message)),
                    });
                }
            }
            _ => return Err(Error::EngineRejected),
        }
        Ok(())
    }

    pub(super) fn track_tool(&mut self, params: &Value, body: &Value) -> Result<()> {
        if body.get("kind").and_then(Value::as_str) != Some("tool") {
            return Ok(());
        }
        let scope =
            Self::key(wire::field(params, "conversation_id")?, wire::field(params, "turn_id")?);
        let id = body
            .get("tool_call_id")
            .or_else(|| body.get("task_id"))
            .or_else(|| body.get("tool"))
            .and_then(Value::as_str);
        let Some(id) = id else {
            return Ok(());
        };
        let source = if body.get("task_id").is_some() { "task" } else { "tool" };
        let key = Self::key(&scope, &format!("{source}:{id}"));
        if matches!(
            body.get("phase").and_then(Value::as_str),
            Some("finished" | "done" | "completed" | "failed" | "cancelled")
        ) {
            self.open_tools.remove(&key);
        } else {
            self.open_tools.insert(key, body.clone());
        }
        Ok(())
    }

    pub(super) fn close_tools(&mut self, params: &Value) -> Result<()> {
        let conversation = wire::field(params, "conversation_id")?;
        let turn = wire::field(params, "turn_id")?;
        let run = super::super::progress::run_id(turn);
        let keys: Vec<_> = self
            .open_tools
            .iter()
            .filter(|(_, row)| {
                row.get("conversation_id").and_then(Value::as_str) == Some(conversation)
                    && row.get("run_id").and_then(Value::as_str) == Some(run.as_str())
            })
            .map(|(key, _)| key.clone())
            .collect();
        let code = params.pointer("/error/code").and_then(Value::as_str);
        let (phase, state) = if params.get("state").and_then(Value::as_str) == Some("done") {
            ("finished", "done")
        } else if code == Some("cancelled") {
            ("cancelled", "cancelled")
        } else {
            ("failed", "failed")
        };
        for key in keys {
            let mut body = self.open_tools.remove(&key).ok_or(Error::State)?;
            body["idx"] = json!(self.next_progress);
            self.next_progress = self.next_progress.checked_add(1).ok_or(Error::Limit)?;
            body["phase"] = json!(phase);
            body["state"] = json!(state);
            body["reason"] = json!(code.unwrap_or("done"));
            self.progress.push_back(body);
        }
        Ok(())
    }
}
