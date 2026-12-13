// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Context receipts close inputs without entering the turn output or progress path.
use super::outbox::{State, Turn};
use crate::{Error, Result};
use serde_json::Value;

const MAX_CONTEXT_INPUTS: usize = 64;
const MAX_CONTEXT_BYTES: usize = 512 * 1024;

impl State {
    pub(super) fn bound_context(&mut self, incoming: usize) -> Result<()> {
        loop {
            let pending = self.turns.values().filter(|turn| turn.context_input());
            let count = pending.clone().count();
            let bytes = pending.map(|turn| turn.request.to_string().len()).sum::<usize>();
            if count < MAX_CONTEXT_INPUTS && bytes.saturating_add(incoming) <= MAX_CONTEXT_BYTES {
                return Ok(());
            }
            let oldest = self
                .turns
                .iter()
                .filter(|(_, turn)| turn.context_input())
                .min_by_key(|(_, turn)| turn.ordinal)
                .map(|(key, _)| key.clone());
            let Some(oldest) = oldest else { return Err(Error::Limit) };
            self.retire_context(&oldest)?;
            eprintln!("agent bridge context dropped count=1 reason=backlog newest_kept=true");
        }
    }

    pub(super) fn drop_unsent_group_context(&mut self, group: &str, post: &str) -> Result<usize> {
        let keys = self
            .turns
            .iter()
            .filter(|(_, turn)| {
                turn.context_input()
                    && !turn.forwarded
                    && turn.conversation == group
                    && turn.group_post.as_deref() == Some(post)
            })
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in &keys {
            self.retire_context(key)?;
        }
        Ok(keys.len())
    }

    pub(super) fn retire_context(&mut self, key: &str) -> Result<()> {
        let input = self.turns.get_mut(key).ok_or(Error::State)?;
        if !input.context_input() {
            return Err(Error::EngineRejected);
        }
        input.outputs.clear();
        input.text.clear();
        input.phase = super::outbox::TurnPhase::Terminal;
        let conversation = input.conversation.clone();
        let message = input.message.clone();
        self.complete(&conversation, &message);
        self.files.remove(key);
        Ok(())
    }

    pub(super) fn accept_input(&mut self, key: &str, body: &Value) -> Result<()> {
        let Some(input) = self.turns.get(key) else {
            // A delete may close a request while its acknowledgement is still in flight.
            return if self.retired.contains_key(key) { Ok(()) } else { Err(Error::State) };
        };
        let context = body.get("context") == Some(&Value::Bool(true));
        if context && !input.context_input() {
            self.turns.get_mut(key).ok_or(Error::State)?.finish("invalid_input")?;
            eprintln!("agent bridge refused context receipt for addressed input count=1");
            return Ok(());
        }
        if input.context_input() {
            if !context {
                eprintln!("agent bridge refused turn receipt for context input count=1");
            }
            return self.retire_context(key);
        }
        let input = self.turns.get_mut(key).ok_or(Error::State)?;
        input.accepted = true;
        if body.get("deleted") == Some(&Value::Bool(true)) {
            input.finish("done")?;
        }
        Ok(())
    }

    pub(super) fn context_scope(&self, params: &Value) -> Result<bool> {
        let key = Self::key(
            super::wire::field(params, "conversation_id")?,
            super::wire::field(params, "turn_id")?,
        );
        Ok(self.turns.get(&key).is_some_and(Turn::context_input))
    }
}
