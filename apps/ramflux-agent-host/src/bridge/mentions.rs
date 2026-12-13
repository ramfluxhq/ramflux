// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Structured mentions on `reply.text`: frame admission and joining across segments.
//! Membership is decided later, against the roster that is current when the reply is sent.
use super::{
    outbox::{Journal, State, Turn},
    unsolicited, wire,
};
use crate::{Error, Result};
use serde_json::Value;

/// Bound for one frame and for one sent message, whose segments share it.
pub(super) const MAX_MENTIONS: usize = 8;
const MAX_ANCHOR_BYTES: usize = 1024;

/// Refuse a malformed list before the frame touches its turn, so the peer can send it again.
pub(super) fn check(journal: &Journal, method: &str, params: &Value) -> Result<()> {
    if method != "reply.text" || params.get("mentions").is_none() {
        return Ok(());
    }
    let state = journal.snapshot()?;
    let key = State::key(wire::field(params, "conversation_id")?, wire::field(params, "turn_id")?);
    let Some(turn) = state.turns.get(&key) else { return Ok(()) };
    if state.duplicate(params).unwrap_or(false) {
        return Ok(());
    }
    joined(turn, params.get("mentions")).map(|_| ()).inspect_err(|_| {
        unsolicited::log_frame(method, params, "refused", "mentions");
    })
}

/// The turn's collected mentions plus those of one more segment. A direct chat has none.
pub(super) fn joined(turn: &Turn, value: Option<&Value>) -> Result<Vec<String>> {
    if !turn.group() {
        return Ok(Vec::new());
    }
    let mut all = turn.mentions.clone();
    for anchor in parse(value)? {
        if !all.contains(&anchor) {
            all.push(anchor);
        }
    }
    if all.len() > MAX_MENTIONS { Err(Error::Limit) } else { Ok(all) }
}

fn parse(value: Option<&Value>) -> Result<Vec<String>> {
    let Some(value) = value.filter(|value| !value.is_null()) else { return Ok(Vec::new()) };
    let items = value.as_array().ok_or(Error::EngineRejected)?;
    if items.len() > MAX_MENTIONS {
        return Err(Error::Limit);
    }
    items
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|anchor| anchor.len() <= MAX_ANCHOR_BYTES)
                .map(str::to_owned)
                .ok_or(Error::EngineRejected)
        })
        .collect()
}
