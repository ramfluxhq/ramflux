// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Quiet-turn diagnostics; these observations never cancel, retry or expire a turn.
use super::{
    outbox::Journal,
    wire::{self, Id},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const QUIET_INTERVAL: Duration = Duration::from_secs(240);
const SCAN_INTERVAL: Duration = Duration::from_secs(1);
const MAX_LOG_ID_CHARS: usize = 128;

struct Activity {
    observed: Instant,
    reported: Instant,
}
#[derive(Default)]
pub(super) struct Diagnostics {
    turns: BTreeMap<String, Activity>,
    last_scan: Option<Instant>,
    last_unanswered: Option<String>,
}
impl Diagnostics {
    pub(super) fn forwarded(&mut self, key: String) {
        let now = Instant::now();
        self.turns.entry(key).or_insert(Activity { observed: now, reported: now });
    }
    pub(super) fn received(&mut self, id: &Id, params: &Value) {
        self.last_unanswered = Some(match id {
            Id::String(value) => value.chars().take(MAX_LOG_ID_CHARS).collect(),
            Id::Number(value) => value.to_string(),
            Id::Null => "null".into(),
        });
        if let (Ok(conversation), Ok(turn)) =
            (wire::field(params, "conversation_id"), wire::field(params, "turn_id"))
            && let Some(activity) =
                self.turns.get_mut(&super::outbox::State::key(conversation, turn))
        {
            let now = Instant::now();
            activity.observed = now;
            activity.reported = now;
        }
    }
    pub(super) fn answered(&mut self) {
        self.last_unanswered = None;
    }
    pub(super) fn tick(&mut self, journal: &Journal) {
        if self.last_scan.is_some_and(|last| last.elapsed() < SCAN_INTERVAL) {
            return;
        }
        let now = Instant::now();
        self.last_scan = Some(now);
        let Ok(state) = journal.state.lock() else { return };
        self.turns.retain(|key, _| state.turns.get(key).is_some_and(|turn| !turn.is_terminal()));
        for (key, turn) in &state.turns {
            if turn.accepted && !turn.is_terminal() {
                self.turns.entry(key.clone()).or_insert(Activity { observed: now, reported: now });
            }
        }
        for (key, activity) in &mut self.turns {
            if activity.observed.elapsed() >= QUIET_INTERVAL
                && activity.reported.elapsed() >= QUIET_INTERVAL
            {
                let turn = state
                    .turns
                    .get(key)
                    .map(|turn| turn.id.chars().take(MAX_LOG_ID_CHARS).collect::<String>());
                eprintln!(
                    "agent bridge diagnostic: no PRX frame for 240s; turn={turn:?}; last_unanswered_prx_request_id={:?}",
                    self.last_unanswered
                );
                activity.reported = now;
            }
        }
    }
}
