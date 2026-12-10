// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Owner-account history erase progress on the ordinary durable event stream.

use serde::{Deserialize, Serialize};

/// Durable subscription topic for each PRX history erase scope.
pub const HISTORY_ERASE_TOPIC: &str = "prx.history.erase.changed";

/// A bounded erase request remains pending only on PRX's `history_pending` response.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryEraseState {
    InProgress,
    Completed,
    FailedFinal,
}

impl HistoryEraseState {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::FailedFinal => "failed_final",
        }
    }
}

/// Typed metadata body; receipt contents and credentials never enter subscriptions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryEraseEvent {
    pub conversation_id: String,
    /// PRX target: `main` or the named agent, not an rf anchor. `None` means discovery failed.
    pub agent_id: Option<String>,
    /// Persisted attempt number, from one through eight.
    pub attempt: u8,
    pub state: HistoryEraseState,
}
