// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Event metadata and retry progress commit together in the account writer.

use super::{Progress, SdkError};
use crate::prx_history::{HISTORY_ERASE_TOPIC, HistoryEraseEvent, HistoryEraseState};
use ramflux_storage::AccountDb;

pub(super) fn journal_events(db: &AccountDb, key: &str, record: &Progress) -> Result<(), SdkError> {
    if record.attempts == 0 {
        return Ok(());
    }
    if let Some(plan) = &record.plan {
        for (agent, completed) in plan.outcomes() {
            let state = if completed {
                HistoryEraseState::Completed
            } else if record.pending {
                HistoryEraseState::InProgress
            } else {
                HistoryEraseState::FailedFinal
            };
            append(db, key, record, Some(agent), state)?;
        }
    } else if !record.pending {
        match record.receipt.as_ref().and_then(serde_json::Value::as_array) {
            None => append(db, key, record, None, HistoryEraseState::FailedFinal)?,
            Some(scopes) if scopes.is_empty() => {
                append(db, key, record, None, HistoryEraseState::Completed)?;
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn append(
    db: &AccountDb,
    key: &str,
    record: &Progress,
    agent: Option<&str>,
    state: HistoryEraseState,
) -> Result<(), SdkError> {
    // One completion/final refusal per scope and explicit request cycle. In-progress
    // transitions carry the attempt so a same-key retry is visible without duplicates.
    let notice_attempt = if state == HistoryEraseState::InProgress { record.attempts } else { 0 };
    let source = format!(
        "{key}/{}:{}/{notice_attempt}/{}",
        record.cycle,
        agent.unwrap_or(""),
        state.label()
    );
    let event = HistoryEraseEvent {
        conversation_id: record.conversation_id.clone(),
        agent_id: agent.map(str::to_owned),
        attempt: record.attempts,
        state,
    };
    db.append_journal(
        &source,
        HISTORY_ERASE_TOPIC,
        &serde_json::to_value(event)?,
        crate::time::now_unix_timestamp(),
        Some(&record.conversation_id),
    )?;
    Ok(())
}
