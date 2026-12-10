// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable retry for one inbound turn whose PRX submit could not be delivered.
//! The same `client_message_id` is posted on every attempt. PRX dedups it for 15 days.

use super::{EngineEvent, EngineFailure, EngineInput, HttpFailure, PrxEngine, Result};
use crate::ConversationInput;
use crate::engine::InboundDisposition;

pub(super) const SUBMIT_BACKOFF_INITIAL_MS: u64 = 2_000;
pub(super) const SUBMIT_BACKOFF_MAX_MS: u64 = 60_000;
pub(super) const SUBMIT_DEADLINE_MS: u64 = 10 * 60 * 1_000;
pub(super) const MAX_SUBMIT_ATTEMPTS: u32 = 16;
const MAX_STORED_TEXT: usize = 65_536;

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrxSubmission {
    message_id: String,
    text: String,
    sender_display_name: String,
    chat_kind: String,
    mentioned: bool,
    attempts: u32,
    started_ms: u64,
    deadline_ms: u64,
    next_attempt_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bus_seq: Option<u64>,
}

pub(super) enum Parked {
    Held,
    Oversized,
    Full,
}

pub(super) fn disposition(
    engine: &PrxEngine,
    conversation_id: &str,
    message_id: &str,
) -> InboundDisposition {
    if engine
        .state
        .submissions
        .get(conversation_id)
        .is_some_and(|submission| submission.message_id == message_id)
    {
        return InboundDisposition::Parked;
    }
    if engine.state.jobs.get(conversation_id).is_some_and(|job| job.message_id == message_id)
        || engine
            .state
            .completed
            .get(conversation_id)
            .is_some_and(|completed| completed.message_id() == message_id)
    {
        return InboundDisposition::Settled;
    }
    InboundDisposition::Fresh
}

pub(super) fn bind(engine: &mut PrxEngine, conversation_id: &str, message_id: &str, seq: u64) {
    if let Some(submission) = engine.state.submissions.get_mut(conversation_id)
        && submission.message_id == message_id
        && submission.bus_seq.is_none()
    {
        submission.bus_seq = Some(seq);
    }
}

#[must_use]
pub(super) fn cursor_held(engine: &PrxEngine, seq: u64) -> bool {
    engine
        .state
        .submissions
        .values()
        .any(|submission| submission.bus_seq.is_none_or(|held| held <= seq))
}

#[must_use]
pub(super) fn defer_while_held(engine: &PrxEngine, seq: u64) -> bool {
    engine
        .state
        .submissions
        .values()
        .filter_map(|submission| submission.bus_seq)
        .any(|held| seq > held)
}

pub(super) fn remember(engine: &mut PrxEngine, input: &EngineInput<'_>, now_ms: u64) -> Parked {
    let conversation_id = input.conversation.conversation_id;
    if engine
        .state
        .submissions
        .get(conversation_id)
        .is_some_and(|submission| submission.message_id == input.conversation.message_id)
    {
        return Parked::Held;
    }
    if input.conversation.text.len() > MAX_STORED_TEXT {
        return Parked::Oversized;
    }
    if engine.state.submissions.len() >= engine.max_pending_turns
        && !engine.state.submissions.contains_key(conversation_id)
    {
        return Parked::Full;
    }
    let chat_kind = if input.chat_kind == "group" { "group" } else { "direct" };
    engine.state.submissions.insert(
        conversation_id.to_owned(),
        PrxSubmission {
            message_id: input.conversation.message_id.to_owned(),
            text: input.conversation.text.to_owned(),
            sender_display_name: super::bounded_label(input.sender_display_name, 128),
            chat_kind: chat_kind.to_owned(),
            mentioned: input.mentioned,
            attempts: 1,
            started_ms: now_ms,
            deadline_ms: now_ms.saturating_add(SUBMIT_DEADLINE_MS),
            next_attempt_ms: now_ms.saturating_add(backoff_ms(1)),
            bus_seq: None,
        },
    );
    Parked::Held
}

pub(super) async fn poll_due(engine: &mut PrxEngine, now_ms: u64) -> Result<Vec<EngineEvent>> {
    let due = engine
        .state
        .submissions
        .iter()
        .filter(|(_, submission)| {
            now_ms >= submission.deadline_ms
                || submission.attempts >= MAX_SUBMIT_ATTEMPTS
                || now_ms >= submission.next_attempt_ms
        })
        .map(|(conversation_id, _)| conversation_id.clone())
        .collect::<Vec<_>>();
    let mut events = Vec::new();
    for conversation_id in due {
        events.extend(drive(engine, &conversation_id, now_ms).await?);
    }
    Ok(events)
}

pub(super) async fn drive(
    engine: &mut PrxEngine,
    conversation_id: &str,
    now_ms: u64,
) -> Result<Vec<EngineEvent>> {
    let Some(submission) = engine.state.submissions.get(conversation_id).cloned() else {
        return Ok(Vec::new());
    };
    if now_ms >= submission.deadline_ms || submission.attempts >= MAX_SUBMIT_ATTEMPTS {
        return Ok(vec![finish(
            engine,
            conversation_id,
            &submission,
            EngineFailure::PrxUnreachable,
        )?]);
    }
    if now_ms < submission.next_attempt_ms {
        return Ok(Vec::new());
    }
    match post_stored(engine, conversation_id, &submission, now_ms).await {
        Ok(()) => {
            engine.state.submissions.remove(conversation_id);
            commit(engine, submission.bus_seq);
            Ok(vec![EngineEvent::Intents {
                conversation_id: conversation_id.to_owned(),
                message_id: submission.message_id,
                intents: Vec::new(),
            }])
        }
        Err(HttpFailure::Unavailable | HttpFailure::Timeout) => {
            engine.note_unavailable();
            bump(engine, conversation_id, now_ms);
            Ok(Vec::new())
        }
        Err(HttpFailure::RateLimited { retry_after_secs }) => {
            defer_rate_limit(engine, conversation_id, now_ms, retry_after_secs);
            Ok(Vec::new())
        }
        Err(HttpFailure::Admission(reason)) => {
            Ok(vec![finish(engine, conversation_id, &submission, reason)?])
        }
        Err(HttpFailure::Rejected | HttpFailure::Invalid) => {
            Ok(vec![finish(engine, conversation_id, &submission, EngineFailure::Rejected)?])
        }
    }
}

pub(super) fn submissions_valid(engine: &PrxEngine) -> bool {
    engine.state.submissions.len() <= engine.max_pending_turns
        && engine.state.submissions.iter().all(|(conversation_id, submission)| {
            super::valid_id(conversation_id) && submission.valid()
        })
}

impl PrxSubmission {
    fn valid(&self) -> bool {
        super::valid_id(&self.message_id)
            && self.text.len() <= MAX_STORED_TEXT
            && self.sender_display_name.len() <= 128
            && !self.sender_display_name.chars().any(char::is_control)
            && matches!(self.chat_kind.as_str(), "direct" | "group")
            && (1..=MAX_SUBMIT_ATTEMPTS).contains(&self.attempts)
            && self.deadline_ms >= self.started_ms
            && self.deadline_ms.saturating_sub(self.started_ms) <= SUBMIT_DEADLINE_MS
    }
}

async fn post_stored(
    engine: &mut PrxEngine,
    conversation_id: &str,
    submission: &PrxSubmission,
    now_ms: u64,
) -> std::result::Result<(), HttpFailure> {
    let input = EngineInput {
        conversation: ConversationInput {
            conversation_id,
            message_id: &submission.message_id,
            text: &submission.text,
        },
        sender_display_name: &submission.sender_display_name,
        chat_kind: &submission.chat_kind,
        mentioned: submission.mentioned,
    };
    engine.submit_message(&input, now_ms).await
}

fn finish(
    engine: &mut PrxEngine,
    conversation_id: &str,
    submission: &PrxSubmission,
    reason: EngineFailure,
) -> Result<EngineEvent> {
    engine.state.submissions.remove(conversation_id);
    let event = super::failure(conversation_id, &submission.message_id, reason);
    let completed = super::PrxCompleted::from_event(&event)?;
    engine.state.completed.insert(conversation_id.to_owned(), completed);
    commit(engine, submission.bus_seq);
    Ok(event)
}

fn bump(engine: &mut PrxEngine, conversation_id: &str, now_ms: u64) {
    let Some(submission) = engine.state.submissions.get_mut(conversation_id) else { return };
    submission.attempts = submission.attempts.saturating_add(1).min(MAX_SUBMIT_ATTEMPTS);
    submission.next_attempt_ms = now_ms.saturating_add(backoff_ms(submission.attempts));
}

fn defer_rate_limit(
    engine: &mut PrxEngine,
    conversation_id: &str,
    now_ms: u64,
    retry_after_secs: u64,
) {
    let Some(submission) = engine.state.submissions.get_mut(conversation_id) else { return };
    let wait_ms = retry_after_secs.saturating_mul(1_000).clamp(1_000, 120_000);
    submission.next_attempt_ms = now_ms.saturating_add(wait_ms);
}

fn commit(engine: &mut PrxEngine, seq: Option<u64>) {
    if let Some(seq) = seq {
        engine.committed_seqs.push(seq);
    }
}

fn backoff_ms(attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(5);
    let factor = 1_u64.checked_shl(shift).unwrap_or(32);
    SUBMIT_BACKOFF_INITIAL_MS.saturating_mul(factor).min(SUBMIT_BACKOFF_MAX_MS)
}
