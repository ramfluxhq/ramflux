// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Opt-in, process-bounded timings through the private diagnostic sink only.
use crate::diag::logging;
use ramflux_protocol::{CallAction, CallControl};
use serde_json::json;
use std::sync::{
    OnceLock,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

const LIMIT: u64 = 16_384;
static EVENTS: AtomicU64 = AtomicU64::new(0);
static ATTEMPT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("RAMFLUX_VOICE_SIGNAL_TRACE").is_ok_and(|v| v == "1"))
}
fn session() -> Option<std::sync::Arc<logging::Session>> {
    if !enabled()
        || EVENTS
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| (n < LIMIT).then(|| n + 1))
            .is_err()
    {
        return None;
    }
    logging::active()
}
pub(crate) fn control(stage: &'static str, c: &CallControl, envelope: &str) {
    let Some(session) = session() else {
        return;
    };
    let variant = match &c.body {
        CallAction::Invite { .. } => "invite",
        CallAction::Answer { .. } => "answer",
        CallAction::Sdp { sdp_type, .. } if sdp_type == "offer" => "sdp_offer",
        CallAction::Sdp { .. } => "sdp_answer",
        CallAction::Ice { .. } => "ice",
        _ => "other",
    };
    let Ok(call) =
        ramflux_crypto::diagnostic_short_hash(session.key(), "session", c.call_id.as_bytes())
    else {
        return;
    };
    let Ok(id) =
        ramflux_crypto::diagnostic_short_hash(session.key(), "envelope", envelope.as_bytes())
    else {
        return;
    };
    session.record(
        "I",
        "voice.signal",
        stage,
        json!({"kind":"voice_signal", "stage":stage,
        "variant":variant, "session_id":call, "request_counter":c.seq, "envelope_id":id}),
        None,
    );
}
pub(crate) fn envelope(stage: &'static str, id: &str) {
    let Some(session) = session() else {
        return;
    };
    let Ok(id) = ramflux_crypto::diagnostic_short_hash(session.key(), "envelope", id.as_bytes())
    else {
        return;
    };
    session.record(
        "I",
        "voice.signal",
        stage,
        json!({"kind":"voice_signal", "stage":stage,"envelope_id":id}),
        None,
    );
}
/// Pairs queue/wait entry with exit, including cancellation and errors.
pub(crate) struct Wait {
    stage: &'static str,
    attempt: u64,
    start: Option<Instant>,
}
impl Wait {
    pub(crate) fn new(stage: &'static str) -> Self {
        let start = enabled().then(Instant::now);
        let attempt = if start.is_some() { ATTEMPT.fetch_add(1, Ordering::Relaxed) } else { 0 };
        let timing = Self { stage, attempt, start };
        timing.point("start");
        timing
    }
    pub(crate) fn point(&self, variant: &'static str) {
        if let Some(start) = self.start
            && let Some(session) = session()
        {
            session.record("I", "voice.signal", self.stage,
                json!({"kind":"voice_signal", "stage":self.stage,"variant":variant,
                    "attempt":self.attempt,"duration_ms":u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)}), None);
        }
    }
}
impl Drop for Wait {
    fn drop(&mut self) {
        self.point("done");
    }
}
