// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Opt-in, process-bounded timings through the private diagnostic sink only.
use crate::diag::logging;
use ramflux_protocol::{CallAction, CallControl};
use serde_json::json;
use std::sync::{
    OnceLock,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

const LIMIT: u64 = 65_536;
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

/// The durable target/sequence joins page delivery and batch acknowledgements to an envelope.
pub(crate) fn delivery(stage: &'static str, target: &str, sequence: u64, id: Option<&str>) {
    let Some(session) = session() else {
        return;
    };
    let Ok(target) =
        ramflux_crypto::diagnostic_short_hash(session.key(), "delivery", target.as_bytes())
    else {
        return;
    };
    let mut fields = serde_json::Map::from_iter([
        ("kind".to_owned(), json!("voice_signal")),
        ("stage".to_owned(), json!(stage)),
        ("session_id".to_owned(), json!(target)),
        ("request_counter".to_owned(), json!(sequence)),
    ]);
    if let Some(id) = id
        && let Ok(id) =
            ramflux_crypto::diagnostic_short_hash(session.key(), "envelope", id.as_bytes())
    {
        fields.insert("envelope_id".to_owned(), json!(id));
    }
    session.record("I", "voice.signal", stage, serde_json::Value::Object(fields), None);
}
pub(crate) fn inbox(entry: &crate::GatewayInboxEntry) {
    delivery(
        "inbox_received",
        &entry.target_delivery_id,
        entry.inbox_seq,
        Some(&entry.envelope.envelope_id),
    );
}
pub(crate) fn legacy_frame(frame: &crate::gateway::GatewayServerFrame) {
    use crate::gateway::GatewayServerFrame;
    match frame {
        GatewayServerFrame::Deliver { entry } => inbox(entry),
        GatewayServerFrame::Resume { entries } => {
            for entry in entries {
                inbox(entry);
            }
        }
        _ => {}
    }
}
pub(crate) fn capable_reply(frame: &crate::gateway::session_push::CapableServerFrame) {
    use crate::gateway::session_push::CapableServerFrame;
    match frame {
        CapableServerFrame::ResumePage { entries, .. } => {
            for record in entries {
                inbox(&record.entry);
            }
        }
        CapableServerFrame::Entry { record, .. } => inbox(&record.entry),
        _ => {}
    }
}

/// Account work spans share the opt-in event budget with control timings.
pub(crate) struct Work {
    _timing: Wait,
}
impl Work {
    pub(crate) fn start(kind: &str, queued: Option<tokio::time::Instant>) -> Self {
        Self::begin(kind, queued, None)
    }
    pub(crate) fn from_queue(queued: &Queued) -> Self {
        Self::begin(queued.kind, Some(queued.at), Some(queued.attempt))
    }
    fn begin(kind: &str, queued: Option<tokio::time::Instant>, attempt: Option<u64>) -> Self {
        let start = enabled().then(Instant::now);
        let timing = Wait {
            stage: "account_work",
            attempt: attempt.unwrap_or_else(|| {
                if start.is_some() { ATTEMPT.fetch_add(1, Ordering::Relaxed) } else { 0 }
            }),
            start,
        };
        if start.is_some()
            && let Some(session) = session()
        {
            let kind = if kind.len() <= 128
                && kind
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                kind
            } else {
                "unclassified_command"
            };
            let mut fields = serde_json::Map::from_iter([
                ("kind".to_owned(), json!("voice_signal")),
                ("stage".to_owned(), json!("account_work")),
                ("variant".to_owned(), json!("running")),
                ("method".to_owned(), json!(kind)),
                ("attempt".to_owned(), json!(timing.attempt)),
            ]);
            if let Some(queued) = queued {
                fields.insert(
                    "delay_ms".to_owned(),
                    json!(u64::try_from(queued.elapsed().as_millis()).unwrap_or(u64::MAX)),
                );
            }
            session.record(
                "I",
                "voice.signal",
                "account_work",
                serde_json::Value::Object(fields),
                None,
            );
        }
        Self { _timing: timing }
    }
}

pub(crate) struct Queued {
    at: tokio::time::Instant,
    attempt: u64,
    kind: &'static str,
}
impl Queued {
    pub(crate) fn new(kind: &'static str) -> Option<Self> {
        let session = session()?;
        let value = Self {
            at: tokio::time::Instant::now(),
            attempt: ATTEMPT.fetch_add(1, Ordering::Relaxed),
            kind,
        };
        session.record("I", "voice.signal", "account_work",
            json!({"kind":"voice_signal","stage":"account_work","variant":"queued","method":kind,"attempt":value.attempt}),None);
        Some(value)
    }
}
