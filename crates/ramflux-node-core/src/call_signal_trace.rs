// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Opt-in bounded signalling timestamps, correlated with the SDK diagnostic key.
use std::sync::{
    OnceLock,
    atomic::{AtomicU64, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};

fn key() -> Option<&'static crate::NodeSecret> {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    static KEY: OnceLock<Option<crate::NodeSecret>> = OnceLock::new();
    static EVENTS: AtomicU64 = AtomicU64::new(0);
    if !*ENABLED.get_or_init(|| {
        crate::environment::var("RAMFLUX_VOICE_SIGNAL_TRACE").is_ok_and(|v| v == "1")
    }) || EVENTS
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| (n < 16_384).then(|| n + 1))
        .is_err()
    {
        return None;
    }
    KEY.get_or_init(|| {
        if let Ok(key) = crate::NodeSecret::required_env("RAMFLUX_NODE_PRIVACY_KEY_FILE") {
            Some(key)
        } else {
            tracing::warn!("voice signal trace disabled: privacy key unavailable");
            None
        }
    })
    .as_ref()
}
/// Emit an envelope pseudonym only when tracing and an explicit privacy key are configured.
/// Does not change submission or delivery outcomes when diagnostics are unavailable.
pub fn event(stage: &'static str, envelope_id: &str) {
    let Some(key) = key() else {
        return;
    };
    let Ok(id) = key.with_bytes(|key| {
        ramflux_crypto::diagnostic_short_hash(key, "envelope", envelope_id.as_bytes())
    }) else {
        return;
    };
    let Ok(at) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return;
    };
    tracing::info!(kind = "voice_signal", stage, envelope_id = %id, at_ms = u64::try_from(at.as_millis()).unwrap_or(u64::MAX));
}
/// Join enqueue and completed socket-write timestamps by private target and inbox sequence.
/// The enqueue also carries the envelope pseudonym, without retaining new queue metadata.
pub fn delivery(stage: &'static str, envelope_id: Option<&str>, target: &str, sequence: u64) {
    let Some(key) = key() else {
        return;
    };
    let Ok(target) = key.with_bytes(|key| {
        ramflux_crypto::diagnostic_short_hash(key, "delivery", target.as_bytes())
    }) else {
        return;
    };
    let envelope = envelope_id.and_then(|id| {
        key.with_bytes(|key| ramflux_crypto::diagnostic_short_hash(key, "envelope", id.as_bytes()))
            .ok()
    });
    let Ok(at) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return;
    };
    tracing::info!(kind = "voice_signal", stage, envelope_id = envelope.as_deref().unwrap_or(""),
        session_id = %target, request_counter = sequence, at_ms = u64::try_from(at.as_millis()).unwrap_or(u64::MAX));
}
