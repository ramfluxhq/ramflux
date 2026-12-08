// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Process-wide pacing of group socket (re)opens and the per-group backoff after a gateway
//! refusal. A poll turn of an account with many groups would otherwise reopen all of them back to
//! back and trip the gateway's per-source gate.
//!
//! Opens issued by the background poll wait for their slot; every other open (an explicit user
//! send, join, leave, refresh) takes its slot at once and never waits behind the background queue.
use std::time::{Duration, Instant};

use crate::SdkError;

use super::host::fail;
use super::session::ReissueKey;

/// Two opens per second, process-wide.
const OPEN_SPACING: Duration = Duration::from_millis(500);
/// The reserved horizon never runs further ahead than this, however many explicit opens ran.
const HORIZON_MAX: Duration = Duration::from_secs(30);
/// Backoff of a group after the gateway answered `rate_limited` or `busy`: 30 to 60 s.
const GATEWAY_BACKOFF_MIN: u64 = 30;
const GATEWAY_BACKOFF_SPAN: u64 = 31;
const BACKOFF_TABLE_MAX: usize = 4096;
/// The gateway's per-source operation window, the earliest a refused operation can succeed.
pub(super) const GATE_WINDOW_S: u64 = 60;

tokio::task_local! {
    static BACKGROUND: ();
}

/// Runs `work` as background: its group opens are paced and honour the gateway backoff.
pub(crate) async fn background<F: std::future::Future>(work: F) -> F::Output {
    BACKGROUND.scope((), work).await
}

fn is_background() -> bool {
    BACKGROUND.try_with(|()| ()).is_ok()
}

static NEXT_OPEN: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);

/// Takes the next open slot. `None` when the caller may open now, else how long to wait
/// (background callers only).
fn take_slot(background: bool) -> Option<Duration> {
    let mut next = NEXT_OPEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    let at = next.unwrap_or(now).max(now);
    if background && at > now {
        return Some(at.saturating_duration_since(now));
    }
    *next = Some((at + OPEN_SPACING).min(now + HORIZON_MAX));
    None
}

/// Waits for an open slot. A background caller gives way when another caller queues for its
/// group socket (`interrupt`), which is how an explicit send overtakes a paced reopen.
pub(super) async fn before_open(interrupt: &tokio::sync::Notify) -> Result<(), SdkError> {
    let background = is_background();
    loop {
        let Some(wait) = take_slot(background) else {
            return Ok(());
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = interrupt.notified() => return Err(fail("rate_limited", "paced")),
        }
    }
}

static GATEWAY_BACKOFF: std::sync::Mutex<std::collections::BTreeMap<ReissueKey, Instant>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn backoff_for(group: &[u8; 32]) -> Duration {
    let spread = u64::from(group.first().copied().unwrap_or(0)) % GATEWAY_BACKOFF_SPAN;
    Duration::from_secs(GATEWAY_BACKOFF_MIN + spread)
}

/// Background opens of a group stay quiet after the gateway refused it with `rate_limited` or
/// `busy`. An explicit user action still tries.
pub(super) fn check_gateway_backoff(key: &ReissueKey) -> Result<(), SdkError> {
    if !is_background() {
        return Ok(());
    }
    let mut table = GATEWAY_BACKOFF.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    table.retain(|_, until| *until > now);
    match table.get(key) {
        Some(until) => {
            let wait = until.saturating_duration_since(now);
            Err(fail("rate_limited", format!("gateway:{}", wait.as_secs().max(1))))
        }
        None => Ok(()),
    }
}

/// Records a gateway refusal if `error` is one (`rate_limited` or `busy` from the gateway's
/// source gate or caps; host quota refusals carry other details and are handled elsewhere).
pub(super) fn note_gateway_refusal(key: &ReissueKey, error: &SdkError) {
    if !matches!(error, SdkError::Mls { detail, .. } if matches!(detail.as_str(), "rate_limited" | "busy"))
    {
        return;
    }
    start_backoff(key);
}

/// The gateway answered a cached-socket operation with a `rate_limited` status: its per-source
/// gate is spent, so background operations of this group stay quiet for 30 to 60 s. An explicit
/// user action still tries (`check_gateway_backoff` only applies to background work).
pub(super) fn note_gateway_status(key: &ReissueKey, status: &str) {
    if status == "rate_limited" {
        start_backoff(key);
    }
}

/// True when `error` is the gateway's own refusal (its source gate, or the local backoff that
/// follows one), not a host quota or a wallet limit.
pub(super) fn is_gateway_refusal(error: &SdkError) -> bool {
    matches!(error, SdkError::Mls { code: "rate_limited", detail }
        if detail == "rate_limited" || detail.starts_with("gateway:"))
}

fn start_backoff(key: &ReissueKey) {
    let mut table = GATEWAY_BACKOFF.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if table.len() < BACKOFF_TABLE_MAX || table.contains_key(key) {
        table.insert(key.clone(), Instant::now() + backoff_for(&key.2));
    }
}
