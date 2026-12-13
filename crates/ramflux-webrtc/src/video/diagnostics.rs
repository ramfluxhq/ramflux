// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Opt-in numeric stage accounting; no media, identities or key material.

use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

static ENABLED: OnceLock<bool> = OnceLock::new();
static SERIAL: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
pub(super) enum Stage {
    Admitted,
    Sent,
    SentRtp,
    SendFailed,
    Received,
    Ignored,
    Assembled,
    Authenticated,
    Queued,
    DroppedFull,
    Taken,
    WaitingIdr,
    SampleExpired,
    SampleRejected,
    AuthFailed,
    UnknownKey,
    Cleared,
    Stale,
    ReceiverReset,
    ReceiverReleased,
    EpochInstall,
    SenderFence,
    Closed,
}

const NAMES: [&str; 23] = [
    "admitted",
    "sent",
    "sent_rtp",
    "send_failed",
    "received",
    "ignored",
    "assembled",
    "authenticated",
    "queued",
    "dropped_full",
    "taken",
    "waiting_idr",
    "sample_expired",
    "sample_rejected",
    "auth_failed",
    "unknown_key",
    "cleared",
    "stale",
    "receiver_reset",
    "receiver_released",
    "epoch_install",
    "sender_fence",
    "closed",
];

pub(super) struct Trace {
    counts: [AtomicU64; NAMES.len()],
    started: Instant,
    next: AtomicU64,
    serial: u64,
}

impl Trace {
    pub(super) fn new() -> Option<Arc<Self>> {
        if !*ENABLED
            .get_or_init(|| std::env::var("RAMFLUX_VIDEO_STAGE_TRACE").is_ok_and(|v| v == "1"))
        {
            return None;
        }
        Some(Arc::new(Self {
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
            started: Instant::now(),
            next: AtomicU64::new(1),
            serial: SERIAL.fetch_add(1, Ordering::Relaxed),
        }))
    }

    pub(super) fn add(&self, stage: Stage, amount: u64) {
        if let Some(count) = self.counts.get(stage as usize) {
            let _ = count.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_add(amount))
            });
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.started.checked_add(Duration::from_secs(self.next.load(Ordering::Relaxed)))
    }

    pub(super) fn report(&self, final_sample: bool) {
        let second = self.started.elapsed().as_secs();
        let next = self.next.load(Ordering::Relaxed);
        if !final_sample
            && (second < next
                || self
                    .next
                    .compare_exchange(
                        next,
                        second.saturating_add(1),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_err())
        {
            return;
        }
        for (stage, count) in NAMES.iter().zip(&self.counts) {
            tracing::info!(
                target: "rf_diag", kind = "video_stage", stage = *stage,
                count = count.load(Ordering::Relaxed), generation = self.serial,
                duration_ms = second.saturating_mul(1_000),
            );
        }
    }
}
