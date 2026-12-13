// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded diagnostics without account, device, group or error-detail identifiers.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::SdkError;

const WARN_INTERVAL_MS: u64 = 5 * 60 * 1000;
static POLICY_WARNED_AT: AtomicU64 = AtomicU64::new(0);
static STORAGE_WARNED_AT: AtomicU64 = AtomicU64::new(0);
static OPERATION_WARNED_AT: AtomicU64 = AtomicU64::new(0);

pub(in crate::mls::group) fn warn_failure(error: &SdkError, phase: i32, now: u64) {
    let (class, last) = match error {
        SdkError::InboundPending(_) => {
            tracing::debug!(phase, "own-device group exchange awaits authority");
            return;
        }
        SdkError::Mls { code: "rate_limited", .. } => {
            tracing::debug!(phase, "own-device group exchange awaits capacity");
            return;
        }
        SdkError::Mls { code: "policy_rejected", .. } | SdkError::Crypto(_) => {
            ("policy", &POLICY_WARNED_AT)
        }
        SdkError::Storage(_) => ("storage", &STORAGE_WARNED_AT),
        _ => ("operation", &OPERATION_WARNED_AT),
    };
    let previous = last.load(Ordering::Relaxed);
    if now.saturating_sub(previous) >= WARN_INTERVAL_MS
        && last.compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    {
        tracing::warn!(phase, error_class = class, "own-device group exchange failed");
    }
}
