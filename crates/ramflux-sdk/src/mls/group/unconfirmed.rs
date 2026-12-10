// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The `membership_unconfirmed` warning: the host keeps refusing this device the tokens it needs
//! to read the log. A refusal is never evidence of removal (the host may be wrong or hostile), so
//! it changes no membership and no key; after three refusals spanning at least one hour with no
//! successful read in between, only a warning is raised. Any successful read clears it.

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::presentation;
use super::store::{GroupRow, Store};
use crate::SdkError;

const LABEL: &str = "rf/lg/read-refusals";
const WARNING: &str = "membership_unconfirmed";
const MIN_REFUSALS: u32 = 3;
const MIN_SPAN_MS: u64 = 60 * 60 * 1000;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Refusals {
    count: u32,
    first_ms: u64,
}

/// The host's plain refusal, or an exhausted `open` token budget (`quota`, which the token path
/// reports as `rate_limited` on the `open` bucket): both mean the host keeps this device from
/// reading. Other errors say nothing about the host's attitude.
pub(super) fn is_refusal(error: &SdkError) -> bool {
    match error {
        SdkError::Mls { code: "unauthorized", .. } => true,
        SdkError::Mls { code: "rate_limited", detail } => detail.starts_with("open"),
        _ => false,
    }
}

/// A read failed because the host refused the device (see [`is_refusal`]).
pub(super) fn refused(store: &Store, group: &mut GroupRow, now_ms: u64) -> Result<(), SdkError> {
    let mut row = store
        .read::<Refusals>(LABEL, &group.group_id)?
        .unwrap_or(Refusals { count: 0, first_ms: now_ms });
    row.count = row.count.saturating_add(1);
    store.write(LABEL, &group.group_id, &row)?;
    if row.count >= MIN_REFUSALS && now_ms.saturating_sub(row.first_ms) >= MIN_SPAN_MS {
        presentation::warning(
            group,
            WARNING,
            json!({"refusals": row.count, "since_ms": row.first_ms}),
        );
    }
    Ok(())
}

/// A read succeeded: forget the refusals and clear the warning.
pub(super) fn served(store: &Store, group: &mut GroupRow) -> Result<(), SdkError> {
    if store.read::<Refusals>(LABEL, &group.group_id)?.is_some() {
        store.remove(LABEL, &group.group_id)?;
    }
    presentation::clear_warning(group, WARNING);
    Ok(())
}
