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

pub(super) const REFUSALS_LABEL: &str = "rf/lg/read-refusals";
pub(super) const WARNING_CODE: &str = "membership_unconfirmed";
const MIN_REFUSALS: u32 = 3;
const MIN_SPAN_MS: u64 = 60 * 60 * 1000;
const DECAY_WINDOW_MS: u64 = 6 * 60 * 60 * 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Refusals {
    count: u32,
    first_ms: u64,
    #[serde(default)]
    last_ms: u64,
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
    let row = match store.read::<Refusals>(REFUSALS_LABEL, &group.group_id)? {
        Some(old) => {
            let anchor_ms = if old.last_ms > 0 { old.last_ms } else { old.first_ms };
            if now_ms.saturating_sub(anchor_ms) > DECAY_WINDOW_MS {
                presentation::clear_warning(group, WARNING_CODE);
                Refusals { count: 1, first_ms: now_ms, last_ms: now_ms }
            } else {
                Refusals {
                    count: old.count.saturating_add(1),
                    first_ms: old.first_ms,
                    last_ms: now_ms.max(anchor_ms),
                }
            }
        }
        None => Refusals { count: 1, first_ms: now_ms, last_ms: now_ms },
    };
    store.write(REFUSALS_LABEL, &group.group_id, &row)?;
    if row.count >= MIN_REFUSALS && now_ms.saturating_sub(row.first_ms) >= MIN_SPAN_MS {
        presentation::warning(
            group,
            WARNING_CODE,
            json!({"refusals": row.count, "since_ms": row.first_ms}),
        );
    }
    Ok(())
}

/// A read succeeded: forget the refusals and clear the warning.
pub(super) fn served(store: &Store, group: &mut GroupRow) -> Result<(), SdkError> {
    clear(store, group)
}

/// Clear stored refusal strikes and any `membership_unconfirmed` warning (on read success or
/// terminal departure / dissolution / rejoin).
pub(super) fn clear(store: &Store, group: &mut GroupRow) -> Result<(), SdkError> {
    if store.read::<Refusals>(REFUSALS_LABEL, &group.group_id)?.is_some() {
        store.remove(REFUSALS_LABEL, &group.group_id)?;
    }
    presentation::clear_warning(group, WARNING_CODE);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mls::group::presentation::WarningRow;

    fn sample_group(group_id: [u8; 32]) -> GroupRow {
        GroupRow {
            group_id,
            name: "Unconfirmed Decay Test".to_owned(),
            description: String::new(),
            host_node_id: "node.test".to_owned(),
            approval: false,
            created_at_ms: 1_700_000_000_000,
            joined_at_ms: 1_700_000_000_000,
            owner_seed: [1_u8; 32],
            owner_p: [2_u8; 32],
            authority_hash: group_id,
            ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
            dissolved_seq: None,
            join_pk: vec![3_u8; 32],
            join_sk: [4_u8; 32],
            mention_key: [5_u8; 32],
            epoch: 1,
            log_seq: 10,
            applied_seq: 10,
            te: 1,
            floor_seq: 1,
            leaf_count: 2,
            own_leaf: 0,
            admin: false,
            read_log_seq: 10,
            genesis: Vec::new(),
            token_root_pk: [6_u8; 32],
            warnings: Vec::new(),
            open_per_day: 0,
            open_spent: 0,
            member: true,
            removed: false,
            last_commit_ms: 0,
        }
    }

    fn has_unconfirmed(group: &GroupRow) -> bool {
        group.warnings.iter().any(|w: &WarningRow| w.code == WARNING_CODE)
    }

    #[test]
    fn persistent_refusals_within_window_raise_warning_while_quiet_gap_decays_strikes()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = crate::client::native_test_support::account::blocking(
            "group-unconfirmed-decay",
            "local",
        )?;
        let store = Store::open(fixture.client.account_db()?.mls_kv());
        let gid = [71_u8; 32];
        let mut group = sample_group(gid);
        let t0 = 1_700_000_000_000_u64;

        // Negative control 1: 2 strikes + >6h quiet gap decays counter back to 1 on next refusal.
        refused(&store, &mut group, t0)?;
        refused(&store, &mut group, t0 + 40 * 60 * 1000)?;
        assert!(!has_unconfirmed(&group));
        let after_quiet = t0 + 40 * 60 * 1000 + DECAY_WINDOW_MS + 1;
        refused(&store, &mut group, after_quiet)?;
        assert!(
            !has_unconfirmed(&group),
            "isolated refusal after >6h quiet period must decay stale strikes instead of warning"
        );
        assert_eq!(
            store.read::<Refusals>(REFUSALS_LABEL, &gid)?,
            Some(Refusals { count: 1, first_ms: after_quiet, last_ms: after_quiet })
        );

        // Positive control: 3 strikes within 6h window spanning >= 1h raises warning.
        refused(&store, &mut group, after_quiet + 35 * 60 * 1000)?;
        assert!(!has_unconfirmed(&group), "2 strikes or <1h span must not warn prematurely");
        refused(&store, &mut group, after_quiet + 35 * 60 * 1000 + DECAY_WINDOW_MS)?;
        assert!(
            has_unconfirmed(&group),
            "3rd refusal at exact 6h boundary with >=1h span must still raise warning"
        );

        // A successful read clears both warning and stored refusal counter.
        served(&store, &mut group)?;
        assert!(!has_unconfirmed(&group));
        assert_eq!(store.read::<Refusals>(REFUSALS_LABEL, &gid)?, None);
        drop(fixture);
        Ok(())
    }

    #[test]
    fn leave_remove_and_dissolve_purge_membership_unconfirmed_warning_and_counter()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = crate::client::native_test_support::account::blocking(
            "group-unconfirmed-cleanup",
            "local",
        )?;
        let store = Store::open(fixture.client.account_db()?.mls_kv());
        let t0 = 1_700_000_000_000_u64;

        for (idx, mode) in ["leave", "remove", "dissolve"].into_iter().enumerate() {
            let gid = [80_u8 + u8::try_from(idx)?; 32];
            let mut group = sample_group(gid);
            store.put_group(&group)?;
            refused(&store, &mut group, t0)?;
            refused(&store, &mut group, t0 + 35 * 60 * 1000)?;
            refused(&store, &mut group, t0 + 70 * 60 * 1000)?;
            assert!(has_unconfirmed(&group));
            store.put_group_progress(&group)?;

            let mut updated = store.group(&gid)?.ok_or("missing group")?;
            assert!(has_unconfirmed(&updated));
            match mode {
                "leave" => {
                    updated.member = false;
                    store.put_group_progress(&updated)?;
                }
                "remove" => {
                    updated.removed = true;
                    updated.member = false;
                    store.put_group_progress(&updated)?;
                }
                "dissolve" => {
                    updated.dissolved_seq = Some(11);
                    clear(&store, &mut updated)?;
                    store.put_group_progress(&updated)?;
                }
                _ => {}
            }
            let persisted = store.group(&gid)?.ok_or("missing persisted group")?;
            assert!(
                !has_unconfirmed(&persisted),
                "{mode} must clear membership_unconfirmed warning"
            );
            assert_eq!(
                store.read::<Refusals>(REFUSALS_LABEL, &gid)?,
                None,
                "{mode} must remove stored refusal strikes"
            );
        }
        drop(fixture);
        Ok(())
    }
}
