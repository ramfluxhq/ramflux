// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded eligibility receipts for explicit retries, never queued mutation content.

use ramflux_crypto::large_group::settle_at_ms;
use ramflux_storage::{MlsKvCommitError, MlsKvParam};
use serde::{Deserialize, Serialize};

use super::host::{fail, storage_err};
use super::store::{GroupRow, Store};
use super::{Parts, SendState, post};
use crate::SdkError;

const LABEL: &str = "rf/lg/mutation-privacy";
const TTL_MS: u64 = 10 * 60_000;
type Records = [Option<Receipt>; 8];

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    digest: [u8; 32],
    first_request_ms: u64,
    send_after: u64,
    expires_at: u64,
}

pub(super) fn clear(store: &Store, group: &[u8; 32]) -> Result<(), SdkError> {
    store.remove(LABEL, group)
}

pub(super) fn authorize(
    parts: &Parts<'_>,
    group: &GroupRow,
    kind: u8,
    content: &[u8],
    now_ms: u64,
    consume: bool,
) -> Result<(), SdkError> {
    // Wire content excludes the fresh random envelope post_id. Kind and group bind
    // an exact edit/reaction, not an interchangeable credit for another operation.
    let mut hash = blake3::Hasher::new();
    hash.update(b"ramflux/group/mutation-privacy/v1");
    hash.update(&group.group_id);
    hash.update(&[kind]);
    hash.update(content);
    let digest = *hash.finalize().as_bytes();
    let before: Option<Records> = parts.store.read(LABEL, &group.group_id)?;
    let mut records = before.unwrap_or_default();
    for slot in &mut records {
        if slot.is_some_and(|row| row.expires_at <= now_ms) {
            *slot = None;
        }
    }
    // An existing promise survives a later fall below the privacy leaf threshold.
    let index = if let Some(index) =
        records.iter().position(|slot| slot.is_some_and(|r| r.digest == digest))
    {
        index
    } else {
        let Some(SendState::DelayedPrivacy { send_after, .. }) =
            post::privacy_hold(parts, group, now_ms)?
        else {
            if before.is_some() && before != Some(records) {
                replace(parts.store, &group.group_id, before.as_ref(), &records)?;
            }
            return Ok(());
        };
        let index = records
            .iter()
            .position(Option::is_none)
            .ok_or_else(|| fail("queued", "privacy_hold_capacity"))?;
        let slot = records
            .get_mut(index)
            .ok_or_else(|| fail("internal", "missing privacy receipt slot"))?;
        *slot = Some(Receipt {
            digest,
            first_request_ms: now_ms,
            send_after,
            expires_at: now_ms
                .checked_add(TTL_MS)
                .ok_or_else(|| fail("bad_request", "privacy timestamp overflow"))?,
        });
        index
    };
    let receipt =
        records.get_mut(index).ok_or_else(|| fail("internal", "missing privacy receipt slot"))?;
    let row = receipt.as_mut().ok_or_else(|| fail("internal", "missing privacy receipt"))?;
    let privacy = parts.store.privacy(&group.group_id)?;
    // Freeze only r (the first request); a newer Roll still raises A+180s+U.
    // Retrying never redraws U, shortens a deadline, or renews the ten-minute TTL.
    row.send_after = row.send_after.max(settle_at_ms(
        row.first_request_ms,
        privacy.roll_appended_at_ms,
        privacy.u_ms,
    ));
    let deadline = row.send_after;
    if now_ms >= deadline && consume {
        *receipt = None;
    }
    if before != Some(records) {
        replace(parts.store, &group.group_id, before.as_ref(), &records)?;
    }
    if now_ms < deadline {
        return Err(fail("delayed_privacy", deadline.to_string()));
    }
    Ok(())
}

fn replace(
    store: &Store,
    group: &[u8; 32],
    before: Option<&Records>,
    after: &Records,
) -> Result<(), SdkError> {
    let encoded = serde_json::to_vec(after).map_err(|e| fail("internal", e.to_string()))?;
    let mut params = vec![
        MlsKvParam::Text(LABEL.to_owned()),
        MlsKvParam::Blob(group.to_vec()),
        MlsKvParam::Blob(encoded),
    ];
    // The group fence also prevents a stale request recreating receipts after leave.
    let active = "EXISTS (SELECT 1 FROM mls_kv AS g WHERE g.label='rf/lg/group' AND g.key=?2 \
        AND json_extract(CAST(g.value AS TEXT),'$.member')=1 \
        AND json_extract(CAST(g.value AS TEXT),'$.removed')=0 \
        AND json_extract(CAST(g.value AS TEXT),'$.dissolved_seq') IS NULL)";
    let sql = if let Some(before) = before {
        params.push(MlsKvParam::Blob(
            serde_json::to_vec(before).map_err(|e| fail("internal", e.to_string()))?,
        ));
        format!("UPDATE mls_kv SET value=?3 WHERE label=?1 AND key=?2 AND value=?4 AND {active}")
    } else {
        format!(
            "INSERT INTO mls_kv(label,key,value) SELECT ?1,?2,?3 WHERE {active} \
            ON CONFLICT(label,key) DO NOTHING"
        )
    };
    store
        .kv_handle()
        .commit_batch(Vec::new(), false, move |tx| {
            let changed = tx.execute(&sql, &params).map_err(storage_err)?;
            if changed != 1 {
                return Err(fail("queued", "privacy_hold_changed"));
            }
            Ok(())
        })
        .map_err(|error| match error {
            MlsKvCommitError::Storage(error) => storage_err(error),
            MlsKvCommitError::Caller(error) => error,
        })
}
