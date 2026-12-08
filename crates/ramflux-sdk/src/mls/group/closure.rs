// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Attribution of a verified retained closure without inventing a private identity.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{
    host, ownership, presentation,
    store::{GroupRow, RosterEntry, Store},
};
use crate::SdkError;

const ATTRIBUTION: &str = "rf/lg/closure-attribution";

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    CloserUnverified,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unattributed {
    log_seq: u64,
    owner_p: [u8; 32],
    reason: Reason,
}

#[derive(Clone, Copy)]
pub(super) enum Source {
    Live,
    Retained,
}

fn subject(store: &Store, group: &GroupRow) -> Result<Option<RosterEntry>, SdkError> {
    if let Some(row) = store.roster(&group.group_id)?.into_iter().find(|row| row.p == group.owner_p)
    {
        return Ok(Some(row));
    }
    let retired: Vec<RosterEntry> =
        store.read("rf/lg/retired-roster", &group.group_id)?.unwrap_or_default();
    Ok(retired.into_iter().find(|row| row.p == group.owner_p))
}

/// Called only after the terminal host proof and the final owner's signature are verified.
pub(super) fn body(
    store: &Store,
    group: &GroupRow,
    seq: u64,
    source: Source,
) -> Result<Value, SdkError> {
    let closer = match source {
        Source::Live => Some(presentation::subject(store, group, &group.owner_p)?),
        Source::Retained => subject(store, group)?,
    };
    if let Some(closer) = closer {
        // A malformed known binding remains an error, rather than becoming unattributed.
        ownership::owner_json(&closer)?;
        store.remove(ATTRIBUTION, &group.group_id)?;
        return Ok(json!({"by":presentation::member(&closer, group)}));
    }
    let evidence =
        Unattributed { log_seq: seq, owner_p: group.owner_p, reason: Reason::CloserUnverified };
    store.write(ATTRIBUTION, &group.group_id, &evidence)?;
    Ok(json!({"by":null,"closer_reason":evidence.reason}))
}

pub(super) fn owner_fields(
    store: &Store,
    group: &GroupRow,
    object: &mut Map<String, Value>,
) -> Result<(), SdkError> {
    if group.dissolved_seq.is_none() {
        // A group whose genesis is not applied yet has no verified roster. One such group must
        // not fail the listing of every other group: it is shown without an owner, and nothing
        // unverified is accepted in its place.
        let owner = match presentation::subject(store, group, &group.owner_p) {
            Ok(owner) => owner,
            Err(SdkError::Mls { code: "policy_rejected", .. }) => {
                tracing::warn!(
                    group_id = %host::b64(&group.group_id),
                    "group owner is not on the verified roster yet; shown without owner"
                );
                object.insert("owner".to_owned(), Value::Null);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        object.insert("owner".to_owned(), ownership::owner_json(&owner)?);
        return Ok(());
    }
    if let Some(owner) = subject(store, group)? {
        object.insert("owner".to_owned(), ownership::owner_json(&owner)?);
        return Ok(());
    }
    let evidence: Unattributed = store
        .read(ATTRIBUTION, &group.group_id)?
        .ok_or_else(|| host::fail("policy_rejected", "verified closure attribution missing"))?;
    if group.dissolved_seq != Some(evidence.log_seq) || group.owner_p != evidence.owner_p {
        return Err(host::fail("policy_rejected", "closure attribution binding"));
    }
    object.insert("owner".to_owned(), Value::Null);
    object.insert("closer_reason".to_owned(), json!(evidence.reason));
    Ok(())
}

/// Null is legal only on this typed dissolved row; other service authors stay mandatory.
pub(super) fn unattributed_service(kind: &str, value: &Value) -> bool {
    kind == "dissolved"
        && value.get("by") == Some(&Value::Null)
        && value.get("closer_reason").and_then(Value::as_str) == Some("closer_unverified")
}
