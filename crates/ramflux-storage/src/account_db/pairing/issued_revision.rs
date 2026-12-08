// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Closed portable signing floors. Imported floors may only burn additional revisions.
use crate::StorageError;
use rusqlite::{OptionalExtension as _, params};

pub(crate) const PREFIX: &str = "custody-issued-revision/";
pub(crate) const FAMILY: &str = "sql/runtime_actor_state/custody-issued-revision";
pub(crate) const KEY_BYTES: usize = PREFIX.len() + 43;
pub(crate) const VALUE_BYTES: usize = 128;
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Floor {
    pub(super) range_index: u64,
    pub(super) issued_revision: u64,
}
fn invalid() -> StorageError {
    StorageError::PairingField("issued_revision")
}
pub(crate) fn key(bytes: &[u8]) -> Result<&str, StorageError> {
    let key = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let hash = key.strip_prefix(PREFIX).ok_or_else(invalid)?;
    let decoded = ramflux_protocol::decode_base64url(hash).map_err(|_| invalid())?;
    if bytes.len() != KEY_BYTES
        || decoded.len() != 32
        || ramflux_protocol::encode_base64url(&decoded) != hash
    {
        return Err(invalid());
    }
    Ok(key)
}
pub(super) fn decode(bytes: &[u8]) -> Result<Floor, StorageError> {
    if bytes.len() > VALUE_BYTES {
        return Err(invalid());
    }
    let floor: Floor = ramflux_protocol::parse_i_json(bytes).map_err(|_| invalid())?;
    ramflux_protocol::custody::encode_epoch(floor.range_index, floor.issued_revision)
        .map_err(|_| invalid())?;
    Ok(floor)
}
/// Caller owns the enclosing private-generation/backup transaction.
pub(crate) fn validate_value(bytes: &[u8]) -> Result<(), StorageError> {
    decode(bytes).map(|_| ())
}
pub(crate) fn merge_one(
    db: &rusqlite::Connection,
    kind: &str,
    bytes: &[u8],
) -> Result<(), StorageError> {
    key(kind.as_bytes())?;
    let incoming = decode(bytes)?;
    let stored: Option<Option<Vec<u8>>> = db.query_row("SELECT CASE WHEN length(state_json)<=128 THEN state_json END FROM runtime_actor_state WHERE state_kind=?1",params![kind],|r|r.get(0)).optional()?;
    let floor = if let Some(stored) = stored {
        let old = decode(&stored.ok_or_else(invalid)?)?;
        if old.range_index != incoming.range_index {
            return Err(invalid());
        }
        Floor {
            range_index: old.range_index,
            issued_revision: old.issued_revision.max(incoming.issued_revision),
        }
    } else {
        incoming
    };
    let body = ramflux_protocol::canonical_json_bytes(&floor).map_err(|_| invalid())?;
    db.execute("INSERT INTO runtime_actor_state(state_kind,state_json) VALUES(?1,?2) ON CONFLICT(state_kind) DO UPDATE SET state_json=excluded.state_json",params![kind,body])?;
    Ok(())
}
pub(crate) fn merge_backup(db: &rusqlite::Connection) -> Result<(), StorageError> {
    let mut query = db.prepare("SELECT CASE WHEN length(state_kind)=?3 THEN state_kind END,CASE WHEN length(state_json)<=128 THEN state_json END FROM incoming.runtime_actor_state WHERE state_kind>=?1 AND state_kind<?2 ORDER BY state_kind")?;
    let rows = query.query_map(params![PREFIX, "custody-issued-revision0", KEY_BYTES], |r| {
        Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
    })?;
    for row in rows {
        let (kind, bytes) = row?;
        merge_one(db, &kind.ok_or_else(invalid)?, &bytes.ok_or_else(invalid)?)?;
    }
    Ok(())
}
