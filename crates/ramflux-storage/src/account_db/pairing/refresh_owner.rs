// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Exact encrypted refresh ownership and monotonic management signing reservations.
use crate::{AccountDb, AdoptionRow, HeadRow, StorageError};
use rusqlite::{OptionalExtension, params};

pub const AUTHORITY_REFRESH_OWNER: &str = "custody-authority-refresh-owner";
pub const MAX_AUTHORITY_REFRESH_OWNER_BYTES: usize = 32 * 1024 * 1024;

/// One compare-and-swap on the actual selected account DB; file redo is owned by the SDK.
pub struct AuthorityRefreshCommit<'a> {
    pub expected: Option<&'a [u8]>,
    pub next: &'a [u8],
    pub expected_head: Option<&'a HeadRow>,
    pub expected_adoption: Option<&'a AdoptionRow>,
    pub adoption: Option<&'a AdoptionRow>,
    pub retire_head: bool,
    pub replacement_head: Option<&'a HeadRow>,
}
impl AccountDb {
    /// Read only bounded device-local lease scheduling metadata.
    /// # Errors
    /// Refuses oversized metadata or a database failure.
    pub fn branch_lease_status_bytes(&self) -> Result<Option<Vec<u8>>, StorageError> {
        let row: Option<Option<Vec<u8>>> = self.connection.query_row(
            "SELECT CASE WHEN length(state_json)<=1024 THEN state_json END FROM runtime_actor_state WHERE state_kind='branch-lease/status'",
            [], |row| row.get(0),
        ).optional()?;
        row.map(|bytes| bytes.ok_or(StorageError::PairingField("branch_lease_status"))).transpose()
    }
    /// Whether an incomplete installation handover blocks ordinary authority.
    /// # Errors
    /// Refuses malformed local slot metadata or a database failure.
    pub fn authority_refresh_pending(&self) -> Result<bool, StorageError> {
        refresh_pending(&self.connection)
    }
    /// Read the closed SDK-owned refresh slot, bounding allocation in SQLite first.
    /// # Errors
    /// Refuses corrupt/oversized state or database errors.
    pub fn authority_refresh_owner(&self) -> Result<Option<Vec<u8>>, StorageError> {
        let row: Option<(u64, Option<Vec<u8>>)> = self.connection.query_row(
            "SELECT length(state_json),CASE WHEN length(state_json)<=?2 THEN state_json END FROM runtime_actor_state WHERE state_kind=?1",
            params![AUTHORITY_REFRESH_OWNER, MAX_AUTHORITY_REFRESH_OWNER_BYTES as u64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        match row {
            Some((_, None)) => Err(StorageError::PairingField("refresh_owner")),
            Some((_, Some(bytes))) => Ok(Some(bytes)),
            None => Ok(None),
        }
    }
    /// Capture/advance the single owner and optionally commit adoption or retire its exact head.
    /// A headless observation compares None, rather than skipping the journal check.
    /// # Errors
    /// Refuses foreign/stale owners, missing ACKs, adoption changes, or oversized records.
    pub fn commit_authority_refresh(
        &self,
        write: &AuthorityRefreshCommit<'_>,
    ) -> Result<(), StorageError> {
        if write.next.len() > MAX_AUTHORITY_REFRESH_OWNER_BYTES {
            return Err(StorageError::PairingField("refresh_owner"));
        }
        let transaction = self.connection.immediate_transaction()?;
        if self.authority_refresh_owner()?.as_deref() != write.expected
            || self.pairing_head()?.as_ref() != write.expected_head
            || self.pairing_adoption()?.as_ref() != write.expected_adoption
        {
            return Err(StorageError::PairingField("refresh_owner_changed"));
        }
        if let Some(adoption) = write.adoption {
            adoption.validate()?;
            self.require_local(&adoption.account_id)?;
            if let Some(head) = write.expected_head
                && (head.state != "acknowledged"
                    || head.operation_id != adoption.operation_id
                    || head.candidate_hash != adoption.record_hash)
            {
                return Err(StorageError::PairingField("refresh_ack"));
            }
            self.put_install_adoption(adoption)?;
        }
        if let Some(next_head) = write.replacement_head {
            next_head.validate()?;
            if next_head.kind != "branch_renewal" {
                return Err(StorageError::PairingField("kind"));
            }
            self.require_local(&next_head.account_id)?;
            if let Some(head) = write.expected_head {
                if !matches!(
                    head.kind.as_str(),
                    "head_update" | "layer_update" | "revoke" | "branch_renewal"
                ) {
                    return Err(StorageError::PairingField("kind"));
                }
                self.delete_head(&head.account_id, &head.operation_id)?;
            }
            self.put_pairing_head(next_head)?;
        }
        if write.retire_head
            && let Some(head) = write.expected_head
        {
            if !matches!(
                head.kind.as_str(),
                "head_update" | "layer_update" | "revoke" | "branch_renewal"
            ) {
                return Err(StorageError::PairingField("refresh_ack"));
            }
            self.delete_head(&head.account_id, &head.operation_id)?;
        }
        self.connection.execute("INSERT INTO runtime_actor_state(state_kind,state_json) VALUES(?1,?2) ON CONFLICT(state_kind) DO UPDATE SET state_json=excluded.state_json",params![AUTHORITY_REFRESH_OWNER, write.next])?;
        transaction.commit()?;
        Ok(())
    }
    /// Burn a same-master revision before signing, including candidates never submitted.
    /// # Errors
    /// Refuses rollback, malformed floors, range exhaustion or storage errors.
    pub fn reserve_custody_revision(
        &self,
        master_hash: &str,
        range: u64,
        accepted: u64,
    ) -> Result<u64, StorageError> {
        if master_hash.len() != 43 {
            return Err(StorageError::PairingField("master_hash"));
        }
        let key = format!("custody-issued-revision/{master_hash}");
        super::issued_revision::key(key.as_bytes())?;
        let transaction = self.connection.immediate_transaction()?;
        let stored: Option<Option<Vec<u8>>> = self.connection.query_row(
            "SELECT CASE WHEN length(state_json)<=128 THEN state_json END FROM runtime_actor_state WHERE state_kind=?1",
            params![key], |row| row.get(0),
        ).optional()?;
        let old = stored
            .map(|bytes| {
                super::issued_revision::decode(
                    &bytes.ok_or(StorageError::PairingField("issued_revision"))?,
                )
            })
            .transpose()?;
        if old.as_ref().is_some_and(|floor| floor.range_index != range) {
            return Err(StorageError::PairingField("range_index"));
        }
        let next = accepted
            .max(old.map_or(0, |floor| floor.issued_revision))
            .checked_add(1)
            .ok_or(StorageError::PairingField("revision"))?;
        ramflux_protocol::custody::encode_epoch(range, next)
            .map_err(|_| StorageError::PairingField("revision"))?;
        self.connection.execute("INSERT INTO runtime_actor_state(state_kind,state_json) VALUES(?1,CAST(json_object('range_index',?2,'issued_revision',?3) AS BLOB)) ON CONFLICT(state_kind) DO UPDATE SET state_json=excluded.state_json",params![key,range,next])?;
        transaction.commit()?;
        Ok(next)
    }
}

pub(super) fn refresh_pending(db: &crate::database::Connection) -> Result<bool, StorageError> {
    let state: Option<(Option<String>, Option<String>)> = db.query_row(
        "SELECT CASE WHEN length(state_json)<=?2 THEN json_extract(CAST(state_json AS TEXT),'$.kind') END,CASE WHEN length(state_json)<=?2 THEN json_extract(CAST(state_json AS TEXT),'$.owner.phase') END FROM runtime_actor_state WHERE state_kind=?1",
        params![AUTHORITY_REFRESH_OWNER, MAX_AUTHORITY_REFRESH_OWNER_BYTES as u64], |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional()?;
    match state {
        None => Ok(false),
        Some((Some(kind), _)) if kind == "head_supersession" => Ok(false),
        Some((Some(kind), phase)) if kind == "install_handover" => {
            Ok(phase.as_deref() != Some("complete"))
        }
        Some(_) => Err(StorageError::PairingField("refresh_owner")),
    }
}
