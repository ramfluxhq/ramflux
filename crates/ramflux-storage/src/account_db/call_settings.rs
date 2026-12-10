// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-owned ICE privacy policy, stored in the encrypted account database.
use super::AccountDb;
use crate::StorageError;
use rusqlite::OptionalExtension;

impl AccountDb {
    /// Forces relay-only ICE when enabled; absent settings default to direct plus relay.
    /// # Errors
    /// Returns storage errors and refuses malformed persisted settings.
    pub fn calls_always_relay(&self) -> Result<bool, StorageError> {
        let value: Option<Option<bool>> = self.connection.query_row(
            "SELECT CASE WHEN state_json=x'74727565' THEN 1 WHEN state_json=x'66616c7365' THEN 0 END FROM runtime_actor_state WHERE state_kind='calls.always_relay'",
            [], |row| row.get(0),
        ).optional()?;
        match value {
            None => Ok(false),
            Some(Some(value)) => Ok(value),
            Some(None) => Err(StorageError::AuthorizationRejected),
        }
    }

    /// # Errors
    /// Returns errors committing this account's relay-only ICE policy.
    pub fn set_calls_always_relay(&self, enabled: bool) -> Result<(), StorageError> {
        self.persist_actor_state("calls.always_relay", &enabled)
    }
}
