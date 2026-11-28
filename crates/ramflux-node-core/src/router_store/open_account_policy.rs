// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Router copy of the home open-account projection, read before inbox allocation.
use super::RouterRedbStore;
use crate::{NodeCoreError, open_account::OpenAccountPolicy};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};

const TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("open_account_policy_v1");
const MAX_BYTES: usize = 512 * 1024;

impl RouterRedbStore {
    /// # Errors
    /// Returns a storage error, or refuses a corrupt row.
    pub fn open_account_policy(
        &self,
        owner: &str,
    ) -> Result<Option<OpenAccountPolicy>, NodeCoreError> {
        let read = self.db.begin_read().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let table = match read.open_table(TABLE) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(NodeCoreError::Redb(error.to_string())),
        };
        let Some(row) = table.get(owner).map_err(|error| NodeCoreError::Redb(error.to_string()))?
        else {
            return Ok(None);
        };
        let bytes = row.value();
        if bytes.len() > MAX_BYTES {
            return Err(NodeCoreError::Redb("open account policy row exceeds bound".into()));
        }
        serde_json::from_slice(bytes).map_err(|error| NodeCoreError::Redb(error.to_string()))
    }

    /// # Errors
    /// Returns a storage error when the row cannot be committed.
    pub fn put_open_account_policy(
        &self,
        owner: &str,
        policy: &OpenAccountPolicy,
    ) -> Result<(), NodeCoreError> {
        if owner.is_empty() || owner.len() > 128 {
            return Err(NodeCoreError::Redb("open account owner".into()));
        }
        let bytes =
            serde_json::to_vec(policy).map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        if bytes.len() > MAX_BYTES {
            return Err(NodeCoreError::Redb("open account policy exceeds bound".into()));
        }
        let write =
            self.db.begin_write().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        {
            let mut table =
                write.open_table(TABLE).map_err(|error| NodeCoreError::Redb(error.to_string()))?;
            table
                .insert(owner, bytes.as_slice())
                .map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        }
        write.commit().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        Ok(())
    }
}
