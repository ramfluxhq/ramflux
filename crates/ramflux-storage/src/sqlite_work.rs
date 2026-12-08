// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Opt-in test instrumentation for all statements on the account writer connection.
use crate::{AccountDb, StorageError};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

struct ProgressReset<'a>(&'a AccountDb);
impl Drop for ProgressReset<'_> {
    fn drop(&mut self) {
        let _ = self.0.connection.call(|connection| {
            connection.progress_handler(0, None::<fn() -> bool>)?;
            Ok(())
        });
    }
}

impl AccountDb {
    /// Counts SQLite VM instructions, including triggers, executed by a synchronous test operation.
    /// Enabled only by `test-instrumentation`; use a dedicated account with no concurrent writers.
    /// The handler is removed even if the operation returns an error or unwinds.
    /// # Errors
    /// Returns an error if installing instrumentation on the writer fails.
    pub fn measure_sqlite_vm_steps<T>(
        &self,
        operation: impl FnOnce() -> T,
    ) -> Result<(T, u64), StorageError> {
        let steps = Arc::new(AtomicU64::new(0));
        let counter = steps.clone();
        self.connection.call(move |connection| {
            connection.progress_handler(
                1,
                Some(move || {
                    counter.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )?;
            Ok(())
        })?;
        let reset = ProgressReset(self);
        let result = operation();
        drop(reset);
        Ok((result, steps.load(Ordering::Relaxed)))
    }
}

struct CommitReset<'a>(&'a AccountDb);
impl Drop for CommitReset<'_> {
    fn drop(&mut self) {
        let _ = self.0.connection.call(|connection| {
            connection.commit_hook(None::<fn() -> bool>)?;
            Ok(())
        });
    }
}
impl AccountDb {
    /// Reject the first real SQLite commit in a synchronous test operation.
    /// Available only with test instrumentation; use a dedicated account writer.
    /// The commit hook is removed on success, failure and unwind.
    /// # Errors
    /// Returns hook installation errors. The callback's result is returned unchanged.
    pub fn reject_next_sqlite_commit<T>(
        &self,
        operation: impl FnOnce() -> T,
    ) -> Result<(T, u64), StorageError> {
        let commits = Arc::new(AtomicU64::new(0));
        let counter = commits.clone();
        self.connection.call(move |connection| {
            connection.commit_hook(Some(move || counter.fetch_add(1, Ordering::Relaxed) == 0))?;
            Ok(())
        })?;
        let reset = CommitReset(self);
        let result = operation();
        drop(reset);
        Ok((result, commits.load(Ordering::Relaxed)))
    }
}

/// Label of the MLS message-ratchet rows in `mls_kv`.
const RATCHET_LABEL: &str = "MessageSecrets";
/// Fixed stand-in hashed in place of the one masked ratchet value.
const RATCHET_MARKER: &str = "ramflux.test.mls-message-secrets-value-masked";

impl AccountDb {
    /// Hash every logical table row, excluding only explicitly named actor-state keys.
    /// Test instrumentation only; compare a dedicated account with no concurrent writer.
    /// Returned values contain hashes rather than private row payloads.
    /// # Errors
    /// Returns SQLite errors enumerating the pinned account snapshot.
    pub fn test_table_fingerprints(
        &self,
        allowed_actor_keys: &[String],
    ) -> Result<std::collections::BTreeMap<String, Vec<[u8; 32]>>, StorageError> {
        self.fingerprints_masking(allowed_actor_keys, None)
    }

    /// Like `test_table_fingerprints`, but the `value` cell of exactly one MLS row, namely
    /// `mls_kv(label = "MessageSecrets", key = ratchet_key)`, is replaced by a fixed marker.
    /// A message ratchet legitimately advances when a message is sealed or opened. Row count,
    /// row identity (label and key), every other cell, every other `mls_kv` row and every other
    /// table stay fingerprinted, so inserting, deleting or replacing any other row is detected.
    /// Test instrumentation only; compare a dedicated account with no concurrent writer.
    /// # Errors
    /// Returns SQLite errors enumerating the pinned account snapshot.
    pub fn test_table_fingerprints_masking_ratchet(
        &self,
        allowed_actor_keys: &[String],
        ratchet_key: &[u8],
    ) -> Result<std::collections::BTreeMap<String, Vec<[u8; 32]>>, StorageError> {
        self.fingerprints_masking(allowed_actor_keys, Some(ratchet_key.to_vec()))
    }

    fn fingerprints_masking(
        &self,
        allowed_actor_keys: &[String],
        ratchet_key: Option<Vec<u8>>,
    ) -> Result<std::collections::BTreeMap<String, Vec<[u8; 32]>>, StorageError> {
        let allowed = allowed_actor_keys.to_vec();
        self.connection
            .call(move |db| {
                let tables = db
                    .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")?
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut snapshot = std::collections::BTreeMap::new();
                for table in tables {
                    let sql = format!("SELECT * FROM \"{}\"", table.replace('"', "\"\""));
                    let mut query = db.prepare(&sql)?;
                    let columns = query.column_count();
                    let names = query.column_names().map(str::to_owned).collect::<Vec<_>>();
                    let mut rows = query.query([])?;
                    let mut fingerprints = Vec::new();
                    while let Some(row) = rows.next()? {
                        if table == "runtime_actor_state"
                            && allowed.contains(&row.get::<_, String>("state_kind")?)
                        {
                            continue;
                        }
                        let masked_row = match &ratchet_key {
                            Some(canonical) if table == "mls_kv" => {
                                row.get::<_, String>("label")? == RATCHET_LABEL
                                    && row.get::<_, Vec<u8>>("key")?.as_slice()
                                        == canonical.as_slice()
                            }
                            _ => false,
                        };
                        let mut hasher = blake3::Hasher::new();
                        for index in 0..columns {
                            let value = if masked_row
                                && names.get(index).is_some_and(|name| name == "value")
                            {
                                rusqlite::types::Value::Text(RATCHET_MARKER.into())
                            } else {
                                row.get::<_, rusqlite::types::Value>(index)?
                            };
                            let encoded = format!("{value:?}");
                            hasher.update(&(encoded.len() as u64).to_be_bytes());
                            hasher.update(encoded.as_bytes());
                        }
                        fingerprints.push(*hasher.finalize().as_bytes());
                    }
                    fingerprints.sort_unstable();
                    snapshot.insert(table, fingerprints);
                }
                Ok(snapshot)
            })
            .map_err(StorageError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::OptionalExtension as _;

    const KEY: &[u8] = b"canonical-group";
    const RATCHET: &str = "MessageSecrets";

    fn put(db: &AccountDb, label: &str, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        let (label, key, value) = (label.to_owned(), key.to_vec(), value.to_vec());
        db.connection
            .call(move |c| {
                c.execute(
                    "INSERT OR REPLACE INTO mls_kv(label,key,value) VALUES(?1,?2,?3)",
                    rusqlite::params![label, key, value],
                )?;
                Ok(())
            })
            .map_err(StorageError::from)
    }

    fn remove(db: &AccountDb, label: &str, key: &[u8]) -> Result<(), StorageError> {
        let (label, key) = (label.to_owned(), key.to_vec());
        db.connection
            .call(move |c| {
                c.execute(
                    "DELETE FROM mls_kv WHERE label=?1 AND key=?2",
                    rusqlite::params![label, key],
                )?;
                Ok(())
            })
            .map_err(StorageError::from)
    }

    fn rename(db: &AccountDb, from: &[u8], to: &[u8]) -> Result<(), StorageError> {
        let (from, to) = (from.to_vec(), to.to_vec());
        db.connection
            .call(move |c| {
                c.execute(
                    "UPDATE mls_kv SET key=?1 WHERE label='MessageSecrets' AND key=?2",
                    rusqlite::params![to, from],
                )?;
                Ok(())
            })
            .map_err(StorageError::from)
    }

    fn value_of(db: &AccountDb, label: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let (label, key) = (label.to_owned(), key.to_vec());
        db.connection
            .call(move |c| {
                c.query_row(
                    "SELECT value FROM mls_kv WHERE label=?1 AND key=?2",
                    rusqlite::params![label, key],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
            })
            .map_err(StorageError::from)
    }

    fn masked(
        db: &AccountDb,
    ) -> Result<std::collections::BTreeMap<String, Vec<[u8; 32]>>, StorageError> {
        db.test_table_fingerprints_masking_ratchet(&[], KEY)
    }

    /// Guard proof: only the value of the one canonical ratchet row is masked. Any other change
    /// in that row, in another `mls_kv` row or in another table still changes the fingerprint.
    #[test]
    fn ratchet_mask_covers_only_the_canonical_value_cell() -> Result<(), StorageError> {
        let (_root, db) = crate::tests::test_db("ratchet-guard")?;
        put(&db, RATCHET, KEY, b"v1")?;
        put(&db, RATCHET, b"other-group", b"v1")?;
        put(&db, "Tree", KEY, b"v1")?;
        let base = masked(&db)?;
        assert_ne!(base, db.test_table_fingerprints(&[])?, "test: the strict guard hashes values");

        put(&db, RATCHET, KEY, b"v2")?;
        assert_eq!(masked(&db)?, base, "test: the canonical ratchet value is masked");
        let unnamed = db.test_table_fingerprints_masking_ratchet(&[], b"no-such-group")?;
        assert_eq!(
            db.test_table_fingerprints(&[])?,
            unnamed,
            "test: a key that names no row masks nothing"
        );
        assert_ne!(
            base, unnamed,
            "test: a key that names no row leaves the canonical value hashed"
        );

        let probes: [(&str, &str, &[u8]); 3] = [
            ("another group's ratchet value", RATCHET, b"other-group"),
            ("another label under the canonical key", "Tree", KEY),
            ("an inserted row", RATCHET, b"extra-group"),
        ];
        for (what, label, key) in probes {
            let previous = value_of(&db, label, key)?;
            put(&db, label, key, b"changed")?;
            assert_ne!(masked(&db)?, base, "test: a change to {what} must be detected");
            match previous {
                Some(value) => put(&db, label, key, &value)?,
                None => remove(&db, label, key)?,
            }
            assert_eq!(masked(&db)?, base, "test: restoring {what} restores the fingerprint");
        }

        rename(&db, KEY, b"renamed-group")?;
        assert_ne!(masked(&db)?, base, "test: a changed row identity must be detected");
        rename(&db, b"renamed-group", KEY)?;
        remove(&db, RATCHET, KEY)?;
        assert_ne!(masked(&db)?, base, "test: a deleted ratchet row must be detected");
        put(&db, RATCHET, KEY, b"v3")?;
        assert_eq!(masked(&db)?, base, "test: a recreated ratchet row masks to the same value");

        db.connection
            .call(|c| {
                c.execute(
                    "INSERT INTO runtime_actor_state(state_kind,state_json) VALUES('probe',x'7b7d')",
                    [],
                )?;
                Ok(())
            })
            .map_err(StorageError::from)?;
        assert_ne!(masked(&db)?, base, "test: a change in another table must be detected");
        Ok(())
    }
}
