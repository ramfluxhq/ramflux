// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-database backend of the MLS key-value storage (`ramflux-mls`, table `mls_kv`).
//!
//! The table is local to the device: backups, transfers and merges never carry it. Reads return
//! `Zeroizing` buffers. A flush is ONE immediate transaction that applies the MLS rows in order and
//! then runs the caller's closure, so the caller's rows commit or roll back together with them. When
//! an account transaction is already open the flush joins it in a savepoint.
//! After a flush that changed epoch secrets the WAL is truncated so deleted secrets do not linger.
use super::{AccountDb, StorageError};
use zeroize::Zeroizing;

const WRITE_SQL: &str = "INSERT INTO mls_kv(label,key,value) VALUES(?1,?2,?3) \
    ON CONFLICT(label,key) DO UPDATE SET value=excluded.value";
const DELETE_SQL: &str = "DELETE FROM mls_kv WHERE label=?1 AND key=?2";

/// One buffered MLS row write.
#[derive(Debug)]
pub enum MlsKvWrite {
    /// Insert or replace a row.
    Put {
        /// Row label.
        label: String,
        /// Row key.
        key: Vec<u8>,
        /// Row value (zeroized after the write).
        value: Zeroizing<Vec<u8>>,
    },
    /// Remove a row (no error when absent).
    Delete {
        /// Row label.
        label: String,
        /// Row key.
        key: Vec<u8>,
    },
}

/// A SQL parameter a caller row may bind.
#[derive(Debug)]
pub enum MlsKvParam {
    /// SQL NULL.
    Null,
    /// Integer.
    Integer(i64),
    /// Text.
    Text(String),
    /// Blob.
    Blob(Vec<u8>),
}

/// Statistics of the `mls_kv` table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MlsKvStats {
    /// Number of rows.
    pub rows: u64,
    /// Size in bytes of the largest value.
    pub largest_value_bytes: u64,
}

/// The transaction a flush hands to the caller's closure; it lives only inside the flush.
pub struct MlsKvTx<'a> {
    tx: &'a rusqlite::Connection,
}

impl MlsKvTx<'_> {
    /// Execute one statement of the caller's rows inside the flush transaction.
    ///
    /// # Errors
    /// SQLite errors; the whole flush then rolls back.
    pub fn execute(&mut self, sql: &str, params: &[MlsKvParam]) -> Result<usize, StorageError> {
        let values = params.iter().map(|param| match param {
            MlsKvParam::Null => rusqlite::types::Value::Null,
            MlsKvParam::Integer(value) => rusqlite::types::Value::Integer(*value),
            MlsKvParam::Text(value) => rusqlite::types::Value::Text(value.clone()),
            MlsKvParam::Blob(value) => rusqlite::types::Value::Blob(value.clone()),
        });
        Ok(self.tx.execute(sql, rusqlite::params_from_iter(values))?)
    }
}

/// Why a flush failed.
#[derive(Debug)]
pub enum MlsKvCommitError<E> {
    /// The database failed (the transaction rolled back).
    Storage(StorageError),
    /// The caller's closure failed (the transaction rolled back).
    Caller(E),
}

/// Cheap handle on the account database for the MLS runtime. It shares the database worker, so it
/// must be dropped together with the account runtime.
#[derive(Clone)]
pub struct MlsKvStore {
    connection: crate::database::Connection,
}

/// A weak database-worker identity; it does not keep account keys or a generation lease alive.
#[derive(Clone)]
pub struct MlsKvIdentity(crate::database::WorkerIdentity);

impl MlsKvIdentity {
    /// Whether `store` uses this same worker, rather than a reopened account generation.
    #[must_use]
    pub fn matches(&self, store: &MlsKvStore) -> bool {
        self.0.matches(&store.connection)
    }
}

impl AccountDb {
    /// A handle for the MLS key-value storage on this account database.
    #[must_use]
    pub fn mls_kv(&self) -> MlsKvStore {
        MlsKvStore { connection: self.connection.clone() }
    }
}

impl MlsKvStore {
    /// Identify this worker without retaining the unlocked database or its generation lease.
    #[must_use]
    pub fn identity(&self) -> MlsKvIdentity {
        MlsKvIdentity(self.connection.identity())
    }

    /// Observe changed group keys after their durable outer transaction commits.
    /// Nested flushes coalesce into one observer; rollback discards it. When no outer
    /// transaction exists, the observer runs synchronously on the caller thread.
    /// An uncertain outer COMMIT reports [`crate::MlsCommitOutcome::Uncertain`];
    /// intentional rollback discards the observer without calling it.
    ///
    /// # Errors
    /// Returns a database error for untracked transactions or unavailable commit ownership.
    pub fn after_group_keys_commit(
        &self,
        action: impl FnOnce(crate::MlsCommitOutcome) + Send + 'static,
    ) -> Result<(), StorageError> {
        Ok(self.connection.after_mls_commit(action)?)
    }

    /// Whether `other` talks to the same database worker.
    #[must_use]
    pub fn same_database(&self, other: &Self) -> bool {
        self.connection.same_worker(&other.connection)
    }

    /// Read one row; the value is zeroized when dropped.
    ///
    /// # Errors
    /// SQLite errors.
    pub fn get(&self, label: &str, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError> {
        let (label, key) = (label.to_owned(), key.to_vec());
        Ok(self.connection.call(move |db| {
            let mut statement =
                db.prepare_cached("SELECT value FROM mls_kv WHERE label=?1 AND key=?2")?;
            let mut rows = statement.query(rusqlite::params![label, key])?;
            match rows.next()? {
                Some(row) => Ok(Some(Zeroizing::new(row.get_ref(0)?.as_blob()?.to_vec()))),
                None => Ok(None),
            }
        })?)
    }

    /// Check whether one `(label, key)` row exists using the primary-key index without reading
    /// or decrypting its `value` payload or overflow pages.
    ///
    /// # Errors
    /// SQLite errors.
    pub fn exists(&self, label: &str, key: &[u8]) -> Result<bool, StorageError> {
        let (label, key) = (label.to_owned(), key.to_vec());
        Ok(self.connection.call(move |db| {
            let mut statement =
                db.prepare_cached("SELECT 1 FROM mls_kv WHERE label=?1 AND key=?2 LIMIT 1")?;
            statement.exists(rusqlite::params![label, key])
        })?)
    }

    /// Row count and largest value size of the whole table.
    ///
    /// Performs a full-table scan across `mls_kv`; reserved strictly for explicit debug
    /// observation and must never be called from production status queries or periodic ticks.
    ///
    /// # Errors
    /// SQLite errors.
    pub fn stats(&self) -> Result<MlsKvStats, StorageError> {
        let (rows, largest): (i64, i64) = self.connection.call(|db| {
            db.query_row("SELECT COUNT(*), COALESCE(MAX(length(value)),0) FROM mls_kv", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
        })?;
        Ok(MlsKvStats {
            rows: u64::try_from(rows).unwrap_or(0),
            largest_value_bytes: u64::try_from(largest).unwrap_or(0),
        })
    }

    /// Apply `writes` in order and then `caller` inside ONE immediate transaction. Any error rolls
    /// everything back. After a commit with `epoch_changed` the WAL is truncated (a busy or failed
    /// checkpoint falls back to the background checkpoint schedule).
    ///
    /// # Errors
    /// [`MlsKvCommitError::Storage`] for database failures, [`MlsKvCommitError::Caller`] for an error of `caller`.
    pub fn commit_batch<E, F>(
        &self,
        writes: Vec<MlsKvWrite>,
        epoch_changed: bool,
        caller: F,
    ) -> Result<(), MlsKvCommitError<E>>
    where
        E: Send + 'static,
        F: for<'a> FnOnce(&mut MlsKvTx<'a>) -> Result<(), E> + Send + 'static,
    {
        let outcome = self
            .connection
            .call(move |db| {
                if db.is_autocommit() {
                    let transaction =
                        db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                    return match flush(&transaction, &writes, caller) {
                        Ok(()) => {
                            transaction.commit()?;
                            Ok(Ok(()))
                        }
                        Err(error) => Ok(Err(error)),
                    };
                }
                // An outer account transaction is open: the flush joins it in a savepoint, so the
                // MLS rows commit or roll back together with the caller's own writes.
                let savepoint = db.savepoint()?;
                match flush(&savepoint, &writes, caller) {
                    Ok(()) => {
                        savepoint.commit()?;
                        Ok(Ok(()))
                    }
                    Err(error) => Ok(Err(error)),
                }
            })
            .map_err(|error| MlsKvCommitError::Storage(error.into()))?;
        // A rusqlite error inside the writes arrives through `FlushError::Sqlite`.
        outcome.map_err(|error| match error {
            FlushError::Sqlite(error) => MlsKvCommitError::Storage(error.into()),
            FlushError::Caller(error) => MlsKvCommitError::Caller(error),
        })?;
        if epoch_changed {
            self.truncate_wal_or_schedule();
        }
        Ok(())
    }

    /// Mirror of `checkpoint_retired_secrets_if_committed`: truncate the WAL now; when SQLite
    /// reports busy or the checkpoint fails, request the background checkpoint.
    fn truncate_wal_or_schedule(&self) {
        let truncated = self.connection.call(|db| {
            db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get::<_, i64>(0))
        });
        if !matches!(truncated, Ok(0)) {
            self.connection.request_background_checkpoint();
        }
    }
}

/// Apply `writes` in order, then the caller's closure, on `connection` (a transaction or a
/// savepoint of the caller's choosing).
fn flush<E, F>(
    connection: &rusqlite::Connection,
    writes: &[MlsKvWrite],
    caller: F,
) -> Result<(), FlushError<E>>
where
    F: FnOnce(&mut MlsKvTx<'_>) -> Result<(), E>,
{
    for write in writes {
        match write {
            MlsKvWrite::Put { label, key, value } => {
                connection.prepare_cached(WRITE_SQL)?.execute(rusqlite::params![
                    label,
                    key,
                    value.as_slice()
                ])?;
            }
            MlsKvWrite::Delete { label, key } => {
                connection.prepare_cached(DELETE_SQL)?.execute(rusqlite::params![label, key])?;
            }
        }
    }
    let mut handle = MlsKvTx { tx: connection };
    caller(&mut handle).map_err(FlushError::Caller)
}

enum FlushError<E> {
    Sqlite(rusqlite::Error),
    Caller(E),
}

impl<E> From<rusqlite::Error> for FlushError<E> {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exists_uses_primary_key_seek_and_constant_page_reads_vs_full_table_stats()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_root, db) = crate::tests::test_db("mls-kv-exists-complexity")?;
        let store = db.mls_kv();

        let mut writes = Vec::with_capacity(2049);
        writes.push(MlsKvWrite::Put {
            label: "GroupState".to_owned(),
            key: b"target-group".to_vec(),
            value: Zeroizing::new(vec![0xAB; 16_384]),
        });
        for idx in 0..2048_u32 {
            writes.push(MlsKvWrite::Put {
                label: "MessageSecrets".to_owned(),
                key: format!("filler-ratchet-{idx:05}").into_bytes(),
                value: Zeroizing::new(vec![u8::try_from(idx % 251).unwrap_or(1); 8192]),
            });
        }
        store
            .commit_batch(writes, false, |_| Ok::<_, StorageError>(()))
            .map_err(|err| format!("seed mls_kv failed: {err:?}"))?;

        let plan: String = store.connection.call(|conn| {
            let mut stmt = conn.prepare(
                "EXPLAIN QUERY PLAN SELECT 1 FROM mls_kv WHERE label=?1 AND key=?2 LIMIT 1",
            )?;
            let mut rows =
                stmt.query(rusqlite::params!["GroupState", b"target-group".as_slice()])?;
            let mut lines = Vec::new();
            while let Some(row) = rows.next()? {
                lines.push(row.get::<_, String>(3)?);
            }
            Ok(lines.join("\n"))
        })?;
        assert!(
            plan.contains("SEARCH mls_kv USING PRIMARY KEY") && !plan.contains("SCAN mls_kv"),
            "exists query plan must use PRIMARY KEY B-tree seek without table scan, got: {plan}"
        );

        // Measure exact SQLite B-tree scan steps (FullscanStep = sqlite3BtreeNext) and VM steps
        // using safe rusqlite::Statement::get_status at N=64 vs N=2049 (>16 MiB).
        let (exists_fullscan, exists_vm_steps) = store.connection.call(|conn| {
            let mut stmt =
                conn.prepare("SELECT 1 FROM mls_kv WHERE label=?1 AND key=?2 LIMIT 1")?;
            let hit = stmt.exists(rusqlite::params!["GroupState", b"target-group".as_slice()])?;
            assert!(hit);
            let fullscan = stmt.get_status(rusqlite::StatementStatus::FullscanStep);
            let vm = stmt.get_status(rusqlite::StatementStatus::VmStep);
            Ok((fullscan, vm))
        })?;
        assert_eq!(
            exists_fullscan, 0,
            "O(1) PK exists lookup must execute 0 sqlite3BtreeNext fullscan steps"
        );
        assert!(
            exists_vm_steps <= 32,
            "O(1) PK exists lookup must execute <= 32 SQLite VM steps on >16 MiB mls_kv, got {exists_vm_steps}"
        );
        assert!(store.exists("GroupState", b"target-group")?);
        assert!(
            !store.exists("GroupState", b"missing-group")?,
            "negative control: absent key must return false"
        );

        // Negative sensitivity control: debug-only stats() executes O(N) sqlite3BtreeNext steps.
        let (stats_rows, stats_max, stats_fullscan, stats_vm_steps) =
            store.connection.call(|conn| {
                let mut stmt =
                    conn.prepare("SELECT COUNT(*), COALESCE(MAX(length(value)),0) FROM mls_kv")?;
                let (rows, largest): (i64, i64) =
                    stmt.query_row([], |row| Ok((row.get(0)?, row.get(1)?)))?;
                let fullscan = stmt.get_status(rusqlite::StatementStatus::FullscanStep);
                let vm = stmt.get_status(rusqlite::StatementStatus::VmStep);
                Ok((rows, largest, fullscan, vm))
            })?;
        assert_eq!(stats_rows, 2049);
        assert_eq!(stats_max, 16_384);
        assert!(
            stats_fullscan >= 2048 && stats_vm_steps >= 4096,
            "negative control: full-table stats() must execute >= 2,048 sqlite3BtreeNext steps (got fullscan={stats_fullscan}, vm={stats_vm_steps})"
        );
        Ok(())
    }
}
