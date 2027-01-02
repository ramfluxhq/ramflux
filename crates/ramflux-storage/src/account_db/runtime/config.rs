// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! WAL durability and consistent query-only read connections.

use super::super::AccountDb;
use crate::StorageError;
use crate::database::Connection;
use crate::encryption::{apply_key, verify_or_install_key_fingerprint};

use std::cell::RefCell;
use std::collections::BTreeMap;

impl AccountDb {
    /// Enables the durable runtime contract before readers or network requests start.
    ///
    /// # Errors
    /// Returns an error if WAL/FULL cannot be enabled or the outbox cannot be installed.
    pub fn enable_runtime(&self) -> Result<(), StorageError> {
        self.connection.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA secure_delete=ON;",
        )?;
        let journal: String =
            self.connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        let sync: i64 = self.connection.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
        if journal != "wal" || sync != 2 {
            return Err(StorageError::AuthorizationRejected);
        }
        self.install_journal_schema()?;
        self.install_runtime_schema()?;
        self.checkpoint_retired_secrets()?;
        self.connection.enable_background_checkpoints();
        Ok(())
    }

    /// Checkpoints deleted secret pages after the surrounding writer transaction has committed.
    /// # Errors
    /// Returns SQLite errors. Busy readers may retain an older encrypted WAL generation.
    pub fn checkpoint_retired_secrets(&self) -> Result<(), StorageError> {
        self.connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Checkpoints retired pages only after the outer writer phase has committed.
    /// # Errors
    /// Returns SQLite errors; returns false while a surrounding transaction remains open.
    pub fn checkpoint_retired_secrets_if_committed(&self) -> Result<bool, StorageError> {
        if !self.connection.is_autocommit()? {
            return Ok(false);
        }
        self.checkpoint_retired_secrets()?;
        Ok(true)
    }

    /// Clears the retirement marker only after the retired secret pages are checkpointed.
    ///
    /// # Errors
    /// Returns SQLite errors and leaves the marker set when the checkpoint fails.
    pub fn finish_secret_retirement_if_committed(&self) -> Result<bool, StorageError> {
        if !self.load_actor_state::<bool>("secrets/retired")?.unwrap_or(false)
            || !self.checkpoint_retired_secrets_if_committed()?
        {
            return Ok(false);
        }
        self.remove_actor_state("secrets/retired")?;
        // The marker deletion itself writes a final WAL frame. Retire it through the same
        // product path so callers and tests never need an extra privacy checkpoint.
        self.checkpoint_retired_secrets()?;
        Ok(true)
    }

    /// Opens an independently owned, query-only encrypted connection with the same key.
    ///
    /// # Errors
    /// Returns an error when opening or authenticating the read connection fails.
    pub fn open_reader(&self) -> Result<Self, StorageError> {
        let connection = self.open_query_only_connection()?;
        // Fence checks must see fresh commits while a backup reader pins an older snapshot.
        // The authority is read-only too: readers never keep the account writer lease alive.
        let erasure_authority = if let Some(authority) = &self.erasure_authority {
            authority.clone()
        } else {
            self.open_query_only_connection()?
        };
        Ok(Self {
            local_account_id: self.local_account_id.clone(),
            principal_commitment: self.principal_commitment.clone(),
            path: self.path.clone(),
            account_index: self.account_index.clone(),
            mode: self.mode,
            current_key: self.current_key.clone(),
            device_signer: self.device_signer.clone(),
            clock: self.clock.clone(),
            search_restore_admitted: self.search_restore_admitted,
            search_incarnation: self.search_incarnation.clone(),
            object_retirement: super::super::object_retention::RetirementObserver {
                generations: std::sync::Arc::clone(&self.object_retirement.generations),
                ..Default::default()
            },
            connection,
            erasure_authority: Some(erasure_authority),
            message_erasure_increments: std::cell::Cell::new(0),
            receive_message_projection: std::cell::Cell::new(false),
            volatile_typing: RefCell::new(BTreeMap::new()),
            segment_reconciled: std::cell::OnceCell::new(),
            volatile_presence: RefCell::new(BTreeMap::new()),
            journal_dirty: std::cell::Cell::new(false),
            journal_observer: RefCell::new(None),
        })
    }

    pub(in crate::account_db) fn open_query_only_connection(
        &self,
    ) -> Result<Connection, StorageError> {
        let connection = Connection::open_account_reader(&self.path)?;
        apply_key(&connection, &self.current_key)?;
        crate::schema_generation::validate_worker(&connection)?;
        verify_or_install_key_fingerprint(&connection, &self.current_key)?;
        connection.execute_batch("PRAGMA query_only=ON; PRAGMA synchronous=FULL;")?;
        Ok(connection)
    }

    /// Whether this connection enforces query-only access.
    /// # Errors
    /// Returns an error when the SQLite connection mode cannot be queried.
    pub fn is_query_only(&self) -> Result<bool, StorageError> {
        Ok(self.connection.query_row("PRAGMA query_only", [], |row| row.get::<_, u32>(0))? != 0)
    }

    /// Pins a read snapshot for an account-ordered backup capture.
    /// # Errors
    /// Returns encrypted reader or transaction errors.
    pub fn open_backup_reader(&self) -> Result<Self, StorageError> {
        let reader = self.open_reader()?;
        let transaction = reader.connection.deferred_transaction()?;
        let _: String = reader.connection.query_row(
            "SELECT key_fingerprint FROM account_key_check",
            [],
            |row| row.get(0),
        )?;
        transaction.pin_read_snapshot()?;
        Ok(reader)
    }

    /// Groups all reads in the callback under one SQLite snapshot.
    ///
    /// # Errors
    /// Returns callback errors or errors beginning/ending the read transaction.
    pub fn read_snapshot<T, E>(&self, read: impl FnOnce() -> Result<T, E>) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        let transaction = self.connection.deferred_transaction().map_err(StorageError::from)?;
        let result = read()?;
        transaction.commit().map_err(StorageError::from)?;
        Ok(result)
    }
}

impl AccountDb {
    /// Runs a synchronous writer phase atomically; the closure must not perform network I/O.
    ///
    /// # Errors
    /// Returns callback, BEGIN or COMMIT errors; failed callbacks roll back.
    pub fn write_transaction<T, E>(&self, write: impl FnOnce() -> Result<T, E>) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        let outer = self.connection.is_autocommit().map_err(StorageError::from)?;
        let prior_dirty = if outer { false } else { self.journal_dirty.get() };
        if outer {
            self.journal_dirty.set(false);
        }
        let transaction = self.connection.immediate_transaction().map_err(StorageError::from)?;
        let value = match write() {
            Ok(value) => value,
            Err(error) => {
                self.journal_dirty.set(prior_dirty);
                return Err(error);
            }
        };
        if let Err(error) = transaction.commit() {
            self.journal_dirty.set(prior_dirty);
            return Err(E::from(StorageError::from(error)));
        }
        if let Err(error) = self.notify_object_retirement() {
            // The write is committed. Notification already invalidated the cache conservatively.
            tracing::warn!(%error, "committed write retirement notification failed");
        }
        if outer
            && self.journal_dirty.replace(false)
            && let Some(observer) = self.journal_observer.borrow().as_ref().cloned()
        {
            observer();
        }
        Ok(value)
    }

    /// Runs `write` in the current immediate transaction, or opens one when autocommit is on.
    ///
    /// Nested callers share the outer commit. A failure still rolls the outer transaction back.
    ///
    /// # Errors
    /// Returns callback, BEGIN, or COMMIT errors.
    pub fn join_write<T, E>(&self, write: impl FnOnce() -> Result<T, E>) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        if self.connection.is_autocommit().map_err(StorageError::from)? {
            self.write_transaction(write)
        } else {
            write()
        }
    }

    /// Reports whether this connection already holds an immediate or deferred transaction.
    ///
    /// # Errors
    /// Returns the SQLite autocommit query error.
    pub fn in_transaction(&self) -> Result<bool, StorageError> {
        Ok(!self.connection.is_autocommit()?)
    }
}
