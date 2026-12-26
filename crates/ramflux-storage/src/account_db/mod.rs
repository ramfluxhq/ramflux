// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use crate::database::Connection;
use crate::encryption::{
    AccountKeyWrappingProvider, WrappedAccountDbKey, apply_key, current_encryption_mode,
    verify_or_install_key_fingerprint, wrap_with_vault_secret,
};
use crate::schema::migrate_account_db;
use crate::*;
use rusqlite::params;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub(crate) mod attachment_retirement;
pub mod backup;
mod backup_consent_merge;
mod backup_contact_merge;
pub(crate) mod backup_database;
pub(crate) mod backup_edit_register;
mod backup_generated_identity;
pub(crate) mod backup_media;
pub(crate) mod backup_merge;
mod backup_message_footprint;
mod backup_missing;
mod backup_native;
mod backup_object_erasure;
#[cfg(test)]
mod backup_object_erasure_tests;
mod backup_object_metadata;
mod backup_original_header;
mod backup_reaction;
mod backup_retirement;
mod backup_selector_admission;
mod backup_self_sync;
#[cfg(test)]
mod backup_self_sync_tests;
pub mod block_sync;
pub mod bot;
pub(crate) mod checkpoint_writer;
mod contact_consent;
mod contact_request_retention;
mod contact_requests;
pub mod conversation_list;
pub mod conversation_projection;
pub mod conversation_state;
mod deleted_messages;
pub mod device_directory;
mod device_metadata;
mod event_counter;
mod files;
pub mod friend;
pub(crate) mod full_transfer;
pub mod history;
pub mod mls_kv;
#[cfg(any(test, feature = "test-instrumentation"))]
mod test_busy;
pub use attachment_retirement::{NativeGrantAssociation, PendingAttachmentRetirement};
mod backup_account_reach;
mod backup_username_candidates;
mod backup_username_directory;
mod directory_facts;
pub(crate) mod home_migration;
pub mod identity_verification;
pub mod journal;
pub mod large_segments;
pub mod local_search;
pub(crate) mod mac_subkeys;
pub mod mcp;
mod message_edit_retirement;
pub(crate) mod message_footprint;
pub mod messages;
pub mod object;
mod object_payload;
pub mod object_retention;
pub(crate) mod pairing;
pub mod raw_inner;
pub mod read_model;
pub use directory_facts::{ConversationReadPosition, DirectoryTotals};
mod account_reach;
pub(crate) mod receive;
pub mod recovery;
mod replay_markers;
mod residue;
pub(crate) mod username_candidates;
pub(crate) mod username_directory;
pub use residue::{
    ResidueHit, ResidueScan, ResidueScanStatus, ResidueTable, ResidueTableStatus, residue_needles,
};
mod call_settings;
pub mod restore_floor;
pub mod runtime;
pub(crate) mod safety_verification;
mod self_sync_retirement;
pub mod surface;
mod task;
#[cfg(test)]
mod transaction_tests;
mod voice;

pub struct AccountDb {
    pub local_account_id: String,
    principal_commitment: String,
    pub path: PathBuf,
    account_index: std::sync::Arc<AccountIndex>,
    mode: EncryptionMode,
    current_key: AccountDbKey,
    device_signer: Option<ramflux_crypto::DeviceBranch>,
    clock: AccountClock,
    object_retirement: object_retention::RetirementObserver,
    search_restore_admitted: bool,
    search_incarnation: local_search::SearchAccountIncarnation,
    pub(crate) connection: Connection,
    erasure_authority: Option<Connection>,
    /// Connection-local increments produced by message scrubbing, never external erasures.
    message_erasure_increments: std::cell::Cell<i64>,
    receive_message_projection: std::cell::Cell<bool>,
    volatile_typing: RefCell<BTreeMap<(String, String), TypingStateRecord>>,
    segment_reconciled: std::cell::OnceCell<()>,
    volatile_presence: RefCell<BTreeMap<String, ContactPresenceRecord>>,
    journal_dirty: std::cell::Cell<bool>,
    journal_observer: RefCell<Option<JournalWakeObserver>>,
}

/// Synchronous callback invoked on the writer thread right after a transaction commits new
/// journal rows.
pub type JournalWakeObserver = std::sync::Arc<dyn Fn() + Send + Sync>;

/// Monotonic stamp identifying an unchanged exclusive account-writer database snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriterStamp {
    connection_id: u64,
    account_generation: u64,
    mutation_epoch: u64,
}

impl AccountDb {
    /// Returns the live monotonic writer stamp when this handle is the exclusive account writer.
    /// Read-only or erasure-authority handles return `None` so callers fall back to database reads.
    #[must_use]
    pub fn exclusive_writer_stamp(&self) -> Option<WriterStamp> {
        if self.erasure_authority.is_some() {
            return None;
        }
        let (connection_id, account_generation, mutation_epoch) = self.connection.writer_stamp()?;
        Some(WriterStamp { connection_id, account_generation, mutation_epoch })
    }

    /// Installs or clears the post-commit callback fired when a transaction inserts journal rows.
    pub fn set_journal_observer(&self, observer: Option<JournalWakeObserver>) {
        *self.journal_observer.borrow_mut() = observer;
    }

    /// Copies the key that opened this database.
    #[must_use]
    pub fn copy_current_key(&self) -> AccountDbKey {
        self.current_key.clone()
    }

    pub fn open(
        index: &AccountIndex,
        local_account_id: &str,
        key: &AccountDbKey,
    ) -> Result<Self, StorageError> {
        Self::open_with_statement_cache(index, local_account_id, key, StatementCache::default())
    }

    /// Opens the account like [`Self::open`], with the writer's compiled-statement cache
    /// sized by `statement_cache` (kept across park and reopen).
    ///
    /// # Errors
    /// Returns the same errors as [`Self::open`].
    pub fn open_with_statement_cache(
        index: &AccountIndex,
        local_account_id: &str,
        key: &AccountDbKey,
        statement_cache: StatementCache,
    ) -> Result<Self, StorageError> {
        // Preserve AccountNotFound, then select the generation under ownership.
        crate::account_erase::refuse_removed(&index.account(local_account_id)?)?;
        #[cfg(test)]
        crate::account_erase::open_race_hook(local_account_id);
        let writer = crate::account_writer::AccountWriter::acquire(index.root(), local_account_id)?;
        // A concurrent erase may have tombstoned the account since the first read.
        let account = index.account(local_account_id)?;
        crate::account_erase::refuse_removed(&account)?;
        let path = index.root().join(&account.db_relative_path);
        crate::schema_generation::creation::initialize_if_absent(&path, Some(key))?;
        let connection = Connection::open_account_writer(&path, writer, statement_cache)?;
        // If G2 raced between selecting the path and capturing this worker's epoch,
        // refuse before its first SQL (including migrations) can touch the old file.
        if index.account(local_account_id)? != account {
            return Err(StorageError::PairingField("Busy"));
        }
        apply_key(&connection, key)?;
        crate::schema_generation::validate_worker(&connection)?;
        connection.execute_batch("PRAGMA synchronous=FULL;")?;
        let mode = current_encryption_mode(&connection);
        if mode != EncryptionMode::SqlCipher && !insecure_test_sqlite_allowed() {
            return Err(StorageError::EncryptionUnavailable { mode });
        }
        migrate_account_db(&connection)?;
        // An earlier failed open may have created an empty encrypted file.
        // Account contents, rather than file existence, distinguish new authority.
        let fresh: bool = connection.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM account_key_check WHERE singleton_id=1)",
            [],
            |row| row.get(0),
        )?;
        verify_or_install_key_fingerprint(&connection, key)?;
        let db = Self {
            local_account_id: local_account_id.to_owned(),
            principal_commitment: account.principal_commitment,
            path,
            account_index: std::sync::Arc::new(index.clone()),
            mode,
            current_key: key.clone(),
            device_signer: None,
            clock: AccountClock::real(),
            object_retirement: object_retention::RetirementObserver::default(),
            search_incarnation: local_search::SearchAccountIncarnation::default(),
            search_restore_admitted: !local_search::LOCAL_SEARCH_V1
                || index.search_owner_admitted(local_account_id)?,
            connection,
            erasure_authority: None,
            message_erasure_increments: std::cell::Cell::new(0),
            receive_message_projection: std::cell::Cell::new(false),
            volatile_typing: RefCell::new(BTreeMap::new()),
            segment_reconciled: std::cell::OnceCell::new(),
            volatile_presence: RefCell::new(BTreeMap::new()),
            journal_dirty: std::cell::Cell::new(false),
            journal_observer: RefCell::new(None),
        };
        crate::schema_contact_requests::upgrade(&db.connection)?;
        db.enable_runtime()?;
        db.complete_footprint_migration()?;
        mac_subkeys::initialize_managed(&db.connection, key, fresh)?;
        db.connection.call(|raw| message_footprint::erased_input_store(raw))?;
        crate::schema_device_namespace::upgrade(&db.connection)?;
        crate::schema_identity_keys::upgrade(&db.connection)?;
        crate::schema_receipt_identity::upgrade(&db.connection)?;
        db.maintain_object_retention()?;
        Ok(db)
    }

    /// # Errors
    /// Returns an error when the supplied unwrapped key does not match the open account.
    pub fn verify_key(&self, key: &AccountDbKey) -> Result<(), StorageError> {
        if self.current_key.fingerprint() == key.fingerprint() {
            Ok(())
        } else {
            Err(StorageError::AccountKeyMismatch)
        }
    }

    /// Root of this account's selected-generation index, with no key or authority.
    #[must_use]
    pub fn account_index_root(&self) -> &std::path::Path {
        self.account_index.root()
    }

    #[must_use]
    pub const fn encryption_mode(&self) -> EncryptionMode {
        self.mode
    }

    #[must_use]
    pub fn with_device_signer(mut self, device_signer: ramflux_crypto::DeviceBranch) -> Self {
        self.device_signer = Some(device_signer);
        self
    }

    pub fn set_device_signer(&mut self, device_signer: ramflux_crypto::DeviceBranch) {
        self.device_signer = Some(device_signer);
    }

    /// Stop signing new local events when the selected branch credential is removed.
    pub fn clear_device_signer(&mut self) {
        self.device_signer = None;
    }

    pub(crate) const fn device_signer(&self) -> Option<&ramflux_crypto::DeviceBranch> {
        self.device_signer.as_ref()
    }

    #[must_use]
    pub fn with_clock(mut self, clock: AccountClock) -> Self {
        self.clock = clock;
        self
    }

    pub fn set_clock(&mut self, clock: AccountClock) {
        self.clock = clock;
    }

    #[must_use]
    pub(crate) fn now_unix(&self) -> i64 {
        self.clock.now_unix()
    }

    /// # Errors
    /// Returns an error when fresh nonce generation or AEAD wrapping fails.
    pub fn wrap_current_db_key(
        &self,
        key_encryption_key: &[u8; 32],
    ) -> Result<WrappedAccountDbKey, StorageError> {
        let (nonce, wrapped_key) =
            wrap_with_vault_secret(key_encryption_key, self.current_key.bytes())?;
        Ok(WrappedAccountDbKey {
            key_wrapping_provider: "platform-local-vault".to_owned(),
            key_wrapping_ref: crate::FileVaultSecretSource::owner_ref(&self.local_account_id),
            nonce,
            wrapped_key,
        })
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn rekey(&mut self, new_key: &AccountDbKey) -> Result<(), StorageError> {
        self.rekey_database(new_key)?;
        self.current_key = new_key.clone();
        Ok(())
    }

    /// # Errors
    /// Returns an error if `SQLCipher` rekeying, fingerprint update, provider wrapping, or rollback
    /// fails. On provider failure, the DB key and key fingerprint are restored to the old key.
    pub fn rekey_with_wrapping(
        &mut self,
        new_key: &AccountDbKey,
        provider: &mut dyn AccountKeyWrappingProvider,
        previous_wrapped_key: &WrappedAccountDbKey,
    ) -> Result<WrappedAccountDbKey, StorageError> {
        let old_key = self.current_key.clone();
        self.rekey_database(new_key)?;
        match provider.wrap_account_db_key(&self.local_account_id, new_key) {
            Ok(wrapped) => {
                self.current_key = new_key.clone();
                Ok(wrapped)
            }
            Err(error) => {
                self.rekey_database(&old_key).map_err(|rollback_error| {
                    StorageError::RekeyRollbackFailed(rollback_error.to_string())
                })?;
                provider
                    .restore_wrapped_account_db_key(&self.local_account_id, previous_wrapped_key)
                    .map_err(|rollback_error| {
                        StorageError::RekeyRollbackFailed(rollback_error.to_string())
                    })?;
                Err(error)
            }
        }
    }

    fn rekey_database(&mut self, new_key: &AccountDbKey) -> Result<(), StorageError> {
        if self.mode == EncryptionMode::SqlCipher {
            self.connection
                .execute_batch(&format!("PRAGMA rekey = \"x'{}'\";", new_key.sqlcipher_hex()))?;
        }
        self.connection.execute(
            "UPDATE account_key_check SET key_fingerprint = ?1 WHERE singleton_id = 1",
            params![new_key.fingerprint()],
        )?;
        Ok(())
    }
}

const fn insecure_test_sqlite_allowed() -> bool {
    cfg!(feature = "insecure-test-sqlite")
}

mod contact_root;
#[cfg(test)]
mod receipt_identity_tests;

#[cfg(test)]
mod backup_merge_tests;

#[cfg(test)]
mod backup_attachment_tests;

#[cfg(test)]
mod backup_contact_tests;

#[cfg(test)]
mod backup_consent_tests;

#[cfg(test)]
mod contact_consent_tests;

#[cfg(test)]
mod backup_missing_tests;

#[cfg(test)]
mod backup_verification_tests;

#[cfg(test)]
mod object_revocation_tests;
