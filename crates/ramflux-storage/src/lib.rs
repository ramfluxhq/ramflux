// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Client-local storage primitives for MVP-1 multi-account tests.

mod account_db;
mod sync_path;
pub use account_db::backup::{AccountBackupSnapshot, BackupCounts, FullTransferCut};
pub use account_db::backup_database::{
    BackupAttachmentVerification, BackupDatabase, BackupInputObservation, BackupOpenMode,
};
pub use account_db::backup_edit_register::PARKED_EDIT_REVIEW;
pub use account_db::backup_media::{BackupMedia, BackupMediaSegment};
pub use account_db::backup_merge::{BackupItemRefusal, BackupMergeReport};
pub use account_db::block_sync::{
    BLOCK_SYNC_WINDOW_SECS, BlockDecisionRecord, KIND_CONTACT_REQUEST, KIND_FRIEND_LINK,
    MAX_BLOCK_DECISIONS, block_decision_supersedes,
};
pub use account_db::local_search;
pub use account_db::restore_floor::{FloorPolicy, admit_floor};
mod account_erase;
mod account_generation;
mod account_index;
mod account_writer;
pub use account_generation::GenerationReclamationLease;
pub use account_writer::AccountWriterLease;
#[cfg(test)]
mod account_writer_tests;
pub use account_index::{
    APP_LOCK_MAX_TIMEOUT_MS, AccountGenerationSelection, AppLockPolicy, BackupIndexInstall,
    CodeAttempts,
};
mod clock;
mod constants;
mod conversation_helpers;
mod database;
#[cfg(feature = "itest-work-budget")]
mod database_work;
pub mod writer_budget;
#[cfg(feature = "itest-work-budget")]
pub use database_work::{SqlWorkProbe, SqlWorkScope, SqlWorkSnapshot};
mod database_checkpoint;
#[cfg(any(test, feature = "durability-test-hooks"))]
pub mod durability_test_hooks;
#[cfg(all(feature = "durability-test-hooks", ramflux_production))]
compile_error!("durability-test-hooks must not be enabled in a production build");
#[cfg(any(test, feature = "test-instrumentation"))]
pub use account_db::receive::ReceiveLedgerSnap;
pub use account_db::receive::ReceiveStatusCounters;
pub use account_db::receive::ack::{
    ACK_BATCH_MAX, ACK_FLUSH_COUNT, ACK_FLUSH_SECS, ReceiveAckApply, ReceiveAckApplyResult,
    ReceiveAckOutcome, ReceiveAckResult,
};
pub use account_db::receive::activation::{
    FIRST_ACTIVATION_DEFAULT, LEGACY_RECEIVE_ACTIVATED, MISSING_EPOCH, ReceiveActivation,
    UNKNOWN_ACTIVATION,
};
pub use account_db::receive::cover::{
    ReceiveCover, ReceiveCoverKind, ReceiveCoverResult, ReceiveGap,
};
pub use account_db::receive::hold::{
    ReceiveHold, ReceiveHoldClass, ReceiveHoldJournal, ReceiveHoldResult,
};
pub use account_db::receive::migrate::{ReceiveMigrate, ReceiveMigrateResult};
pub use account_db::receive::page::{
    ReceiveCoverStep, ReceiveGapOwned, ReceiveKnownLoss, ReceivePageView, ReceiveReconcileResult,
};
pub use account_db::receive::privacy::ReceiveBind;
pub use account_db::receive::removal::{
    ReceiveFailure, ReceiveFailureKind, ReceiveFailureReason, ReceiveFailureResult,
};
pub use account_db::receive::reset::{
    CURSOR_AHEAD, RETIRED_FENCE_CAP, ReceiveIssued, ReceiveReset, ReceiveResetReason,
    ReceiveResetResult,
};
pub use account_db::receive::settle::{ReceiveSettle, ReceiveSettleKind, ReceiveSettleResult};
pub use account_db::receive::stage::{ReceiveStage, ReceiveStageResult};
pub use account_db::receive::{ReceiveExpectation, ReceiveTransaction, RecoveryInput};
mod encryption;
mod error;
mod logical_rows;
pub use logical_rows::{
    load_account_db_key, load_device_account_db_key, logical_table_rows, read_existing_vault_secret,
};
mod event_store;
mod group_permissions;
mod history_hash;
mod records;
mod row_mappers;
mod schema;
mod schema_contact_requests;
mod schema_device_namespace;
mod schema_generation;
mod schema_group_control_identity;
mod schema_group_sender_identity;
mod schema_identity_keys;
mod schema_large_segments;
mod schema_object_erasure;
mod schema_receipt_identity;
#[cfg(any(test, feature = "test-instrumentation"))]
mod sqlite_work;

pub use account_db::AccountDb;
pub use account_db::checkpoint_writer::ProjectionCheckpointWriter;
pub use account_db::full_transfer::{
    CellRule, CodecRule, EncryptedStageChunk, FamilyRule, FamilySelector, FieldRule,
    FullAppliedDataReceipt, FullBaseSourceEncoding, FullDuplexReceipt, FullForwardReader,
    FullForwardResumePosition, FullGenerationRecoveryDraft, FullGenerationRecoveryWork,
    FullInstalledTailScope, FullLocalUnlockGuard, FullPinnedReceiverBase,
    FullPreparedReceiverDatabase, FullReceiverBaseCopy, FullReceiverDatabaseWork,
    FullReceiverReplayWork, FullRecipientInstallStage, FullRecipientRecoveryIdentity,
    FullReverseSourceDraft, FullReverseSourceWork, FullReverseValidationWork,
    FullScalarInputCounts, FullScalarSourceCounts, FullSelectedReceiverGeneration,
    FullSourceDeltaDraft, FullSourcePreparation, FullSourcePreparationCancel,
    FullSourcePreparationWork, FullSourcePrimaryOwner, FullSourceSuccessorWork, FullSourceTailCut,
    FullSourceTailEncodingWork, FullSourceTailWork, FullStageIoCancel, FullStageKey,
    FullTailAppliedReceipt, FullTailEndpoint, FullTailValidationWork, FullTargetObservation,
    FullTransferSchema, FullTransferStage, FullUnionEncoding, FullUnionEncodingBuilder,
    FullValidatedReverseInput, FullValidatedTailInput, MergeRule, PreparedFullSource,
    StageDirection, VariantRule, WrappedFullStageKey, copy_full_scalar_record, full_census_hash,
    full_transfer_catalog, write_full_scalar_sql_row,
};
pub use account_db::home_migration::{HomeMigrationStateRow, HomeMigrationWrite};
pub use account_db::journal::{
    InboxFailurePolicy, InboxFailureSource, JournalBounds, JournalEvent,
};
pub use account_db::large_segments::{
    SegmentCleanupPage, SegmentDirection, SegmentOrphanSweep, SegmentPageEntry, SegmentReference,
    SegmentStore,
};
pub use account_db::mac_subkeys::full::FullImportedMacDomain;
pub use account_db::mls_kv::{
    MlsKvCommitError, MlsKvParam, MlsKvStats, MlsKvStore, MlsKvTx, MlsKvWrite,
};
pub use account_db::object_retention::{
    ObjectReferenceAdmission, ObjectReferenceOwner, ObjectResourceRetirement, ObjectRetention,
    ObjectRetirementObserver, PreSendObjectHold, PrivacyResourceRegistration,
};
pub use account_db::pairing::admission::PairingAdmissionReader;
pub use account_db::pairing::full_reference::{FULL_STAGE_REFERENCE_KIND, FullStageReference};
pub use account_db::pairing::journal::{AdoptionRow, FloorRow, HeadRow, LiveRow, TerminalRow};
pub use account_db::pairing::own_sync::PairingOwnSyncJob;
pub use account_db::pairing::refresh_owner::{
    AUTHORITY_REFRESH_OWNER, AuthorityRefreshCommit, MAX_AUTHORITY_REFRESH_OWNER_BYTES,
};
pub use account_db::raw_inner::{
    KnownContentEvidence, RawInnerCopy, RawInnerCopyKind, RawInnerCopyWrite, RawInnerQuota,
    RawInnerQuotaScope, RawInnerReparseRow,
};
pub use account_db::runtime::{AccountOutboxEntry, OperationLookup};
pub use account_db::safety_verification::LEGACY_SAFETY_VERIFICATION_MARKER;
pub use account_db::shared_group_denials::{GroupRemovalFloor, PrunedGroupFloor};
pub use account_db::username_candidates::UsernameRecoveryCandidate;
pub use account_db::username_directory::{UsernameFloor, UsernameNamePin, UsernameStorageError};
pub use account_db::{ConversationReadPosition, DirectoryTotals};
pub use account_db::{
    ResidueHit, ResidueScan, ResidueScanStatus, ResidueTable, ResidueTableStatus, residue_needles,
};
pub use account_index::AccountIndex;
pub use clock::{AccountClock, unix_now};
pub use constants::*;
pub use encryption::{
    AccountDbKey, AccountKeyWrappingProvider, EncryptionMode, FileVaultSecretSource,
    LocalVaultKeyWrappingProvider, VaultSecretSource, WRAP_AUTH_FAILED, WrappedAccountDbKey,
    unwrap_with_vault_secret, wrap_with_vault_secret,
};
pub use error::StorageError;
pub use event_store::{EventStore, ProjectionStore};
pub use records::*;

#[cfg(test)]
mod contact_request_tests;
#[cfg(test)]
mod tests;

mod schema_shared_group;

pub use account_db::{NativeGrantAssociation, PendingAttachmentRetirement};
