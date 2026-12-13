// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One secret-free failure projection for foreground refusals and background job rows.
use crate::{
    SdkError,
    backup::{BackupFailure, BackupFailureCode, BackupVaultReason},
    custody::CustodyVaultReason,
};

pub(crate) fn project(error: &SdkError) -> BackupFailure {
    use BackupFailureCode as C;
    match error {
        SdkError::LifecycleShared(error) => project(error),
        SdkError::ObjectErased => BackupFailure::new(C::ObjectErased),
        SdkError::Storage(error) => super::workers::restore_storage_error(error),
        SdkError::RestoreSetupRequired | SdkError::CustodySetupInvalid => {
            BackupFailure::new(C::RestoreSetupRequired)
        }
        SdkError::AccountDbNotUnlocked | SdkError::AccountNotOpen(_) => {
            BackupFailure::new(C::AccountLocked)
        }
        SdkError::CustodyVault(reason) => vault(*reason),
        SdkError::CustodyVaultUnavailable => vault(CustodyVaultReason::PrimaryUnavailable),
        SdkError::CapabilityDenied(_)
        | SdkError::LocalBusPermissionDenied
        | SdkError::CustodyConfirmRejected(_)
        | SdkError::CustodyConfirmationFailed => BackupFailure::new(C::AuthorizationRejected),
        SdkError::PassphrasePolicy(_) => BackupFailure::new(C::WrongPassphrase),
        SdkError::NetworkingPending | SdkError::NetworkingPendingContext { .. } => {
            BackupFailure::new(C::NetworkingPending)
        }
        SdkError::DataRootInUse | SdkError::AccountCommandBackpressure => {
            BackupFailure::account_busy()
        }
        SdkError::Io(error) => io(error, C::Unreadable),
        SdkError::LocalBusRefused { body, .. } => {
            // These are typed local refusal fields, never an underlying error's prose.
            if let Some(value) = body.get("failure")
                && let Ok(failure) = serde_json::from_value::<BackupFailure>(value.clone())
            {
                return failure;
            }
            let code = body.get("reason_code").and_then(serde_json::Value::as_str);
            let mut failure = BackupFailure::new(match code {
                Some("app_locked") => C::AppLocked,
                Some("account_locked") => C::AccountLocked,
                Some("busy" | "account_busy" | "restore_install_in_progress") => C::AccountBusy,
                Some("unknown_job") => C::UnknownJob,
                Some("invalid_job_phase") => C::InvalidJobPhase,
                Some(
                    "invalid_attachment_policy" | "invalid_subscription" | "daemon_scope_jobs_only",
                ) => C::InvalidRequest,
                Some("object_erased") => C::ObjectErased,
                Some("object_identity_conflict") => C::ObjectIdentityConflict,
                Some("object_ownership_unverified") => C::ObjectOwnershipUnverified,
                Some("restore_setup_required") => C::RestoreSetupRequired,
                Some("authorization_rejected") => C::AuthorizationRejected,
                Some("wrong_passphrase") => C::WrongPassphrase,
                Some("networking_pending") => C::NetworkingPending,
                Some("tampered") => C::Tampered,
                Some("truncated") => C::Truncated,
                Some("unsupported_version") => C::UnsupportedVersion,
                Some("schema_reset_required") => C::SchemaResetRequired,
                Some("insufficient_space") => C::InsufficientSpace,
                Some("unreadable") => C::Unreadable,
                Some("not_writable") => C::NotWritable,
                Some("staging_expired") => C::StagingExpired,
                Some("attachment_mismatch") => C::AttachmentMismatch,
                Some("attachments_unavailable") => C::AttachmentsUnavailable,
                Some("identity_rollback") => C::IdentityRollback,
                Some("root_conflict") => C::RootConflict,
                _ => C::Interrupted,
            });
            failure.retryable = failure.code == C::AccountBusy;
            failure
        }
        _ => BackupFailure::new(C::Interrupted),
    }
}

pub(super) fn io(error: &std::io::Error, default: BackupFailureCode) -> BackupFailure {
    use std::io::ErrorKind;
    BackupFailure::new(match error.kind() {
        ErrorKind::StorageFull => BackupFailureCode::InsufficientSpace,
        ErrorKind::UnexpectedEof => BackupFailureCode::Truncated,
        ErrorKind::ConnectionAborted | ErrorKind::Interrupted => BackupFailureCode::Interrupted,
        _ => default,
    })
}

fn vault(reason: CustodyVaultReason) -> BackupFailure {
    use BackupVaultReason as V;
    use CustodyVaultReason as R;
    let mut failure = BackupFailure::new(BackupFailureCode::CustodyUnavailable);
    failure.vault_reason = Some(match reason {
        R::Missing => V::Missing,
        R::Corrupt | R::InitPending | R::ImportPending => V::Corrupt,
        R::Permission => V::Permission,
        R::Locked => V::Locked,
        R::Busy => V::Busy,
        R::PrimaryUnavailable | R::ModeMismatch | R::KeyUnavailable | R::Unavailable => {
            V::PrimaryUnavailable
        }
    });
    failure.retryable = reason.retryable();
    failure
}
