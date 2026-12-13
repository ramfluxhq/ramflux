// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Stable refusal codes. Callers match the code, not the text.

use crate::SdkError;

pub(crate) const CODE_PATH_REFUSED: &str = "path_refused";
pub(crate) const CODE_ALREADY_EXISTS: &str = "already_exists";
pub(crate) const CODE_FILE_TOO_LARGE: &str = "file_too_large";
pub(crate) const CODE_MANIFEST_TOO_LARGE: &str = "manifest_too_large";
pub(crate) const CODE_STREAM_CLOSED: &str = "stream_closed";
pub(crate) const CODE_STREAM_OFFSET: &str = "stream_offset";
pub(crate) const CODE_DIGEST_MISMATCH: &str = "digest_mismatch";
pub(crate) const CODE_QUOTA_EXCEEDED: &str = "quota_exceeded";
pub(crate) const CODE_DISK_FULL: &str = "disk_full";
pub(crate) const CODE_PEER_UPGRADE: &str = "peer_upgrade_required";
pub(crate) const CODE_RECIPIENT_LIMIT: &str = "recipient_limit";
pub(crate) const CODE_AUTHORITY_UNAVAILABLE: &str = "authority_unavailable";
pub(crate) const REASON_HOME_UNPINNED: &str = "home_unpinned";
pub(crate) const CODE_RECIPIENT_EMPTY: &str = "recipient_empty";
pub(crate) const CODE_NOT_GRANTEE: &str = "not_grantee";
pub(crate) const CODE_LAYOUT_INVALID: &str = "layout_invalid";
pub(crate) const CODE_SEAL_FAILED: &str = "seal_failed";
pub(crate) const CODE_UPLOAD_REJECTED: &str = "upload_rejected";
pub(crate) const CODE_EXPIRED: &str = "expired";
pub(crate) const CODE_STALE_GENERATION: &str = "stale_generation";
pub(crate) const CODE_NOT_OWNER: &str = "not_owner";
pub(crate) const CODE_NOT_READY: &str = "not_ready";
pub(crate) const CODE_CANCELLED: &str = "cancelled";
/// The worker was asked to stop and join. ACKs stay; this is not a failed upload.
pub(crate) const CODE_TRANSFER_STOPPED: &str = "transfer_stopped";
pub(crate) const CODE_DUPLICATE: &str = "duplicate_operation";
pub(crate) const CODE_ATTACHMENT_DELETED: &str = "attachment_deleted";
pub(crate) const CODE_RETIREMENT_PENDING: &str = "retirement_pending";
pub(crate) const CODE_DISABLED: &str = "large_attachments";

/// A stable code plus an optional local explanation. Equality is by code alone.
#[derive(Clone, Debug)]
pub(crate) struct Refusal {
    pub code: &'static str,
    pub why: &'static str,
}

impl PartialEq for Refusal {
    fn eq(&self, other: &Self) -> bool {
        self.code == other.code
    }
}

impl Eq for Refusal {}

impl Refusal {
    #[must_use]
    pub(crate) const fn new(code: &'static str) -> Self {
        Self { code, why: "" }
    }

    /// The same code, with the check that refused named for the operator.
    #[must_use]
    pub(crate) const fn because_of(code: &'static str, why: &'static str) -> Self {
        Self { code, why }
    }
}

/// Maps a relay code to its stable refusal. An unknown code is an upload refusal, never a
/// pass-through of relay text.
#[must_use]
pub(crate) fn refusal_for(code: &str) -> Refusal {
    const KNOWN: [&str; 14] = [
        CODE_QUOTA_EXCEEDED,
        CODE_RETIREMENT_PENDING,
        CODE_EXPIRED,
        CODE_NOT_GRANTEE,
        CODE_AUTHORITY_UNAVAILABLE,
        CODE_LAYOUT_INVALID,
        CODE_UPLOAD_REJECTED,
        CODE_ATTACHMENT_DELETED,
        CODE_STALE_GENERATION,
        CODE_NOT_READY,
        CODE_CANCELLED,
        CODE_MANIFEST_TOO_LARGE,
        CODE_STREAM_OFFSET,
        CODE_SEAL_FAILED,
    ];
    KNOWN
        .iter()
        .find(|known| **known == code)
        .map_or(Refusal::new(CODE_UPLOAD_REJECTED), |known| Refusal::new(known))
}

/// A stable refusal with a local explanation. Callers match the code; the text is for the
/// operator and never carries key material.
#[must_use]
pub(crate) fn because(code: &'static str, why: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: code.to_owned(),
        message: format!("{code}: {why}"),
        body: Box::new(serde_json::json!({ "code": code })),
    }
}

/// Missing home pin within the existing authority-unavailable error family.
#[must_use]
pub(crate) fn home_unpinned(why: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: CODE_AUTHORITY_UNAVAILABLE.to_owned(),
        message: format!("{CODE_AUTHORITY_UNAVAILABLE}: {why}"),
        body: Box::new(serde_json::json!({
            "code": CODE_AUTHORITY_UNAVAILABLE,
            "reason_code": REASON_HOME_UNPINNED,
        })),
    }
}

/// # Errors
/// Returns the stable code carried by an owner result. A missing code is a normal result.
pub(crate) fn owner_result_code(code: Option<&str>) -> Result<(), Refusal> {
    match code {
        None => Ok(()),
        Some(CODE_QUOTA_EXCEEDED) => Err(Refusal::new(CODE_QUOTA_EXCEEDED)),
        Some(CODE_RETIREMENT_PENDING) => Err(Refusal::new(CODE_RETIREMENT_PENDING)),
        Some(CODE_EXPIRED) => Err(Refusal::new(CODE_EXPIRED)),
        Some(_) => Err(Refusal::new(CODE_UPLOAD_REJECTED)),
    }
}

impl From<Refusal> for SdkError {
    fn from(refusal: Refusal) -> Self {
        let message = if refusal.why.is_empty() {
            refusal.code.to_owned()
        } else {
            format!("{}: {}", refusal.code, refusal.why)
        };
        SdkError::LocalBusRefused {
            code: refusal.code.to_owned(),
            message,
            body: Box::new(serde_json::json!({ "code": refusal.code })),
        }
    }
}
