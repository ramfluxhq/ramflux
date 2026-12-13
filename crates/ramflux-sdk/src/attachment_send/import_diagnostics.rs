// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One safe diagnostic for a terminal import refusal, including its worker and later polls.

use super::{
    Arc, CODE_ATTACHMENT_DELETED, CODE_EXPIRED, CODE_NOT_GRANTEE, CODE_NOT_OWNER, CODE_NOT_READY,
    Job, LocalBusFrame, Ordering, SdkError, failed_code, lookup, request_account_id,
};

pub(super) fn job(request: &LocalBusFrame) -> Option<Arc<Job>> {
    let account = request_account_id(request).ok()?;
    let id = request.body.get("import_id")?.as_str()?;
    lookup(id, account).ok()
}

pub(super) fn observe<T>(
    request: &LocalBusFrame,
    job: Option<&Job>,
    result: Result<T, SdkError>,
) -> Result<T, SdkError> {
    result.inspect_err(|error| refused(request, job, error))
}

pub(super) fn worker_refused(import_id: &str, job: &Job, error: &SdkError) {
    if !job.refusal_reported.swap(true, Ordering::AcqRel) {
        emit(import_id, "worker", error);
    }
}

fn refused(request: &LocalBusFrame, job: Option<&Job>, error: &SdkError) {
    let code = error_code(error);
    // Polling a pending job is normal readiness, not a terminal failure.
    if code == CODE_NOT_READY {
        return;
    }
    if let Some(job) = job {
        let stored_failure = matches!(error, SdkError::LocalBusRefused { code, .. }
            if failed_code(job).is_some_and(|failure| failure == code));
        let terminal = stored_failure
            || job.cancelled.load(Ordering::Acquire)
            || matches!(
                code,
                CODE_ATTACHMENT_DELETED | CODE_EXPIRED | "retirement_pending" | "ObjectErased"
            );
        if terminal && job.refusal_reported.swap(true, Ordering::AcqRel) {
            return;
        }
    }
    let path = if request.method == "attachment.import.begin" {
        "admission"
    } else if code == CODE_NOT_OWNER {
        "owner_mismatch"
    } else if job.is_none() && code == CODE_NOT_GRANTEE {
        "missing_handle"
    } else if job.is_none() && code == CODE_ATTACHMENT_DELETED {
        "durable_fence"
    } else if job.is_some_and(|job| failed_code(job).is_some()) {
        "stored_worker_failure"
    } else {
        "handle_gate"
    };
    let import_id = request.body.get("import_id").and_then(serde_json::Value::as_str).unwrap_or("");
    emit(import_id, path, error);
}

fn error_code(error: &SdkError) -> &'static str {
    match error {
        SdkError::LocalBusRefused { code, .. } => crate::attachment_send::refusal_for(code).code,
        _ => crate::bus::io::local_bus_error_code(error),
    }
}

/// Only durable import identifiers and fixed categories; no error text, grant or key material.
pub(super) fn emit(import_id: &str, refusal_path: &'static str, error: &SdkError) {
    tracing::warn!(
        import_id,
        refusal_path,
        error_code = error_code(error),
        "attachment import refused"
    );
}
