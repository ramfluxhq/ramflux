// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! One safe diagnostic for a terminal import refusal, including its worker and later polls.

use super::{
    Arc, CODE_ATTACHMENT_DELETED, CODE_EXPIRED, CODE_NOT_READY, Job, LocalBusFrame, Ordering,
    SdkError, failed_code, lookup, request_account_id,
};

pub(super) fn job(request: &LocalBusFrame) -> Option<Arc<Job>> {
    let account = request_account_id(request).ok()?;
    let id = request.body.get("import_id")?.as_str()?;
    lookup(id, account).ok()
}

pub(super) fn observe<T>(job: Option<&Job>, result: Result<T, SdkError>) -> Result<T, SdkError> {
    result.inspect_err(|error| refused(job, error))
}

pub(super) fn worker_refused(job: &Job, error: &SdkError) {
    if !job.refusal_reported.swap(true, Ordering::AcqRel) {
        crate::client::attachment_diagnostics::failed("", "attachment_import", error);
    }
}

pub(super) fn refused(job: Option<&Job>, error: &SdkError) {
    let code = match error {
        SdkError::LocalBusRefused { code, .. } => crate::attachment_send::refusal_for(code).code,
        _ => crate::bus::io::local_bus_error_code(error),
    };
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
    // No exception text, private selector, grant or key is passed to the diagnostic helper.
    crate::client::attachment_diagnostics::failed("", "attachment_import", error);
}
