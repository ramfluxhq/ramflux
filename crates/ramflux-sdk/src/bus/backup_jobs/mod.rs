// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Daemon-owned background backup jobs with account-ordered snapshot capture.
pub(in crate::bus) mod account_events;
mod app_lock;
mod attachments;
pub(super) mod failure;
mod format;
pub(crate) mod full_generation;
pub(crate) mod generation_lock;
mod install;
mod native;
mod output_ownership;
mod publication;
mod reclamation;
mod recovery;
mod routing;
mod stream;
pub(super) use service::refused as refusal;
mod io;
mod service;
mod workers;

pub(super) use native::capture_identity;
pub(super) use service::BackupJobs;
pub(super) struct CapturedAccount {
    pub reader: ramflux_storage::AccountDb,
    pub identity: format::Identity,
    pub erasure_generation: i64,
    pub actor: Option<super::actor::AccountActor>,
    pub media: Option<crate::attachment_send::recovery::Capture>,
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod test_install;

pub(super) struct MissingAttachments {
    pub account_id: String,
    pub total: u64,
    pub selectors: Vec<String>,
}

#[cfg(test)]
mod native_tests;

#[cfg(test)]
mod contact_verify_cas_tests;

pub(crate) struct NativeInstallKey {
    pub account_id: String,
    pub key: ramflux_storage::AccountDbKey,
}
pub(crate) struct NativeRestoreSetup {
    pub vault: std::sync::Arc<dyn crate::custody::PrimaryVault>,
    pub passphrase: zeroize::Zeroizing<String>,
}

#[cfg(test)]
mod storage_error_tests;

#[cfg(test)]
mod schema_generation_tests;

#[cfg(test)]
mod selector_publication_tests;
