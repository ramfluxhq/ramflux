// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-scoped file prepare, one authored Inner, and import.
//! `large_attachments` stays off until an account record enables it.
//! The button uses the same prepare and import methods. It does not read the daemon
//! data directory, and it does not display the file key, the entries, or the capabilities.
//! It stays usable when this account's own layer declaration is absent or expired.

mod budget;
pub(crate) mod bus;
mod group_avatar;
pub(crate) use group_avatar::avatar_prepare;
mod chunks;
mod codes;
mod digest;
mod erase;
mod grant_register;
mod grant_wrap;
pub(crate) mod group_bundle;
pub(crate) mod group_cleanup;
mod group_fence;
pub(crate) mod group_import;
pub(crate) mod group_journal;
mod group_preflight;
pub(crate) mod group_publish;
mod handles;
pub(crate) mod hooks;
mod import_cache;
mod import_export;
mod import_job;
pub(crate) mod import_journal;
pub(crate) mod limits;
#[cfg(test)]
pub(crate) mod listener;
mod meta;
mod metadata;
pub(crate) mod notepad_copy;
pub(crate) mod offline_cache;
#[cfg(test)]
mod offline_cache_tests;
mod owner_wire;
mod path_admit;
mod plane;
mod preflight;
mod publish;
#[cfg(test)]
mod r2_import_tests;
#[cfg(test)]
mod r2_store_tests;
pub(crate) mod recovery;
pub(crate) mod retire;
#[cfg(test)]
mod retire_tests;
mod scheduler;
mod seal;
mod seal_job;
#[cfg(test)]
mod section10;
pub(crate) mod send_journal;
pub(crate) mod send_reconcile;
mod store;
mod targets;
mod thumbnail;
pub(crate) mod transfer;
pub(crate) mod upload;
pub(crate) mod voice_read;

pub(crate) use bus::{
    AuthorityPin, authority, dispatch, open_store, phase_name, plane_for, transfer_body,
    transfer_list, unix_now,
};
pub(crate) use codes::{
    CODE_ATTACHMENT_DELETED, CODE_AUTHORITY_UNAVAILABLE, CODE_CANCELLED, CODE_DUPLICATE,
    CODE_LAYOUT_INVALID, CODE_MANIFEST_TOO_LARGE, CODE_SEAL_FAILED, CODE_STREAM_CLOSED, Refusal,
    because, home_unpinned, refusal_for,
};
pub use digest::PlaintextDigester;
pub(crate) use grant_wrap::{load as grants_of, stored_media};
pub(crate) use handles::fence_group;

pub(crate) fn stop_group_uploads(
    account: Option<&crate::bus::state::LocalBusAccountState>,
    id: &str,
    only: Option<&str>,
) -> Result<(), crate::SdkError> {
    if let (Some(account), Some(prepare)) = (account, only) {
        let store = open_store(&account.client, id)?;
        if let Recipient::Group { group_id } = store.load(prepare)?.recipient {
            group_fence::cancel(id, &crate::mls::group::parse_id(&group_id)?, prepare)?;
        }
    } else {
        group_fence::fence_account(id)?;
    }
    Ok(())
}
pub(crate) use handles::{read_import, remember_sent};

pub(crate) fn fence_group_post(group: &[u8; 32], post: &[u8; 16]) {
    handles::fence_message(&group_import::message_id(group, post));
}
pub(crate) use handles::live_import_ids;
pub(crate) use hooks::Binding;
#[cfg(test)]
pub(crate) use meta::Intent;
#[cfg(test)]
pub(crate) use meta::SnapshotKind;
pub(crate) use meta::{MAX_ATTACHMENTS, Phase, Recipient, Row};
pub(crate) use plane::{OwnerCall, Plane, ReadCall, RegisterCall, RetireCall, UploadQuery};
pub(crate) use publish::{PublishInput, upload_all, wrap_all};
pub(crate) use retire::{fence_deleted, request_delete};
pub(crate) use store::Store;
pub(crate) use targets::{MediaDevice, MediaScope, choose_targets};

/// Account config directory record. Absent means the feature is off.
pub(crate) const CONFIG_DIRECTORY: &str = "config";
pub(crate) const CONFIG_ID: &str = "large_attachments";

#[must_use]
pub(crate) fn enabled_value(value: Option<&serde_json::Value>) -> bool {
    value.and_then(|row| row.get("enabled")).and_then(serde_json::Value::as_bool).unwrap_or(false)
}

#[cfg(test)]
pub(crate) mod contract_fixture;
