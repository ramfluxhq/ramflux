// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Read an accepted account-owned group PNG prepare without publishing an attachment.

use super::{
    bus::open_store,
    meta::{Phase, Recipient, SnapshotKind},
};
use crate::{RamfluxClient, SdkError};

pub(crate) fn avatar_prepare(
    client: &RamfluxClient,
    id: &str,
    group: &[u8; 32],
    now_ms: u64,
) -> Result<Vec<u8>, SdkError> {
    let account = &client.account_db()?.local_account_id;
    let store = open_store(client, account)?;
    let row = store.load(id)?;
    if row.account != *account
        || row.snapshot_kind != SnapshotKind::File
        || row.phase != Phase::Accepted
        || !matches!(&row.recipient, Recipient::Group {group_id} if crate::mls::group::parse_id(group_id).is_ok_and(|id| id == *group))
        || row.expires_at <= now_ms / 1000
    {
        return Err(super::codes::Refusal::new(super::codes::CODE_NOT_OWNER).into());
    }
    let length = row
        .plaintext_length
        .filter(|n| *n <= 40960)
        .ok_or_else(crate::mls::group::avatar_size_error)?;
    let size = usize::try_from(length).map_err(|_| crate::mls::group::avatar_size_error())?;
    let bytes = store.read_plain_range(&row, 0, size)?;
    if row.plaintext_digest != Some(*blake3::hash(&bytes).as_bytes()) {
        return Err(super::codes::Refusal::new(super::codes::CODE_DIGEST_MISMATCH).into());
    }
    store.check_live_generation(&row)?;
    Ok(bytes)
}
