// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! A commit whose MLS message exceeds one inline frame travels as a host blob: the envelope
//! carries `blob_ref` and an empty payload, the message waits in the account store and is
//! uploaded (once per digest) before the envelope is submitted or resubmitted. Used by every
//! commit sender: Add/replace, admin removal, Ban and owner transfer.

use ramflux_crypto::large_group::EnvHeader;

use super::{Parts, commit, host, store::Store};
use crate::SdkError;

const PENDING_BLOB: &str = "rf/lg/commit-upload";
const UPLOADED: &str = "rf/lg/commit-uploaded";

fn reject(detail: &str) -> SdkError {
    host::fail("policy_rejected", detail)
}

/// The envelope payload of `message`: the message itself, or (above the inline frame) nothing,
/// with `header.blob_ref` set and the message kept for [`ensure_upload`]. Call before the
/// envelope is authorised, so the authorisation binds the final header and payload.
pub(super) fn spill(
    store: &Store,
    header: &mut EnvHeader,
    message: &[u8],
) -> Result<Vec<u8>, SdkError> {
    if message.len() > ramflux_mls::MAX_MLS_MESSAGE_BYTES {
        return Err(host::fail("too_large", "commit byte bound"));
    }
    if message.len() <= host::CHUNK_BYTES {
        return Ok(message.to_vec());
    }
    header.blob_ref = Some(*blake3::hash(message).as_bytes());
    store.write_bytes(PENDING_BLOB, &header.group_id, message.to_vec())?;
    Ok(Vec::new())
}

/// Upload the pending commit blob named by `header.blob_ref`, unless it was uploaded already.
pub(super) async fn ensure_upload(
    parts: &Parts<'_>,
    group: &super::store::GroupRow,
    header: &EnvHeader,
    now_ms: u64,
) -> Result<(), SdkError> {
    let Some(expected) = header.blob_ref else {
        return Ok(());
    };
    let bytes = parts
        .store
        .read_bytes(PENDING_BLOB, &group.group_id, ramflux_mls::MAX_MLS_MESSAGE_BYTES)?
        .ok_or_else(|| reject("pending commit upload is missing"))?;
    if blake3::hash(&bytes).as_bytes() != &expected {
        return Err(reject("pending commit upload digest"));
    }
    if parts.store.read::<[u8; 32]>(UPLOADED, &group.group_id)? == Some(expected) {
        return Ok(());
    }
    let actual = commit::put_welcome(parts, group, &bytes, now_ms).await?;
    if actual != expected {
        return Err(reject("commit upload receipt digest"));
    }
    tracing::debug!(
        bytes = bytes.len(),
        group_id = %host::b64(&group.group_id),
        "commit spilled to a host blob"
    );
    parts.store.write(UPLOADED, &group.group_id, &expected)
}

/// Forget the pending commit blob.
pub(super) fn clear(store: &Store, gid: &[u8; 32]) -> Result<(), SdkError> {
    store.remove(PENDING_BLOB, gid)?;
    store.remove(UPLOADED, gid)
}
