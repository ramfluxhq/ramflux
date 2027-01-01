// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Owner and reader wire seam. Production code does not name the relay ledger.

use super::codes::{CODE_LAYOUT_INVALID, CODE_MANIFEST_TOO_LARGE, CODE_STREAM_OFFSET, Refusal};

/// One authenticated owner transcript plus its body and requester proof.
pub(crate) struct OwnerCall<'a> {
    pub operation: &'a [u8],
    pub body: &'a [u8],
    pub proof: &'a [u8],
    pub signature: &'a [u8; 64],
}

/// Signed manifest and owner-signed grant for one committed upload.
pub(crate) struct RegisterCall<'a> {
    pub upload_id: &'a [u8; 32],
    pub manifest: &'a [u8],
    pub grant: &'a [u8],
}

/// One signed `AttachmentRetirement`: canonical bytes plus the 64-byte owner signature.
#[cfg_attr(not(test), allow(dead_code, reason = "read by the production gateway plane"))]
pub(crate) struct RetireCall<'a> {
    pub retirement: &'a [u8],
    pub signature: &'a [u8; 64],
}

/// One ciphertext range. The caller already checked that it is the grantee.
pub(crate) struct ReadCall<'a> {
    pub operation: ramflux_protocol::attachment_wire::AttachmentReadOperation,
    pub reader: Option<OpaqueReader<'a>>,
    pub capability: &'a [u8],
    pub object_id: &'a [u8; 32],
    pub manifest_hash: &'a [u8; 32],
    pub index: u64,
    pub offset: u64,
    pub length: u64,
}

/// An MLS-protected per-post reader key and its verified source receipt ceiling.
pub(crate) struct OpaqueReader<'a> {
    pub key: &'a ed25519_dalek::SigningKey,
    pub expires_at: u64,
}

/// # Errors
/// Returns `layout_invalid` when the transcript or proof is empty, and `manifest_too_large` past 1 MiB.
pub(crate) fn owner_ready(call: &OwnerCall<'_>) -> Result<(), Refusal> {
    if call.operation.is_empty()
        || call.proof.is_empty()
        || call.signature.iter().all(|byte| *byte == 0)
    {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    if call.body.len() > 1_048_576 {
        return Err(Refusal::new(CODE_MANIFEST_TOO_LARGE));
    }
    Ok(())
}

/// # Errors
/// Returns `layout_invalid` when the upload, manifest, or grant is empty.
pub(crate) fn register_ready(call: &RegisterCall<'_>) -> Result<(), Refusal> {
    if call.upload_id.iter().all(|byte| *byte == 0)
        || call.manifest.is_empty()
        || call.grant.is_empty()
    {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    Ok(())
}

/// # Errors
/// Returns `layout_invalid` or `stream_offset` when the range is not one segment.
pub(crate) fn read_bounded(call: &ReadCall<'_>) -> Result<(), Refusal> {
    if call.capability.is_empty()
        || call.object_id.iter().all(|byte| *byte == 0)
        || call.manifest_hash.iter().all(|byte| *byte == 0)
        || call.index > u64::from(u32::MAX)
    {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    if matches!(
        call.operation,
        ramflux_protocol::attachment_wire::AttachmentReadOperation::Get
            | ramflux_protocol::attachment_wire::AttachmentReadOperation::Renew
    ) {
        if call.length == 0
            || call.length > 524_288
            || call.offset.checked_add(call.length).is_none_or(|end| {
                end > u64::from(ramflux_protocol::large_attachment::SEGMENT_BYTES)
            })
        {
            return Err(Refusal::new(CODE_STREAM_OFFSET));
        }
    } else if call.offset != 0 || call.length != 0 {
        return Err(Refusal::new(CODE_STREAM_OFFSET));
    }
    Ok(())
}

/// Immutable identity of one segment whose durable relay checkpoint is requested.
pub(crate) struct UploadQuery {
    pub upload_id: [u8; 32],
    pub object_id: [u8; 32],
    pub manifest_hash: [u8; 32],
    pub payload_generation: u64,
    pub index: u32,
}

/// Speaks Reserve, registration, and ranged read. A missing plane is `authority_unavailable`.
pub(crate) trait Plane: Send + Sync {
    /// # Errors
    /// Returns a stable refusal when the listener rejects the operation.
    fn upload_status(
        &self,
        query: &UploadQuery,
    ) -> Result<ramflux_protocol::attachment_wire::AttachmentUploadStatus, Refusal>;

    /// # Errors
    /// Returns a stable refusal when the listener rejects the operation.
    fn owner(&self, call: &OwnerCall<'_>) -> Result<Vec<u8>, Refusal>;

    /// # Errors
    /// Returns a stable refusal when registration is refused. The bytes are the tag-5 capability.
    fn register(&self, call: &RegisterCall<'_>) -> Result<Vec<u8>, Refusal>;

    /// # Errors
    /// Returns `not_grantee` before any read when the session is not the grantee.
    fn read(&self, call: &ReadCall<'_>) -> Result<Vec<u8>, Refusal>;

    /// Zero-byte `AttachmentReadOperation::Head` revocation probe against the source relay
    /// under a bounded short deadline so blackholed WAN links never stall cached playback.
    ///
    /// # Errors
    /// Returns `attachment_deleted` when the grant/object was retired on the relay, or
    /// `authority_unavailable` when offline or timed out.
    fn probe_head(&self, call: &ReadCall<'_>) -> Result<Vec<u8>, Refusal> {
        self.read(call)
    }

    /// # Errors
    /// Returns a stable refusal. The bytes are the JSON `AttachmentAuthorityReply`.
    fn authority(&self) -> Result<Vec<u8>, Refusal> {
        Err(Refusal::new(super::codes::CODE_AUTHORITY_UNAVAILABLE))
    }

    /// Resolve the independently authenticated source of a registered opaque grant.
    fn reader_authority(&self, _capability: &[u8]) -> Result<Vec<u8>, Refusal> {
        Err(Refusal::new(super::codes::CODE_AUTHORITY_UNAVAILABLE))
    }

    /// Delivers one signed retirement. The reply body is JSON
    /// `{"state":"retired"|"pending","object_erased":bool}`.
    /// # Errors
    /// Returns a stable refusal when the source is unreachable or refuses the request.
    fn retire(&self, call: &RetireCall<'_>) -> Result<Vec<u8>, Refusal>;
}
