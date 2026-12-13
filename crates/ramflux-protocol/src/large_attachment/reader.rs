// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Canonical capability-bound reader operations shared by the SDK and source.

use super::{AttachmentAudience, FormatError, RequesterPop, digest};

/// One exact reader action. Rights use the existing GET/HEAD/Missing/Renew bits.
pub struct ReaderOperation<'a> {
    pub capability: &'a [u8],
    pub object_id: &'a [u8; 32],
    pub manifest_hash: &'a [u8; 32],
    pub right: u32,
    pub index: u64,
    pub offset: u64,
    pub length: u64,
}

impl ReaderOperation<'_> {
    /// # Errors
    /// Refuses unknown rights, oversized capabilities and invalid segment ranges.
    pub fn hash(&self) -> Result<[u8; 32], FormatError> {
        if self.capability.is_empty()
            || self.capability.len() > 8192
            || !matches!(self.right, 1 | 2 | 4 | 8)
            || self.index > u64::from(u32::MAX)
        {
            return Err(FormatError("reader operation"));
        }
        // Renew carries the exact GET range whose short-lived source token is requested.
        if matches!(self.right, 1 | 8) {
            if self.length == 0
                || self.length > 524_288
                || self.offset.checked_add(self.length).is_none_or(|end| end > 4_194_304)
            {
                return Err(FormatError("reader range"));
            }
        } else if self.offset != 0 || self.length != 0 {
            return Err(FormatError("reader unused range"));
        }
        let mut bytes = self.capability_hash()?.to_vec();
        bytes.extend(self.object_id);
        bytes.extend(self.manifest_hash);
        bytes.extend(self.right.to_be_bytes());
        for value in [self.index, self.offset, self.length] {
            bytes.extend(value.to_be_bytes());
        }
        digest("ramflux.attachment.reader_operation.v1", &bytes)
    }

    /// # Errors
    /// Refuses capabilities exceeding the shared byte bound.
    pub fn capability_hash(&self) -> Result<[u8; 32], FormatError> {
        if self.capability.len() > 8192 {
            return Err(FormatError("reader capability cap"));
        }
        digest("ramflux.attachment.reader_capability.v2", self.capability)
    }

    /// Verify the existing requester `PoP` against this exact operation and registered audience.
    /// Replay consumption and live lease admission are the source ledger's responsibility.
    /// # Errors
    /// Refuses a changed capability/range/audience, stale proof, or bad signature.
    pub fn verify(
        &self,
        audience: &AttachmentAudience,
        proof: &RequesterPop,
        signature: &[u8; 64],
        now: u64,
        expires_at: u64,
    ) -> Result<(), FormatError> {
        if proof.operation_hash != self.hash()?
            || proof.requester_digest != audience.requester_digest()?
            || proof.forward_digest != self.capability_hash()?
            || proof.issued_at > now.saturating_add(5)
            || proof.expires_at <= now
            || proof.expires_at > expires_at
        {
            return Err(FormatError("reader proof binding"));
        }
        proof.verify(audience.signing_public_key(), signature)
    }
}
