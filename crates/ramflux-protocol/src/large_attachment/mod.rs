// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Dormant large-attachment wire formats. These codecs confer no authority.
mod audience;
pub use audience::AttachmentAudience;
mod grant;
mod owner_operation;
mod renewal;
pub use renewal::{
    AttachmentOperation, ForwardAttestation, RenewalRequest, RequesterPop, body_digest,
    requester_digest,
};
mod reader;
mod receipt;
pub use reader::ReaderOperation;
mod retirement;
mod token;
pub use grant::{ScopedAttachmentGrant, VerifiedScopedGrant};
pub use owner_operation::{OwnerAttachmentOperation, OwnerBind, OwnerPut, OwnerReserve};
pub use receipt::AttachmentRegistrationReceipt;
pub use retirement::{AttachmentRetirement, VerifiedAttachmentRetirement};
pub use token::{AttachmentToken, VerifiedAttachmentToken};
mod media;
mod native;
pub use media::{
    MediaAudience, MediaKeySlot, MediaManifest, MediaRef, PeerMedia, QualifiedDevice, Thumbnail,
};
pub use native::{ContentManifest, QualifiedOwner, VerifiedContentManifest};

/// Ordinary file plaintext cap. Video output caps are a separate media contract.
pub const MAX_FILE_BYTES: u64 = 2_147_483_648;
mod format;
pub(crate) use format::lp;
pub use format::{FormatError, digest};
mod layout;
pub use layout::{MAX_MANIFEST_BYTES, PLAINTEXT_SEGMENT_BYTES, SEGMENT_BYTES, SegmentLayout};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod grant_tests;

#[cfg(test)]
mod token_tests;
