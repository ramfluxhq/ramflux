// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Size normalized group metadata before reserving or sealing any payload object.

use super::codes::{CODE_LAYOUT_INVALID, CODE_MANIFEST_TOO_LARGE, Refusal};
use super::meta::{MAX_ATTACHMENTS, Row};
use ramflux_protocol::large_attachment::{
    AttachmentAudience, AttachmentRegistrationReceipt, QualifiedOwner, ScopedAttachmentGrant,
    SegmentLayout,
};

pub(super) const BUNDLE_MAX: usize = 1 << 20;
pub(super) const LOCATOR_MAX: usize = 32 << 10;
// RFC2 magic, five u32 length prefixes and two fixed-size Ed25519 signatures.
const CAPABILITY_FRAMING_BYTES: usize = 4 + 5 * 4 + 2 * 64;

pub(super) fn measure(
    rows: &[Row],
    owner: &QualifiedOwner,
    source: &str,
    caption: &str,
) -> Result<(), Refusal> {
    if rows.is_empty()
        || rows.len() > MAX_ATTACHMENTS
        || source.is_empty()
        || source.len() > 256
        || caption.len() > ramflux_protocol::message::validation::MAX_TEXT_BYTES
    {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    let owner_len = super::preflight::qualified_len(
        &owner.account_anchor,
        &owner.device_id,
        &owner.home_node_id,
    )?;
    let capability = capability_len(owner, source)?;
    let caption_size =
        serde_json::to_vec(caption).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?.len();
    let mut size = 1024_usize.saturating_add(caption_size);
    for row in rows {
        super::thumbnail::validate(row.thumbnail.as_ref())?;
        row.metadata.validate_for(&row.mime, row.thumbnail.is_some())?;
        let length = row.plaintext_length.ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
        let (segments, _) =
            SegmentLayout { plaintext_length: length, network_chunk_bytes: 524_288 }
                .dimensions()
                .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let native = 140
            + owner_len
            + usize::try_from(segments)
                .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?
                .saturating_mul(32);
        let hints = serde_json::to_vec(&(&row.metadata, &row.thumbnail))
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?
            .len();
        let names = serde_json::to_vec(&(&row.file_name, &row.mime, source))
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?
            .len();
        size = size
            .saturating_add(512)
            .saturating_add(names)
            .saturating_add(hints)
            .saturating_add(encoded(native))
            .saturating_add(encoded(capability));
    }
    let locator = 4096 + encoded(172 + owner_len) + encoded(capability);
    if size > BUNDLE_MAX || locator > LOCATOR_MAX {
        return Err(Refusal::new(CODE_MANIFEST_TOO_LARGE));
    }
    Ok(())
}

fn encoded(bytes: usize) -> usize {
    bytes.saturating_mul(4).saturating_add(2) / 3
}

/// Measure canonical bodies with the native encoders. No measurement bytes are signed or sent.
fn capability_len(owner: &QualifiedOwner, source: &str) -> Result<usize, Refusal> {
    let grant = ScopedAttachmentGrant {
        grant_id: [1; 32],
        reference_id: [1; 32],
        object_id: [1; 32],
        manifest_hash: [1; 32],
        owner: owner.clone(),
        audience: AttachmentAudience::OpaqueKey(owner.signing_public_key),
        epoch: 1,
        rights: 15,
        issued_at: 1,
        expires_at: 2,
    };
    let receipt = AttachmentRegistrationReceipt {
        grant_hash: [1; 32],
        grant_epoch: 1,
        source_authority: source.to_owned(),
        authority_generation: 1,
        expires_at: 2,
    };
    Ok(CAPABILITY_FRAMING_BYTES
        + grant.canonical_bytes().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?.len()
        + receipt.canonical_bytes().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?.len())
}
