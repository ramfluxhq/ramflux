// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Size normalized group metadata before reserving or sealing any payload object.

use super::codes::{CODE_LAYOUT_INVALID, CODE_MANIFEST_TOO_LARGE, Refusal};
use super::meta::{MAX_ATTACHMENTS, Row};
use ramflux_protocol::large_attachment::{QualifiedOwner, SegmentLayout};

pub(super) const BUNDLE_MAX: usize = 1 << 20;
pub(super) const LOCATOR_MAX: usize = 32 << 10;
// RFC2 framing, RFG2 opaque fields and signed receipt; owner/source bytes follow separately.
const OPAQUE_CAPABILITY_FIXED_BYTES: usize = 425;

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
    let capability = OPAQUE_CAPABILITY_FIXED_BYTES + owner_len + source.len();
    let caption_size =
        serde_json::to_vec(caption).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?.len();
    let mut size = 1024_usize.saturating_add(caption_size);
    for row in rows {
        super::thumbnail::validate(row.thumbnail.as_ref())?;
        row.metadata.validate()?;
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
        size = size
            .saturating_add(512)
            .saturating_add(6 * (row.file_name.len() + row.mime.len() + source.len()))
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
