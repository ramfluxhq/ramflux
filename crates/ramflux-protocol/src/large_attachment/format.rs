// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Shared bounded framing, errors and domain-separated digests.

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid large attachment: {0}")]
pub struct FormatError(pub &'static str);

pub(crate) fn lp(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), FormatError> {
    let len = u32::try_from(bytes.len()).map_err(|_| FormatError("LP length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Domain-separated digest D, with checked u32 length framing.
/// # Errors
/// Rejects inputs exceeding LP framing.
pub fn digest(domain: &str, bytes: &[u8]) -> Result<[u8; 32], FormatError> {
    let mut h = blake3::Hasher::new();
    for b in [domain.as_bytes(), bytes] {
        h.update(
            &u32::try_from(b.len()).map_err(|_| FormatError("digest LP length"))?.to_be_bytes(),
        );
        h.update(b);
    }
    Ok(*h.finalize().as_bytes())
}
