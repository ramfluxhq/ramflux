// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Personal avatar signing domains. Group icons are a later unit.

/// Signature domain for a personal [`AuthorRecord`](crate::avatar) body.
pub const AUTHOR_DOMAIN: &[u8] = b"ramflux.avatar.author.v1";
/// Plaintext digest domain. The bytes are the sanitised PNG, with no NUL separator.
pub const CONTENT_DOMAIN: &[u8] = b"ramflux.identity.avatar_content.v1";
/// Largest canonical signed author record carried in `AvatarAuthor`.
pub const MAX_SIGNED_RECORD_BYTES: usize = 16 * 1024;
/// One self-sync forward chunk, before base64 framing.
pub const MAX_FORWARD_CHUNK: usize = 4096;

/// Build the exact author-signature input: domain bytes then canonical JSON body.
#[must_use]
pub fn author_signing_message(canonical_body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(AUTHOR_DOMAIN.len().saturating_add(canonical_body.len()));
    message.extend_from_slice(AUTHOR_DOMAIN);
    message.extend_from_slice(canonical_body);
    message
}

/// Build the content digest preimage.
#[must_use]
pub fn content_preimage(png: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(CONTENT_DOMAIN.len().saturating_add(png.len()));
    message.extend_from_slice(CONTENT_DOMAIN);
    message.extend_from_slice(png);
    message
}
