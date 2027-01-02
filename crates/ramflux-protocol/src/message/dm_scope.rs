// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Audited ordinary-DM identity and namespace reservation. Roots are verified by the caller.
use super::identity::lp;

pub const DOMAIN: &str = "ramflux.message.dm_conversation.v1";
pub const PREFIX: &str = "dm:";
pub const NOTEPAD_DOMAIN: &str = "ramflux.message.notepad_conversation.v1";
pub const NOTEPAD_PREFIX: &str = "notepad:";

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DmScopeError {
    #[error("invalid canonical root anchor")]
    Anchor,
    #[error("ordinary DM requires two distinct roots")]
    EqualRoots,
    #[error("reserved DM conversation belongs to another root pair")]
    WrongPair,
}

fn anchor(value: &str) -> Result<(), DmScopeError> {
    if value.len() != 43 || !value.is_ascii() {
        return Err(DmScopeError::Anchor);
    }
    let bytes = crate::decode_base64url(value).map_err(|_| DmScopeError::Anchor)?;
    if bytes.len() != 32 || crate::encode_base64url(bytes) != value {
        return Err(DmScopeError::Anchor);
    }
    Ok(())
}

/// The fixed 132-byte transcript, sorted by encoded ASCII anchors, without normalization.
/// # Errors
/// Refuses malformed or equal anchors.
pub fn transcript(first: &str, second: &str) -> Result<Vec<u8>, DmScopeError> {
    anchor(first)?;
    anchor(second)?;
    if first == second {
        return Err(DmScopeError::EqualRoots);
    }
    let (a, b) =
        if first.as_bytes() < second.as_bytes() { (first, second) } else { (second, first) };
    let mut bytes = Vec::with_capacity(132);
    for value in [DOMAIN.as_bytes(), a.as_bytes(), b.as_bytes()] {
        lp(&mut bytes, value).map_err(|_| DmScopeError::Anchor)?;
    }
    Ok(bytes)
}

/// Shared sender/receiver conversation derivation. This public id grants no authority.
/// # Errors
/// Refuses malformed or equal anchors.
pub fn derive(first: &str, second: &str) -> Result<String, DmScopeError> {
    Ok(format!(
        "{PREFIX}{}",
        crate::encode_base64url(blake3::hash(&transcript(first, second)?).as_bytes())
    ))
}

/// Kind byte of a one-to-one DM group in [`mls_group_id`].
pub const MLS_KIND_DM: u8 = 1;
/// Kind byte of an own-device (self) group in [`mls_group_id`].
pub const MLS_KIND_SELF: u8 = 2;

/// The id of a DM or self MLS group: `BLAKE3(MLS_GROUP_ID_V1 || u8 kind || scope_id || nonce)`.
///
/// The creator draws the 16 byte nonce; the orderer recomputes the id from the request and
/// refuses a mismatch, so one id belongs to exactly one kind, scope and nonce.
#[must_use]
pub fn mls_group_id(kind: u8, scope_id: &[u8], nonce: &[u8; 16]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(crate::domain::MLS_GROUP_ID_V1.as_bytes());
    hasher.update(&[kind]);
    hasher.update(scope_id);
    hasher.update(nonce);
    *hasher.finalize().as_bytes()
}

/// Check every reserved direct id, including an existing one; callers also check bound roots/kind.
/// # Errors
/// Refuses another pair's reserved id or malformed verified anchors.
pub fn validate_direct(conversation: &str, local: &str, peer: &str) -> Result<(), DmScopeError> {
    if conversation.starts_with(PREFIX) && conversation != derive(local, peer)? {
        return Err(DmScopeError::WrongPair);
    }
    Ok(())
}

/// Deterministic length-prefixed transcript for an account's built-in personal Notepad.
/// # Errors
/// Refuses malformed canonical root anchors.
pub fn notepad_transcript(own_anchor: &str) -> Result<Vec<u8>, DmScopeError> {
    anchor(own_anchor)?;
    let mut bytes = Vec::with_capacity(96);
    for value in [NOTEPAD_DOMAIN.as_bytes(), own_anchor.as_bytes()] {
        lp(&mut bytes, value).map_err(|_| DmScopeError::Anchor)?;
    }
    Ok(bytes)
}

/// Derive the canonical personal Notepad conversation id for `own_anchor`.
/// # Errors
/// Refuses malformed canonical root anchors.
pub fn derive_notepad(own_anchor: &str) -> Result<String, DmScopeError> {
    Ok(format!(
        "{NOTEPAD_PREFIX}{}",
        crate::encode_base64url(blake3::hash(&notepad_transcript(own_anchor)?).as_bytes())
    ))
}

/// True when `conversation` uses the reserved `notepad:` namespace prefix.
#[must_use]
pub fn is_notepad_id(conversation: &str) -> bool {
    conversation.starts_with(NOTEPAD_PREFIX)
}

/// True when `conversation` is the exact canonical Notepad conversation id of `own_anchor`.
#[must_use]
pub fn is_own_notepad(conversation: &str, own_anchor: &str) -> bool {
    is_notepad_id(conversation) && derive_notepad(own_anchor).is_ok_and(|id| id == conversation)
}

/// Validates any `notepad:`-prefixed conversation id against `own_anchor`.
/// Returns `Ok(true)` for the caller's canonical Notepad id, `Ok(false)` for non-`notepad:` ids,
/// and `Err(DmScopeError::WrongPair)` if a `notepad:` id belongs to another root or is forged.
/// # Errors
/// Refuses malformed anchors or forged/foreign `notepad:` ids.
pub fn validate_notepad(conversation: &str, own_anchor: &str) -> Result<bool, DmScopeError> {
    if !is_notepad_id(conversation) {
        return Ok(false);
    }
    if conversation != derive_notepad(own_anchor)? {
        return Err(DmScopeError::WrongPair);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NA";
    const B: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const ID: &str = "dm:kMnoa9jDpfKsJjopJ4NV7ScM259q2dzi2X3NpgG6bFQ";
    #[test]
    fn golden_ascii_ordered_dm_scope() -> Result<(), DmScopeError> {
        let bytes = transcript(A, B)?;
        let hex = |bytes: &[u8]| {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            bytes
                .iter()
                .flat_map(|b| {
                    [char::from(HEX[usize::from(b >> 4)]), char::from(HEX[usize::from(b & 15)])]
                })
                .collect::<String>()
        };
        assert_eq!(bytes.len(), 132);
        assert_eq!(
            hex(&bytes),
            "0000002272616d666c75782e6d6573736167652e646d5f636f6e766572736174696f6e2e76310000002b304e4451304e4451304e4451304e4451304e4451304e4451304e4451304e4451304e4451304e4451304e410000002b41414141414141414141414141414141414141414141414141414141414141414141414141414141414141"
        );
        assert_eq!(
            hex(blake3::hash(&bytes).as_bytes()),
            "90c9e86bd8c3a5f2ac263a29278355ed270cdb9f6ad9dce2d97dcda601ba6c54"
        );
        assert_eq!(derive(A, B)?, ID);
        assert_eq!(derive(B, A)?, ID);
        assert!(A < B);
        assert!(
            crate::decode_base64url(A).map_err(|_| DmScopeError::Anchor)?
                > crate::decode_base64url(B).map_err(|_| DmScopeError::Anchor)?
        );
        let digest = blake3::hash(&bytes);
        assert_ne!(blake3::hash(format!("{DOMAIN}\0{A}\0{B}").as_bytes()), digest);
        assert_ne!(blake3::hash(format!("{DOMAIN}{A}{B}").as_bytes()), digest);
        assert_ne!(blake3::derive_key(DOMAIN, format!("{A}{B}").as_bytes()), *digest.as_bytes());
        Ok(())
    }
    #[test]
    fn malformed_roots_and_namespace_are_refused() -> Result<(), DmScopeError> {
        assert_eq!(derive(A, A), Err(DmScopeError::EqualRoots));
        for bad in [
            "",
            "AAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
            " AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAé",
        ] {
            assert_eq!(derive(A, bad), Err(DmScopeError::Anchor), "{bad}");
        }
        validate_direct(ID, A, B)?;
        assert_eq!(validate_direct("dm:wrong", A, B), Err(DmScopeError::WrongPair));
        let third = crate::encode_base64url([1; 32]);
        assert_eq!(validate_direct(ID, A, &third), Err(DmScopeError::WrongPair));

        let notepad_a = derive_notepad(A)?;
        let notepad_b = derive_notepad(B)?;
        assert!(notepad_a.starts_with(NOTEPAD_PREFIX));
        assert_eq!(notepad_a.len(), NOTEPAD_PREFIX.len() + 43);
        assert_ne!(notepad_a, notepad_b);
        assert_ne!(notepad_a, ID);
        assert_eq!(validate_notepad(&notepad_a, A), Ok(true));
        assert_eq!(validate_notepad(ID, A), Ok(false));
        assert_eq!(validate_notepad(&notepad_b, A), Err(DmScopeError::WrongPair));
        assert_eq!(validate_notepad("notepad:forged", A), Err(DmScopeError::WrongPair));
        assert!(is_own_notepad(&notepad_a, A));
        assert!(!is_own_notepad(&notepad_b, A));
        Ok(())
    }
}
