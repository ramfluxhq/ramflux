// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ramflux_protocol::{decode_base64url, encode_base64url, signed_bytes};
use serde::Serialize;
use std::time::{Duration, Instant};

use crate::{CryptoError, DeviceBranch, FIXTURE_SIGNING_KEY_BYTES};

#[must_use]
pub fn fixture_signing_key() -> SigningKey {
    SigningKey::from_bytes(&FIXTURE_SIGNING_KEY_BYTES)
}

#[must_use]
pub fn fixture_verifying_key() -> VerifyingKey {
    fixture_signing_key().verifying_key()
}

#[must_use]
pub fn fixture_public_key_base64url() -> String {
    encode_base64url(fixture_verifying_key().to_bytes())
}

/// Public key of a borrowed seed. A `Zeroizing<[u8; 32]>` is passed as `&seed` and is not copied
/// into an owned argument.
#[must_use]
pub fn public_key_base64url_from_seed(seed: &[u8; 32]) -> String {
    encode_base64url(public_key_bytes_from_seed(seed))
}

/// Raw verifying key of a borrowed seed. See [`public_key_base64url_from_seed`].
#[must_use]
pub fn public_key_bytes_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

#[must_use]
pub fn sign_canonical_bytes(bytes: &[u8]) -> String {
    let signature = fixture_signing_key().sign(bytes);
    encode_base64url(signature.to_bytes())
}

#[must_use]
pub fn sign_canonical_bytes_with_seed(bytes: &[u8], seed: [u8; 32]) -> String {
    let signature = SigningKey::from_bytes(&seed).sign(bytes);
    encode_base64url(signature.to_bytes())
}

#[must_use]
pub fn sign_canonical_bytes_with_device_branch(bytes: &[u8], branch: &DeviceBranch) -> String {
    encode_base64url(branch.signing_key.sign(bytes).to_bytes())
}

fn protocol_signing_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CryptoError> {
    let object = serde_json::to_value(value).map_err(ramflux_protocol::ProtocolError::from)?;
    let schema = object.get("schema").and_then(serde_json::Value::as_str);
    // Current envelopes use the v2 sender transcript. Any other envelope schema
    // fails that profile check. Non-envelope objects keep their own canonical bytes.
    if schema.is_some_and(|name| name.starts_with("ramflux.envelope.")) {
        return Ok(ramflux_protocol::sender_signed_transcript(
            value,
            ramflux_protocol::SenderTranscriptMode::WithCiphertext,
        )?
        .bytes);
    }
    Ok(signed_bytes(value)?)
}

/// # Errors
/// Returns an error when validation, serialization, storage, or state checks fail.
pub fn sign_protocol_object<T: Serialize>(value: &T) -> Result<String, CryptoError> {
    let canonical = protocol_signing_bytes(value)?;
    Ok(sign_canonical_bytes(&canonical))
}

/// # Errors
/// Returns an error when validation, serialization, storage, or state checks fail.
pub fn sign_protocol_object_with_seed<T: Serialize>(
    value: &T,
    seed: [u8; 32],
) -> Result<String, CryptoError> {
    let canonical = protocol_signing_bytes(value)?;
    Ok(sign_canonical_bytes_with_seed(&canonical, seed))
}

/// # Errors
/// Returns an error when the signed fields cannot be canonicalized.
pub fn sign_protocol_object_with_device_branch<T: Serialize>(
    device_branch: &DeviceBranch,
    value: &T,
) -> Result<String, CryptoError> {
    let canonical = protocol_signing_bytes(value)?;
    let signature = device_branch.signing_key.sign(&canonical);
    Ok(encode_base64url(signature.to_bytes()))
}

/// # Errors
/// Returns an error when validation, serialization, storage, or state checks fail.
pub fn verify_canonical_signature(
    canonical: &[u8],
    signature_base64url: &str,
    public_key_base64url: &str,
) -> Result<(), CryptoError> {
    verify_canonical_signature_with_timings(canonical, signature_base64url, public_key_base64url)
        .map(|_timings| ())
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CanonicalSignatureVerifyTimings {
    pub signature_parse: Duration,
    pub public_key_parse: Duration,
    pub verify: Duration,
}

/// Verifies canonical Ed25519 signature bytes and returns timing segments.
///
/// # Errors
/// Returns an error when validation, base64 decoding, key parsing, or verification fails.
pub fn verify_canonical_signature_with_timings(
    canonical: &[u8],
    signature_base64url: &str,
    public_key_base64url: &str,
) -> Result<CanonicalSignatureVerifyTimings, CryptoError> {
    let signature_started = Instant::now();
    let signature_bytes = decode_base64url(signature_base64url)?;
    let signature_array: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| CryptoError::InvalidSignatureLength(bytes.len()))?;
    let signature = Signature::from_bytes(&signature_array);
    let signature_parse = signature_started.elapsed();

    let public_key_started = Instant::now();
    let public_key_bytes = decode_base64url(public_key_base64url)?;
    let public_key_array: [u8; 32] = public_key_bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| CryptoError::InvalidPublicKeyLength(bytes.len()))?;
    let verifying_key =
        VerifyingKey::from_bytes(&public_key_array).map_err(|_err| CryptoError::VerifyFailed)?;
    let public_key_parse = public_key_started.elapsed();

    let verify_started = Instant::now();
    verifying_key.verify_strict(canonical, &signature).map_err(|_err| CryptoError::VerifyFailed)?;
    Ok(CanonicalSignatureVerifyTimings {
        signature_parse,
        public_key_parse,
        verify: verify_started.elapsed(),
    })
}

pub struct CanonicalSignatureBatchItem<'a> {
    pub public_key_bytes: &'a [u8; 32],
    pub canonical: &'a [u8],
    pub signature_bytes: &'a [u8; 64],
}

pub struct CanonicalSignatureSingleKeyBatchItem<'a> {
    pub canonical: &'a [u8],
    pub signature_bytes: &'a [u8; 64],
}

/// Verifies canonical Ed25519 signatures with per-signature `verify_strict`, eliminating
/// batch/strict acceptance differences. The returned indices are identical to running
/// `verify_canonical_signature` on each item.
///
/// # Errors
/// Returns the item indices that failed key parsing or strict verification, in input order.
pub fn verify_canonical_signatures_batch(
    items: &[CanonicalSignatureBatchItem<'_>],
) -> Result<(), Vec<usize>> {
    let failures = items
        .iter()
        .enumerate()
        .filter_map(|(index, item)| {
            let valid = VerifyingKey::from_bytes(item.public_key_bytes).is_ok_and(|key| {
                key.verify_strict(item.canonical, &Signature::from_bytes(item.signature_bytes))
                    .is_ok()
            });
            (!valid).then_some(index)
        })
        .collect::<Vec<_>>();
    if failures.is_empty() { Ok(()) } else { Err(failures) }
}

/// Verifies signatures signed by one public key with per-signature `verify_strict`, eliminating
/// batch/strict acceptance differences. The key is parsed once; the returned indices are
/// identical to running `verify_canonical_signature` on each item.
///
/// # Errors
/// Returns the item indices that failed strict verification, in input order. An invalid
/// public key marks every item as failed.
pub fn verify_canonical_signatures_batch_single_key(
    public_key_bytes: &[u8; 32],
    items: &[CanonicalSignatureSingleKeyBatchItem<'_>],
) -> Result<(), Vec<usize>> {
    if items.is_empty() {
        return Ok(());
    }
    let Ok(verifying_key) = VerifyingKey::from_bytes(public_key_bytes) else {
        return Err((0..items.len()).collect());
    };
    let failures = items
        .iter()
        .enumerate()
        .filter_map(|(index, item)| {
            verifying_key
                .verify_strict(item.canonical, &Signature::from_bytes(item.signature_bytes))
                .is_err()
                .then_some(index)
        })
        .collect::<Vec<_>>();
    if failures.is_empty() { Ok(()) } else { Err(failures) }
}

/// # Errors
/// Returns an error when the value cannot be canonicalized.
pub fn sign_with_device_branch<T: Serialize>(
    device_branch: &DeviceBranch,
    value: &T,
) -> Result<String, CryptoError> {
    let canonical = ramflux_protocol::canonical_json_bytes(value)?;
    let signature = device_branch.signing_key.sign(&canonical);
    Ok(encode_base64url(signature.to_bytes()))
}

/// Verify an `Ed25519` data-plane transport signature (such as post-handoff gateway frames,
/// call/voice controls, device labels, task envelopes, or surface carriers) against a certified
/// branch public key, supporting both Born-v3 composite hybrid branch keys (validating the full
/// 1,984-byte key before extracting its non-weak `Ed25519` component) and 32-byte `Ed25519` keys.
///
/// Custody, identity, pairing, full-transfer, MLS `0xF0D1`, agent, avatar, home-migration, and
/// username-directory verifiers MUST NOT call this helper.
///
/// # Errors
/// Returns an error when key decoding/validation, signature decoding, or strict `Ed25519`
/// verification fails.
pub fn verify_device_transport_signature(
    canonical: &[u8],
    signature_base64url: &str,
    branch_public_key_base64url: &str,
) -> Result<(), CryptoError> {
    if branch_public_key_base64url.len()
        == ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BASE64URL_LEN
    {
        let signature_bytes = decode_base64url(signature_base64url)?;
        if encode_base64url(&signature_bytes) != signature_base64url {
            return Err(CryptoError::VerifyFailed);
        }
        let signature_array: [u8; 64] = signature_bytes
            .try_into()
            .map_err(|bytes: Vec<u8>| CryptoError::InvalidSignatureLength(bytes.len()))?;
        let signature = Signature::from_bytes(&signature_array);
        let hybrid_vk =
            crate::custody::HybridVerifyingKey::from_base64url(branch_public_key_base64url)?;
        return hybrid_vk
            .ed25519_verifying_key()
            .verify_strict(canonical, &signature)
            .map_err(|_err| CryptoError::VerifyFailed);
    }
    verify_canonical_signature(canonical, signature_base64url, branch_public_key_base64url)
}

/// # Errors
/// Returns an error when canonicalization or signature verification fails.
pub fn verify_device_branch_signature<T: Serialize>(
    device_public_key_base64url: &str,
    value: &T,
    signature_base64url: &str,
) -> Result<(), CryptoError> {
    let canonical = ramflux_protocol::canonical_json_bytes(value)?;
    verify_device_transport_signature(&canonical, signature_base64url, device_public_key_base64url)
}

/// # Errors
/// Returns an error when validation, serialization, storage, or state checks fail.
pub fn verify_fixture_signature(
    canonical: &[u8],
    signature_base64url: &str,
) -> Result<(), CryptoError> {
    verify_canonical_signature(canonical, signature_base64url, &fixture_public_key_base64url())
}

#[cfg(test)]
#[path = "signing_sender_tests.rs"]
mod sender_tests;

#[cfg(test)]
mod borrow_tests {
    use super::{public_key_base64url_from_seed, public_key_bytes_from_seed};
    use zeroize::Zeroizing;

    #[test]
    fn public_key_derivation_borrows_a_plain_or_guarded_seed() {
        let seed = [0x11_u8; 32];
        let guarded = Zeroizing::new(seed);
        assert_eq!(public_key_bytes_from_seed(&seed), public_key_bytes_from_seed(&guarded));
        assert_eq!(public_key_base64url_from_seed(&seed), public_key_base64url_from_seed(&guarded));
        assert_eq!(
            public_key_base64url_from_seed(&guarded),
            ramflux_protocol::encode_base64url(public_key_bytes_from_seed(&seed))
        );
    }
}
