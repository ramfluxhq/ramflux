// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use ed25519_dalek::{Signature, VerifyingKey};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, signature::Verifier as _};
use serde::Serialize;
use serde_json::Value;

use crate::{
    ProtocolError, SignatureAlg, SignedFields,
    custody::{
        HYBRID_PUBLIC_KEY_BASE64URL_LEN, HYBRID_PUBLIC_KEY_BYTES, HYBRID_SIGNATURE_BASE64URL_LEN,
        HYBRID_SIGNATURE_BYTES,
    },
    decode_base64url, domain, encode_base64url, signed_bytes, signed_value,
};

const ED25519_PUBLIC_KEY_BYTES: usize = 32;
const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;
const ED25519_SIGNATURE_BYTES: usize = 64;
const MLDSA65_SIGNATURE_BYTES: usize = 3309;
const HYBRID_MSG_PREFIX: &[u8] = b"ramflux.custody.hybrid_sig.msg.v1\0";
const HYBRID_VK_CACHE_CAP: usize = 16;

struct CachedProtocolHybridVk {
    b64: String,
    ed_vk: VerifyingKey,
    pq_vk: Box<ml_dsa::VerifyingKey<MlDsa65>>,
    pk_bind: [u8; 32],
}

thread_local! {
    static PROTOCOL_HYBRID_VK_CACHE: std::cell::RefCell<
        std::collections::VecDeque<std::sync::Arc<CachedProtocolHybridVk>>,
    > = const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[inline(never)]
fn mldsa_decode_verifying_key_boxed(
    pq_bytes: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
) -> Result<Box<ml_dsa::VerifyingKey<MlDsa65>>, ProtocolError> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pq_bytes.as_slice())
        .map_err(|_| ProtocolError::SignatureVerificationFailed)?;
    let vk = Box::new(ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc));
    if vk.encode().as_slice() != pq_bytes.as_slice() {
        return Err(ProtocolError::SignatureVerificationFailed);
    }
    Ok(vk)
}

#[inline(never)]
fn mldsa_verify(
    vk: &ml_dsa::VerifyingKey<MlDsa65>,
    bound_msg: &[u8],
    pq_sig_bytes: &[u8; MLDSA65_SIGNATURE_BYTES],
) -> Result<(), ProtocolError> {
    let sig = ml_dsa::Signature::<MlDsa65>::try_from(pq_sig_bytes.as_slice())
        .map_err(|_| ProtocolError::SignatureVerificationFailed)?;
    vk.verify(bound_msg, &sig).map_err(|_| ProtocolError::SignatureVerificationFailed)
}

fn load_or_decode_hybrid_vk(
    public_key_base64url: &str,
) -> Result<std::sync::Arc<CachedProtocolHybridVk>, ProtocolError> {
    if public_key_base64url.len() == HYBRID_PUBLIC_KEY_BASE64URL_LEN
        && let Some(hit) = PROTOCOL_HYBRID_VK_CACHE.with(|cell| {
            cell.borrow().iter().find(|entry| entry.b64 == public_key_base64url).cloned()
        })
    {
        return Ok(hit);
    }
    let pk_bytes = decode_base64url(public_key_base64url)
        .map_err(|source| ProtocolError::InvalidBase64Url { field: "public_key", source })?;
    if public_key_base64url.len() != HYBRID_PUBLIC_KEY_BASE64URL_LEN
        || pk_bytes.len() != HYBRID_PUBLIC_KEY_BYTES
    {
        return Err(ProtocolError::InvalidPublicKeyLength(pk_bytes.len()));
    }
    if encode_base64url(&pk_bytes) != public_key_base64url {
        return Err(ProtocolError::SignatureVerificationFailed);
    }
    let Some((ed_pk_bytes, pq_pk_slice)) = pk_bytes.split_first_chunk::<ED25519_PUBLIC_KEY_BYTES>()
    else {
        return Err(ProtocolError::InvalidPublicKeyLength(pk_bytes.len()));
    };
    let Ok(pq_pk_bytes) = <&[u8; MLDSA65_PUBLIC_KEY_BYTES]>::try_from(pq_pk_slice) else {
        return Err(ProtocolError::InvalidPublicKeyLength(pk_bytes.len()));
    };
    let ed_vk = VerifyingKey::from_bytes(ed_pk_bytes)
        .map_err(|_| ProtocolError::SignatureVerificationFailed)?;
    if ed_vk.is_weak() {
        return Err(ProtocolError::SignatureVerificationFailed);
    }
    let pq_vk = mldsa_decode_verifying_key_boxed(pq_pk_bytes)?;
    let pk_bind = crate::blake3_hash_bytes(domain::CUSTODY_HYBRID_SIG_PK_BIND, &pk_bytes);
    let entry = std::sync::Arc::new(CachedProtocolHybridVk {
        b64: public_key_base64url.to_owned(),
        ed_vk,
        pq_vk,
        pk_bind,
    });
    PROTOCOL_HYBRID_VK_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if cache.len() >= HYBRID_VK_CACHE_CAP {
            cache.pop_front();
        }
        cache.push_back(std::sync::Arc::clone(&entry));
    });
    Ok(entry)
}

/// Strictly verifies a born-v3 composite `Ed25519 + ML-DSA-65` signature (3,373 bytes / 4,498
/// canonical base64url chars) against a 1,984-byte (2,646-char) composite hybrid public key over
/// the key-bound non-separable preimage `M'`.
///
/// # Errors
/// Returns an error when canonical base64url decoding, key/signature length, weak Ed25519 check,
/// canonical ML-DSA-65 key encoding, or either component signature verification fails.
pub fn verify_hybrid_signature(
    message: &[u8],
    signature_base64url: &str,
    public_key_base64url: &str,
) -> Result<(), ProtocolError> {
    let vk = load_or_decode_hybrid_vk(public_key_base64url)?;
    let sig_bytes = decode_base64url(signature_base64url)
        .map_err(|source| ProtocolError::InvalidBase64Url { field: "signature", source })?;
    if signature_base64url.len() != HYBRID_SIGNATURE_BASE64URL_LEN
        || sig_bytes.len() != HYBRID_SIGNATURE_BYTES
    {
        return Err(ProtocolError::InvalidSignatureLength(sig_bytes.len()));
    }
    if encode_base64url(&sig_bytes) != signature_base64url {
        return Err(ProtocolError::SignatureVerificationFailed);
    }
    let Some((ed_sig_bytes, pq_sig_slice)) =
        sig_bytes.split_first_chunk::<ED25519_SIGNATURE_BYTES>()
    else {
        return Err(ProtocolError::InvalidSignatureLength(sig_bytes.len()));
    };
    let Ok(pq_sig_bytes) = <&[u8; MLDSA65_SIGNATURE_BYTES]>::try_from(pq_sig_slice) else {
        return Err(ProtocolError::InvalidSignatureLength(sig_bytes.len()));
    };

    let mut m_prime = Vec::with_capacity(
        HYBRID_MSG_PREFIX.len().saturating_add(vk.pk_bind.len()).saturating_add(message.len()),
    );
    m_prime.extend_from_slice(HYBRID_MSG_PREFIX);
    m_prime.extend_from_slice(&vk.pk_bind);
    m_prime.extend_from_slice(message);

    let ed_sig = Signature::from_bytes(ed_sig_bytes);
    vk.ed_vk
        .verify_strict(&m_prime, &ed_sig)
        .map_err(|_| ProtocolError::SignatureVerificationFailed)?;
    mldsa_verify(&vk.pq_vk, &m_prime, pq_sig_bytes)
}

/// Verifies canonical Ed25519 signature bytes.
///
/// # Errors
/// Returns an error when base64url decoding, key parsing, or signature verification fails.
pub fn verify_canonical_signature(
    canonical: &[u8],
    signature_base64url: &str,
    public_key_base64url: &str,
) -> Result<(), ProtocolError> {
    let signature_bytes = decode_base64url(signature_base64url)
        .map_err(|source| ProtocolError::InvalidBase64Url { field: "signature", source })?;
    let public_key_bytes = decode_base64url(public_key_base64url)
        .map_err(|source| ProtocolError::InvalidBase64Url { field: "public_key", source })?;
    let signature_array: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| ProtocolError::InvalidSignatureLength(bytes.len()))?;
    let public_key_array: [u8; 32] = public_key_bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| ProtocolError::InvalidPublicKeyLength(bytes.len()))?;
    let signature = Signature::from_bytes(&signature_array);
    let verifying_key = VerifyingKey::from_bytes(&public_key_array)
        .map_err(|_err| ProtocolError::SignatureVerificationFailed)?;
    if verifying_key.is_weak() {
        return Err(ProtocolError::SignatureVerificationFailed);
    }
    verifying_key
        .verify_strict(canonical, &signature)
        .map_err(|_err| ProtocolError::SignatureVerificationFailed)
}

/// Verifies a protocol object's flattened `SignedFields` over its signed bytes.
///
/// When `public_key_base64url` is a 1,984-byte (2,646-char) born-v3 composite hybrid key, strictly
/// requires a full 3,373-byte (4,498-char) composite `Ed25519 + ML-DSA-65` signature.
///
/// # Errors
/// Returns an error when the object cannot be canonicalized or verification fails.
pub fn verify_signed_fields<T: Serialize>(
    value: &T,
    signed: &SignedFields,
    public_key_base64url: &str,
) -> Result<(), ProtocolError> {
    if signed.signature_alg != SignatureAlg::Ed25519 {
        return Err(ProtocolError::UnsupportedSignatureAlgorithm);
    }
    let canonical = signed_bytes(value)?;
    if public_key_base64url.len() == HYBRID_PUBLIC_KEY_BASE64URL_LEN {
        return verify_hybrid_signature(&canonical, &signed.signature, public_key_base64url);
    }
    verify_canonical_signature(&canonical, &signed.signature, public_key_base64url)
}

/// Verifies a signed JSON protocol fixture/object.
///
/// # Errors
/// Returns an error when signature fields are missing, canonicalization fails, or verification fails.
pub fn verify_json_signature(
    value: &Value,
    public_key_base64url: &str,
) -> Result<(), ProtocolError> {
    let Some(signature) = value.get("signature").and_then(Value::as_str) else {
        return Err(ProtocolError::MissingSignatureField("signature"));
    };
    let Some(signature_alg) = value.get("signature_alg").and_then(Value::as_str) else {
        return Err(ProtocolError::MissingSignatureField("signature_alg"));
    };
    if signature_alg != "ed25519" {
        return Err(ProtocolError::UnsupportedSignatureAlgorithm);
    }
    let canonical = crate::canonical_json_bytes(&signed_value(value)?)?;
    verify_canonical_signature(&canonical, signature, public_key_base64url)
}
