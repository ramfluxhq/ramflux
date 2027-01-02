// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Born-hybrid post-quantum custody signatures (`Ed25519 + ML-DSA-65`).
//!
//! Every custody authority continues to rest on a 32-byte seed `S` and expands deterministically via
//! HKDF-SHA256 (`salt = [0u8; 32]`) into domain-separated `Ed25519` and FIPS 204 `ML-DSA-65`
//! keypairs. Both components sign a non-separable message preimage bound to the full 1,984-byte
//! composite public key, preventing component stripping and cross-key substitution.

use crate::CryptoError;
use ed25519_dalek::Signer as _;
use hkdf::Hkdf;
use ml_dsa::{EncodedVerifyingKey, Keypair as _, MlDsa65, signature::Verifier as _};
use ramflux_protocol::{
    custody::{
        HYBRID_PUBLIC_KEY_BASE64URL_LEN, HYBRID_PUBLIC_KEY_BYTES, HYBRID_SIGNATURE_BASE64URL_LEN,
        HYBRID_SIGNATURE_BYTES,
    },
    decode_base64url, domain, encode_base64url,
};
use sha2::Sha256;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Classical `Ed25519` component public key width.
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;
/// Post-quantum `ML-DSA-65` component public key width (FIPS 204).
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;
/// Classical `Ed25519` component signature width.
pub const ED25519_SIGNATURE_BYTES: usize = 64;
/// Post-quantum `ML-DSA-65` component signature width (FIPS 204).
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;

const MSG_PREFIX: &[u8] = b"ramflux.custody.hybrid_sig.msg.v1\0";

/// Deterministically derive the 32-byte `Ed25519` sub-seed from a 32-byte authority seed.
///
/// # Errors
/// Returns [`CryptoError::HkdfFailed`] only if HKDF output expansion fails.
pub fn derive_ed25519_seed(authority_seed: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut out = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(Some(&[0_u8; 32]), authority_seed)
        .expand(domain::CUSTODY_HYBRID_SIG_ED25519.as_bytes(), &mut *out)
        .map_err(|_| CryptoError::HkdfFailed)?;
    Ok(out)
}

/// Deterministically derive the 32-byte `ML-DSA-65` `xi` seed from a 32-byte authority seed.
///
/// # Errors
/// Returns [`CryptoError::HkdfFailed`] only if HKDF output expansion fails.
pub fn derive_mldsa65_seed(authority_seed: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut out = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(Some(&[0_u8; 32]), authority_seed)
        .expand(domain::CUSTODY_HYBRID_SIG_MLDSA65.as_bytes(), &mut *out)
        .map_err(|_| CryptoError::HkdfFailed)?;
    Ok(out)
}

fn compute_pk_bind(pk: &[u8; HYBRID_PUBLIC_KEY_BYTES]) -> [u8; 32] {
    crate::blake3_256(domain::CUSTODY_HYBRID_SIG_PK_BIND, pk)
}

fn bound_message(pk_bind: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        MSG_PREFIX.len().saturating_add(pk_bind.len()).saturating_add(message.len()),
    );
    out.extend_from_slice(MSG_PREFIX);
    out.extend_from_slice(pk_bind);
    out.extend_from_slice(message);
    out
}

#[inline(never)]
fn mldsa_keygen_boxed(
    mldsa_seed: &[u8; 32],
) -> (Box<ml_dsa::SigningKey<MlDsa65>>, Box<[u8; MLDSA65_PUBLIC_KEY_BYTES]>) {
    let seed_arr = Zeroizing::new(ml_dsa::Seed::from(*mldsa_seed));
    let sk = Box::new(ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed_arr));
    let encoded_vk = sk.verifying_key().encode();
    let mut pk_box = Box::new([0_u8; MLDSA65_PUBLIC_KEY_BYTES]);
    pk_box.copy_from_slice(encoded_vk.as_slice());
    (sk, pk_box)
}

#[inline(never)]
fn mldsa_try_sign_boxed(
    sk: &ml_dsa::SigningKey<MlDsa65>,
    bound_msg: &[u8],
) -> Result<Box<[u8; MLDSA65_SIGNATURE_BYTES]>, CryptoError> {
    let sig = sk.try_sign(bound_msg).map_err(|_| CryptoError::VerifyFailed)?;
    let encoded = sig.encode();
    let mut out = Box::new([0_u8; MLDSA65_SIGNATURE_BYTES]);
    out.copy_from_slice(encoded.as_slice());
    Ok(out)
}

#[inline(never)]
fn mldsa_sign_infallible_boxed(
    sk: &ml_dsa::SigningKey<MlDsa65>,
    bound_msg: &[u8],
) -> Box<[u8; MLDSA65_SIGNATURE_BYTES]> {
    let mut out = Box::new([0_u8; MLDSA65_SIGNATURE_BYTES]);
    if let Ok(sig) = sk.expanded_key().sign_deterministic(bound_msg, &[]) {
        let encoded = sig.encode();
        out.copy_from_slice(encoded.as_slice());
    }
    out
}

#[inline(never)]
fn mldsa_decode_verifying_key_boxed(
    pq_bytes: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
) -> Result<Box<ml_dsa::VerifyingKey<MlDsa65>>, CryptoError> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pq_bytes.as_slice())
        .map_err(|_| CryptoError::VerifyFailed)?;
    let vk = Box::new(ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc));
    // Reject non-canonical coefficient encodings if round-trip serialization differs.
    if vk.encode().as_slice() != pq_bytes.as_slice() {
        return Err(CryptoError::VerifyFailed);
    }
    Ok(vk)
}

#[inline(never)]
fn mldsa_verify(
    vk: &ml_dsa::VerifyingKey<MlDsa65>,
    bound_msg: &[u8],
    pq_sig_bytes: &[u8; MLDSA65_SIGNATURE_BYTES],
) -> Result<(), CryptoError> {
    let sig = ml_dsa::Signature::<MlDsa65>::try_from(pq_sig_bytes.as_slice())
        .map_err(|_| CryptoError::VerifyFailed)?;
    vk.verify(bound_msg, &sig).map_err(|_| CryptoError::VerifyFailed)
}

struct HybridSigningKeyInner {
    seed: Zeroizing<[u8; 32]>,
    ed25519: ed25519_dalek::SigningKey,
    mldsa: Option<Box<ml_dsa::SigningKey<MlDsa65>>>,
    public_key: Box<[u8; HYBRID_PUBLIC_KEY_BYTES]>,
    pk_bind: [u8; 32],
}

/// Heap-boxed composite `Ed25519 + ML-DSA-65` signing key derived from a 32-byte authority seed.
pub struct HybridSigningKey {
    inner: Box<HybridSigningKeyInner>,
}

impl Clone for HybridSigningKey {
    fn clone(&self) -> Self {
        Self::from_seed_infallible(&self.inner.seed)
    }
}

impl fmt::Debug for HybridSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridSigningKey(<redacted>)")
    }
}

impl Zeroize for HybridSigningKey {
    fn zeroize(&mut self) {
        self.inner.seed.zeroize();
        self.inner.ed25519 = ed25519_dalek::SigningKey::from_bytes(&[0_u8; 32]);
        self.inner.mldsa = None;
    }
}

impl Drop for HybridSigningKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for HybridSigningKey {}

impl HybridSigningKey {
    /// Deterministically expand a 32-byte authority seed into a composite hybrid keypair.
    ///
    /// # Errors
    /// Returns [`CryptoError::HkdfFailed`] only if HKDF expansion fails.
    pub fn from_seed(authority_seed: &[u8; 32]) -> Result<Self, CryptoError> {
        let ed_seed = derive_ed25519_seed(authority_seed)?;
        let pq_seed = derive_mldsa65_seed(authority_seed)?;
        Ok(Self::build(authority_seed, &ed_seed, &pq_seed))
    }

    /// Infallible 32-byte HKDF-SHA256 expansion used where a vault seed API is non-Result.
    /// Fixed 32-byte output is 1 SHA-256 block (`<= 255 * 32`), so RFC 5869 expand always succeeds.
    #[must_use]
    pub fn from_seed_infallible(authority_seed: &[u8; 32]) -> Self {
        let mut ed_seed = Zeroizing::new([0_u8; 32]);
        let mut pq_seed = Zeroizing::new([0_u8; 32]);
        let prk = Hkdf::<Sha256>::new(Some(&[0_u8; 32]), authority_seed);
        let _ = prk.expand(domain::CUSTODY_HYBRID_SIG_ED25519.as_bytes(), &mut *ed_seed);
        let _ = prk.expand(domain::CUSTODY_HYBRID_SIG_MLDSA65.as_bytes(), &mut *pq_seed);
        Self::build(authority_seed, &ed_seed, &pq_seed)
    }

    fn build(authority_seed: &[u8; 32], ed_seed: &[u8; 32], pq_seed: &[u8; 32]) -> Self {
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(ed_seed);
        let (mldsa, pq_pk) = mldsa_keygen_boxed(pq_seed);
        let mut public_key = Box::new([0_u8; HYBRID_PUBLIC_KEY_BYTES]);
        if let Some((ed_dst, pq_dst)) =
            public_key.split_first_chunk_mut::<ED25519_PUBLIC_KEY_BYTES>()
        {
            *ed_dst = ed25519.verifying_key().to_bytes();
            pq_dst.copy_from_slice(pq_pk.as_slice());
        }
        let pk_bind = compute_pk_bind(&public_key);
        Self {
            inner: Box::new(HybridSigningKeyInner {
                seed: Zeroizing::new(*authority_seed),
                ed25519,
                mldsa: Some(mldsa),
                public_key,
                pk_bind,
            }),
        }
    }

    /// Borrow the zeroizing 32-byte authority seed for vault persistence only.
    #[must_use]
    pub(crate) fn authority_seed(&self) -> Zeroizing<[u8; 32]> {
        self.inner.seed.clone()
    }

    /// Raw 1,984-byte composite public key (`ed25519_pk[32] || mldsa65_pk[1952]`).
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8; HYBRID_PUBLIC_KEY_BYTES] {
        &self.inner.public_key
    }

    /// Canonical unpadded base64url encoding of the 1,984-byte composite public key (2,646 chars).
    #[must_use]
    pub fn public_key_base64url(&self) -> String {
        encode_base64url(self.inner.public_key.as_slice())
    }

    /// Alias for [`Self::public_key_base64url`].
    #[must_use]
    pub fn public_key(&self) -> String {
        self.public_key_base64url()
    }

    /// Construct the corresponding [`HybridVerifyingKey`].
    ///
    /// # Errors
    /// Returns [`CryptoError::VerifyFailed`] if public key validation fails.
    pub fn verifying_key(&self) -> Result<HybridVerifyingKey, CryptoError> {
        HybridVerifyingKey::from_bytes(self.inner.public_key.as_slice())
    }

    /// Classical `Ed25519` component signing key (whose public half is `public_key_bytes()[0..32]`).
    #[must_use]
    pub fn ed25519_signing_key(&self) -> &ed25519_dalek::SigningKey {
        &self.inner.ed25519
    }

    /// Sign `message` with both `Ed25519` and `ML-DSA-65` over the key-bound preimage `M'`.
    ///
    /// # Errors
    /// Returns [`CryptoError::VerifyFailed`] if non-panicking `ML-DSA-65` signing fails.
    pub fn try_sign(
        &self,
        message: &[u8],
    ) -> Result<Box<[u8; HYBRID_SIGNATURE_BYTES]>, CryptoError> {
        let mldsa = self.inner.mldsa.as_deref().ok_or(CryptoError::VerifyFailed)?;
        let m_prime = bound_message(&self.inner.pk_bind, message);
        let ed_sig = self.inner.ed25519.sign(&m_prime).to_bytes();
        let pq_sig = mldsa_try_sign_boxed(mldsa, &m_prime)?;
        let mut sig = Box::new([0_u8; HYBRID_SIGNATURE_BYTES]);
        if let Some((ed_dst, pq_dst)) = sig.split_first_chunk_mut::<ED25519_SIGNATURE_BYTES>() {
            *ed_dst = ed_sig;
            pq_dst.copy_from_slice(pq_sig.as_slice());
        }
        Ok(sig)
    }

    /// Sign `message` and return the canonical unpadded base64url signature (4,498 chars).
    ///
    /// # Errors
    /// Returns [`CryptoError::VerifyFailed`] if signing fails.
    pub fn try_sign_base64url(&self, message: &[u8]) -> Result<String, CryptoError> {
        let sig = self.try_sign(message)?;
        Ok(encode_base64url(sig.as_slice()))
    }

    /// Deterministically sign `message` without `Result` using FIPS 204 `sign_deterministic` with
    /// empty context `&[]` (`ctx.len() == 0 <= 255`), returning the 3,373-byte composite signature.
    #[must_use]
    pub fn sign_infallible(&self, message: &[u8]) -> Box<[u8; HYBRID_SIGNATURE_BYTES]> {
        let m_prime = bound_message(&self.inner.pk_bind, message);
        let ed_sig = self.inner.ed25519.sign(&m_prime).to_bytes();
        let mut sig = Box::new([0_u8; HYBRID_SIGNATURE_BYTES]);
        if let Some((ed_dst, pq_dst)) = sig.split_first_chunk_mut::<ED25519_SIGNATURE_BYTES>() {
            *ed_dst = ed_sig;
            if let Some(mldsa) = self.inner.mldsa.as_deref() {
                let pq_sig = mldsa_sign_infallible_boxed(mldsa, &m_prime);
                pq_dst.copy_from_slice(pq_sig.as_slice());
            }
        }
        sig
    }

    /// Deterministically sign `message` and return canonical unpadded base64url (4,498 chars).
    #[must_use]
    pub fn sign_infallible_base64url(&self, message: &[u8]) -> String {
        encode_base64url(self.sign_infallible(message).as_slice())
    }
}

#[derive(Clone)]
struct HybridVerifyingKeyInner {
    ed25519: ed25519_dalek::VerifyingKey,
    mldsa: Box<ml_dsa::VerifyingKey<MlDsa65>>,
    encoded: Box<[u8; HYBRID_PUBLIC_KEY_BYTES]>,
    pk_bind: [u8; 32],
}

/// Validated 1,984-byte composite `Ed25519 + ML-DSA-65` verifying key.
#[derive(Clone)]
pub struct HybridVerifyingKey {
    inner: std::sync::Arc<HybridVerifyingKeyInner>,
}

const VERIFYING_KEY_CACHE_CAP: usize = 64;
const VERIFIED_SIG_CACHE_CAP: usize = 512;
const VERIFIED_SIG_CACHE_DOMAIN: &str = "ramflux.custody.hybrid_sig.verified_cache.v1";

thread_local! {
    static BYTES_VK_CACHE: std::cell::RefCell<std::collections::VecDeque<HybridVerifyingKey>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
    static B64_VK_CACHE: std::cell::RefCell<std::collections::VecDeque<(String, HybridVerifyingKey)>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
    static VERIFIED_SIG_CACHE: std::cell::RefCell<std::collections::VecDeque<[u8; 32]>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

impl fmt::Debug for HybridVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridVerifyingKey")
            .field("ed25519", &self.inner.ed25519)
            .field("pk_bind", &self.inner.pk_bind)
            .finish_non_exhaustive()
    }
}

impl PartialEq for HybridVerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.inner.encoded.as_slice() == other.inner.encoded.as_slice()
    }
}

impl Eq for HybridVerifyingKey {}

impl HybridVerifyingKey {
    /// Decode and strictly validate a 1,984-byte composite public key.
    ///
    /// Rejects wrong lengths, weak/small-order `Ed25519` points, and non-canonical `ML-DSA-65`
    /// public key encodings.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidPublicKeyLength`] or [`CryptoError::VerifyFailed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != HYBRID_PUBLIC_KEY_BYTES {
            return Err(CryptoError::InvalidPublicKeyLength(bytes.len()));
        }
        if let Some(hit) = BYTES_VK_CACHE.with(|cell| {
            cell.borrow().iter().find(|vk| vk.inner.encoded.as_slice() == bytes).cloned()
        }) {
            return Ok(hit);
        }
        let Some((ed_bytes, pq_slice)) = bytes.split_first_chunk::<ED25519_PUBLIC_KEY_BYTES>()
        else {
            return Err(CryptoError::InvalidPublicKeyLength(bytes.len()));
        };
        let Ok(pq_bytes) = <&[u8; MLDSA65_PUBLIC_KEY_BYTES]>::try_from(pq_slice) else {
            return Err(CryptoError::InvalidPublicKeyLength(bytes.len()));
        };
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(ed_bytes)
            .map_err(|_| CryptoError::VerifyFailed)?;
        if ed25519.is_weak() {
            return Err(CryptoError::VerifyFailed);
        }
        let mldsa = mldsa_decode_verifying_key_boxed(pq_bytes)?;
        let mut encoded = Box::new([0_u8; HYBRID_PUBLIC_KEY_BYTES]);
        encoded.copy_from_slice(bytes);
        let pk_bind = compute_pk_bind(&encoded);
        let vk = Self {
            inner: std::sync::Arc::new(HybridVerifyingKeyInner {
                ed25519,
                mldsa,
                encoded,
                pk_bind,
            }),
        };
        BYTES_VK_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            if cache.len() >= VERIFYING_KEY_CACHE_CAP {
                cache.pop_front();
            }
            cache.push_back(vk.clone());
        });
        Ok(vk)
    }

    /// Decode and strictly validate a canonical unpadded base64url composite public key.
    ///
    /// # Errors
    /// Returns an error when decoding, canonicality, length, or key validation fails.
    pub fn from_base64url(text: &str) -> Result<Self, CryptoError> {
        if text.len() != HYBRID_PUBLIC_KEY_BASE64URL_LEN {
            let decoded_len = decode_base64url(text)?.len();
            return Err(CryptoError::InvalidPublicKeyLength(decoded_len));
        }
        if let Some(hit) = B64_VK_CACHE
            .with(|cell| cell.borrow().iter().find(|(k, _)| k == text).map(|(_, vk)| vk.clone()))
        {
            return Ok(hit);
        }
        let bytes = decode_base64url(text)?;
        if bytes.len() != HYBRID_PUBLIC_KEY_BYTES || encode_base64url(&bytes) != text {
            return Err(CryptoError::VerifyFailed);
        }
        let vk = Self::from_bytes(&bytes)?;
        B64_VK_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            if cache.len() >= VERIFYING_KEY_CACHE_CAP {
                cache.pop_front();
            }
            cache.push_back((text.to_owned(), vk.clone()));
        });
        Ok(vk)
    }

    /// Raw 1,984-byte composite public key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; HYBRID_PUBLIC_KEY_BYTES] {
        &self.inner.encoded
    }

    /// Canonical unpadded base64url encoding (2,646 chars).
    #[must_use]
    pub fn to_base64url(&self) -> String {
        encode_base64url(self.inner.encoded.as_slice())
    }

    /// Classical `Ed25519` component verifying key (validated non-weak).
    #[must_use]
    pub fn ed25519_verifying_key(&self) -> &ed25519_dalek::VerifyingKey {
        &self.inner.ed25519
    }

    /// Raw 32-byte `Ed25519` component public key bytes.
    #[must_use]
    pub fn ed25519_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_BYTES] {
        self.inner.ed25519.to_bytes()
    }

    /// Strictly verify both the `Ed25519` and `ML-DSA-65` components over `M'`.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidSignatureLength`] or [`CryptoError::VerifyFailed`].
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        if signature.len() != HYBRID_SIGNATURE_BYTES {
            return Err(CryptoError::InvalidSignatureLength(signature.len()));
        }
        let Some((ed_sig_bytes, pq_sig_slice)) =
            signature.split_first_chunk::<ED25519_SIGNATURE_BYTES>()
        else {
            return Err(CryptoError::InvalidSignatureLength(signature.len()));
        };
        let Ok(pq_sig_bytes) = <&[u8; MLDSA65_SIGNATURE_BYTES]>::try_from(pq_sig_slice) else {
            return Err(CryptoError::InvalidSignatureLength(signature.len()));
        };
        let m_prime = bound_message(&self.inner.pk_bind, message);
        let mut cache_hasher = blake3::Hasher::new_derive_key(VERIFIED_SIG_CACHE_DOMAIN);
        cache_hasher.update(&self.inner.pk_bind);
        cache_hasher.update(&(m_prime.len() as u64).to_le_bytes());
        cache_hasher.update(&m_prime);
        cache_hasher.update(signature);
        let cache_digest = *cache_hasher.finalize().as_bytes();
        if VERIFIED_SIG_CACHE.with(|cell| cell.borrow().contains(&cache_digest)) {
            return Ok(());
        }
        let ed_sig = ed25519_dalek::Signature::from_bytes(ed_sig_bytes);
        self.inner
            .ed25519
            .verify_strict(&m_prime, &ed_sig)
            .map_err(|_| CryptoError::VerifyFailed)?;
        mldsa_verify(&self.inner.mldsa, &m_prime, pq_sig_bytes)?;
        VERIFIED_SIG_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            if cache.len() >= VERIFIED_SIG_CACHE_CAP {
                cache.pop_front();
            }
            cache.push_back(cache_digest);
        });
        Ok(())
    }

    /// Strictly verify a canonical unpadded base64url 3,373-byte composite signature (4,498 chars).
    ///
    /// # Errors
    /// Returns an error when decoding, canonicality, length, or component verification fails.
    pub fn verify_base64url(
        &self,
        message: &[u8],
        signature_base64url: &str,
    ) -> Result<(), CryptoError> {
        if signature_base64url.len() != HYBRID_SIGNATURE_BASE64URL_LEN {
            let decoded_len = decode_base64url(signature_base64url)?.len();
            return Err(CryptoError::InvalidSignatureLength(decoded_len));
        }
        let bytes = decode_base64url(signature_base64url)?;
        if bytes.len() != HYBRID_SIGNATURE_BYTES || encode_base64url(&bytes) != signature_base64url
        {
            return Err(CryptoError::VerifyFailed);
        }
        self.verify(message, &bytes)
    }
}

/// Convenience helper: validate `public_key_base64url` and `signature_base64url` as strict
/// born-hybrid (`1,984`-byte key, `3,373`-byte signature) over `message`.
///
/// # Errors
/// Rejects classical 32B/64B material, non-canonical base64url, weak keys, or invalid signatures.
pub fn verify_hybrid_signature(
    message: &[u8],
    signature_base64url: &str,
    public_key_base64url: &str,
) -> Result<(), CryptoError> {
    let vk = HybridVerifyingKey::from_base64url(public_key_base64url)?;
    vk.verify_base64url(message, signature_base64url)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn deterministic_expansion_and_round_trip_verify() -> TestResult {
        let seed = [0x42_u8; 32];
        let sk1 = HybridSigningKey::from_seed(&seed)?;
        let sk2 = HybridSigningKey::from_seed(&seed)?;
        assert_eq!(sk1.public_key_bytes(), sk2.public_key_bytes());
        assert_eq!(sk1.public_key_base64url().len(), HYBRID_PUBLIC_KEY_BASE64URL_LEN);

        let msg = b"custody-hybrid-test-message";
        let sig1 = sk1.try_sign_base64url(msg)?;
        let sig2 = sk2.try_sign_base64url(msg)?;
        assert_eq!(sig1, sig2);
        assert_eq!(sig1.len(), HYBRID_SIGNATURE_BASE64URL_LEN);

        verify_hybrid_signature(msg, &sig1, &sk1.public_key_base64url())?;
        assert!(verify_hybrid_signature(b"wrong", &sig1, &sk1.public_key_base64url()).is_err());
        Ok(())
    }

    #[test]
    fn rejects_component_tamper_and_cross_key_substitution() -> TestResult {
        let alice = HybridSigningKey::from_seed(&[1_u8; 32])?;
        let bob = HybridSigningKey::from_seed(&[2_u8; 32])?;
        let msg = b"bound-preimage-check";
        let sig = alice.try_sign(msg)?;
        let vk = alice.verifying_key()?;
        vk.verify(msg, sig.as_slice())?;

        // Tamper Ed25519 signature half only.
        let mut bad_ed = *sig;
        bad_ed[0] ^= 0x01;
        assert!(vk.verify(msg, &bad_ed).is_err());

        // Tamper ML-DSA-65 signature half only.
        let mut bad_pq = *sig;
        bad_pq[ED25519_SIGNATURE_BYTES + 17] ^= 0x01;
        assert!(vk.verify(msg, &bad_pq).is_err());

        // Cross-key public-key half substitution: Alice's Ed25519 pk || Bob's ML-DSA-65 pk.
        let mut mixed_pk = *alice.public_key_bytes();
        mixed_pk[ED25519_PUBLIC_KEY_BYTES..]
            .copy_from_slice(&bob.public_key_bytes()[ED25519_PUBLIC_KEY_BYTES..]);
        let substituted_key = HybridVerifyingKey::from_bytes(&mixed_pk)?;
        // Even if someone re-signs M' with Alice's Ed25519 and Bob's ML-DSA over their own keys,
        // Alice's original signature over Alice's pk_bind must fail under substituted_key.
        assert!(substituted_key.verify(msg, sig.as_slice()).is_err());

        // Classical 32B/64B inputs are strictly rejected.
        let classical_pk = encode_base64url(alice.ed25519_signing_key().verifying_key().to_bytes());
        let classical_sig = encode_base64url(alice.ed25519_signing_key().sign(msg).to_bytes());
        assert!(matches!(
            verify_hybrid_signature(msg, &classical_sig, &classical_pk),
            Err(CryptoError::InvalidPublicKeyLength(32))
        ));
        Ok(())
    }

    #[test]
    fn rejects_weak_ed25519_component_and_noncanonical_base64url() -> TestResult {
        let valid = HybridSigningKey::from_seed(&[7_u8; 32])?;
        // All-zero 32 bytes is the Ed25519 identity point (order 1 -> weak).
        let mut weak_pk = *valid.public_key_bytes();
        weak_pk[..ED25519_PUBLIC_KEY_BYTES].fill(0);
        assert!(HybridVerifyingKey::from_bytes(&weak_pk).is_err());

        // Non-canonical trailing bit on 2,646-char base64url (1,984 % 3 == 1 -> last char has 4 pad bits).
        let pk_b64 = valid.public_key_base64url();
        let mut chars: Vec<u8> = pk_b64.bytes().collect();
        let last = chars.len() - 1;
        chars[last] = b'B';
        let noncanonical = String::from_utf8(chars)?;
        assert!(HybridVerifyingKey::from_base64url(&noncanonical).is_err());
        Ok(())
    }

    #[test]
    fn small_stack_thread_executes_keygen_sign_and_verify() -> TestResult {
        let handle = std::thread::Builder::new()
            .name("hybrid-small-stack".into())
            .stack_size(256 * 1024)
            .spawn(|| -> Result<(), CryptoError> {
                let sk = HybridSigningKey::from_seed(&[9_u8; 32])?;
                let sig = sk.try_sign_base64url(b"small-stack")?;
                verify_hybrid_signature(b"small-stack", &sig, &sk.public_key_base64url())
            })?;
        handle.join().map_err(|_| "small-stack thread panicked")??;
        Ok(())
    }
}
