// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The group suite's HPKE for joins: join and reply key pairs derived from 32-byte seeds, the
//! sealed join request and the sealed private results. The configuration is the one of the group
//! ciphersuite (`ramflux_mls::DEFAULT_SUITE`, X-Wing / HKDF-SHA384 / AES-256-GCM), through the same
//! process crypto provider as MLS.

use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{CryptoError, HpkeCiphertext, HpkeConfig, HpkeKeyPair};

use super::host::fail;
use crate::SdkError;

/// HPKE configuration of the group suite.
pub(crate) fn config() -> HpkeConfig {
    ramflux_mls::DEFAULT_SUITE.hpke_config()
}

/// The key pair of a stored 32-byte seed (`DeriveKeyPair` of the suite's KEM).
pub(crate) fn key_pair(seed: &[u8; 32]) -> Result<HpkeKeyPair, SdkError> {
    let crypto = crate::mls::process_crypto()?;
    crypto
        .crypto()
        .derive_hpke_keypair(config(), seed)
        .map_err(|error| fail("internal", format!("join key derivation {error:?}")))
}

/// The public key of a stored 32-byte seed.
pub(crate) fn public_of(seed: &[u8; 32]) -> Result<Vec<u8>, SdkError> {
    Ok(key_pair(seed)?.public)
}

/// A fresh seed and its public key.
pub(crate) fn fresh() -> Result<(Vec<u8>, [u8; 32]), SdkError> {
    let seed = super::host::random_bytes::<32>()?;
    Ok((public_of(&seed)?, seed))
}

/// Single-shot seal to `public`.
pub(crate) fn seal(
    public: &[u8],
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<HpkeCiphertext, CryptoError> {
    let crypto = crate::mls::process_crypto().map_err(|_| CryptoError::CryptoLibraryError)?;
    crypto.crypto().hpke_seal(config(), public, info, aad, plain)
}

/// Single-shot open with the key pair of `seed`.
pub(crate) fn open(
    seed: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    input: &HpkeCiphertext,
) -> Result<Vec<u8>, CryptoError> {
    let crypto = crate::mls::process_crypto().map_err(|_| CryptoError::CryptoLibraryError)?;
    let pair = crypto.crypto().derive_hpke_keypair(config(), seed)?;
    crypto.crypto().hpke_open(config(), input, &pair.private, info, aad)
}
