// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! ML-KEM-768 half of the hybrid committed SAS (FIPS 203, RustCrypto `ml-kem`).
//! The initiator owns a decapsulation seed and offers its encapsulation key; the responder
//! encapsulates to the offered key before it commits. Secrets are memory-only and zeroized.
use super::hpke::SeededCsPrng;
use crate::CryptoError;
use ml_kem::array::Array;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, Encapsulate, Key, KeyExport, Seed};
use ramflux_protocol::custody::pairing::kem::{
    ML_KEM_768_CIPHERTEXT_BYTES, ML_KEM_768_ENCAPSULATION_KEY_BYTES,
};
use ramflux_protocol::{decode_base64url, encode_base64url};
use zeroize::{Zeroize, Zeroizing};

/// Role-bound ML-KEM material handed to [`super::commit`] by move.
pub enum PairingKem {
    Initiator(InitiatorKem),
    Responder(ResponderKem),
}

/// Initiator key pair: the 64-byte FIPS 203 seed (d ‖ z) and the public encapsulation key.
pub struct InitiatorKem {
    seed: Zeroizing<[u8; 64]>,
    encapsulation_key: Vec<u8>,
}

/// Responder encapsulation to the offered key: the 32-byte shared secret, the ciphertext,
/// and the exact offered key it was encapsulated to (checked against the revealed context).
pub struct ResponderKem {
    shared: Zeroizing<[u8; 32]>,
    ciphertext: Vec<u8>,
    offered_key: Vec<u8>,
}

impl PairingKem {
    /// Fresh initiator key pair from the OS CSPRNG.
    /// # Errors
    /// Returns `RandomUnavailable` when the CSPRNG cannot fill the seed.
    pub fn initiator() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0_u8; 64]);
        getrandom::fill(seed.as_mut())
            .map_err(|error| CryptoError::RandomUnavailable(error.to_string()))?;
        Ok(Self::Initiator(InitiatorKem::from_seed(seed)))
    }

    /// Encapsulate to the initiator key received in clear in the context offer.
    /// The key must pass the FIPS 203 §7.2 encapsulation-key check.
    /// # Errors
    /// Refuses a noncanonical/wrong-length key, a key failing the modulus check, or no entropy.
    pub fn responder(offered_key: &str) -> Result<Self, CryptoError> {
        let offered_key = decode_exact(offered_key, ML_KEM_768_ENCAPSULATION_KEY_BYTES, "kem_key")?;
        let encoded = Key::<EncapsulationKey>::try_from(offered_key.as_slice())
            .map_err(|_| CryptoError::Pairing("kem_key"))?;
        let key = EncapsulationKey::new(&encoded).map_err(|_| CryptoError::Pairing("kem_key"))?;
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(seed.as_mut())
            .map_err(|error| CryptoError::RandomUnavailable(error.to_string()))?;
        let mut rng = SeededCsPrng::from_seed(&seed);
        seed.zeroize();
        let (ciphertext, mut shared_key) = key.encapsulate_with_rng(&mut rng);
        let mut shared = Zeroizing::new([0_u8; 32]);
        shared.copy_from_slice(shared_key.as_slice());
        shared_key.as_mut_slice().zeroize();
        Ok(Self::Responder(ResponderKem {
            shared,
            ciphertext: ciphertext.as_slice().to_vec(),
            offered_key,
        }))
    }

    /// The share this role commits in its role context (base64url).
    #[must_use]
    pub fn committed_share(&self) -> ramflux_protocol::custody::pairing::KemShare {
        use ramflux_protocol::custody::pairing::KemShare;
        match self {
            Self::Initiator(kem) => {
                KemShare::EncapsulationKey(encode_base64url(&kem.encapsulation_key))
            }
            Self::Responder(kem) => KemShare::Ciphertext(encode_base64url(&kem.ciphertext)),
        }
    }

    pub(super) fn role(&self) -> super::PairingRole {
        match self {
            Self::Initiator(_) => super::PairingRole::Initiator,
            Self::Responder(_) => super::PairingRole::Responder,
        }
    }

    /// The initiator encapsulation key for the clear context offer.
    pub(super) fn offer_key(&self) -> Option<String> {
        match self {
            Self::Initiator(kem) => Some(encode_base64url(&kem.encapsulation_key)),
            Self::Responder(_) => None,
        }
    }

    /// ML-KEM shared secret against the peer's revealed share.
    /// The responder refuses a revealed initiator key that differs from the offered key.
    pub(super) fn shared_secret(
        &self,
        peer: &ramflux_protocol::custody::pairing::KemShare,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        match self {
            Self::Initiator(kem) => {
                let ciphertext = peer.ciphertext().ok_or(CryptoError::Pairing("kem"))?;
                kem.decapsulate(ciphertext)
            }
            Self::Responder(kem) => {
                let revealed = peer.encapsulation_key().ok_or(CryptoError::Pairing("kem"))?;
                let revealed =
                    decode_exact(revealed, ML_KEM_768_ENCAPSULATION_KEY_BYTES, "kem_key")?;
                if revealed != kem.offered_key {
                    return Err(CryptoError::Pairing("WrongContext"));
                }
                Ok(kem.shared.clone())
            }
        }
    }

    /// Wipe the seed or shared secret; public bytes stay for diagnostics-free comparison.
    pub(super) fn cleanup(&mut self) {
        match self {
            Self::Initiator(kem) => kem.seed.zeroize(),
            Self::Responder(kem) => kem.shared.zeroize(),
        }
    }

    #[cfg(test)]
    pub(super) fn is_wiped(&self) -> bool {
        match self {
            Self::Initiator(kem) => kem.seed.iter().all(|byte| *byte == 0),
            Self::Responder(kem) => kem.shared.iter().all(|byte| *byte == 0),
        }
    }
}

impl InitiatorKem {
    fn from_seed(seed: Zeroizing<[u8; 64]>) -> Self {
        let key = DecapsulationKey::from_seed(Seed::from(*seed));
        let encapsulation_key = key.encapsulation_key().to_bytes().as_slice().to_vec();
        Self { seed, encapsulation_key }
    }

    fn decapsulate(&self, ciphertext: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let ciphertext = decode_exact(ciphertext, ML_KEM_768_CIPHERTEXT_BYTES, "kem_ciphertext")?;
        let ciphertext = Ciphertext::try_from(ciphertext.as_slice())
            .map_err(|_| CryptoError::Pairing("kem_ciphertext"))?;
        let mut seed: Seed = Array::from(*self.seed);
        let key = DecapsulationKey::from_seed(seed);
        seed.as_mut_slice().zeroize();
        // FIPS 203 implicit rejection: a tampered ciphertext yields an unrelated secret,
        // so the SAS and both confirmation MACs fail instead of a distinguishable error.
        let mut shared_key = key.decapsulate(&ciphertext);
        let mut shared = Zeroizing::new([0_u8; 32]);
        shared.copy_from_slice(shared_key.as_slice());
        shared_key.as_mut_slice().zeroize();
        Ok(shared)
    }
}

/// Deterministic constructors for KATs and fixture-bound tests only.
#[cfg(test)]
impl PairingKem {
    pub(super) fn initiator_from_seed(seed: [u8; 64]) -> Self {
        Self::Initiator(InitiatorKem::from_seed(Zeroizing::new(seed)))
    }

    pub(super) fn responder_from_seed(
        offered_key: &str,
        seed: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        let offered_key = decode_exact(offered_key, ML_KEM_768_ENCAPSULATION_KEY_BYTES, "kem_key")?;
        let encoded = Key::<EncapsulationKey>::try_from(offered_key.as_slice())
            .map_err(|_| CryptoError::Pairing("kem_key"))?;
        let key = EncapsulationKey::new(&encoded).map_err(|_| CryptoError::Pairing("kem_key"))?;
        let (ciphertext, shared_key) = key.encapsulate_with_rng(&mut SeededCsPrng::from_seed(seed));
        let mut shared = Zeroizing::new([0_u8; 32]);
        shared.copy_from_slice(shared_key.as_slice());
        Ok(Self::Responder(ResponderKem {
            shared,
            ciphertext: ciphertext.as_slice().to_vec(),
            offered_key,
        }))
    }

    pub(super) fn shared_for_test(
        &self,
        peer: &ramflux_protocol::custody::pairing::KemShare,
    ) -> Result<[u8; 32], CryptoError> {
        Ok(*self.shared_secret(peer)?)
    }
}

fn decode_exact(value: &str, length: usize, field: &'static str) -> Result<Vec<u8>, CryptoError> {
    let bytes = decode_base64url(value).map_err(|_| CryptoError::Pairing(field))?;
    if bytes.len() != length || encode_base64url(&bytes) != value {
        return Err(CryptoError::Pairing(field));
    }
    Ok(bytes)
}
