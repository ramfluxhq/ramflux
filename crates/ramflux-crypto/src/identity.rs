// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use ed25519_dalek::{SigningKey, VerifyingKey};
use ramflux_protocol::{decode_base64url, encode_base64url};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, verify_canonical_signature};

#[derive(Clone, Eq, PartialEq)]
pub struct IdentityRoot {
    pub principal_id: String,
    pub root_key_id: String,
    pub signing_key: SigningKey,
}

impl fmt::Debug for IdentityRoot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityRoot")
            .field("principal_id", &self.principal_id)
            .field("root_key_id", &self.root_key_id)
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

impl Zeroize for IdentityRoot {
    fn zeroize(&mut self) {
        self.signing_key = SigningKey::from_bytes(&[0_u8; 32]);
    }
}

impl Drop for IdentityRoot {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IdentityRoot {}

#[derive(Clone)]
pub struct DeviceBranch {
    pub principal_id: String,
    pub device_id: String,
    pub device_epoch: u64,
    pub signing_key: SigningKey,
    custody_seed: Option<Box<Zeroizing<[u8; 32]>>>,
    hybrid_key: Option<Box<crate::custody::HybridSigningKey>>,
}

impl PartialEq for DeviceBranch {
    fn eq(&self, other: &Self) -> bool {
        self.principal_id == other.principal_id
            && self.device_id == other.device_id
            && self.device_epoch == other.device_epoch
            && self.signing_key == other.signing_key
            && self.custody_seed == other.custody_seed
    }
}

impl Eq for DeviceBranch {}

impl fmt::Debug for DeviceBranch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceBranch")
            .field("principal_id", &self.principal_id)
            .field("device_id", &self.device_id)
            .field("device_epoch", &self.device_epoch)
            .field("signing_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Zeroize for DeviceBranch {
    fn zeroize(&mut self) {
        self.signing_key = SigningKey::from_bytes(&[0_u8; 32]);
        if let Some(seed) = &mut self.custody_seed {
            (**seed).zeroize();
        }
        self.custody_seed = None;
        self.hybrid_key = None;
    }
}

impl Drop for DeviceBranch {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DeviceBranch {}

impl DeviceBranch {
    /// Whether this branch carries a born-v3 32-byte composite hybrid custody seed.
    #[must_use]
    pub const fn is_custody(&self) -> bool {
        self.custody_seed.is_some()
    }

    /// Canonical unpadded base64url public key advertised for this branch:
    /// 2,646-char (1,984-byte) composite `Ed25519 + ML-DSA-65` key when [`Self::is_custody`],
    /// or 43-char (32-byte) `Ed25519` key for legacy non-custody synthetic branches.
    #[must_use]
    pub fn public_key_base64url(&self) -> String {
        if let Some(hybrid) = &self.hybrid_key {
            hybrid.public_key_base64url()
        } else {
            encode_base64url(self.signing_key.verifying_key().to_bytes())
        }
    }

    /// Deterministically sign `message` with this branch's authority key:
    /// 4,498-char (3,373-byte) composite `Ed25519 + ML-DSA-65` signature when [`Self::is_custody`],
    /// or 86-char (64-byte) `Ed25519` signature for legacy non-custody synthetic branches.
    #[must_use]
    pub fn sign_infallible_base64url(&self, message: &[u8]) -> String {
        if let Some(hybrid) = &self.hybrid_key {
            hybrid.sign_infallible_base64url(message)
        } else {
            use ed25519_dalek::Signer as _;
            encode_base64url(self.signing_key.sign(message).to_bytes())
        }
    }

    /// Zeroizing 32-byte authority seed for born-v3 hybrid custody derivation.
    ///
    /// # Errors
    /// Rejects legacy v1 non-custody device branches that lack a 32-byte custody authority seed.
    pub fn authority_seed(&self) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        self.custody_seed
            .as_deref()
            .cloned()
            .ok_or(CryptoError::IdentityAuthority("device branch is not a born-v3 custody branch"))
    }

    /// Expand the born-v3 composite `Ed25519 + ML-DSA-65` signing key from this branch's seed.
    ///
    /// # Errors
    /// Rejects non-custody device branches or HKDF expansion failure.
    pub fn hybrid_signing_key(&self) -> Result<crate::custody::HybridSigningKey, CryptoError> {
        if let Some(hybrid) = &self.hybrid_key {
            return Ok((**hybrid).clone());
        }
        let seed = self.authority_seed()?;
        crate::custody::HybridSigningKey::from_seed(&seed)
    }

    /// Raw 1,984-byte composite hybrid public key (`ed25519_pk[32] || mldsa65_pk[1952]`).
    ///
    /// # Errors
    /// Rejects non-custody device branches.
    pub fn hybrid_public_key_bytes(
        &self,
    ) -> Result<Box<[u8; ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BYTES]>, CryptoError> {
        let mut out = Box::new([0_u8; ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BYTES]);
        if let Some(hybrid) = &self.hybrid_key {
            out.copy_from_slice(hybrid.public_key_bytes());
        } else {
            let sk = self.hybrid_signing_key()?;
            out.copy_from_slice(sk.public_key_bytes());
        }
        Ok(out)
    }

    /// Canonical unpadded base64url 1,984-byte composite hybrid public key (2,646 chars).
    ///
    /// # Errors
    /// Rejects non-custody device branches.
    pub fn hybrid_public_key(&self) -> Result<String, CryptoError> {
        if let Some(hybrid) = &self.hybrid_key {
            return Ok(hybrid.public_key_base64url());
        }
        Ok(self.hybrid_signing_key()?.public_key_base64url())
    }

    /// Sign `message` with the born-v3 composite `Ed25519 + ML-DSA-65` branch key (4,498 chars).
    ///
    /// # Errors
    /// Rejects non-custody device branches or `ML-DSA-65` signing failure.
    pub fn sign_hybrid(&self, message: &[u8]) -> Result<String, CryptoError> {
        if let Some(hybrid) = &self.hybrid_key {
            return hybrid.try_sign_base64url(message);
        }
        self.hybrid_signing_key()?.try_sign_base64url(message)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BranchProofDocument {
    pub proof_id: String,
    pub principal_id: String,
    pub device_id: String,
    pub device_epoch: u64,
    pub audience: String,
    pub capability_scope: Vec<String>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_binding: Option<ramflux_protocol::DeviceKeyBinding>,
}

/// # Errors
/// Returns an error when the public key is not valid base64url or ed25519 bytes.
pub fn verifying_key_from_base64url(value: &str) -> Result<VerifyingKey, CryptoError> {
    let public_key_bytes = decode_base64url(value)?;
    let public_key_array: [u8; 32] = public_key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKeyLength(public_key_bytes.len()))?;
    VerifyingKey::from_bytes(&public_key_array).map_err(|_err| CryptoError::VerifyFailed)
}

#[must_use]
pub fn create_identity_root(principal_id: &str, mut seed: [u8; 32]) -> IdentityRoot {
    let signing_key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    IdentityRoot {
        principal_id: principal_id.to_owned(),
        root_key_id: format!("root:{principal_id}"),
        signing_key,
    }
}

#[must_use]
pub fn create_device_branch(
    principal_id: &str,
    device_id: &str,
    device_epoch: u64,
    mut seed: [u8; 32],
) -> DeviceBranch {
    let branch = create_device_branch_from_seed(principal_id, device_id, device_epoch, &seed);
    seed.zeroize();
    branch
}

/// Build a device branch without transferring the caller's seed by value.
#[must_use]
pub fn create_device_branch_from_seed(
    principal_id: &str,
    device_id: &str,
    device_epoch: u64,
    seed: &[u8; 32],
) -> DeviceBranch {
    DeviceBranch {
        principal_id: principal_id.to_owned(),
        device_id: device_id.to_owned(),
        device_epoch,
        signing_key: SigningKey::from_bytes(seed),
        custody_seed: None,
        hybrid_key: None,
    }
}

/// Build a born-v3 device branch whose classical media `signing_key` matches the `Ed25519`
/// component of its composite hybrid custody public key while retaining the 32-byte authority seed.
#[must_use]
pub fn create_custody_device_branch(
    principal_id: &str,
    device_id: &str,
    device_epoch: u64,
    mut seed: [u8; 32],
) -> DeviceBranch {
    let branch =
        create_custody_device_branch_from_seed(principal_id, device_id, device_epoch, &seed);
    seed.zeroize();
    branch
}

/// Borrowed-seed constructor for [`create_custody_device_branch`].
#[must_use]
pub fn create_custody_device_branch_from_seed(
    principal_id: &str,
    device_id: &str,
    device_epoch: u64,
    seed: &[u8; 32],
) -> DeviceBranch {
    let hybrid = crate::custody::HybridSigningKey::from_seed_infallible(seed);
    let signing_key = hybrid.ed25519_signing_key().clone();
    DeviceBranch {
        principal_id: principal_id.to_owned(),
        device_id: device_id.to_owned(),
        device_epoch,
        signing_key,
        custody_seed: Some(Box::new(Zeroizing::new(*seed))),
        hybrid_key: Some(Box::new(hybrid)),
    }
}

/// Verify a bound v2 document. This does not compare advertised keys.
/// Live key authority requires `verify_root_bound_branch_proof` and an authenticated device set.
/// # Errors
/// Rejects invalid signatures, audience, expiry or capabilities.
pub fn verify_branch_proof(
    root_public_key: &VerifyingKey,
    proof: &BranchProofDocument,
    audience: &str,
    required_capability: &str,
    now: i64,
) -> Result<(), CryptoError> {
    if proof.audience != audience || proof.expires_at < now {
        return Err(CryptoError::VerifyFailed);
    }
    if !proof.capability_scope.iter().any(|capability| capability == required_capability) {
        return Err(CryptoError::VerifyFailed);
    }
    let canonical = crate::branch_proof_signing_bytes(proof)?;
    verify_canonical_signature(
        &canonical,
        &proof.signature,
        &encode_base64url(root_public_key.to_bytes()),
    )
}

/// Authenticated source and verification context for admitting a branch proof once.
#[derive(Clone, Copy)]
pub struct BranchProofAdmission<'a> {
    pub source: &'a crate::RootQualifiedDeviceRef,
    pub root_public_key: &'a VerifyingKey,
    pub proof: &'a BranchProofDocument,
    pub audience: &'a str,
    pub required_capability: &'a str,
    pub now: i64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceRevocationReplayGuard {
    revoked_devices: BTreeSet<crate::RootQualifiedDeviceRef>,
    seen_proofs: BTreeSet<(crate::RootQualifiedDeviceRef, String)>,
}

impl DeviceRevocationReplayGuard {
    #[must_use]
    pub const fn new() -> Self {
        Self { revoked_devices: BTreeSet::new(), seen_proofs: BTreeSet::new() }
    }

    pub fn revoke_device(&mut self, device: &crate::RootQualifiedDeviceRef) {
        self.revoked_devices.insert(device.clone());
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn accept_branch_proof(
        &mut self,
        admission: BranchProofAdmission<'_>,
    ) -> Result<(), CryptoError> {
        let BranchProofAdmission {
            source,
            root_public_key,
            proof,
            audience,
            required_capability,
            now,
        } = admission;
        if source.root_commitment() != crate::identity_root_commitment(root_public_key)
            || source.device_id() != proof.device_id
        {
            return Err(CryptoError::VerifyFailed);
        }
        verify_branch_proof(root_public_key, proof, audience, required_capability, now)?;
        if self.revoked_devices.contains(source) {
            return Err(CryptoError::DeviceRevoked);
        }
        if !self.seen_proofs.insert((source.clone(), proof.proof_id.clone())) {
            return Err(CryptoError::BranchProofReplay);
        }
        Ok(())
    }
}
