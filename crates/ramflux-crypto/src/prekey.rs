// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use ramflux_protocol::encode_base64url;
use serde::{Deserialize, Serialize};
use std::fmt;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CryptoError, DeviceBranch, random_32, verify_canonical_signature};

#[derive(Clone, ZeroizeOnDrop)]
pub struct X25519KeyPair {
    pub secret: StaticSecret,
    #[zeroize(skip)]
    pub public: [u8; 32],
}

impl Zeroize for X25519KeyPair {
    fn zeroize(&mut self) {
        self.secret = StaticSecret::from([0_u8; 32]);
    }
}

impl fmt::Debug for X25519KeyPair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("X25519KeyPair")
            .field("secret", &"<redacted>")
            .field("public", &self.public)
            .finish()
    }
}

impl X25519KeyPair {
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::from_seed_ref(&seed)
    }

    /// Construct without transferring the caller's seed by value.
    #[must_use]
    pub fn from_seed_ref(seed: &[u8; 32]) -> Self {
        let secret = StaticSecret::from(*seed);
        let public = X25519PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    /// # Errors
    /// Returns an error when the operating system CSPRNG cannot provide fresh key material.
    pub fn random() -> Result<Self, CryptoError> {
        Ok(Self::from_seed(random_32()?))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrekeyBundle {
    #[serde(default = "prekey_schema")]
    pub schema: String,
    #[serde(default)]
    pub identity_commitment: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub device_epoch: u64,
    #[serde(default)]
    pub device_identity_key_id: String,
    #[serde(default)]
    pub device_identity_ed25519_public: String,
    #[serde(default)]
    pub device_agreement_x25519_public: [u8; 32],
    pub identity_key: [u8; 32],
    pub signed_prekey_id: String,
    #[serde(default)]
    pub signed_prekey_x25519_public: [u8; 32],
    pub signed_prekey: [u8; 32],
    #[serde(default)]
    pub signed_prekey_created_at: i64,
    #[serde(default)]
    pub signed_prekey_expires_at: i64,
    #[serde(default)]
    pub one_time_prekey_ids: Vec<String>,
    #[serde(default)]
    pub one_time_prekey_x25519_public: Vec<[u8; 32]>,
    pub one_time_prekey_id: Option<String>,
    pub one_time_prekey: Option<[u8; 32]>,
    #[serde(default)]
    pub prekey_bundle_counter: u64,
    #[serde(default)]
    pub capability_scope: Vec<String>,
    #[serde(default)]
    pub signature_by_device_identity: String,
    #[serde(default)]
    pub signature_by_lineage: String,
    pub signature: String,
}

#[derive(Serialize)]
struct PrekeyBundleSigningBody<'a> {
    schema: &'a str,
    identity_commitment: &'a str,
    device_id: &'a str,
    device_epoch: u64,
    device_identity_key_id: &'a str,
    device_identity_ed25519_public: &'a str,
    device_agreement_x25519_public: &'a str,
    signed_prekey_id: &'a str,
    signed_prekey_x25519_public: &'a str,
    signed_prekey_created_at: i64,
    signed_prekey_expires_at: i64,
    one_time_prekey_ids: &'a [String],
    one_time_prekey_x25519_public: &'a [String],
    prekey_bundle_counter: u64,
    capability_scope: &'a [String],
}

/// # Errors
/// Returns an error when the prekey bundle signing body cannot be canonicalized.
pub fn create_prekey_bundle(
    device_branch: &DeviceBranch,
    identity_key: &X25519KeyPair,
    signed_prekey_id: &str,
    signed_prekey: &X25519KeyPair,
    one_time_prekey_id: Option<String>,
    one_time_prekey: Option<[u8; 32]>,
) -> Result<PrekeyBundle, CryptoError> {
    if device_branch.is_custody() {
        return create_custody_prekey_bundle(
            device_branch,
            identity_key,
            signed_prekey_id,
            signed_prekey,
            one_time_prekey_id,
            one_time_prekey,
        );
    }
    create_prekey_bundle_with_lineage(
        device_branch,
        &device_branch.signing_key,
        identity_key,
        signed_prekey_id,
        signed_prekey,
        one_time_prekey_id,
        one_time_prekey,
    )
}

/// # Errors
/// Returns an error when the canonical prekey bundle body cannot be signed.
#[allow(clippy::too_many_arguments)]
pub fn create_prekey_bundle_with_lineage(
    device_branch: &DeviceBranch,
    lineage_signing_key: &SigningKey,
    identity_key: &X25519KeyPair,
    signed_prekey_id: &str,
    signed_prekey: &X25519KeyPair,
    one_time_prekey_id: Option<String>,
    one_time_prekey: Option<[u8; 32]>,
) -> Result<PrekeyBundle, CryptoError> {
    let one_time_prekey_ids = one_time_prekey_id.clone().into_iter().collect::<Vec<_>>();
    let one_time_prekey_x25519_public =
        one_time_prekey.iter().copied().map(encode_base64url).collect::<Vec<_>>();
    let body = PrekeyBundleSigningBody {
        schema: ramflux_protocol::domain::X3DH_PREKEY_BUNDLE,
        identity_commitment: &device_branch.principal_id,
        device_id: &device_branch.device_id,
        device_epoch: device_branch.device_epoch,
        device_identity_key_id: &format!("device:{}", device_branch.device_id),
        device_identity_ed25519_public: &encode_base64url(
            device_branch.signing_key.verifying_key().to_bytes(),
        ),
        device_agreement_x25519_public: &encode_base64url(identity_key.public),
        signed_prekey_id,
        signed_prekey_x25519_public: &encode_base64url(signed_prekey.public),
        signed_prekey_created_at: 0,
        signed_prekey_expires_at: 0,
        one_time_prekey_ids: &one_time_prekey_ids,
        one_time_prekey_x25519_public: &one_time_prekey_x25519_public,
        prekey_bundle_counter: 0,
        capability_scope: &["dm.x3dh".to_owned()],
    };
    let canonical = ramflux_protocol::canonical_json_bytes(&body)?;
    let signature_by_device_identity =
        encode_base64url(device_branch.signing_key.sign(&canonical).to_bytes());
    let signature_by_lineage = encode_base64url(lineage_signing_key.sign(&canonical).to_bytes());
    Ok(PrekeyBundle {
        schema: ramflux_protocol::domain::X3DH_PREKEY_BUNDLE.to_owned(),
        identity_commitment: device_branch.principal_id.clone(),
        device_id: device_branch.device_id.clone(),
        device_epoch: device_branch.device_epoch,
        device_identity_key_id: format!("device:{}", device_branch.device_id),
        device_identity_ed25519_public: encode_base64url(
            device_branch.signing_key.verifying_key().to_bytes(),
        ),
        device_agreement_x25519_public: identity_key.public,
        identity_key: identity_key.public,
        signed_prekey_id: signed_prekey_id.to_owned(),
        signed_prekey_x25519_public: signed_prekey.public,
        signed_prekey: signed_prekey.public,
        signed_prekey_created_at: 0,
        signed_prekey_expires_at: 0,
        one_time_prekey_ids,
        one_time_prekey_x25519_public: one_time_prekey.iter().copied().collect(),
        one_time_prekey_id,
        one_time_prekey,
        prekey_bundle_counter: 0,
        capability_scope: vec!["dm.x3dh".to_owned()],
        signature_by_device_identity: signature_by_device_identity.clone(),
        signature_by_lineage,
        signature: signature_by_device_identity,
    })
}

/// # Errors
/// Returns an error when validation, serialization, storage, or state checks fail.
pub fn verify_prekey_bundle(
    device_public_key: &VerifyingKey,
    bundle: &PrekeyBundle,
) -> Result<(), CryptoError> {
    verify_prekey_bundle_with_lineage(device_public_key, device_public_key, bundle)
}

/// # Errors
/// Returns an error when either the device identity signature or lineage signature fails.
pub fn verify_prekey_bundle_with_lineage(
    device_public_key: &VerifyingKey,
    lineage_public_key: &VerifyingKey,
    bundle: &PrekeyBundle,
) -> Result<(), CryptoError> {
    let one_time_prekey_x25519_public = if bundle.one_time_prekey_x25519_public.is_empty() {
        bundle.one_time_prekey.iter().copied().map(encode_base64url).collect::<Vec<_>>()
    } else {
        bundle
            .one_time_prekey_x25519_public
            .iter()
            .copied()
            .map(encode_base64url)
            .collect::<Vec<_>>()
    };
    let one_time_prekey_ids = if bundle.one_time_prekey_ids.is_empty() {
        bundle.one_time_prekey_id.clone().into_iter().collect::<Vec<_>>()
    } else {
        bundle.one_time_prekey_ids.clone()
    };
    let body = PrekeyBundleSigningBody {
        schema: &bundle.schema,
        identity_commitment: &bundle.identity_commitment,
        device_id: &bundle.device_id,
        device_epoch: bundle.device_epoch,
        device_identity_key_id: &bundle.device_identity_key_id,
        device_identity_ed25519_public: &bundle.device_identity_ed25519_public,
        device_agreement_x25519_public: &encode_base64url(bundle.device_agreement_x25519_public),
        signed_prekey_id: &bundle.signed_prekey_id,
        signed_prekey_x25519_public: &encode_base64url(bundle.signed_prekey_x25519_public),
        signed_prekey_created_at: bundle.signed_prekey_created_at,
        signed_prekey_expires_at: bundle.signed_prekey_expires_at,
        one_time_prekey_ids: &one_time_prekey_ids,
        one_time_prekey_x25519_public: &one_time_prekey_x25519_public,
        prekey_bundle_counter: bundle.prekey_bundle_counter,
        capability_scope: &bundle.capability_scope,
    };
    let canonical = ramflux_protocol::canonical_json_bytes(&body)?;
    let device_signature = if bundle.signature_by_device_identity.is_empty() {
        &bundle.signature
    } else {
        &bundle.signature_by_device_identity
    };
    verify_canonical_signature(
        &canonical,
        device_signature,
        &encode_base64url(device_public_key.to_bytes()),
    )?;
    verify_canonical_signature(
        &canonical,
        &bundle.signature_by_lineage,
        &encode_base64url(lineage_public_key.to_bytes()),
    )
}

/// Build and hybrid-sign a born-v3 [`PrekeyBundle`] bound to the branch's 1,984-byte composite
/// hybrid public key and 3,373-byte composite hybrid signature.
///
/// # Errors
/// Returns an error when canonicalization or hybrid signing fails.
pub fn create_custody_prekey_bundle(
    device_branch: &DeviceBranch,
    identity_key: &X25519KeyPair,
    signed_prekey_id: &str,
    signed_prekey: &X25519KeyPair,
    one_time_prekey_id: Option<String>,
    one_time_prekey: Option<[u8; 32]>,
) -> Result<PrekeyBundle, CryptoError> {
    let hybrid = device_branch.hybrid_signing_key()?;
    let public = hybrid.public_key_base64url();
    let one_time_prekey_ids = one_time_prekey_id.clone().into_iter().collect::<Vec<_>>();
    let one_time_prekey_x25519_public =
        one_time_prekey.iter().copied().map(encode_base64url).collect::<Vec<_>>();
    let body = PrekeyBundleSigningBody {
        schema: ramflux_protocol::domain::X3DH_PREKEY_BUNDLE,
        identity_commitment: &device_branch.principal_id,
        device_id: &device_branch.device_id,
        device_epoch: device_branch.device_epoch,
        device_identity_key_id: &format!("device:{}", device_branch.device_id),
        device_identity_ed25519_public: &public,
        device_agreement_x25519_public: &encode_base64url(identity_key.public),
        signed_prekey_id,
        signed_prekey_x25519_public: &encode_base64url(signed_prekey.public),
        signed_prekey_created_at: 0,
        signed_prekey_expires_at: 0,
        one_time_prekey_ids: &one_time_prekey_ids,
        one_time_prekey_x25519_public: &one_time_prekey_x25519_public,
        prekey_bundle_counter: 0,
        capability_scope: &["dm.x3dh".to_owned()],
    };
    let canonical = ramflux_protocol::canonical_json_bytes(&body)?;
    let signature = hybrid.try_sign_base64url(&canonical)?;
    Ok(PrekeyBundle {
        schema: ramflux_protocol::domain::X3DH_PREKEY_BUNDLE.to_owned(),
        identity_commitment: device_branch.principal_id.clone(),
        device_id: device_branch.device_id.clone(),
        device_epoch: device_branch.device_epoch,
        device_identity_key_id: format!("device:{}", device_branch.device_id),
        device_identity_ed25519_public: public,
        device_agreement_x25519_public: identity_key.public,
        identity_key: identity_key.public,
        signed_prekey_id: signed_prekey_id.to_owned(),
        signed_prekey_x25519_public: signed_prekey.public,
        signed_prekey: signed_prekey.public,
        signed_prekey_created_at: 0,
        signed_prekey_expires_at: 0,
        one_time_prekey_ids,
        one_time_prekey_x25519_public: one_time_prekey.iter().copied().collect(),
        one_time_prekey_id,
        one_time_prekey,
        prekey_bundle_counter: 0,
        capability_scope: vec!["dm.x3dh".to_owned()],
        signature_by_device_identity: signature.clone(),
        signature_by_lineage: signature.clone(),
        signature,
    })
}

/// Strictly verify a born-v3 [`PrekeyBundle`] under a 1,984-byte composite hybrid branch public
/// key (`Ed25519 + ML-DSA-65`). Classical 32B/64B keys or signatures are rejected.
///
/// # Errors
/// Returns an error when key parsing, canonicalization, or hybrid signature verification fails.
pub fn verify_custody_prekey_bundle(
    hybrid_public_key_base64url: &str,
    bundle: &PrekeyBundle,
) -> Result<(), CryptoError> {
    let vk = crate::custody::HybridVerifyingKey::from_base64url(hybrid_public_key_base64url)?;
    let one_time_prekey_x25519_public = if bundle.one_time_prekey_x25519_public.is_empty() {
        bundle.one_time_prekey.iter().copied().map(encode_base64url).collect::<Vec<_>>()
    } else {
        bundle
            .one_time_prekey_x25519_public
            .iter()
            .copied()
            .map(encode_base64url)
            .collect::<Vec<_>>()
    };
    let one_time_prekey_ids = if bundle.one_time_prekey_ids.is_empty() {
        bundle.one_time_prekey_id.clone().into_iter().collect::<Vec<_>>()
    } else {
        bundle.one_time_prekey_ids.clone()
    };
    let body = PrekeyBundleSigningBody {
        schema: &bundle.schema,
        identity_commitment: &bundle.identity_commitment,
        device_id: &bundle.device_id,
        device_epoch: bundle.device_epoch,
        device_identity_key_id: &bundle.device_identity_key_id,
        device_identity_ed25519_public: &bundle.device_identity_ed25519_public,
        device_agreement_x25519_public: &encode_base64url(bundle.device_agreement_x25519_public),
        signed_prekey_id: &bundle.signed_prekey_id,
        signed_prekey_x25519_public: &encode_base64url(bundle.signed_prekey_x25519_public),
        signed_prekey_created_at: bundle.signed_prekey_created_at,
        signed_prekey_expires_at: bundle.signed_prekey_expires_at,
        one_time_prekey_ids: &one_time_prekey_ids,
        one_time_prekey_x25519_public: &one_time_prekey_x25519_public,
        prekey_bundle_counter: bundle.prekey_bundle_counter,
        capability_scope: &bundle.capability_scope,
    };
    let canonical = ramflux_protocol::canonical_json_bytes(&body)?;
    let device_signature = if bundle.signature_by_device_identity.is_empty() {
        &bundle.signature
    } else {
        &bundle.signature_by_device_identity
    };
    vk.verify_base64url(&canonical, device_signature)?;
    vk.verify_base64url(&canonical, &bundle.signature_by_lineage)
}

fn prekey_schema() -> String {
    ramflux_protocol::domain::X3DH_PREKEY_BUNDLE.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_rfc7748_alice_bob_golden() -> Result<(), Box<dyn std::error::Error>> {
        let alice = X25519KeyPair::from_seed(
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")?
                .try_into()
                .map_err(|_| "invalid Alice seed length")?,
        );
        let bob = X25519KeyPair::from_seed(
            hex::decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")?
                .try_into()
                .map_err(|_| "invalid Bob seed length")?,
        );
        assert_eq!(
            hex::encode(alice.public),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            hex::encode(bob.public),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let expected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        assert_eq!(
            hex::encode(alice.secret.diffie_hellman(&X25519PublicKey::from(bob.public)).as_bytes()),
            expected
        );
        assert_eq!(
            hex::encode(bob.secret.diffie_hellman(&X25519PublicKey::from(alice.public)).as_bytes()),
            expected
        );
        Ok(())
    }
}
