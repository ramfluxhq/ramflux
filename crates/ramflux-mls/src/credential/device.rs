// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `0xF0D1` device credential, version 2.
//!
//! TLS-style encoding `{version = 2, account_anchor<V>, device_id<V>, device_epoch u64,
//! device_set_epoch u64, device_signing_pk[1984], cert_sig[3373], device_chain<V>}`. The
//! `device_chain` (rule V1, at most 24 KiB) is the master and branch certificate pair that ties
//! the device key to the account anchor; it is verified purely (`ramflux_crypto::custody::
//! verify_device_chain`: no clock, no directory). The device record itself is not in the
//! credential: freshness (lease, revocation) is looked up through the directory-path
//! [`DeviceAuthority`] (`authority.rs`), only where rule V allows a local check. `cert_sig` is
//! the device (branch) signing key's composite hybrid (`Ed25519 + ML-DSA-65`) signature
//! over `MLS_LEAF_CERT_V2 || u16 suite || leaf_signature_key || u16 len || anchor || u16 len ||
//! device_id || u64 device_epoch` (the two variable fields are length-prefixed so the message is
//! unambiguous), which binds the credential to exactly one leaf key and one device.

use openmls::prelude::{Credential, CredentialType};
use ramflux_crypto::custody::{
    DeviceChainCapability, HybridVerifyingKey, device_chain_principal_kind, verify_device_chain,
};
use ramflux_protocol::PrincipalKind;
use ramflux_protocol::custody::{DeviceRef, HYBRID_PUBLIC_KEY_BYTES, HYBRID_SIGNATURE_BYTES};
use ramflux_protocol::decode_base64url;
use ramflux_protocol::domain::{DEVICE_SIGNING_KEY_COMMITMENT, MLS_LEAF_CERT_V2};
use tls_codec::{DeserializeBytes, Serialize, VLBytes};

use super::VerifiedMember;
use super::authority::DeviceAuthority;
use crate::group::unix_now;
use ramflux_crypto::custody::MAX_DEVICE_CHAIN_BYTES;

use crate::{
    CREDENTIAL_TYPE_DEVICE, CREDENTIAL_VERSION, DEFAULT_SUITE_CODE, MAX_CREDENTIAL_BYTES, MlsError,
};

/// Signs the leaf certificate with the device signing key (the key itself stays in the account).
pub trait DeviceCertSigner: Send + Sync {
    /// Sign `message` with the device signing key.
    ///
    /// # Errors
    /// The key is unavailable or signing failed.
    fn sign_cert(&self, message: &[u8]) -> Result<Box<[u8; HYBRID_SIGNATURE_BYTES]>, MlsError>;
}

/// The own device identity, issued by the account (part 0b).
pub struct DeviceIdentity {
    /// Account anchor (base64url root commitment).
    pub account_anchor: String,
    /// Own device id inside the signed device set.
    pub device_id: String,
    /// Own device epoch.
    pub device_epoch: u64,
    /// Epoch of the device-set record the credential is built from.
    pub device_set_epoch: u64,
    /// Device (branch) composite hybrid signing public key.
    pub device_signing_pk: Box<[u8; HYBRID_PUBLIC_KEY_BYTES]>,
    /// Encoded V1 device chain (`ramflux_crypto::custody::encode_device_chain`).
    pub device_chain: Vec<u8>,
    /// Signer for the leaf certificate.
    pub signer: Box<dyn DeviceCertSigner>,
}

/// Decoded credential content.
pub(crate) struct DeviceCredential {
    pub(crate) account_anchor: String,
    pub(crate) device_id: String,
    pub(crate) device_epoch: u64,
    pub(crate) device_set_epoch: u64,
    pub(crate) device_signing_pk: Box<[u8; HYBRID_PUBLIC_KEY_BYTES]>,
    pub(crate) cert_sig: Box<[u8; HYBRID_SIGNATURE_BYTES]>,
    pub(crate) device_chain: Vec<u8>,
}

/// The branch capability a device credential needs (the leased `message` capability).
pub(crate) const DEVICE_CAPABILITY: &str = "message";

fn reject(what: &str) -> MlsError {
    MlsError::CredentialRejected(what.to_owned())
}

/// The bytes the device key signs for a leaf.
#[must_use]
pub fn cert_message(
    suite: u16,
    leaf_signature_key: &[u8],
    anchor: &str,
    device_id: &str,
    device_epoch: u64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        MLS_LEAF_CERT_V2.len() + 2 + leaf_signature_key.len() + anchor.len() + device_id.len() + 12,
    );
    message.extend_from_slice(MLS_LEAF_CERT_V2.as_bytes());
    message.extend_from_slice(&suite.to_be_bytes());
    message.extend_from_slice(leaf_signature_key);
    for field in [anchor.as_bytes(), device_id.as_bytes()] {
        let len = u16::try_from(field.len()).unwrap_or(u16::MAX);
        message.extend_from_slice(&len.to_be_bytes());
        message.extend_from_slice(field);
    }
    message.extend_from_slice(&device_epoch.to_be_bytes());
    message
}

impl DeviceCredential {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, MlsError> {
        let mut out = vec![CREDENTIAL_VERSION];
        out.extend_from_slice(&vl(self.account_anchor.as_bytes())?);
        out.extend_from_slice(&vl(self.device_id.as_bytes())?);
        out.extend_from_slice(&self.device_epoch.to_be_bytes());
        out.extend_from_slice(&self.device_set_epoch.to_be_bytes());
        out.extend_from_slice(self.device_signing_pk.as_slice());
        out.extend_from_slice(self.cert_sig.as_slice());
        out.extend_from_slice(&vl(&self.device_chain)?);
        Ok(out)
    }

    pub(crate) fn decode(content: &[u8]) -> Result<Self, MlsError> {
        let (version, rest) =
            content.split_first().ok_or_else(|| reject("empty device credential"))?;
        if *version != CREDENTIAL_VERSION {
            return Err(reject("device credential version"));
        }
        let (account_anchor, rest) = take_vl(rest)?;
        let (device_id, rest) = take_vl(rest)?;
        let (device_epoch, rest) = take_array::<8>(rest)?;
        let (device_set_epoch, rest) = take_array::<8>(rest)?;
        let (device_signing_pk, rest) = take_boxed_array::<HYBRID_PUBLIC_KEY_BYTES>(rest)?;
        let (cert_sig, rest) = take_boxed_array::<HYBRID_SIGNATURE_BYTES>(rest)?;
        let (device_chain, rest) = take_vl(rest)?;
        if device_chain.len() > MAX_DEVICE_CHAIN_BYTES {
            return Err(reject("device chain exceeds its byte budget"));
        }
        if !rest.is_empty() {
            return Err(reject("trailing bytes in device credential"));
        }
        let account_anchor =
            String::from_utf8(account_anchor).map_err(|_| reject("anchor is not UTF-8"))?;
        ramflux_crypto::custody::validate_native_account_anchor(&account_anchor)
            .map_err(|_| reject("account anchor"))?;
        let device_id =
            String::from_utf8(device_id).map_err(|_| reject("device id is not UTF-8"))?;
        Ok(Self {
            account_anchor,
            device_id,
            device_epoch: u64::from_be_bytes(device_epoch),
            device_set_epoch: u64::from_be_bytes(device_set_epoch),
            device_signing_pk,
            cert_sig,
            device_chain,
        })
    }

    fn member(
        &self,
        leaf_signature_key: &[u8; 32],
        principal_kind: PrincipalKind,
    ) -> VerifiedMember {
        VerifiedMember {
            root_commitment: self.account_anchor.clone(),
            device_id: self.device_id.clone(),
            device_epoch: self.device_epoch,
            device_set_epoch: self.device_set_epoch,
            device_signing_pk: self.device_signing_pk.clone(),
            leaf_sig_pk: *leaf_signature_key,
            principal_kind,
            kp_hash: None,
            leaf_index: None,
        }
    }
}

fn vl(bytes: &[u8]) -> Result<Vec<u8>, MlsError> {
    VLBytes::from(bytes.to_vec()).tls_serialize_detached().map_err(MlsError::mls)
}

fn take_vl(input: &[u8]) -> Result<(Vec<u8>, &[u8]), MlsError> {
    let (value, rest) =
        VLBytes::tls_deserialize_bytes(input).map_err(|_| reject("malformed device credential"))?;
    Ok((value.as_slice().to_vec(), rest))
}

fn take_array<const N: usize>(input: &[u8]) -> Result<([u8; N], &[u8]), MlsError> {
    let (head, rest) =
        input.split_at_checked(N).ok_or_else(|| reject("truncated device credential"))?;
    let array: [u8; N] = head.try_into().map_err(|_| reject("truncated device credential"))?;
    Ok((array, rest))
}

fn take_boxed_array<const N: usize>(input: &[u8]) -> Result<(Box<[u8; N]>, &[u8]), MlsError> {
    let (head, rest) =
        input.split_at_checked(N).ok_or_else(|| reject("truncated device credential"))?;
    let mut boxed = Box::new([0_u8; N]);
    boxed.copy_from_slice(head);
    Ok((boxed, rest))
}

/// Build the own credential for a fresh leaf signature key.
///
/// # Errors
/// [`MlsError::DeviceSetTooLarge`] when the encoded credential exceeds the cap (no truncation, no
/// fallback), or the device signer fails.
pub fn issue(
    identity: &DeviceIdentity,
    leaf_signature_key: &[u8; 32],
) -> Result<Credential, MlsError> {
    let cert_sig = identity.signer.sign_cert(&cert_message(
        DEFAULT_SUITE_CODE,
        leaf_signature_key,
        &identity.account_anchor,
        &identity.device_id,
        identity.device_epoch,
    ))?;
    let content = DeviceCredential {
        account_anchor: identity.account_anchor.clone(),
        device_id: identity.device_id.clone(),
        device_epoch: identity.device_epoch,
        device_set_epoch: identity.device_set_epoch,
        device_signing_pk: identity.device_signing_pk.clone(),
        cert_sig,
        device_chain: identity.device_chain.clone(),
    }
    .encode()?;
    if content.len() > MAX_CREDENTIAL_BYTES {
        return Err(MlsError::DeviceSetTooLarge {
            bytes: content.len(),
            max: MAX_CREDENTIAL_BYTES,
        });
    }
    Ok(Credential::new(CredentialType::Other(CREDENTIAL_TYPE_DEVICE), content))
}

/// Verify a device credential against the leaf signature key.
///
/// Pure part (always, rule V1): the certificate signature over the leaf key, then the device
/// chain (`verify_device_chain`: master and branch certificates, anchor, device id, epoch and key
/// binding, capability `message`). It reads no clock and no directory, so every receiver decides
/// a commit or Welcome identically.
///
/// Directory part (only when `authority` is given, rule V: the adding device's own
/// `KeyPackage` check, the sender's pre-seal check, the receiver's application-message check,
/// display): the head of the anchor must be known and at least as new as the credential's
/// `device_set_epoch` (else `authority_needed`: the caller fetches the custody record and
/// retries once); the device entry must be Active and not revoked, its signing-key commitment must
/// match, and its leased `message` branch key must be the credential's device key.
pub(crate) fn verify(
    authority: Option<&dyn DeviceAuthority>,
    content: &[u8],
    leaf_signature_key: &[u8; 32],
) -> Result<VerifiedMember, MlsError> {
    let credential = DeviceCredential::decode(content)?;
    let signing_key = HybridVerifyingKey::from_bytes(credential.device_signing_pk.as_slice())
        .map_err(|_| reject("device signing key"))?;
    signing_key
        .verify(
            &cert_message(
                DEFAULT_SUITE_CODE,
                leaf_signature_key,
                &credential.account_anchor,
                &credential.device_id,
                credential.device_epoch,
            ),
            credential.cert_sig.as_slice(),
        )
        .map_err(|_| reject("leaf certificate signature"))?;
    let chain = verify_device_chain(
        &credential.device_chain,
        &credential.account_anchor,
        &credential.device_id,
        credential.device_epoch,
        &credential.device_signing_pk,
        DeviceChainCapability::Message,
    )
    .map_err(|error| reject(&format!("device chain: {error}")))?;
    if let Some(authority) = authority {
        verify_directory(authority, &credential)?;
    }
    Ok(credential.member(leaf_signature_key, chain.principal_kind))
}

/// The directory path of [`verify`]: the local, clock-dependent freshness check.
fn verify_directory(
    authority: &dyn DeviceAuthority,
    credential: &DeviceCredential,
) -> Result<(), MlsError> {
    let now = unix_now()?;
    let head = authority
        .current(credential.account_anchor.as_bytes())
        .ok_or_else(|| MlsError::AuthorityNeeded(credential.account_anchor.clone()))?;
    let body = &head.envelope().body;
    if body.account_anchor != credential.account_anchor
        || body.device_set_epoch < credential.device_set_epoch
    {
        return Err(MlsError::AuthorityNeeded(credential.account_anchor.clone()));
    }
    let entry = body
        .devices
        .iter()
        .find(|entry| {
            entry.device_id == credential.device_id && entry.device_epoch == credential.device_epoch
        })
        .ok_or_else(|| reject("device is not in the device set"))?;
    if entry.status != ramflux_protocol::DeviceSetStatus::Active
        || head.revoked_ids().contains(&entry.device_id)
    {
        return Err(reject("device is revoked"));
    }
    let commitment = ramflux_crypto::blake3_256_base64url(
        DEVICE_SIGNING_KEY_COMMITMENT,
        credential.device_signing_pk.as_slice(),
    );
    if entry.signing_key_commitment != commitment {
        return Err(reject("device signing key does not match its commitment"));
    }
    let reference = DeviceRef {
        account_anchor: body.account_anchor.clone(),
        device_id: entry.device_id.clone(),
        device_epoch: entry.device_epoch,
    };
    let lease = head
        .authorize(&reference, DEVICE_CAPABILITY, now)
        .map_err(|error| reject(&format!("device lease: {error}")))?;
    if decode_base64url(&lease.branch_signing_public_key).ok().as_deref()
        != Some(credential.device_signing_pk.as_slice())
    {
        return Err(reject("device signing key is not the leased branch key"));
    }
    Ok(())
}

/// Read the identity of an already admitted leaf without re-running the authority checks (the
/// leaf was verified when it entered the group; its device may be revoked since).
pub(crate) fn describe(
    content: &[u8],
    leaf_signature_key: &[u8; 32],
) -> Result<VerifiedMember, MlsError> {
    let credential = DeviceCredential::decode(content)?;
    let principal_kind = device_chain_principal_kind(&credential.device_chain)
        .map_err(|error| reject(&format!("device chain: {error}")))?;
    Ok(credential.member(leaf_signature_key, principal_kind))
}
