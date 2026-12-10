// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Branch possession bound to a verifier challenge and the client-facing TLS connection.

use super::{
    VerifiedNodeRecord, VerifiedRecord,
    validate::{bytes, reject, time},
};
use crate::{CryptoError, DeviceBranch};
use ed25519_dalek::{Signer, SigningKey};
use ramflux_protocol::{
    custody::{
        AcceptanceIssuer, AcceptancePurpose, BindingMode, BranchChallenge, BranchProofV3, Envelope,
        RelayAcceptance, object_hash, signing_bytes,
    },
    domain, encode_base64url,
};
use sha2::{Digest, Sha256};

mod verification;
pub use verification::verify_branch_proof_v3_detailed;

/// A fixed diagnostic category alongside the original cryptographic refusal.
#[derive(Debug, thiserror::Error)]
#[error("branch proof rejected ({reason})")]
pub struct BranchProofError {
    reason: &'static str,
    #[source]
    error: CryptoError,
}
impl BranchProofError {
    /// Fixed, value-free predicate name, suitable for a refusal log.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        self.reason
    }
    pub(super) const fn new(reason: &'static str, error: CryptoError) -> Self {
        Self { reason, error }
    }
    pub(super) fn into_error(self) -> CryptoError {
        self.error
    }
}

pub const MAX_BRANCH_PROOF_BYTES: usize = 8192;

/// Evidence independently obtained by the receiving verifier, never a forwarded header.
#[derive(Clone, Copy)]
pub enum ProofChannel<'a> {
    DirectExporter {
        observed_hash: &'a str,
        receiving_node: &'a VerifiedNodeRecord,
    },
    HomeRelayReceipt {
        receipt: &'a Envelope<RelayAcceptance>,
        historical_node: &'a VerifiedNodeRecord,
        current_node: &'a VerifiedNodeRecord,
    },
    NoChannelBinding {
        operator_opt_in: bool,
        receiving_node: &'a VerifiedNodeRecord,
    },
}

/// Hash exactly the 32 bytes returned by the client-facing TLS 1.3 exporter.
#[must_use]
pub fn branch_exporter_hash(exporter: &[u8; 32]) -> String {
    encode_base64url(Sha256::digest(exporter))
}

fn lifetime(issued: u64, expires: u64, now: u64) -> Result<(), CryptoError> {
    verification::lifetime(issued, expires, now, verification::Clock::Proof)
        .map_err(BranchProofError::into_error)
}
fn structure(body: &BranchProofV3) -> Result<(), CryptoError> {
    verification::structure(body).map_err(BranchProofError::into_error)
}
fn allows(node: &VerifiedNodeRecord, mode: BindingMode) -> Result<(), CryptoError> {
    if !node.envelope().body.channel_binding_modes.contains(&mode) {
        return Err(reject("branch binding mode not advertised by receiving node"));
    }
    Ok(())
}

/// Sign the v3 proof with a branch key, never the offline master or a v1 proof helper.
/// # Errors
/// Rejects malformed proof bodies, another device/epoch and excessive encoded size.
pub fn sign_branch_proof_v3(
    branch: &DeviceBranch,
    body: BranchProofV3,
) -> Result<Envelope<BranchProofV3>, CryptoError> {
    structure(&body)?;
    if branch.device_id != body.device_ref.device_id
        || branch.device_epoch != body.device_ref.device_epoch
    {
        return Err(reject("branch proof signer device mismatch"));
    }
    let signature = encode_base64url(
        branch.signing_key.sign(&signing_bytes(domain::BRANCH_PROOF_V3, &body)?).to_bytes(),
    );
    let envelope = Envelope { body, signature };
    if ramflux_protocol::canonical_json_bytes(&envelope)?.len() > MAX_BRANCH_PROOF_BYTES {
        return Err(reject("branch proof byte limit"));
    }
    Ok(envelope)
}

/// Verify possession and channel evidence against a fully verified current authority.
/// The caller must require durable authority pins and atomically consume the issued
/// challenge and proof id after this succeeds. No receipt is a substitute for that.
/// # Errors
/// Rejects stale authority, wrong signer/head/lease/capability, challenge and hop substitution.
pub fn verify_branch_proof_v3(
    authority: &VerifiedRecord,
    proof: &Envelope<BranchProofV3>,
    challenge: &BranchChallenge,
    capability: &str,
    channel: ProofChannel<'_>,
    now: u64,
) -> Result<(), CryptoError> {
    verify_branch_proof_v3_detailed(authority, proof, challenge, capability, channel, now)
        .map_err(BranchProofError::into_error)
}

/// Dedicated software proxy signer. Its seed is not a node identity, relay or account key.
/// The gateway must obtain `observed_hash` from its actual client-facing TLS connection.
/// # Errors
/// Rejects another TLS observation, unauthorized key/role/audience and expired signing leases.
pub fn sign_proxy_acceptance(
    signer: &SigningKey,
    node: &VerifiedNodeRecord,
    proof: &Envelope<BranchProofV3>,
    observed_hash: &str,
    receipt_id: String,
    now: u64,
) -> Result<Envelope<RelayAcceptance>, CryptoError> {
    let p = &proof.body;
    structure(p)?;
    lifetime(p.issued_at, p.expires_at, now)?;
    bytes(observed_hash, 32)?;
    bytes(&receipt_id, 32)?;
    time(now)?;
    if p.binding_mode != BindingMode::HomeRelayReceipt || p.transport_binding != observed_hash {
        return Err(reject("proxy must independently observe the client exporter"));
    }
    allows(node, BindingMode::HomeRelayReceipt)?;
    let public = encode_base64url(signer.verifying_key().to_bytes());
    let descriptor = node
        .envelope()
        .body
        .proxy_keys
        .iter()
        .find(|k| k.public_key == public)
        .ok_or_else(|| reject("proxy signing key not authorized by receiving node"))?;
    if node.envelope().body.revoked_proxy_key_ids.contains(&descriptor.key_id)
        || now < descriptor.not_before
        || now > descriptor.sign_until
        || !descriptor.audiences.contains(&p.audience)
    {
        return Err(reject("proxy signing role is unavailable"));
    }
    let body = RelayAcceptance {
        schema: domain::CUSTODY_RELAY_ACCEPTANCE.into(),
        version: 1,
        issuer_kind: AcceptanceIssuer::NodeProxy,
        relay_id: descriptor.proxy_id.clone(),
        relay_key_id: descriptor.key_id.clone(),
        node_identity_record_hash: node.hash().into(),
        client_exporter_hash: Some(observed_hash.into()),
        receipt_id,
        message_hash: object_hash(proof)?,
        purpose: AcceptancePurpose::BranchProof,
        audience: p.audience.clone(),
        source_device_ref: Some(p.device_ref.clone()),
        branch_certificate_hash: Some(p.certificate_hash.clone()),
        target_anchor: None,
        challenge_nonce: Some(p.challenge_nonce.clone()),
        accepted_at: now,
    };
    let signature = encode_base64url(
        signer.sign(&signing_bytes(domain::CUSTODY_RELAY_ACCEPTANCE, &body)?).to_bytes(),
    );
    Ok(Envelope { body, signature })
}
