// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Predicate diagnostics for the shared branch proof verifier, preserving its original errors.
use super::{BranchProofError, MAX_BRANCH_PROOF_BYTES, ProofChannel};
use crate::{
    CryptoError,
    custody::{
        VerifiedNodeRecord, VerifiedRecord,
        validate::{
            bytes, ed25519_key, ed25519_signature, id, key, positive, reject, signature, time,
        },
    },
};
use ramflux_protocol::{
    custody::{
        AcceptanceIssuer, AcceptancePurpose, BindingMode, BranchChallenge, BranchProofV3,
        CLOCK_SKEW_SECONDS, Envelope, RelayAcceptance, object_hash,
    },
    domain,
};

type Checked<T> = Result<T, BranchProofError>;
trait Predicate<T> {
    fn predicate(self, reason: &'static str) -> Checked<T>;
}
impl<T, E: Into<CryptoError>> Predicate<T> for Result<T, E> {
    fn predicate(self, reason: &'static str) -> Checked<T> {
        self.map_err(|error| BranchProofError::new(reason, error.into()))
    }
}
fn require(valid: bool, reason: &'static str, original: &'static str) -> Checked<()> {
    if valid { Ok(()) } else { Err(BranchProofError::new(reason, reject(original))) }
}
fn all(predicates: &[(bool, &'static str)], original: &'static str) -> Checked<()> {
    for &(valid, reason) in predicates {
        require(valid, reason, original)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum Clock {
    Proof,
    Challenge,
}
pub(super) fn lifetime(issued: u64, expires: u64, now: u64, clock: Clock) -> Checked<()> {
    let reasons = match clock {
        Clock::Proof => [
            "proof_issued_integer",
            "proof_expiry_integer",
            "proof_now_integer",
            "proof_lifetime_order",
            "proof_lifetime_bound",
            "proof_future",
            "proof_expired",
        ],
        Clock::Challenge => [
            "challenge_issued_integer",
            "challenge_expiry_integer",
            "challenge_now_integer",
            "challenge_lifetime_order",
            "challenge_lifetime_bound",
            "challenge_future",
            "challenge_expired",
        ],
    };
    let [issued_reason, expires_reason, now_reason, order, bound, future, stale_reason] = reasons;
    time(issued).predicate(issued_reason)?;
    time(expires).predicate(expires_reason)?;
    time(now).predicate(now_reason)?;
    let original = "branch proof or challenge expired";
    require(issued < expires, order, original)?;
    require(expires - issued <= 300, bound, original)?;
    require(issued <= now.saturating_add(CLOCK_SKEW_SECONDS), future, original)?;
    require(now <= expires.saturating_add(CLOCK_SKEW_SECONDS), stale_reason, original)
}
pub(super) fn structure(body: &BranchProofV3) -> Checked<()> {
    require(body.schema == domain::BRANCH_PROOF_V3, "proof_schema", "unsupported branch proof")?;
    require(body.version == 3, "proof_version", "unsupported branch proof")?;
    bytes(&body.device_ref.account_anchor, 32).predicate("proof_device_anchor")?;
    id(&body.device_ref.device_id).predicate("proof_device_id")?;
    positive(body.device_ref.device_epoch).predicate("proof_device_epoch")?;
    id(&body.audience).predicate("proof_audience_identifier")?;
    for (value, reason) in [
        (&body.certificate_hash, "proof_certificate_hash_encoding"),
        (&body.record_hash, "proof_record_hash_encoding"),
        (&body.proof_id, "proof_id_encoding"),
        (&body.challenge_nonce, "proof_nonce_encoding"),
        (&body.action_hash, "proof_action_hash_encoding"),
        (&body.transport_binding, "proof_transport_encoding"),
    ] {
        bytes(value, 32).predicate(reason)?;
    }
    lifetime(body.issued_at, body.expires_at, body.issued_at, Clock::Proof)
}

/// Verify the same proof and channel checks with fixed predicate names on failures.
///
/// # Errors
/// Returns the original cryptographic refusal together with a value-free diagnostic reason.
pub fn verify_branch_proof_v3_detailed(
    authority: &VerifiedRecord,
    proof: &Envelope<BranchProofV3>,
    challenge: &BranchChallenge,
    capability: &str,
    channel: ProofChannel<'_>,
    now: u64,
) -> Result<(), BranchProofError> {
    let encoded = ramflux_protocol::canonical_json_bytes(proof)
        .map_err(CryptoError::from)
        .predicate("proof_encoding")?;
    require(
        encoded.len() <= MAX_BRANCH_PROOF_BYTES,
        "proof_byte_limit",
        "branch proof byte limit",
    )?;
    let body = &proof.body;
    structure(body)?;
    let recipient = match channel {
        ProofChannel::DirectExporter { receiving_node, .. }
        | ProofChannel::NoChannelBinding { receiving_node, .. } => receiving_node,
        ProofChannel::HomeRelayReceipt { current_node, .. } => current_node,
    };
    require(
        body.audience == recipient.envelope().body.node_id,
        "proof_receiving_node",
        "branch proof audience differs from receiving node",
    )?;
    lifetime(body.issued_at, body.expires_at, now, Clock::Proof)?;
    lifetime(challenge.issued_at, challenge.expires_at, now, Clock::Challenge)?;
    bytes(&challenge.challenge_nonce, 32).predicate("challenge_nonce_encoding")?;
    bytes(&challenge.action_hash, 32).predicate("challenge_action_hash_encoding")?;
    id(&challenge.audience).predicate("challenge_audience_identifier")?;
    challenge_binding(body, challenge, authority)?;
    let certificate = authority.authorize_with_reason(&body.device_ref, capability, now)?;
    let signed = authority
        .envelope()
        .body
        .devices
        .iter()
        .find(|d| d.device_id == body.device_ref.device_id)
        .and_then(|d| d.branch_certificate.as_ref())
        .ok_or_else(|| {
            BranchProofError::new(
                "proof_certificate_missing",
                reject("branch certificate unavailable"),
            )
        })?;
    let certificate_hash = object_hash(signed).predicate("proof_certificate_hashing")?;
    require(
        body.certificate_hash == certificate_hash,
        "proof_certificate_hash",
        "branch certificate hash mismatch",
    )?;
    let signing_key = key(&certificate.branch_signing_public_key).predicate("proof_signing_key")?;
    signature(&signing_key, domain::BRANCH_PROOF_V3, proof).predicate("proof_signature")?;
    verify_channel(proof, channel, now)
}
fn challenge_binding(
    body: &BranchProofV3,
    challenge: &BranchChallenge,
    authority: &VerifiedRecord,
) -> Checked<()> {
    let original = "branch proof challenge or current head mismatch";
    all(
        &[
            (body.action_hash == challenge.action_hash, "proof_challenge_action"),
            (body.challenge_nonce == challenge.challenge_nonce, "proof_challenge_nonce"),
            (body.audience == challenge.audience, "proof_challenge_audience"),
            (body.binding_mode == challenge.binding_mode, "proof_challenge_mode"),
            (body.expires_at <= challenge.expires_at, "proof_challenge_expiry"),
            (
                body.issued_at.saturating_add(CLOCK_SKEW_SECONDS) >= challenge.issued_at,
                "proof_challenge_issued",
            ),
        ],
        original,
    )?;
    let hash = object_hash(authority.envelope()).predicate("proof_authority_hashing")?;
    require(body.record_hash == hash, "proof_current_head", original)
}
fn verify_channel(
    proof: &Envelope<BranchProofV3>,
    channel: ProofChannel<'_>,
    now: u64,
) -> Checked<()> {
    let body = &proof.body;
    match channel {
        ProofChannel::DirectExporter { observed_hash, receiving_node } => {
            super::allows(receiving_node, BindingMode::DirectExporter)
                .predicate("direct_mode_advertisement")?;
            bytes(observed_hash, 32).predicate("direct_exporter_encoding")?;
            all(
                &[
                    (body.binding_mode == BindingMode::DirectExporter, "direct_proof_mode"),
                    (body.transport_binding == observed_hash, "direct_exporter_hash"),
                ],
                "direct TLS exporter mismatch",
            )
        }
        ProofChannel::HomeRelayReceipt { receipt, historical_node, current_node } => {
            super::allows(current_node, BindingMode::HomeRelayReceipt)
                .predicate("receipt_mode_advertisement")?;
            require(
                body.binding_mode == BindingMode::HomeRelayReceipt,
                "receipt_proof_mode",
                "proxy receipt cannot change binding mode",
            )?;
            verify_proxy_acceptance(proof, receipt, historical_node, current_node, now)
        }
        ProofChannel::NoChannelBinding { operator_opt_in, receiving_node } => {
            super::allows(receiving_node, BindingMode::NoChannelBinding)
                .predicate("unbound_mode_advertisement")?;
            all(
                &[
                    (operator_opt_in, "unbound_operator_opt_in"),
                    (body.binding_mode == BindingMode::NoChannelBinding, "unbound_proof_mode"),
                ],
                "explicit no-channel-binding opt-in required",
            )
        }
    }
}
fn verify_proxy_acceptance(
    proof: &Envelope<BranchProofV3>,
    receipt: &Envelope<RelayAcceptance>,
    historical: &VerifiedNodeRecord,
    current: &VerifiedNodeRecord,
    now: u64,
) -> Checked<()> {
    let encoded = ramflux_protocol::canonical_json_bytes(receipt)
        .map_err(CryptoError::from)
        .predicate("receipt_encoding")?;
    require(encoded.len() <= 8192, "receipt_byte_limit", "proxy receipt byte limit")?;
    super::allows(historical, BindingMode::HomeRelayReceipt)
        .predicate("receipt_historical_mode")?;
    receipt_binding(proof, receipt, historical, current)?;
    let body = &receipt.body;
    let p = &proof.body;
    bytes(&body.receipt_id, 32).predicate("receipt_id_encoding")?;
    bytes(&body.relay_key_id, 32).predicate("receipt_key_id_encoding")?;
    time(body.accepted_at).predicate("receipt_time_integer")?;
    all(
        &[
            (body.accepted_at <= now.saturating_add(CLOCK_SKEW_SECONDS), "receipt_future"),
            (
                body.accepted_at.saturating_add(CLOCK_SKEW_SECONDS) >= p.issued_at,
                "receipt_before_proof",
            ),
            (
                body.accepted_at <= p.expires_at.saturating_add(CLOCK_SKEW_SECONDS),
                "receipt_after_proof",
            ),
        ],
        "proxy receipt outside proof lifetime",
    )?;
    let history = &historical.envelope().body;
    let descriptor =
        history.proxy_keys.iter().find(|k| k.key_id == body.relay_key_id).ok_or_else(|| {
            BranchProofError::new(
                "receipt_proxy_key_missing",
                reject("node-authorized proxy key unavailable"),
            )
        })?;
    all(
        &[
            (descriptor.proxy_id == body.relay_id, "receipt_proxy_identity"),
            (descriptor.audiences.contains(&body.audience), "receipt_proxy_audience"),
            (body.accepted_at >= descriptor.not_before, "receipt_proxy_not_before"),
            (body.accepted_at <= descriptor.sign_until, "receipt_proxy_sign_until"),
            (
                !history.revoked_proxy_key_ids.contains(&descriptor.key_id),
                "receipt_historical_revocation",
            ),
        ],
        "proxy audience or issuance interval mismatch",
    )?;
    let signing_key = ed25519_key(&descriptor.public_key).predicate("receipt_signing_key")?;
    ed25519_signature(&signing_key, domain::CUSTODY_RELAY_ACCEPTANCE, receipt)
        .predicate("receipt_signature")
}
fn receipt_binding(
    proof: &Envelope<BranchProofV3>,
    receipt: &Envelope<RelayAcceptance>,
    historical: &VerifiedNodeRecord,
    current: &VerifiedNodeRecord,
) -> Checked<()> {
    let body = &receipt.body;
    let p = &proof.body;
    let history = &historical.envelope().body;
    let live = &current.envelope().body;
    let original = "proxy acceptance purpose, source or current revocation mismatch";
    all(
        &[
            (history.node_id == live.node_id, "receipt_node_identity"),
            (history.node_signing_public_key == live.node_signing_public_key, "receipt_node_key"),
            (body.schema == domain::CUSTODY_RELAY_ACCEPTANCE, "receipt_schema"),
            (body.version == 1, "receipt_version"),
            (body.issuer_kind == AcceptanceIssuer::NodeProxy, "receipt_issuer"),
            (body.purpose == AcceptancePurpose::BranchProof, "receipt_purpose"),
            (body.node_identity_record_hash == historical.hash(), "receipt_node_record"),
            (
                body.client_exporter_hash.as_deref() == Some(p.transport_binding.as_str()),
                "receipt_exporter",
            ),
        ],
        original,
    )?;
    let hash = object_hash(proof).predicate("receipt_proof_hashing")?;
    require(body.message_hash == hash, "receipt_proof_hash", original)?;
    all(
        &[
            (body.audience == p.audience, "receipt_audience"),
            (body.source_device_ref.as_ref() == Some(&p.device_ref), "receipt_device"),
            (
                body.branch_certificate_hash.as_deref() == Some(p.certificate_hash.as_str()),
                "receipt_certificate",
            ),
            (body.target_anchor.is_none(), "receipt_target"),
            (
                body.challenge_nonce.as_deref() == Some(p.challenge_nonce.as_str()),
                "receipt_challenge",
            ),
            (
                !live.revoked_proxy_key_ids.contains(&body.relay_key_id),
                "receipt_current_revocation",
            ),
        ],
        original,
    )
}
