// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Direct routed report commitment, collapse tag, and receiver C check (S10a P07b1).

use super::{RamfluxClient, invalid};
use crate::gateway::helpers::sdk_device_signed_fields;
use crate::prelude::*;
use prost::Message as _;
use ramflux_protocol::message::outer::{
    candidate_report_a0_from_envelope, encode_candidate_report_a0,
};
use zeroize::Zeroizing;

#[allow(dead_code, reason = "MLS: allowance removed in D14")]
pub(super) struct DirectReport {
    pub collapse_tag: [u8; 32],
    pub report_commitment: [u8; 32],
    pub framed: ramflux_crypto::ReportFrame,
    pub a0_bytes: Vec<u8>,
}

pub(super) struct ReportPolicy<'a> {
    pub local_device_id: &'a str,
    pub mode: &'static str,
    pub priority: ramflux_protocol::Priority,
    pub outer_profile: Option<(&'static str, u32)>,
}

/// Nested packet plus the A0 committed at seal. Not a wire struct.
#[must_use]
pub(crate) struct SealedRouted {
    pub packet: SdkDmEncryptedEnvelope,
    pub committed_a0: Option<Vec<u8>>,
    pub metadata_commitment: Option<String>,
    /// Receipts, typing, presence, and call invites must not mint a message wake.
    pub suppress_wake: bool,
    /// Exact authored Message bytes travel to the final signed envelope, only in RAM.
    pub authored_inner: Option<Zeroizing<Vec<u8>>>,
    /// Same-root read-through. The gateway mints a clear wake, not a message wake.
    pub clear_wake: bool,
}

impl SealedRouted {
    /// Split into the nested packet (wire body) and the A0 committed at seal.
    #[must_use]
    pub(crate) fn into_parts(self) -> (SdkDmEncryptedEnvelope, Option<Vec<u8>>, Option<String>) {
        (self.packet, self.committed_a0, self.metadata_commitment)
    }
}

impl serde::Serialize for SealedRouted {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.packet.serialize(serializer)
    }
}

/// Fresh kf generated inside the Direct producer.
pub(super) fn fresh_report_opening() -> Result<Zeroizing<[u8; 32]>, SdkError> {
    Ok(Zeroizing::new(ramflux_crypto::random_32()?))
}

#[cfg(test)]
thread_local! {
    static OMIT_DIRECT_REPORT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[must_use]
pub(super) fn omit_direct_report() -> bool {
    #[cfg(test)]
    {
        OMIT_DIRECT_REPORT.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    false
}

#[cfg(test)]
pub(super) fn set_omit_direct_report(omit: bool) {
    OMIT_DIRECT_REPORT.with(|cell| cell.set(omit));
}

pub(crate) fn refuse_a0_mismatch(
    envelope: &ramflux_protocol::Envelope,
    committed: &[u8],
) -> Result<(), SdkError> {
    let live = encode_candidate_report_a0(
        &candidate_report_a0_from_envelope(envelope)
            .map_err(|error| invalid(&error.to_string()))?,
    )
    .map_err(|error| invalid(&error.to_string()))?;
    if live.as_slice() != committed {
        return Err(invalid("report a0 drifted from sealed envelope"));
    }
    Ok(())
}

#[allow(dead_code, reason = "MLS: allowance removed in D14")]
pub(super) fn maybe_assemble_report(
    client: &RamfluxClient,
    message: &GatewayDirectMessage,
    session: &ramflux_crypto::DmSession,
    inner: &[u8],
    recipient: &ramflux_crypto::RootQualifiedDeviceRef,
    policy: &ReportPolicy<'_>,
) -> Result<Option<DirectReport>, SdkError> {
    if omit_direct_report() {
        return Ok(None);
    }
    assemble_report_with_policy(client, message, session, inner, recipient, policy).map(Some)
}

pub(super) fn assemble_report_with_policy(
    client: &RamfluxClient,
    message: &GatewayDirectMessage,
    session: &ramflux_crypto::DmSession,
    inner: &[u8],
    recipient: &ramflux_crypto::RootQualifiedDeviceRef,
    policy: &ReportPolicy<'_>,
) -> Result<DirectReport, SdkError> {
    let kcollapse =
        session.collapse_key().ok_or(ramflux_crypto::CryptoError::MissingCollapseKey)?;
    let collapse_tag = ramflux_crypto::collapse_tag(
        kcollapse,
        message.conversation_id.as_bytes(),
        recipient.storage_key().as_bytes(),
    )?;
    let opening = fresh_report_opening()?;
    let a0 = candidate_report_a0_from_envelope(&report_a0_envelope(
        client,
        message,
        policy.local_device_id,
        &ramflux_protocol::encode_base64url(collapse_tag),
        policy,
    )?)?;
    let a0_bytes = encode_candidate_report_a0(&a0)?;
    let report_commitment = ramflux_crypto::report_commitment(&opening, inner, &a0_bytes)?;
    Ok(DirectReport {
        collapse_tag,
        report_commitment,
        framed: ramflux_crypto::frame_report_plaintext(inner, &opening)?,
        a0_bytes,
    })
}

/// The per-target report fields of one message whose report opening was generated once (S-2).
pub(super) struct TargetReport {
    pub collapse_tag: [u8; 32],
    pub report_commitment: [u8; 32],
    pub a0_bytes: Vec<u8>,
}

/// What every target of one message shares: the exporter collapse key of the DM group, the exact
/// Inner and the one report opening.
pub(super) struct SharedReport<'a> {
    pub kcollapse: &'a [u8; 32],
    pub inner: &'a [u8],
    pub opening: &'a [u8; 32],
}

/// `report_commitment = C(kf, inner, a0_target)` for one target with the message's one opening;
/// the collapse tag is keyed from the MLS exporter value of the DM group.
pub(super) fn assemble_target_report(
    client: &RamfluxClient,
    message: &GatewayDirectMessage,
    shared: &SharedReport<'_>,
    recipient: &ramflux_crypto::RootQualifiedDeviceRef,
    policy: &ReportPolicy<'_>,
) -> Result<TargetReport, SdkError> {
    let collapse_tag = ramflux_crypto::collapse_tag(
        shared.kcollapse,
        message.conversation_id.as_bytes(),
        recipient.storage_key().as_bytes(),
    )?;
    let a0 = candidate_report_a0_from_envelope(&report_a0_envelope(
        client,
        message,
        policy.local_device_id,
        &ramflux_protocol::encode_base64url(collapse_tag),
        policy,
    )?)?;
    let a0_bytes = encode_candidate_report_a0(&a0)?;
    let report_commitment =
        ramflux_crypto::report_commitment(shared.opening, shared.inner, &a0_bytes)?;
    Ok(TargetReport { collapse_tag, report_commitment, a0_bytes })
}

/// A direct delivery must carry its report commitment (the receiver's C check needs it).
pub(super) fn require_report_commitment(
    envelope: &ramflux_protocol::Envelope,
) -> Result<(), SdkError> {
    if envelope.report_commitment.is_none() {
        return Err(SdkError::Crypto(ramflux_crypto::CryptoError::ReportCommitmentMissing));
    }
    Ok(())
}

pub(super) fn opened_inner_plaintext(
    envelope: &ramflux_protocol::Envelope,
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SdkError> {
    let Some(commitment) = envelope.report_commitment.as_deref() else {
        return Ok(Zeroizing::new(plaintext.to_vec()));
    };
    let parsed = ramflux_crypto::parse_report_plaintext(plaintext)?;
    let expected = decode_fixed_32(commitment, "report_commitment")?;
    let a0 = candidate_report_a0_from_envelope(envelope)?;
    let a0_bytes = encode_candidate_report_a0(&a0)?;
    ramflux_crypto::verify_report_opening(parsed.opening(), parsed.inner(), &a0_bytes, &expected)?;
    Ok(Zeroizing::new(parsed.inner().to_vec()))
}

#[allow(dead_code, reason = "MLS: allowance removed in D14")]
pub(super) fn refuse_direct_candidate_opening(
    envelope: &ramflux_protocol::Envelope,
    session: &ramflux_crypto::DmSession,
    _kind: &super::Kind,
) -> Result<(), SdkError> {
    if envelope.report_commitment.is_none() {
        return Err(SdkError::Crypto(ramflux_crypto::CryptoError::ReportCommitmentMissing));
    }
    if session.collapse_key().is_none() {
        return Err(SdkError::Crypto(ramflux_crypto::CryptoError::MissingCollapseKey));
    }
    Ok(())
}

pub(super) fn refuse_payload_outer_mismatch(
    outer: &ramflux_protocol::Envelope,
    nested: &SdkDmEncryptedEnvelope,
) -> Result<(), SdkError> {
    let tag_mismatch = nested
        .collapse_tag
        .as_deref()
        .is_some_and(|tag| Some(tag) != outer.collapse_tag.as_deref());
    let commitment_mismatch = nested
        .report_commitment
        .as_deref()
        .is_some_and(|commitment| Some(commitment) != outer.report_commitment.as_deref());
    if tag_mismatch || commitment_mismatch {
        return Err(invalid("payload report fields must match outer"));
    }
    Ok(())
}

fn report_a0_envelope(
    client: &RamfluxClient,
    message: &GatewayDirectMessage,
    local_device_id: &str,
    collapse_tag: &str,
    policy: &ReportPolicy<'_>,
) -> Result<ramflux_protocol::Envelope, SdkError> {
    let source_principal_id = client
        .device_branch
        .as_ref()
        .map_or_else(|| message.source_principal_id.clone(), |branch| branch.principal_id.clone());
    let profile =
        policy.outer_profile.unwrap_or_else(|| crate::dm::candidate_outer_profile(policy.mode));
    let mut envelope = ramflux_protocol::Envelope {
        schema: profile.0.to_owned(),
        version: profile.1,
        domain: profile.0.to_owned(),
        ext: ramflux_protocol::Ext::default(),
        signed: sdk_device_signed_fields(local_device_id, ""),
        envelope_id: message.envelope_id.clone(),
        source_principal_id,
        source_device_id: local_device_id.to_owned(),
        target_delivery_id: message.target_delivery_id.clone(),
        routing_set_id: None,
        delivery_class: if profile.0 == ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA
        {
            ramflux_protocol::DeliveryClass::Message
        } else {
            ramflux_protocol::DeliveryClass::OpaqueEvent
        },
        priority: policy.priority.clone(),
        ttl: message.ttl,
        created_at: message.created_at,
        encrypted_payload: String::new(),
        payload_hash: String::new(),
        delivery_mode: Some(policy.mode.to_owned()),
        collapse_tag: Some(collapse_tag.to_owned()),
        report_commitment: None,
    };
    envelope.ext.ext.insert(
        "source_root_commitment".into(),
        serde_json::Value::String(client.own_account_anchor()?),
    );
    Ok(envelope)
}

fn decode_fixed_32(value: &str, field: &'static str) -> Result<[u8; 32], SdkError> {
    let raw = ramflux_protocol::decode_base64url(value)
        .map_err(|_| invalid(&format!("{field} must be 32 bytes")))?;
    raw.as_slice().try_into().map_err(|_| invalid(&format!("{field} must be 32 bytes")))
}

/// Sender-side header commitment. The dormant legacy/native path has no generated Inner.
pub(super) fn message_metadata_commitment(
    body: &[u8],
    created_at: i64,
    ttl_seconds: u32,
) -> Result<Option<String>, SdkError> {
    if !ramflux_protocol::message::Inner::decode(body).is_ok_and(|inner| inner.identity.is_some()) {
        return Ok(None);
    }
    let issued_at =
        u64::try_from(created_at).map_err(|_| invalid("negative Message issue time"))?;
    let expires_at = issued_at
        .checked_add(u64::from(ttl_seconds))
        .ok_or_else(|| invalid("Message expiry overflow"))?;
    let result = ramflux_protocol::message::original_header::for_inner(body, issued_at, expires_at);
    #[cfg(test)]
    if result.is_err() && ALLOW_INVALID_HEADER_FIXTURE.with(std::cell::Cell::get) {
        return Ok(None);
    }
    result.map_err(|error| invalid(&error.to_string()))
}

#[cfg(test)]
thread_local! { static ALLOW_INVALID_HEADER_FIXTURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

/// Adversarial receive fixtures may seal bytes a conforming generated producer refuses.
#[cfg(test)]
pub(super) fn with_invalid_header_fixture<T>(seal: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            ALLOW_INVALID_HEADER_FIXTURE.with(|flag| flag.set(self.0));
        }
    }
    let _restore = Restore(ALLOW_INVALID_HEADER_FIXTURE.with(|flag| flag.replace(true)));
    seal()
}

#[cfg(test)]
pub(super) fn allows_invalid_header_fixture() -> bool {
    ALLOW_INVALID_HEADER_FIXTURE.with(std::cell::Cell::get)
}
