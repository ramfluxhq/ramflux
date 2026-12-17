// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Coordinator wire/DTO projection, chunk admission, and protocol error mapping.

use super::{
    BTreeMap, Begin, BeginResult, Ceremony, Claim, Common, CreateSpec, CryptoError, DeviceRef,
    Envelope, Invitation, LocalResult, Outcome, PairingIdentity, PairingRole, PairingWire,
    RoleContext, SdkError, Update, X25519KeyPair, Zeroize, decode_base64url, encode_base64url,
    invitation_signing_bytes, now_unix_timestamp, random_32, verify_canonical_signature, wire,
};

/// A peer-provided `confirmed:true` is ignored. Local confirm is `confirm()` only.
pub(super) fn apply_peer_confirmed_flag(ceremony: &mut Ceremony, confirmed: bool) {
    ignore_peer_confirmed_flag(confirmed);
    let _ = ceremony.local_confirmed;
}

pub(super) fn ignore_peer_confirmed_flag(confirmed: bool) {
    let _ = confirmed;
}

pub(super) fn wall() -> u64 {
    u64::try_from(now_unix_timestamp()).unwrap_or(0)
}

pub(super) fn terminal(phase: &str) -> bool {
    matches!(phase, "cancelled" | "expired" | "rejected" | "completed")
}

pub(super) fn check_generation(
    ceremony: &Ceremony,
    operation_id: &str,
    generation: u64,
) -> Result<(), SdkError> {
    if ceremony.operation_id == operation_id && ceremony.generation == generation {
        Ok(())
    } else {
        Err(SdkError::PairingCode("WrongContext"))
    }
}

pub(super) fn decode32(value: &str) -> Result<[u8; 32], SdkError> {
    let bytes = decode_base64url(value).map_err(|_| SdkError::PairingCode("InvalidInput"))?;
    <[u8; 32]>::try_from(bytes).map_err(|_| SdkError::PairingCode("InvalidInput"))
}

pub(super) fn spec_from_begin(
    identity: &PairingIdentity,
    begin: &Begin,
) -> Result<CreateSpec, SdkError> {
    let spec = CreateSpec {
        schema: "ramflux.pairing.CreateSpec.v2".into(),
        version: 2,
        account_anchor: identity.local_ref.account_anchor.clone(),
        primary_ref: identity.local_ref.clone(),
        base_record_hash: identity.base_record_hash.clone(),
        base_epoch: identity.base_epoch,
        purpose: "enroll".into(),
        recipient_mode: "new".into(),
        destination_ref: None,
        capabilities: begin.capabilities.clone(),
        lease_not_before: begin.lease_not_before,
        lease_expires_at: begin.lease_expires_at,
        data_selection: vec![],
        ttl_seconds: 300,
    };
    spec.validate().map_err(|e| wire(&e))?;
    Ok(spec)
}

/// Key material frozen into one v2 role context: the SAS secret, optional branch/agreement
/// public keys and the role's hybrid ML-KEM share.
pub(super) struct RoleKeys<'a> {
    pub(super) sas_secret: &'a [u8; 32],
    pub(super) branch_agreement: Option<(String, String)>,
    pub(super) kem: ramflux_protocol::custody::pairing::KemShare,
}

pub(super) fn build_context(
    role: PairingRole,
    common: &Common,
    device_ref: DeviceRef,
    display_name: String,
    role_keys: RoleKeys<'_>,
) -> Result<(RoleContext, [u8; 32]), SdkError> {
    let RoleKeys { sas_secret, branch_agreement: keys, kem } = role_keys;
    let mut branch = random_32()?;
    let mut agree = random_32()?;
    let salt = random_32()?;
    let mut context = RoleContext {
        schema: "ramflux.pairing.RoleContext.v2".into(),
        version: 2,
        role: role.as_str().into(),
        common: common.clone(),
        device_ref,
        branch_key: encode_base64url(
            ed25519_dalek::SigningKey::from_bytes(&branch).verifying_key().to_bytes(),
        ),
        agreement_key: encode_base64url(X25519KeyPair::from_seed(agree).public),
        sas_key: encode_base64url(X25519KeyPair::from_seed_ref(sas_secret).public),
        hpke_key: None,
        display_name,
        kem,
    };
    if let Some((branch_key, agreement_key)) = keys {
        context.branch_key = branch_key;
        context.agreement_key = agreement_key;
    }
    branch.zeroize();
    agree.zeroize();
    context.validate().map_err(|e| wire(&e))?;
    Ok((context, salt))
}

pub(super) fn proposal_hash(
    common: &Common,
    th: [u8; 32],
    peer_ref: &DeviceRef,
) -> Result<String, SdkError> {
    let body = serde_json::json!({
        "capabilities": common.capabilities,
        "lease_not_before": common.lease_not_before,
        "lease_expires_at": common.lease_expires_at,
        "purpose": common.purpose,
        "transcript_hash": encode_base64url(th),
        "peer_ref": peer_ref,
    });
    let bytes = ramflux_protocol::canonical_json_bytes(&body)?;
    Ok(encode_base64url(*blake3::hash(&bytes).as_bytes()))
}

pub(super) fn build_update(c: &Ceremony) -> Result<Update, SdkError> {
    let p = phase_index(&c.phase)?;
    let th = c.displayed_th.map(encode_base64url);
    let (capabilities, lease_not_before, lease_expires_at) = match &c.common {
        Some(common) => {
            (common.capabilities.clone(), common.lease_not_before, common.lease_expires_at)
        }
        None => (
            c.invitation.capabilities.clone(),
            c.invitation.lease_not_before,
            c.invitation.lease_expires_at,
        ),
    };
    let update = Update {
        schema: "ramflux.pairing.Update.v2".into(),
        version: 2,
        operation_id: c.operation_id.clone(),
        generation: c.generation,
        phase: c.phase.clone(),
        expires_at: c.expires_at,
        transcript_hash: if p >= 2 { th } else { None },
        emoji_indices: c.emoji.clone(),
        peer_ref: c.peer_ref.clone(),
        peer_name: c.peer_name.clone(),
        capabilities,
        lease_not_before,
        lease_expires_at,
        proposal_hash: if p >= 5 { c.displayed_proposal.clone() } else { None },
        record_hash: c.record_hash.clone(),
        result: c.result.clone(),
        cleanup: c.cleanup.clone(),
    };
    update.validate().map_err(|e| wire(&e))?;
    Ok(update)
}

fn phase_index(phase: &str) -> Result<usize, SdkError> {
    ramflux_protocol::custody::pairing::local_dto::PHASES
        .iter()
        .position(|name| *name == phase)
        .ok_or(SdkError::PairingField("phase"))
}

pub(super) fn close_reason(code: &str) -> String {
    match code {
        "SasMismatch" => "mismatch",
        "Expired" => "expired",
        "HeadChanged" | "WrongContext" => "protocol",
        _ => "cancel",
    }
    .into()
}

pub(super) fn local_begin(value: BeginResult) -> LocalResult {
    LocalResult {
        schema: "ramflux.pairing.LocalResult.v2".into(),
        version: 2,
        outcome: Outcome::Begin { value: Box::new(value) },
    }
}

pub(super) fn local_update(value: Update) -> LocalResult {
    LocalResult {
        schema: "ramflux.pairing.LocalResult.v2".into(),
        version: 2,
        outcome: Outcome::Update { value: Box::new(value) },
    }
}

pub(crate) fn verify_invitation(envelope: &Envelope<Invitation>) -> Result<(), SdkError> {
    envelope.body.validate().map_err(|e| wire(&e))?;
    let bytes = invitation_signing_bytes(&envelope.body).map_err(|e| wire(&e))?;
    verify_canonical_signature(&bytes, &envelope.signature, &envelope.body.node_key)
        .map_err(|_| SdkError::PairingCode("InvalidInput"))?;
    super::super::transport::require_https_origin(&envelope.body.public_origin)?;
    Ok(())
}

pub(super) fn consume_claimed(
    claimed: &ramflux_protocol::custody::pairing::relay::Claimed,
    claim: &Claim,
    invitation: &Invitation,
) -> Result<(), SdkError> {
    claimed.validate().map_err(|e| wire(&e))?;
    if claimed.claim_nonce != claim.claim_nonce
        || claimed.invitation_id != claim.invitation_id
        || claimed.issuer_seq != claim.issuer_seq
        || claimed.role != "responder"
        || claimed.expires_at > invitation.expires_at
    {
        return Err(SdkError::PairingCode("WrongContext"));
    }
    Ok(())
}

pub(super) fn accept_chunk(
    chunks: &mut BTreeMap<u64, (String, u64, u64, String)>,
    object_id: String,
    index: u64,
    count: u64,
    total_bytes: u64,
    bytes: String,
) -> Result<bool, SdkError> {
    if let Some(existing) = chunks.get(&index) {
        if existing != &(object_id, count, total_bytes, bytes) {
            return Err(SdkError::PairingCode("Replay"));
        }
        return Ok(u64::try_from(chunks.len()).ok() == Some(count));
    }
    if let Some((id0, count0, total0, _)) = chunks.values().next()
        && (id0 != &object_id || *count0 != count || *total0 != total_bytes)
    {
        return Err(SdkError::PairingCode("InvalidInput"));
    }
    if index >= count || u64::try_from(chunks.len()).ok().is_none_or(|len| len >= count) {
        return Err(SdkError::PairingCode("InvalidInput"));
    }
    chunks.insert(index, (object_id, count, total_bytes, bytes));
    Ok(u64::try_from(chunks.len()).ok() == Some(count))
}

pub(super) fn protocol_fail_code(error: &SdkError) -> Option<&'static str> {
    match error {
        SdkError::Crypto(CryptoError::Pairing("UpdateRequired"))
        | SdkError::PairingCode("UpdateRequired")
        | SdkError::PairingField("UpdateRequired") => Some("UpdateRequired"),
        SdkError::Crypto(CryptoError::Pairing("confirm_mac"))
        | SdkError::PairingCode("SasMismatch") => Some("SasMismatch"),
        SdkError::Crypto(CryptoError::Pairing(_))
        | SdkError::PairingCode("WrongContext" | "WrongRole" | "Replay" | "InvalidInput")
        | SdkError::PairingField(_) => Some("WrongContext"),
        _ => None,
    }
}

/// Sizes only (no content): the hybrid ML-KEM shares against each pairing object cap.
pub(super) fn log_size(object: &'static str, bytes: usize, cap: usize) {
    tracing::debug!(object, bytes, cap, "pairing object size");
}

pub(super) fn check_direction_budget(
    frames: u64,
    bytes: usize,
    next: usize,
) -> Result<(), SdkError> {
    if frames >= 272 || bytes.checked_add(next).is_none_or(|total| total > 4 * 1024 * 1024) {
        return Err(SdkError::PairingCode("TransferCapacity"));
    }
    Ok(())
}
