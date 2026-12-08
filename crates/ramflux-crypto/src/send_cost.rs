// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded sender-work solver. Never calls the unbounded registration solver.
use crate::{CryptoError, blake3_256, registration_pow_meets_difficulty};
use ramflux_protocol::send_cost::{SEND_COST_COMMITMENT, SEND_COST_ENVELOPE, SendCostCommitment};
use std::sync::atomic::{AtomicBool, Ordering};

/// Attempts a 23-bit puzzle can finish. A larger search stops and the caller stays pending.
pub const SEND_COST_MAX_ATTEMPTS: u64 = 16_777_216;
const CHECK_EVERY: u64 = 4_096;

/// # Errors
/// Returns a protocol error when the commitment cannot be canonicalized.
pub fn commitment_text(commitment: &SendCostCommitment) -> Result<String, CryptoError> {
    let bytes = ramflux_protocol::canonical_json_bytes(commitment)?;
    Ok(ramflux_protocol::encode_base64url(blake3_256(SEND_COST_COMMITMENT, &bytes)))
}

/// Hash of the sender-sealed envelope. Node-added franking and source-authority fields are removed
/// first so the sender and the destination hash the same bytes.
///
/// # Errors
/// Returns a protocol error when canonical JSON fails.
pub fn sealed_envelope_preimage(
    envelope: &ramflux_protocol::Envelope,
) -> Result<Vec<u8>, CryptoError> {
    let mut copy = envelope.clone();
    if let Some(franking) = copy.ext.ext.get_mut("franking").and_then(|value| value.as_object_mut())
    {
        franking.remove("franking_tag");
        franking.remove("node_id");
        franking.remove("accepted_at");
    }
    // Match the established sender transcript's node-only extension exclusions. Federation
    // stamps the verified source home before destination admission; it is not sealed by the sender.
    copy.ext.ext.remove("source_device_authority");
    copy.ext.ext.remove(ramflux_protocol::VERIFIED_SOURCE_HOME);
    copy.ext.ext.remove("home_node_migration_forward_count");
    Ok(ramflux_protocol::canonical_json_bytes(&copy)?)
}

/// # Errors
/// Returns a protocol error when the preimage cannot be canonicalized.
pub fn sealed_envelope_hash(envelope: &ramflux_protocol::Envelope) -> Result<String, CryptoError> {
    let bytes = sealed_envelope_preimage(envelope)?;
    Ok(ramflux_protocol::encode_base64url(blake3_256(SEND_COST_ENVELOPE, &bytes)))
}

#[must_use]
pub fn work_meets(commitment: &str, nonce: u64, difficulty_bits: u8) -> bool {
    registration_pow_meets_difficulty(commitment, nonce, difficulty_bits)
}

/// # Errors
/// `cancelled` when the flag is set, `attempt_bound` when the cap is hit before a nonce works.
pub fn solve_bounded(
    commitment: &str,
    difficulty_bits: u8,
    cancel: &AtomicBool,
    deadline: std::time::Instant,
) -> Result<u64, CryptoError> {
    // A retry searches a fresh bounded window over the same sealed bytes. Repeating a
    // failed zero-based window would otherwise stay pending until the cost epoch changed.
    let [a, b, c, d, ..] = crate::random_32()?;
    let start = u64::from(u32::from_le_bytes([a, b, c, d]));
    for attempt in 0..SEND_COST_MAX_ATTEMPTS {
        if attempt.is_multiple_of(CHECK_EVERY)
            && (cancel.load(Ordering::Relaxed) || std::time::Instant::now() >= deadline)
        {
            return Err(CryptoError::SendCost("cancelled"));
        }
        let nonce = start.checked_add(attempt).ok_or(CryptoError::SendCost("nonce_range"))?;
        if work_meets(commitment, nonce, difficulty_bits) {
            return Ok(nonce);
        }
    }
    Err(CryptoError::SendCost("attempt_bound"))
}

/// Authenticate destination parameters before allocating any sender CPU work.
///
/// # Errors
/// Refuses substituted nodes, malformed fields, unsupported difficulty and expired epochs.
pub fn verify_parameters(
    params: &ramflux_protocol::send_cost::SignedSendCostParameters,
    destination: &str,
    node_public_key: &str,
    now: u64,
) -> Result<(), CryptoError> {
    use ramflux_protocol::send_cost::{
        SEND_COST_BASE_BITS, SEND_COST_LIFETIME_SECS, SEND_COST_PARAMS,
    };
    let body = &params.body;
    let epoch = now / SEND_COST_LIFETIME_SECS;
    let end = epoch
        .checked_add(1)
        .and_then(|value| value.checked_mul(SEND_COST_LIFETIME_SECS))
        .ok_or(CryptoError::SendCost("stale_parameters"))?;
    if body.node_id != destination
        || destination.is_empty()
        || destination.len() > 256
        || body.difficulty_bits != SEND_COST_BASE_BITS
        || body.salt.len() != 43
        || params.signature.len() != 86
    {
        return Err(CryptoError::SendCost("malformed_parameters"));
    }
    let salt = ramflux_protocol::decode_base64url(&body.salt)?;
    if salt.len() != 32 || ramflux_protocol::encode_base64url(&salt) != body.salt {
        return Err(CryptoError::SendCost("malformed_parameters"));
    }
    if body.cost_epoch != epoch || body.valid_until != end || now >= body.valid_until {
        return Err(CryptoError::SendCost("stale_parameters"));
    }
    let mut transcript = SEND_COST_PARAMS.as_bytes().to_vec();
    transcript.push(0);
    transcript.extend(ramflux_protocol::canonical_json_bytes(body)?);
    crate::verify_canonical_signature(&transcript, &params.signature, node_public_key)
}
