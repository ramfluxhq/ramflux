// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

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
    copy.ext.ext.remove("source_device_authority");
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
    let mut nonce = 0_u64;
    while nonce < SEND_COST_MAX_ATTEMPTS {
        if nonce.is_multiple_of(CHECK_EVERY)
            && (cancel.load(Ordering::Relaxed) || std::time::Instant::now() >= deadline)
        {
            return Err(CryptoError::SendCost("cancelled"));
        }
        if work_meets(commitment, nonce, difficulty_bits) {
            return Ok(nonce);
        }
        nonce = nonce.saturating_add(1);
    }
    Err(CryptoError::SendCost("attempt_bound"))
}
