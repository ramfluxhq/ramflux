// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Sender work for an unaccepted direct message. The proof sits outside the sealed envelope.
use serde::{Deserialize, Serialize};

/// Domain separating the sealed-envelope hash from every other digest.
pub const SEND_COST_ENVELOPE: &str = "ramflux.send_cost.envelope.v1";
/// Domain separating the work commitment from registration puzzles.
pub const SEND_COST_COMMITMENT: &str = "ramflux.send_cost.v1";
/// Domain separating the node signature over published parameters.
pub const SEND_COST_PARAMS: &str = "ramflux.send_cost.params.v1";

/// Base leading-zero bits before the envelope-size adjustment.
pub const SEND_COST_BASE_BITS: u8 = 20;
/// How long a published parameter set stays acceptable.
pub const SEND_COST_LIFETIME_SECS: u64 = 3600;
/// Largest unaccepted closed-account envelope; the SDK still authenticates its content.
pub const CLOSED_STRANGER_MAX_BYTES: usize = 262_144;

/// Largest canonical sealed envelope the size adjustment will price.
pub const SEND_COST_MAX_ENVELOPE_BYTES: usize = 1024 * 1024;

pub const SEND_COST_REQUIRED: &str = "send_cost_required";
pub const SEND_COST_REJECTED: &str = "send_cost_rejected";
pub const REACH_CLOSED: &str = "reach_closed";
pub const RECIPIENT_BLOCKED: &str = "recipient_blocked";

/// Proof carried beside the sealed envelope. `{cost_epoch, work_nonce}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendCost {
    pub cost_epoch: u64,
    pub work_nonce: u64,
}

/// Parameters the destination node publishes on the public manifest and prekey reads.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendCostParametersBody {
    pub node_id: String,
    pub cost_epoch: u64,
    pub salt: String,
    pub difficulty_bits: u8,
    pub valid_until: u64,
}

/// Node signature over [`SendCostParametersBody`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSendCostParameters {
    pub body: SendCostParametersBody,
    pub signature: String,
}

/// Fields both sides hash before calling the registration work primitive.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendCostCommitment {
    pub destination_node: String,
    pub sender_root: String,
    pub recipient_root: String,
    pub target_device: String,
    pub envelope_hash: String,
    pub cost_epoch: u64,
    pub salt: String,
    pub difficulty_bits: u8,
    pub valid_until: u64,
}

/// `base + ceil(log2(max(1, ceil(envelope_bytes / 65536))))`.
///
/// # Errors
/// Rejects an envelope above [`SEND_COST_MAX_ENVELOPE_BYTES`] or a sum that does not fit in `u8`.
pub fn difficulty_bits(base_bits: u8, envelope_bytes: usize) -> Result<u8, &'static str> {
    if envelope_bytes == 0 || envelope_bytes > SEND_COST_MAX_ENVELOPE_BYTES {
        return Err("send_cost_envelope_size");
    }
    let chunks = envelope_bytes.div_ceil(65_536).max(1);
    let extra = ceil_log2(chunks);
    let extra = u8::try_from(extra).map_err(|_| "send_cost_difficulty")?;
    base_bits.checked_add(extra).ok_or("send_cost_difficulty")
}

fn ceil_log2(value: usize) -> u32 {
    if value <= 1 {
        return 0;
    }
    (value - 1).bit_width()
}
