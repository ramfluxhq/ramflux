// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded sender-work for one sealed device envelope. Runs off the account writer.
use crate::SdkError;
use ramflux_protocol::send_cost::{SendCost, SendCostCommitment, SignedSendCostParameters};
use std::sync::atomic::AtomicBool;

#[derive(Clone)]
pub(crate) struct OpenCostJob {
    pub params: SignedSendCostParameters,
    pub sender_root: String,
    pub recipient_root: String,
}

/// # Errors
/// Returns a pending error when the puzzle is cancelled, too hard, or the parameters are stale.
pub(crate) async fn solve(
    envelope: &ramflux_protocol::Envelope,
    job: &OpenCostJob,
) -> Result<SendCost, SdkError> {
    let preimage = ramflux_crypto::send_cost::sealed_envelope_preimage(envelope)
        .map_err(|_| SdkError::NetworkingPending)?;
    let bits = ramflux_protocol::send_cost::difficulty_bits(
        job.params.body.difficulty_bits,
        preimage.len(),
    )
    .map_err(|_| SdkError::NetworkingPending)?;
    let envelope_hash = ramflux_protocol::encode_base64url(ramflux_crypto::blake3_256(
        ramflux_protocol::send_cost::SEND_COST_ENVELOPE,
        &preimage,
    ));
    let commitment = SendCostCommitment {
        destination_node: job.params.body.node_id.clone(),
        sender_root: job.sender_root.clone(),
        recipient_root: job.recipient_root.clone(),
        target_device: envelope.target_delivery_id.clone(),
        envelope_hash,
        cost_epoch: job.params.body.cost_epoch,
        salt: job.params.body.salt.clone(),
        difficulty_bits: bits,
        valid_until: job.params.body.valid_until,
    };
    let text = ramflux_crypto::send_cost::commitment_text(&commitment)
        .map_err(|_| SdkError::NetworkingPending)?;
    let cancel = AtomicBool::new(false);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let nonce = tokio::task::spawn_blocking(move || {
        ramflux_crypto::send_cost::solve_bounded(&text, bits, &cancel, deadline)
    })
    .await
    .map_err(|_| SdkError::NetworkingPending)?
    .map_err(|_| SdkError::NetworkingPending)?;
    Ok(SendCost { cost_epoch: job.params.body.cost_epoch, work_nonce: nonce })
}
