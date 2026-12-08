// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded sender-work for one sealed device envelope. Runs off the account writer.
use crate::SdkError;
use ramflux_protocol::send_cost::{SendCost, SendCostCommitment, SignedSendCostParameters};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

#[derive(Clone)]
pub(crate) struct OpenCostJob {
    pub params: SignedSendCostParameters,
    pub destination_node: String,
    pub node_public_key: String,
    pub sender_root: String,
    pub recipient_root: String,
}

/// # Errors
/// Returns a pending error when the puzzle is cancelled, too hard, or the parameters are stale.
pub(crate) async fn solve(
    envelope: &ramflux_protocol::Envelope,
    job: &OpenCostJob,
) -> Result<SendCost, SdkError> {
    verify_parameters(&job.params, &job.destination_node, &job.node_public_key)?;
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
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel_on_drop = CancelOnDrop(Arc::clone(&cancel));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let slot = SLOTS.acquire().await.map_err(|_| SdkError::NetworkingPending)?;
    let nonce = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        ramflux_crypto::send_cost::solve_bounded(&text, bits, &cancel, deadline)
    })
    .await
    .map_err(|_| SdkError::NetworkingPending)?
    .map_err(|_| SdkError::NetworkingPending)?;
    tracing::debug!(
        envelope_id = %envelope.envelope_id,
        cost_epoch = job.params.body.cost_epoch,
        difficulty_bits = bits,
        "sender work solved"
    );
    Ok(SendCost { cost_epoch: job.params.body.cost_epoch, work_nonce: nonce })
}

// A dropped/expired async flight also cancels its already running blocking search.
struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

pub(crate) fn verify_parameters(
    params: &SignedSendCostParameters,
    destination: &str,
    public_key: &str,
) -> Result<(), SdkError> {
    ramflux_crypto::send_cost::verify_parameters(
        params,
        destination,
        public_key,
        crate::custody::network_now()?,
    )
    .map_err(|error| {
        let code = if matches!(error, ramflux_crypto::CryptoError::SendCost("stale_parameters")) {
            "send_cost_parameters_stale"
        } else {
            "send_cost_parameters_invalid"
        };
        SdkError::LocalBusRefused {
            code: code.into(),
            message: "destination sender-work parameters refused".into(),
            body: Box::new(serde_json::json!({"reason_code":code})),
        }
    })
}
