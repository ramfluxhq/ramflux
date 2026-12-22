// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-owned surfaces in authenticated conversation messages, independent of pair sessions.
mod attachments;
mod authored;
mod backfill;
pub(crate) mod carrier;
mod control;
mod control_context;
mod decision;
pub(crate) mod generated;
mod history_generated;
mod outgoing;
mod own_checkpoint;
mod own_history;
pub(crate) use control::{ControlKind, OwnContext, SurfaceControl};
pub(crate) use own_checkpoint::OwnedSurfaceCheckpoint;
pub(crate) use own_history::SurfaceHistoryExport;
mod delivery;
mod fallback;
mod origin;
mod own_delivery;
pub(crate) use own_delivery::OwnContextDelivery;
mod pending;
mod persist;
mod projection;
mod read;
mod resync_request;
pub(crate) use resync_request::ResyncReply;
#[cfg(test)]
pub(crate) use resync_request::with_fixed_surface_envelope_id;
mod author_gate;
pub(crate) mod card_session;
mod rpc;
mod scope;
mod signer;
mod snapshot;
mod task_action_read;
mod task_decision;
pub(crate) use carrier::{Carrier, Payload, PayloadKind, invalid};
pub(crate) use read::surface_metadata;
pub(crate) use scope::surface_reference;
use serde::{Deserialize, Serialize};
use serde_json::Value;
pub(crate) use snapshot::SnapshotProof;
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredSurface {
    pub surface_id: String,
    pub conversation_id: String,
    pub author_principal_id: String,
    pub author_device_id: String,
    pub checkpoint_base64: String,
    #[serde(default)]
    pub created_at: Option<i64>,
    #[serde(default)]
    pub updated_at: Option<i64>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Receipt {
    pub fingerprint: String,
    pub result: Outcome,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Outcome {
    pub accepted: bool,
    pub fallback_text: String,
    pub renderer_error: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<crate::SurfaceRefusalCode>,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default)]
    pub queued: bool,
}
impl Outcome {
    fn accepted(
        author: &str,
        state: &ramflux_protocol::SurfaceState,
    ) -> Result<Self, crate::SdkError> {
        let content = state.content().ok_or_else(|| invalid("surface content absent"))?;
        Ok(Self {
            accepted: true,
            fallback_text: fallback::render(author, &content.fallback_text),
            renderer_error: None,
            reason_code: None,
            retryable: false,
            queued: false,
        })
    }

    fn protocol_rejected(error: &ramflux_protocol::SurfaceReject) -> Self {
        let retryable = matches!(error, ramflux_protocol::SurfaceReject::NotCreated)
            || matches!(error, ramflux_protocol::SurfaceReject::Version { expected,actual } if actual > expected);
        let mut outcome =
            Self::rejected(serde_json::json!({"code":"renderer_error","reject":error}));
        outcome.retryable = retryable;
        outcome
    }
    pub(crate) fn rejected(error: Value) -> Self {
        Self {
            accepted: false,
            fallback_text: "[Surface rejected]".into(),
            reason_code: Some(crate::SurfaceRefusalCode::renderer(&error)),
            renderer_error: Some(error),
            retryable: false,
            queued: false,
        }
    }
}
pub(crate) fn key(prefix: &str, id: &str) -> String {
    format!(
        "surface/{prefix}/{}",
        ramflux_protocol::hash_base64url("ramflux.surface.storage_key.v1", id.as_bytes())
    )
}
pub(crate) fn scoped_key(prefix: &str, parts: &[&str]) -> Result<String, crate::SdkError> {
    Ok(key(prefix, &serde_json::to_string(parts)?))
}

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub(crate) struct SurfaceSender<'a> {
    pub principal: &'a str,
    pub device: &'a str,
    pub envelope_id: &'a str,
    pub expires_at: Option<i64>,
    pub group_epoch: Option<u64>,
}

pub(super) fn receipt_key(carrier: &Carrier) -> Result<String, crate::SdkError> {
    scoped_key(
        "receipt_v2",
        &[&carrier.surface_reference()?, &carrier.sender_principal_id, &carrier.message_id],
    )
}

/// Measured encrypted JSON/base64 expansion stays below 32x. Reserve 64 KiB for IDs,
/// routing, bootstrap and sender-key distribution framing within the gateway's 1 MiB frame.
pub(crate) const MAX_DELIVERY_BYTES: usize =
    (ramflux_transport::MAX_GATEWAY_FRAME_BYTES - 64 * 1024) / 32;
pub(crate) fn check_delivery_size(bytes: usize) -> Result<(), crate::SdkError> {
    if bytes > MAX_DELIVERY_BYTES {
        return Err(crate::SdkError::SurfaceDeliveryTooLarge { bytes, limit: MAX_DELIVERY_BYTES });
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod rpc_tests;
