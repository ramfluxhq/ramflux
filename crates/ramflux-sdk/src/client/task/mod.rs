// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Signed task carriers and account-owned task projections in encrypted conversations.
pub(crate) mod approval;
mod approval_decision;
mod approval_directory;
pub(crate) use approval_directory::BridgeNativePacketState;
pub(crate) mod approval_retention;
mod authority;
pub(crate) mod carrier;
pub(crate) mod certificate;
mod checkpoint;
pub(crate) mod control;
pub(crate) mod decision;
pub(crate) mod generated;
mod global_capacity;
mod historical;
mod intervention;
mod lifecycle;
mod local_pending;
pub(crate) mod own_history;
pub(crate) mod pending;
mod projection;
mod quota;
mod read;
mod rejected_task;
use crate::SdkError;
pub(crate) use projection::Delivery;
use serde::{Deserialize, Serialize};
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct AcceptedEvent {
    pub carrier: carrier::Carrier,
    pub public_key: String,
    #[serde(default)]
    pub actor_kind_verified: bool,
    #[serde(default)]
    pub received_at: i64,
    #[serde(default)]
    pub decision_certificate: Option<certificate::Certificate>,
    #[serde(default)]
    pub membership: Option<historical::Membership>,
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct TaskHistory {
    pub events: Vec<AcceptedEvent>,
    pub created_at: i64,
    pub updated_at: i64,
    // Local encrypted-database checkpoint only; never accepted or exported in a carrier.
    #[serde(skip)]
    pub checkpoint: Option<checkpoint::Checkpoint>,
}
pub(crate) fn key(kind: &str, id: &str) -> String {
    format!(
        "task/{kind}/{}",
        ramflux_protocol::hash_base64url("ramflux.task.storage.v1", id.as_bytes())
    )
}
pub(crate) fn invalid(message: impl Into<String>) -> SdkError {
    crate::task_refusal::refused(crate::TaskRefusalCode::InvalidRequest, message)
}

pub(crate) fn scoped(kind: &str, conversation: &str, id: &str) -> Result<String, SdkError> {
    Ok(key(kind, &serde_json::to_string(&(conversation, id))?))
}

pub(crate) fn timeline_id(carrier: &carrier::Carrier) -> Result<String, SdkError> {
    scoped(
        "timeline",
        &carrier.conversation_id,
        &serde_json::to_string(&(&carrier.principal_id, &carrier.message_id))?,
    )
}

#[cfg(test)]
pub(crate) mod tests;

/// Conservative budget for nested encrypted JSON frames, including born-hybrid custody manifests.
pub(crate) const MAX_DELIVERY_BYTES: usize = 448 * 1024;
pub(crate) fn check_delivery_size(bytes: usize) -> Result<(), SdkError> {
    if bytes > MAX_DELIVERY_BYTES {
        return Err(SdkError::TaskDeliveryTooLarge { bytes, limit: MAX_DELIVERY_BYTES });
    }
    Ok(())
}

/// Test fixtures may query the signed kind without assigning a relation role.
#[cfg(test)]
pub(crate) fn actor_kind_verified(
    client: &crate::RamfluxClient,
    principal: &str,
    device: &str,
) -> bool {
    client.read_profile_facts(principal).is_some_and(|facts| facts.matches_device(device))
}

/// Kind is verified when the signing device is on the signed profile, independent of relation.
pub(crate) fn carrier_kind_verified(
    client: &crate::RamfluxClient,
    carrier: &carrier::Carrier,
) -> bool {
    carrier.event().is_ok()
        && client
            .read_profile_facts(&carrier.principal_id)
            .is_some_and(|facts| facts.matches_device(&carrier.device_id))
}

/// Authenticated kind is independent of whether it matches the task action's role class.
pub(crate) fn carrier_actor_kind(
    client: &crate::RamfluxClient,
    carrier: &carrier::Carrier,
) -> Option<ramflux_protocol::PrincipalKind> {
    client
        .read_profile_facts(&carrier.principal_id)
        .filter(|facts| facts.matches_device(&carrier.device_id))
        .map(|facts| facts.profile.kind)
}
