// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Internal gateway mesh wire contract for cross-node federated inbound delivery notifications.

use serde::{Deserialize, Serialize};

/// Mesh QUIC POST path served by `ramflux-gateway` for same-node `ramflux-federation`
/// notifications after durable inbound router admission.
pub const GATEWAY_FEDERATED_DELIVER_PATH: &str = "/internal/gateway/federated-deliver/v1";

/// Request from `ramflux-federation` to `ramflux-gateway` after `ramflux-router` durably
/// accepts an inbound cross-node federated envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayFederatedDeliverRequest {
    pub source_identity: String,
    pub source_epoch: u64,
    pub outcome: String,
    pub target_delivery_id: String,
    pub inbox_seq: Option<u64>,
    pub envelope: ramflux_protocol::Envelope,
}

/// Result of `ramflux-gateway` handling an inbound federated delivery notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayFederatedDeliverResponse {
    pub live_delivered: bool,
    pub wake_dispatched: bool,
}
