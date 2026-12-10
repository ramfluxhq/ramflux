// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The one node-to-node call of the MLS DM track (MLS-SPEC 3.2): a `dm_order` operation moves
//! from the home of the submitting device to the home of the orderer and the reply comes back in
//! the same call. The call is an anonymous-TLS request: the sender verifies the receiver by its
//! pinned CA and presents no client certificate, because the peer may not have pinned the sender
//! yet. The orderer authenticates the call by the source node's Ed25519 signature over the
//! canonical `DmOrder` object under the `FEDERATION_DM_ORDER_V1` domain; an unknown source is
//! pinned on first use under the shared inbound budgets, and the call is refused after 600 s.
//! The orderer keeps no replay window: a replayed `submit` fails the exact-epoch compare-and-swap
//! or the fresh group id check, `since` and `status` only read.
use crate::{
    FederationDiscoverySurface, RouterMeshClient, SharedFederationTrustState,
    inbound_trust::{self, SignedPeerCall},
    peer_pin::{self, LocalNode},
};
use ramflux_node_core::{
    DM_ORDER_BODY_MAX_BYTES, DM_ORDER_INBOUND_PATH, DM_ORDER_PEER_PATH, DmOrderForward,
    DmOrderInbound, DmOrderReply, FEDERATED_DM_ORDER_VERSION, FederatedDmOrderRequest,
    FederatedDmOrderResponse, FederationRedbStore, FederationTrustState, NodeCoreError,
};
use std::time::{Duration, Instant};

/// A `since` answer: up to 4 MiB of commits in base64url plus framing.
const REPLY_MAX_BYTES: usize = 8 * 1024 * 1024;
const HOP_BUDGET: Duration = Duration::from_secs(10);
const ID_MAX_BYTES: usize = 128;
const CLOCK_SKEW_SECONDS: u64 = 60;
const MAX_AGE_SECONDS: u64 = 600;

fn refused(message: &str) -> NodeCoreError {
    NodeCoreError::Unauthorized(message.to_owned())
}

fn transport(error: impl std::fmt::Display) -> NodeCoreError {
    NodeCoreError::ItestHttp(error.to_string())
}

/// Sign `forward` with the node key and send it to the orderer node.
///
/// # Errors
/// The orderer is this node, unknown, unpinned or unreachable, or the reply is malformed.
pub(crate) fn forward(
    forward: DmOrderForward,
    state: &SharedFederationTrustState,
    store: &FederationRedbStore,
    discovery: &FederationDiscoverySurface,
) -> Result<FederatedDmOrderResponse, NodeCoreError> {
    let target = forward.target_node;
    if !peer_pin::node_id_ok(&target) || target == discovery.node_id {
        return Err(refused("dm_order orderer rejected"));
    }
    let local = LocalNode {
        node_id: discovery.node_id.clone(),
        capabilities: discovery.node_capabilities.clone(),
    };
    peer_pin::ensure_forward_pin(&target, state, store, &local)?;
    let snapshot = state.snapshot()?;
    let now = crate::now_unix_seconds()?;
    if !snapshot.can_deliver_to(&target, now) {
        return Err(refused("dm_order orderer not admitted"));
    }
    let key = snapshot
        .pinned_node_public_key(&target)
        .ok_or_else(|| refused("dm_order orderer not pinned"))?;
    crate::node_directory::sanction::check_peer(&target, Some(&key), "outbound")?;
    let ca = snapshot
        .pinned_peer_ca_cert_pem(&target)
        .ok_or_else(|| refused("dm_order orderer has no pinned CA"))?;
    let route = snapshot.route(&target).ok_or_else(|| refused("dm_order orderer has no route"))?;
    let deadline = Instant::now() + HOP_BUDGET;
    let endpoint = peer_pin::checked_forward_endpoint_until(&target, &route.endpoint, deadline)?;
    let request_id =
        ramflux_protocol::encode_base64url(ramflux_crypto::random_32().map_err(transport)?);
    let mut request = FederatedDmOrderRequest {
        version: FEDERATED_DM_ORDER_VERSION,
        signed: ramflux_node_core::default_federation_forward_signed_fields(),
        source_node_id: discovery.node_id.clone(),
        target_node_id: target,
        request_id,
        issued_at: now,
        anchor: forward.anchor,
        op: forward.op,
    };
    ramflux_node_core::sign_federated_dm_order(&mut request, discovery.node_signing_seed)?;
    let body = serde_json::to_vec(&request).map_err(transport)?;
    let tls = ramflux_transport::BoundedHttpTls::anonymous("ramflux-federation", &[ca])
        .map_err(transport)?;
    let bytes = ramflux_transport::bounded_http_post(ramflux_transport::BoundedHttpPost {
        endpoint: &endpoint,
        path: DM_ORDER_PEER_PATH,
        body: &body,
        tls: Some(&tls),
        deadline,
        max_bytes: REPLY_MAX_BYTES,
    })
    .map_err(transport)?;
    ramflux_protocol::parse_i_json(&bytes).map_err(transport)
}

impl SignedPeerCall for FederatedDmOrderRequest {
    const BLOCKED_REACHES_POLICY: bool = false;
    fn source_node_id(&self) -> &str {
        &self.source_node_id
    }
    fn precheck(&self, local: &str, now: u64) -> Result<(), NodeCoreError> {
        if self.version != FEDERATED_DM_ORDER_VERSION
            || self.target_node_id != local
            || self.source_node_id == local
            || !peer_pin::node_id_ok(&self.source_node_id)
            || self.request_id.is_empty()
            || self.request_id.len() > ID_MAX_BYTES
            || self.anchor.is_empty()
            || self.anchor.len() > ID_MAX_BYTES
            || self.issued_at > now.saturating_add(CLOCK_SKEW_SECONDS)
            || self.issued_at.saturating_add(MAX_AGE_SECONDS) <= now
        {
            return Err(refused("dm_order call rejected"));
        }
        inbound_trust::check_signed_fields(&self.signed, &self.source_node_id)
    }
    fn verify(&self, key: &str) -> Result<(), NodeCoreError> {
        ramflux_node_core::verify_federated_dm_order(self, key)
    }
    fn allowed(&self, trust: &FederationTrustState, now: u64) -> Result<(), NodeCoreError> {
        if trust.can_deliver_to(&self.source_node_id, now) {
            Ok(())
        } else {
            Err(refused("dm_order peer not admitted"))
        }
    }
}

/// Authenticate a `dm_order` call by the signature of its source node, learning the source's
/// pin on first use (the caller is usually a node we have never talked to: the first contact
/// of two accounts on different nodes is this very call), and let the local router order it.
///
/// # Errors
/// The call is malformed, stale, not for this node, from a blocked or unadmitted peer, or badly
/// signed, or the discovery budget is spent.
pub(crate) fn inbound(
    request: &FederatedDmOrderRequest,
    call: &InboundCall<'_>,
) -> Result<FederatedDmOrderResponse, NodeCoreError> {
    inbound_trust::authenticate(
        request,
        call.state,
        call.store,
        call.discovery,
        call.remote_ip,
        call.deadline,
    )?;
    crate::ingress_limits::remember_verified(call.remote_ip);
    let order = DmOrderInbound {
        anchor: request.anchor.clone(),
        origin_node: request.source_node_id.clone(),
        op: request.op.clone(),
    };
    let reply: DmOrderReply = crate::router_post_json(call.router, DM_ORDER_INBOUND_PATH, &order)?;
    Ok(FederatedDmOrderResponse { reply })
}

/// What an inbound call needs from the serving federation.
pub(crate) struct InboundCall<'a> {
    pub(crate) state: &'a SharedFederationTrustState,
    pub(crate) store: &'a FederationRedbStore,
    pub(crate) discovery: &'a FederationDiscoverySurface,
    pub(crate) router: &'a RouterMeshClient,
    pub(crate) remote_ip: std::net::IpAddr,
    pub(crate) deadline: Instant,
}

/// Largest accepted body of both `dm_order` routes.
pub(crate) const BODY_MAX_BYTES: usize = DM_ORDER_BODY_MAX_BYTES;
