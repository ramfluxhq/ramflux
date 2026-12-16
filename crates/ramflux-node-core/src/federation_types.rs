// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]

use crate::EnvelopeSubmitResponse;
use redb::{ReadableDatabase, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum FederationTrustStatus {
    Invited,
    Active,
    Suspended,
    Revoked,
    Migrated,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationPeerRoute {
    pub node_id: String,
    pub endpoint: String,
    pub node_public_key_hash: String,
    #[serde(default)]
    pub node_capabilities: Vec<String>,
    pub trust_status: FederationTrustStatus,
    pub updated_at: u64,
    pub expires_at: u64,
    pub route_update_proof_hash: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationServerRecord {
    pub schema: String,
    pub node_id: String,
    pub node_public_key: String,
    #[serde(default)]
    pub node_ca_cert_pem: String,
    pub node_endpoint: String,
    pub protocol_versions: Vec<String>,
    pub transport_backends: Vec<String>,
    pub node_capabilities: Vec<String>,
    pub node_policy_hash: String,
    pub updated_at: u64,
    pub expires_at: u64,
    /// Node software version and build commit, for example `0.2.0 (abcdef123456)`.
    /// Required and signed; a record without it is refused.
    pub version: String,
    /// Present only when the attachment authority is configured. Absent keeps the
    /// pre-existing canonical bytes: the key is omitted, never emitted as `null`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::federation_attachment::authority_not_null"
    )]
    pub attachment_authority: Option<crate::federation_attachment::FederationAttachmentAuthority>,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationSrvRecord {
    pub priority: u16,
    pub weight: u16,
    pub target: String,
    pub port: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationDiscoveryRequest {
    pub node_id: String,
    pub now: u64,
    #[serde(default)]
    pub invite_endpoint: Option<String>,
    #[serde(default)]
    pub well_known_url: Option<String>,
    #[serde(default)]
    pub dns_srv_records: Vec<FederationSrvRecord>,
    #[serde(default)]
    pub address_records: Vec<String>,
    #[serde(default)]
    pub directory_endpoint: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum FederationDiscoverySource {
    Invitation,
    WellKnown,
    DnsSrv,
    Address,
    DirectoryCache,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationDiscoveryResult {
    pub node_id: String,
    pub node_endpoint: String,
    pub node_public_key: String,
    #[serde(default)]
    pub node_ca_cert_pem: String,
    pub protocol_versions: Vec<String>,
    pub transport_backends: Vec<String>,
    pub node_capabilities: Vec<String>,
    pub expires_at: u64,
    pub source: FederationDiscoverySource,
    pub pin_state: FederationPinState,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum FederationPinSource {
    Invitation,
    Tofu,
    InboundSigned,
    Operator,
    DirectoryCacheConfirmed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum FederationPinState {
    Unpinned,
    Pinned,
    RotationPending,
    Rejected,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationNodeKeyRotation {
    pub node_id: String,
    pub old_node_public_key: String,
    pub new_node_public_key: String,
    pub rotated_at: u64,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationNodePin {
    pub node_id: String,
    pub pinned_node_public_key: String,
    #[serde(default)]
    pub pinned_ca_cert_pem: String,
    pub pin_source: FederationPinSource,
    pub first_seen_at: u64,
    pub last_verified_at: u64,
    pub pin_epoch: u64,
    pub state: FederationPinState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationNodeInvitation {
    pub invitation_id: String,
    pub inviter_node_id: String,
    pub candidate_node_id: String,
    pub candidate_node_public_key: String,
    #[serde(default)]
    pub candidate_node_ca_cert_pem: String,
    pub candidate_node_public_key_hash: String,
    pub allowed_capabilities: Vec<String>,
    pub expires_at: i64,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationHandshakeAdmissionRequest {
    pub route: FederationPeerRoute,
    pub handshake: ramflux_protocol::FederationHandshake,
    pub invitation: Option<FederationNodeInvitation>,
    pub local_capabilities: Vec<String>,
    pub local_protocol_versions: Vec<String>,
    pub local_transport_backends: Vec<String>,
    pub now: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationHandshakeAdmissionResponse {
    pub accepted: bool,
    pub node_id: String,
    pub trust_status: FederationTrustStatus,
    pub negotiated_capabilities: Vec<String>,
    pub capability_added: Vec<String>,
    pub capability_removed: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederatedFriendRequestEnvelope {
    pub source_node_id: String,
    pub target_node_id: String,
    pub delivery_class: String,
    pub required_capability: String,
    pub envelope: ramflux_protocol::Envelope,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederatedFriendRequestResponse {
    pub accepted: bool,
    pub source_node_id: String,
    pub target_node_id: String,
    pub delivery: EnvelopeSubmitResponse,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ForwardedCallMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_intent: Option<ramflux_protocol::SignedCallIntentV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_terminal: Option<String>,
}

impl ForwardedCallMetadata {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.call_intent.is_none() && self.call_ref.is_none() && self.call_terminal.is_none()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederatedEnvelopeForwardRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_evidence: Option<crate::ForwardedMigrationEvidence>,
    #[serde(default = "default_federation_forward_signed_fields", flatten)]
    pub signed: ramflux_protocol::SignedFields,
    #[serde(default, skip_serializing)]
    pub admin_token: String,
    pub source_node_id: String,
    pub target_node_id: String,
    pub delivery_class: String,
    pub required_capability: String,
    pub envelope: ramflux_protocol::Envelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_cost: Option<ramflux_protocol::send_cost::SendCost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<ForwardedCallMetadata>,
}

#[must_use]
pub fn default_federation_forward_signed_fields() -> ramflux_protocol::SignedFields {
    ramflux_protocol::SignedFields {
        signing_key_id: String::new(),
        signature_alg: ramflux_protocol::SignatureAlg::Ed25519,
        signature: String::new(),
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederatedEnvelopeForwardResponse {
    pub accepted: bool,
    pub source_node_id: String,
    pub target_node_id: String,
    pub delivery: EnvelopeSubmitResponse,
}

/// `POST /federation/v1/dm-order`: one `dm_order` operation forwarded to the orderer.
///
/// Sent as an anonymous-TLS call (the sender verifies the receiver by its pinned CA, no client
/// certificate). Authenticated by the source node's Ed25519 signature over the canonical object
/// under `FEDERATION_DM_ORDER_V1`; an unknown source is pinned on first use under the shared
/// inbound budgets, and the call is refused after 600 s. There is no replay window: a replayed
/// `submit` fails the exact-epoch CAS or the fresh-id check, and replayed `since` / `status` are
/// reads.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederatedDmOrderRequest {
    pub version: u8,
    #[serde(default = "default_federation_forward_signed_fields", flatten)]
    pub signed: ramflux_protocol::SignedFields,
    pub source_node_id: String,
    pub target_node_id: String,
    pub request_id: String,
    pub issued_at: u64,
    /// Account anchor the submitting device belongs to; its home already checked the device.
    pub anchor: String,
    pub op: crate::DmOrderOp,
}

/// Reply of `POST /federation/v1/dm-order`, in the same call.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederatedDmOrderResponse {
    pub reply: crate::DmOrderReply,
}

/// Version of [`FederatedDmOrderRequest`].
pub const FEDERATED_DM_ORDER_VERSION: u8 = 1;

/// Path of the `dm_order` call between the federation services of two nodes.
pub const DM_ORDER_PEER_PATH: &str = "/federation/v1/dm-order";

/// Same-node router-to-federation handoff of a `dm_order` call whose orderer is another node.
pub const DM_ORDER_FORWARD_PATH: &str = "/internal/cross-node/dm-order";

/// Largest `dm_order` body between services: a 1 MiB commit in base64url plus framing.
pub const DM_ORDER_BODY_MAX_BYTES: usize = 1_572_864;

/// Gateway to router: one `dm_order` operation of an authenticated local session. The gateway
/// already checked the device (Active, not revoked, lease valid) for `anchor`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DmOrderCall {
    /// Account anchor of the authenticated session.
    pub anchor: String,
    /// Node that orders the group; absent or this node means the local orderer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orderer_node: Option<String>,
    /// The operation.
    pub op: crate::DmOrderOp,
}

/// Router to federation: forward one operation to the orderer node `target_node`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DmOrderForward {
    /// The orderer node.
    pub target_node: String,
    /// Account anchor the submitting device belongs to.
    pub anchor: String,
    /// The operation.
    pub op: crate::DmOrderOp,
}

/// Federation to router on the orderer node: an operation from a pinned peer, already verified.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DmOrderInbound {
    /// Account anchor the submitting device belongs to.
    pub anchor: String,
    /// The pinned peer node that signed the call.
    pub origin_node: String,
    /// The operation.
    pub op: crate::DmOrderOp,
}

/// Gateway to router: publish the key packages of one device.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyPackagePublishCall {
    /// Account anchor of the authenticated session.
    pub anchor: String,
    /// Device of the authenticated session.
    pub device_id: String,
    /// The key packages.
    pub request: crate::KeyPackagePublishRequest,
}

/// Gateway to router: what one device has stored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyPackageStatusCall {
    /// Account anchor of the authenticated session.
    pub anchor: String,
    /// Device of the authenticated session.
    pub device_id: String,
}

/// Gateway or federation to router: fetch one key package per device of `anchor`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyPackageFetchCall {
    /// Account whose key packages are wanted.
    pub anchor: String,
    /// Authenticated requesting account (gateway only); absent on the public endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<String>,
}

/// Router paths of the key package and `dm_order` calls.
pub const DM_ORDER_ROUTER_PATH: &str = "/mvp1/dm-order";
/// Router path of an already verified `dm_order` call from a pinned peer.
pub const DM_ORDER_INBOUND_PATH: &str = "/mvp1/dm-order/inbound";
/// Router path of a key package publish.
pub const KEY_PACKAGE_PUBLISH_PATH: &str = "/mvp1/key-package/publish";
/// Router path of a key package status.
pub const KEY_PACKAGE_STATUS_PATH: &str = "/mvp1/key-package/status";
/// Router path of a key package fetch.
pub const KEY_PACKAGE_FETCH_PATH: &str = "/mvp1/key-package/fetch";

/// Same-node router-to-federation mTLS handoff; never served by an admin listener.
pub const HOME_SUBMIT_FORWARD_PATH: &str = "/internal/cross-node/forward";

/// Maximum compact handoff: one complete envelope, a 63-byte ASCII node id, optional call
/// metadata, and JSON framing.
pub const HOME_SUBMIT_FORWARD_MAX_BYTES: usize =
    ramflux_protocol::message::outer::MAX_COMPLETE_FRAME_BYTES
        + 63
        + br#"{"target_node":"","envelope":}"#.len()
        + br#","send_cost":{"cost_epoch":18446744073709551615,"work_nonce":18446744073709551615}"#
            .len()
        + 10_240;

/// Gateway submit that this node's federation must forward. Not an inter-node envelope field.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HomeSubmitForward {
    pub target_node: String,
    pub envelope: ramflux_protocol::Envelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_cost: Option<ramflux_protocol::send_cost::SendCost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<ForwardedCallMetadata>,
}
