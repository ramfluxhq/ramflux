// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]

use crate::{
    GatewayRelayTokenV3IssueRequest, GatewayRelayTokenV3IssueResponse, IdentityRegisterRequest,
    IdentityRegistrationResponse, InboxCursorResponse, InboxEntry,
    ItestMvp10OwnDeviceFanoutResponse, PrekeyPublishRequest, PrekeyResponse,
};
use redb::{ReadableDatabase, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PreAuthChallenge {
    pub challenge_id: String,
    pub source_ip_hash: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub used: bool,
}

pub const PRE_AUTH_PROTOCOL_VERSION: &str = "ramflux.itest.http.v1";
pub const DEFAULT_PRE_AUTH_COOKIE_SECRET: &str = "ramflux-itest-pre-auth-cookie-secret-v1";

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayPreAuthPolicy {
    pub enabled: bool,
    pub per_source_ip_handshake_rate: u32,
    pub window_seconds: u64,
    pub cookie_ttl_seconds: u64,
    pub auth_deadline_ms: u64,
    pub cookie_secret: String,
}

impl std::fmt::Debug for GatewayPreAuthPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GatewayPreAuthPolicy")
            .field("admission", &GatewayPreAuthConfig::from(self))
            .field("cookie_secret", &"<redacted>")
            .finish()
    }
}

impl Default for GatewayPreAuthPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            per_source_ip_handshake_rate: u32::MAX,
            window_seconds: 60,
            cookie_ttl_seconds: 60,
            auth_deadline_ms: 5_000,
            cookie_secret: DEFAULT_PRE_AUTH_COOKIE_SECRET.to_owned(),
        }
    }
}

/// Nonsecret gateway admission configuration. Admission remains disabled by default.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayPreAuthConfig {
    pub enabled: bool,
    pub per_source_ip_handshake_rate: u32,
    pub window_seconds: u64,
    pub cookie_ttl_seconds: u64,
    pub auth_deadline_ms: u64,
}
impl Default for GatewayPreAuthConfig {
    fn default() -> Self {
        let policy = GatewayPreAuthPolicy::default();
        Self::from(&policy)
    }
}
impl From<&GatewayPreAuthPolicy> for GatewayPreAuthConfig {
    fn from(policy: &GatewayPreAuthPolicy) -> Self {
        Self {
            enabled: policy.enabled,
            per_source_ip_handshake_rate: policy.per_source_ip_handshake_rate,
            window_seconds: policy.window_seconds,
            cookie_ttl_seconds: policy.cookie_ttl_seconds,
            auth_deadline_ms: policy.auth_deadline_ms,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayPreAuthMetrics {
    pub pre_auth_cookie_required: u64,
    pub pre_auth_cookie_failed: u64,
    pub deviceproof_rate_limited: u64,
    pub slowloris_auth_timeout: u64,
    #[serde(default)]
    pub checkpoint_failures: u64,
    #[serde(default)]
    pub checkpoint_outages: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayPreAuthChallengeResponse {
    pub challenge: String,
    pub pre_auth_cookie: String,
    pub retry_after_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GatewayPreAuthDecision {
    Accepted,
    Challenge(GatewayPreAuthChallengeResponse),
}

pub const GATEWAY_SESSION_PROTOCOL_VERSION: &str = "ramflux.gateway_session.v1";
pub const GATEWAY_OPEN_HASH_DOMAIN: &str = "ramflux.gateway.open.v1";
pub const GATEWAY_DEVICE_PROOF_HASH_DOMAIN: &str = "ramflux.gateway.device_proof.v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayOpenFrame {
    pub protocol_version: String,
    pub transport_kind: String,
    pub client_instance_id: String,
    pub device_id: String,
    pub target_delivery_id: String,
    pub stream_nonce: String,
    pub previous_session_id: Option<String>,
    pub resume_token_hash: Option<String>,
    pub last_seen_inbox_seq: Option<u64>,
    pub max_inflight_downstream: u32,
    pub max_inflight_upstream: u32,
    pub pre_auth_cookie: Option<String>,
    /// Deprecated and ignored by the gateway; retained for wire compatibility.
    /// Admission time comes from the server clock.
    pub pre_auth_now: Option<u64>,
    /// Deprecated and ignored by the gateway; retained for wire compatibility.
    /// Admission source comes from the observed transport peer.
    pub source_ip_hash: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayAuthFrame {
    pub signed_request: ramflux_protocol::SignedRequest,
    pub device_proof: ramflux_protocol::DeviceProof,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(from = "ramflux_protocol::CallSubmitCarrier")]
pub struct GatewaySubmitFrame {
    pub signed_request: ramflux_protocol::SignedRequest,
    pub envelope: ramflux_protocol::Envelope,
    /// Recipient home. Omitted when this node delivers the envelope itself.
    /// Boxed so `GatewayClientFrame::Submit` stays within the enum size budget.
    pub target_node: Option<Box<str>>,
    /// Caller-signed call intent. Absent on every submit that is not a one-to-one call.
    /// Boxed so `GatewayClientFrame::Submit` stays within the enum size budget.
    pub call_intent: Option<Box<ramflux_protocol::SignedCallIntentV1>>,
    /// Wake id the authenticated device is resolving. The id alone is not authority.
    pub wake_id: Option<String>,
    /// Call reference bound into the encrypted control before it was signed.
    pub call_ref: Option<String>,
    /// `answer`, `reject`, or `end` from an authenticated participant.
    pub call_terminal: Option<String>,
    /// Correlation authenticated by the complete call submission body.
    pub call_context: Option<Box<ramflux_protocol::CallSubmitContext>>,
    /// Sender work for an unaccepted direct message. Absent on authorized traffic.
    pub send_cost: Option<ramflux_protocol::send_cost::SendCost>,
}

impl From<ramflux_protocol::CallSubmitCarrier> for GatewaySubmitFrame {
    fn from(value: ramflux_protocol::CallSubmitCarrier) -> Self {
        Self {
            signed_request: value.signed_request,
            envelope: value.envelope,
            target_node: value.target_node.map(String::into_boxed_str),
            call_intent: value.call_intent,
            wake_id: value.wake_id,
            call_ref: value.call_ref,
            call_terminal: value.call_terminal,
            call_context: value.call_context.map(Box::new),
            send_cost: value.send_cost,
        }
    }
}
impl serde::Serialize for GatewaySubmitFrame {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(
            &ramflux_protocol::CallSubmitCarrierRef {
                signed_request: &self.signed_request,
                envelope: &self.envelope,
                target_node: self.target_node.as_deref(),
                call_intent: self.call_intent.as_deref(),
                wake_id: self.wake_id.as_deref(),
                call_ref: self.call_ref.as_deref(),
                call_terminal: self.call_terminal.as_deref(),
                call_context: self.call_context.as_deref(),
                send_cost: self.send_cost.as_ref(),
            },
            serializer,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayOwnDeviceFanoutFrame {
    pub signed_request: ramflux_protocol::SignedRequest,
    pub principal_id: String,
    pub source_device_id: String,
    pub envelope: ramflux_protocol::Envelope,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayOwnDeviceFanoutDelivery {
    pub device_id: String,
    pub target_delivery_id: String,
    pub outcome: String,
    pub inbox_seq: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayOwnDeviceFanoutResponse {
    pub principal_id: String,
    pub source_device_id: String,
    pub delivered: Vec<GatewayOwnDeviceFanoutDelivery>,
}

impl From<ItestMvp10OwnDeviceFanoutResponse> for GatewayOwnDeviceFanoutResponse {
    fn from(response: ItestMvp10OwnDeviceFanoutResponse) -> Self {
        Self {
            principal_id: response.principal_id,
            source_device_id: response.source_device_id,
            delivered: response
                .delivered
                .into_iter()
                .map(|delivery| GatewayOwnDeviceFanoutDelivery {
                    device_id: delivery.device_id,
                    target_delivery_id: delivery.target_delivery_id,
                    outcome: delivery.outcome,
                    inbox_seq: delivery.inbox_seq,
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayResumeFrame {
    pub target_delivery_id: String,
    pub after_inbox_seq: u64,
    pub limit: usize,
    pub resume_token: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewaySessionEstablishedFrame {
    pub session_id: String,
    pub gateway_id: String,
    pub accepted_cursor: Option<InboxCursorResponse>,
    pub resume_token: String,
    pub resume_window_seconds: u64,
    /// Present only when the call-resolution capability was negotiated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_session_generation: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GatewayForwardAck {
    pub envelope_id: String,
    pub target_delivery_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox_seq: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "frame_type", rename_all = "snake_case")]
pub enum GatewayClientFrame {
    PushRouteRegister {
        request: Box<crate::PushRouteRegistrationFrame>,
    },
    PushRouteDeregister {
        request: Box<crate::PushRouteDeregistrationFrame>,
    },
    PushRouteTest {
        request: Box<crate::PushRouteTestFrame>,
    },
    VoiceLease {
        request: Box<ramflux_protocol::VoiceLeaseFrame>,
    },
    /// Signed empty relay-credential request. The account is the live session, not this body.
    TurnCredential {
        request: Box<ramflux_protocol::TurnCredentialFrame>,
    },
    Attachment {
        request: Box<crate::AttachmentFrame>,
    },
    Open {
        open: GatewayOpenFrame,
    },
    Auth {
        auth: GatewayAuthFrame,
    },
    Submit {
        submit: GatewaySubmitFrame,
    },
    OwnDeviceFanout {
        fanout: GatewayOwnDeviceFanoutFrame,
    },
    IdentityRegister {
        request: IdentityRegisterRequest,
    },
    PrekeyPublish {
        request: PrekeyPublishRequest,
    },
    PrekeyFetch {
        device_id: String,
    },
    PrincipalManifestFetch {
        principal_id: String,
    },
    /// Publish this device's MLS key packages (one-time and last-resort).
    KeyPackagePublish {
        request: crate::KeyPackagePublishRequest,
    },
    /// What this device has stored; the answer says whether to top up.
    KeyPackageStatus {},
    /// One key package per device of `anchor` (the own home; peers use the public endpoint).
    KeyPackageFetch {
        anchor: String,
    },
    /// One `dm_order` operation (`submit`, `since`, `status`) for a DM or self group. The orderer
    /// is the home of the smaller anchor of a DM (the client knows it from the contact); absent or
    /// this node means this node orders.
    DmOrder {
        request: crate::DmOrderOp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        orderer_node: Option<String>,
    },
    /// First frame of a group `member` session (MLS-SPEC r1.2 2.1): spends one `open` token bound
    /// to `rf-lg-open-v1 || group_id || nonce`. Anonymous: no account, device or `Open`/`Auth`.
    GroupOpen {
        /// Base64url of the 32-byte group id.
        group_id: String,
        /// Base64url of the 68-byte `open`-bucket token.
        open_token: String,
        /// Base64url of the 32-byte session nonce the token is bound to.
        nonce: String,
    },
    /// First frame of a group `ident` session: one signed or invite-authorised op.
    GroupIdent {
        /// Base64url of the 32-byte group id (all zero for `create.prepare` and `create`).
        group_id: String,
    },
    /// One op of a group session; `body` is base64url, at most 768 KiB decoded.
    Group {
        request_id: String,
        op: String,
        #[serde(default)]
        body: String,
    },
    RelayTokenV3Issue {
        request: Box<GatewayRelayTokenV3IssueRequest>,
    },
    Ack {
        ack: ramflux_protocol::Ack,
    },
    Cursor {
        target_delivery_id: String,
    },
    Resume {
        resume: GatewayResumeFrame,
    },
    Nack {
        nack: ramflux_protocol::Nack,
    },
    Heartbeat {
        now: u64,
    },
    Close {
        reason: String,
    },
    /// Ask the gateway to re-admit the live native custody grant. A heartbeat does not.
    GrantRenew,
    /// Node-local push policy of this device (CENTRAL K9): class and mute. Never sent centre-ward.
    DevicePolicy {
        device_class: crate::DeviceClass,
        muted: bool,
    },
    /// "User active now" (K10). The SDK sends at most one per 60 s while active.
    Activity {},
    /// Notification state is empty on this device (K12 read fan-out). Clears the account's peers.
    NotificationsCleared {},
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "frame_type", rename_all = "snake_case")]
pub enum GatewayServerFrame {
    /// Replies to registration carry the signed request id, so a late reply is matched to
    /// its request and never mistaken for the answer to another frame.
    PushRouteRegistered {
        expires_at: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
    },
    PushRouteRefused {
        request_id: String,
        reason: String,
        #[serde(default)]
        code: crate::PushRouteRefusal,
    },
    PushRouteDeregistered {
        request_id: String,
        removed: u64,
    },
    /// Answer of `device.push_route.test`; `queued` is accepted into the wake queue, not delivered.
    PushRouteTested {
        request_id: String,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
    },
    VoiceLease {
        response: Box<ramflux_protocol::VoiceLeaseResponse>,
    },
    /// TURN REST credentials, or a typed refusal. The credential fields stay off logs.
    TurnCredentials {
        response: Box<ramflux_protocol::TurnCredentialResponse>,
    },
    Attachment {
        response: Box<crate::AttachmentReplyFrame>,
    },
    SessionEstablished {
        session: GatewaySessionEstablishedFrame,
    },
    Deliver {
        entry: InboxEntry,
    },
    ForwardAck {
        ack: GatewayForwardAck,
    },
    OwnDeviceFanout {
        response: GatewayOwnDeviceFanoutResponse,
    },
    IdentityRegistered {
        response: IdentityRegistrationResponse,
    },
    PrincipalManifest {
        response: ramflux_protocol::PrincipalLookupResponse<crate::DeviceManifestResponse>,
    },
    IdentityRegistrationRejected {
        reason_code: ramflux_protocol::IdentityDirectoryReason,
    },
    KeyPackagePublished {
        response: crate::KeyPackagePublishOutcome,
    },
    KeyPackageStatus {
        response: crate::KeyPackageStatusResponse,
    },
    KeyPackages {
        response: crate::KeyPackageFetchResponse,
    },
    DmOrder {
        reply: crate::DmOrderReply,
    },
    /// Answer to `GroupOpen` / `GroupIdent`: `ok`, or the refusal code (the session then closes).
    GroupOpened {
        status: String,
    },
    /// Answer to one `Group` op.
    GroupReply {
        request_id: String,
        reply: crate::GroupHostReply,
    },
    /// A subscribed member session: the group's log grew to `log_seq`; read to fetch it.
    GroupLogGrew {
        log_seq: u64,
    },
    PrekeyPublished {
        response: PrekeyResponse,
    },
    Prekey {
        response: PrekeyResponse,
    },
    RelayTokenV3Issued {
        response: Box<GatewayRelayTokenV3IssueResponse>,
    },
    Ack {
        cursor: InboxCursorResponse,
    },
    Cursor {
        cursor: Option<InboxCursorResponse>,
    },
    Resume {
        entries: Vec<InboxEntry>,
    },
    Nack {
        reason: String,
    },
    Heartbeat {
        now: u64,
    },
    /// Another device of this account read its notifications (K12 in-band clear).
    NotificationsCleared {},
    Drain {
        session_id: String,
        reason: String,
    },
    InBandWake {
        target_delivery_id: String,
        delivery_class: ramflux_protocol::DeliveryClass,
    },
    Ephemeral {
        envelope: ramflux_protocol::Envelope,
        expires_at_ms: u64,
    },
    EphemeralResult {
        envelope_id: String,
        /// Outcome and reason, coupled when the received bytes are decoded.
        #[serde(flatten)]
        result: ramflux_protocol::ephemeral::EphemeralSubmitResult,
    },
    Close {
        reason: String,
    },
    /// Authenticated call resolution. The wake may be finished while media stays open.
    CallResolved {
        context: ramflux_protocol::CallSubmitContext,
        state: ramflux_protocol::CallResolutionState,
        media_allowed: bool,
        wake_resolved: bool,
    },
    /// Server unix expiry of the renewed native grant. Still capped at 300 seconds.
    GrantRenewed {
        expires_at: u64,
    },
}

#[cfg(test)]
#[path = "gateway_frames_ephemeral_tests.rs"]
mod ephemeral_result_tests;
