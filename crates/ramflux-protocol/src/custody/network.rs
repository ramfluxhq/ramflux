// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Framed born-v3 registration/session requests; these never carry a legacy branch proof.

use super::account_delete::{AccountDeleteAuthorizationV1, NodeAccountDeleteReceiptV1};
use super::agent_register::{
    AgentPublishReceipt, CAPABILITY_MOBILE_ACCOUNT_DELETE, RegisterDecision, RegisterPlan,
};
use super::{
    BindingMode, BranchChallenge, BranchProofV3, DeviceRef, DeviceSet, Envelope,
    NodeIdentityRecord, RelayAcceptance,
};
use crate::agent_profile::AgentProfileEnvelope;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_CUSTODY_FRAME_BYTES: usize = 5 * 1024 * 1024;
pub const CUSTODY_RPC_PATH: &str = "/v3/custody/rpc";
pub const CUSTODY_REQUEST_PATH: &str = "/v3/custody/session";
/// Exact public historical authority lookup, scoped to delayed contact consent.
pub const CUSTODY_HISTORY_PATH_PREFIX: &str = "/mvp1/custody-history/";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub record: Envelope<DeviceSet>,
    pub compacted_ids: Option<Vec<String>>,
}
/// A one-use proof grants either authenticated reading or account management.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPurpose {
    Read,
    Manage,
}
impl MigrationPurpose {
    #[must_use]
    pub const fn capability(self) -> &'static str {
        match self {
            Self::Read => "message",
            Self::Manage => "register",
        }
    }
    #[must_use]
    pub const fn allows(self, action: crate::home_migration::Action) -> bool {
        match self {
            Self::Read => matches!(
                action,
                crate::home_migration::Action::Status
                    | crate::home_migration::Action::Resolve
                    | crate::home_migration::Action::Fence
            ),
            Self::Manage => true,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum CustodyProofAction {
    Publish {
        publication: Box<Publication>,
    },
    Register {
        prekey_bundle: Value,
    },
    OpenSession,
    HomeMigration {
        control_hash: String,
        publication: Box<Publication>,
        purpose: MigrationPurpose,
    },
    /// Dormant native carrier; authority/admission semantics belong to its consumer.
    PrekeyStatus {
        #[serde(
            deserialize_with = "native_carrier::query",
            serialize_with = "native_carrier::serialize_query"
        )]
        query: String,
    },
    /// Dormant native carrier, never a legacy Register prekey bundle.
    RegisterUpdate {
        #[serde(
            deserialize_with = "native_carrier::update",
            serialize_with = "native_carrier::serialize_update"
        )]
        update: String,
    },
    /// Dormant native pairing carrier (P01W).
    PairingIssue {
        request: Box<super::pairing::native::Issue>,
    },
    /// Dormant native pairing carrier (P01W).
    PairingCreate {
        request: Box<super::pairing::native::Create>,
    },
    /// Full data-only lease. Appended to preserve existing binary action discriminants.
    PairingDataLease {
        request: Box<super::pairing::full_transfer::lease::LeaseRequest>,
    },
    /// Agent first birth or custodian-primary rebind, admitted only with a current primary
    /// decision over the exact plan. Capability `register`.
    AgentPublish {
        publication: Box<Publication>,
        agent_profile: Box<AgentProfileEnvelope>,
        plan: Box<RegisterPlan>,
        authorization: Box<RegisterDecision>,
    },
    /// Retire one agent anchor. The current human primary may prove this after the host
    /// desktop is inactive. The agent device may prove it while that pair is still active.
    AgentRetire {
        agent_anchor: String,
    },
    /// Irreversibly delete the human account on the home node and coordinate central cleanup.
    /// Requires capability `mobile_account_delete` on the active mobile primary branch.
    AccountDelete {
        authorization: Box<AccountDeleteAuthorizationV1>,
    },
    /// Revoke only the caller's own secondary branch on the home node (`device.unlink_self`).
    /// Refused if the caller is the account's primary device.
    SelfRevokeBranch,
}
impl CustodyProofAction {
    #[must_use]
    pub const fn capability(&self) -> &'static str {
        match self {
            Self::Publish { .. }
            | Self::Register { .. }
            | Self::PrekeyStatus { .. }
            | Self::RegisterUpdate { .. }
            | Self::PairingIssue { .. }
            | Self::PairingCreate { .. }
            | Self::PairingDataLease { .. }
            | Self::AgentPublish { .. }
            | Self::AgentRetire { .. }
            | Self::SelfRevokeBranch => "register",
            Self::AccountDelete { .. } => CAPABILITY_MOBILE_ACCOUNT_DELETE,
            Self::HomeMigration { purpose, .. } => purpose.capability(),
            Self::OpenSession => "message",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum CustodySessionAction {
    UsernameDirectory {
        request: Box<crate::username_directory::NativeUsernameRequest>,
    },
    Lookup {
        device_ref: DeviceRef,
    },
    Submit {
        envelope: Box<crate::Envelope>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        send_cost: Option<crate::send_cost::SendCost>,
    },
    Inbox {
        after_seq: u64,
        limit: u32,
    },
    Ack {
        ack: Box<crate::Ack>,
    },
    HomeMigration {
        request: Box<crate::home_migration::Request>,
    },
    Close,
}
/// Durable new-principal daily window identified by the receiving node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityScope {
    PrefixDaily,
    GlobalDaily,
}

/// Server-owned reset time; no address or other admission budget is disclosed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityHint {
    pub scope: CapacityScope,
    pub resets_at_unix: u64,
}

/// The admission resource whose server-owned retry interval must be respected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryScope {
    PreAuthSource,
    NodeCapacity,
}

/// Admission retry interval; receivers clamp untrusted values again before waiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryHint {
    pub scope: RetryScope,
    pub retry_after_ms: u32,
}
impl RetryHint {
    pub const MIN_RETRY_AFTER_MS: u32 = 1_000;
    pub const MAX_RETRY_AFTER_MS: u32 = 3_600_000;

    #[must_use]
    pub const fn new(scope: RetryScope, retry_after_ms: u32) -> Self {
        Self { scope, retry_after_ms }.clamped()
    }

    #[must_use]
    pub const fn clamped(self) -> Self {
        let retry_after_ms = if self.retry_after_ms < Self::MIN_RETRY_AFTER_MS {
            Self::MIN_RETRY_AFTER_MS
        } else if self.retry_after_ms > Self::MAX_RETRY_AFTER_MS {
            Self::MAX_RETRY_AFTER_MS
        } else {
            self.retry_after_ms
        };
        Self { scope: self.scope, retry_after_ms }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame_type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CustodyClientFrame {
    CustodyOpen {
        binding_mode: BindingMode,
    },
    NodeIdentity {
        record_hash: Option<String>,
    },
    Challenge {
        device_ref: DeviceRef,
        action: CustodyProofAction,
    },
    Prove {
        action: CustodyProofAction,
        proof: Box<Envelope<BranchProofV3>>,
    },
    Request {
        session_id: String,
        request: Box<crate::SignedRequest>,
        action: CustodySessionAction,
    },
    /// Switch this authenticated connection into the ordinary gateway session protocol.
    GatewayHandoff {
        session_id: String,
    },
    /// Execute mobile-only self-service account deletion bound to this connection's TLS exporter.
    DeleteAccount {
        authorization: Box<AccountDeleteAuthorizationV1>,
        proof: Box<Envelope<BranchProofV3>>,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyRefusal {
    Unsupported,
    InvalidInput,
    AuthorityUnavailable,
    PrincipalIdTaken,
    ChallengeUnknown,
    ChallengeExpired,
    Replay,
    BindingRefused,
    SessionRequired,
    SessionExpired,
    UpdateRequired,
    Capacity,
    /// Temporary listener saturation; retry on a fresh connection after backoff.
    Busy,
    PersistenceUnavailable,
    HomeMigration {
        reason: crate::home_migration::Refusal,
        nack: Option<Box<crate::Nack>>,
    },
    // Append variants to preserve the existing postcard discriminants.
    AbortedRetrySafe,
    CapacityRetryAfter {
        retry_after_ms: u64,
    },
    IdempotencyConflict,
    PayloadTooLarge,
    /// The connection served its frame budget and will not read another request.
    FrameLimit,
    /// A headless record's first birth or changed custodian primary needs `AgentPublish`.
    AgentAuthorizationRequired,
    /// The agent is retired, or its host desktop or approving primary is not an active
    /// device of the custodian's current record. A missing host binding fails the same way.
    AgentRetired,
    /// A submit to or from a suspended or retired agent. Not accepted and not queued.
    RecipientUnreachable,
    /// The stored custodian anchor, the stored host owner and the proposed owner are not
    /// one account. A missing stored owner is the same refusal. Cross-human transfer is refused.
    OwnerContinuity,
    RecipientPolicyUnavailable,
    RecipientBlocked,
    ReachClosed,
    SendCostRequired,
    SendCostRejected,
    AccountDeleted,
    MobilePrimaryRequired,
    StaleAuthorityEpoch,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodySession {
    pub session_id: String,
    pub device_ref: DeviceRef,
    pub target_delivery_id: String,
    pub record_hash: String,
    pub proof_hash: String,
    pub binding_mode: BindingMode,
    pub expires_at: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyPeer {
    pub publication: Publication,
    pub custodian_publication: Option<Publication>,
    pub device_ref: DeviceRef,
    pub target_delivery_id: String,
    pub prekey_bundle: Value,
}
/// Signed native account evidence, independently checked against the caller's durable pins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyAuthority {
    pub publication: Publication,
    pub custodian_publication: Option<Publication>,
}
/// Complete v3 directory evidence and the currently registered branch prekeys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyManifest {
    pub publication: Publication,
    pub custodian_publication: Option<Publication>,
    pub devices: Vec<CustodyManifestDevice>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyManifestDevice {
    pub device_ref: DeviceRef,
    pub target_delivery_id: String,
    pub prekey_bundle: Value,
    /// The same signed declaration endorsed by the attached custody publication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_layer: Option<super::SignedLayerDeclaration>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame_type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CustodyServerFrame {
    UsernameDirectory {
        response: Box<crate::username_directory::NativeUsernameReply>,
    },
    NodeIdentity {
        record: Box<Envelope<NodeIdentityRecord>>,
        audience: String,
        binding_mode: BindingMode,
        proxy_key_custody: Option<String>,
    },
    Challenge {
        challenge: BranchChallenge,
    },
    Published {
        record_hash: String,
    },
    Registered {
        device_ref: DeviceRef,
        target_delivery_id: String,
    },
    SessionEstablished {
        session: CustodySession,
    },
    Peer {
        peer: Box<CustodyPeer>,
    },
    Submitted {
        envelope_id: String,
        outcome: String,
    },
    Inbox {
        entries: Vec<Value>,
    },
    Acked {
        inbox_seq: u64,
    },
    HomeMigration {
        response: Box<crate::home_migration::Response>,
    },
    /// Dormant native pairing reply. Never a session, publication, or account grant.
    Pairing {
        reply: Box<super::pairing::native::PairingReply>,
    },
    Closed,
    Refused {
        code: CustodyRefusal,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capacity: Option<CapacityHint>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry: Option<RetryHint>,
    },
    /// Node-signed data capability; never an ordinary session or publication receipt.
    PairingDataLease {
        lease: Box<Envelope<super::pairing::full_transfer::lease::DataLease>>,
    },
    /// Receipt of an admitted `AgentPublish`; an exact replay returns the stored one.
    AgentPublished {
        receipt: Box<AgentPublishReceipt>,
    },
    /// Receipt of an admitted `AgentRetire`. A second retire of the same anchor returns this
    /// frame again. The refusal of a later action is [`CustodyRefusal::AgentRetired`].
    AgentRetired {
        agent_anchor: String,
    },
    /// Signed home-node receipt of an admitted `AccountDelete` (or idempotent replay).
    AccountDeleted {
        receipt: Box<NodeAccountDeleteReceiptV1>,
    },
    /// Confirmation that a secondary device self-revoked its own branch state on the home node.
    BranchSelfRevoked {
        device_ref: DeviceRef,
    },
}
/// Authenticated internal mesh request. Direct-exporter evidence is deliberately
/// absent: only the listener holding the actual TLS connection may supply it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum CustodyMeshRequest {
    Disconnect {
        connection_id: String,
    },
    NodeIdentity {
        record_hash: Option<String>,
    },
    Challenge {
        device_ref: DeviceRef,
        action: CustodyProofAction,
        binding_mode: BindingMode,
        client_source: String,
        connection_id: String,
    },
    Prove {
        action: CustodyProofAction,
        proof: Box<Envelope<BranchProofV3>>,
        receipt: Option<Box<Envelope<RelayAcceptance>>>,
        connection_id: String,
    },
    Request {
        connection_id: String,
        session_id: String,
        request: Box<crate::SignedRequest>,
        action: CustodySessionAction,
    },
    /// Re-admit the live native session grant. The gateway keeps the connection id
    /// from the original proof; this is not a new proof and not a new session id.
    RenewNativeSession {
        session_id: String,
        connection_id: String,
    },
    /// Internal mesh forwarding of [`CustodyClientFrame::DeleteAccount`].
    DeleteAccount {
        authorization: Box<AccountDeleteAuthorizationV1>,
        proof: Box<Envelope<BranchProofV3>>,
        receipt: Option<Box<Envelope<RelayAcceptance>>>,
        connection_id: String,
    },
}

impl CustodyRefusal {
    /// Stable name a client may print. Nested variants do not include their payload.
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::Unsupported => "Unsupported",
            Self::InvalidInput => "InvalidInput",
            Self::AuthorityUnavailable => "AuthorityUnavailable",
            Self::PrincipalIdTaken => "PrincipalIdTaken",
            Self::ChallengeUnknown => "ChallengeUnknown",
            Self::ChallengeExpired => "ChallengeExpired",
            Self::Replay => "Replay",
            Self::BindingRefused => "BindingRefused",
            Self::SessionRequired => "SessionRequired",
            Self::SessionExpired => "SessionExpired",
            Self::UpdateRequired => "UpdateRequired",
            Self::Capacity => "Capacity",
            Self::Busy => "Busy",
            Self::PersistenceUnavailable => "PersistenceUnavailable",
            Self::HomeMigration { .. } => "HomeMigration",
            Self::AbortedRetrySafe => "AbortedRetrySafe",
            Self::CapacityRetryAfter { .. } => "CapacityRetryAfter",
            Self::IdempotencyConflict => "IdempotencyConflict",
            Self::PayloadTooLarge => "PayloadTooLarge",
            Self::FrameLimit => "FrameLimit",
            Self::AgentAuthorizationRequired => "AgentAuthorizationRequired",
            Self::AgentRetired => "agent_retired",
            Self::RecipientUnreachable => "recipient_unreachable",
            Self::OwnerContinuity => "owner_continuity",
            Self::RecipientPolicyUnavailable => "recipient_policy_unavailable",
            Self::RecipientBlocked => "recipient_blocked",
            Self::ReachClosed => "reach_closed",
            Self::SendCostRequired => "send_cost_required",
            Self::SendCostRejected => "send_cost_rejected",
            Self::AccountDeleted => "account_deleted",
            Self::MobilePrimaryRequired => "account_delete_mobile_primary_required",
            Self::StaleAuthorityEpoch => "stale_authority_epoch",
        }
    }
}

impl std::fmt::Display for CustodyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for CustodyRefusal {}
/// Hash the complete operation before issuing its one-use challenge.
/// # Errors
/// Rejects canonical serialization failure.
pub fn custody_action_hash(action: &CustodyProofAction) -> Result<String, crate::ProtocolError> {
    super::framed_hash("ramflux.identity.custody_action.v1", action)
}
/// Hash the complete per-session operation for its signed request.
/// # Errors
/// Rejects canonical serialization failure.
pub fn custody_session_action_hash(
    action: &CustodySessionAction,
) -> Result<String, crate::ProtocolError> {
    super::framed_hash("ramflux.identity.custody_session_action.v1", action)
}

#[cfg(test)]
mod capacity_hint_tests {
    use super::*;
    #[test]
    fn capacity_hint_round_trips_and_old_refusal_shape_still_parses()
    -> Result<(), Box<dyn std::error::Error>> {
        let old = serde_json::json!({"frame_type":"refused", "code":"capacity"});
        let absent: CustodyServerFrame = serde_json::from_value(old.clone())?;
        assert_eq!(
            absent,
            CustodyServerFrame::Refused {
                code: CustodyRefusal::Capacity,
                capacity: None,
                retry: None,
            }
        );
        assert_eq!(serde_json::to_value(&absent)?, old);
        for scope in [CapacityScope::PrefixDaily, CapacityScope::GlobalDaily] {
            let frame = CustodyServerFrame::Refused {
                code: CustodyRefusal::Capacity,
                capacity: Some(CapacityHint { scope, resets_at_unix: 172_800 }),
                retry: None,
            };
            let bytes = serde_json::to_vec(&frame)?;
            assert_eq!(serde_json::from_slice::<CustodyServerFrame>(&bytes)?, frame);
            let value: serde_json::Value = serde_json::from_slice(&bytes)?;
            assert_eq!(value["capacity"]["resets_at_unix"], 172_800);
            assert_eq!(
                value["capacity"]["scope"],
                if scope == CapacityScope::PrefixDaily { "prefix_daily" } else { "global_daily" }
            );
        }
        Ok(())
    }

    #[test]
    fn reason_code_names_the_variant_and_hides_nested_payload() {
        assert_eq!(CustodyRefusal::BindingRefused.reason_code(), "BindingRefused");
        assert_eq!(CustodyRefusal::AuthorityUnavailable.reason_code(), "AuthorityUnavailable");
        assert_eq!(CustodyRefusal::SessionRequired.reason_code(), "SessionRequired");
        assert_eq!(CustodyRefusal::AbortedRetrySafe.reason_code(), "AbortedRetrySafe");
        assert_eq!(CustodyRefusal::FrameLimit.reason_code(), "FrameLimit");
        let nested = CustodyRefusal::CapacityRetryAfter { retry_after_ms: 5 };
        assert_eq!(nested.reason_code(), "CapacityRetryAfter");
        assert!(!nested.reason_code().contains('5'));
    }
}

#[cfg(test)]
mod retry_hint_tests {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OldRefusal {
        frame_type: String,
        code: CustodyRefusal,
    }

    #[test]
    fn refused_retry_hint_roundtrip_and_strict_decode() -> Result<(), Box<dyn std::error::Error>> {
        let vector = br#"{"frame_type":"refused","code":"busy","retry":{"scope":"pre_auth_source","retry_after_ms":2000}}"#;
        let frame: CustodyServerFrame = super::super::decode(vector, 4096)?;
        assert_eq!(
            frame,
            CustodyServerFrame::Refused {
                code: CustodyRefusal::Busy,
                capacity: None,
                retry: Some(RetryHint { scope: RetryScope::PreAuthSource, retry_after_ms: 2000 }),
            }
        );
        assert_eq!(serde_json::to_value(&frame)?, serde_json::from_slice::<Value>(vector)?);
        let old = br#"{"frame_type":"refused","code":"busy"}"#;
        assert_eq!(
            super::super::decode::<CustodyServerFrame>(old, 4096)?,
            CustodyServerFrame::Refused { code: CustodyRefusal::Busy, capacity: None, retry: None }
        );
        for field in [
            serde_json::json!({"scope":"account","retry_after_ms":2000}),
            serde_json::json!({"scope":"node_capacity","retry_after_ms":2000,"unknown":true}),
        ] {
            let bytes = serde_json::to_vec(
                &serde_json::json!({"frame_type":"refused","code":"busy","retry":field}),
            )?;
            assert!(super::super::decode::<CustodyServerFrame>(&bytes, 4096).is_err());
        }
        let legacy: OldRefusal = serde_json::from_slice(old)?;
        assert_eq!(legacy.frame_type, "refused");
        assert_eq!(legacy.code, CustodyRefusal::Busy);
        assert!(serde_json::from_slice::<OldRefusal>(vector).is_err());
        Ok(())
    }
}

// Keep the enclosing action/proof in custody JCS. Only the embedded value is RFS1.
mod native_carrier {
    use crate::dm_fs_v3::{OwnerPrekeyUpdate, OwnerStatusQuery, WireType};
    use serde::{Deserialize, Deserializer, Serializer};
    fn validate(value: &str, update: bool) -> Result<(), &'static str> {
        let kind = if update { WireType::OwnerPrekeyUpdate } else { WireType::OwnerStatusQuery };
        let cap = kind.ceiling().min(65_536);
        if value.len() > (cap * 4).div_ceil(3) {
            return Err("native custody carrier byte limit");
        }
        let bytes =
            crate::decode_base64url(value).map_err(|_| "native custody carrier base64url")?;
        if bytes.len() > cap || crate::encode_base64url(&bytes) != value {
            return Err("native custody carrier encoding");
        }
        if update {
            OwnerPrekeyUpdate::from_bytes(&bytes).map(|_| ())
        } else {
            OwnerStatusQuery::from_bytes(&bytes).map(|_| ())
        }
        .map_err(|_| "native custody carrier RFS1")
    }
    pub(super) fn query<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let value = String::deserialize(d)?;
        validate(&value, false).map_err(serde::de::Error::custom)?;
        Ok(value)
    }
    pub(super) fn update<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let value = String::deserialize(d)?;
        validate(&value, true).map_err(serde::de::Error::custom)?;
        Ok(value)
    }
    pub(super) fn serialize_query<S: Serializer>(value: &str, s: S) -> Result<S::Ok, S::Error> {
        validate(value, false).map_err(serde::ser::Error::custom)?;
        s.serialize_str(value)
    }
    pub(super) fn serialize_update<S: Serializer>(value: &str, s: S) -> Result<S::Ok, S::Error> {
        validate(value, true).map_err(serde::ser::Error::custom)?;
        s.serialize_str(value)
    }
}

#[cfg(test)]
mod agent_publish_wire_tests {
    use super::*;

    #[test]
    fn agent_refusal_and_receipt_frame_names_are_stable() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(
            CustodyRefusal::AgentAuthorizationRequired.reason_code(),
            "AgentAuthorizationRequired"
        );
        let frame = CustodyServerFrame::AgentPublished {
            receipt: Box::new(AgentPublishReceipt {
                request_id: "request".into(),
                request_hash: "hash".into(),
                record_hash: "record".into(),
                profile_hash: "profile".into(),
                custodian_head_hash: "head".into(),
                custodian_primary: DeviceRef {
                    account_anchor: "anchor".into(),
                    device_id: "phone".into(),
                    device_epoch: 1,
                },
                accepted_at: 1,
            }),
        };
        let value = serde_json::to_value(&frame)?;
        assert_eq!(value["frame_type"], "agent_published");
        assert_eq!(serde_json::from_value::<CustodyServerFrame>(value)?, frame);
        Ok(())
    }
}
