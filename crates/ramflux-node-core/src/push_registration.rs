// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Device-session push registration; delivery identity and expiry are assigned by the server.
use crate::{DeviceAuthKeyResponse, NodeCoreError, PushProviderKind};
use serde::{Deserialize, Serialize};
pub const PUSH_ROUTE_PATH: &str = "/notify/v1/push-route";
/// Notify mesh path that deletes a device's routes on explicit deregistration.
pub const PUSH_ROUTE_DELETE_PATH: &str = "/notify/v1/push-route/delete";
/// Router mesh path answering many current device-authority lookups in one request.
pub const DEVICE_AUTH_KEYS_PATH: &str = "/mvp1/device-auth-keys";
/// Maximum devices per batched authority lookup.
pub const DEVICE_AUTH_KEY_BATCH_LIMIT: usize = 256;
/// Sliding route lifetime: every authenticated (re)registration restarts it. Long enough that a
/// device left in the background keeps receiving wakes; revocation deletes routes earlier.
pub const PUSH_ROUTE_TTL_SECONDS: u64 = 30 * 86_400;
/// Clients re-register when less than this much route lifetime remains.
pub const PUSH_ROUTE_RENEW_BEFORE_SECONDS: u64 = 15 * 86_400;
/// Cross-host clock tolerance for a gateway-issued control.
pub const PUSH_ROUTE_CONTROL_SKEW_SECONDS: u64 = 5;
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteRegistration {
    pub provider: PushProviderKind,
    pub token: String,
    /// Canonical unpadded base64url of 16 bytes, chosen by this account's device.
    pub route_tag: String,
    pub environment: PushRouteEnvironment,
    pub capability: PushRouteCapability,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub webpush_p256dh: Option<String>,
    #[serde(default)]
    pub webpush_auth: Option<String>,
    /// `true` when `token` is a sealed central token (`st`, central mode only). Omitted when false
    /// so direct-mode canonical bytes do not change.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sealed: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// Largest sealed token (`st`) in bytes, and its base64url length (`sv = 1`, see A2.3).
pub const SEALED_TOKEN_MIN_BYTES: usize = 52;
pub const SEALED_TOKEN_MAX_BYTES: usize = 1110;

/// `true` when `token` is a sealed central token: unpadded base64url, 52..1110 bytes, `sv = 1`,
/// `klen` 1..32, `kid` grammar `^[a-z0-9-]{1,32}$`, and the length of `2 + klen + 32 + 16` at least.
/// The node never opens the token; it checks only what it can see.
#[must_use]
pub fn sealed_token_valid(token: &str) -> bool {
    let Ok(bytes) = ramflux_protocol::decode_base64url(token) else {
        return false;
    };
    if ramflux_protocol::encode_base64url(&bytes) != token
        || !(SEALED_TOKEN_MIN_BYTES..=SEALED_TOKEN_MAX_BYTES).contains(&bytes.len())
        || bytes.first() != Some(&1)
    {
        return false;
    }
    let Some(&klen) = bytes.get(1) else {
        return false;
    };
    let klen = usize::from(klen);
    if !(1..=32).contains(&klen) || bytes.len() < 2 + klen + 32 + 16 {
        return false;
    }
    bytes.get(2..2 + klen).is_some_and(|kid| {
        kid.iter().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
    })
}

/// APNs host the node will use. FCM and Web Push are production only.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PushRouteEnvironment {
    Sandbox,
    Production,
}

/// How this registration wants its wakes delivered.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PushRouteCapability {
    /// Alert transport. Messages, and calls when the device did not register `VoIP`.
    Alert,
    /// APNs `PushKit`. Calls only.
    Voip,
}

/// `true` when `tag` is canonical unpadded base64url of exactly 16 bytes.
#[must_use]
pub fn push_route_tag_valid(tag: &str) -> bool {
    let Ok(decoded) = ramflux_protocol::decode_base64url(tag) else {
        return false;
    };
    decoded.len() == 16 && ramflux_protocol::encode_base64url(&decoded) == tag
}

fn capability_matches(provider: &PushProviderKind, capability: PushRouteCapability) -> bool {
    match provider {
        PushProviderKind::ApnsVoip => capability == PushRouteCapability::Voip,
        PushProviderKind::Apns | PushProviderKind::Fcm | PushProviderKind::WebPush => {
            capability == PushRouteCapability::Alert
        }
    }
}
impl std::fmt::Debug for PushRouteRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushRouteRegistration")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteRegistrationFrame {
    pub signed_request: ramflux_protocol::SignedRequest,
    pub body: PushRouteRegistration,
}
/// Explicit deregistration: removes the session device's route for one provider, or all.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteDeregistration {
    #[serde(default)]
    pub provider: Option<PushProviderKind>,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteDeregistrationFrame {
    pub signed_request: ramflux_protocol::SignedRequest,
    pub body: PushRouteDeregistration,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteDeleteBody {
    pub authority: DeviceAuthKeyResponse,
    pub provider: Option<PushProviderKind>,
    pub issued_at: u64,
    /// The client's control sequence; raises the device's deregistration fence.
    #[serde(default)]
    pub client_seq: Option<u64>,
}
/// Gateway-signed deletion request; its signature domain differs from registration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteDeleteControl {
    pub body: PushRouteDeleteBody,
    pub signature: String,
}
impl PushRouteDeleteControl {
    /// # Errors
    /// Rejects expired, future-dated or forged controls and malformed authority.
    pub fn verify(
        &self,
        key: &crate::NodeServiceSigningKey,
        now: u64,
    ) -> Result<(), NodeCoreError> {
        if self.body.issued_at > now.saturating_add(PUSH_ROUTE_CONTROL_SKEW_SECONDS)
            || now.saturating_sub(self.body.issued_at) > 30
        {
            return Err(NodeCoreError::Unauthorized("push route control expired".into()));
        }
        let bytes = ramflux_protocol::canonical_json_bytes(&self.body)
            .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
        key.verify_push_route_delete(&bytes, &self.signature)?;
        self.body.authority.authenticated_device_identity().map(|_| ())
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteControlBody {
    pub authority: DeviceAuthKeyResponse,
    pub registration: PushRouteRegistration,
    pub issued_at: u64,
    /// The client's control sequence; must be newer than the device's deregistration fence.
    #[serde(default)]
    pub client_seq: Option<u64>,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteControl {
    pub body: PushRouteControlBody,
    pub signature: String,
}
impl PushRouteControl {
    /// # Errors
    /// Rejects expired, future-dated, forged or non-current device authority.
    pub fn verify(
        &self,
        key: &crate::NodeServiceSigningKey,
        now: u64,
    ) -> Result<(), NodeCoreError> {
        if self.body.issued_at > now.saturating_add(PUSH_ROUTE_CONTROL_SKEW_SECONDS)
            || now.saturating_sub(self.body.issued_at) > 30
        {
            return Err(NodeCoreError::Unauthorized("push route control expired".into()));
        }
        let bytes = ramflux_protocol::canonical_json_bytes(&self.body)
            .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
        key.verify_push_route_control(&bytes, &self.signature)?;
        self.body.authority.authenticated_device_identity()?;
        self.body.registration.validate()
    }
}
impl PushRouteRegistration {
    /// # Errors
    /// Rejects oversized or malformed credentials before provider or storage access.
    pub fn validate(&self) -> Result<(), NodeCoreError> {
        let token_valid = !self.token.is_empty()
            && self.token.len() <= 4096
            && !self.token.chars().any(char::is_control);
        let keys_valid =
            [&self.webpush_auth, &self.webpush_p256dh, &self.endpoint].into_iter().all(|value| {
                value
                    .as_ref()
                    .is_none_or(|value| value.len() <= 4096 && !value.chars().any(char::is_control))
            });
        let sealed_valid = !self.sealed || sealed_token_valid(&self.token);
        if !token_valid
            || !keys_valid
            || !sealed_valid
            || !push_route_tag_valid(&self.route_tag)
            || !capability_matches(&self.provider, self.capability)
        {
            return Err(NodeCoreError::Unauthorized("push route credential rejected".into()));
        }
        Ok(())
    }
}

/// Batched lookup of current device authority by root-qualified device id.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthKeyBatchRequest {
    pub devices: Vec<String>,
}
/// One entry per requested device, in request order; unknown or invalid selectors are `None`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthKeyBatchResponse {
    pub keys: Vec<Option<DeviceAuthKeyResponse>>,
}
/// Whether `current` (from the router) still authorizes the stored route owner.
#[must_use]
pub fn push_route_owner_is_current(
    owner: &DeviceAuthKeyResponse,
    current: Option<&DeviceAuthKeyResponse>,
) -> bool {
    let Ok(identity) = owner.authenticated_device_identity() else {
        return false;
    };
    // The router keeps revoked records (with `revoked: true` and unchanged keys) so that
    // revocation stays visible; a revoked device is never a current route owner.
    current.is_some_and(|current| {
        !current.revoked
            && current.authenticated_device_identity().is_ok_and(|source| source == identity)
            && current.branch_public_key == owner.branch_public_key
            && current.device_epoch == owner.device_epoch
            && current.target_delivery_id == owner.target_delivery_id
    })
}

/// Why push route control was refused; clients choose their retry policy from it.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PushRouteRefusal {
    /// The node has no credential for the requested provider. Retry after a token or
    /// configuration change, or after a long interval.
    ProviderUnavailable,
    /// The request itself was refused (credential format, binding, authority).
    #[default]
    Rejected,
    /// Router or notify did not answer in time; retry with backoff.
    Unavailable,
    /// A newer control from the same session replaced this one before it ran, or a newer
    /// deregistration was already confirmed.
    Superseded,
    /// The caller is verifiably not the routes' bound owner; retrying cannot succeed.
    RejectedOwner,
    /// A code from a newer peer; treated as transient.
    #[serde(other)]
    Unknown,
}
/// Notify's answer to a registration control.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PushRouteRegisterAnswer {
    Registered { expires_at: u64 },
    Refused { code: PushRouteRefusal },
}

/// Gateway path the signed push test request is bound to (client session frame).
pub const PUSH_ROUTE_TEST_SIGNED_PATH: &str = "/notify/v1/push-route/test";
/// Notify mesh path of the authenticated push test. The gateway posts its signed test wake here.
pub const PUSH_ROUTE_TEST_PATH: &str = "/s13/notify/push-test";

/// Client request body of `device.push_route.test`. The route must be one of the caller's own.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteTestRequest {
    /// Route tag of one of the calling device's registered routes.
    pub route_tag: String,
}

/// Gateway to notify mesh request of the push test: the signed wake plus the one route it targets.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteTestMeshRequest {
    pub device_delivery_id: String,
    pub signed_wake: ramflux_protocol::SignedWakeV2,
    pub route_tag: String,
}

/// Signed session frame of the push test; its signature domain is the route-control one.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteTestFrame {
    pub signed_request: ramflux_protocol::SignedRequest,
    pub body: PushRouteTestRequest,
}

/// Answer of the push test. `queued` means accepted into the wake queue, not delivered.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteTestAnswer {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
}

impl PushRouteTestAnswer {
    /// Accepted into the wake queue.
    #[must_use]
    pub fn queued() -> Self {
        Self { status: "queued".to_owned(), reason: None, retry_after_ms: None }
    }

    /// Refused with a closed reason and an optional retry hint.
    #[must_use]
    pub fn refused(reason: &str, retry_after_ms: Option<u64>) -> Self {
        Self { status: "refused".to_owned(), reason: Some(reason.to_owned()), retry_after_ms }
    }
}
