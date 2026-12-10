// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One-to-one voice signaling and opaque relay allocation wire contracts.
use serde::{Deserialize, Serialize};

/// A device bound to its account root, rather than an unqualified device label.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CallEndpoint {
    pub principal_id: String,
    pub root_public_key: String,
    pub device_id: String,
}
/// Stable machine-readable source for a call that ended with `end_reason = "failed"`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceCallFailureReason {
    AuthorityUnavailable,
    AuthorityRefused,
    RelayUnavailable,
    MediaLeaseExpired,
    DaemonRestarted,
    #[default]
    SignalingUnavailable,
}
/// Video offer carried by the caller's Invite (video calls). Carries no key material.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VideoOffer {
    pub version: u32,
    pub codec: String,
    pub profile: String,
    pub max_rung: u32,
    pub packet_format: u32,
    pub receive_enabled: bool,
}
/// Callee's answer to a video offer. `accepted = false` is explicit audio-only consent.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VideoSelection {
    pub version: u32,
    pub accepted: bool,
    pub codec: String,
    pub profile: String,
    pub max_rung: u32,
    pub packet_format: u32,
    pub receive_enabled: bool,
}
/// Largest SDP a call control may carry. Audio-only descriptions fit; larger text is refused.
pub const MAX_SDP_BYTES: usize = 16 * 1024;
/// Largest trickle candidate line, including the `candidate:` prefix.
pub const MAX_ICE_CANDIDATE_BYTES: usize = 512;
/// Largest SDP media-identification tag.
pub const MAX_ICE_MID_BYTES: usize = 32;
/// Largest DTLS fingerprint value (`sha-256` plus the colon-separated digest).
pub const MAX_FINGERPRINT_BYTES: usize = 128;

/// Authenticated signaling action carried inside a pair-session control envelope.
/// Media keys are not on this wire. SDP, trickle ICE and ICE restart are bound to
/// the enclosing control's call, sender device and `generation`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum CallAction {
    Invite {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        video_offer: Option<VideoOffer>,
    },
    Ringing,
    Answer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        video_selection: Option<VideoSelection>,
    },
    Reject,
    Busy,
    Hangup,
    Timeout,
    Failed,
    AnsweredElsewhere,
    /// Sender's video state. Keys stay off the wire.
    VideoTrack {
        revision: u64,
        enabled: bool,
        max_rung: u32,
    },
    /// Local description for this call, device and media generation.
    Sdp {
        generation: u64,
        sdp_type: String,
        sdp: String,
        fingerprint: String,
    },
    /// One trickle ICE candidate. An empty `candidate` is end-of-candidates.
    Ice {
        generation: u64,
        mid: String,
        mline_index: u32,
        candidate: String,
    },
    /// Ask the peer to accept a new media generation and the offer that follows.
    Restart {
        generation: u64,
    },
}
/// No `Debug`: actions contain media secrets and allocation bearer credentials.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CallControl {
    pub schema: String,
    pub call_id: String,
    pub conversation_id: String,
    pub caller: CallEndpoint,
    pub callee: CallEndpoint,
    pub sender: CallEndpoint,
    pub seq: u64,
    pub created_at: i64,
    pub body: CallAction,
    /// Fresh per-target call reference bound into this encrypted control before it is signed.
    /// Absent on controls that are not a one-to-one call wake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_ref: Option<String>,
    /// Verified original Start, present only on an invitation carrying a call reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_start: Option<crate::SignedCallIntentV1>,
    pub signature: String,
}
/// Issuance scope signed by a live authenticated caller session.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceAllocationRequest {
    pub call_id: String,
    pub caller: CallEndpoint,
    pub callee: CallEndpoint,
}
/// One participant's credentials, issued only over that participant's authenticated gateway.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceAllocation {
    pub lease_id: String,
    pub endpoint: String,
    pub side: u8,
    pub token: String,
    pub rebind_key: String,
    pub expires_at: u64,
    pub hard_expires_at: u64,
}
/// Public lease advertisement; no credential crosses the peer signaling channel.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VoicePeerAllocation {
    pub lease_id: String,
    pub endpoint: String,
    pub expires_at: u64,
    pub hard_expires_at: u64,
}
/// Callee-device signature authorizing exactly one immutable lease scope and deadline.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceLeaseConsent {
    pub scope: VoiceAllocationRequest,
    pub lease_id: String,
    pub expires_at: u64,
    pub signature: String,
}
/// Domain-separated consent bytes; never include media key material or conversation identifiers.
/// # Errors
/// Returns protocol serialization errors.
pub fn voice_lease_consent_bytes(
    consent: &VoiceLeaseConsent,
) -> Result<Vec<u8>, crate::ProtocolError> {
    crate::canonical_json_bytes(&(
        "ramflux.voice.lease-consent.v1",
        &consent.scope,
        &consent.lease_id,
        consent.expires_at,
    ))
}
impl VoiceAllocation {
    #[must_use]
    pub fn for_callee(&self) -> VoicePeerAllocation {
        VoicePeerAllocation {
            lease_id: self.lease_id.clone(),
            endpoint: self.endpoint.clone(),
            expires_at: self.expires_at,
            hard_expires_at: self.hard_expires_at,
        }
    }
}
impl std::fmt::Debug for VoiceAllocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceAllocation")
            .field("lease_id", &self.lease_id)
            .field("side", &self.side)
            .finish_non_exhaustive()
    }
}
/// Explicit video state in Rust, encoded as a JSON boolean at the host boundary.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(from = "bool", into = "bool")]
pub enum VideoFlag {
    #[default]
    Disabled,
    Enabled,
}

impl VideoFlag {
    /// Whether this capability, consent or track is enabled.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

impl From<bool> for VideoFlag {
    fn from(enabled: bool) -> Self {
        if enabled { Self::Enabled } else { Self::Disabled }
    }
}

impl From<VideoFlag> for bool {
    fn from(flag: VideoFlag) -> Self {
        flag.is_enabled()
    }
}

/// Daemon-owned public video projection, shared by list, mutation replies and journal events.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CallVideoState {
    pub offered: VideoFlag,
    pub negotiated: VideoFlag,
    pub local_enabled: VideoFlag,
    pub peer_enabled: VideoFlag,
    pub local_receive_enabled: VideoFlag,
    pub peer_receive_enabled: VideoFlag,
    pub local_revision: u32,
    pub peer_revision: u32,
    pub max_rung: u32,
}

impl CallVideoState {
    /// Fences both directions and receive consent in a terminal public row.
    pub fn retire(&mut self) {
        self.negotiated = VideoFlag::Disabled;
        self.local_enabled = VideoFlag::Disabled;
        self.peer_enabled = VideoFlag::Disabled;
        self.local_receive_enabled = VideoFlag::Disabled;
        self.peer_receive_enabled = VideoFlag::Disabled;
    }
}

/// Daemon-owned public call state, shared by list, mutation replies and journal events.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CallRow {
    pub call_id: String,
    pub conversation_id: String,
    pub peer_id: String,
    pub direction: String,
    pub state: String,
    pub end_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<VoiceCallFailureReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_reason: Option<VoiceCallFailureReason>,
    pub seq: u64,
    pub created_at: i64,
    pub answered_at: Option<i64>,
    pub ended_at: Option<i64>,
    pub media_generation: u64,
    #[serde(default)]
    pub video: CallVideoState,
}

/// A node-mesh lease mutation; UDP keepalives cannot renew authorization.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum VoiceLeaseRequest {
    Allocate { scope: VoiceAllocationRequest },
    Accept { consent: Box<VoiceLeaseConsent> },
    Renew { consent: Box<VoiceLeaseConsent> },
    Release { scope: VoiceAllocationRequest },
}
/// Secret-free lease mutation acknowledgment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VoiceLeaseStatus {
    pub expires_at: u64,
}

/// Authenticated client request, bound to the live gateway session and exact lease mutation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceLeaseFrame {
    pub signed_request: crate::SignedRequest,
    pub body: VoiceLeaseRequest,
}
/// Redacted response variants, shared by both gateway transports.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum VoiceLeaseResponse {
    Allocation { allocation: VoiceAllocation },
    Status { status: VoiceLeaseStatus },
    Refused { reason: VoiceCallFailureReason },
}

impl Drop for VoiceAllocation {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.token.zeroize();
        self.rebind_key.zeroize();
    }
}
impl Drop for CallAction {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::Sdp { sdp, fingerprint, .. } => {
                sdp.zeroize();
                fingerprint.zeroize();
            }
            Self::Ice { candidate, .. } => candidate.zeroize(),
            _ => {}
        }
    }
}

/// Shape check for SDP, trickle ICE and restart. Call, device and generation binding
/// stay with the signed [`CallControl`] that carries this action.
///
/// # Errors
/// The description, candidate or fingerprint is outside the published bounds, or the
/// fingerprint does not match every `a=fingerprint` line in the bundled SDP.
pub fn check_media_control(action: &CallAction) -> Result<(), &'static str> {
    match action {
        CallAction::Sdp { sdp_type, sdp, fingerprint, .. } => check_sdp(sdp_type, sdp, fingerprint),
        CallAction::Ice { mid, mline_index, candidate, .. } => {
            check_ice(mid, *mline_index, candidate)
        }
        CallAction::Restart { .. }
        | CallAction::Invite { .. }
        | CallAction::Answer { .. }
        | CallAction::VideoTrack { .. }
        | CallAction::Ringing
        | CallAction::Reject
        | CallAction::Busy
        | CallAction::Hangup
        | CallAction::Timeout
        | CallAction::Failed
        | CallAction::AnsweredElsewhere => Ok(()),
    }
}

fn check_sdp(sdp_type: &str, sdp: &str, fingerprint: &str) -> Result<(), &'static str> {
    if sdp_type != "offer" && sdp_type != "answer" {
        return Err("sdp type");
    }
    if sdp.is_empty() || sdp.len() > MAX_SDP_BYTES || fingerprint.len() > MAX_FINGERPRINT_BYTES {
        return Err("sdp length");
    }
    if !sdp.lines().any(|line| line.trim().starts_with("m=audio")) {
        return Err("sdp audio");
    }
    let mut found: Option<&str> = None;
    for line in sdp.lines() {
        let Some(value) = line.trim().strip_prefix("a=fingerprint:") else { continue };
        if found.is_some_and(|previous| previous != value.trim()) {
            return Err("sdp fingerprint");
        }
        found = Some(value.trim());
    }
    match found {
        Some(value) if value == fingerprint && !value.is_empty() => Ok(()),
        _ => Err("sdp fingerprint"),
    }
}

fn check_ice(mid: &str, mline_index: u32, candidate: &str) -> Result<(), &'static str> {
    if mid.len() > MAX_ICE_MID_BYTES || mline_index > 16 {
        return Err("ice mid");
    }
    if candidate.is_empty() {
        return Ok(());
    }
    if candidate.len() > MAX_ICE_CANDIDATE_BYTES || !candidate.starts_with("candidate:") {
        return Err("ice candidate");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::CallAction;

    #[test]
    fn failed_control_keeps_the_legacy_wire_shape() -> serde_json::Result<()> {
        let action: CallAction = serde_json::from_value(serde_json::json!({"action":"failed"}))?;
        assert!(matches!(action, CallAction::Failed));
        assert_eq!(serde_json::to_value(&action)?, serde_json::json!({"action":"failed"}));
        Ok(())
    }
}
