// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Admission fence for the in-process voice session. The host cannot grant it.

/// Why media cannot run. Credential-free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateReason {
    /// The OS has not reported the route ready.
    AudioInactive,
    /// The call is not in `active`.
    CallNotActive,
    /// The gateway still holds media.
    GatewayHold,
    /// A required relay could not be obtained.
    LeaseUnavailable,
    /// The account is locked.
    Locked,
    /// The session is closed.
    Terminal,
    /// The peer or the gateway generation changed.
    ResyncRequired,
}

/// A snapshot of the admission fence.
#[derive(Clone, Copy, Debug)]
pub struct GateSnapshot {
    /// Current refusal, if the gate is not fully open.
    pub reason: Option<GateReason>,
    /// I/O generation. A route change increments it.
    pub generation: u64,
    /// Host audio is active and the SDK gate allows it.
    pub audio_active: bool,
    /// The session has been stopped.
    pub retired: bool,
}

/// Frame counters copied into the public `M` row.
#[derive(Clone, Copy, Debug, Default)]
pub struct MediaStats {
    /// Sealed frames handed to the peer connection.
    pub sent: u64,
    /// Frames that authenticated.
    pub authenticated: u64,
    /// Frames that decoded to PCM.
    pub played: u64,
    /// Gaps concealed by the codec.
    pub concealed: u64,
    /// Sends the track rejected.
    pub send_errors: u64,
    /// Kept so the public row stays stable. WebRTC does not rebind a relay allocation.
    pub rebinds_answered: u64,
    /// Milliseconds since the last authenticated packet, when known.
    pub since_last_packet_ms: Option<u64>,
    /// Video target bitrate. Zero until video transport exists.
    pub video_target_bps: u32,
    /// Peer keyframe request revision. Zero until video transport exists.
    pub keyframe_request_revision: u32,
    /// Applied keyframe revision. Zero until video transport exists.
    pub keyframe_ack_revision: u32,
}
