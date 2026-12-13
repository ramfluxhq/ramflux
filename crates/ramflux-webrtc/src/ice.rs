// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local ICE candidates gathered by one voice peer connection, and its ICE link health.
//!
//! `client::call::ice::ice_servers_from_turn` is the only builder of ICE servers.
//! This module does not fetch, cache, or log a username or credential.

/// One local trickle candidate. The address stays inside `candidate` and is not logged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalCandidate {
    /// SDP media identification tag. Empty when the gatherer did not set one.
    pub mid: String,
    /// Index of the `m=` section.
    pub mline_index: u32,
    /// The `candidate:` line.
    pub candidate: String,
}

/// How long the local ICE link may stay `disconnected` before the owner restarts ICE.
///
/// The ICE agent reports `disconnected` after 5 s without a response and `failed` only after
/// 25 s. A lost interface never comes back on its own, so waiting for `failed` costs 20 s of
/// silence; 3 s more keeps a short radio fade from causing a restart.
pub const ICE_DISCONNECT_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

/// The local ICE connection state, reduced to what call recovery reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IceLink {
    /// `connected` or `completed`.
    Connected,
    /// `disconnected`: no response for a while; it may still recover.
    Disconnected,
    /// `failed`: every pair failed.
    Failed,
    /// `new`, `checking` or `closed`.
    Other,
}

/// The local ICE link of one peer connection and when it last changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IceHealth {
    /// The current state.
    pub link: IceLink,
    /// When the state last changed.
    pub since: std::time::Instant,
    /// The link reached `connected` at least once on this peer connection.
    pub connected_once: bool,
}

impl IceHealth {
    pub(crate) fn new() -> Self {
        Self { link: IceLink::Other, since: std::time::Instant::now(), connected_once: false }
    }
}

/// The type of one end of the selected candidate pair (RFC 8445 §5.1.1.1). No address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateType {
    /// A local interface address.
    Host,
    /// A NAT binding learned from STUN.
    ServerReflexive,
    /// An address learned from a connectivity check (RFC 8445 §7.2.5.3.1, §7.3.1.3).
    PeerReflexive,
    /// A TURN relayed address.
    Relay,
}

impl CandidateType {
    /// The SDP name: `host`, `srflx`, `prflx` or `relay`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::ServerReflexive => "srflx",
            Self::PeerReflexive => "prflx",
            Self::Relay => "relay",
        }
    }
}

/// Candidate types of the pair ICE selected for media.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelectedPair {
    /// This side's candidate.
    pub local: CandidateType,
    /// The peer's candidate.
    pub remote: CandidateType,
}
