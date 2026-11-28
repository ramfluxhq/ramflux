// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! The only place a voice peer connection's ICE server list is filled.
//!
//! W-ICE `client::call::ice_servers::ice_servers` fetches and caches the relay
//! credentials and applies `calls.always_relay`. This module only maps the
//! returned URLs, username and credential into [`RTCIceServer`]. It does not
//! fetch, cache, or read account policy. Until that function is on this branch,
//! callers pass [`RelayCredentials::none`] and the peer connection gathers
//! direct candidates.

use rtc::peer_connection::transport::RTCIceServer;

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

/// Credentials from the relay-credential call. Never log the username or password.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RelayCredentials {
    /// `STUN` or `TURN` URLs. Empty means host candidates only.
    pub urls: Vec<String>,
    /// TURN username. Empty when the server does not need one.
    pub username: String,
    /// TURN credential. Empty when the server does not need one.
    pub credential: String,
}

impl RelayCredentials {
    /// No relay. Direct candidates only.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }
}

/// Builds the ICE server list the peer connection is configured with.
///
/// An empty credential set returns an empty list. Callers do not build
/// [`RTCIceServer`] values anywhere else.
#[must_use]
pub fn ice_servers_from_relay_credentials(credentials: &RelayCredentials) -> Vec<RTCIceServer> {
    if credentials.urls.is_empty() {
        return Vec::new();
    }
    vec![RTCIceServer {
        urls: credentials.urls.clone(),
        username: credentials.username.clone(),
        credential: credentials.credential.clone(),
    }]
}
