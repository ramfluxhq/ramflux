// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Local ICE candidates gathered by one voice peer connection.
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
