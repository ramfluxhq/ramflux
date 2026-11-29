// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Counters a real run reads back. They count frames, never keys.

use std::sync::atomic::{AtomicU64, Ordering};

/// Frame counters of one voice transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counters {
    /// `SFrame` frames handed to the peer connection.
    pub sent: u64,
    /// Received frames that authenticated.
    pub authenticated: u64,
    /// Authenticated frames whose plaintext was recovered. `SFrame` authenticates
    /// and decrypts in one step, so this matches `authenticated` on success.
    pub decrypted: u64,
    /// Authenticated frames that decoded to one Opus frame.
    pub decoded: u64,
    /// Frames rejected by authentication or a malformed header.
    pub auth_failed: u64,
    /// Frames rejected by the replay window.
    pub replay_rejected: u64,
    /// Frames whose key id is not one of the installed sender leaves.
    pub unknown_kid: u64,
    /// Gaps concealed with Opus PLC.
    pub concealed: u64,
    /// Decoded frames dropped because the receive queue was full.
    pub overflow: u64,
    /// GCC target the pacer is using, in bits per second.
    pub target_bitrate_bps: u64,
    /// Key id of this device's audio sender.
    pub send_kid: u64,
    /// MLS epoch the keys were derived from.
    pub epoch: u64,
    /// Latest nominated-pair round trip, in milliseconds. Zero before a measurement.
    pub ice_rtt_ms: u64,
    /// Inbound RTP packets the peer reported lost. Transport loss, not an E2EE failure.
    pub packets_lost: u64,
}

/// ICE and RTP meters copied next to the frame counters. Addresses are not included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Meters {
    /// Nominated-pair RTT in milliseconds.
    pub ice_rtt_ms: u64,
    /// Non-negative inbound packets lost.
    pub packets_lost: u64,
}

pub(crate) struct Stats {
    pub sent: AtomicU64,
    pub authenticated: AtomicU64,
    pub decrypted: AtomicU64,
    pub decoded: AtomicU64,
    pub auth_failed: AtomicU64,
    pub replay_rejected: AtomicU64,
    pub unknown_kid: AtomicU64,
    pub concealed: AtomicU64,
    pub overflow: AtomicU64,
}

impl Stats {
    pub(crate) fn new() -> Self {
        Self {
            sent: AtomicU64::new(0),
            authenticated: AtomicU64::new(0),
            decrypted: AtomicU64::new(0),
            decoded: AtomicU64::new(0),
            auth_failed: AtomicU64::new(0),
            replay_rejected: AtomicU64::new(0),
            unknown_kid: AtomicU64::new(0),
            concealed: AtomicU64::new(0),
            overflow: AtomicU64::new(0),
        }
    }

    pub(crate) fn add(counter: &AtomicU64) {
        let _ = counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(
        &self,
        target_bitrate_bps: u64,
        send_kid: u64,
        epoch: u64,
        meters: Meters,
    ) -> Counters {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        Counters {
            sent: load(&self.sent),
            authenticated: load(&self.authenticated),
            decrypted: load(&self.decrypted),
            decoded: load(&self.decoded),
            auth_failed: load(&self.auth_failed),
            replay_rejected: load(&self.replay_rejected),
            unknown_kid: load(&self.unknown_kid),
            concealed: load(&self.concealed),
            overflow: load(&self.overflow),
            target_bitrate_bps,
            send_kid,
            epoch,
            ice_rtt_ms: meters.ice_rtt_ms,
            packets_lost: meters.packets_lost,
        }
    }
}
