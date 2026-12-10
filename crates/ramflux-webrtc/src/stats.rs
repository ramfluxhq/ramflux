// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Counters a real run reads back. They count frames, never keys.

use std::sync::atomic::{AtomicU64, Ordering};

/// Frame counters of one voice transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counters {
    /// RTP packets entering the upstream jitter buffer.
    pub rtp_before_jitter: u64,
    /// Frames encoded as Opus.
    pub encoded: u64,
    /// Encoded frames sealed with `SFrame`.
    pub sealed: u64,
    /// RTP packets emitted by the jitter buffer.
    pub jitter_out: u64,
    /// Authenticated frames rejected by the decoder.
    pub decode_failed: u64,
    /// Authenticated frames lost to a poisoned decoder lock.
    pub decoder_unavailable: u64,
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
    /// Inbound RTP packets recorded by the peer connection.
    pub rtp_received: u64,
    /// Inbound RTP packets the peer reported lost. Transport loss, not an E2EE failure.
    pub packets_lost: u64,
}

/// ICE and RTP meters copied next to the frame counters. Addresses are not included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Meters {
    /// Nominated-pair RTT in milliseconds.
    pub ice_rtt_ms: u64,
    /// Inbound RTP packet count.
    pub rtp_received: u64,
    /// Non-negative inbound packets lost.
    pub packets_lost: u64,
}

pub(crate) struct Stats {
    pub(crate) startup: crate::startup::StartupTiming,
    pub rtp_before_jitter: AtomicU64,
    pub encoded: AtomicU64,
    pub sealed: AtomicU64,
    pub jitter_out: AtomicU64,
    pub decode_failed: AtomicU64,
    pub decoder_unavailable: AtomicU64,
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
            startup: crate::startup::StartupTiming::new(),
            rtp_before_jitter: AtomicU64::new(0),
            encoded: AtomicU64::new(0),
            sealed: AtomicU64::new(0),
            jitter_out: AtomicU64::new(0),
            decode_failed: AtomicU64::new(0),
            decoder_unavailable: AtomicU64::new(0),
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
            rtp_before_jitter: load(&self.rtp_before_jitter),
            encoded: load(&self.encoded),
            sealed: load(&self.sealed),
            jitter_out: load(&self.jitter_out),
            decode_failed: load(&self.decode_failed),
            decoder_unavailable: load(&self.decoder_unavailable),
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
            rtp_received: meters.rtp_received,
        }
    }
}
