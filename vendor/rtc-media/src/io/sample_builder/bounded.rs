// SPDX-License-Identifier: MIT OR Apache-2.0
//! Admission and monotonic expiry around the upstream sample builder.

use super::SampleBuilder;
use crate::Sample;
use bytes::Bytes;
use rtp::{Packet, codec::h264::H264Packet, header::Header};
use std::{
    mem::size_of,
    time::{Duration, Instant},
};

/// Complete reconstructed/escaped frame ceiling.
pub const MAX_AU: usize = 73_000;
/// Total dynamic call storage, excluding the fixed sequence-indexed slot arrays.
pub const DYNAMIC_BUDGET: usize = 2 * 1024 * 1024;
/// Reserved scratch includes FU and sample backing, profile/AEAD copies, and two host AUs.
/// This reservation is charged before accepting any packet, not after an allocation.
pub const WORKSPACE_RESERVATION: usize = 14 * MAX_AU;
/// First-packet wall-clock deadline, independent of timestamp-distance lateness.
pub const AU_DEADLINE: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
struct Pending {
    timestamp: u32,
    deadline: Instant,
}

/// One builder for the single negotiated video SSRC. Does not implement packetization.
pub struct BoundedH264 {
    inner: SampleBuilder<H264Packet>,
    ssrc: u32,
    pending: [Option<Pending>; 4],
    high_water: usize,
}

impl BoundedH264 {
    /// Constructs the sole admitted builder. The owner must drop its old one before replacement.
    pub fn new(ssrc: u32) -> Self {
        let mut inner = SampleBuilder::new(512, H264Packet::bounded(MAX_AU), 90_000);
        inner.sample_limit = Some(MAX_AU);
        Self { inner, ssrc, pending: [None; 4], high_water: 0 }
    }

    /// The single negotiated SSRC.
    pub fn ssrc(&self) -> u32 {
        self.ssrc
    }

    /// Fixed slot bytes for this compilation target, separate from the dynamic budget.
    pub const fn slot_bytes() -> usize {
        65_536 * (size_of::<Option<Packet>>() + size_of::<Option<Sample>>())
    }

    /// Conservative charged dynamic storage, including all reserved transient copies.
    pub fn charged_bytes(&self) -> usize {
        self.inner.retained_payload_bytes
            + WORKSPACE_RESERVATION
            + usize::from(self.inner.prepared.count()) * MAX_AU
    }

    /// Count of AU construction failures, for the owner's IDR recovery fence.
    pub fn rejected_samples(&self) -> u64 {
        self.inner.rejected_samples
    }

    /// Largest charged storage observed by this builder (not a heap-profiler measurement).
    pub fn charged_high_water(&self) -> usize {
        self.high_water
    }

    /// Earliest first-packet deadline. Duplicates and later fragments never extend it.
    pub fn deadline(&self) -> Option<Instant> {
        self.pending.iter().flatten().map(|p| p.deadline).min()
    }

    /// Releases every retained AU/FU on expiry. Never completes a silent final frame.
    pub fn expire(&mut self, now: Instant) -> bool {
        if self.deadline().is_some_and(|deadline| now >= deadline) {
            self.reset();
            true
        } else {
            false
        }
    }

    /// Releases packet/sample backing and the depacketizer's private FU buffer.
    pub fn reset(&mut self) {
        self.inner.reset_bounded();
        self.pending = [None; 4];
    }

    /// Copies only the RTP fields needed for reassembly and a compact bounded payload.
    /// Header extension/CSRC backing and caller-owned Bytes backing are never retained.
    /// Returns false after rejecting a malformed/over-budget AU; unknown SSRCs change nothing.
    pub fn push(&mut self, now: Instant, packet: &Packet) -> bool {
        self.expire(now);
        if packet.header.ssrc != self.ssrc {
            return false;
        }
        if !self.admit(now, packet) {
            self.reset();
            return false;
        }
        let seq = packet.header.sequence_number;
        if self.inner.buffer.get(usize::from(seq)).is_some_and(Option::is_some) {
            return true;
        }
        let header = Header {
            version: 2,
            marker: packet.header.marker,
            sequence_number: seq,
            timestamp: packet.header.timestamp,
            ssrc: self.ssrc,
            payload_type: packet.header.payload_type,
            ..Header::default()
        };
        let payload = Bytes::from(packet.payload.as_ref().to_vec());
        self.inner.push(now, Packet { header, payload });
        self.high_water = self.high_water.max(self.charged_bytes());
        true
    }

    fn admit(&mut self, now: Instant, packet: &Packet) -> bool {
        if packet.payload.is_empty()
            || packet.payload.len() > 1_150
            || self.inner.filled.count() >= 512
            || self
                .charged_bytes()
                .checked_add(packet.payload.len())
                .is_none_or(|bytes| bytes > DYNAMIC_BUDGET)
        {
            return false;
        }
        if self.inner.filled.has_data() {
            let seq = packet.header.sequence_number;
            let head = self.inner.filled.head;
            let tail = self.inner.filled.tail.wrapping_sub(1);
            if super::seqnum_distance(seq, head) >= 512 || super::seqnum_distance(seq, tail) >= 512
            {
                return false;
            }
        }
        if self.pending.iter().flatten().any(|p| p.timestamp == packet.header.timestamp) {
            return true;
        }
        let Some(slot) = self.pending.iter_mut().find(|slot| slot.is_none()) else {
            return false;
        };
        let Some(deadline) = now.checked_add(AU_DEADLINE) else {
            return false;
        };
        *slot = Some(Pending { timestamp: packet.header.timestamp, deadline });
        true
    }

    /// Pops only complete, contiguous, marker-terminated AUs using upstream lookahead.
    pub fn pop(&mut self, now: Instant) -> Option<Sample> {
        if self.expire(now) {
            return None;
        }
        let rejected = self.inner.rejected_samples;
        let result = self.inner.pop(now);
        if rejected != self.inner.rejected_samples {
            self.reset();
            return None;
        }
        if let Some(sample) = &result {
            for slot in &mut self.pending {
                if slot.is_some_and(|p| p.timestamp == sample.packet_timestamp) {
                    *slot = None;
                }
            }
        }
        result
    }
}
