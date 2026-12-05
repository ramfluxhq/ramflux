// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict AU-local H.264 validation before the existing depacketizer appends.

use super::H264Packet;
use shared::error::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct State {
    limit: usize,
    bytes: usize,
    identity: Option<(u32, u32)>,
    sequence: Option<u16>,
    fragment: Option<u8>,
}

impl H264Packet {
    /// Constructs a depacketizer whose cumulative reconstructed AU cannot exceed `limit`.
    /// Ordered RTP identity must be supplied with `Depacketizer::begin_packet`.
    pub fn bounded(limit: usize) -> Self {
        Self {
            bounds: Some(State {
                limit: limit.min(73_000),
                bytes: 0,
                identity: None,
                sequence: None,
                fragment: None,
            }),
            ..Self::default()
        }
    }
}

impl State {
    pub(super) fn limit(&self) -> usize {
        self.limit
    }
    pub(super) fn fragment_open(&self) -> bool {
        self.fragment.is_some()
    }

    pub(super) fn reset(&mut self) {
        self.bytes = 0;
        self.identity = None;
        self.sequence = None;
        self.fragment = None;
    }

    pub(super) fn begin(&mut self, sequence: u16, timestamp: u32, ssrc: u32) -> Result<()> {
        if self.identity.is_some_and(|old| old != (ssrc, timestamp))
            || self.sequence.is_some_and(|next| next != sequence)
        {
            return Err(Error::ErrShortPacket);
        }
        self.identity = Some((ssrc, timestamp));
        self.sequence = Some(sequence.wrapping_add(1));
        Ok(())
    }

    fn charge(&mut self, extra: usize) -> Result<()> {
        let next = self.bytes.checked_add(extra).ok_or(Error::ErrShortPacket)?;
        if next > self.limit {
            return Err(Error::ErrShortPacket);
        }
        self.bytes = next;
        Ok(())
    }

    pub(super) fn check(&mut self, packet: &[u8]) -> Result<()> {
        if self.identity.is_none() || packet.len() < 2 {
            return Err(Error::ErrShortPacket);
        }
        let first = *packet.first().ok_or(Error::ErrShortPacket)?;
        if (packet.len() <= 2 && first & 31 != 9) || first & 0x80 != 0 {
            return Err(Error::ErrShortPacket);
        }
        match first & 31 {
            1..=23 if self.fragment.is_none() => self.charge(packet.len().saturating_add(4)),
            24 if self.fragment.is_none() => {
                let mut rest = packet.get(1..).ok_or(Error::ErrShortPacket)?;
                while !rest.is_empty() {
                    let length: [u8; 2] = rest
                        .get(..2)
                        .ok_or(Error::ErrShortPacket)?
                        .try_into()
                        .map_err(|_| Error::ErrShortPacket)?;
                    let len = usize::from(u16::from_be_bytes(length));
                    let nal = rest.get(2..len.saturating_add(2)).ok_or(Error::ErrShortPacket)?;
                    let header = *nal.first().ok_or(Error::ErrShortPacket)?;
                    if header & 0x80 != 0 || !(1..=23).contains(&(header & 31)) {
                        return Err(Error::ErrShortPacket);
                    }
                    self.charge(len.saturating_add(4))?;
                    rest = rest.get(len.saturating_add(2)..).ok_or(Error::ErrShortPacket)?;
                }
                Ok(())
            }
            28 => {
                let flags = *packet.get(1).ok_or(Error::ErrShortPacket)?;
                let start = flags & 0x80 != 0;
                let end = flags & 0x40 != 0;
                let identity = (first & 0x60) | (flags & 31);
                if flags & 0x20 != 0
                    || !(1..=23).contains(&(flags & 31))
                    || packet.len() <= 2
                    || (start && end)
                    || (start && self.fragment.is_some())
                    || (!start && self.fragment != Some(identity))
                {
                    return Err(Error::ErrShortPacket);
                }
                self.charge(packet.len().saturating_sub(2).saturating_add(if start {
                    5
                } else {
                    0
                }))?;
                self.fragment = if end { None } else { Some(identity) };
                Ok(())
            }
            _ => Err(Error::ErrShortPacket),
        }
    }
}
