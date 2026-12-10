// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Opus at 48 kHz, mono, 20 ms. The RTP clock stays 48 kHz (RFC 7587).

use opus::{Application, Bitrate, Channels};

use crate::error::Error;

/// Sample rate of the call.
pub const SAMPLE_RATE: u32 = 48_000;
/// Samples in one 20 ms mono frame.
pub const FRAME_SAMPLES: usize = 960;
/// Bytes of one native `s16` frame.
pub const FRAME_BYTES: usize = FRAME_SAMPLES * 2;
/// Largest Opus packet (RFC 6716).
pub const MAX_PACKET: usize = 1275;
/// Starting speech bitrate, in bits per second.
pub const INITIAL_BITRATE: i32 = 32_000;
/// Lowest bitrate GCC may ask the encoder for.
pub const MIN_BITRATE: i32 = 6_000;
/// Highest bitrate GCC may ask the encoder for.
pub const MAX_BITRATE: i32 = 64_000;

/// Per-second packet overhead at 50 audio frames: the largest `SFrame` header (17 bytes),
/// AES-GCM tag (16), RTP header (12), and negotiated TWCC extension with padding (8).
const PACKET_OVERHEAD_BPS: u64 = (17 + 16 + 12 + 8) * 8 * 50;

/// Reserve packet overhead and ten percent for RTCP before assigning the pacer's budget
/// to Opus. Giving the encoder the full paced rate makes encrypted packets accumulate.
pub(crate) fn encoder_bitrate(transport_bps: u64) -> u64 {
    transport_bps.saturating_mul(9).saturating_div(10).saturating_sub(PACKET_OVERHEAD_BPS)
}

/// One 20 ms mono frame.
pub type PcmFrame = [i16; FRAME_SAMPLES];

/// The Opus encoder of one sender.
pub struct Encoder {
    inner: opus::Encoder,
    out: Vec<u8>,
    applied: i32,
}

impl Encoder {
    /// A `VoIP` encoder with in-band FEC.
    ///
    /// # Errors
    /// libopus refused the configuration.
    pub fn new() -> Result<Self, Error> {
        let mut inner = opus::Encoder::new(SAMPLE_RATE, Channels::Mono, Application::Voip)?;
        inner.set_bitrate(Bitrate::Bits(INITIAL_BITRATE))?;
        inner.set_inband_fec(true)?;
        inner.set_packet_loss_perc(10)?;
        Ok(Self { inner, out: vec![0; MAX_PACKET], applied: INITIAL_BITRATE })
    }

    /// Follow the GCC target. Values outside the voice range are clamped.
    ///
    /// # Errors
    /// libopus refused the bitrate.
    pub fn set_target_bps(&mut self, target_bps: u64) -> Result<(), Error> {
        let clamped = u64_to_bitrate(target_bps);
        if clamped == self.applied {
            return Ok(());
        }
        self.inner.set_bitrate(Bitrate::Bits(clamped))?;
        self.applied = clamped;
        Ok(())
    }

    /// Drops encoder state so a mute does not carry the previous tone.
    ///
    /// # Errors
    /// libopus refused the reset.
    pub fn reset(&mut self) -> Result<(), Error> {
        self.inner.reset_state().map_err(Error::from)
    }

    /// Encodes one frame.
    ///
    /// # Errors
    /// libopus failed, or the packet is empty.
    pub fn encode(&mut self, frame: &PcmFrame) -> Result<Vec<u8>, Error> {
        let len = self.inner.encode(frame, &mut self.out)?;
        let Some(packet) = self.out.get(..len).filter(|packet| !packet.is_empty()) else {
            return Err(Error::rejected("opus produced an empty packet"));
        };
        Ok(packet.to_vec())
    }
}

/// The Opus decoder of one receiver.
pub struct Decoder {
    inner: opus::Decoder,
}

impl Decoder {
    /// A mono 48 kHz decoder.
    ///
    /// # Errors
    /// libopus refused the configuration.
    pub fn new() -> Result<Self, Error> {
        Ok(Self { inner: opus::Decoder::new(SAMPLE_RATE, Channels::Mono)? })
    }

    /// Decodes one packet into a frame.
    ///
    /// # Errors
    /// The packet is not valid Opus, or the decoder did not fill one frame.
    pub fn decode(&mut self, packet: &[u8]) -> Result<PcmFrame, Error> {
        let mut frame = [0_i16; FRAME_SAMPLES];
        let written = self.inner.decode(packet, &mut frame, false)?;
        if written != FRAME_SAMPLES {
            return Err(Error::rejected("opus decoded a short frame"));
        }
        Ok(frame)
    }

    /// Conceals one lost frame.
    ///
    /// # Errors
    /// libopus failed.
    pub fn conceal(&mut self) -> Result<PcmFrame, Error> {
        let mut frame = [0_i16; FRAME_SAMPLES];
        let written = self.inner.decode(&[], &mut frame, false)?;
        if written != FRAME_SAMPLES {
            return Err(Error::rejected("opus concealed a short frame"));
        }
        Ok(frame)
    }
}

fn u64_to_bitrate(target_bps: u64) -> i32 {
    let Some(min) = u64::try_from(MIN_BITRATE).ok() else {
        return INITIAL_BITRATE;
    };
    let Some(max) = u64::try_from(MAX_BITRATE).ok() else {
        return INITIAL_BITRATE;
    };
    i32::try_from(target_bps.clamp(min, max)).unwrap_or(INITIAL_BITRATE)
}
