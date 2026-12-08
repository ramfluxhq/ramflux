// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The only `SFrame` key id of an MLS call.
//!
//! `KID = (stream << (S + E)) | (leaf << E) | (epoch mod 2^E)` with `S = 16` and `E = 4`.
//! Stream 0 is audio, 1 is video, and 2 is screen. The KID is in the clear until the AEAD opens.

use thiserror::Error;

/// Bits of the epoch field.
pub const EPOCH_BITS: u32 = 4;
/// Bits of the leaf field.
pub const LEAF_BITS: u32 = 16;
/// Leaves must be below this.
pub const LEAF_LIMIT: u32 = 1 << LEAF_BITS;
/// Highest stream id.
pub const MAX_STREAM: u8 = 2;

/// Media stream of a KID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stream {
    /// Voice.
    Audio = 0,
    /// Camera video.
    Video = 1,
    /// Screen share (reserved).
    Screen = 2,
}

impl Stream {
    /// The stream with wire value `value`.
    ///
    /// # Errors
    /// [`KidError::Stream`] above [`MAX_STREAM`].
    pub fn from_u8(value: u8) -> Result<Self, KidError> {
        match value {
            0 => Ok(Self::Audio),
            1 => Ok(Self::Video),
            2 => Ok(Self::Screen),
            value if value > MAX_STREAM => Err(KidError::Stream),
            _ => Err(KidError::Stream),
        }
    }
}

/// Why a KID was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KidError {
    /// The stream id is above [`MAX_STREAM`].
    #[error("stream out of range")]
    Stream,
    /// The leaf index does not fit 16 bits.
    #[error("leaf out of range")]
    Leaf,
    /// The epoch field is wider than 4 bits.
    #[error("epoch bits out of range")]
    Epoch,
    /// The KID has bits above the stream field, or an unknown stream.
    #[error("kid out of range")]
    Kid,
}

/// The fields of a call KID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KidParts {
    /// Media stream.
    pub stream: Stream,
    /// Sender leaf index.
    pub leaf: u32,
    /// Low 4 bits of the sender's epoch.
    pub epoch_bits: u8,
}

/// The low [`EPOCH_BITS`] bits of `epoch`.
#[must_use]
pub fn epoch_bits(epoch: u64) -> u8 {
    u8::try_from(epoch & ((1 << EPOCH_BITS) - 1)).unwrap_or(0)
}

/// Encodes a KID from already-reduced fields.
///
/// # Errors
/// [`KidError::Leaf`] for `leaf >= 2^16`, [`KidError::Epoch`] for `epoch_bits >= 16`.
pub fn encode(stream: Stream, leaf: u32, epoch_bits: u8) -> Result<u64, KidError> {
    if leaf >= LEAF_LIMIT {
        return Err(KidError::Leaf);
    }
    if u32::from(epoch_bits) >= (1 << EPOCH_BITS) {
        return Err(KidError::Epoch);
    }
    Ok((u64::from(stream as u8) << (LEAF_BITS + EPOCH_BITS))
        | (u64::from(leaf) << EPOCH_BITS)
        | u64::from(epoch_bits))
}

/// Encodes the KID of `leaf` in `epoch`.
///
/// # Errors
/// [`KidError::Leaf`] for `leaf >= 2^16`.
pub fn encode_for_epoch(stream: Stream, leaf: u32, epoch: u64) -> Result<u64, KidError> {
    encode(stream, leaf, epoch_bits(epoch))
}

/// Splits a KID.
///
/// # Errors
/// [`KidError::Kid`] when the KID has bits above the stream field or an unknown stream.
pub fn decode(kid: u64) -> Result<KidParts, KidError> {
    let stream_raw = kid >> (LEAF_BITS + EPOCH_BITS);
    let stream = u8::try_from(stream_raw).map_err(|_| KidError::Kid)?;
    let stream = Stream::from_u8(stream).map_err(|_| KidError::Kid)?;
    let leaf = u32::try_from((kid >> EPOCH_BITS) & u64::from(LEAF_LIMIT - 1))
        .map_err(|_| KidError::Kid)?;
    Ok(KidParts { stream, leaf, epoch_bits: epoch_bits(kid) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_is_stream_leaf_epoch() {
        assert_eq!(encode(Stream::Audio, 0, 0), Ok(0));
        assert_eq!(encode(Stream::Audio, 1, 2), Ok(0x12));
        assert_eq!(encode(Stream::Video, 3, 5), Ok((1 << 20) | (3 << 4) | 5));
        assert_eq!(encode(Stream::Screen, 0xFFFF, 0xF), Ok((2 << 20) | 0xF_FFFF));
        assert_eq!(encode_for_epoch(Stream::Audio, 7, 0x1_0013), Ok((7 << 4) | 3));
    }

    #[test]
    fn round_trips() {
        for stream in [Stream::Audio, Stream::Video, Stream::Screen] {
            for leaf in [0, 1, 255, 256, 3000, 0xFFFF] {
                for bits in 0..16 {
                    let kid = encode(stream, leaf, bits).unwrap_or(u64::MAX);
                    assert_eq!(
                        decode(kid),
                        Ok(KidParts { stream, leaf, epoch_bits: bits }),
                        "kid layout"
                    );
                }
            }
        }
    }

    #[test]
    fn bounds_are_refused() {
        assert_eq!(encode(Stream::Audio, LEAF_LIMIT, 0), Err(KidError::Leaf));
        assert_eq!(encode(Stream::Audio, u32::MAX, 0), Err(KidError::Leaf));
        assert_eq!(encode(Stream::Audio, 0, 16), Err(KidError::Epoch));
        assert_eq!(Stream::from_u8(3), Err(KidError::Stream));
        assert_eq!(decode(3 << 20), Err(KidError::Kid));
        assert_eq!(decode(1 << 22), Err(KidError::Kid));
        assert_eq!(decode(u64::MAX), Err(KidError::Kid));
    }
}
