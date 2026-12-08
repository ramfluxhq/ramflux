// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! AVCC, authenticated clear prefix, metadata and boundary-aware EBSP.

use crate::Error;
use zeroize::Zeroizing;

pub(super) const MAX_PLAIN: usize = 48_000;
pub(super) const MAX_WIRE: usize = 73_000;
pub(super) const META_BYTES: usize = 28;
const START: [u8; 4] = [0, 0, 0, 1];

/// Authenticated per-AU metadata. Rotation is quarter turns, flags are IDR/config bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoMetadata {
    pub frame_id: u64,
    pub pts_us: u64,
    pub track_revision: u32,
    pub config_revision: u32,
    pub rotation: u16,
    pub flags: u16,
}

/// Owned AVCC frame. Plaintext backing is wiped when the frame is dropped.
pub struct VideoFrame {
    pub metadata: VideoMetadata,
    pub avcc: Zeroizing<Vec<u8>>,
}

pub(super) fn reject() -> Error {
    Error::rejected("invalid format-2 video frame")
}

impl VideoMetadata {
    pub(super) fn encode(self) -> Result<[u8; META_BYTES], Error> {
        self.validate()?;
        let mut result = [0; META_BYTES];
        for (range, value) in [
            (0..8, self.frame_id.to_be_bytes().to_vec()),
            (8..16, self.pts_us.to_be_bytes().to_vec()),
            (16..20, self.track_revision.to_be_bytes().to_vec()),
            (20..24, self.config_revision.to_be_bytes().to_vec()),
            (24..26, self.rotation.to_be_bytes().to_vec()),
            (26..28, self.flags.to_be_bytes().to_vec()),
        ] {
            result.get_mut(range).ok_or_else(reject)?.copy_from_slice(&value);
        }
        Ok(result)
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let result = Self {
            frame_id: u64::from_be_bytes(field(bytes, 0)?),
            pts_us: u64::from_be_bytes(field(bytes, 8)?),
            track_revision: u32::from_be_bytes(field(bytes, 16)?),
            config_revision: u32::from_be_bytes(field(bytes, 20)?),
            rotation: u16::from_be_bytes(field(bytes, 24)?),
            flags: u16::from_be_bytes(field(bytes, 26)?),
        };
        result.validate()?;
        Ok(result)
    }

    fn validate(self) -> Result<(), Error> {
        if self.rotation > 3
            || self.flags & !3 != 0
            || self.track_revision == 0
            || self.config_revision == 0
        {
            return Err(reject());
        }
        Ok(())
    }
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], Error> {
    bytes.get(offset..offset.saturating_add(N)).ok_or_else(reject)?.try_into().map_err(|_| reject())
}

fn nal_kind(nal: &[u8]) -> Result<u8, Error> {
    let byte = *nal.first().ok_or_else(reject)?;
    let kind = byte & 31;
    if nal.windows(3).any(|bytes| bytes == [0, 0, 0] || bytes == [0, 0, 1])
        || byte & 0x80 != 0
        || !matches!(kind, 1 | 5 | 6 | 7 | 8 | 9 | 12)
        || (matches!(kind, 7 | 8) && nal.len() > 1_024)
    {
        return Err(reject());
    }
    Ok(kind)
}

/// Normalizes host AVCC, validates the whole AU and returns the exact clear-prefix boundary.
pub(super) fn normalize(frame: &VideoFrame) -> Result<(Zeroizing<Vec<u8>>, usize), Error> {
    if frame.avcc.is_empty() || frame.avcc.len() > MAX_PLAIN {
        return Err(reject());
    }
    let mut annex = Zeroizing::new(Vec::with_capacity(MAX_PLAIN));
    let mut input = frame.avcc.as_slice();
    let mut count = 0;
    while !input.is_empty() {
        count += 1;
        if count > 64 {
            return Err(reject());
        }
        let len = usize::try_from(u32::from_be_bytes(field(input, 0)?)).map_err(|_| reject())?;
        let end = len.checked_add(4).ok_or_else(reject)?;
        let nal = input.get(4..end).ok_or_else(reject)?;
        nal_kind(nal)?;
        // NAL bytes must already use H.264 emulation prevention; otherwise Annex B is ambiguous.
        if nal.windows(3).any(|bytes| bytes == [0, 0, 0] || bytes == [0, 0, 1]) {
            return Err(reject());
        }
        annex.extend_from_slice(&START);
        annex.extend_from_slice(nal);
        input = input.get(end..).ok_or_else(reject)?;
    }
    let (avcc, boundary, flags) = inspect(&annex)?;
    drop(avcc);
    frame.metadata.validate()?;
    if flags != frame.metadata.flags {
        return Err(reject());
    }
    Ok((annex, boundary))
}

fn next_start(bytes: &[u8], from: usize) -> Option<usize> {
    bytes.get(from..)?.windows(4).position(|value| value == START).map(|p| p + from)
}

fn inspect(annex: &[u8]) -> Result<(Zeroizing<Vec<u8>>, usize, u16), Error> {
    if annex.len() > MAX_PLAIN || !annex.starts_with(&START) {
        return Err(reject());
    }
    let mut avcc = Zeroizing::new(Vec::with_capacity(MAX_PLAIN));
    let mut pos = 0_usize;
    let mut count = 0;
    let (mut boundary, mut flags, mut sps, mut pps) = (None, 0_u16, false, false);
    while pos < annex.len() {
        count += 1;
        if count > 64 {
            return Err(reject());
        }
        let begin = pos.checked_add(4).ok_or_else(reject)?;
        let end = next_start(annex, begin).unwrap_or(annex.len());
        let nal = annex.get(begin..end).ok_or_else(reject)?;
        let kind = nal_kind(nal)?;
        if boundary.is_none() {
            if kind == 7 {
                sps = true;
            }
            if kind == 8 {
                pps = true;
            }
            if matches!(kind, 1 | 5) {
                if nal.len() < 2 || (kind == 5 && !(sps && pps)) {
                    return Err(reject());
                }
                boundary = Some(begin + 2);
                if kind == 5 {
                    flags |= 1;
                }
            }
        }
        if matches!(kind, 7 | 8) {
            flags |= 2;
        }
        avcc.extend_from_slice(&u32::try_from(nal.len()).map_err(|_| reject())?.to_be_bytes());
        avcc.extend_from_slice(nal);
        pos = end;
    }
    Ok((avcc, boundary.ok_or_else(reject)?, flags))
}

/// Locates C without interpreting any encrypted tail bytes or mutating decoder/key state.
pub(super) fn wire_prefix(wire: &[u8]) -> Result<usize, Error> {
    if wire.len() > MAX_WIRE || !wire.starts_with(&START) {
        return Err(reject());
    }
    let mut pos = 0_usize;
    for _ in 0..64 {
        let begin = pos.checked_add(4).ok_or_else(reject)?;
        let byte = *wire.get(begin).ok_or_else(reject)?;
        if byte & 0x80 != 0 {
            return Err(reject());
        }
        if matches!(byte & 31, 1 | 5) {
            wire.get(begin..begin + 2).ok_or_else(reject)?;
            return Ok(begin + 2);
        }
        let end = next_start(wire, begin).ok_or_else(reject)?;
        nal_kind(wire.get(begin..end).ok_or_else(reject)?)?;
        pos = end;
    }
    Err(reject())
}

fn trailing_zeros(prefix: &[u8]) -> usize {
    prefix.iter().rev().take_while(|byte| **byte == 0).take(2).count()
}

pub(super) fn escape(prefix: &[u8], encrypted: &[u8]) -> Result<Vec<u8>, Error> {
    let mut wire = Vec::with_capacity(MAX_WIRE);
    wire.extend_from_slice(prefix);
    let mut zeros = trailing_zeros(prefix);
    for byte in encrypted {
        if zeros >= 2 && *byte <= 3 {
            wire.push(3);
            zeros = 0;
        }
        if wire.len() >= MAX_WIRE {
            return Err(reject());
        }
        wire.push(*byte);
        zeros = if *byte == 0 { zeros + 1 } else { 0 };
    }
    // A ciphertext may end in zero. A mandatory nonzero trailer preserves every
    // encrypted byte across Annex B parsers that discard trailing_zero_8bits.
    // It is framing only, removed before AEAD; an alteration still fails open.
    if wire.len() >= MAX_WIRE {
        return Err(reject());
    }
    wire.push(0x80);
    Ok(wire)
}

pub(super) fn unescape(prefix: &[u8], escaped: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let Some((&0x80, escaped)) = escaped.split_last() else {
        return Err(reject());
    };
    let mut result = Zeroizing::new(Vec::with_capacity(MAX_WIRE));
    let mut zeros = trailing_zeros(prefix);
    let mut pos = 0_usize;
    while pos < escaped.len() {
        let byte = *escaped.get(pos).ok_or_else(reject)?;
        if zeros >= 2 && byte <= 3 {
            if byte != 3 || escaped.get(pos + 1).is_none_or(|next| *next > 3) {
                return Err(reject());
            }
            zeros = 0;
            pos += 1;
            continue;
        }
        if result.len() >= MAX_WIRE {
            return Err(reject());
        }
        result.push(byte);
        zeros = if byte == 0 { zeros + 1 } else { 0 };
        pos += 1;
    }
    Ok(result)
}

pub(super) fn restore(prefix: &[u8], plaintext: &[u8]) -> Result<VideoFrame, Error> {
    let metadata = VideoMetadata::decode(plaintext)?;
    let tail = plaintext.get(META_BYTES..).ok_or_else(reject)?;
    let size = prefix.len().checked_add(tail.len()).ok_or_else(reject)?;
    if size > MAX_PLAIN {
        return Err(reject());
    }
    let mut annex = Zeroizing::new(Vec::with_capacity(MAX_PLAIN));
    annex.extend_from_slice(prefix);
    annex.extend_from_slice(tail);
    let (avcc, boundary, flags) = inspect(&annex)?;
    if boundary != prefix.len() || flags != metadata.flags {
        return Err(reject());
    }
    Ok(VideoFrame { metadata, avcc })
}
