// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One H.264 access unit as the host submits or receives it.
//!
//! AVCC layout: 4-byte big-endian NAL lengths, then the NAL units. This module
//! does not packetize, and it does not build RTP.

/// Largest access unit, parameter sets included.
pub const MAX_AU_BYTES: usize = 48_000;
/// Most NAL units in one access unit.
pub const MAX_NALS: usize = 64;
/// Largest SPS or PPS.
pub const MAX_PARAMETER_SET_BYTES: usize = 1_024;

const NAL_SPS: u8 = 7;
const NAL_PPS: u8 = 8;

/// Why an access unit is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The access unit is empty or larger than [`MAX_AU_BYTES`].
    #[error("video access unit is empty or larger than 48,000 bytes")]
    AccessUnitSize,
    /// The access unit is not well-formed AVCC.
    #[error("malformed AVCC video access unit")]
    Avcc,
    /// A parameter set is larger than [`MAX_PARAMETER_SET_BYTES`].
    #[error("video parameter set larger than 1,024 bytes")]
    ParameterSet,
}

/// One complete encoded access unit, as the host supplies or receives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessUnit {
    /// Access unit identifier.
    pub frame_id: u64,
    /// Presentation time, microseconds on the call clock.
    pub pts_us: u64,
    /// IDR (key) access unit.
    pub idr: bool,
    /// Carries parameter sets.
    pub config: bool,
    /// Quarter turns clockwise, `0..=3`.
    pub rotation: u8,
    /// Track revision.
    pub track_revision: u32,
    /// Parameter-set revision.
    pub config_revision: u32,
    /// AVCC bytes: 4-byte big-endian NAL lengths, then the NAL units.
    pub data: Vec<u8>,
}

/// Checks that `au` is well-formed AVCC within the bounds.
///
/// # Errors
///
/// [`Error::AccessUnitSize`], [`Error::Avcc`] (truncated length or NAL, zero
/// length, more than [`MAX_NALS`]) or [`Error::ParameterSet`].
pub fn validate_avcc(au: &[u8]) -> Result<(), Error> {
    if au.is_empty() || au.len() > MAX_AU_BYTES {
        return Err(Error::AccessUnitSize);
    }
    let mut pos = 0_usize;
    let mut nals = 0_usize;
    while pos < au.len() {
        let prefix = au.get(pos..pos.saturating_add(4)).ok_or(Error::Avcc)?;
        let bytes: [u8; 4] = prefix.try_into().map_err(|_| Error::Avcc)?;
        let len = usize::try_from(u32::from_be_bytes(bytes)).map_err(|_| Error::Avcc)?;
        pos = pos.checked_add(4).ok_or(Error::Avcc)?;
        nals += 1;
        if len == 0 || nals > MAX_NALS {
            return Err(Error::Avcc);
        }
        let end = pos.checked_add(len).ok_or(Error::Avcc)?;
        let nal = au.get(pos..end).ok_or(Error::Avcc)?;
        let nal_type = nal.first().copied().ok_or(Error::Avcc)? & 0x1f;
        if (nal_type == NAL_SPS || nal_type == NAL_PPS) && len > MAX_PARAMETER_SET_BYTES {
            return Err(Error::ParameterSet);
        }
        pos = end;
    }
    Ok(())
}
