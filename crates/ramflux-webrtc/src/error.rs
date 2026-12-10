// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Failures of the voice transport. None of them carry key material.

/// Why a voice-transport operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The WebRTC stack rejected the operation.
    #[error("webrtc: {0}")]
    WebRtc(#[from] webrtc::error::Error),
    /// `SFrame` rejected the frame.
    #[error("sframe: {0}")]
    Sframe(#[from] sframe::error::SframeError),
    /// libopus rejected the frame.
    #[error("opus: {0}")]
    Opus(#[from] opus::Error),
    /// The random source failed.
    #[error("random source failed")]
    Random,
    /// A lock was poisoned.
    #[error("voice transport lock poisoned")]
    Poisoned,
    /// A caller-supplied value is outside the voice contract.
    #[error("voice transport: {0}")]
    Rejected(&'static str),
    /// A stack failure whose text does not contain key material.
    #[error("voice transport: {0}")]
    Detail(String),
}

impl Error {
    pub(crate) fn rejected(reason: &'static str) -> Self {
        Self::Rejected(reason)
    }
}
