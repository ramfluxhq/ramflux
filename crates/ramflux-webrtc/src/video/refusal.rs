// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Typed admission failures shared by the media handle and native adapter.
use crate::Error;

/// A frame operation's stable, non-secret refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRefusal {
    /// The bounded send queue is full; a new IDR is required.
    Dropped,
    /// Send parameter sets and an IDR before another prediction frame.
    KeyframeNeeded,
    /// Input is closer than 25 ms to the last admitted frame.
    TooFast,
    /// Invalid AVCC, metadata, or stale frame identity.
    InvalidFrame,
    /// The SDK has not enabled this direction.
    NotEnabled,
    /// The owner or transport is retired.
    HandleClosed,
    /// A short control transition owns the snapshot lock; retry without waiting.
    Busy,
    /// Current bandwidth admission cannot fund the AU.
    BandwidthLimited,
    /// The host output buffer is too small; the AU remains queued.
    BufferTooSmall,
}
impl FrameRefusal {
    pub(super) fn error(self) -> Error {
        Error::rejected(match self {
            Self::Dropped => "video_queue_full",
            Self::KeyframeNeeded => "video_keyframe_needed",
            Self::TooFast => "video_too_fast",
            Self::InvalidFrame => "video_invalid_frame",
            Self::NotEnabled => "video_not_enabled",
            Self::HandleClosed => "video_handle_closed",
            Self::Busy => "video_busy",
            Self::BandwidthLimited => "video_bandwidth_limited",
            Self::BufferTooSmall => "video buffer too small",
        })
    }
    /// Classify transport admission without exposing library prose.
    #[must_use]
    pub fn from_error(error: &Error) -> Self {
        match error {
            Error::Rejected("video_queue_full") => Self::Dropped,
            Error::Rejected("video_keyframe_needed") => Self::KeyframeNeeded,
            Error::Rejected("video_too_fast") => Self::TooFast,
            Error::Rejected("video_not_enabled" | "video not offered") => Self::NotEnabled,
            Error::Rejected("video_handle_closed" | "voice media has been retired")
            | Error::Poisoned => Self::HandleClosed,
            Error::Rejected("video_busy") => Self::Busy,
            Error::Rejected("video_bandwidth_limited") => Self::BandwidthLimited,
            Error::Rejected("video buffer too small") => Self::BufferTooSmall,
            _ => Self::InvalidFrame,
        }
    }
}
