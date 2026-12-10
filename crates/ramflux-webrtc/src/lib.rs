// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Voice transport over `webrtc` 0.21 and `rtc` 0.21.
//!
//! PCM is encoded with Opus, sealed with RFC 9605 `SFrame` under the MLS-CALL
//! exporter key, and written to a peer connection whose congestion control is
//! GCC with TWCC feedback and a pacer. The receive path lets the upstream jitter
//! buffer reorder RTP before `SFrame` authentication.

mod audio;
mod connection;
mod crypto;
mod error;
mod factory;
mod ice;
mod jitter_accounting;
mod kid;
mod media_task;
mod startup;
mod stats;
mod tracks;
pub mod video;

pub use connection::{
    DescriptionKind, MAX_SDP, SessionDescription, TransportStatus, VoiceTransport,
};
#[cfg(feature = "itest-mls-debug")]
pub use crypto::KeyState;
pub use crypto::{CallMaterial, MAX_FRAME, ReceiveGrace};
pub use error::Error;
pub use factory::TransportConfig;
pub use ice::{
    CandidateType, ICE_DISCONNECT_GRACE, IceHealth, IceLink, LocalCandidate, SelectedPair,
};
pub use kid::{KidError, Stream, encode_for_epoch};
pub use media_task::{MediaTask, spawn_media};
pub use startup::StartupStage;
pub use stats::Counters;
pub use tracks::{pcm_from_bytes, pcm_to_bytes};

/// Samples in one 20 ms mono frame.
pub use audio::{FRAME_BYTES, FRAME_SAMPLES};
