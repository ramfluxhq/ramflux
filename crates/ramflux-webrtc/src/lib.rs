// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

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
mod stats;
mod tracks;

pub use connection::{
    DescriptionKind, MAX_SDP, SessionDescription, TransportStatus, VoiceTransport,
};
pub use crypto::{CallMaterial, MAX_FRAME, audio_kid};
pub use error::Error;
pub use factory::TransportConfig;
pub use ice::{LocalCandidate, RelayCredentials, ice_servers_from_relay_credentials};
pub use stats::Counters;
pub use tracks::{pcm_from_bytes, pcm_to_bytes};

/// Samples in one 20 ms mono frame.
pub use audio::{FRAME_BYTES, FRAME_SAMPLES};
