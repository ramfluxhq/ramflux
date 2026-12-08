// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Native format-2 H.264 frames on the call's WebRTC path.

mod crypto;
mod diagnostics;
pub(crate) mod feedback;
mod open_diagnostics;
mod owner;
pub(crate) mod pacing;
mod profile;
mod receive;
mod refusal;
pub(crate) mod transport;

pub(crate) use crypto::VideoCrypto;
pub(crate) use owner::VideoState;
pub use owner::{SealedVideo, VideoFoundation, VideoStatus};
pub use profile::{VideoFrame, VideoMetadata};
pub use refusal::FrameRefusal;
pub use transport::{EncoderStatus, VideoDirection};
