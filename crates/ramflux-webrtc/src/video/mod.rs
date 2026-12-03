// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Native format-2 video foundation. No call track or host entry point enables it.

mod crypto;
mod owner;
mod profile;

pub(crate) use crypto::VideoCrypto;
pub(crate) use owner::VideoState;
pub use owner::{SealedVideo, VideoFoundation, VideoStatus};
pub use profile::{VideoFrame, VideoMetadata};
