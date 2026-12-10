// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Host video access-unit checks. Voice media is the WebRTC transport in `ramflux-webrtc`.

#![forbid(unsafe_code)]

pub mod video;

pub use video::access_unit;
