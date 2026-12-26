// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Shared client presentations. No I/O, runtime, UI framework, storage or secrets.
//! Hosts supply authoritative facts and localize the resulting semantic states.

pub mod conversation;
pub mod receipt;
pub mod voice_note;

pub use voice_note::VoiceNoteSummary;
