// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Host seams for the local bus. Unix keeps today's calls. Windows uses a per-user named pipe.

#[cfg(unix)]
pub(crate) mod fs;
#[cfg(unix)]
pub(crate) mod listener;

#[cfg(windows)]
#[path = "fs_windows.rs"]
pub(crate) mod fs;
#[cfg(windows)]
pub(crate) mod pipe;
#[cfg(windows)]
pub(crate) use pipe::listener;

#[cfg(target_vendor = "apple")]
pub(crate) mod clock_apple;

#[cfg(windows)]
pub(crate) mod clock_windows;

#[cfg(any(windows, test))]
pub(crate) mod server_token;

pub(crate) mod app_lock_clock;
pub(crate) mod network;
