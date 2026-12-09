// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]
#![allow(clippy::wildcard_imports)]
use super::*;
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Args)]
pub(crate) struct DaemonCommand {
    #[command(subcommand)]
    pub(crate) action: DaemonAction,
}

#[derive(Subcommand)]
pub(crate) enum DaemonAction {
    Start(DaemonStart),
    Status,
    Stop,
}

#[derive(Args)]
pub(crate) struct DaemonStart {
    /// Use the integration-fixture credential vault (test-only; wrapping keys persist under --data-root).
    #[cfg(feature = "itest-memory-vault")]
    #[arg(long)]
    pub(crate) itest_memory_vault: bool,
    /// JSON array of client-supplied built-in profiles with factory public-key pins.
    #[arg(long)]
    pub(crate) builtin_nodes: Option<PathBuf>,
    #[cfg_attr(not(target_os = "linux"), arg(long, default_value = DEFAULT_DATA_ROOT))]
    #[cfg_attr(
        target_os = "linux",
        arg(long, default_value_os_t = crate::linux_paths::default_data_root())
    )]
    pub(crate) data_root: PathBuf,
    /// Loopback PRX base URL. Set with `--prx-token-file` and `--prx-workspace`.
    #[arg(long)]
    pub(crate) prx_base_url: Option<String>,
    /// Bearer token file for `--prx-base-url`. Mode must be `0600`.
    #[arg(long)]
    pub(crate) prx_token_file: Option<PathBuf>,
    /// Existing PRX workspace for the external loopback runtime; independent of token location.
    #[arg(long)]
    pub(crate) prx_workspace: Option<PathBuf>,
    /// Read a fresh `runtime.json` and `owner.token` from this directory. Does not start PRX.
    #[arg(long)]
    pub(crate) prx_state_dir: Option<PathBuf>,
    /// Own each call's media session in this daemon: enables `call.media.*` and the
    /// `call.transport.video_*` frame path (one call at a time per daemon). PCM stays on
    /// `call.transport.push_pcm` / `take_pcm`.
    #[arg(long)]
    pub(crate) in_process_media: bool,
}
