// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]
#![allow(clippy::wildcard_imports)]
use super::*;
use clap::{Args, Subcommand};

#[derive(Args)]
pub(crate) struct DeviceCommand {
    #[command(subcommand)]
    pub(crate) action: DeviceAction,
}

#[derive(Subcommand)]
pub(crate) enum DeviceAction {
    Revoke(DeviceRevoke),
    /// Set the private label of one own device. Platform is unchanged.
    Rename(DeviceRename),
    /// Observe a root-signed device set and apply revocation/key-rotation safety changes.
    Refresh(DeviceRefresh),
    List(AccountSelector),
    Sync(DeviceSyncCommand),
    /// Node-local push policy of this device: class and mute (CENTRAL K9).
    PushPolicy(DevicePushPolicy),
    /// "User active now" (CENTRAL K10).
    Activity(AccountSelector),
    /// Notifications on this device are read (CENTRAL K12 in-band clear).
    NotificationsCleared(AccountSelector),
    /// Self-revoke this linked secondary device on the Home Node and erase local account data.
    UnlinkSelf(DeviceUnlinkSelf),
}

#[derive(Args)]
pub(crate) struct DeviceUnlinkSelf {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) allow_offline_force_local: bool,
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) operation_id: Option<String>,
    #[arg(long)]
    pub(crate) deadline_ms: Option<u64>,
    /// Unattended integration mode: confirms without `/dev/tty` when `RAMFLUX_ITEST_BUILD=1`.
    #[cfg(feature = "itest-memory-vault")]
    #[arg(long)]
    pub(crate) itest_noninteractive: bool,
}

#[derive(Args)]
pub(crate) struct DevicePushPolicy {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, value_parser = ["phone", "tablet", "desktop", "terminal"])]
    pub(crate) class: String,
    #[arg(long, action = clap::ArgAction::Set, value_parser = clap::value_parser!(bool))]
    pub(crate) muted: bool,
}

#[derive(Args)]
pub(crate) struct DeviceRename {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) device: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) label: String,
}

#[derive(Args)]
pub(crate) struct DeviceRevoke {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) device: String,
}

#[derive(Args)]
pub(crate) struct DeviceSyncCommand {
    #[command(subcommand)]
    pub(crate) action: DeviceSyncAction,
}

#[derive(Subcommand)]
pub(crate) enum DeviceSyncAction {
    Export(DeviceSyncExport),
}

#[derive(Args)]
pub(crate) struct DeviceSyncExport {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) target_device: String,
    #[arg(long)]
    pub(crate) relay_endpoint: String,
    #[arg(long)]
    pub(crate) chunk_size: Option<usize>,
}

#[derive(Args)]
pub(crate) struct DeviceRefresh {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) principal_commitment: Option<String>,
}
