// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Linux vaults. The daemon selects Secret Service items. The file installation stays explicit.
mod config;
mod error;

pub use config::{LinuxCredentialPaths, LinuxVaultConfig, LinuxVaultMode, LinuxVaultRole};
pub use error::LinuxVaultConfigError;

// Private codec foundation; P03 supplies its first production file-store consumer.
#[cfg(target_os = "linux")]
mod cleanup;
#[cfg(target_os = "linux")]
mod codec;

#[cfg(target_os = "linux")]
mod files;
#[cfg(target_os = "linux")]
mod writer;

#[cfg(target_os = "linux")]
mod durability;
#[cfg(target_os = "linux")]
mod init;
#[cfg(target_os = "linux")]
mod secret_service;
#[cfg(target_os = "linux")]
mod systemd;
#[cfg(all(target_os = "linux", test))]
mod test_proc;
#[cfg(target_os = "linux")]
pub use init::{LinuxVaultInitError, LinuxVaultInstallation};

#[cfg(target_os = "linux")]
mod data;
#[cfg(target_os = "linux")]
mod primary;
#[cfg(target_os = "linux")]
pub use data::LinuxDataCredentials;
#[cfg(target_os = "linux")]
pub use primary::LinuxPrimaryVault;
#[cfg(target_os = "linux")]
mod desktop;
#[cfg(target_os = "linux")]
pub use desktop::LinuxDesktopVault;
