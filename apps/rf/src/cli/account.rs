// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]
#![allow(clippy::wildcard_imports)]
use super::*;
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Args)]
pub(crate) struct AccountCommand {
    #[command(subcommand)]
    pub(crate) action: AccountAction,
}

#[derive(Subcommand)]
pub(crate) enum AccountAction {
    AppLock(AccountAppLockCommand),
    Backup(AccountBackupCommand),
    Create(Box<AccountCreate>),
    /// Permanently delete a mobile account on the Home Node, Central Directory, and this device.
    Delete(Box<AccountDelete>),
    /// Permanently delete an account using its 24-word recovery phrase without a local database.
    DeleteWithRecovery(Box<AccountDeleteWithRecovery>),
    ExportAgentCredentials(AccountExportAgentCredentials),
    Recover(AccountSelector),
    /// Erase one account's data from this device. The account id is typed at the terminal.
    RemoveLocal(AccountSelector),
    List,
    Lock(AccountLock),
    Passphrase(AccountPassphraseCommand),
    Switch(AccountSelector),
    Status(AccountSelector),
    Unlock(AccountUnlock),
}

#[derive(Args)]
pub(crate) struct AccountAppLockCommand {
    #[command(subcommand)]
    pub(crate) action: AccountAppLockAction,
}

#[derive(Subcommand)]
pub(crate) enum AccountAppLockAction {
    Lock(AccountSelector),
    State(AccountSelector),
    Set(AccountAppLockSet),
    Lifecycle(AccountAppLockLifecycle),
}

#[derive(Args)]
pub(crate) struct AccountAppLockLifecycle {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, value_enum)]
    pub(crate) state: AppLockLifecycleState,
}

#[derive(Clone, Copy, clap::ValueEnum)]
#[value(rename_all = "snake_case")]
pub(crate) enum AppLockLifecycleState {
    Background,
    Foreground,
    DeviceLocked,
}

impl AppLockLifecycleState {
    pub(crate) const fn as_wire(self) -> &'static str {
        match self {
            Self::Background => "background",
            Self::Foreground => "foreground",
            Self::DeviceLocked => "device_locked",
        }
    }
}

#[derive(Args)]
pub(crate) struct AccountAppLockSet {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, action = clap::ArgAction::Set, required = true)]
    pub(crate) enabled: bool,
    #[arg(long)]
    pub(crate) timeout_ms: u64,
}

#[derive(Args)]
pub(crate) struct AccountSelector {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
}

#[derive(Args)]
pub(crate) struct AccountLock {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) use_keychain: bool,
}

#[derive(Args)]
pub(crate) struct AccountUnlock {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) use_keychain: bool,
    #[arg(long)]
    pub(crate) passphrase_env: Option<String>,
}

#[derive(Args)]
pub(crate) struct AccountCreate {
    #[arg(long)]
    pub(crate) display_name: String,
    /// Create from one PIN line on stdin and print recovery JSON (test-only).
    /// Intended for daemons started with --itest-memory-vault; requires `RAMFLUX_ITEST_BUILD=1`.
    #[cfg(feature = "itest-memory-vault")]
    #[arg(long)]
    pub(crate) itest_noninteractive: bool,
}

#[cfg(feature = "itest-memory-vault")]
pub(crate) fn require_itest_noninteractive() -> Result<(), crate::RfError> {
    if std::env::var("RAMFLUX_ITEST_BUILD").as_deref() != Ok("1") {
        return Err(crate::RfError::Refused {
            code: "ItestNoninteractiveDisabled",
            message: "--itest-noninteractive requires RAMFLUX_ITEST_BUILD=1 at runtime".into(),
        });
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "snake_case")]
pub(crate) enum AccountDeleteAuthMode {
    Reauth,
    RecoveryPhrase,
}

impl AccountDeleteAuthMode {
    pub(crate) const fn as_wire(self) -> &'static str {
        match self {
            Self::Reauth => "reauth",
            Self::RecoveryPhrase => "recovery_phrase",
        }
    }
}

#[derive(Args)]
pub(crate) struct AccountDelete {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, value_enum, default_value_t = AccountDeleteAuthMode::Reauth)]
    pub(crate) auth_mode: AccountDeleteAuthMode,
    #[arg(long, action = clap::ArgAction::Set, default_value_t = true)]
    pub(crate) release_username: bool,
    #[arg(long, action = clap::ArgAction::Set, default_value_t = true)]
    pub(crate) retire_owned_agents: bool,
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) operation_id: Option<String>,
    #[arg(long)]
    pub(crate) deadline_ms: Option<u64>,
    /// Unattended integration mode: reads the 6-digit PIN or 24-word phrase from stdin or `--secret-env`.
    /// Requires `RAMFLUX_ITEST_BUILD=1`.
    #[cfg(feature = "itest-memory-vault")]
    #[arg(long)]
    pub(crate) itest_noninteractive: bool,
    /// Optional environment variable holding the 6-digit PIN or 24-word phrase in `--itest-noninteractive` mode.
    #[cfg(feature = "itest-memory-vault")]
    #[arg(long)]
    pub(crate) secret_env: Option<String>,
}

#[derive(Args)]
pub(crate) struct AccountDeleteWithRecovery {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) home_node: String,
    #[arg(long, action = clap::ArgAction::Set, default_value_t = true)]
    pub(crate) release_username: bool,
    #[arg(long, action = clap::ArgAction::Set, default_value_t = true)]
    pub(crate) retire_owned_agents: bool,
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) operation_id: Option<String>,
    #[arg(long)]
    pub(crate) deadline_ms: Option<u64>,
    /// Unattended integration mode: reads the 24-word phrase from stdin or `--secret-env`.
    /// Requires `RAMFLUX_ITEST_BUILD=1`.
    #[cfg(feature = "itest-memory-vault")]
    #[arg(long)]
    pub(crate) itest_noninteractive: bool,
    /// Optional environment variable holding the 24-word phrase in `--itest-noninteractive` mode.
    #[cfg(feature = "itest-memory-vault")]
    #[arg(long)]
    pub(crate) secret_env: Option<String>,
}

#[derive(Args)]
pub(crate) struct AccountExportAgentCredentials {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    /// Select the agent's human custodian explicitly instead of resolving its custody record.
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) custodian: Option<String>,
    #[arg(long)]
    pub(crate) out: PathBuf,
}

#[derive(Args)]
pub(crate) struct AccountBackupCommand {
    #[command(subcommand)]
    pub(crate) action: AccountBackupAction,
}

#[derive(Subcommand)]
pub(crate) enum AccountBackupAction {
    Export(AccountBackupExport),
    Import(AccountBackupImport),
}

#[derive(Args)]
pub(crate) struct AccountBackupExport {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) out: PathBuf,
    #[arg(long)]
    pub(crate) passphrase_env: Option<String>,
}

#[derive(Args)]
pub(crate) struct AccountBackupImport {
    #[arg(long = "in")]
    pub(crate) input: PathBuf,
    #[arg(long)]
    pub(crate) passphrase_env: Option<String>,
    /// Independent local data passphrase for a new installation, never the archive password.
    #[arg(long)]
    pub(crate) new_passphrase_env: Option<String>,
}

#[derive(Args)]
pub(crate) struct AccountPassphraseCommand {
    #[command(subcommand)]
    pub(crate) action: AccountPassphraseAction,
}

#[derive(Subcommand)]
pub(crate) enum AccountPassphraseAction {
    Rotate(AccountPassphraseRotate),
}

#[derive(Args)]
pub(crate) struct AccountPassphraseRotate {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) old_passphrase_env: Option<String>,
    #[arg(long)]
    pub(crate) new_passphrase_env: Option<String>,
}
