// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Candidate-bound source affirmation is separate from initial SAS confirmation.
use super::PairingOperation;
use clap::{Args, Subcommand};
use std::path::PathBuf;
#[derive(Args)]
pub(crate) struct TransferCommand {
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) account: String,
    #[arg(long, global = true)]
    pub(crate) sas_out: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) action: TransferAction,
}
#[derive(Subcommand)]
pub(crate) enum TransferAction {
    /// Move the full account to a new device or an existing linked device.
    Begin {
        #[arg(long)]
        display_name: String,
        #[arg(long, value_delimiter = ',', default_values = ramflux_protocol::custody::GENESIS_BRANCH_CAPABILITIES)]
        capabilities: Vec<String>,
        #[arg(long)]
        lease_not_before: u64,
        #[arg(long)]
        lease_expires_at: u64,
        #[arg(long)]
        invitation_out: PathBuf,
        #[arg(long, requires_all = ["destination_epoch", "account_anchor"], allow_hyphen_values = true)]
        destination_device: Option<String>,
        #[arg(long, requires = "destination_device")]
        destination_epoch: Option<u64>,
        #[arg(long, requires = "destination_device", allow_hyphen_values = true)]
        account_anchor: Option<String>,
        /// OS model name of this device. Set together with `--platform`.
        #[arg(long, requires = "platform", allow_hyphen_values = true)]
        device_label: Option<String>,
        #[arg(long, requires = "device_label", value_parser = ["ios", "android", "macos", "linux", "windows", "cli"])]
        platform: Option<String>,
    },
    Join {
        #[arg(long)]
        display_name: String,
        #[arg(long)]
        invitation_file: PathBuf,
        /// OS model name of this device. Set together with `--platform`.
        #[arg(long, requires = "platform", allow_hyphen_values = true)]
        device_label: Option<String>,
        #[arg(long, requires = "device_label", value_parser = ["ios", "android", "macos", "linux", "windows", "cli"])]
        platform: Option<String>,
    },
    Confirm {
        #[command(flatten)]
        operation: PairingOperation,
        #[arg(long, allow_hyphen_values = true)]
        transcript_hash: String,
        #[arg(long, action = clap::ArgAction::Set, required = true)]
        matches: bool,
        #[arg(long)]
        peer_sas_file: Option<PathBuf>,
        #[arg(long, requires = "peer_sas_file")]
        peer_sas_attended: bool,
    },
    /// Prepare B's exact candidate using private attended phrase input.
    Prepare {
        #[command(flatten)]
        operation: PairingOperation,
        #[arg(long, allow_hyphen_values = true)]
        transcript_hash: String,
    },
    Status(PairingOperation),
    Cancel(PairingOperation),
    /// Explicitly abandon incomplete tail data on the installed recipient.
    TailAbandon(PairingOperation),
    /// Affirm one resumed source candidate. Positive approval requires an interactive terminal.
    Affirm {
        #[command(flatten)]
        operation: PairingOperation,
        #[arg(long, allow_hyphen_values = true)]
        transcript_hash: String,
        #[arg(long, allow_hyphen_values = true)]
        new_record_hash: String,
        #[arg(long,action=clap::ArgAction::Set,required=true)]
        approved: bool,
    },
}
