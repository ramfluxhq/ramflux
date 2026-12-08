// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]
#![allow(clippy::wildcard_imports)]
use super::*;
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Args)]
pub(crate) struct CallCommand {
    #[command(subcommand)]
    pub(crate) action: CallAction,
}

#[derive(Subcommand)]
pub(crate) enum CallAction {
    Invite(CallInvite),
    Answer(CallAnswer),
    Hangup(CallHangup),
    Reject(CallHangup),
    List(AccountSelector),
    /// Encrypted Opus over a peer connection. SDP stays on this local socket.
    Transport(CallTransport),
    /// Account call settings, such as relay-only ICE.
    Settings(CallSettings),
}

#[derive(Args)]
pub(crate) struct CallSettings {
    #[command(subcommand)]
    pub(crate) action: CallSettingsAction,
}

#[derive(Subcommand)]
pub(crate) enum CallSettingsAction {
    Get(AccountSelector),
    Set(CallSettingsSet),
}

#[derive(Args)]
pub(crate) struct CallSettingsSet {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    /// Route every new call through the relay, so the peer never sees this device's address.
    #[arg(long = "always-relay", action = clap::ArgAction::Set, required = true)]
    pub(crate) always_relay: bool,
}

#[derive(Args)]
pub(crate) struct CallInvite {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) conversation: String,
    /// Offer video on this call (the callee must accept).
    #[arg(long)]
    pub(crate) video: bool,
}

#[derive(Args)]
pub(crate) struct CallAnswer {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) call: String,
    /// Accept the call's video offer. Without it video is declined and voice continues.
    #[arg(long)]
    pub(crate) video: bool,
}

#[derive(Args)]
pub(crate) struct CallTransport {
    #[command(subcommand)]
    pub(crate) action: CallTransportAction,
}

#[derive(Subcommand)]
pub(crate) enum CallTransportAction {
    PushPcm(CallTransportFile),
    TakePcm(CallTransportCall),
    PushFrame(CallTransportFile),
    Status(CallTransportCall),
    Close(CallTransportCall),
}

#[derive(Args)]
pub(crate) struct CallTransportCall {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) call: String,
}

#[derive(Args)]
pub(crate) struct CallTransportFile {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) call: String,
    /// Native s16 PCM (960 samples) or a sealed frame, depending on the command.
    #[arg(long)]
    pub(crate) file: PathBuf,
}

#[derive(Args)]
pub(crate) struct CallHangup {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) call: String,
}

#[derive(Args)]
pub(crate) struct BotCommand {
    #[command(subcommand)]
    pub(crate) action: BotAction,
}

#[derive(Subcommand)]
pub(crate) enum BotAction {
    Trust(BotTrustCommand),
    Install(BotInstall),
    List(AccountSelector),
    Revoke(BotRevoke),
}

#[derive(Args)]
pub(crate) struct BotTrustCommand {
    #[command(subcommand)]
    pub(crate) action: BotTrustAction,
}

#[derive(Subcommand)]
pub(crate) enum BotTrustAction {
    Add(BotTrustAdd),
}

#[derive(Args)]
pub(crate) struct BotTrustAdd {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) bot: String,
    #[arg(long = "public-key", allow_hyphen_values = true)]
    pub(crate) public_key: String,
    #[arg(long = "signing-key-id", allow_hyphen_values = true)]
    pub(crate) signing_key_id: String,
    #[arg(long = "trust-source", default_value = "local_pin")]
    pub(crate) trust_source: String,
}

#[derive(Args)]
pub(crate) struct BotInstall {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) manifest: PathBuf,
    #[arg(long)]
    pub(crate) grant: PathBuf,
    #[arg(allow_hyphen_values = true, long = "consent")]
    pub(crate) consent: Vec<String>,
}

#[derive(Args)]
pub(crate) struct BotRevoke {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) bot: String,
}
