// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]
#![allow(clippy::wildcard_imports)]
use super::*;
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Args)]
pub(crate) struct ObjectCommand {
    #[command(subcommand)]
    pub(crate) action: ObjectAction,
}

#[derive(Subcommand)]
pub(crate) enum ObjectAction {
    Put(ObjectPut),
    Get(ObjectGet),
    Fetch(ObjectFetch),
    Status(ObjectStatus),
    Resume(ObjectResume),
    Import(ObjectImport),
    List(AccountSelector),
    Share(ObjectShare),
    Thumbnail(ObjectThumbnail),
    Revoke(ObjectRevoke),
    Delete(ObjectDelete),
}

#[derive(Args)]
pub(crate) struct ObjectFetch {
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) object: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) operation_id: String,
}

#[derive(Args)]
pub(crate) struct ObjectPut {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) object: String,
    #[arg(long, default_value_t = 1024)]
    pub(crate) chunk_size: usize,
    #[arg(long)]
    pub(crate) relay_url: Option<String>,

    #[arg(long)]
    pub(crate) relay_interrupt_after_chunks: Option<u32>,
    pub(crate) file: PathBuf,
}

#[derive(Args)]
pub(crate) struct ObjectGet {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) object: String,
    #[arg(long)]
    pub(crate) relay_url: Option<String>,

    #[arg(long)]
    pub(crate) relay_ack: bool,
    #[arg(long)]
    pub(crate) relay_interrupt_after_chunks: Option<u32>,
    pub(crate) out: PathBuf,
}

#[derive(Args)]
pub(crate) struct ObjectStatus {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) object: String,
    #[arg(long)]
    pub(crate) direction: Option<String>,
}

#[derive(Args)]
pub(crate) struct ObjectResume {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) object: String,
    #[arg(long)]
    pub(crate) direction: String,
    #[arg(long)]
    pub(crate) relay_url: String,

    #[arg(long)]
    pub(crate) relay_interrupt_after_chunks: Option<u32>,
}

#[derive(Args)]
pub(crate) struct ObjectShare {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) object: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) to: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) sender: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) recipient_device: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) recipient_principal_commitment: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) target: Option<String>,
    #[arg(long)]
    pub(crate) out_package: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct ObjectThumbnail {
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) conversation: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) message: String,
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct ObjectRevoke {
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) account: String,
    /// Retire the attachment grants recorded for one sent message.
    #[arg(
        long,
        allow_hyphen_values = true,
        conflicts_with_all = [
            "object",
            "conversation",
            "recipient",
            "link",
            "effective_at",
            "reason",
            "recipient_device",
            "recipient_principal_commitment",
            "target",
            "sender",
        ]
    )]
    pub(crate) message: Option<String>,
    #[arg(long, allow_hyphen_values = true, required_unless_present = "message")]
    pub(crate) object: Option<String>,
    #[arg(long, allow_hyphen_values = true, required_unless_present = "message")]
    pub(crate) conversation: Option<String>,
    #[arg(long, allow_hyphen_values = true, required_unless_present = "message")]
    pub(crate) recipient: Option<String>,
    #[arg(long, allow_hyphen_values = true, required_unless_present = "message")]
    pub(crate) link: Option<String>,
    #[arg(long, required_unless_present = "message")]
    pub(crate) effective_at: Option<i64>,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) reason: Option<String>,
    #[arg(long, allow_hyphen_values = true, required_unless_present = "message")]
    pub(crate) recipient_device: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) recipient_principal_commitment: Option<String>,
    #[arg(long, allow_hyphen_values = true, required_unless_present = "message")]
    pub(crate) target: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) sender: Option<String>,
}

#[derive(Args)]
pub(crate) struct ObjectDelete {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) object: String,
    #[arg(long)]
    pub(crate) relay_url: Option<String>,
}

#[derive(Args)]
pub(crate) struct ObjectImport {
    #[arg(allow_hyphen_values = true, long)]
    pub(crate) account: String,
    pub(crate) package: PathBuf,
}
