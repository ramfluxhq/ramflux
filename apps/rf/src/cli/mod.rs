// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[cfg(not(target_os = "linux"))]
pub(crate) use crate::{DEFAULT_DATA_ROOT, DEFAULT_SOCKET};

mod a2i;
mod account;
mod admin;
mod agent;
mod attachment;
mod call_bot;
mod centre;
mod contact;
mod username;
pub(crate) use username::*;
mod conversation_ops;
mod daemon;
#[cfg(feature = "itest-mls-debug")]
mod debug;
#[cfg(feature = "itest-mls-debug")]
pub(crate) use debug::*;
mod device;
mod diag;
mod dm;
mod group;
pub(crate) use group::*;
mod grant;
mod keychain;
mod prx;
mod root;
mod vault;
pub(crate) use vault::*;
mod mcp;
mod node;
mod object;
mod surface;
mod task;
pub(crate) use centre::*;
pub(crate) use node::*;
pub(crate) use surface::*;
pub(crate) use task::*;

pub(crate) use a2i::*;
pub(crate) use account::*;
pub(crate) use admin::*;
pub(crate) use agent::*;
pub(crate) use attachment::*;
pub(crate) use call_bot::*;
pub(crate) use contact::*;
pub(crate) use conversation_ops::*;
pub(crate) use daemon::*;
pub(crate) use device::*;
pub(crate) use diag::*;
pub(crate) use prx::*;
pub(crate) use root::*;
mod pairing;
mod transfer;
pub(crate) use dm::*;
pub(crate) use grant::*;
pub(crate) use keychain::*;
pub(crate) use mcp::*;
pub(crate) use object::*;
pub(crate) use pairing::*;
pub(crate) use transfer::*;

#[derive(Parser)]
#[command(
    name = "rf",
    display_name = "ramflux",
    version = ramflux_core::version::VERSION_SHA,
    about = "Ramflux reference CLI over the local SDK bus"
)]
pub(crate) struct Cli {
    #[cfg(target_os = "linux")]
    #[arg(long, global = true)]
    pub(crate) socket: Option<PathBuf>,
    #[cfg(not(target_os = "linux"))]
    #[arg(long, global = true, default_value = DEFAULT_SOCKET)]
    pub(crate) socket: PathBuf,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    Daemon(DaemonCommand),
    Node(NodeCommand),
    /// Central beta enrolment helpers: node key, fingerprint and signed enrolment requests (offline).
    Centre(CentreCommand),
    Account(AccountCommand),
    Contact(ContactCommand),
    Username(UsernameCommand),
    Device(DeviceCommand),
    /// Native SAS pairing preview (default-off).
    Pairing(PairingCommand),
    /// Agent accounts: create, decide, list, show, edit, access, delete, status (desktop bus).
    Agent(AgentCommand),
    /// Find or start the local PRX daemon.
    Prx(PrxCommand),
    /// Full-account primary transfer preview (default-off).
    Transfer(TransferCommand),
    Dm(DmCommand),
    Conversation(ConversationCommand),
    /// Large groups: `group.*` methods over the local bus.
    Group(GroupCommand),
    Object(ObjectCommand),
    Call(CallCommand),
    Bot(BotCommand),
    Mcp(McpCommand),
    Grant(GrantCommand),
    Keychain(KeychainCommand),
    Vault(VaultCommand),
    A2i(A2iCommand),
    Surface(SurfaceCommand),
    /// Task drivers over the existing task.* bus methods.
    Task(TaskCommand),
    Admin(AdminCommand),
    /// Plaintext residue diagnostics.
    Diag(DiagCommand),
    /// Shared-root snapshot and one fenced direct-message commit.
    Root(RootCommand),
    Attachment(AttachmentCommand),
    /// Integration debug drivers (MLS foundation); built only with `itest-mls-debug`.
    #[cfg(feature = "itest-mls-debug")]
    #[command(hide = true)]
    Debug(DebugCommand),
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn retired_relay_service_key_flags_are_typed_parse_refusals()
    -> Result<(), Box<dyn std::error::Error>> {
        // `device sync import` was removed with the relay subcommand. The other
        // commands remain, and their retired flags are unknown arguments.
        let cases: &[(&[&str], clap::error::ErrorKind)] = &[
            (
                &["rf", "dm", "send", "--relay-service-key", "retired"],
                clap::error::ErrorKind::UnknownArgument,
            ),
            (
                &["rf", "dm", "read", "--relay-service-key", "retired"],
                clap::error::ErrorKind::UnknownArgument,
            ),
            (
                &["rf", "device", "sync", "export", "--relay-service-key-base64", "retired"],
                clap::error::ErrorKind::UnknownArgument,
            ),
            (
                &["rf", "device", "sync", "import", "--relay-service-key-base64", "retired"],
                clap::error::ErrorKind::InvalidSubcommand,
            ),
        ];
        for (arguments, kind) in cases {
            let error =
                Cli::try_parse_from(*arguments).err().ok_or("test: retired relay flag accepted")?;
            assert_eq!(
                error.kind(),
                *kind,
                "retired flag must fail during parsing rather than be silently ignored"
            );
        }
        Ok(())
    }

    #[test]
    fn a2i_append_defaults_created_at_to_runtime_now() {
        let cli = Cli::try_parse_from([
            "rf",
            "a2i",
            "append",
            "--account",
            "alice",
            "--event",
            "evt",
            "--type",
            "a2i.control",
            "--source-device",
            "alice_device",
            "--target-device",
            "cli_device",
            "--control-domain",
            "message",
            "--action",
            "context_share",
            "--subject",
            "hello",
        ])
        .expect("parse a2i append");
        let Command::A2i(command) = cli.command else {
            panic!("expected a2i command");
        };
        let A2iAction::Append(append) = command.action else {
            panic!("expected a2i append");
        };
        assert_eq!(append.created_at, None);
    }

    #[test]
    fn a2i_append_preserves_explicit_created_at() {
        let cli = Cli::try_parse_from([
            "rf",
            "a2i",
            "append",
            "--account",
            "alice",
            "--event",
            "evt",
            "--type",
            "a2i.control",
            "--source-device",
            "alice_device",
            "--target-device",
            "cli_device",
            "--control-domain",
            "message",
            "--action",
            "context_share",
            "--subject",
            "hello",
            "--created-at",
            "1760000700",
        ])
        .expect("parse a2i append with created_at");
        let Command::A2i(command) = cli.command else {
            panic!("expected a2i command");
        };
        let A2iAction::Append(append) = command.action else {
            panic!("expected a2i append");
        };
        assert_eq!(append.created_at, Some(1_760_000_700));
    }

    #[test]
    fn admin_peer_defaults_now_to_runtime_now() {
        let cli = Cli::try_parse_from([
            "rf",
            "admin",
            "federation",
            "peer",
            "--node-a-admin-url",
            "http://127.0.0.1:1",
            "--node-a-token",
            "token-a",
            "--node-a-id",
            "node-a",
            "--node-a-well-known-url",
            "http://node-a/.well-known/ramflux",
            "--node-b-admin-url",
            "http://127.0.0.1:2",
            "--node-b-token",
            "token-b",
            "--node-b-id",
            "node-b",
            "--node-b-well-known-url",
            "http://node-b/.well-known/ramflux",
        ])
        .expect("parse admin peer");
        let Command::Admin(command) = cli.command else {
            panic!("expected admin command");
        };
        let AdminAction::Federation(command) = command.action;
        let AdminFederationAction::Peer(peer) = command.action;
        assert_eq!(peer.now, None);
    }

    #[test]
    fn admin_peer_preserves_explicit_now() {
        let cli = Cli::try_parse_from([
            "rf",
            "admin",
            "federation",
            "peer",
            "--node-a-admin-url",
            "http://127.0.0.1:1",
            "--node-a-token",
            "token-a",
            "--node-a-id",
            "node-a",
            "--node-a-well-known-url",
            "http://node-a/.well-known/ramflux",
            "--node-b-admin-url",
            "http://127.0.0.1:2",
            "--node-b-token",
            "token-b",
            "--node-b-id",
            "node-b",
            "--node-b-well-known-url",
            "http://node-b/.well-known/ramflux",
            "--now",
            "1760000020",
        ])
        .expect("parse admin peer with now");
        let Command::Admin(command) = cli.command else {
            panic!("expected admin command");
        };
        let AdminAction::Federation(command) = command.action;
        let AdminFederationAction::Peer(peer) = command.action;
        assert_eq!(peer.now, Some(1_760_000_020));
    }
}

#[cfg(test)]
#[path = "opaque_id_tests.rs"]
mod opaque_id_tests;

#[cfg(test)]
mod free_text_tests;
