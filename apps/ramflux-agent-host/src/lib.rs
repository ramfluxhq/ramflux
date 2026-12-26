// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! A bounded deterministic participant; rfd owns credentials, authorization and signed delivery.
#[cfg(test)]
extern crate self as ramflux_agent_host;
#[cfg(all(feature = "itest-bridge-tap", any(not(ramflux_itest), ramflux_production)))]
compile_error!("itest-bridge-tap requires RAMFLUX_ITEST_BUILD=1 and is forbidden in production");
mod bridge;
mod bus;
mod checkpoint;
mod config;
mod engine;
mod group_history;
mod loop_guard;
mod message_input;
mod owner_stream;
mod participant;
mod provisioning;
mod prx;
mod prx_approval;
mod prx_sync;
#[cfg(test)]
#[path = "../tests/support/prx.rs"]
mod prx_test_support;
mod runner;
mod runner_approval;
mod runner_group;
mod runner_output;
mod runner_policy;
mod runner_poll;
mod runner_refusal;
mod runner_retry;
mod runner_run_approval;
mod runner_surface;
mod surface_plan;
mod voice_call;
pub use bridge::BridgeEngine;
pub use bus::{AgentBus, RfdBus};
pub use checkpoint::{Checkpoint, CheckpointStore, OutputRefusal};
pub use config::{
    BridgeAuthorization, BridgeConfig, Choice, Config, EngineConfig, PrxConfig, PrxSessionScope,
    Rule, SurfaceRule,
};
pub use engine::{
    ActionInput, ConversationInput, CustodianApprovalScope, EngineApproval, EngineApprovalDecider,
    EngineApprovalOutcome, EngineEvent, EngineFailure, EngineInput, EngineProvider,
    InboundDisposition, Intent, RuleEngine, SpeechDelta,
};
pub use owner_stream::OwnerStream;
pub use provisioning::{CredentialVault, import_provisioning_bundle, unlock_provisioned_account};
pub use prx::PrxEngine;
pub use prx_sync::SyncTask;
pub use runner::AgentHost;

pub type Result<T> = std::result::Result<T, Error>;
/// Errors intentionally omit rfd bodies, message text, paths and credentials.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("PRX bridge refused the connection ({code})")]
    BridgeRefused { code: i64 },
    #[error("surface output refused: {0:?}")]
    SurfaceRefused(ramflux_sdk::SurfaceRefusalCode),
    #[error("host identity is unavailable or revoked")]
    IdentityLost,
    #[error("rfd is restoring the configured account; retrying")]
    AccountRestorePending,
    #[error("durable host storage is unavailable")]
    Storage,
    #[error("malformed local row field: {0}")]
    MalformedField(&'static str),
    #[error("invalid host configuration")]
    Config,
    #[error("PRX workspace and bridge object directory must not overlap")]
    BridgeWorkspaceOverlap,
    #[error("bridge object directory or its ancestors are unsafe")]
    BridgeObjectDirectory,
    #[error("bridge stale-object cleanup did not complete safely")]
    BridgeObjectCleanup,
    #[error(
        "invalid bridge socket path ({bytes} bytes): remove any NUL and shorten the full path to fit sun_path (104 bytes on macOS, 108 bytes on Linux, including the terminator)"
    )]
    BridgeSocketPath { bytes: usize },
    #[error("host state could not be read or persisted")]
    State,
    #[error("rfd request or connection failed")]
    Bus,
    #[error("headless participant identity or membership unavailable")]
    Unauthorized,
    #[error("bounded host resource exhausted")]
    Limit,
    #[error("event stream requires reconnect and snapshot reload")]
    Resync,
    #[error("engine endpoint is unavailable")]
    EngineUnavailable,
    #[error("engine request timed out")]
    EngineTimeout,
    #[error("engine rejected or returned an invalid response")]
    EngineRejected,
    /// PRX asked the host to wait. The job or owner decision is still outstanding.
    #[error("engine rate limit; retry after {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },
    /// Task state resolved before the signed approval decision packet or local grant view landed.
    #[error("signed approval decision packet or grant is still in flight")]
    ApprovalAuthorityPending,
}

impl Error {
    /// Only local identity loss and unrecoverable durable storage stop the running process.
    #[must_use]
    pub const fn stops_host(&self) -> bool {
        matches!(self, Self::IdentityLost | Self::Storage | Self::BridgeRefused { .. })
    }
}
