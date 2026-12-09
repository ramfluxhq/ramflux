// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]

use crate::{NODE_SERVICE_SIGNING_SEED_ENV, NodeCoreError, RedactedString};
use redb::{ReadableDatabase, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct NodeServiceConfig {
    pub node_id: String,
    pub service_id: String,
    pub redb_path: String,
    #[serde(default)]
    pub node_service_signing_seed_b64url: Option<RedactedString>,
    pub mesh: MeshConfig,
    #[serde(default)]
    pub send_authority: Option<crate::send_authority::AuthorityConfiguration>,
    #[serde(default)]
    pub gateway: Option<GatewayConfig>,
    #[serde(default)]
    pub signaling: Option<SignalingConfig>,
    #[serde(default)]
    pub relay: Option<RelayConfig>,
    /// Gateway client capabilities this node serves.
    /// Federation publishes this list. The router echoes it on
    /// `GET /mvp1/session-push-capabilities`. Absent: federation publishes nothing,
    /// and the router keeps its historical echo of both features.
    #[serde(default)]
    pub gateway_client_capabilities: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct MeshConfig {
    pub listen_addr: String,
    pub ca_cert: String,
    pub service_cert: String,
    pub service_key: String,
    pub allowed_service_ids: BTreeSet<String>,
    pub endpoints: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct GatewayConfig {
    #[serde(default)]
    pub replay: crate::GatewayReplayConfig,
    pub public_listen_addr: String,
    #[serde(default)]
    pub pre_auth: Option<crate::gateway_frames::GatewayPreAuthConfig>,
    #[serde(default)]
    pub tcp_tls: GatewayTcpTlsLimits,
    #[serde(default)]
    pub quic: GatewayQuicLimits,
    /// Bytes of partly read inbound frames held at once across every public connection and
    /// carrier. A connection whose next frame cannot be charged is closed.
    #[serde(default = "default_inbound_frame_budget_bytes")]
    pub inbound_frame_budget_bytes: u64,
    /// The part of the inbound frame budget one source (IPv4 address or IPv6 /64) may hold.
    #[serde(default = "default_inbound_frame_budget_per_source_bytes")]
    pub inbound_frame_budget_per_source_bytes: u64,
}

/// Default inbound frame budget: 32 MiB, sized for a node with about 1 GiB of memory.
pub const DEFAULT_GATEWAY_INBOUND_FRAME_BUDGET_BYTES: u64 = 32 * 1024 * 1024;
/// Default per-source share: 5 MiB, the largest single frame (at least 7 sources fill the
/// default budget).
pub const DEFAULT_GATEWAY_INBOUND_FRAME_BUDGET_PER_SOURCE_BYTES: u64 = 5 * 1024 * 1024;

const fn default_inbound_frame_budget_bytes() -> u64 {
    DEFAULT_GATEWAY_INBOUND_FRAME_BUDGET_BYTES
}

const fn default_inbound_frame_budget_per_source_bytes() -> u64 {
    DEFAULT_GATEWAY_INBOUND_FRAME_BUDGET_PER_SOURCE_BYTES
}

/// Connection caps of the public gateway TCP-TLS listener. A connection over either cap is closed
/// before its TLS handshake; connections already admitted are not affected.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayTcpTlsLimits {
    /// Connections held at once from all sources.
    pub max_connections: u32,
    /// Connections held at once from one source (IPv4 address or IPv6 /64).
    pub max_connections_per_source: u32,
}

impl Default for GatewayTcpTlsLimits {
    fn default() -> Self {
        Self { max_connections: 4_096, max_connections_per_source: 128 }
    }
}

/// Connection caps of the public gateway QUIC endpoint, separate from the TCP-TLS caps so that
/// filling one carrier leaves the other open. A connection over either cap is refused before its
/// handshake; connections already admitted are not affected.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayQuicLimits {
    /// Connections, including handshakes in progress, held at once from all sources.
    pub max_connections: u32,
    /// Connections held at once from one source (IPv4 address or IPv6 /64).
    pub max_connections_per_source: u32,
}

impl Default for GatewayQuicLimits {
    fn default() -> Self {
        Self { max_connections: 1_024, max_connections_per_source: 64 }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct SignalingConfig {
    pub turn_udp_addr: String,
    pub turn_tcp_addr: String,
    #[serde(default)]
    pub service_key_ref: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct RelayConfig {
    #[serde(default)]
    pub service_key_ref: Option<String>,
}

/// # Errors
/// Returns an error when validation, serialization, storage, or state checks fail.
pub fn load_config(
    path: impl AsRef<Path>,
    expected_service_id: &str,
) -> Result<NodeServiceConfig, NodeCoreError> {
    crate::environment::validate_service_environment().map_err(NodeCoreError::Unauthorized)?;
    let path = path.as_ref();
    let contents = fs::read_to_string(path)
        .map_err(|source| NodeCoreError::ConfigRead { path: path.to_path_buf(), source })?;
    let mut config: NodeServiceConfig = toml::from_str(&contents)
        .map_err(|source| NodeCoreError::ConfigParse { path: path.to_path_buf(), source })?;
    apply_env_overrides(&mut config);
    validate_config(&config, expected_service_id)?;
    Ok(config)
}

fn apply_env_overrides(config: &mut NodeServiceConfig) {
    apply_node_id_override(config, crate::environment::var("RAMFLUX_NODE_ID").ok().as_deref());
    if let Ok(seed) = crate::environment::var(NODE_SERVICE_SIGNING_SEED_ENV)
        && !seed.trim().is_empty()
    {
        config.node_service_signing_seed_b64url = Some(RedactedString::new(seed));
    }
}

pub(crate) fn apply_node_id_override(config: &mut NodeServiceConfig, node_id: Option<&str>) {
    if let Some(node_id) = node_id
        && !node_id.trim().is_empty()
    {
        node_id.clone_into(&mut config.node_id);
    }
}

/// # Errors
/// Returns an error when validation, serialization, storage, or state checks fail.
pub fn load_config_from_args(
    args: impl IntoIterator<Item = String>,
    expected_service_id: &str,
) -> Result<Option<NodeServiceConfig>, NodeCoreError> {
    config_from_args(args, expected_service_id, true)
}

/// Like [`load_config_from_args`], and logs the build version once a configured service starts.
/// Call it after the tracing subscriber is installed so the line reaches the service log.
/// # Errors
/// Returns the same errors as [`load_config_from_args`].
pub fn load_config_from_args_reporting(
    args: impl IntoIterator<Item = String>,
    expected_service_id: &str,
) -> Result<Option<NodeServiceConfig>, NodeCoreError> {
    let config = load_config_from_args(args, expected_service_id)?;
    if let Some(config) = &config {
        tracing::info!(
            service = expected_service_id,
            version = crate::version::VERSION_SHA,
            node_id = config.node_id,
            "service starting"
        );
    }
    Ok(config)
}

/// Reads client configuration without initializing service secrets or creating files.
/// # Errors
/// Returns invalid argument, configuration or environment errors.
pub fn read_config_from_args(
    args: impl IntoIterator<Item = String>,
    expected_service_id: &str,
) -> Result<Option<NodeServiceConfig>, NodeCoreError> {
    config_from_args(args, expected_service_id, false)
}

fn config_from_args(
    args: impl IntoIterator<Item = String>,
    expected_service_id: &str,
    initialize_privacy: bool,
) -> Result<Option<NodeServiceConfig>, NodeCoreError> {
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--config" {
            let path = args.next().ok_or(NodeCoreError::MissingConfigPath)?;
            let config = load_config(&path, expected_service_id)?;
            if initialize_privacy {
                crate::source_privacy::configure_node_privacy(Path::new(&path), &config.node_id)?;
            }
            return Ok(Some(config));
        }
    }
    Ok(None)
}

#[must_use]
pub fn effective_redb_path(config: &NodeServiceConfig) -> PathBuf {
    effective_redb_path_with_state_root(
        config,
        crate::environment::var("RAMFLUX_NODE_STATE_DIR").ok(),
    )
}

#[must_use]
pub fn effective_redb_path_with_state_root(
    config: &NodeServiceConfig,
    state_root: Option<String>,
) -> PathBuf {
    match state_root {
        Some(root) if !root.is_empty() => {
            PathBuf::from(root).join(format!("{}.redb", config.service_id))
        }
        _ => PathBuf::from(&config.redb_path),
    }
}

pub(crate) fn validate_config(
    config: &NodeServiceConfig,
    expected_service_id: &str,
) -> Result<(), NodeCoreError> {
    if let Some(pre_auth) = config.gateway.as_ref().and_then(|gateway| gateway.pre_auth.as_ref()) {
        crate::GatewayState::new().configure_pre_auth_policy(pre_auth)?;
    }
    if config.service_id != expected_service_id {
        return Err(NodeCoreError::ServiceIdMismatch {
            expected: expected_service_id.to_owned(),
            actual: config.service_id.clone(),
        });
    }
    if !config.mesh.allowed_service_ids.contains(expected_service_id) {
        return Err(NodeCoreError::MissingAllowedServiceId(expected_service_id.to_owned()));
    }
    if config.mesh.endpoints.is_empty() {
        return Err(NodeCoreError::EmptyMeshEndpoints);
    }
    Ok(())
}
