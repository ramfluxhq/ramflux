// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAX_TEXT_BYTES: usize = ramflux_protocol::message::validation::MAX_TEXT_BYTES;
pub const MAX_CONFIG_BYTES: u64 = 65_536;
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrxSessionScope {
    PerConversation,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrxConfig {
    pub base_url: String,
    pub token_file: PathBuf,
    pub session_scope: PrxSessionScope,
    pub request_timeout_s: u64,
    pub max_in_flight_per_conversation: usize,
    #[serde(default = "turn_timeout")]
    pub turn_timeout_s: u64,
    #[serde(default = "approval_timeout")]
    pub approval_timeout_s: u64,
    /// PRX agent name that receives targeted turns.
    #[serde(default)]
    pub agent_name: Option<String>,
    /// When set, a deleted conversation erases every agent's turns in the mapped PRX session.
    #[serde(default)]
    pub erase_session_on_delete: bool,
}
const fn turn_timeout() -> u64 {
    120
}
const fn approval_timeout() -> u64 {
    600
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum EngineConfig {
    Prx { prx: PrxConfig },
    Bridge { bridge: BridgeConfig },
}
/// One private PRX bridge socket with explicit full authorization for the first cut.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeConfig {
    pub socket: PathBuf,
    /// PRX's actual workspace, used to fence host-owned object storage.
    pub workspace_dir: PathBuf,
    #[serde(default)]
    pub authorization: BridgeAuthorization,
    /// Optional beta HTTP journal sync for non-bridge activity; never a dialogue fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<PrxConfig>,
}
#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BridgeAuthorization {
    #[default]
    Full,
    Supervised,
}
impl EngineConfig {
    #[must_use]
    pub const fn prx(&self) -> Option<&PrxConfig> {
        match self {
            Self::Prx { prx } => Some(prx),
            Self::Bridge { .. } => None,
        }
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub pattern: String,
    pub reply: String,
    #[serde(default)]
    pub surface: Option<SurfaceRule>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    pub id: String,
    pub label: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceRule {
    #[serde(default = "chunk_bytes")]
    pub chunk_bytes: usize,
    #[serde(default)]
    pub choices: Vec<Choice>,
    #[serde(default = "close_on_action")]
    pub close_on_action: bool,
}
const fn chunk_bytes() -> usize {
    512
}
const fn close_on_action() -> bool {
    true
}
impl SurfaceRule {
    fn valid(&self, reply: &str) -> bool {
        (256..=4096).contains(&self.chunk_bytes)
            && self.choices.len() <= 16
            && 3usize.saturating_add(self.choices.len().saturating_mul(2))
                <= ramflux_protocol::MAX_COMPONENTS
            && crate::engine::chunks(reply, self.chunk_bytes).len() <= 64
            && self.choices.iter().all(|c| {
                ramflux_protocol::a2ui::validate_identifier(&c.id).is_ok()
                    && !c.label.is_empty()
                    && c.label.len() <= 256
                    && ramflux_protocol::text_safety::free_text_is_safe(&c.label)
            })
            && self.choices.iter().map(|c| &c.id).collect::<std::collections::BTreeSet<_>>().len()
                == self.choices.len()
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub socket: PathBuf,
    pub state_file: PathBuf,
    pub account_id: String,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub engine: Option<EngineConfig>,
    #[serde(default = "poll")]
    pub poll_interval_ms: u64,
    #[serde(default = "conversations")]
    /// HTTP/rule resource bound; bridge queuing belongs to PRX and ignores this value.
    pub max_pending_turns: usize,
}
const fn poll() -> u64 {
    250
}
const fn conversations() -> usize {
    128
}

impl Config {
    /// # Errors
    /// Rejects unreadable, oversized or invalid configuration files.
    pub fn load(path: &Path) -> Result<Self> {
        let file = std::fs::File::open(path).map_err(|_| Error::Config)?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes).map_err(|_| Error::Config)?;
        if bytes.len() > usize::try_from(MAX_CONFIG_BYTES).map_err(|_| Error::Limit)? {
            return Err(Error::Config);
        }
        let config: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Config)?;
        config.validate()?;
        Ok(config)
    }
    /// # Errors
    /// Enforces finite rule, reply, polling, identifier and state budgets.
    pub fn validate(&self) -> Result<()> {
        if let Some(EngineConfig::Bridge { bridge }) = &self.engine {
            validate_bridge_socket(&bridge.socket)?;
            crate::bridge::validate_object_location(
                &self.state_file,
                &self.account_id,
                &bridge.workspace_dir,
            )?;
        }
        let prx = self.engine.as_ref().and_then(|engine| match engine {
            EngineConfig::Prx { prx } => Some(prx),
            EngineConfig::Bridge { bridge } => bridge.sync.as_ref(),
        });
        if self.account_id.is_empty()
            || self.account_id.len() > 256
            || self.socket == self.state_file
            || self.engine.is_some() != self.rules.is_empty()
            || self.engine.as_ref().is_some_and(|engine| match engine {
                EngineConfig::Bridge { bridge } => {
                    !bridge.socket.is_absolute()
                        || bridge.socket == self.socket
                        || bridge.socket == self.state_file
                }
                EngineConfig::Prx { .. } => false,
            })
            || self.rules.len() > 64
            || !(50..=60_000).contains(&self.poll_interval_ms)
            || !matches!(self.engine, Some(EngineConfig::Bridge { .. }))
                && !(1..=1024).contains(&self.max_pending_turns)
            || self.rules.iter().any(|r| {
                r.pattern.is_empty()
                    || r.pattern.len() > 1024
                    || !ramflux_protocol::text_safety::free_text_is_safe(&r.pattern)
                    || r.reply.is_empty()
                    || r.reply.len() > MAX_TEXT_BYTES
                    || !ramflux_protocol::text_safety::free_text_is_safe(&r.reply)
                    || r.surface.as_ref().is_some_and(|surface| !surface.valid(&r.reply))
            })
            || prx.is_some_and(|config| {
                config.base_url.is_empty()
                    || config.base_url.len() > 2048
                    || config.token_file.as_os_str().is_empty()
                    || config.token_file == self.state_file
                    || config.request_timeout_s == 0
                    || config.request_timeout_s > 3600
                    || config.max_in_flight_per_conversation != 1
                    || !(1..=3600).contains(&config.turn_timeout_s)
                    || !(1..=3600).contains(&config.approval_timeout_s)
            })
        {
            return Err(Error::Config);
        }
        Ok(())
    }
}

pub(crate) fn validate_bridge_socket(path: &Path) -> Result<()> {
    use std::os::unix::{ffi::OsStrExt as _, net::SocketAddr};
    SocketAddr::from_pathname(path)
        .map(|_| ())
        .map_err(|_| Error::BridgeSocketPath { bytes: path.as_os_str().as_bytes().len() })
}
