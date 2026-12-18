// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Explicit provisioning inputs. Configuration alone never enables directory publication.
use super::{CheckpointError, Result, fixed, require};
use ed25519_dalek::VerifyingKey;
use std::path::{Component, Path, PathBuf};

const PREFIX: &str = "RAMFLUX_USERNAME_";
const INPUTS: &[&str] = &[
    "ROLE",
    "CENTER_URL",
    "CENTER_ID",
    "CENTER_PUBLIC_KEY",
    "CENTER_TLS_SERVER_NAME",
    "CENTER_CA_FILE",
    "TRUST_GENERATION",
    "PRIMARY_DB",
    "HOME_DB",
    "HOME_URL",
    "HOME_TLS_SERVER_NAME",
    "PRIVATE_PEERS_FILE",
    "LISTEN_ADDR",
    "WITNESS_DB",
    "WITNESS_SOCKET",
    "CENTER_UID",
    "WITNESS_UID",
    "REGISTERED_NODES_FILE",
    "AUTH_NODE_RATE_PER_MIN",
    "DELETE_HOLD_SECONDS",
    "STATUS_FILE",
];

/// Per-node-key admissions per 60 s at the witness: 10x the per-prefix lookup limit (120).
pub const DEFAULT_AUTH_NODE_RATE_PER_MIN: u64 = 1200;
const MAX_AUTH_NODE_RATE_PER_MIN: u64 = 1_000_000;
/// Relinquished username cooldown on account deletion (default 30 days).
pub const DEFAULT_DELETE_HOLD_SECONDS: u64 = 2_592_000;
pub const MAX_DELETE_HOLD_SECONDS: u64 = 315_360_000;

/// Independently provisioned centre identity; TLS identity and signing identity are separate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CenterPin {
    pub url: String,
    pub id: String,
    pub public_key: String,
    pub tls_server_name: String,
    pub ca_file: PathBuf,
    pub generation: u64,
}

impl CenterPin {
    #[must_use]
    pub fn public_identity(&self) -> ramflux_protocol::username_directory::NativeDirectoryPin {
        ramflux_protocol::username_directory::NativeDirectoryPin {
            url: self.url.clone(),
            id: self.id.clone(),
            public_key: self.public_key.clone(),
            generation: self.generation,
        }
    }
    /// # Errors
    /// Refuses incomplete pins, malformed HTTPS origins, weak keys and invalid generations.
    pub fn validate(&self) -> Result<()> {
        validate_node(&self.id)?;
        validate_node(&self.tls_server_name)?;
        validate_origin(&self.url)?;
        fixed(&self.public_key)?;
        let bytes: [u8; 32] = ramflux_protocol::decode_base64url(&self.public_key)
            .map_err(|_| CheckpointError::Refused("center_key"))?
            .try_into()
            .map_err(|_| CheckpointError::Refused("center_key"))?;
        let key =
            VerifyingKey::from_bytes(&bytes).map_err(|_| CheckpointError::Refused("center_key"))?;
        require(!key.is_weak(), "center_key")?;
        require(
            self.generation > 0 && self.generation <= ramflux_protocol::MAX_SAFE_JSON_INTEGER,
            "generation",
        )?;
        validate_path(&self.ca_file)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryRole {
    Home {
        database: PathBuf,
        service: HomeServiceConfig,
    },
    Center {
        primary: PathBuf,
        witness: WitnessPeer,
    },
    Witness {
        database: PathBuf,
        peer: WitnessPeer,
        listen: std::net::SocketAddr,
        registered_nodes: PathBuf,
        node_rate_per_min: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeServiceConfig {
    pub origin: String,
    pub tls_server_name: String,
    pub listen: std::net::SocketAddr,
    pub private_peers_file: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateHomePin {
    pub node: String,
    pub public_key: String,
    pub origin: String,
}

impl PrivateHomePin {
    /// # Errors
    /// Refuses malformed explicit private-network peer pins.
    pub fn validate(&self) -> Result<()> {
        validate_node(&self.node)?;
        validate_origin(&self.origin)?;
        fixed(&self.public_key)?;
        let key = ramflux_crypto::verifying_key_from_base64url(&self.public_key)
            .map_err(|_| CheckpointError::Refused("home_service_key"))?;
        require(!key.is_weak(), "home_service_key")
    }
}

/// UID pins are checked against socket peer credentials, never a request's claimed UID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessPeer {
    pub socket: PathBuf,
    pub center_uid: u32,
    pub witness_uid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryConfig {
    pub center: CenterPin,
    pub role: DirectoryRole,
    /// Optional aggregate status file of a centre or witness.
    pub status_file: Option<PathBuf>,
    /// Cooldown applied to a vacated username on account deletion.
    pub delete_hold_seconds: u64,
}

impl DirectoryConfig {
    /// Read through the process's validated environment adapter.
    /// # Errors
    /// Refuses partial, blank, foreign-role or malformed provisioning.
    pub fn from_env() -> Result<Option<Self>> {
        let mut values = std::collections::BTreeMap::new();
        for suffix in INPUTS {
            let name = format!("{PREFIX}{suffix}");
            match crate::environment::var(&name) {
                Ok(value) => {
                    crate::environment::validate_input(&name, std::ffi::OsStr::new(&value))
                        .map_err(|_| named(suffix, None, "config_expression"))?;
                    values.insert(name, value);
                }
                Err(std::env::VarError::NotPresent) => {}
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(named(suffix, None, "config_encoding"));
                }
            }
        }
        Self::from_values(|key| values.remove(key))
    }

    /// Pure adapter for explicit operator inputs; does not initialize storage or advertise routes.
    /// # Errors
    /// Refuses partial provisioning, cross-role fields, weak pins and unsafe path/UID shapes.
    #[allow(clippy::too_many_lines, reason = "centralized environment configuration validation")]
    pub fn from_values(mut lookup: impl FnMut(&str) -> Option<String>) -> Result<Option<Self>> {
        let mut values = std::collections::BTreeMap::new();
        for suffix in INPUTS {
            if let Some(value) = lookup(&format!("{PREFIX}{suffix}")) {
                if value.is_empty() || value.trim() != value {
                    return Err(named(suffix, None, "config_value"));
                }
                values.insert(*suffix, value);
            }
        }
        if values.is_empty() {
            return Ok(None);
        }
        let private_peers_file = values.remove("PRIVATE_PEERS_FILE").map(PathBuf::from);
        if let Some(path) = &private_peers_file {
            validate_path(path).map_err(|_| named("PRIVATE_PEERS_FILE", None, "config_path"))?;
        }
        let registered_nodes = values.remove("REGISTERED_NODES_FILE").map(PathBuf::from);
        let node_rate = values.remove("AUTH_NODE_RATE_PER_MIN");
        let delete_hold = values.remove("DELETE_HOLD_SECONDS");
        let status_file = values.remove("STATUS_FILE").map(PathBuf::from);
        let mut take =
            |key| values.remove(key).ok_or_else(|| named(key, None, "config_incomplete"));
        let role = take("ROLE")?;
        let center = CenterPin {
            url: take("CENTER_URL")?,
            id: take("CENTER_ID")?,
            public_key: take("CENTER_PUBLIC_KEY")?,
            tls_server_name: take("CENTER_TLS_SERVER_NAME")?,
            ca_file: PathBuf::from(take("CENTER_CA_FILE")?),
            generation: decimal("TRUST_GENERATION", &take("TRUST_GENERATION")?)?,
        };
        center.validate()?;
        let role = match role.as_str() {
            "home" => {
                let origin = take("HOME_URL")?;
                let tls_server_name = take("HOME_TLS_SERVER_NAME")?;
                validate_origin(&origin)?;
                validate_node(&tls_server_name)?;
                let listen = listen_addr(&take("LISTEN_ADDR")?)?;
                DirectoryRole::Home {
                    database: PathBuf::from(take("HOME_DB")?),
                    service: HomeServiceConfig {
                        origin,
                        tls_server_name,
                        listen,
                        private_peers_file: private_peers_file.clone(),
                    },
                }
            }
            "center" | "witness" => {
                let peer = witness_peer(
                    take("WITNESS_SOCKET")?,
                    &take("CENTER_UID")?,
                    &take("WITNESS_UID")?,
                )?;
                if role == "center" {
                    DirectoryRole::Center {
                        primary: PathBuf::from(take("PRIMARY_DB")?),
                        witness: peer,
                    }
                } else {
                    let (registered_nodes, node_rate_per_min) =
                        witness_inputs(registered_nodes.clone(), node_rate.as_deref())?;
                    DirectoryRole::Witness {
                        database: PathBuf::from(take("WITNESS_DB")?),
                        peer,
                        listen: listen_addr(&take("LISTEN_ADDR")?)?,
                        registered_nodes,
                        node_rate_per_min,
                    }
                }
            }
            _ => return Err(named("ROLE", shown(&role), "role")),
        };
        require(values.is_empty(), "config_foreign_role")?;
        require(
            private_peers_file.is_none() || matches!(role, DirectoryRole::Home { .. }),
            "config_foreign_role",
        )?;
        require(
            (registered_nodes.is_none() && node_rate.is_none())
                || matches!(role, DirectoryRole::Witness { .. }),
            "config_foreign_role",
        )?;
        require(
            delete_hold.is_none()
                || matches!(role, DirectoryRole::Witness { .. } | DirectoryRole::Center { .. }),
            "config_foreign_role",
        )?;
        let delete_hold_seconds = match delete_hold {
            Some(value) => {
                let seconds = decimal("DELETE_HOLD_SECONDS", &value)?;
                if !(1..=MAX_DELETE_HOLD_SECONDS).contains(&seconds) {
                    return Err(named(
                        "DELETE_HOLD_SECONDS",
                        Some(seconds.to_string()),
                        "delete_hold_range_1_to_315360000",
                    ));
                }
                seconds
            }
            None => DEFAULT_DELETE_HOLD_SECONDS,
        };
        let database = match &role {
            DirectoryRole::Home { database, .. } | DirectoryRole::Witness { database, .. } => {
                database
            }
            DirectoryRole::Center { primary, .. } => primary,
        };
        validate_path(database)?;
        require(database != &center.ca_file, "config_paths")?;
        if let DirectoryRole::Center { witness: peer, .. } | DirectoryRole::Witness { peer, .. } =
            &role
        {
            require(database != &peer.socket && center.ca_file != peer.socket, "config_paths")?;
        }
        if let Some(file) = &status_file {
            validate_status_file(file, &center, &role)?;
        }
        Ok(Some(Self { center, role, status_file, delete_hold_seconds }))
    }
}

/// The status file lives in a directory of its own: that directory is shared with a reader, and
/// the writer replaces files in it.
fn validate_status_file(file: &Path, center: &CenterPin, role: &DirectoryRole) -> Result<()> {
    validate_path(file).map_err(|_| named("STATUS_FILE", None, "config_path"))?;
    let used = match role {
        DirectoryRole::Home { .. } => {
            return Err(named("STATUS_FILE", None, "config_foreign_role"));
        }
        DirectoryRole::Center { primary, witness } => vec![primary, &witness.socket],
        DirectoryRole::Witness { database, peer, registered_nodes, .. } => {
            vec![database, &peer.socket, registered_nodes]
        }
    };
    if used.into_iter().chain([&center.ca_file]).any(|path| path.parent() == file.parent()) {
        return Err(named("STATUS_FILE", None, "status_directory_shared"));
    }
    Ok(())
}

fn witness_peer(socket: String, center_uid: &str, witness_uid: &str) -> Result<WitnessPeer> {
    let uid = |name: &str, value: &str| {
        u32::try_from(decimal(name, value)?).map_err(|_| named(name, shown(value), "uid"))
    };
    let peer = WitnessPeer {
        socket: PathBuf::from(socket),
        center_uid: uid("CENTER_UID", center_uid)?,
        witness_uid: uid("WITNESS_UID", witness_uid)?,
    };
    validate_path(&peer.socket).map_err(|_| named("WITNESS_SOCKET", None, "config_path"))?;
    require(
        peer.center_uid != 0 && peer.witness_uid != 0 && peer.center_uid != peer.witness_uid,
        "uid_separation",
    )?;
    Ok(peer)
}

/// Required list path and the per-node quota (default when absent; zero or unparsable refuses).
fn witness_inputs(file: Option<PathBuf>, rate: Option<&str>) -> Result<(PathBuf, u64)> {
    let file = file.ok_or_else(|| named("REGISTERED_NODES_FILE", None, "config_incomplete"))?;
    validate_path(&file).map_err(|_| named("REGISTERED_NODES_FILE", None, "config_path"))?;
    let rate = match rate {
        Some(value) => decimal("AUTH_NODE_RATE_PER_MIN", value)?,
        None => DEFAULT_AUTH_NODE_RATE_PER_MIN,
    };
    if !(1..=MAX_AUTH_NODE_RATE_PER_MIN).contains(&rate) {
        return Err(named(
            "AUTH_NODE_RATE_PER_MIN",
            Some(rate.to_string()),
            "auth_node_rate_range_1_to_1000000",
        ));
    }
    Ok((file, rate))
}

pub type HttpsOrigin = ramflux_protocol::username_directory::DirectoryOrigin;

/// # Errors
/// Refuses noncanonical or unsupported HTTPS origins.
pub fn parse_https_origin(value: &str) -> Result<HttpsOrigin> {
    Ok(ramflux_protocol::username_directory::parse_directory_origin(value)?)
}

pub(super) fn validate_origin(value: &str) -> Result<()> {
    parse_https_origin(value).map(|_| ())
}

pub(crate) fn validate_node(value: &str) -> Result<()> {
    require(
        !value.is_empty()
            && value.len() <= 253
            && value.parse::<std::net::IpAddr>().is_err()
            && value.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            }),
        "node",
    )
}

fn validate_path(value: &Path) -> Result<()> {
    require(
        value.is_absolute()
            && value.as_os_str().len() <= 4096
            && value.file_name().is_some()
            && value.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "config_path",
    )
}

fn decimal(name: &str, value: &str) -> Result<u64> {
    let invalid = || named(name, shown(value), "config_integer");
    let number = value.parse::<u64>().map_err(|_| invalid())?;
    if number.to_string() != value {
        return Err(invalid());
    }
    Ok(number)
}

fn listen_addr(value: &str) -> Result<std::net::SocketAddr> {
    value.parse().map_err(|_| named("LISTEN_ADDR", shown(value), "listen"))
}

/// Refusal that names the environment variable (`RAMFLUX_USERNAME_<suffix>`).
fn named(suffix: &str, value: Option<String>, reason: &'static str) -> CheckpointError {
    CheckpointError::Input { name: format!("{PREFIX}{suffix}"), value, reason }
}

/// The value only when it is a short plain token (number, address, role); never free text.
fn shown(value: &str) -> Option<String> {
    let plain = value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'[' | b']' | b'-'));
    plain.then(|| value.to_owned())
}
