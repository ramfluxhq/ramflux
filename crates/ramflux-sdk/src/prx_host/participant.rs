// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Daemon-owned participant configuration and child lifetime. Credentials stay in rfd.

use crate::SdkError;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};

mod binding;
mod files;

pub(crate) const MAX_HOSTS: usize = 64;

/// Trusted daemon configuration; never accepted from a bus request.
#[derive(Clone)]
pub(crate) struct Settings {
    pub(crate) binary: PathBuf,
    pub(crate) client: std::sync::Arc<ramflux_prx_client::PrxClient>,
    bridge_root: PathBuf,
    probes: std::sync::Arc<tokio::sync::Semaphore>,
    pub(crate) bridge_sockets: BTreeMap<String, PathBuf>,
}

impl Settings {
    pub(crate) fn bridge(
        token_file: &Path,
        client: std::sync::Arc<ramflux_prx_client::PrxClient>,
    ) -> Result<Self, SdkError> {
        Ok(Self {
            binary: PathBuf::from("ramflux-agent-host"),
            client,
            probes: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            bridge_root: Self::root(token_file)?,
            bridge_sockets: BTreeMap::new(),
        })
    }

    fn root(token_file: &Path) -> Result<PathBuf, SdkError> {
        let token = std::path::absolute(token_file)?;
        Ok(token
            .parent()
            .ok_or_else(|| super::refused("field_invalid", "runtime directory"))?
            .join("workspace/ramflux/run"))
    }

    pub(crate) fn attach(
        &mut self,
        token_file: &Path,
        client: std::sync::Arc<ramflux_prx_client::PrxClient>,
    ) -> Result<(), SdkError> {
        self.bridge_root = Self::root(token_file)?;
        self.client = client;
        Ok(())
    }

    fn bridge_socket(&self, account: &str) -> PathBuf {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        self.bridge_sockets.get(account).cloned().unwrap_or_else(|| {
            let hash = Sha256::digest(account.as_bytes());
            let mut name = String::with_capacity(16);
            for byte in hash.iter().take(8) {
                let _ = write!(name, "{byte:02x}");
            }
            self.bridge_root.join(format!("{name}.sock"))
        })
    }

    fn workspace(&self) -> Result<&Path, SdkError> {
        self.bridge_root
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| super::refused("host_path_invalid", "PRX workspace"))
    }

    fn config(&self, launch: &Launch, socket: &Path, state_file: &Path) -> Result<Value, SdkError> {
        let bridge = self.bridge_socket(&launch.account);
        let workspace = self.workspace()?;
        super::validate_bridge_object_workspace(state_file, &launch.account, workspace)?;
        Ok(
            json!({"socket": path_text(socket)?, "state_file": path_text(state_file)?, "account_id": launch.account,
            "engine": {"bridge": {"socket": path_text(&bridge)?, "workspace_dir": path_text(workspace)?, "authorization": "full"}},
            "poll_interval_ms": 250}),
        )
    }
}

fn path_text(path: &Path) -> Result<&str, SdkError> {
    path.to_str().ok_or_else(|| super::refused("host_path_invalid", "host paths must be UTF-8"))
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Launch {
    pub(crate) account: String,
    pub(crate) owner: String,
    pub(crate) name: String,
}

struct Host {
    launch: Launch,
    child: Option<Child>,
    failures: u32,
    retry: Instant,
    started: Instant,
    error: Option<&'static str>,
    probe: Option<binding::Probe>,
    binding_ready: bool,
    next_probe: Instant,
}

#[derive(Default)]
pub(crate) struct Participants {
    hosts: BTreeMap<String, Host>,
    blocked: BTreeSet<String>,
    stopped: bool,
}

impl Participants {
    pub(crate) fn resume(&mut self) {
        self.stopped = false;
    }

    pub(crate) fn allow(&mut self, id: &str) {
        self.blocked.remove(id);
    }

    /// Fence before awaiting child termination; an interleaved maintenance tick cannot respawn it.
    pub(crate) fn stop_for(&mut self, id: &str) -> Vec<Child> {
        self.blocked.insert(id.to_owned());
        let ids: Vec<String> = self
            .hosts
            .iter()
            .filter(|(key, host)| key.as_str() == id || host.launch.owner == id)
            .map(|(key, _)| key.clone())
            .collect();
        ids.into_iter().filter_map(|id| self.hosts.remove(&id)?.child).collect()
    }

    pub(crate) fn shutdown(&mut self) -> Vec<Child> {
        self.stopped = true;
        std::mem::take(&mut self.hosts).into_values().filter_map(|host| host.child).collect()
    }

    pub(crate) fn prune(&mut self, desired: &[Launch]) -> Vec<Child> {
        let stale: Vec<String> = self
            .hosts
            .iter()
            .filter(|(id, host)| {
                !desired.contains(&host.launch)
                    || self.blocked.contains(*id)
                    || self.blocked.contains(&host.launch.owner)
            })
            .map(|(id, _)| id.clone())
            .collect();
        stale.into_iter().filter_map(|id| self.hosts.remove(&id)?.child).collect()
    }

    pub(crate) fn maintain(
        &mut self,
        desired: Vec<Launch>,
        settings: &Settings,
        root: &Path,
        socket: &Path,
    ) -> Vec<Child> {
        let mut stopped = Vec::new();
        if self.stopped {
            return stopped;
        }
        for launch in desired.into_iter().take(MAX_HOSTS) {
            if self.blocked.contains(&launch.account) || self.blocked.contains(&launch.owner) {
                continue;
            }
            let now = Instant::now();
            let host = self.hosts.entry(launch.account.clone()).or_insert(Host {
                launch,
                child: None,
                failures: 0,
                retry: now,
                started: now,
                error: None,
                probe: None,
                binding_ready: false,
                next_probe: now,
            });
            host.probe(settings, root);
            if !host.binding_ready {
                if let Some(child) = host.child.take() {
                    stopped.push(child);
                }
                continue;
            }
            host.tick(settings, root, socket);
        }
        stopped
    }

    pub(crate) fn status(&self, visible: impl Fn(&Launch) -> bool) -> Value {
        Value::Array(
            self.hosts
                .values()
                .filter(|host| visible(&host.launch))
                .map(|host| {
                    let retry = host.retry.saturating_duration_since(Instant::now()).as_millis();
                    json!({"account_id": host.launch.account, "owner_account_id": host.launch.owner,
                "state": if host.child.is_some() { "running" } else if !host.binding_ready { "waiting_for_binding" } else { "backoff" },
                "pid": host.child.as_ref().and_then(Child::id),
                "failures": host.failures, "retry_after_ms": u64::try_from(retry).unwrap_or(60_000),
                "reason_code": host.error})
                })
                .collect(),
        )
    }
}

impl Host {
    fn probe(&mut self, settings: &Settings, root: &Path) {
        if let Some(result) = self.probe.as_mut().and_then(binding::Probe::poll) {
            self.probe = None;
            let (ready, error) = match result {
                Ok(true) => (true, None),
                Err(SdkError::LocalBusRefused { code, .. }) => (
                    false,
                    Some(match code.as_str() {
                        "host_socket_path_refused" => "host_socket_path_refused",
                        "host_workspace_overlap" => "host_workspace_overlap",
                        "host_workspace_invalid" => "host_workspace_invalid",
                        "host_directory_refused" | "ancestor_rejected" => "host_directory_refused",
                        _ => "host_binding_unavailable",
                    }),
                ),
                _ => (false, Some("host_binding_unavailable")),
            };
            self.binding_ready = ready;
            self.error = error;
            self.next_probe = Instant::now() + Duration::from_secs(5);
        }
        if self.probe.is_none() && Instant::now() >= self.next_probe {
            self.probe = Some(binding::Probe::start(
                settings.clone(),
                root.to_path_buf(),
                self.launch.clone(),
            ));
        }
    }

    fn tick(&mut self, settings: &Settings, root: &Path, socket: &Path) {
        if let Some(child) = &mut self.child {
            match child.try_wait() {
                Ok(None) => return,
                Ok(Some(_)) => {
                    if self.started.elapsed() >= Duration::from_secs(60) {
                        self.failures = 0;
                    }
                    self.child = None;
                    self.failed("host_exited");
                }
                Err(_) => {
                    // Dropping the kill-on-drop child also closes its liveness pipe.
                    self.child = None;
                    self.failed("host_wait_failed");
                }
            }
        }
        if Instant::now() < self.retry {
            return;
        }
        match self.spawn(settings, root, socket) {
            Ok(child) => {
                self.child = Some(child);
                self.started = Instant::now();
                self.error = None;
            }
            Err(_) => self.failed("host_spawn_failed"),
        }
    }

    fn failed(&mut self, reason: &'static str) {
        self.failures = self.failures.saturating_add(1);
        let seconds = 1_u64.checked_shl(self.failures.saturating_sub(1)).unwrap_or(60).min(60);
        self.retry = Instant::now() + Duration::from_secs(seconds);
        self.error = Some(reason);
        tracing::warn!(account_id = %self.launch.account, reason_code = reason,
            retry_after_s = seconds, "agent host restart deferred");
    }

    fn spawn(&self, settings: &Settings, root: &Path, socket: &Path) -> Result<Child, SdkError> {
        let bridge = settings.bridge_socket(&self.launch.account);
        let meta = std::fs::symlink_metadata(&bridge)?;
        if !meta.file_type().is_socket()
            || meta.uid() != rustix::process::getuid().as_raw()
            || meta.mode() & 0o777 != 0o600
        {
            return Err(super::refused("host_socket_unavailable", "bridge socket"));
        }
        let directory = files::directory(root, &self.launch.account)?;
        let config = settings.config(&self.launch, socket, &directory.join("bridge-state.json"))?;
        let path = files::write_config(&directory, &config)?;
        let mut command = Command::new(&settings.binary);
        command
            .arg("--config")
            .arg(path)
            .arg("--supervised")
            .kill_on_drop(true)
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit());
        for name in ["PATH", "HOME", "USER", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        Ok(command.spawn()?)
    }
}

/// Close the parent-liveness pipe first, then kill/reap under one bound for the whole batch.
pub(crate) async fn stop(children: Vec<Child>) -> Result<(), SdkError> {
    let mut waits = tokio::task::JoinSet::new();
    for mut child in children {
        drop(child.stdin.take());
        waits.spawn(async move {
            if !matches!(
                tokio::time::timeout(Duration::from_millis(500), child.wait()).await,
                Ok(Ok(_))
            ) {
                child.start_kill()?;
                tokio::time::timeout(Duration::from_millis(500), child.wait())
                    .await
                    .map_err(|_| std::io::Error::other("agent host did not stop"))??;
            }
            Ok::<(), std::io::Error>(())
        });
    }
    while let Some(result) = waits.join_next().await {
        result.map_err(|_| SdkError::LocalBus("agent host stop interrupted".into()))??;
    }
    Ok(())
}
