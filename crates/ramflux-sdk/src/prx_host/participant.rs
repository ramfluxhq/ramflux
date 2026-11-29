// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Daemon-owned participant configuration and child lifetime. Credentials stay in rfd.

use crate::SdkError;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};

mod files;

pub(crate) const MAX_HOSTS: usize = 64;

/// Trusted daemon configuration; never accepted from a bus request.
#[derive(Clone)]
pub(crate) struct Settings {
    pub(crate) base_url: String,
    pub(crate) token_file: PathBuf,
    pub(crate) binary: PathBuf,
    pub(crate) bridge_sockets: BTreeMap<String, PathBuf>,
}

impl Settings {
    pub(crate) fn http(base_url: &str, token_file: &Path) -> Self {
        Self {
            base_url: base_url.to_owned(),
            token_file: token_file.to_path_buf(),
            binary: PathBuf::from("ramflux-agent-host"),
            bridge_sockets: BTreeMap::new(),
        }
    }

    fn config(&self, launch: &Launch, socket: &Path, state_file: &Path) -> Value {
        let bridge = self.bridge_sockets.get(&launch.account);
        let engine = match bridge {
            Some(socket) => json!({"bridge": {"socket": socket, "authorization": "full"}}),
            None => json!({"prx": {
                "base_url": self.base_url, "token_file": self.token_file,
                "session_scope": "per_conversation", "request_timeout_s": 30,
                "turn_timeout_s": 240, "approval_timeout_s": 600,
                "max_in_flight_per_conversation": 1, "agent_name": launch.name,
            }}),
        };
        let mut config = json!({"socket": socket, "state_file": state_file, "account_id": launch.account,
            "engine": engine, "poll_interval_ms": 250});
        if bridge.is_none()
            && let Some(body) = config.as_object_mut()
        {
            body.insert("max_pending_turns".into(), json!(16));
        }
        config
    }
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
    ) {
        if self.stopped {
            return;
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
            });
            host.tick(settings, root, socket);
        }
    }

    pub(crate) fn status(&self, visible: impl Fn(&Launch) -> bool) -> Value {
        Value::Array(
            self.hosts
                .values()
                .filter(|host| visible(&host.launch))
                .map(|host| {
                    let retry = host.retry.saturating_duration_since(Instant::now()).as_millis();
                    json!({"account_id": host.launch.account, "owner_account_id": host.launch.owner,
                "state": if host.child.is_some() { "running" } else { "backoff" },
                "pid": host.child.as_ref().and_then(Child::id),
                "failures": host.failures, "retry_after_ms": u64::try_from(retry).unwrap_or(60_000),
                "reason_code": host.error})
                })
                .collect(),
        )
    }
}

impl Host {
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
        let directory = files::directory(root, &self.launch.account)?;
        let config = settings.config(&self.launch, socket, &directory.join("state.json"));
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
