// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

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
    workspace: PathBuf,
    probes: std::sync::Arc<tokio::sync::Semaphore>,
    pub(crate) bridge_sockets: BTreeMap<String, PathBuf>,
}

const AGENT_HOST_BINARY_NAME: &str = "ramflux-agent-host";

fn is_trusted_executable_file(path: &Path) -> bool {
    let uid = rustix::process::getuid().as_raw();
    let trusted_owner = |meta: &std::fs::Metadata| meta.uid() == uid || meta.uid() == 0;
    let Ok(link_meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !trusted_owner(&link_meta) {
        return false;
    }
    std::fs::metadata(path).is_ok_and(|meta| {
        meta.is_file()
            && trusted_owner(&meta)
            && (meta.mode() & 0o111) != 0
            && (meta.mode() & 0o002) == 0
    })
}

fn sibling_candidate(exe: &Path) -> Option<PathBuf> {
    let dir = exe.parent().filter(|dir| !dir.as_os_str().is_empty())?;
    let sibling = dir.join(AGENT_HOST_BINARY_NAME);
    is_trusted_executable_file(&sibling).then(|| std::path::absolute(&sibling).unwrap_or(sibling))
}

fn resolve_agent_host_from(current_exe: Option<&Path>) -> PathBuf {
    if let Some(exe) = current_exe {
        if let Some(sibling) = sibling_candidate(exe) {
            return sibling;
        }
        if let Ok(canonical) = std::fs::canonicalize(exe)
            && let Some(sibling) = sibling_candidate(&canonical)
        {
            return sibling;
        }
    }
    PathBuf::from(AGENT_HOST_BINARY_NAME)
}

pub(crate) fn resolve_agent_host_binary() -> PathBuf {
    resolve_agent_host_from(std::env::current_exe().ok().as_deref())
}

impl Settings {
    pub(crate) fn bridge(
        workspace: &Path,
        client: std::sync::Arc<ramflux_prx_client::PrxClient>,
    ) -> Result<Self, SdkError> {
        Ok(Self {
            binary: resolve_agent_host_binary(),
            client,
            probes: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            workspace: Self::checked_workspace(workspace)?,
            bridge_sockets: BTreeMap::new(),
        })
    }

    fn checked_workspace(workspace: &Path) -> Result<PathBuf, SdkError> {
        let workspace = std::fs::canonicalize(workspace).map_err(|_| {
            super::refused("host_workspace_invalid", "PRX workspace is unavailable")
        })?;
        if !workspace.is_dir() {
            return Err(super::refused(
                "host_workspace_invalid",
                "PRX workspace must be a directory",
            ));
        }
        Ok(workspace)
    }

    pub(crate) fn attach(
        &mut self,
        workspace: &Path,
        client: std::sync::Arc<ramflux_prx_client::PrxClient>,
    ) -> Result<(), SdkError> {
        self.workspace = Self::checked_workspace(workspace)?;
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
            self.workspace.join("ramflux/run").join(format!("{name}.sock"))
        })
    }

    fn config(&self, launch: &Launch, socket: &Path, state_file: &Path) -> Result<Value, SdkError> {
        let bridge = self.bridge_socket(&launch.account);
        let workspace = &self.workspace;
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
        let resolved_binary = if settings.binary == Path::new(AGENT_HOST_BINARY_NAME) {
            resolve_agent_host_binary()
        } else {
            settings.binary.clone()
        };
        let mut command = Command::new(&resolved_binary);
        command
            .arg("--config")
            .arg(path)
            .arg("--supervised")
            .kill_on_drop(true)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit());
        apply_supervised_agent_host_env(&mut command, |name| std::env::var_os(name));
        Ok(command.spawn()?)
    }
}

/// Sanitized environment allowlist forwarded across `.env_clear()` when `rfd` spawns a supervised
/// `ramflux-agent-host`, keeping `rfa-voice-host` data/socket discovery (`RFA_DATA_DIR`,
/// `XDG_DATA_HOME`, `XDG_CONFIG_HOME`) aligned with `aura_host`.
pub(crate) const SUPERVISED_AGENT_HOST_PASSTHROUGH_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "XDG_RUNTIME_DIR",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "DBUS_SESSION_BUS_ADDRESS",
    "RFA_DATA_DIR",
];

fn apply_supervised_agent_host_env(
    command: &mut Command,
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) {
    command.env_clear();
    for name in SUPERVISED_AGENT_HOST_PASSTHROUGH_ENV {
        if let Some(value) = lookup(name) {
            command.env(name, value);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn resolves_executable_agent_host_adjacent_to_current_exe_or_symlink_target() -> TestResult {
        let dir = tempfile::tempdir()?;
        let bin_dir = dir.path().join("bin");
        let link_dir = dir.path().join("links");
        std::fs::create_dir_all(&bin_dir)?;
        std::fs::create_dir_all(&link_dir)?;

        let rf_exe = bin_dir.join("rf");
        std::fs::write(&rf_exe, b"#!/bin/sh\nexit 0\n")?;
        std::fs::set_permissions(&rf_exe, std::fs::Permissions::from_mode(0o755))?;

        // Negative control 1: missing sibling falls back to PATH lookup name.
        assert_eq!(
            resolve_agent_host_from(Some(&rf_exe)),
            PathBuf::from(AGENT_HOST_BINARY_NAME),
            "missing sibling binary must fall back to PATH"
        );

        // Negative control 2: directory with the binary name must not be selected.
        let sibling = bin_dir.join(AGENT_HOST_BINARY_NAME);
        std::fs::create_dir(&sibling)?;
        assert_eq!(
            resolve_agent_host_from(Some(&rf_exe)),
            PathBuf::from(AGENT_HOST_BINARY_NAME),
            "directory named ramflux-agent-host must be ignored"
        );
        std::fs::remove_dir(&sibling)?;

        // Negative control 3: non-executable regular file must not be selected.
        std::fs::write(&sibling, b"not executable")?;
        std::fs::set_permissions(&sibling, std::fs::Permissions::from_mode(0o644))?;
        assert_eq!(
            resolve_agent_host_from(Some(&rf_exe)),
            PathBuf::from(AGENT_HOST_BINARY_NAME),
            "non-executable sibling file must fall back to PATH"
        );

        // Negative control 4: bare executable name without parent directory must never probe CWD.
        assert_eq!(
            resolve_agent_host_from(Some(Path::new("rf"))),
            PathBuf::from(AGENT_HOST_BINARY_NAME),
            "bare executable name without parent directory must fall back to PATH"
        );

        // Negative control 5: world-writable executable must be rejected.
        std::fs::set_permissions(&sibling, std::fs::Permissions::from_mode(0o777))?;
        assert_eq!(
            resolve_agent_host_from(Some(&rf_exe)),
            PathBuf::from(AGENT_HOST_BINARY_NAME),
            "world-writable sibling file must fall back to PATH"
        );

        // Positive control 1: trusted executable sibling regular file next to exe is selected.
        std::fs::set_permissions(&sibling, std::fs::Permissions::from_mode(0o755))?;
        assert_eq!(
            resolve_agent_host_from(Some(&rf_exe)),
            std::path::absolute(&sibling)?,
            "executable sibling binary next to current_exe must win over PATH"
        );

        // Positive control 2: symlinked executable resolves sibling next to canonical target.
        let symlink_rf = link_dir.join("rf");
        std::os::unix::fs::symlink(&rf_exe, &symlink_rf)?;
        assert_eq!(
            resolve_agent_host_from(Some(&symlink_rf)),
            std::fs::canonicalize(&sibling)?,
            "symlinked current_exe must resolve executable sibling next to canonical target"
        );
        Ok(())
    }

    #[tokio::test]
    async fn supervised_agent_host_env_passthrough_forwards_aura_dirs_and_strips_unapproved_vars()
    -> TestResult {
        use std::ffi::OsString;
        use tokio::io::AsyncReadExt as _;

        let dir = tempfile::tempdir()?;
        let rfa_dir = dir.path().join("custom-aura");
        let xdg_data = dir.path().join("custom-xdg-data");
        let xdg_cfg = dir.path().join("custom-xdg-cfg");

        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(
                "printf 'RFA=%s\\nXDG_DATA=%s\\nXDG_CFG=%s\\nSECRET=%s\\n' \
                 \"$RFA_DATA_DIR\" \"$XDG_DATA_HOME\" \"$XDG_CONFIG_HOME\" \
                 \"$RAMFLUX_TEST_UNAPPROVED_SECRET\"",
            )
            .kill_on_drop(true)
            .env("RAMFLUX_TEST_UNAPPROVED_SECRET", "pre-set-secret")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());

        apply_supervised_agent_host_env(&mut command, |name| match name {
            "PATH" => std::env::var_os("PATH"),
            "RFA_DATA_DIR" => Some(rfa_dir.as_os_str().to_owned()),
            "XDG_DATA_HOME" => Some(xdg_data.as_os_str().to_owned()),
            "XDG_CONFIG_HOME" => Some(xdg_cfg.as_os_str().to_owned()),
            "RAMFLUX_TEST_UNAPPROVED_SECRET" => Some(OsString::from("lookup-secret")),
            _ => None,
        });

        let rendered = crate::client::native_test_support::watchdog::within(async {
            let mut child = command.spawn()?;
            let stdout = child.stdout.take().ok_or("test: missing child stdout")?;
            let mut buf = Vec::new();
            stdout.take(4096).read_to_end(&mut buf).await?;
            let status = child.wait().await?;
            assert!(status.success(), "env probe child must exit cleanly");
            Ok::<String, Box<dyn std::error::Error>>(String::from_utf8(buf)?)
        })
        .await??;
        assert!(
            rendered.contains(&format!("RFA={}\n", rfa_dir.display())),
            "RFA_DATA_DIR must be forwarded to supervised agent-host: {rendered}"
        );
        assert!(
            rendered.contains(&format!("XDG_DATA={}\n", xdg_data.display())),
            "XDG_DATA_HOME must be forwarded to supervised agent-host: {rendered}"
        );
        assert!(
            rendered.contains(&format!("XDG_CFG={}\n", xdg_cfg.display())),
            "XDG_CONFIG_HOME must be forwarded to supervised agent-host: {rendered}"
        );
        // Negative control: unapproved env vars set before `.env_clear()` or present in parent
        // environment must never leak into the supervised child process.
        assert!(
            rendered.contains("SECRET=\n"),
            "unapproved secret environment variable must be stripped across env_clear: {rendered}"
        );
        Ok(())
    }
}
