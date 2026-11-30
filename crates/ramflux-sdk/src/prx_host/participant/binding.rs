// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded, cancellable named-agent provisioning. A later operator unbind is never undone.

use super::{Launch, Settings, files};
use crate::SdkError;
use ramflux_prx_client::{AgentName, AgentStatus};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;
use tokio::sync::oneshot;

pub(super) struct Probe {
    task: tokio::task::JoinHandle<()>,
    result: oneshot::Receiver<Result<bool, SdkError>>,
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Probe {
    pub(super) fn start(settings: Settings, root: std::path::PathBuf, launch: Launch) -> Self {
        let (sender, result) = oneshot::channel();
        let task = tokio::spawn(async move {
            let work = async {
                let _permit = settings.probes.acquire().await.map_err(|_| {
                    super::super::refused("host_binding_unavailable", "binding capacity")
                })?;
                provision(&settings, &root, &launch).await
            };
            let outcome =
                tokio::time::timeout(Duration::from_secs(15), work).await.unwrap_or_else(|_| {
                    Err(super::super::refused("host_binding_timeout", "bridge binding"))
                });
            let _ = sender.send(outcome);
        });
        Self { task, result }
    }

    pub(super) fn poll(&mut self) -> Option<Result<bool, SdkError>> {
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) => {
                Some(Err(super::super::refused("host_binding_unavailable", "bridge binding")))
            }
        }
    }
}

async fn provision(settings: &Settings, root: &Path, launch: &Launch) -> Result<bool, SdkError> {
    let socket = settings.bridge_socket(&launch.account);
    if std::os::unix::net::SocketAddr::from_pathname(&socket).is_err() {
        let limit = if cfg!(target_os = "macos") { 104 } else { 108 };
        tracing::warn!(account_id = %launch.account, path_bytes = socket.as_os_str().as_bytes().len(),
            max_socket_bytes_including_nul = limit, reason_code = "host_socket_path_refused",
            "invalid bridge socket path; shorten the PRX workspace path");
        return Err(super::super::refused(
            "host_socket_path_refused",
            "shorten the PRX workspace socket path",
        ));
    }
    let directory = files::directory(root, &launch.account)?;
    let name = AgentName::parse(&launch.name).map_err(|_| SdkError::PrxCall("prx_rejected"))?;
    let caps = settings.client.capabilities().await.map_err(|e| crate::prx_owner::rejected(&e))?;
    let current = settings
        .client
        .agent_binding(&caps, &name)
        .await
        .map_err(|e| crate::prx_owner::rejected(&e))?;
    if current.agent.status != AgentStatus::Active || !current.agent.config.enabled {
        return Ok(false);
    }
    // Incarnation qualifies the marker: purge/recreate is a new provisioning, not an old unbind.
    let marker = format!("{}\n{}\n", launch.account, current.agent.incarnation);
    let initialized = marker_matches(&directory.join("binding"), marker.as_bytes())?;
    if current.account_id.as_deref() != Some(launch.account.as_str()) {
        if initialized {
            return Ok(false);
        }
        // A new local account for the same custody-derived agent name replaces its old binding.
        // PRX retains the old account's data; erasure is an explicit lifecycle operation.
        let bound = settings
            .client
            .bind_agent_account(&caps, &current, Some(&launch.account))
            .await
            .map_err(|e| crate::prx_owner::rejected(&e))?;
        if bound.agent.status != AgentStatus::Active || !bound.agent.config.enabled {
            return Ok(false);
        }
    }
    super::super::validate_bridge_object_workspace(
        &directory.join("bridge-state.json"),
        &launch.account,
        settings.workspace()?,
    )?;
    if !initialized {
        files::write_private(&directory, "binding", marker.as_bytes())?;
    }
    Ok(true)
}

fn marker_matches(path: &Path, expected: &[u8]) -> Result<bool, SdkError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != rustix::process::getuid().as_raw()
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > 512
    {
        return Err(super::super::refused("host_binding_refused", "binding marker"));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.take(513).read_to_end(&mut bytes)?;
    Ok(bytes == expected)
}
