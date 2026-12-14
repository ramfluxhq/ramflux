// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One-account, bounded-page receive host. No supervisor, actors or background workers.

use crate::custody::PrimaryVault;
use crate::{GatewayCustodyConfig, GatewaySessionConfig, GatewaySessionEngine, LocalBusConfig};
use crate::{GatewayTcpTlsEndpointConfig, RamfluxClient, SdkError};
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

const PAGE_LIMIT: usize = 32;
const WAKE_RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(250);

mod receive;

#[derive(Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum Outcome {
    Fetched { items: Vec<FetchedItem> },
    Busy,
    Locked,
    Deadline,
}

/// Identifies fetched entries; ordinary receive policy determines projection or durable hold.
#[derive(Serialize)]
pub(crate) struct FetchedItem {
    envelope_id: String,
    inbox_seq: String,
}

pub(crate) fn run(
    config: &LocalBusConfig,
    account_id: &str,
    vault: Arc<dyn PrimaryVault + Send + Sync>,
    deadline: std::time::Instant,
    lease_wait: Duration,
) -> Result<Outcome, SdkError> {
    if std::time::Instant::now() >= deadline {
        return Ok(Outcome::Deadline);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .thread_name("ramflux-wake-io")
        .max_blocking_threads(2)
        .build()?;
    let acquired = runtime.block_on(async {
        tokio::time::timeout_at(Instant::from_std(deadline), async {
            super::session_lease::acquire(
                &config.data_root,
                super::session_lease::SessionLeaseConfig {
                    priority: crate::SessionLeasePriority::Notification,
                    wait: lease_wait,
                },
            )
            .await
        })
        .await
    });
    let lease = match acquired {
        Err(_) => {
            shutdown_wake_runtime(runtime);
            return Ok(Outcome::Deadline);
        }
        Ok(Err(error)) => {
            shutdown_wake_runtime(runtime);
            return classify(error);
        }
        Ok(Ok(lease)) => lease,
    };
    let result = runtime.block_on(async {
        match tokio::time::timeout_at(
            Instant::from_std(deadline),
            Box::pin(fetch(config, account_id, vault)),
        )
        .await
        {
            Err(_) => Ok(Outcome::Deadline),
            Ok(Err(error)) => classify(error),
            Ok(Ok(items)) => Ok(Outcome::Fetched { items }),
        }
    });
    // Bound blocking-pool shutdown before releasing ownership, including on timeout,
    // so hung DNS/TLS/custody callbacks cannot stall the extension past its deadline.
    shutdown_wake_runtime(runtime);
    drop(lease);
    result
}

fn shutdown_wake_runtime(runtime: tokio::runtime::Runtime) {
    runtime.shutdown_timeout(WAKE_RUNTIME_SHUTDOWN_TIMEOUT);
}

fn classify(error: SdkError) -> Result<Outcome, SdkError> {
    match &error {
        SdkError::DataRootInUse => Ok(Outcome::Busy),
        SdkError::Storage(cause) if cause.is_writer_busy() => Ok(Outcome::Busy),
        SdkError::CustodyVault(crate::custody::CustodyVaultReason::Locked) => Ok(Outcome::Locked),
        SdkError::LocalBusRefused { code, .. } if code == "SessionLeaseBusy" => Ok(Outcome::Busy),
        SdkError::LocalBusRefused { code, .. }
            if matches!(code.as_str(), "AccountCodeRequired" | "DeviceUnlockUnavailable") =>
        {
            Ok(Outcome::Locked)
        }
        _ => Err(error),
    }
}

async fn fetch(
    config: &LocalBusConfig,
    account_id: &str,
    vault: Arc<dyn PrimaryVault + Send + Sync>,
) -> Result<Vec<FetchedItem>, SdkError> {
    vault.preflight()?;
    let mut client = RamfluxClient::new();
    // The notification extension runs under a tight memory limit: keep rusqlite's default
    // statement cache instead of the long-lived writer's.
    client.account_statement_cache = ramflux_storage::StatementCache::Compact;
    client.open_account_index(&config.data_root)?;
    client.bind_device_unlock(
        &config.data_root,
        vault.as_ref(),
        account_id,
        crate::client::device_unlock::DeviceSecret::Load,
    )?;
    client.unlock_account_with_device(account_id)?;
    if !crate::custody::pairing::recipient::ordinary_session_admitted(&client, account_id)? {
        return Err(SdkError::PairingCode("PublicationPending"));
    }
    let gateway = connection_config(config, &client, vault).await?;
    if super::host_branch::marked_on(&gateway) {
        return Err(SdkError::PairingCode("PublicationPending"));
    }
    let engine = GatewaySessionEngine::connect(gateway).await?;
    let anchor = client
        .born_v3_account
        .as_ref()
        .ok_or(SdkError::CustodySetupInvalid)?
        .record()
        .body
        .account_anchor
        .clone();
    let mut account =
        super::state::LocalBusAccountState::disconnected(client, engine.config.clone(), anchor);
    account.engine = Some(engine);
    // Data unlock clears branch credentials. Receive needs the same current-head
    // refresh and certified branch/prekey installation as the ordinary account writer.
    account.prepare_native_branch().await?;
    let page = receive::run(&mut account).await;
    // TCP/TLS only: dropping a cancelled future closes its sole session socket directly.
    if let Some(engine) = account.engine.take() {
        engine.shutdown_transport().await;
    }
    let page = page?;
    Ok(page
        .into_iter()
        .map(|entry| FetchedItem {
            envelope_id: entry.envelope.envelope_id,
            inbox_seq: entry.inbox_seq.to_string(),
        })
        .collect())
}

async fn connection_config(
    config: &LocalBusConfig,
    client: &RamfluxClient,
    vault: Arc<dyn PrimaryVault + Send + Sync>,
) -> Result<GatewaySessionConfig, SdkError> {
    let db = client.account_db()?;
    let native = client.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?;
    let nodes = crate::node::NodeStore::load(&config.data_root, &config.builtin_nodes)?;
    let saved = db.load_actor_state::<String>("account/node-id")?;
    let profile = nodes.selected(saved.as_deref(), false)?.ok_or(SdkError::NoNodeSelected)?;
    let device = native.local_device_id()?.to_owned();
    let target = client.owned_device_identity()?.storage_key().to_owned();
    let gateway = GatewaySessionConfig::tcp_tls(GatewayTcpTlsEndpointConfig {
        bind_addr: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        gateway_addr: crate::node::resolve_node_addr(&profile.gateway.tcp_addr).await?,
        server_name: profile.gateway.server_name.clone(),
        ca_cert: profile.write_ca(&config.data_root)?,
        principal_id: native.record().body.principal_id.clone(),
        device_id: device,
        target_delivery_id: target.clone(),
        prekey_http_url: Some(profile.key_package_http_url.clone()),
    })
    .with_host_network(config)
    .with_native_custody(GatewayCustodyConfig {
        account_root: config.data_root.clone(),
        account_id: db.local_account_id.clone(),
        node_id: profile.node_id,
        node_public_key: profile.node_public_key,
        vault,
    })
    .with_account_identity(client)?;
    // Use the same activation-based cursor as the ordinary authoritative receive path.
    let mut gateway = gateway;
    gateway.last_seen_inbox_seq = super::push_receiver::apply_w1::read_cursor(db, &target)?;
    crate::gateway::apply_session_push_advertise(&mut gateway, db.receive_activation()?);
    Ok(gateway)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_wake_runtime_does_not_wait_indefinitely_for_hung_blocking_tasks() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .thread_name("ramflux-wake-io-test")
            .max_blocking_threads(2)
            .build()
            .expect("test: build wake runtime");
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        runtime.spawn_blocking(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
        });
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("test: blocking task started");
        let started = std::time::Instant::now();
        shutdown_wake_runtime(runtime);
        let elapsed = started.elapsed();
        let _ = release_tx.send(());
        assert!(
            elapsed < Duration::from_secs(5),
            "shutdown_wake_runtime stalled for {elapsed:?} waiting on hung blocking work"
        );
    }
}
