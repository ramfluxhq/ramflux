// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Federation side of central push (`rfc-push-1`). Starts only when `[push_central]` is configured,
//! and then `[node_report]` must be configured too: the centre id, edge address and CA come from it.
//! Federation holds the identity seed, signs the requests and writes the push state file.

mod frame;
#[cfg(unix)]
mod handoff;
#[cfg(not(unix))]
mod handoff {
    use std::path::PathBuf;
    use std::sync::Arc;

    use super::session::PushShared;

    /// The handoff carrier is a Unix socket. Windows has no such socket.
    /// # Errors
    /// Always returns a configuration error.
    pub(crate) fn serve(
        _socket: PathBuf,
        _shared: Arc<PushShared>,
    ) -> std::future::Ready<Result<(), String>> {
        std::future::ready(Err("push handoff socket is unsupported on this platform".into()))
    }
}
mod session;
mod state;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ramflux_node_core::{load_node_push_config, load_node_report_config};

use crate::FederationDiscoverySurface;
use crate::node_report::client_config;
use session::PushShared;

/// Idle keep-alive so the edge connection stays warm (A9.1).
const KEEP_ALIVE: Duration = Duration::from_secs(10);

static PUSH_CONFIGURED: AtomicBool = AtomicBool::new(false);
static PUSH_HANDLE: OnceLock<(tokio::runtime::Handle, Arc<PushShared>)> = OnceLock::new();

pub(crate) fn is_configured() -> bool {
    PUSH_CONFIGURED.load(Ordering::Acquire)
}

pub(crate) fn purge_routes_blocking(
    batch_id_prefix: &str,
    routes: &[ramflux_protocol::custody::PurgeRouteItem],
) -> Result<bool, String> {
    if !is_configured() {
        return Ok(false);
    }
    if routes.is_empty() {
        return Ok(true);
    }
    let start = Instant::now();
    let (handle, shared) = loop {
        if let Some(pair) = PUSH_HANDLE.get() {
            break pair.clone();
        }
        if start.elapsed() >= Duration::from_secs(2) {
            return Err("push session handle not yet initialized".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let prefix = batch_id_prefix.to_owned();
    let owned_routes = routes.to_vec();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    handle.spawn(async move {
        let _ = tx.send(session::send_purge_routes(&shared, &prefix, &owned_routes).await);
    });
    match rx.recv_timeout(Duration::from_secs(12)) {
        Ok(Ok(())) => Ok(true),
        Ok(Err(err)) => Err(err),
        Err(_) => Err("push purge_routes timed out".into()),
    }
}

/// Starts the push session and the handoff socket when `[push_central]` is present.
/// # Errors
/// Returns a configuration error when the section is invalid or `[node_report]` is missing.
pub(crate) fn start(discovery: &FederationDiscoverySurface, seed: [u8; 32]) -> Result<(), String> {
    let Some(push) =
        load_node_push_config(std::env::args().skip(1)).map_err(|error| error.to_string())?
    else {
        return Ok(());
    };
    let report = load_node_report_config(std::env::args().skip(1))
        .map_err(|error| error.to_string())?
        .ok_or("[push_central] requires [node_report] (centre id, edge address and CA)")?;
    PUSH_CONFIGURED.store(true, Ordering::Release);
    let centre: SocketAddr = report
        .centre
        .addr
        .parse()
        .map_err(|_| "node_report.centre.addr must be an IP socket address".to_owned())?;
    let mut client = client_config(&report.centre.ca_cert, frame::ALPN)?;
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(KEEP_ALIVE));
    client.transport_config(Arc::new(transport));
    let centre_id = report.centre.id.clone();
    let server_name = report.centre.server_name.clone();
    let node_key = discovery.node_public_key.clone();
    let key_gen = report.key_gen;
    ramflux_node_core::spawn_service_worker("ramflux-node-push", move |shutdown| {
        let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime,
            Err(error) => {
                tracing::error!(%error, "push runtime not started");
                return;
            }
        };
        runtime.block_on(async move {
            let unspecified = if centre.is_ipv6() {
                IpAddr::from(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::from(Ipv4Addr::UNSPECIFIED)
            };
            let Ok(mut endpoint) = quinn::Endpoint::client(SocketAddr::new(unspecified, 0)) else {
                tracing::error!("push endpoint bind failed");
                return;
            };
            endpoint.set_default_client_config(client);
            let shared = match PushShared::new(
                seed,
                centre_id,
                node_key,
                key_gen,
                push.state_file.clone(),
                (endpoint, centre, server_name),
            ) {
                Ok(shared) => Arc::new(shared),
                Err(error) => {
                    tracing::error!(%error, "push session not started");
                    return;
                }
            };
            let _ = PUSH_HANDLE.set((tokio::runtime::Handle::current(), Arc::clone(&shared)));
            let handoff_shared = Arc::clone(&shared);
            let handoff_socket = push.handoff_socket.clone();
            let handoff = tokio::spawn(async move {
                if let Err(error) = handoff::serve(handoff_socket, handoff_shared).await {
                    tracing::error!(%error, "push handoff socket not served");
                }
            });
            let sync_shared = Arc::clone(&shared);
            let sync = tokio::spawn(async move {
                loop {
                    let wait = session::sync_once(&sync_shared).await;
                    session::pause(&sync_shared, wait).await;
                }
            });
            shutdown.cancelled().await;
            handoff.abort();
            sync.abort();
        });
    })
    .map_err(|error| error.to_string())
}
