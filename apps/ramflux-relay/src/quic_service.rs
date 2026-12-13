// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Client QUIC listener, dispatch context, and request metrics. The TCP-TLS listener in
//! `tcp_service` shares the context, the dispatch bound and the runtime.

use crate::client_quic::relay_client_quic_route;
use crate::config::{
    now_unix_seconds, relay_client_quic_addr, relay_client_quic_dispatch_max,
    validate_relay_client_quic_tls,
};
#[cfg(feature = "itest-quic-fault")]
use crate::itest_quic_fault;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Deadline for reading one client QUIC request frame or writing its response frame.
/// Matches `RELAY_TCP_FRAME_TIMEOUT` in `tcp_service.rs`.
const RELAY_QUIC_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// Ingress metrics for the client-facing object relay QUIC surface, shared (via `Arc`) across all
/// connections handled by one listener.
#[derive(Clone, Default)]
pub(crate) struct RelayClientQuicMetrics {
    pub(crate) ingress_total: Arc<AtomicU64>,
    pub(crate) object_rejected_total: Arc<AtomicU64>,
}

impl RelayClientQuicMetrics {
    fn record_ingress(&self) -> u64 {
        self.ingress_total.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn record_object_rejected(&self) -> u64 {
        self.object_rejected_total.fetch_add(1, Ordering::Relaxed) + 1
    }

    #[cfg(test)]
    fn ingress_total(&self) -> u64 {
        self.ingress_total.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn object_rejected_total(&self) -> u64 {
        self.object_rejected_total.load(Ordering::Relaxed)
    }
}

/// Per-listener request context for the client-facing object relay QUIC surface. Carries the ingress
/// metrics, the pinned trust snapshot cache consulted by the v3 ingress gate, and the store/state the
/// verified Get/Ack data plane reads and mutates.
#[derive(Clone)]
pub(crate) struct RelayClientQuicContext {
    pub(crate) metrics: RelayClientQuicMetrics,
    /// Pinned federation trust snapshot loaded at startup and shared across all connections. The v3
    /// gate reads the authoritative snapshot from here (never from a request body). Held behind a
    /// mutex so a future refresh can atomically replace it while requests read it.
    pub(crate) trust_snapshot_cache: Arc<Mutex<ramflux_node_core::RelayTrustSnapshotCache>>,
    pub(crate) node_id: Arc<str>,
    pub(crate) store: Arc<ramflux_node_core::RelayRedbStore>,
    pub(crate) state: Arc<Mutex<ramflux_node_core::RelayCacheState>>,
    #[allow(dead_code)]
    pub(crate) config: Arc<ramflux_node_core::NodeServiceConfig>,
    /// Bounds the dispatches running on the blocking pool across all connections. A request waits
    /// for a permit asynchronously and its connection accepts no further stream meanwhile, so
    /// back-pressure reaches the clients instead of growing the blocking pool.
    pub(crate) dispatch_permits: Arc<tokio::sync::Semaphore>,
}

/// Runs one dispatch (trust snapshot read, v3 verification and the synchronous store commit) on the
/// blocking pool, bounded by `context.dispatch_permits`. The trust cache lock is held only to clone
/// the snapshot, so concurrent requests verify and commit in parallel and the store's commit writer
/// can batch them. The in-flight guard travels with the blocking task and is handed back, so it
/// outlives the dispatch even if the connection task is cancelled; a failed task answers `500`.
pub(crate) async fn dispatch_off_runtime(
    context: &RelayClientQuicContext,
    request: Arc<ramflux_transport::GatewayQuicRequest>,
    in_flight: ramflux_node_core::InFlightGuard,
) -> (Option<ramflux_node_core::InFlightGuard>, ramflux_transport::GatewayQuicResponse) {
    let Ok(permit) = Arc::clone(&context.dispatch_permits).acquire_owned().await else {
        return (Some(in_flight), dispatch_failure_response(503, "relay dispatch unavailable"));
    };
    let dispatch_context = context.clone();
    let task = tokio::task::spawn_blocking(move || {
        let trust_cache = dispatch_context
            .trust_snapshot_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let response = relay_client_quic_dispatch(
            &request,
            &dispatch_context.metrics,
            &trust_cache,
            &dispatch_context.store,
            &dispatch_context.state,
            &dispatch_context.node_id,
            now_unix_seconds(),
        );
        drop((dispatch_context, permit));
        (in_flight, response)
    });
    match task.await {
        Ok((in_flight, response)) => (Some(in_flight), response),
        Err(error) => {
            tracing::error!(%error, "relay client QUIC dispatch task failed");
            (None, dispatch_failure_response(500, "relay dispatch task failed"))
        }
    }
}

fn dispatch_failure_response(status: u16, error: &str) -> ramflux_transport::GatewayQuicResponse {
    ramflux_transport::GatewayQuicResponse { status, body: serde_json::json!({ "error": error }) }
}

/// Routes a request while recording ingress/rejection metrics and logging the fail-closed reason for
/// rejected object requests. The v3 gate rejects a malformed/non-v3 request `401` and an
/// unauthenticated/unauthorized one `403` (both counted as object rejections); verified Get/Ack reach
/// the data plane and Put/Tombstone return `501`. Health is `200`; unknown routes are `404`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn relay_client_quic_dispatch(
    request: &ramflux_transport::GatewayQuicRequest,
    metrics: &RelayClientQuicMetrics,
    trust_cache: &ramflux_node_core::RelayTrustSnapshotCache,
    store: &Arc<ramflux_node_core::RelayRedbStore>,
    state: &Arc<Mutex<ramflux_node_core::RelayCacheState>>,
    expected_node_id: &str,
    now: u64,
) -> ramflux_transport::GatewayQuicResponse {
    let ingress_total = metrics.record_ingress();
    let response =
        relay_client_quic_route(request, trust_cache, store, state, expected_node_id, now);
    if response.status == 401 || response.status == 403 {
        let object_rejected_total = metrics.record_object_rejected();
        tracing::info!(
            method = %request.method,
            path = %request.path,
            status = response.status,
            ingress_total,
            object_rejected_total,
            "relay client QUIC object ingress rejected: not an admissible v3 invocation"
        );
    } else {
        tracing::debug!(
            method = %request.method,
            path = %request.path,
            status = response.status,
            ingress_total,
            "relay client QUIC ingress served"
        );
    }
    response
}

/// Spawns the client-facing object relay QUIC listener on a dedicated tokio runtime thread. Fails
/// closed synchronously if the bind address or server-auth TLS credentials are missing/invalid.
pub(crate) fn serve_relay_client_quic(
    config: &ramflux_node_core::NodeServiceConfig,
    store: Arc<ramflux_node_core::RelayRedbStore>,
    state: Arc<Mutex<ramflux_node_core::RelayCacheState>>,
    trust_snapshot_cache: Arc<Mutex<ramflux_node_core::RelayTrustSnapshotCache>>,
) -> anyhow::Result<()> {
    let addr = relay_client_quic_addr()?;
    let server_config = validate_relay_client_quic_tls(config)?;
    // The TCP-TLS carrier shares the QUIC address (as the gateway does) and is bound here, so a
    // taken port or bad credentials fail startup.
    let tcp_listener = crate::tcp_service::bind_relay_client_tcp(addr, config)?;
    let dispatch_max = relay_client_quic_dispatch_max()?;
    let context = RelayClientQuicContext {
        metrics: RelayClientQuicMetrics::default(),
        trust_snapshot_cache,
        node_id: Arc::from(config.node_id.as_str()),
        store,
        state,
        config: Arc::new(config.clone()),
        dispatch_permits: Arc::new(tokio::sync::Semaphore::new(dispatch_max)),
    };
    ramflux_node_core::spawn_service_worker("ramflux-relay-client-quic", move |shutdown| {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        let _threads = ramflux_node_core::track_service_runtime(&mut builder);
        let runtime = match builder.enable_all().build() {
            Ok(runtime) => runtime,
            Err(error) => {
                tracing::error!(%error, "failed to start relay client QUIC runtime");
                return;
            }
        };
        runtime.block_on(async move {
            let quic_context = context.clone();
            let quic = async move {
                if let Err(error) = run_relay_client_quic(addr, server_config, quic_context).await {
                    tracing::error!(%error, "relay client QUIC listener stopped");
                }
            };
            let tcp = async move {
                if let Err(error) =
                    crate::tcp_service::run_relay_client_tcp(tcp_listener, context).await
                {
                    tracing::error!(%error, "relay client TCP-TLS listener stopped");
                }
            };
            tokio::select! {
                () = shutdown.cancelled() => {}
                ((), ()) = async { tokio::join!(quic, tcp) } => {}
            }
        });
        ramflux_node_core::drain_service_runtime(runtime);
    })?;
    Ok(())
}

pub(crate) async fn run_relay_client_quic(
    addr: std::net::SocketAddr,
    server_config: quinn::ServerConfig,
    context: RelayClientQuicContext,
) -> anyhow::Result<()> {
    let endpoint = quinn::Endpoint::server(server_config, addr)?;
    tracing::info!(addr = %endpoint.local_addr()?, "relay client-facing QUIC surface listening");
    let shutdown = ramflux_node_core::service_shutdown_token();
    while let Some(connecting) = tokio::select! {
        () = shutdown.cancelled() => None,
        connecting = endpoint.accept() => connecting,
    } {
        let context = context.clone();
        tokio::spawn(async move {
            match connecting.await {
                Ok(connection) => handle_relay_client_quic_connection(connection, context).await,
                Err(error) => {
                    tracing::warn!(%error, detail = ?error, "relay client QUIC handshake rejected");
                }
            }
        });
    }
    Ok(())
}

pub(crate) async fn handle_relay_client_quic_connection(
    connection: quinn::Connection,
    context: RelayClientQuicContext,
) {
    handle_relay_client_quic_connection_with_timeout(connection, context, RELAY_QUIC_FRAME_TIMEOUT)
        .await;
}

pub(crate) async fn handle_relay_client_quic_connection_with_timeout(
    connection: quinn::Connection,
    context: RelayClientQuicContext,
    frame_timeout: Duration,
) {
    loop {
        match connection.accept_bi().await {
            Ok((mut send, mut recv)) => {
                let request: ramflux_transport::GatewayQuicRequest = match tokio::time::timeout(
                    frame_timeout,
                    ramflux_transport::read_quic_json_frame(&mut recv),
                )
                .await
                {
                    Ok(Ok(request)) => request,
                    Ok(Err(error)) => {
                        tracing::debug!(%error, "relay client QUIC request read failed");
                        continue;
                    }
                    Err(_elapsed) => {
                        tracing::debug!(
                            timeout_ms = frame_timeout.as_millis(),
                            "relay client QUIC request read timed out"
                        );
                        let _ = recv.stop(quinn::VarInt::from_u32(0));
                        let _ = send.reset(quinn::VarInt::from_u32(0));
                        continue;
                    }
                };
                let Some(in_flight) = ramflux_node_core::begin_service_request() else {
                    return;
                };
                let request = Arc::new(request);
                let (_in_flight, response) =
                    dispatch_off_runtime(&context, Arc::clone(&request), in_flight).await;
                // T24-A3 (itest-quic-fault only): after the business commit above and before the
                // response is written, optionally drop/hold the connection to exercise the SDK's
                // ambiguous-commit retry. Absent entirely in the default/release build.
                #[cfg(feature = "itest-quic-fault")]
                match itest_quic_fault::decide_and_capture(
                    &request,
                    response.status,
                    connection.stable_id() as u64,
                ) {
                    Ok(itest_quic_fault::Decision::Write) => {}
                    Ok(itest_quic_fault::Decision::Drop) => {
                        connection.close(
                            quinn::VarInt::from_u32(0),
                            b"itest-quic-fault: drop after commit",
                        );
                        return;
                    }
                    Ok(itest_quic_fault::Decision::Hold) => {
                        if itest_quic_fault::write_hold_marker().is_err() {
                            // Fail closed: cannot record the restart barrier.
                            connection.close(
                                quinn::VarInt::from_u32(0),
                                b"itest-quic-fault: hold marker write failed",
                            );
                            return;
                        }
                        // Park until the relay process is restarted by the test; the held
                        // connection dies with the process (no partial response is ever written).
                        std::future::pending::<()>().await;
                        return;
                    }
                    Err(()) => {
                        // Fail closed: a requested capture record could not be written, so the test
                        // must not proceed on an empty log.
                        connection.close(
                            quinn::VarInt::from_u32(0),
                            b"itest-quic-fault: capture write failed",
                        );
                        return;
                    }
                }
                match tokio::time::timeout(
                    frame_timeout,
                    ramflux_transport::write_quic_json_frame(&mut send, &response),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        tracing::debug!(%error, "relay client QUIC response write failed");
                        continue;
                    }
                    Err(_elapsed) => {
                        tracing::debug!(
                            timeout_ms = frame_timeout.as_millis(),
                            "relay client QUIC response write timed out"
                        );
                        let _ = send.reset(quinn::VarInt::from_u32(0));
                        continue;
                    }
                }
                let _ = send.finish();
            }
            Err(
                quinn::ConnectionError::ApplicationClosed(_)
                | quinn::ConnectionError::LocallyClosed,
            ) => return,
            Err(error) => {
                tracing::debug!(%error, "relay client QUIC connection closed");
                return;
            }
        }
    }
}
#[cfg(test)]
#[path = "tests/quic_service.rs"]
mod tests;

#[cfg(all(test, feature = "itest-quic-fault"))]
#[path = "tests/quic_failure_diagnostics.rs"]
mod failure_diagnostics_tests;
