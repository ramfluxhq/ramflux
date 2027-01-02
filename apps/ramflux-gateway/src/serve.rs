// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::session::handle_gateway_quic_connection;
use crate::{
    GatewayForwardDeliverRequest, GatewayForwardDeliverResponse, GatewayPeerDirectory,
    GatewaySessionHub, NotifyHttpClient, RouterMeshClient, gateway_instance_id_from_env,
    gateway_peer_directory_from_env,
};

const GATEWAY_QUIC_RUNTIME_ENV: &str = "RAMFLUX_GATEWAY_QUIC_RUNTIME";

/// Advertiser-only helper. The SDK consumer verifies and reads the token.
#[cfg_attr(not(test), expect(dead_code, reason = "S10a P06 dormant until P24"))]
fn advertised_client_protocol_versions(base: &[String]) -> Vec<String> {
    ramflux_protocol::advertised_client_protocol_versions(base)
}
const GATEWAY_QUIC_WORKER_THREADS_ENV: &str = "RAMFLUX_GATEWAY_QUIC_WORKER_THREADS";

#[derive(Clone)]
pub(crate) struct GatewayListenerContext {
    pub(crate) custody: Option<crate::custody::Pools>,
    pub(crate) node_id: String,
    pub(crate) gateway_id: String,
    pub(crate) peers: GatewayPeerDirectory,
    pub(crate) router: RouterMeshClient,
    pub(crate) notify: NotifyHttpClient,
    pub(crate) state: Arc<Mutex<ramflux_node_core::GatewayState>>,
    pub(crate) store: Arc<ramflux_node_core::GatewayRedbStore>,
    pub(crate) hub: Arc<GatewaySessionHub>,
    pub(crate) frame_budget: Arc<ramflux_transport::InboundFrameBudget>,
}

#[allow(clippy::too_many_lines, reason = "gateway QUIC and mesh listener setup")]
pub(crate) fn serve_gateway_quic(
    config: &ramflux_node_core::NodeServiceConfig,
    router: RouterMeshClient,
    notify: NotifyHttpClient,
    state: Arc<Mutex<ramflux_node_core::GatewayState>>,
    store: Arc<ramflux_node_core::GatewayRedbStore>,
) -> anyhow::Result<()> {
    let custody = crate::custody::initialize()?;
    crate::send_authority::configure(config, &store)?;
    let addr = gateway_quic_listen_addr(config)?;
    let addr: SocketAddr = addr.parse()?;
    let tls = ramflux_transport::MeshTlsConfig {
        ca_cert: config.mesh.ca_cert.clone().into(),
        service_cert: config.mesh.service_cert.clone().into(),
        service_key: config.mesh.service_key.clone().into(),
    };
    let server_config = ramflux_transport::quic_gateway_server_config(&tls)?;
    let tcp_addr = gateway_tcp_listen_addr(config)?;
    let tcp_addr: SocketAddr = tcp_addr.parse()?;
    let tcp_server_config = ramflux_transport::tcp_gateway_server_config(&tls)?;
    let gateway = config.gateway.as_ref();
    let tcp_admission = crate::connection_admission::ConnectionAdmission::tcp_tls(
        gateway.map_or_default(|gateway| gateway.tcp_tls),
    )?;
    let quic_admission = crate::connection_admission::ConnectionAdmission::quic(
        gateway.map_or_default(|gateway| gateway.quic),
    )?;
    let (budget, per_source) = gateway.map_or(
        (
            ramflux_node_core::DEFAULT_GATEWAY_INBOUND_FRAME_BUDGET_BYTES,
            ramflux_node_core::DEFAULT_GATEWAY_INBOUND_FRAME_BUDGET_PER_SOURCE_BYTES,
        ),
        |gateway| {
            (gateway.inbound_frame_budget_bytes, gateway.inbound_frame_budget_per_source_bytes)
        },
    );
    let frame_budget = ramflux_transport::InboundFrameBudget::new(
        usize::try_from(budget)?,
        usize::try_from(per_source)?,
        crate::ingress_log::record_frame_budget_refusal,
    )?;
    let gateway_id = gateway_instance_id_from_env();
    crate::state::validate_gateway_mesh_identity(config, &gateway_id)?;
    let peers = gateway_peer_directory_from_env(config, &gateway_id)?;
    let context = GatewayListenerContext {
        custody,
        node_id: config.node_id.clone(),
        gateway_id,
        peers,
        router,
        notify,
        state,
        store,
        hub: Arc::new(GatewaySessionHub::default()),
        frame_budget,
    };
    crate::retention::start(context.clone())?;
    if let Some(forward_listen_addr) = gateway_forward_listen_addr(config, &context.peers) {
        spawn_gateway_forward_mesh_thread(
            forward_listen_addr,
            gateway_mesh_tls_config(config),
            context.clone(),
        )?;
    }
    match ramflux_node_core::environment::var(GATEWAY_QUIC_RUNTIME_ENV).as_deref() {
        Ok("compio") => {
            #[cfg(all(target_os = "linux", feature = "compio-gateway"))]
            {
                // Test-only runtime: refusing would break its existing itest setup.
                tracing::warn!(
                    "compio gateway QUIC runtime does not enforce [gateway.quic] caps, Retry or the inbound frame budget"
                );
                crate::compio_gateway::serve_gateway_compio_quic(
                    addr,
                    tls.clone(),
                    context.clone(),
                )?;
                spawn_gateway_tcp_tls_thread(
                    TcpTlsListener {
                        addr: tcp_addr,
                        server_config: tcp_server_config,
                        admission: tcp_admission,
                    },
                    context,
                )?;
                return Ok(());
            }
            #[cfg(not(all(target_os = "linux", feature = "compio-gateway")))]
            {
                return Err(anyhow::anyhow!(
                    "RAMFLUX_GATEWAY_QUIC_RUNTIME=compio requested but compio-gateway is not compiled"
                ));
            }
        }
        Ok("tokio" | "quinn") | Err(_) => {}
        Ok(other) => return Err(anyhow::anyhow!("unsupported gateway QUIC runtime {other}")),
    }
    spawn_gateway_quic_and_tcp_tls_thread(
        QuicListener { addr, server_config, admission: quic_admission },
        TcpTlsListener {
            addr: tcp_addr,
            server_config: tcp_server_config,
            admission: tcp_admission,
        },
        context,
    )
}

/// The TCP-TLS listener's address, TLS configuration and connection caps.
struct TcpTlsListener {
    addr: SocketAddr,
    server_config: rustls::ServerConfig,
    admission: Arc<crate::connection_admission::ConnectionAdmission>,
}

/// The QUIC endpoint's address, configuration and connection caps.
struct QuicListener {
    addr: SocketAddr,
    server_config: quinn::ServerConfig,
    admission: Arc<crate::connection_admission::ConnectionAdmission>,
}

fn spawn_gateway_quic_and_tcp_tls_thread(
    quic: QuicListener,
    tcp: TcpTlsListener,
    context: GatewayListenerContext,
) -> anyhow::Result<()> {
    ramflux_node_core::spawn_service_worker("ramflux-gateway-quic", move |shutdown| {
        let worker_threads = gateway_quic_worker_threads();
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        let _threads = ramflux_node_core::track_service_runtime(&mut builder);
        let runtime = match builder.worker_threads(worker_threads).enable_all().build() {
            Ok(runtime) => runtime,
            Err(error) => {
                tracing::error!(%error, "gateway QUIC runtime failed");
                return;
            }
        };
        tracing::info!(worker_threads, "gateway QUIC runtime configured");
        runtime.block_on(async move {
            let quic_task = tokio::spawn(run_gateway_quic(quic, context.clone()));
            let tcp_task = tokio::spawn(run_gateway_tcp_tls(tcp, context));
            tokio::select! {
                () = shutdown.cancelled() => {},
                result = quic_task => match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::error!(%error, "gateway QUIC listener stopped"),
                    Err(error) => tracing::error!(%error, "gateway QUIC task failed"),
                },
                result = tcp_task => match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::error!(%error, "gateway TCP-TLS listener stopped"),
                    Err(error) => tracing::error!(%error, "gateway TCP-TLS task failed"),
                },
            }
        });
        ramflux_node_core::drain_service_runtime(runtime);
    })?;
    Ok(())
}

fn gateway_quic_worker_threads() -> usize {
    let default = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    gateway_quic_worker_threads_from_value(
        ramflux_node_core::environment::var(GATEWAY_QUIC_WORKER_THREADS_ENV).ok().as_deref(),
        default,
    )
}

fn gateway_quic_worker_threads_from_value(value: Option<&str>, default: usize) -> usize {
    value
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default.max(1))
        .max(1)
}

#[cfg(all(target_os = "linux", feature = "compio-gateway"))]
fn spawn_gateway_tcp_tls_thread(
    tcp: TcpTlsListener,
    context: GatewayListenerContext,
) -> anyhow::Result<()> {
    ramflux_node_core::spawn_service_worker("ramflux-gateway-tcp-tls", move |shutdown| {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        let _threads = ramflux_node_core::track_service_runtime(&mut builder);
        let runtime = match builder.worker_threads(2).enable_all().build() {
            Ok(runtime) => runtime,
            Err(error) => {
                tracing::error!(%error, "gateway TCP-TLS runtime failed");
                return;
            }
        };
        runtime.block_on(async move {
            tokio::select! {
                () = shutdown.cancelled() => {},
                result = run_gateway_tcp_tls(tcp, context) => {
                    if let Err(error) = result { tracing::error!(%error, "gateway TCP-TLS listener stopped"); }
                }
            }
        });
        ramflux_node_core::drain_service_runtime(runtime);
    })?;
    Ok(())
}

pub(crate) fn gateway_quic_listen_addr(
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<String> {
    if let Ok(addr) = ramflux_node_core::environment::var("RAMFLUX_ITEST_GATEWAY_QUIC_ADDR") {
        return Ok(addr);
    }
    Ok(config
        .gateway
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("gateway.public_listen_addr is required"))?
        .public_listen_addr
        .clone())
}

pub(crate) fn gateway_tcp_listen_addr(
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<String> {
    if let Ok(addr) = ramflux_node_core::environment::var("RAMFLUX_ITEST_GATEWAY_TCP_ADDR") {
        return Ok(addr);
    }
    Ok(config
        .gateway
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("gateway.public_listen_addr is required"))?
        .public_listen_addr
        .clone())
}

async fn run_gateway_quic(
    quic: QuicListener,
    context: GatewayListenerContext,
) -> anyhow::Result<()> {
    context.hub.readiness.start_with_hub(&context.router, &context.hub, &context.gateway_id);
    crate::issued_probe::start(&context.hub, &context.router);
    let endpoint = quinn::Endpoint::server(quic.server_config, quic.addr)?;
    serve_gateway_quic_endpoint(endpoint, quic.admission, context).await
}

pub(crate) async fn serve_gateway_quic_endpoint(
    endpoint: quinn::Endpoint,
    admission: Arc<crate::connection_admission::ConnectionAdmission>,
    context: GatewayListenerContext,
) -> anyhow::Result<()> {
    tracing::info!(addr = %endpoint.local_addr()?, "gateway QUIC session surface listening");
    let mut backoff = ramflux_node_core::ListenerAcceptBackoff::default();
    let (events, mut failures) = tokio::sync::mpsc::channel::<Option<std::io::Error>>(64);
    let auth_timeout = crate::session::GATEWAY_FIRST_FRAME_TIMEOUT;
    let shutdown = ramflux_node_core::service_shutdown_token();
    loop {
        let incoming = tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            incoming=endpoint.accept()=>match incoming {Some(incoming)=>incoming,None=>return Ok(())},
            event=failures.recv()=>{
                finish_gateway_quic_handshake(event.flatten(), &mut backoff).await;
                continue;
            }
        };
        let permit = match admission
            .admit(incoming.remote_address().ip(), incoming.remote_address_validated())
        {
            Ok(permit) => permit,
            // Retry is stateless and a spoofed source never returns its token.
            Err(crate::connection_admission::Refusal::Unvalidated) => {
                crate::ingress_log::record(crate::ingress_log::Event::QuicRetry);
                if let Err(error) = incoming.retry() {
                    error.into_incoming().refuse();
                }
                continue;
            }
            // Refuse, not ignore: one close packet answers a client Initial of at least 1200
            // bytes, so it cannot amplify, and an honest client learns at once.
            Err(refusal) => {
                crate::ingress_log::record(
                    if refusal == crate::connection_admission::Refusal::Total {
                        crate::ingress_log::Event::QuicRefusedTotal
                    } else {
                        crate::ingress_log::Event::QuicRefusedSource
                    },
                );
                incoming.refuse();
                continue;
            }
        };
        let connecting = match incoming.accept() {
            Ok(connecting) => connecting,
            Err(error) => {
                finish_gateway_quic_handshake(
                    Some(std::io::Error::other(error.to_string())),
                    &mut backoff,
                )
                .await;
                continue;
            }
        };
        let events = events.clone();
        let context = context.clone();
        let started = std::time::Instant::now();
        tokio::spawn(async move {
            // Held for the whole task: the handshake and the connection free it on every exit.
            let permit = permit;
            match tokio::time::timeout_at(
                tokio::time::Instant::from_std(started + auth_timeout),
                connecting,
            )
            .await
            {
                Ok(Ok(connection)) => {
                    permit.mark_validated();
                    let _ = events.try_send(None);
                    handle_gateway_quic_connection(connection, context, started).await;
                }
                Ok(Err(error)) => {
                    let _ = events.try_send(Some(std::io::Error::other(error.to_string())));
                }
                Err(error) => {
                    let _ = events
                        .try_send(Some(std::io::Error::new(std::io::ErrorKind::TimedOut, error)));
                }
            }
        });
    }
}

// Handshake completion is connection-local, never a listening-socket failure.
async fn finish_gateway_quic_handshake(
    error: Option<std::io::Error>,
    backoff: &mut ramflux_node_core::ListenerAcceptBackoff,
) {
    if let Some(error) = error {
        let delay = backoff.peer_failure(&error);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    } else {
        backoff.success();
    }
}

async fn run_gateway_tcp_tls(
    tcp: TcpTlsListener,
    context: GatewayListenerContext,
) -> anyhow::Result<()> {
    context.hub.readiness.start_with_hub(&context.router, &context.hub, &context.gateway_id);
    crate::issued_probe::start(&context.hub, &context.router);
    let listener = tokio::net::TcpListener::bind(tcp.addr).await?;
    serve_gateway_tcp_listener(listener, tcp.server_config, tcp.admission, context).await
}

pub(crate) async fn serve_gateway_tcp_listener(
    listener: tokio::net::TcpListener,
    server_config: rustls::ServerConfig,
    admission: Arc<crate::connection_admission::ConnectionAdmission>,
    context: GatewayListenerContext,
) -> anyhow::Result<()> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    tracing::info!(addr = %listener.local_addr()?, "gateway TCP-TLS session surface listening");
    let mut backoff = ramflux_node_core::ListenerAcceptBackoff::default();
    loop {
        let shutdown = ramflux_node_core::service_shutdown_token();
        let accepted = tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => accepted,
        };
        let (stream, remote_addr) = match accepted {
            Ok(accepted) => {
                backoff.success();
                accepted
            }
            Err(error) => {
                let delay = backoff.failure(&error);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                continue;
            }
        };
        // Over a cap the socket is dropped before the TLS handshake; admitted connections stay.
        let permit = match admission.admit(remote_addr.ip(), true) {
            Ok(permit) => permit,
            Err(refusal) => {
                crate::ingress_log::record(
                    if refusal == crate::connection_admission::Refusal::Total {
                        crate::ingress_log::Event::TcpRefusedTotal
                    } else {
                        crate::ingress_log::Event::TcpRefusedSource
                    },
                );
                drop(stream);
                continue;
            }
        };
        let started = std::time::Instant::now();
        // A reply leaves as a length record and a body record; with Nagle the body waits one
        // round trip for the acknowledgement of the length.
        if let Err(error) = stream.set_nodelay(true) {
            tracing::debug!(%error, "gateway TCP-TLS connection refused TCP_NODELAY");
        }
        if let Err(error) = crate::tcp_keepalive::configure(&stream) {
            tracing::debug!(%error, "gateway TCP-TLS connection refused TCP keepalive");
        }
        let acceptor = acceptor.clone();
        let context = context.clone();
        tokio::spawn(async move {
            // Held for the whole task: every return below frees the connection's slots.
            let _permit = permit;
            let tls_stream = match tokio::time::timeout_at(
                tokio::time::Instant::from_std(
                    started + crate::session::GATEWAY_FIRST_FRAME_TIMEOUT,
                ),
                acceptor.accept(stream),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    tracing::debug!(%error, "gateway TCP-TLS handshake rejected");
                    return;
                }
                Err(error) => {
                    tracing::debug!(%error, "gateway TCP-TLS handshake rejected");
                    return;
                }
            };
            let context = crate::GatewayQuicContext {
                custody: context.custody,
                node_id: context.node_id,
                gateway_id: context.gateway_id,
                peers: context.peers,
                router: context.router,
                notify: context.notify,
                state: context.state,
                store: context.store,
                hub: context.hub,
                remote_addr,
                frame_budget: context.frame_budget,
            };
            let stream = ramflux_transport::GatewayTcpTlsStream::Server(tls_stream);
            if (Box::pin(crate::session::handle_gateway_tcp_tls_stream(stream, context, started)))
                .await
                .is_err()
            {
                crate::pre_auth::record_ingress_failure("tcp_tls");
            }
        });
    }
}

fn gateway_forward_listen_addr(
    config: &ramflux_node_core::NodeServiceConfig,
    _peers: &GatewayPeerDirectory,
) -> Option<String> {
    ramflux_node_core::environment::var("RAMFLUX_GATEWAY_FORWARD_LISTEN_ADDR")
        .ok()
        .and_then(|value| {
            let trimmed = value.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        })
        .or_else(|| Some(config.mesh.listen_addr.clone()))
}

fn gateway_mesh_tls_config(
    config: &ramflux_node_core::NodeServiceConfig,
) -> ramflux_transport::MeshTlsConfig {
    ramflux_transport::MeshTlsConfig {
        ca_cert: config.mesh.ca_cert.clone().into(),
        service_cert: config.mesh.service_cert.clone().into(),
        service_key: config.mesh.service_key.clone().into(),
    }
}

fn spawn_gateway_forward_mesh_thread(
    listen_addr: String,
    tls: ramflux_transport::MeshTlsConfig,
    context: GatewayListenerContext,
) -> anyhow::Result<()> {
    ramflux_node_core::spawn_service_worker("ramflux-gateway-forward-mesh", move |_| {
        if let Err(error) = run_gateway_forward_mesh_listener(&listen_addr, &tls, context) {
            tracing::error!(%error, "gateway forward mesh listener stopped");
        }
    })?;
    Ok(())
}

fn run_gateway_forward_mesh_listener(
    listen_addr: &str,
    tls: &ramflux_transport::MeshTlsConfig,
    context: GatewayListenerContext,
) -> anyhow::Result<()> {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let _threads = ramflux_node_core::track_service_runtime(&mut builder);
    let runtime = builder.enable_all().build()?;
    let result = runtime.block_on(async move {
        let root_pems_provider = Arc::new(|| Ok(Vec::new()));
        let server = ramflux_transport::MeshQuicServer::bind_with_pem_roots_provider(
            listen_addr,
            tls,
            root_pems_provider,
        )?;
        let local_addr = server.local_addr()?;
        tracing::info!(addr = %local_addr, "gateway forward mesh surface listening");
        let authority_reads = Arc::new(crate::send_authority::Reads {
            node_id: context.node_id.clone(),
            store: Arc::clone(&context.store),
            admission: Arc::new(tokio::sync::Semaphore::new(64)),
        });
        let federated_deliver =
            Arc::new(crate::federated_deliver::Context::from_listener(&context));
        loop {
            let shutdown = ramflux_node_core::service_shutdown_token();
            let accepted = tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = server.accept_connection() => accepted,
            };
            let connection = match accepted {
                Ok(connection) => connection,
                Err(error) => {
                    tracing::warn!(%error, "gateway forward mesh connection rejected");
                    continue;
                }
            };
            let connection_hub = Arc::clone(&context.hub);
            let reads = Arc::clone(&authority_reads);
            let deliver = Arc::clone(&federated_deliver);
            tokio::spawn(async move {
                if let Err(error) = gateway_mesh_connection_loop(
                    connection,
                    connection_hub,
                    Some(reads),
                    Some(deliver),
                )
                .await
                {
                    tracing::debug!(%error, "gateway forward mesh connection ended");
                }
            });
        }
        Ok::<(), anyhow::Error>(())
    });
    ramflux_node_core::drain_service_runtime(runtime);
    result
}

#[cfg(test)]
pub(crate) async fn gateway_forward_mesh_connection_loop(
    connection: ramflux_transport::MeshQuicConnection,
    hub: Arc<GatewaySessionHub>,
) -> anyhow::Result<()> {
    gateway_mesh_connection_loop(connection, hub, None, None).await
}

async fn gateway_mesh_connection_loop(
    connection: ramflux_transport::MeshQuicConnection,
    hub: Arc<GatewaySessionHub>,
    reads: Option<Arc<crate::send_authority::Reads>>,
    federated_deliver: Option<Arc<crate::federated_deliver::Context>>,
) -> anyhow::Result<()> {
    let peer_spiffe_uri = connection.peer_spiffe_uri().map(str::to_owned);
    let controls = peer_spiffe_uri
        .as_deref()
        .and_then(|uri| ramflux_node_core::parse_mesh_spiffe_uri(uri).ok())
        .is_some_and(|peer| peer.service_id == "ramflux-notify");
    loop {
        if controls {
            let stream =
                match ramflux_transport::MeshQuicServer::accept_bi_on_connection(&connection).await
                {
                    Ok(stream) => stream,
                    Err(error) => {
                        tracing::debug!(%error, "gateway forward mesh stream loop ended");
                        return Ok(());
                    }
                };
            let request_hub = Arc::clone(&hub);
            let request_peer = peer_spiffe_uri.clone();
            let request_reads = reads.clone();
            let request_federated_deliver = federated_deliver.clone();
            tokio::spawn(async move {
                let accepted =
                    match ramflux_transport::MeshQuicServer::read_control_request_from_bi(stream)
                        .await
                    {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            tracing::warn!(%error, "gateway forward control stream rejected");
                            return;
                        }
                    };
                if let Err(error) = handle_gateway_forward_mesh_request(
                    accepted,
                    request_hub,
                    request_peer,
                    request_reads,
                    request_federated_deliver,
                )
                .await
                {
                    tracing::warn!(%error, "gateway forward mesh request failed");
                }
            });
            continue;
        }
        let accepted = match ramflux_transport::MeshQuicServer::accept_request_on_connection(
            &connection,
        )
        .await
        {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::debug!(%error, "gateway forward mesh stream loop ended");
                return Ok(());
            }
        };
        let request_hub = Arc::clone(&hub);
        let request_peer = peer_spiffe_uri.clone();
        let request_reads = reads.clone();
        let request_federated_deliver = federated_deliver.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_gateway_forward_mesh_request(
                accepted,
                request_hub,
                request_peer,
                request_reads,
                request_federated_deliver,
            )
            .await
            {
                tracing::warn!(%error, "gateway forward mesh request failed");
            }
        });
    }
}

fn authorize_gateway_forward_peer(
    peer_spiffe_uri: Option<&str>,
    source_gateway_id: &str,
) -> Result<(), &'static str> {
    let Some(uri) = peer_spiffe_uri else {
        return Err("gateway_role_required");
    };
    let peer =
        ramflux_node_core::parse_mesh_spiffe_uri(uri).map_err(|_| "gateway_role_required")?;
    if peer.service_id != "ramflux-gateway" {
        return Err("gateway_role_required");
    }
    let Some(instance_id) = peer.instance_id.as_deref() else {
        return Err("gateway_instance_missing");
    };
    if instance_id != source_gateway_id {
        return Err("gateway_instance_mismatch");
    }
    Ok(())
}

fn forward_source_gateway_id(request: &ramflux_transport::GatewayQuicRequest) -> &str {
    request.body.get("source_gateway_id").and_then(serde_json::Value::as_str).unwrap_or("")
}

fn is_gateway_forward_path(path: &str) -> bool {
    path == crate::ephemeral_forward::PATH || path == GatewayPeerDirectory::forward_path()
}

async fn handle_gateway_forward_mesh_request(
    accepted: ramflux_transport::MeshQuicAcceptedRequest,
    hub: Arc<GatewaySessionHub>,
    peer_spiffe_uri: Option<String>,
    reads: Option<Arc<crate::send_authority::Reads>>,
    federated_deliver: Option<Arc<crate::federated_deliver::Context>>,
) -> anyhow::Result<()> {
    if accepted.request.method == "POST"
        && accepted.request.path == ramflux_node_core::send_authority::NOTIFY_CALL_READ_PATH
    {
        if let Some(reads) = reads {
            return crate::send_authority::read(accepted, peer_spiffe_uri, reads).await;
        }
        accepted.write_text_response(503, "call authority unavailable").await?;
        return Ok(());
    }
    if accepted.request.method == "POST" && crate::account_delete::is_path(&accepted.request.path) {
        if let Some(federated_deliver) = federated_deliver {
            return crate::account_delete::handle_mesh(
                accepted,
                peer_spiffe_uri,
                &federated_deliver.quic,
            )
            .await;
        }
        accepted.write_text_response(503, "session purge unavailable").await?;
        return Ok(());
    }
    if accepted.request.method == "POST"
        && accepted.request.path == ramflux_node_core::GATEWAY_FEDERATED_DELIVER_PATH
    {
        if let Some(federated_deliver) = federated_deliver {
            return crate::federated_deliver::handle(accepted, peer_spiffe_uri, federated_deliver)
                .await;
        }
        accepted.write_text_response(503, "federated deliver unavailable").await?;
        return Ok(());
    }
    if accepted.request.method == "POST" && is_gateway_forward_path(&accepted.request.path) {
        let source_gateway_id = forward_source_gateway_id(&accepted.request);
        if let Err(reason) =
            authorize_gateway_forward_peer(peer_spiffe_uri.as_deref(), source_gateway_id)
        {
            accepted.write_json_response(403, &serde_json::json!({"reason": reason})).await?;
            return Ok(());
        }
    }
    match handle_gateway_forward_request(&accepted.request, &hub).await {
        Ok(response) => {
            accepted.write_json_response(200, &response).await?;
        }
        Err(error) => {
            accepted.write_text_response(400, &error.to_string()).await?;
        }
    }
    Ok(())
}

pub(crate) async fn handle_gateway_forward_request(
    request: &ramflux_transport::GatewayQuicRequest,
    hub: &GatewaySessionHub,
) -> anyhow::Result<GatewayForwardDeliverResponse> {
    if request.method != "POST" {
        return Err(anyhow::anyhow!("not found"));
    }
    if request.path == crate::ephemeral_forward::PATH {
        let forward: crate::ephemeral_forward::GatewayForwardEphemeralRequest =
            serde_json::from_value(request.body.clone())?;
        return crate::ephemeral_forward::handle(hub, forward).await;
    }
    if request.path != GatewayPeerDirectory::forward_path() {
        return Err(anyhow::anyhow!("not found"));
    }
    let forward: GatewayForwardDeliverRequest = serde_json::from_value(request.body.clone())?;
    if !forward.forwarded {
        return Err(anyhow::anyhow!("forward marker is required"));
    }
    handle_gateway_forward_deliver(hub, forward).await
}

pub(crate) async fn handle_gateway_forward_deliver(
    hub: &GatewaySessionHub,
    forward: GatewayForwardDeliverRequest,
) -> anyhow::Result<GatewayForwardDeliverResponse> {
    if !forward.forwarded {
        return Err(anyhow::anyhow!("forward marker is required"));
    }
    crate::mesh_delivery::validate(&forward)?;
    let outcome = hub
        .send_delivery_result(
            &forward.target_delivery_id,
            &forward.frame,
            forward.incarnation_id.as_deref().zip(forward.retain_until),
        )
        .await;
    Ok(crate::mesh_delivery::response(outcome))
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    use tokio::sync::Mutex as AsyncMutex;

    use super::{
        GatewaySessionHub, gateway_quic_worker_threads_from_value, handle_gateway_forward_deliver,
    };
    use crate::{GatewayForwardDeliverRequest, GatewaySendHandle};

    #[test]
    fn active_profile_token_is_advertised() {
        let versions = super::advertised_client_protocol_versions(&["v1".to_owned()]);
        assert!(versions.iter().any(|version| version == "v1"));
        assert!(versions.iter().any(|version| {
            version == ramflux_protocol::message::outer::MESSAGE_SCHEMA_V1_PROFILE
        }));
    }

    #[test]
    fn gateway_quic_worker_threads_parse_positive_env_value() {
        assert_eq!(gateway_quic_worker_threads_from_value(Some("16"), 4), 16);
        assert_eq!(gateway_quic_worker_threads_from_value(Some("0"), 4), 4);
        assert_eq!(gateway_quic_worker_threads_from_value(Some("not-a-number"), 4), 4);
        assert_eq!(gateway_quic_worker_threads_from_value(None, 4), 4);
        assert_eq!(gateway_quic_worker_threads_from_value(None, 0), 1);
    }

    #[tokio::test]
    async fn gateway_forward_deliver_hits_remote_hub_and_reports_miss()
    -> Result<(), Box<dyn std::error::Error>> {
        let source_hub = Arc::new(GatewaySessionHub::default());
        let receiver_hub = Arc::new(GatewaySessionHub::default());
        let frames = Arc::new(Mutex::new(Vec::new()));
        receiver_hub
            .register(
                "target_cross_gateway_bob".to_owned(),
                "session_bob_on_gw_b".to_owned(),
                recording_send_handle(Arc::clone(&frames)),
            )
            .await?;
        let frame = deliver_frame("env_cross_gateway_forward", "target_cross_gateway_bob");

        let delivered = handle_gateway_forward_deliver(
            &receiver_hub,
            GatewayForwardDeliverRequest {
                source_gateway_id: "gw-a".to_owned(),
                target_delivery_id: "target_cross_gateway_bob".to_owned(),
                forwarded: true,
                incarnation_id: None,
                retain_until: None,
                frame: frame.clone(),
            },
        )
        .await?;

        assert!(delivered.delivered);
        receiver_hub.flushed("target_cross_gateway_bob").await?;
        let recorded_frame = {
            let recorded = frames.lock().map_err(|error| error.to_string())?;
            assert_eq!(recorded.len(), 1);
            serde_json::from_slice::<ramflux_node_core::GatewayServerFrame>(&recorded[0])?
        };
        assert_eq!(recorded_frame, frame);

        let missed = handle_gateway_forward_deliver(
            &source_hub,
            GatewayForwardDeliverRequest {
                source_gateway_id: "gw-b".to_owned(),
                target_delivery_id: "target_cross_gateway_bob".to_owned(),
                forwarded: true,
                incarnation_id: None,
                retain_until: None,
                frame,
            },
        )
        .await?;
        assert!(!missed.delivered);
        Ok(())
    }

    fn recording_send_handle(frames: Arc<Mutex<Vec<Vec<u8>>>>) -> GatewaySendHandle {
        Arc::new(AsyncMutex::new(Box::new(RecordingSink { frames })))
    }

    struct RecordingSink {
        frames: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl ramflux_transport::GatewaySessionFrameSink for RecordingSink {
        fn send_frame<'a>(
            &'a mut self,
            frame: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), ramflux_transport::TransportError>> + Send + 'a>>
        {
            Box::pin(async move {
                let mut frames = self
                    .frames
                    .lock()
                    .map_err(|error| ramflux_transport::TransportError::Quic(error.to_string()))?;
                frames.push(frame.to_vec());
                Ok(())
            })
        }

        fn finish(&mut self) -> Result<(), ramflux_transport::TransportError> {
            Ok(())
        }
    }

    fn deliver_frame(
        envelope_id: &str,
        target_delivery_id: &str,
    ) -> ramflux_node_core::GatewayServerFrame {
        ramflux_node_core::GatewayServerFrame::Deliver {
            entry: ramflux_node_core::InboxEntry {
                inbox_seq: 1,
                target_delivery_id: target_delivery_id.to_owned(),
                envelope: test_envelope(envelope_id, target_delivery_id),
            },
        }
    }

    fn test_envelope(envelope_id: &str, target_delivery_id: &str) -> ramflux_protocol::Envelope {
        ramflux_protocol::Envelope {
            schema: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
            version: 2,
            domain: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
            ext: ramflux_protocol::Ext::default(),
            signed: ramflux_protocol::SignedFields {
                signing_key_id: "test-envelope-key".to_owned(),
                signature_alg: ramflux_protocol::SignatureAlg::Ed25519,
                signature: "test-envelope-signature".to_owned(),
            },
            envelope_id: envelope_id.to_owned(),
            source_principal_id: "principal_gateway_forward".to_owned(),
            source_device_id: "device_gateway_forward".to_owned(),
            target_delivery_id: target_delivery_id.to_owned(),
            routing_set_id: None,
            delivery_class: ramflux_protocol::DeliveryClass::Message,
            priority: ramflux_protocol::Priority::Normal,
            ttl: 86_400,
            created_at: 1_760_000_000,
            encrypted_payload: "encrypted_payload".to_owned(),
            payload_hash: "payload_hash".to_owned(),
            delivery_mode: Some("durable".into()),
            collapse_tag: Some("IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI".into()),
            report_commitment: Some("MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM".into()),
        }
    }
}

#[cfg(test)]
#[path = "forward_identity_tests.rs"]
pub(crate) mod forward_identity_tests;
#[cfg(test)]
#[path = "ordinary_ingress_tests.rs"]
mod ordinary_ingress_tests;
