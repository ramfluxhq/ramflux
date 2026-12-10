// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Client TCP-TLS listener for the object relay: the fallback carrier for clients whose UDP path
//! to the relay is lost or blocked. It uses the gateway's TCP-TLS framing and server-auth TLS
//! configuration, serves one request at a time per connection (as the QUIC listener does per
//! connection), and dispatches through the same context, dispatch bound and v3 route.

use crate::config::mesh_tls_config;
use crate::quic_service::{RelayClientQuicContext, dispatch_off_runtime};
use std::sync::Arc;
use std::time::Duration;

/// TLS handshake deadline for an accepted connection.
const RELAY_TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline for a started frame (partial read) and for writing a response.
const RELAY_TCP_FRAME_TIMEOUT: Duration = Duration::from_secs(30);
/// A connection that sends no request for this long is closed. Longer than the client's idle
/// reuse window, so a client rarely reuses a stream the relay is about to close.
const RELAY_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Binds the TCP-TLS listener on the relay's client address with the relay's server credentials.
pub(crate) fn bind_relay_client_tcp(
    addr: std::net::SocketAddr,
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<ramflux_transport::TcpTlsFrameListener> {
    ramflux_transport::TcpTlsFrameListener::bind(addr, &mesh_tls_config(config))
        .map_err(|error| anyhow::anyhow!("relay client TCP-TLS listener on {addr}: {error}"))
}

pub(crate) async fn run_relay_client_tcp(
    listener: ramflux_transport::TcpTlsFrameListener,
    context: RelayClientQuicContext,
) -> anyhow::Result<()> {
    let incoming = listener.start()?;
    tracing::info!(addr = %listener_addr(&incoming), "relay client-facing TCP-TLS surface listening");
    let shutdown = ramflux_node_core::service_shutdown_token();
    let mut backoff = ramflux_node_core::ListenerAcceptBackoff::default();
    loop {
        let accepted = tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            accepted = incoming.accept() => accepted,
        };
        let (tcp, remote_addr) = match accepted {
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
        let handshake = incoming.handshake();
        let context = context.clone();
        tokio::spawn(async move {
            match handshake.accept(tcp, RELAY_TCP_HANDSHAKE_TIMEOUT, RELAY_TCP_FRAME_TIMEOUT).await
            {
                Ok(stream) => {
                    tracing::debug!(%remote_addr, "relay client TCP-TLS connection accepted");
                    handle_relay_client_tcp_connection(stream, context).await;
                }
                Err(error) => {
                    tracing::debug!(%error, %remote_addr, "relay client TCP-TLS handshake rejected");
                }
            }
        });
    }
}

fn listener_addr(incoming: &ramflux_transport::TcpTlsFrameIncoming) -> String {
    incoming.local_addr().map_or_else(|error| format!("unknown ({error})"), |addr| addr.to_string())
}

/// Serves requests on one connection, one at a time, until the client closes it, it idles out,
/// or a frame cannot be read, parsed or answered.
async fn handle_relay_client_tcp_connection(
    mut stream: ramflux_transport::TcpTlsGatewayBidiStream,
    context: RelayClientQuicContext,
) {
    use ramflux_transport::GatewaySessionFrameSource as _;
    loop {
        let frame =
            match tokio::time::timeout(RELAY_TCP_IDLE_TIMEOUT, stream.recv_idle_frame()).await {
                Ok(Ok(frame)) => frame,
                Ok(Err(error)) => {
                    tracing::debug!(%error, "relay client TCP-TLS connection closed");
                    return;
                }
                Err(_elapsed) => return,
            };
        let request: ramflux_transport::GatewayQuicRequest =
            match ramflux_protocol::parse_i_json(&frame) {
                Ok(request) => request,
                Err(error) => {
                    tracing::debug!(%error, "relay client TCP-TLS request parse failed");
                    return;
                }
            };
        let Some(in_flight) = ramflux_node_core::begin_service_request() else {
            return;
        };
        let (_in_flight, response) =
            dispatch_off_runtime(&context, Arc::new(request), in_flight).await;
        if let Err(error) =
            ramflux_transport::write_gateway_session_json(&mut stream, &response).await
        {
            tracing::debug!(%error, "relay client TCP-TLS response write failed");
            return;
        }
    }
}
