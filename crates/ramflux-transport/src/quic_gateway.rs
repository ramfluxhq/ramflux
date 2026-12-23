// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use std::{future::Future, io};

use crate::tls_config::quic_gateway_client_config;
use crate::{GatewayQuicRequest, GatewayQuicResponse, TransportError};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;

const MAX_QUIC_FRAME_BYTES: usize = crate::MAX_GATEWAY_FRAME_BYTES;
const _: () =
    assert!(MAX_QUIC_FRAME_BYTES == ramflux_protocol::message::outer::MAX_COMPLETE_FRAME_BYTES);

pub type GatewaySessionFrameFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

pub trait GatewaySessionFrameSink {
    /// Verify a signed public-listener certificate pin against this actual TLS connection.
    /// # Errors
    /// Refuses transports without a directly observable public TLS certificate.
    fn verify_custody_certificate_pin(&self, expected: &str) -> Result<(), TransportError> {
        let _ = expected;
        Err(TransportError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "transport has no custody certificate pin",
        )))
    }

    /// Obtain binding material from this connection's actual TLS handshake.
    /// # Errors
    /// Refuses transports without access to an authenticated TLS 1.3 exporter.
    fn custody_exporter(&self, nonce: &[u8; 32]) -> Result<[u8; 32], TransportError> {
        let _ = nonce;
        Err(TransportError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "transport has no custody exporter",
        )))
    }

    /// # Errors
    /// Returns an error when the frame is too large or cannot be written to the transport.
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> GatewaySessionFrameFuture<'a, ()>;

    /// # Errors
    /// Returns an error when the transport cannot be closed cleanly.
    fn finish(&mut self) -> Result<(), TransportError>;
}

pub trait GatewaySessionFrameSource {
    /// Reads while idle without applying a response deadline before any byte arrives.
    /// Network client streams retain partial bytes and their deadline across cancellation.
    ///
    /// # Errors
    /// Returns an error for an invalid frame, an expired partial read, or a closed stream.
    fn recv_idle_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        self.recv_frame()
    }

    /// Reads a native idle frame under the custody allocation limit.
    ///
    /// # Errors
    /// Returns framing, allocation-limit, partial-read deadline, or transport errors.
    fn recv_idle_custody_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        let future = self.recv_idle_frame();
        Box::pin(async move {
            let bytes = future.await?;
            if bytes.len() > ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES {
                return Err(TransportError::FrameTooLarge { len: bytes.len() });
            }
            Ok(bytes)
        })
    }

    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>>;

    /// Read custody frames with their stricter wire budget. Network implementations
    /// enforce that limit before allocating the advertised body.
    fn recv_custody_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        let pending = self.recv_frame();
        Box::pin(async move {
            let bytes = pending.await?;
            if bytes.len() > ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES {
                return Err(TransportError::FrameTooLarge { len: bytes.len() });
            }
            Ok(bytes)
        })
    }
}

impl<T: GatewaySessionFrameSink + ?Sized> GatewaySessionFrameSink for Box<T> {
    fn custody_exporter(&self, nonce: &[u8; 32]) -> Result<[u8; 32], TransportError> {
        (**self).custody_exporter(nonce)
    }
    fn verify_custody_certificate_pin(&self, expected: &str) -> Result<(), TransportError> {
        (**self).verify_custody_certificate_pin(expected)
    }
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> GatewaySessionFrameFuture<'a, ()> {
        (**self).send_frame(frame)
    }
    fn finish(&mut self) -> Result<(), TransportError> {
        (**self).finish()
    }
}
impl<T: GatewaySessionFrameSource + ?Sized> GatewaySessionFrameSource for Box<T> {
    fn recv_idle_custody_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        (**self).recv_idle_custody_frame()
    }

    fn recv_idle_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        (**self).recv_idle_frame()
    }
    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        (**self).recv_frame()
    }
    fn recv_custody_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        (**self).recv_custody_frame()
    }
}

pub trait GatewaySessionTransport: GatewaySessionFrameSink + GatewaySessionFrameSource {}

impl<T> GatewaySessionTransport for T where T: GatewaySessionFrameSink + GatewaySessionFrameSource {}

pub struct QuicGatewayClient {
    // Connection before the endpoint: the handle drops first. The guard then polls the driver
    // until the UDP socket closes, including a drop that never called `shutdown`.
    connection: quinn::Connection,
    endpoint: BoundQuicEndpoint,
    timeout: Duration,
}

const QUIC_SOCKET_CLOSE_BUDGET: Duration = Duration::from_secs(2);

static ABANDONED_QUIC: AtomicUsize = AtomicUsize::new(0);
static QUIC_DRAIN: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// An endpoint whose UDP socket is closed if the owner is dropped without [`QuicGatewayClient::shutdown`].
struct BoundQuicEndpoint {
    endpoint: Option<quinn::Endpoint>,
}

struct AbandonedQuic;

impl Drop for AbandonedQuic {
    fn drop(&mut self) {
        if ABANDONED_QUIC.fetch_sub(1, Ordering::AcqRel) == 1 {
            QUIC_DRAIN.notify_waiters();
        }
    }
}

impl BoundQuicEndpoint {
    fn bind(bind_addr: SocketAddr) -> Result<Self, io::Error> {
        Ok(Self { endpoint: Some(quinn::Endpoint::client(bind_addr)?) })
    }

    fn set_default_client_config(&mut self, config: quinn::ClientConfig) {
        if let Some(endpoint) = self.endpoint.as_mut() {
            endpoint.set_default_client_config(config);
        }
    }

    fn open(
        &mut self,
        peer_addr: SocketAddr,
        server_name: &str,
    ) -> Result<quinn::Connecting, TransportError> {
        let Some(endpoint) = self.endpoint.as_mut() else {
            return Err(TransportError::Quic("quic endpoint already released".to_owned()));
        };
        endpoint.connect(peer_addr, server_name).map_err(crate::quic_errors::connect)
    }

    fn take(&mut self) -> Option<quinn::Endpoint> {
        self.endpoint.take()
    }
}

impl Drop for BoundQuicEndpoint {
    fn drop(&mut self) {
        if let Some(endpoint) = self.endpoint.take() {
            abandon_quic_endpoint(endpoint);
        }
    }
}

fn abandon_quic_endpoint(endpoint: quinn::Endpoint) {
    ABANDONED_QUIC.fetch_add(1, Ordering::Release);
    let guard = AbandonedQuic;
    let task = async move {
        let _guard = guard;
        wait_endpoint_idle(endpoint).await;
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => drop(handle.spawn(task)),
        Err(_) => drop(task),
    }
}

async fn wait_endpoint_idle(endpoint: quinn::Endpoint) {
    let idle = tokio::time::timeout(QUIC_SOCKET_CLOSE_BUDGET, endpoint.wait_idle());
    let _ = idle.await;
    drop(endpoint);
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
}

/// Wait until endpoints dropped without [`QuicGatewayClient::shutdown`] have closed their UDP
/// sockets, or until the close budget passes.
///
/// Process suspend calls this after every client has been stopped or dropped. Resume opens a
/// new socket.
pub async fn drain_abandoned_quic() {
    let deadline = tokio::time::Instant::now() + QUIC_SOCKET_CLOSE_BUDGET;
    loop {
        if ABANDONED_QUIC.load(Ordering::Acquire) == 0 {
            return;
        }
        // Enroll before the second read. `notify_waiters` only wakes waiters already queued.
        let notified = QUIC_DRAIN.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if ABANDONED_QUIC.load(Ordering::Acquire) == 0 || tokio::time::Instant::now() >= deadline {
            return;
        }
        let _ = tokio::time::timeout_at(deadline, notified.as_mut()).await;
    }
}

/// Structured outcome of a pooled connect attempt (see [`QuicGatewayClient::connect_pooled`]). A
/// handshake timeout is distinguished from a handshake failure at the source, not by string
/// matching. Typed QUIC crypto alerts are reported as [`QuicConnectPhase::HandshakeSecurity`];
/// other failures remain [`QuicConnectPhase::HandshakeFailed`].
#[derive(Debug)]
pub enum QuicConnectPhase {
    /// Endpoint bind or client-config setup failed before any handshake began.
    Setup(String),
    /// The handshake did not complete within the configured deadline.
    HandshakeTimeout,
    /// The handshake failed (peer unreachable, TLS/cert rejection, transport error).
    HandshakeFailed(String),
    /// TLS alert or certificate verification failed during the handshake.
    HandshakeSecurity(String),
}

/// Structured outcome of a pooled request (see [`QuicGatewayClient::request_pooled`]).
#[derive(Debug)]
pub enum QuicRequestPhase {
    /// The request did not receive a complete application response within the deadline.
    RequestTimeout,
    /// The stream/connection failed with no complete application response received.
    ConnectionLost(String),
    /// A complete frame was received but could not be decoded — not a business response.
    Protocol(String),
    /// A TLS alert terminated the connection while exchanging a frame.
    Security(String),
}

fn quic_request_phase_from_transport(error: TransportError) -> QuicRequestPhase {
    match error {
        TransportError::Tls(message) => QuicRequestPhase::Security(message),
        TransportError::Protocol(error) => QuicRequestPhase::Protocol(error.to_string()),
        TransportError::Codec(codec) => {
            QuicRequestPhase::Protocol(format!("response decode: {codec}"))
        }
        TransportError::FrameTooLarge { len } => {
            QuicRequestPhase::Protocol(format!("response frame too large: {len} bytes"))
        }
        TransportError::FrameTooShort { len } => {
            QuicRequestPhase::Protocol(format!("response frame too short: {len} bytes"))
        }
        other => QuicRequestPhase::ConnectionLost(other.to_string()),
    }
}

pub struct QuicGatewayBidiStream {
    frame_reader: crate::gateway_frame_reader::GatewayFrameReader,
    connection: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    timeout: Duration,
    pending_reply_timeout: Option<Duration>,
}

pub type GatewayTcpTlsStream = tokio_rustls::TlsStream<TcpStream>;

pub struct TcpTlsGatewayClient;

pub struct TcpTlsGatewayBidiStream {
    frame_reader: crate::gateway_frame_reader::GatewayFrameReader,
    stream: GatewayTcpTlsStream,
    timeout: Duration,
    pending_reply_timeout: Option<Duration>,
}

/// Scales the per-frame write/reply timeout for large frames on slow uplinks (4 KiB/s floor,
/// 120 s ceiling). Sub-second test timeouts stay unchanged.
fn frame_io_timeout(base: Duration, len: usize) -> Duration {
    const FLOOR_BYTES_PER_SEC: usize = 4_096;
    const MAX_SCALED_TIMEOUT: Duration = Duration::from_secs(120);
    if base < Duration::from_secs(1) {
        return base;
    }
    let extra_secs = u64::try_from(len / FLOOR_BYTES_PER_SEC).unwrap_or(u64::MAX);
    base.saturating_add(Duration::from_secs(extra_secs)).min(base.max(MAX_SCALED_TIMEOUT))
}

// The provider logs the group of each key exchange; this line names the link it belonged to.
fn log_quic_link(peer_addr: SocketAddr, server_name: &str) {
    tracing::debug!(
        target: crate::TLS_KX_LOG_TARGET,
        link = "quic",
        %peer_addr,
        server_name,
        "QUIC handshake complete"
    );
}

// Add only connection metadata; never include TLS configuration, key material or request bodies.
fn handshake_error(
    error: &quinn::ConnectionError,
    peer_addr: SocketAddr,
    server_name: &str,
) -> TransportError {
    let context = |message: String| {
        format!("{message}; phase=handshake peer={peer_addr} server_name={server_name}")
    };
    match crate::quic_errors::connection(error) {
        TransportError::Tls(message) => TransportError::Tls(context(message)),
        TransportError::Quic(message) => TransportError::Quic(context(message)),
        other => other,
    }
}

impl QuicGatewayClient {
    /// # Errors
    /// Returns an error when the UDP socket, TLS config, or QUIC handshake fails.
    pub async fn connect(
        bind_addr: SocketAddr,
        peer_addr: SocketAddr,
        server_name: &str,
        ca_cert: &Path,
        timeout: Duration,
    ) -> Result<Self, TransportError> {
        let mut endpoint = BoundQuicEndpoint::bind(bind_addr)?;
        endpoint.set_default_client_config(quic_gateway_client_config(ca_cert)?);
        let connecting = endpoint.open(peer_addr, server_name)?;
        // Keep the handshake future bounded when embedded in larger SDK operations.
        let connection = match Box::pin(tokio::time::timeout(timeout, connecting)).await {
            Ok(Ok(connection)) => connection,
            Ok(Err(error)) => return Err(handshake_error(&error, peer_addr, server_name)),
            Err(error) => {
                return Err(TransportError::Quic(format!(
                    "{error}; phase=handshake peer={peer_addr} server_name={server_name}; detail={error:?}"
                )));
            }
        };
        log_quic_link(peer_addr, server_name);
        Ok(Self { connection, endpoint, timeout })
    }

    /// Connects with an explicit, pre-built quinn client config and separate handshake/request
    /// timeouts, returning a **structured** [`QuicConnectPhase`] on failure instead of a stringly
    /// `TransportError`. A handshake deadline is reported as [`QuicConnectPhase::HandshakeTimeout`]
    /// directly from the `tokio::time::timeout` `Elapsed` (never inferred from an error message).
    /// Used by the relay QUIC connection pool, which supplies a config that sets
    /// `max_idle_timeout`/`keep_alive_interval` so a pooled connection does not silently idle out
    /// between reuses.
    ///
    /// # Errors
    /// Returns a typed [`QuicConnectPhase`] distinguishing setup (bind/config), handshake timeout,
    /// and handshake failure.
    pub async fn connect_pooled(
        bind_addr: SocketAddr,
        peer_addr: SocketAddr,
        server_name: &str,
        client_config: quinn::ClientConfig,
        handshake_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, QuicConnectPhase> {
        let mut endpoint = BoundQuicEndpoint::bind(bind_addr)
            .map_err(|error| QuicConnectPhase::Setup(error.to_string()))?;
        endpoint.set_default_client_config(client_config);
        let connecting = endpoint
            .open(peer_addr, server_name)
            .map_err(|error| QuicConnectPhase::Setup(error.to_string()))?;
        match Box::pin(tokio::time::timeout(handshake_timeout, connecting)).await {
            Err(_elapsed) => Err(QuicConnectPhase::HandshakeTimeout),
            Ok(Err(error)) => match handshake_error(&error, peer_addr, server_name) {
                TransportError::Tls(message) => Err(QuicConnectPhase::HandshakeSecurity(message)),
                other => Err(QuicConnectPhase::HandshakeFailed(other.to_string())),
            },
            Ok(Ok(connection)) => {
                log_quic_link(peer_addr, server_name);
                Ok(Self { connection, endpoint, timeout: request_timeout })
            }
        }
    }

    /// Sends a single request, returning a **structured** [`QuicRequestPhase`] on failure. A
    /// request deadline is [`QuicRequestPhase::RequestTimeout`] taken directly from the timeout
    /// `Elapsed` (no string parsing); a decode failure is [`QuicRequestPhase::Protocol`] (a
    /// complete-but-invalid frame, never a business response). TLS alerts retain
    /// [`QuicRequestPhase::Security`]; other stream/connection errors use [`QuicRequestPhase::ConnectionLost`] (no complete application response). Used by the pool
    /// so its typed error contract does not depend on quinn's error wording.
    ///
    /// # Errors
    /// Returns a typed [`QuicRequestPhase`].
    pub async fn request_pooled(
        &self,
        request: &GatewayQuicRequest,
    ) -> Result<GatewayQuicResponse, QuicRequestPhase> {
        let result = match tokio::time::timeout(self.timeout, async {
            let (mut send, mut recv) = self.connection.open_bi().await.map_err(|error| {
                quic_request_phase_from_transport(crate::quic_errors::connection(&error))
            })?;
            write_quic_json_frame(&mut send, request)
                .await
                .map_err(quic_request_phase_from_transport)?;
            read_quic_json_frame(&mut recv).await.map_err(quic_request_phase_from_transport)
        })
        .await
        {
            Ok(inner) => inner,
            Err(_elapsed) => Err(QuicRequestPhase::RequestTimeout),
        };
        if result.is_err()
            && let Some(reason) = self.connection.close_reason()
            && let TransportError::Tls(message) = crate::quic_errors::connection(&reason)
        {
            return Err(QuicRequestPhase::Security(message));
        }
        result
    }

    pub fn set_session_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Returns `true` while the underlying QUIC connection has not been closed (locally or by the
    /// peer / idle timeout). The relay pool checks this before reusing a cached connection.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.connection.close_reason().is_none()
    }

    /// The quinn stable connection id, for observability (never carries token/grant material).
    #[must_use]
    pub fn stable_id(&self) -> usize {
        self.connection.stable_id()
    }

    /// The peer socket address of the underlying QUIC connection.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// Actively closes the underlying QUIC connection. The relay pool calls this when it evicts a
    /// connection after a transport failure so the old connection cannot be reused.
    pub fn close(&self) {
        self.connection.close(quinn::VarInt::from_u32(0), b"relay pool evict");
    }

    /// Close the connection and wait until the endpoint driver drops the UDP socket.
    ///
    /// The socket stays open until the driver is polled with no remaining connections and no
    /// endpoint handles. A plain drop schedules the same wait; [`drain_abandoned_quic`] joins it.
    pub async fn shutdown(self) {
        let Self { connection, mut endpoint, timeout: _ } = self;
        connection.close(quinn::VarInt::from_u32(0), b"session closed");
        // The endpoint keeps the connection until this handle is gone and the driver drains it.
        drop(connection);
        let Some(raw) = endpoint.take() else {
            return;
        };
        wait_endpoint_idle(raw).await;
    }

    /// # Errors
    /// Returns an error when a QUIC stream cannot exchange a complete gateway request/response.
    pub async fn request(
        &self,
        request: &GatewayQuicRequest,
    ) -> Result<GatewayQuicResponse, TransportError> {
        let result = tokio::time::timeout(self.timeout, async {
            let (mut send, mut recv) = self.connection.open_bi().await.map_err(|error| {
                TransportError::Quic(format!("{error}; phase=open_stream; detail={error:?}"))
            })?;
            write_quic_json_frame(&mut send, request).await?;
            read_quic_json_frame(&mut recv).await
        })
        .await
        .map_err(|error| {
            TransportError::Quic(format!("{error}; phase=request_timeout; detail={error:?}"))
        })?;
        result.map_err(|error| {
            if let Some(reason) = self.connection.close_reason() {
                let mapped = crate::quic_errors::connection(&reason);
                if mapped.is_tls_failure() {
                    return mapped;
                }
            }
            match error {
                TransportError::Quic(reason) => TransportError::Quic(format!(
                    "{reason}; phase=request peer={}; connection_close={:?}",
                    self.connection.remote_address(),
                    self.connection.close_reason()
                )),
                other => other,
            }
        })
    }

    /// # Errors
    /// Returns an error when the gateway cannot open a bidirectional QUIC stream.
    pub async fn open_bidi_stream(&self) -> Result<QuicGatewayBidiStream, TransportError> {
        let (send, recv) = tokio::time::timeout(self.timeout, self.connection.open_bi())
            .await
            .map_err(|error| TransportError::Quic(format!("{error}; detail={error:?}")))?
            .map_err(|error| crate::quic_errors::connection(&error))?;
        Ok(QuicGatewayBidiStream {
            frame_reader: crate::gateway_frame_reader::GatewayFrameReader::default(),
            connection: self.connection.clone(),
            send,
            recv,
            timeout: self.timeout,
            pending_reply_timeout: None,
        })
    }

    /// # Errors
    /// Returns an error when the POST request fails or the response cannot be decoded.
    pub async fn post_json<T, R>(&self, path: &str, value: &T) -> Result<R, TransportError>
    where
        T: serde::Serialize,
        R: serde::de::DeserializeOwned,
    {
        let response = self
            .request(&GatewayQuicRequest {
                method: "POST".to_owned(),
                path: path.to_owned(),
                body: serde_json::to_value(value)?,
            })
            .await?;
        decode_quic_gateway_response(response)
    }

    /// # Errors
    /// Returns an error when the GET request fails or the response cannot be decoded.
    pub async fn get_json<R>(&self, path: &str) -> Result<R, TransportError>
    where
        R: serde::de::DeserializeOwned,
    {
        let response = self
            .request(&GatewayQuicRequest {
                method: "GET".to_owned(),
                path: path.to_owned(),
                body: serde_json::Value::Null,
            })
            .await?;
        decode_quic_gateway_response(response)
    }
}

/// Validated connection parameters for a client reaching a relay client-facing QUIC surface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayClientQuicConfig {
    pub peer_addr: SocketAddr,
    pub server_name: String,
    pub ca_cert: PathBuf,
}

impl RelayClientQuicConfig {
    /// Validates the relay client QUIC connection parameters, failing closed on a malformed peer
    /// address, an empty server name, or a missing CA certificate file. Full CA parsing happens at
    /// connect time (also fail-closed).
    ///
    /// # Errors
    /// Returns an error when the peer address is malformed, the server name is empty, or the CA
    /// certificate file does not exist.
    pub fn new(
        peer_addr: &str,
        server_name: &str,
        ca_cert: impl Into<PathBuf>,
    ) -> Result<Self, TransportError> {
        let parsed = peer_addr.trim().parse::<SocketAddr>().map_err(|error| {
            TransportError::Quic(format!(
                "invalid relay client QUIC peer address {peer_addr:?}: {error}"
            ))
        })?;
        let server_name = server_name.trim();
        if server_name.is_empty() {
            return Err(TransportError::Quic(
                "relay client QUIC server name must not be empty".to_owned(),
            ));
        }
        let ca_cert = ca_cert.into();
        if !ca_cert.is_file() {
            return Err(TransportError::Quic(format!(
                "relay client QUIC CA certificate not found: {}",
                ca_cert.display()
            )));
        }
        Ok(Self { peer_addr: parsed, server_name: server_name.to_owned(), ca_cert })
    }
}

pub(crate) fn relay_client_quic_bind_addr(peer_addr: SocketAddr) -> SocketAddr {
    if peer_addr.is_ipv6() {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    }
}

/// Performs a health probe against a relay client-facing QUIC surface, reusing the gateway QUIC
/// client primitives (`quic_gateway_client_config` + server-auth connect + JSON request frames).
/// This is a control-plane probe only: it carries no object data and no relay token, and it never
/// falls back to plaintext HTTP.
///
/// # Errors
/// Returns an error when the connection, TLS handshake, or health request/response fails.
pub async fn relay_client_quic_health(
    config: &RelayClientQuicConfig,
    timeout: Duration,
) -> Result<GatewayQuicResponse, TransportError> {
    let bind_addr = relay_client_quic_bind_addr(config.peer_addr);
    let client = QuicGatewayClient::connect(
        bind_addr,
        config.peer_addr,
        &config.server_name,
        &config.ca_cert,
        timeout,
    )
    .await?;
    client
        .request(&GatewayQuicRequest {
            method: "GET".to_owned(),
            path: "/healthz".to_owned(),
            body: serde_json::Value::Null,
        })
        .await
}

/// Open the TCP connection every stream carrier starts from.
pub(crate) async fn connect_gateway_tcp(
    bind_addr: SocketAddr,
    peer_addr: SocketAddr,
    timeout: Duration,
) -> Result<TcpStream, TransportError> {
    let socket = if peer_addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    socket.bind(bind_addr)?;
    let tcp = tokio::time::timeout(timeout, socket.connect(peer_addr))
        .await
        .map_err(|error| TransportError::Io(io::Error::new(io::ErrorKind::TimedOut, error)))??;
    // A frame leaves as a length record and a body record; with Nagle the body waits one round
    // trip for the acknowledgement of the length.
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

impl TcpTlsGatewayClient {
    /// # Errors
    /// Returns an error when the TCP socket, TLS config, or TLS handshake fails.
    pub async fn connect(
        bind_addr: SocketAddr,
        peer_addr: SocketAddr,
        server_name: &str,
        ca_cert: &Path,
        timeout: Duration,
    ) -> Result<(Self, TcpTlsGatewayBidiStream), TransportError> {
        let tcp = connect_gateway_tcp(bind_addr, peer_addr, timeout).await?;
        Self::connect_over(tcp, server_name, ca_cert, timeout).await
    }

    /// Run the gateway TLS handshake over an established byte stream to the gateway (a direct
    /// TCP connection, or a tunnel that ends at the gateway). TLS stays end to end.
    ///
    /// # Errors
    /// Returns an error when the TLS config or TLS handshake fails.
    pub async fn connect_over(
        tcp: TcpStream,
        server_name: &str,
        ca_cert: &Path,
        timeout: Duration,
    ) -> Result<(Self, TcpTlsGatewayBidiStream), TransportError> {
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from(server_name.to_owned())
            .map_err(|error| TransportError::Tls(error.to_string()))?;
        let connector = TlsConnector::from(std::sync::Arc::new(
            crate::tls_config::tcp_gateway_client_config(ca_cert)?,
        ));
        let stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|error| TransportError::Io(io::Error::new(io::ErrorKind::TimedOut, error)))?
            .map_err(TransportError::Io)?;
        tracing::debug!(
            target: crate::TLS_KX_LOG_TARGET,
            link = "gateway-tcp-tls",
            group = ?stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name),
            "TLS link established"
        );
        Ok((
            Self,
            TcpTlsGatewayBidiStream {
                frame_reader: crate::gateway_frame_reader::GatewayFrameReader::default(),
                stream: tokio_rustls::TlsStream::Client(stream),
                timeout,
                pending_reply_timeout: None,
            },
        ))
    }
}

impl QuicGatewayBidiStream {
    /// # Errors
    /// Returns an error when the frame cannot be serialized or written to the QUIC stream.
    pub async fn write_json_message<T>(&mut self, value: &T) -> Result<(), TransportError>
    where
        T: serde::Serialize,
    {
        let body = serde_json::to_vec(value)?;
        self.send_frame(&body).await
    }

    /// # Errors
    /// Returns an error when the frame cannot be read or decoded from the QUIC stream.
    pub async fn read_json_frame<T>(&mut self) -> Result<T, TransportError>
    where
        T: serde::de::DeserializeOwned,
    {
        let body = self.recv_frame().await?;
        ramflux_protocol::parse_i_json(&body)
            .map_err(|error| TransportError::Quic(format!("invalid I-JSON frame: {error}")))
    }

    /// # Errors
    /// Returns an error when the QUIC send stream cannot be gracefully finished.
    pub fn finish(&mut self) -> Result<(), TransportError> {
        GatewaySessionFrameSink::finish(self)
    }
}

impl TcpTlsGatewayBidiStream {
    /// Frame an accepted server-side TLS stream with the same reader and deadlines as a client.
    pub(crate) fn from_server(
        stream: tokio_rustls::server::TlsStream<TcpStream>,
        timeout: Duration,
    ) -> Self {
        Self {
            frame_reader: crate::gateway_frame_reader::GatewayFrameReader::default(),
            stream: tokio_rustls::TlsStream::Server(stream),
            timeout,
            pending_reply_timeout: None,
        }
    }

    /// Read-only progress for a deterministic partial-frame integration barrier.
    #[cfg(feature = "itest-fingerprint")]
    #[doc(hidden)]
    #[must_use]
    pub fn frame_progress_for_test(&mut self) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
        self.frame_reader.progress_probe()
    }
    /// Retain the live TLS object for channel-bound custody RPC instead of splitting it.
    #[must_use]
    pub fn into_tls_stream(self) -> GatewayTcpTlsStream {
        self.stream
    }

    #[must_use]
    pub fn split(self) -> (ReadHalf<GatewayTcpTlsStream>, WriteHalf<GatewayTcpTlsStream>) {
        tokio::io::split(self.stream)
    }
}

impl GatewaySessionFrameSink for QuicGatewayBidiStream {
    fn custody_exporter(&self, nonce: &[u8; 32]) -> Result<[u8; 32], TransportError> {
        crate::custody_quic_exporter(&self.connection, nonce)
    }
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> GatewaySessionFrameFuture<'a, ()> {
        Box::pin(async move {
            let timeout = frame_io_timeout(self.timeout, frame.len());
            self.pending_reply_timeout = (timeout > self.timeout).then_some(timeout);
            tokio::time::timeout(timeout, write_quic_raw_frame(&mut self.send, frame))
                .await
                .map_err(|error| TransportError::Quic(format!("{error}; detail={error:?}")))?
        })
    }

    fn finish(&mut self) -> Result<(), TransportError> {
        quinn::SendStream::finish(&mut self.send)
            .map_err(|error| TransportError::Quic(format!("{error}; detail={error:?}")))
    }
}

impl GatewaySessionFrameSource for QuicGatewayBidiStream {
    fn recv_idle_custody_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            self.frame_reader
                .idle(
                    &mut self.recv,
                    ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES,
                    self.timeout,
                )
                .await
        })
    }

    fn recv_custody_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            self.frame_reader
                .timed(
                    &mut self.recv,
                    ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES,
                    self.timeout,
                )
                .await
                .map_err(|error| {
                    if let TransportError::Io(io) = &error
                        && let Some(read) = io
                            .get_ref()
                            .and_then(|source| source.downcast_ref::<quinn::ReadError>())
                    {
                        return crate::quic_errors::read(read);
                    }
                    error
                })
        })
    }
    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            let timeout = self.pending_reply_timeout.take().unwrap_or(self.timeout);
            self.frame_reader.timed(&mut self.recv, MAX_QUIC_FRAME_BYTES, timeout).await.map_err(
                |error| {
                    if let TransportError::Io(io) = &error
                        && let Some(read) = io
                            .get_ref()
                            .and_then(|source| source.downcast_ref::<quinn::ReadError>())
                    {
                        return crate::quic_errors::read(read);
                    }
                    error
                },
            )
        })
    }
    fn recv_idle_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            self.frame_reader
                .idle(&mut self.recv, MAX_QUIC_FRAME_BYTES, self.timeout)
                .await
                .map_err(|error| {
                    if let TransportError::Io(io) = &error
                        && let Some(read) = io
                            .get_ref()
                            .and_then(|source| source.downcast_ref::<quinn::ReadError>())
                    {
                        return crate::quic_errors::read(read);
                    }
                    error
                })
        })
    }
}

impl GatewaySessionFrameSink for TcpTlsGatewayBidiStream {
    fn verify_custody_certificate_pin(&self, expected: &str) -> Result<(), TransportError> {
        crate::verify_custody_peer_certificate(&self.stream, expected)
    }
    fn custody_exporter(&self, nonce: &[u8; 32]) -> Result<[u8; 32], TransportError> {
        crate::custody_tcp_exporter(&self.stream, nonce)
    }
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> GatewaySessionFrameFuture<'a, ()> {
        Box::pin(async move {
            let timeout = frame_io_timeout(self.timeout, frame.len());
            self.pending_reply_timeout = (timeout > self.timeout).then_some(timeout);
            tokio::time::timeout(timeout, write_tcp_raw_frame(&mut self.stream, frame))
                .await
                .map_err(|error| {
                    TransportError::Io(io::Error::new(io::ErrorKind::TimedOut, error))
                })?
        })
    }

    fn finish(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}

impl GatewaySessionFrameSource for TcpTlsGatewayBidiStream {
    fn recv_idle_custody_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            self.frame_reader
                .idle(
                    &mut self.stream,
                    ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES,
                    self.timeout,
                )
                .await
        })
    }

    fn recv_custody_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            self.frame_reader
                .timed(
                    &mut self.stream,
                    ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES,
                    self.timeout,
                )
                .await
        })
    }
    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            let timeout = self.pending_reply_timeout.take().unwrap_or(self.timeout);
            self.frame_reader.timed(&mut self.stream, MAX_QUIC_FRAME_BYTES, timeout).await
        })
    }
    fn recv_idle_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            self.frame_reader.idle(&mut self.stream, MAX_QUIC_FRAME_BYTES, self.timeout).await
        })
    }
}

impl GatewaySessionFrameSink for quinn::SendStream {
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> GatewaySessionFrameFuture<'a, ()> {
        Box::pin(async move { write_quic_raw_frame(self, frame).await })
    }

    fn finish(&mut self) -> Result<(), TransportError> {
        quinn::SendStream::finish(self)
            .map_err(|error| TransportError::Quic(format!("{error}; detail={error:?}")))
    }
}

impl GatewaySessionFrameSource for quinn::RecvStream {
    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move { read_quic_raw_frame(self).await })
    }
}

/// A public client's receive half whose frame reads are charged to the gateway's inbound frame
/// budget under the client's source key.
pub struct IngressFrameSource<S> {
    inner: S,
    charge: crate::IngressCharge,
}

impl<S> IngressFrameSource<S> {
    #[must_use]
    pub fn new(inner: S, charge: crate::IngressCharge) -> Self {
        Self { inner, charge }
    }
}

impl GatewaySessionFrameSource for IngressFrameSource<quinn::RecvStream> {
    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            crate::read_ingress_quic_frame(&mut self.inner, MAX_QUIC_FRAME_BYTES, &self.charge)
                .await
        })
    }
}

impl GatewaySessionFrameSource for IngressFrameSource<ReadHalf<GatewayTcpTlsStream>> {
    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            crate::read_ingress_stream_frame(&mut self.inner, MAX_QUIC_FRAME_BYTES, &self.charge)
                .await
        })
    }
}

impl GatewaySessionFrameSink for WriteHalf<GatewayTcpTlsStream> {
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> GatewaySessionFrameFuture<'a, ()> {
        Box::pin(async move { write_tcp_raw_frame(self, frame).await })
    }

    fn finish(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}

impl GatewaySessionFrameSink for GatewayTcpTlsStream {
    fn custody_exporter(&self, nonce: &[u8; 32]) -> Result<[u8; 32], TransportError> {
        crate::custody_tcp_exporter(self, nonce)
    }
    fn verify_custody_certificate_pin(&self, expected: &str) -> Result<(), TransportError> {
        crate::verify_custody_peer_certificate(self, expected)
    }
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> GatewaySessionFrameFuture<'a, ()> {
        Box::pin(async move { write_tcp_raw_frame(self, frame).await })
    }
    fn finish(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}
impl GatewaySessionFrameSource for GatewayTcpTlsStream {
    fn recv_custody_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move { crate::read_custody_tcp_frame(self).await })
    }
    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move { read_tcp_raw_frame(self).await })
    }
}

impl GatewaySessionFrameSource for ReadHalf<GatewayTcpTlsStream> {
    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move { read_tcp_raw_frame(self).await })
    }
}

/// # Errors
/// Returns an error when serialization fails or the frame cannot be written to the transport.
pub async fn write_gateway_session_json<T>(
    sink: &mut (impl GatewaySessionFrameSink + ?Sized),
    value: &T,
) -> Result<(), TransportError>
where
    T: serde::Serialize,
{
    let body = serde_json::to_vec(value)?;
    sink.send_frame(&body).await
}

/// # Errors
/// Returns an error when the frame cannot be read or the JSON payload cannot be decoded.
pub async fn read_gateway_session_json<T>(
    source: &mut (impl GatewaySessionFrameSource + ?Sized),
) -> Result<T, TransportError>
where
    T: serde::de::DeserializeOwned,
{
    let body = source.recv_frame().await?;
    Ok(ramflux_protocol::parse_i_json(&body)?)
}
/// # Errors
/// Returns an error when the frame cannot be serialized or written to the QUIC stream.
pub async fn write_quic_json_frame<T>(
    send: &mut quinn::SendStream,
    value: &T,
) -> Result<(), TransportError>
where
    T: serde::Serialize,
{
    write_gateway_session_json(send, value).await?;
    GatewaySessionFrameSink::finish(send)?;
    Ok(())
}

/// # Errors
/// Returns an error when the frame cannot be serialized or written to the QUIC stream.
pub async fn write_quic_json_message<T>(
    send: &mut quinn::SendStream,
    value: &T,
) -> Result<(), TransportError>
where
    T: serde::Serialize,
{
    let body = serde_json::to_vec(value)?;
    write_quic_raw_frame(send, &body).await
}

/// # Errors
/// Returns an error when the QUIC stream frame is malformed, too large, or invalid JSON.
pub async fn read_quic_json_frame<T>(recv: &mut quinn::RecvStream) -> Result<T, TransportError>
where
    T: serde::de::DeserializeOwned,
{
    let body = read_quic_raw_frame(recv).await?;
    Ok(ramflux_protocol::parse_i_json(&body)?)
}

pub(crate) async fn read_quic_json_frame_limited<T>(
    recv: &mut quinn::RecvStream,
    limit: usize,
) -> Result<T, TransportError>
where
    T: serde::de::DeserializeOwned,
{
    let body = read_quic_raw_frame_limited(recv, limit).await?;
    Ok(ramflux_protocol::parse_i_json(&body)?)
}

pub(crate) async fn write_quic_raw_frame(
    send: &mut quinn::SendStream,
    frame: &[u8],
) -> Result<(), TransportError> {
    let len = u32::try_from(frame.len())
        .map_err(|_error| TransportError::FrameTooLarge { len: frame.len() })?;
    send.write_all(&len.to_be_bytes()).await.map_err(|error| crate::quic_errors::write(&error))?;
    send.write_all(frame).await.map_err(|error| crate::quic_errors::write(&error))?;
    Ok(())
}

pub(crate) async fn read_quic_raw_frame(
    recv: &mut quinn::RecvStream,
) -> Result<Vec<u8>, TransportError> {
    read_quic_raw_frame_limited(recv, MAX_QUIC_FRAME_BYTES).await
}

pub(crate) async fn read_quic_raw_frame_limited(
    recv: &mut quinn::RecvStream,
    limit: usize,
) -> Result<Vec<u8>, TransportError> {
    tracing::trace!("quinn QUIC reading JSON frame length");
    let mut len_bytes = [0_u8; 4];
    recv.read_exact(&mut len_bytes).await.map_err(|error| match error {
        quinn::ReadExactError::ReadError(error) => crate::quic_errors::read(&error),
        quinn::ReadExactError::FinishedEarly(size) => TransportError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("gateway frame ended after {size} bytes"),
        )),
    })?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > limit.min(ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES) {
        return Err(TransportError::FrameTooLarge { len });
    }
    tracing::trace!(len, "quinn QUIC reading JSON frame body");
    let mut body = vec![0_u8; len];
    recv.read_exact(&mut body).await.map_err(|error| match error {
        quinn::ReadExactError::ReadError(error) => crate::quic_errors::read(&error),
        quinn::ReadExactError::FinishedEarly(size) => TransportError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("gateway frame ended after {size} of {len} bytes"),
        )),
    })?;
    Ok(body)
}

const MAX_COALESCED_TCP_FRAME_BYTES: usize = 262_144;

async fn write_tcp_raw_frame<W>(send: &mut W, frame: &[u8]) -> Result<(), TransportError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let header = encode_tcp_raw_frame_header(frame)?;
    if frame.len() <= MAX_COALESCED_TCP_FRAME_BYTES {
        let mut combined = Vec::with_capacity(header.len().saturating_add(frame.len()));
        combined.extend_from_slice(&header);
        combined.extend_from_slice(frame);
        send.write_all(&combined).await.map_err(TransportError::Io)?;
    } else {
        send.write_all(&header).await.map_err(TransportError::Io)?;
        send.write_all(frame).await.map_err(TransportError::Io)?;
    }
    send.flush().await.map_err(TransportError::Io)
}

#[cfg(feature = "test-support")]
/// Encode a gateway session frame using the TCP-TLS four-byte length prefix.
///
/// # Errors
/// Returns an error when the frame length cannot fit in the wire header.
pub fn encode_gateway_session_frame_for_test(frame: &[u8]) -> Result<Vec<u8>, TransportError> {
    encode_tcp_raw_frame(frame)
}

#[cfg(feature = "test-support")]
fn encode_tcp_raw_frame(frame: &[u8]) -> Result<Vec<u8>, TransportError> {
    let header = encode_tcp_raw_frame_header(frame)?;
    let capacity = frame
        .len()
        .checked_add(header.len())
        .ok_or(TransportError::FrameTooLarge { len: frame.len() })?;
    let mut encoded = Vec::with_capacity(capacity);
    encoded.extend_from_slice(&header);
    encoded.extend_from_slice(frame);
    Ok(encoded)
}

fn encode_tcp_raw_frame_header(frame: &[u8]) -> Result<[u8; 4], TransportError> {
    let len = u32::try_from(frame.len())
        .map_err(|_error| TransportError::FrameTooLarge { len: frame.len() })?;
    Ok(len.to_be_bytes())
}

async fn read_tcp_raw_frame<R>(recv: &mut R) -> Result<Vec<u8>, TransportError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut len_bytes = [0_u8; 4];
    recv.read_exact(&mut len_bytes).await.map_err(TransportError::Io)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_QUIC_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge { len });
    }
    let mut body = vec![0_u8; len];
    recv.read_exact(&mut body).await.map_err(TransportError::Io)?;
    Ok(body)
}

fn decode_quic_gateway_response<T>(response: GatewayQuicResponse) -> Result<T, TransportError>
where
    T: serde::de::DeserializeOwned,
{
    if (200..300).contains(&response.status) {
        Ok(serde_json::from_value(response.body)?)
    } else {
        Err(TransportError::Quic(format!(
            "gateway QUIC status {}: {}",
            response.status, response.body
        )))
    }
}

#[cfg(test)]
mod relay_client_quic_config_tests {
    use super::RelayClientQuicConfig;
    use std::io::Write as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn handshake_context_preserves_tls_and_availability_classification() -> TestResult {
        let peer = "127.0.0.1:17447".parse()?;
        let tls = quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::crypto(42),
            frame_type: None,
            reason: bytes::Bytes::new(),
        });
        for (cause, is_tls) in [(tls, true), (quinn::ConnectionError::TimedOut, false)] {
            let error = super::handshake_error(&cause, peer, "ramflux-relay");
            assert_eq!(error.is_tls_failure(), is_tls);
            assert!(matches!(
                &error,
                crate::TransportError::Tls(_) | crate::TransportError::Quic(_)
            ));
            let message = error.to_string();
            for field in ["phase=handshake", "peer=127.0.0.1:17447", "server_name=ramflux-relay"] {
                assert!(message.contains(field), "{message}");
            }
            assert!(message.contains(&cause.to_string()), "{message}");
        }
        Ok(())
    }

    fn temp_ca_file() -> Result<ramflux_test_support::TestPath, std::io::Error> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let path = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!("ramflux-relay-client-ca-{}-{nanos}.pem", std::process::id()));
        let mut file = std::fs::File::create(&path)?;
        file.write_all(b"-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n")?;
        Ok(path)
    }

    #[test]
    fn accepts_valid_parameters() -> TestResult {
        let ca = temp_ca_file()?;
        let config = RelayClientQuicConfig::new("127.0.0.1:17447", " ramflux-relay ", &ca)?;
        assert_eq!(config.peer_addr.port(), 17447);
        assert_eq!(config.server_name, "ramflux-relay");
        assert_eq!(config.ca_cert, ca);
        Ok(())
    }

    #[test]
    fn rejects_malformed_peer_address() -> TestResult {
        let ca = temp_ca_file()?;
        assert!(RelayClientQuicConfig::new("not-an-address", "ramflux-relay", &ca).is_err());
        assert!(RelayClientQuicConfig::new("", "ramflux-relay", &ca).is_err());
        Ok(())
    }

    #[test]
    fn rejects_empty_server_name() -> TestResult {
        let ca = temp_ca_file()?;
        assert!(RelayClientQuicConfig::new("127.0.0.1:17447", "   ", &ca).is_err());
        Ok(())
    }

    #[test]
    fn rejects_missing_ca_certificate() {
        assert!(
            RelayClientQuicConfig::new(
                "127.0.0.1:17447",
                "ramflux-relay",
                "/nonexistent/relay-client-ca.pem",
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Raw(Vec<u8>);
    impl GatewaySessionFrameSource for Raw {
        fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
            Box::pin(async { Ok(std::mem::take(&mut self.0)) })
        }
    }
    #[tokio::test]
    async fn duplicate_publication_fields_are_rejected_before_value_normalization() {
        let mut source=Raw(br#"{"method":"POST","path":"/mvp2/device-set","body":{"record":{"device_set_epoch":1,"device_set_epoch":2}}}"#.to_vec());
        assert!(
            read_gateway_session_json::<serde_json::Value>(&mut source).await.is_err(),
            "duplicate signed publication field survived ingress"
        );
        let mut source=Raw(br#"{"method":"POST","path":"/mvp2/device-set","body":{"record":{"device_set_epoch":1}}}"#.to_vec());
        assert!(
            read_gateway_session_json::<serde_json::Value>(&mut source).await.is_ok(),
            "strict positive publication control was rejected"
        );
    }

    struct WriteCounter {
        buf: Vec<u8>,
        writes: usize,
    }

    impl AsyncWrite for WriteCounter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.writes = self.writes.saturating_add(1);
            self.buf.extend_from_slice(data);
            std::task::Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn write_tcp_raw_frame_coalesces_small_frames_and_splits_oversized_frames() {
        let small = vec![0x5a_u8; 1024];
        let mut sink = WriteCounter { buf: Vec::new(), writes: 0 };
        tokio::time::timeout(Duration::from_secs(2), write_tcp_raw_frame(&mut sink, &small))
            .await
            .expect("test: write_tcp_raw_frame timed out")
            .expect("test: write small frame");
        assert_eq!(sink.writes, 1, "small TCP-TLS frame should emit one write_all call");
        let mut cursor = std::io::Cursor::new(sink.buf);
        let decoded = tokio::time::timeout(Duration::from_secs(2), read_tcp_raw_frame(&mut cursor))
            .await
            .expect("test: read_tcp_raw_frame timed out")
            .expect("test: decode small frame");
        assert_eq!(decoded, small, "coalesced frame body mismatch");

        let large = vec![0xa5_u8; MAX_COALESCED_TCP_FRAME_BYTES + 1];
        let mut large_sink = WriteCounter { buf: Vec::new(), writes: 0 };
        tokio::time::timeout(Duration::from_secs(2), write_tcp_raw_frame(&mut large_sink, &large))
            .await
            .expect("test: write_tcp_raw_frame large timed out")
            .expect("test: write large frame");
        assert_eq!(
            large_sink.writes, 2,
            "frames above coalescing threshold must not allocate combined buffer"
        );
        let mut large_cursor = std::io::Cursor::new(large_sink.buf);
        let decoded_large =
            tokio::time::timeout(Duration::from_secs(2), read_tcp_raw_frame(&mut large_cursor))
                .await
                .expect("test: read_tcp_raw_frame large timed out")
                .expect("test: decode large frame");
        assert_eq!(decoded_large, large, "split large frame body mismatch");
    }
}
