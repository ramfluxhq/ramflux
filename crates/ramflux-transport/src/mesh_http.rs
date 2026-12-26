// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::perf_metrics::{
    record_mesh_client_connect, record_mesh_client_exchange, record_mesh_client_pool_hit,
    record_mesh_client_pool_idle_eviction, record_mesh_client_pool_miss,
    record_mesh_client_request, record_mesh_client_tls_handshake,
};
use crate::tls_config::{mesh_client_config, mesh_client_config_with_pem_roots};
use crate::{MeshHttpRequest, MeshTlsConfig, MeshTlsServerStream, TransportError};

mod raw;
pub use raw::{MAX_RAW_MESH_BODY_BYTES, RawMeshPost, RawMeshResponse};

#[derive(Clone, Copy)]
struct MeshHttpTimeouts {
    connect: Duration,
    total: Duration,
    /// Absolute cap over connect, TLS handshake, every read and write, and retries.
    deadline: Option<Instant>,
}

impl MeshHttpTimeouts {
    const DEFAULT: Self =
        Self { connect: Duration::from_secs(5), total: Duration::from_secs(30), deadline: None };

    const fn with_deadline(self, deadline: Instant) -> Self {
        Self { deadline: Some(deadline), ..self }
    }
}

/// Hostname resolution hook. Production uses the system resolver; tests inject a stalled one.
/// The second argument is the request's absolute deadline, when it has one.
type MeshResolver =
    Arc<dyn Fn(&str, Option<Instant>) -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;

/// Default cap on resolver threads alive at once, across all clients in the process.
const DEFAULT_RESOLVER_CAPACITY: u64 = 16;

/// Fixed-capacity pool of resolver workers. There is no queue: a lookup either takes a free
/// slot and gets its own worker thread, or is refused at once with
/// [`TransportError::BackpressureRejected`]. A slot is owned by the worker thread and returns to
/// the pool only when that thread's resolver call has actually returned, so a stalled,
/// non-cancellable OS resolver keeps holding its slot after the request has timed out.
struct ResolverPool {
    capacity: u64,
    in_flight: std::sync::atomic::AtomicU64,
}

/// Capacity owned by one resolver worker; dropped when the worker exits.
struct ResolverSlot(Arc<ResolverPool>);

impl ResolverPool {
    fn new(capacity: u64) -> Arc<Self> {
        Arc::new(Self { capacity, in_flight: std::sync::atomic::AtomicU64::new(0) })
    }

    fn shared() -> &'static Arc<Self> {
        static SHARED: std::sync::OnceLock<Arc<ResolverPool>> = std::sync::OnceLock::new();
        SHARED.get_or_init(|| Self::new(DEFAULT_RESOLVER_CAPACITY))
    }

    fn acquire(self: &Arc<Self>) -> Result<ResolverSlot, TransportError> {
        use std::sync::atomic::Ordering;
        self.in_flight
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                (held < self.capacity).then_some(held + 1)
            })
            .map(|_| ResolverSlot(Arc::clone(self)))
            .map_err(|held| TransportError::BackpressureRejected {
                capacity: self.capacity,
                in_flight: held,
            })
    }
}

impl Drop for ResolverSlot {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

fn system_resolve(endpoint: &str) -> std::io::Result<Vec<SocketAddr>> {
    endpoint.to_socket_addrs().map(Iterator::collect)
}

/// Resolves `endpoint` inside the request's absolute bound. Without a deadline it resolves
/// inline. With one, the resolver runs on a detached helper thread that owns only its endpoint
/// string and result sender; the caller waits at most the remaining time, so a stalled resolver
/// ends the request at the deadline and the helper exits whenever the OS resolver returns.
fn resolve_mesh_endpoint(
    endpoint: &str,
    timeouts: MeshHttpTimeouts,
    resolver: Option<&MeshResolver>,
    pool: Option<&Arc<ResolverPool>>,
) -> Result<Vec<SocketAddr>, TransportError> {
    let bad =
        |source: std::io::Error| TransportError::Http(format!("bad endpoint {endpoint}: {source}"));
    if timeouts.deadline.is_none() {
        return match resolver {
            Some(resolver) => resolver(endpoint, None),
            None => system_resolve(endpoint),
        }
        .map_err(bad);
    }
    let remaining = bounded_io_timeout(timeouts, Duration::MAX)?;
    // Taken before the spawn and moved into the worker, so it is released by the worker's exit.
    let slot = pool.unwrap_or_else(|| ResolverPool::shared()).acquire()?;
    let deadline = timeouts.deadline;
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
    let owned = endpoint.to_owned();
    let resolver = resolver.cloned();
    std::thread::Builder::new().name("mesh-http-dns".into()).spawn(move || {
        let addrs = match &resolver {
            Some(resolver) => resolver(&owned, deadline),
            None => system_resolve(&owned),
        };
        // The caller may have timed out and dropped the receiver; that is not an error.
        let _ignored = done_tx.send(addrs);
        drop(slot);
    })?;
    match done_rx.recv_timeout(remaining) {
        Ok(addrs) => addrs.map_err(bad),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "mesh HTTP DNS resolution exceeded the request deadline",
            )))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(TransportError::Http(format!("bad endpoint {endpoint}: resolver ended")))
        }
    }
}

/// Caps one socket operation at `per_io`, and at the remaining time when a deadline is set.
/// Fails with `TimedOut` once the deadline has passed, so no zero-length socket timeout is set.
fn bounded_io_timeout(timeouts: MeshHttpTimeouts, per_io: Duration) -> std::io::Result<Duration> {
    let Some(deadline) = timeouts.deadline else {
        return Ok(per_io);
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "mesh HTTP request deadline exceeded",
        ));
    }
    Ok(remaining.min(per_io))
}

/// TCP socket that re-arms its timeouts from the absolute request deadline before every read
/// and write. rustls drives handshakes and reads through several socket calls, so a deadline
/// checked only between those calls would let a trickling peer hold them open indefinitely.
pub(crate) struct DeadlineSocket {
    tcp: TcpStream,
    deadline: Option<Instant>,
    io_timeout: Duration,
}

impl DeadlineSocket {
    pub(crate) fn until(tcp: TcpStream, deadline: Instant) -> Self {
        Self::new(tcp, MeshHttpTimeouts::DEFAULT.with_deadline(deadline))
    }

    fn new(tcp: TcpStream, timeouts: MeshHttpTimeouts) -> Self {
        Self { tcp, deadline: timeouts.deadline, io_timeout: timeouts.total }
    }

    /// Installs one request's complete timeout policy. A pooled socket outlives the request
    /// that last armed it, so the no-deadline case must reset the kernel timeouts too.
    fn install(&mut self, timeouts: MeshHttpTimeouts) {
        self.deadline = timeouts.deadline;
        self.io_timeout = timeouts.total;
    }

    fn arm(
        &self,
        set: fn(&TcpStream, Option<Duration>) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let Some(deadline) = self.deadline else {
            // No deadline: re-arm the ordinary policy instead of inheriting whatever an earlier
            // request left on this pooled socket.
            return set(&self.tcp, Some(self.io_timeout));
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "mesh HTTP request deadline exceeded",
            ));
        }
        set(&self.tcp, Some(remaining.min(self.io_timeout)))
    }
}

impl DeadlineSocket {
    /// The kernel reports an expired socket timeout as `WouldBlock` on most platforms. When the
    /// request deadline is what armed it, surface the same `TimedOut` as the pre-check does.
    fn deadline_error(&self, result: std::io::Result<usize>) -> std::io::Result<usize> {
        match result {
            Err(error)
                if self.deadline.is_some()
                    && matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
            {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "mesh HTTP request deadline exceeded",
                ))
            }
            other => other,
        }
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm(TcpStream::set_read_timeout)?;
        let read = self.tcp.read(buf);
        self.deadline_error(read)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm(TcpStream::set_write_timeout)?;
        let written = self.tcp.write(buf);
        self.deadline_error(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

pub(crate) const fn mesh_http_post_worst_case_timeout() -> Duration {
    MeshHttpTimeouts::DEFAULT.connect.saturating_add(MeshHttpTimeouts::DEFAULT.total)
}

#[derive(Clone, Copy)]
struct MeshHttpClientRequest<'a> {
    signed_envelope: bool,
    method: &'a str,
    endpoint: &'a str,
    path: &'a str,
    tls: &'a MeshTlsConfig,
    server_name: &'a str,
    peer_ca_pems: Option<&'a [String]>,
    body: Option<&'a [u8]>,
    timeouts: MeshHttpTimeouts,
    resolver: Option<&'a MeshResolver>,
    resolver_pool: Option<&'a Arc<ResolverPool>>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct MeshHttpPoolKey {
    endpoint: String,
    server_name: String,
    tls_identity_fingerprint: String,
    root_mode: String,
}

struct MeshHttpPooledConnection {
    stream: rustls::StreamOwned<rustls::ClientConnection, DeadlineSocket>,
    created_at: Instant,
}

#[derive(Clone)]
pub struct MeshHttpClient {
    pool: Arc<Mutex<HashMap<MeshHttpPoolKey, Vec<MeshHttpPooledConnection>>>>,
    max_idle_per_peer: usize,
    max_lifetime: Duration,
    resolver: Option<MeshResolver>,
    resolver_pool: Option<Arc<ResolverPool>>,
}

const DEFAULT_MAX_IDLE_PER_PEER: usize = 128;
const DEFAULT_MAX_LIFETIME: Duration = Duration::from_mins(5);

impl Default for MeshHttpClient {
    fn default() -> Self {
        Self {
            pool: Arc::new(Mutex::new(HashMap::new())),
            max_idle_per_peer: configured_max_idle_per_peer(),
            max_lifetime: DEFAULT_MAX_LIFETIME,
            resolver: None,
            resolver_pool: None,
        }
    }
}

impl MeshHttpClient {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Test constructor: replaces the system resolver so a test can stall or count lookups.
    #[cfg(test)]
    fn with_resolver(mut self, resolver: MeshResolver, pool: Arc<ResolverPool>) -> Self {
        self.resolver = Some(resolver);
        self.resolver_pool = Some(pool);
        self
    }

    /// # Errors
    /// Returns an error when the JSON request cannot be encoded, the TLS/HTTP
    /// exchange fails, or the response cannot be decoded.
    pub fn post_json<T, R>(
        &self,
        endpoint: &str,
        path: &str,
        tls: &MeshTlsConfig,
        server_name: &str,
        value: &T,
    ) -> Result<R, TransportError>
    where
        T: serde::Serialize,
        R: serde::de::DeserializeOwned,
    {
        let body = serde_json::to_vec(value)?;
        let response = self.json_request(MeshHttpClientRequest {
            signed_envelope: false,
            method: "POST",
            endpoint,
            path,
            tls,
            server_name,
            peer_ca_pems: None,
            body: Some(&body),
            timeouts: MeshHttpTimeouts::DEFAULT,
            resolver: None,
            resolver_pool: None,
        })?;
        Ok(ramflux_protocol::parse_i_json(&response)?)
    }

    /// # Errors
    /// Returns an error when the TLS/HTTP exchange or JSON codec fails.
    pub fn get_json<R>(
        &self,
        endpoint: &str,
        path: &str,
        tls: &MeshTlsConfig,
        server_name: &str,
    ) -> Result<R, TransportError>
    where
        R: serde::de::DeserializeOwned,
    {
        let response = self.json_request(MeshHttpClientRequest {
            signed_envelope: false,
            method: "GET",
            endpoint,
            path,
            tls,
            server_name,
            peer_ca_pems: None,
            body: None,
            timeouts: MeshHttpTimeouts::DEFAULT,
            resolver: None,
            resolver_pool: None,
        })?;
        Ok(ramflux_protocol::parse_i_json(&response)?)
    }

    /// # Errors
    /// Returns an error when the JSON request cannot be encoded, the peer CA root cannot be loaded,
    /// the TLS/HTTP exchange fails, or the response cannot be decoded.
    #[allow(clippy::too_many_arguments)]
    pub fn post_json_with_peer_ca_pems<T, R>(
        &self,
        endpoint: &str,
        path: &str,
        tls: &MeshTlsConfig,
        server_name: &str,
        peer_ca_pems: &[String],
        value: &T,
    ) -> Result<R, TransportError>
    where
        T: serde::Serialize,
        R: serde::de::DeserializeOwned,
    {
        let body = serde_json::to_vec(value)?;
        let response = self.json_request(MeshHttpClientRequest {
            signed_envelope: false,
            method: "POST",
            endpoint,
            path,
            tls,
            server_name,
            peer_ca_pems: Some(peer_ca_pems),
            body: Some(&body),
            timeouts: MeshHttpTimeouts::DEFAULT,
            resolver: None,
            resolver_pool: None,
        })?;
        Ok(ramflux_protocol::parse_i_json(&response)?)
    }

    /// Deliver a node-signed envelope with server TLS authentication and no client certificate.
    /// The pinned server roots and the server service name are still verified.
    /// # Errors
    /// Serialization, pinned server authentication, transport or response decoding failure.
    pub fn post_signed_federation_envelope<T: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        endpoint: &str,
        tls: &MeshTlsConfig,
        peer_ca_pems: &[String],
        value: &T,
    ) -> Result<R, TransportError> {
        let body = serde_json::to_vec(value)?;
        let response = self.json_request(MeshHttpClientRequest {
            signed_envelope: true,
            method: "POST",
            endpoint,
            path: "/s8/federation/envelope",
            tls,
            server_name: "ramflux-federation",
            peer_ca_pems: Some(peer_ca_pems),
            body: Some(&body),
            timeouts: MeshHttpTimeouts::DEFAULT,
            resolver: None,
            resolver_pool: None,
        })?;
        Ok(ramflux_protocol::parse_i_json(&response)?)
    }

    /// Same as [`Self::post_json`], but every connect, handshake, read, write and retry is
    /// bounded by one absolute `deadline`.
    ///
    /// # Errors
    /// Returns a `TimedOut` I/O error once the deadline passes, or another error when the
    /// JSON codec or the TLS/HTTP exchange fails.
    #[allow(clippy::too_many_arguments)]
    pub fn post_json_with_deadline<T, R>(
        &self,
        endpoint: &str,
        path: &str,
        tls: &MeshTlsConfig,
        server_name: &str,
        value: &T,
        deadline: Instant,
    ) -> Result<R, TransportError>
    where
        T: serde::Serialize,
        R: serde::de::DeserializeOwned,
    {
        let body = serde_json::to_vec(value)?;
        let response = self.json_request(MeshHttpClientRequest {
            signed_envelope: false,
            method: "POST",
            endpoint,
            path,
            tls,
            server_name,
            peer_ca_pems: None,
            body: Some(&body),
            timeouts: MeshHttpTimeouts::DEFAULT.with_deadline(deadline),
            resolver: None,
            resolver_pool: None,
        })?;
        Ok(ramflux_protocol::parse_i_json(&response)?)
    }

    fn json_request(&self, request: MeshHttpClientRequest<'_>) -> Result<Vec<u8>, TransportError> {
        let request = MeshHttpClientRequest {
            resolver: self.resolver.as_ref(),
            resolver_pool: self.resolver_pool.as_ref(),
            ..request
        };
        let endpoint = normalized_endpoint(request.endpoint);
        record_mesh_client_request();
        let mut key =
            mesh_http_pool_key(endpoint, request.server_name, request.tls, request.peer_ca_pems);
        if signed_envelope_request(&request) {
            key.root_mode.push_str("|signed-envelope");
        }
        let request_bytes =
            mesh_http_request_bytes(request.method, endpoint, request.path, request.body, true)?;
        let (mut connection, reused) = match self.checkout(&key) {
            Some(connection) => (connection, true),
            None => (new_mesh_http_connection(endpoint, &request)?, false),
        };
        let exchange = timed_mesh_http_exchange(&mut connection, &request_bytes, request.timeouts);
        match exchange {
            Ok(body) => {
                self.checkin(key, connection);
                Ok(body)
            }
            Err(error) if reused && !matches!(error, TransportError::HttpStatus { .. }) => {
                close_mesh_client_connection(connection);
                // The retry shares the same absolute deadline: its connect fails at once once
                // the deadline has passed, so a stale-connection retry cannot outlive the caller.
                let mut retry = new_mesh_http_connection(endpoint, &request)?;
                let body = timed_mesh_http_exchange(&mut retry, &request_bytes, request.timeouts)?;
                self.checkin(key, retry);
                Ok(body)
            }
            Err(error) => {
                close_mesh_client_connection(connection);
                Err(error)
            }
        }
    }

    fn checkout(&self, key: &MeshHttpPoolKey) -> Option<MeshHttpPooledConnection> {
        let mut pool = self.pool.lock().ok()?;
        let Some(connections) = pool.get_mut(key) else {
            record_mesh_client_pool_miss();
            return None;
        };
        let now = Instant::now();
        while let Some(connection) = connections.pop() {
            if now.duration_since(connection.created_at) <= self.max_lifetime {
                record_mesh_client_pool_hit();
                return Some(connection);
            }
            close_mesh_client_connection(connection);
        }
        record_mesh_client_pool_miss();
        None
    }

    fn checkin(&self, key: MeshHttpPoolKey, connection: MeshHttpPooledConnection) {
        let Ok(mut pool) = self.pool.lock() else {
            close_mesh_client_connection(connection);
            return;
        };
        let connections = pool.entry(key).or_default();
        if connections.len() < self.max_idle_per_peer {
            connections.push(connection);
        } else {
            record_mesh_client_pool_idle_eviction();
            close_mesh_client_connection(connection);
        }
    }
}

fn configured_max_idle_per_peer() -> usize {
    ramflux_core::environment::var("RAMFLUX_MESH_HTTP_MAX_IDLE_PER_PEER")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_MAX_IDLE_PER_PEER)
}

fn mesh_http_exchange(
    connection: &mut MeshHttpPooledConnection,
    request_bytes: &[u8],
    timeouts: MeshHttpTimeouts,
) -> Result<Vec<u8>, TransportError> {
    // Pooled sockets are reused across requests, so each exchange installs its own policy.
    connection.stream.sock.install(timeouts);
    connection.stream.write_all(request_bytes)?;
    connection.stream.flush()?;
    read_mesh_http_response(&mut connection.stream)
}

fn timed_mesh_http_exchange(
    connection: &mut MeshHttpPooledConnection,
    request_bytes: &[u8],
    timeouts: MeshHttpTimeouts,
) -> Result<Vec<u8>, TransportError> {
    let started = Instant::now();
    let result = mesh_http_exchange(connection, request_bytes, timeouts);
    record_mesh_client_exchange(started.elapsed());
    result
}

fn mesh_http_json_request(
    method: &str,
    endpoint: &str,
    path: &str,
    tls: &MeshTlsConfig,
    server_name: &str,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, TransportError> {
    mesh_http_json_request_with_timeouts(MeshHttpClientRequest {
        signed_envelope: false,
        method,
        endpoint,
        path,
        tls,
        server_name,
        peer_ca_pems: None,
        body,
        timeouts: MeshHttpTimeouts::DEFAULT,
        resolver: None,
        resolver_pool: None,
    })
}

fn mesh_http_json_request_status_body(
    request: MeshHttpClientRequest<'_>,
) -> Result<(u16, Vec<u8>), TransportError> {
    let endpoint = normalized_endpoint(request.endpoint);
    record_mesh_client_request();
    let mut connection = new_mesh_http_connection(endpoint, &request)?;
    let request_bytes =
        mesh_http_request_bytes(request.method, endpoint, request.path, request.body, false)?;
    connection.stream.sock.install(request.timeouts);
    connection.stream.write_all(&request_bytes)?;
    connection.stream.flush()?;
    let status_and_body = {
        let mut reader = BufReader::new(&mut connection.stream);
        read_mesh_http_status_and_body(&mut reader)
    };
    close_mesh_client_connection(connection);
    status_and_body
}

fn mesh_http_json_request_with_timeouts(
    request: MeshHttpClientRequest<'_>,
) -> Result<Vec<u8>, TransportError> {
    let endpoint = normalized_endpoint(request.endpoint);
    record_mesh_client_request();
    let mut connection = new_mesh_http_connection(endpoint, &request)?;
    let request_bytes =
        mesh_http_request_bytes(request.method, endpoint, request.path, request.body, false)?;
    let response = timed_mesh_http_exchange(&mut connection, &request_bytes, request.timeouts);
    close_mesh_client_connection(connection);
    response
}

fn new_mesh_http_connection(
    endpoint: &str,
    request: &MeshHttpClientRequest<'_>,
) -> Result<MeshHttpPooledConnection, TransportError> {
    let connect_started = Instant::now();
    let tcp =
        connect_mesh_tcp(endpoint, request.timeouts, request.resolver, request.resolver_pool)?;
    record_mesh_client_connect(connect_started.elapsed());
    let tls_server_name = rustls::pki_types::ServerName::try_from(request.server_name.to_owned())
        .map_err(|error| TransportError::InvalidDnsName(error.to_string()))?;
    let client_config = if signed_envelope_request(request) {
        crate::tls_config::signed_mesh_client_config(
            request.peer_ca_pems.ok_or(TransportError::NotAuthenticated)?,
        )?
    } else {
        match request.peer_ca_pems {
            Some(root_pems) => mesh_client_config_with_pem_roots(request.tls, root_pems)?,
            None => mesh_client_config(request.tls)?,
        }
    };
    let connection = rustls::ClientConnection::new(Arc::new(client_config), tls_server_name)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    let mut stream =
        rustls::StreamOwned::new(connection, DeadlineSocket::new(tcp, request.timeouts));
    while stream.conn.is_handshaking() {
        // Every socket call inside complete_io re-arms from the deadline, so a trickling peer
        // cannot hold the handshake past it.
        stream.conn.complete_io(&mut stream.sock)?;
    }
    record_mesh_client_tls_handshake();
    Ok(MeshHttpPooledConnection { stream, created_at: Instant::now() })
}

fn close_mesh_client_connection(mut connection: MeshHttpPooledConnection) {
    connection.stream.conn.send_close_notify();
    let _result = connection.stream.flush();
}

fn signed_envelope_request(request: &MeshHttpClientRequest<'_>) -> bool {
    request.signed_envelope
}

fn mesh_http_pool_key(
    endpoint: &str,
    server_name: &str,
    tls: &MeshTlsConfig,
    peer_ca_pems: Option<&[String]>,
) -> MeshHttpPoolKey {
    let root_mode = match peer_ca_pems {
        Some(pems) => format!("peer_ca:{}", stable_hash(&pems.join("\n"))),
        None => format!("local_ca:{}", tls.ca_cert.display()),
    };
    MeshHttpPoolKey {
        endpoint: endpoint.to_owned(),
        server_name: server_name.to_owned(),
        tls_identity_fingerprint: format!(
            "cert={};key={}",
            tls.service_cert.display(),
            tls.service_key.display()
        ),
        root_mode,
    }
}

fn stable_hash(value: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

fn write_mesh_response(
    stream: &mut MeshTlsServerStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), TransportError> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

/// # Errors
/// Returns an error when the TLS close notification cannot be flushed.
pub fn close_mesh_server_stream(stream: &mut MeshTlsServerStream) -> Result<(), TransportError> {
    stream.conn.send_close_notify();
    stream.flush()?;
    Ok(())
}

/// # Errors
/// Returns an error when the JSON request cannot be encoded, the TLS/HTTP
/// exchange fails, or the response cannot be decoded.
pub fn mesh_http_post_json<T, R>(
    endpoint: &str,
    path: &str,
    tls: &MeshTlsConfig,
    server_name: &str,
    value: &T,
) -> Result<R, TransportError>
where
    T: serde::Serialize,
    R: serde::de::DeserializeOwned,
{
    let body = serde_json::to_vec(value)?;
    let response = mesh_http_json_request("POST", endpoint, path, tls, server_name, Some(&body))?;
    Ok(ramflux_protocol::parse_i_json(&response)?)
}

/// POST JSON and return the HTTP status code plus the raw response body.
///
/// Unlike [`mesh_http_post_json`], this does not treat every 2xx status as success.
///
/// # Errors
/// Returns an error when the JSON request cannot be encoded or the TLS/HTTP exchange fails.
pub fn mesh_http_post_status_body<T>(
    endpoint: &str,
    path: &str,
    tls: &MeshTlsConfig,
    server_name: &str,
    value: &T,
) -> Result<(u16, Vec<u8>), TransportError>
where
    T: serde::Serialize,
{
    let body = serde_json::to_vec(value)?;
    mesh_http_json_request_status_body(MeshHttpClientRequest {
        signed_envelope: false,
        method: "POST",
        endpoint,
        path,
        tls,
        server_name,
        peer_ca_pems: None,
        body: Some(&body),
        timeouts: MeshHttpTimeouts::DEFAULT,
        resolver: None,
        resolver_pool: None,
    })
}

/// # Errors
/// Returns an error when the JSON request cannot be encoded, the peer CA root cannot be loaded,
/// the TLS/HTTP exchange fails, or the response cannot be decoded.
pub fn mesh_http_post_json_with_peer_ca_pems<T, R>(
    endpoint: &str,
    path: &str,
    tls: &MeshTlsConfig,
    server_name: &str,
    peer_ca_pems: &[String],
    value: &T,
) -> Result<R, TransportError>
where
    T: serde::Serialize,
    R: serde::de::DeserializeOwned,
{
    let body = serde_json::to_vec(value)?;
    let response = mesh_http_json_request_with_timeouts(MeshHttpClientRequest {
        signed_envelope: false,
        method: "POST",
        endpoint,
        path,
        tls,
        server_name,
        peer_ca_pems: Some(peer_ca_pems),
        body: Some(&body),
        timeouts: MeshHttpTimeouts::DEFAULT,
        resolver: None,
        resolver_pool: None,
    })?;
    Ok(ramflux_protocol::parse_i_json(&response)?)
}

fn endpoint_host_port(endpoint: &str) -> Result<(&str, u16), TransportError> {
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| TransportError::Http(format!("bad endpoint {endpoint}: missing port")))?;
    if host.is_empty() {
        return Err(TransportError::Http(format!("bad endpoint {endpoint}: missing host")));
    }
    let port = port
        .parse::<u16>()
        .map_err(|source| TransportError::Http(format!("bad endpoint {endpoint}: {source}")))?;
    Ok((host, port))
}

fn normalized_endpoint(endpoint: &str) -> &str {
    endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .unwrap_or(endpoint)
}

fn connect_mesh_tcp(
    endpoint: &str,
    timeouts: MeshHttpTimeouts,
    resolver: Option<&MeshResolver>,
    pool: Option<&Arc<ResolverPool>>,
) -> Result<TcpStream, TransportError> {
    let mut last_error = None;
    for addr in resolve_mesh_endpoint(endpoint, timeouts, resolver, pool)? {
        let connect_timeout = bounded_io_timeout(timeouts, timeouts.connect)?;
        match TcpStream::connect_timeout(&addr, connect_timeout) {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                let io_timeout = bounded_io_timeout(timeouts, timeouts.total)?;
                stream.set_read_timeout(Some(io_timeout))?;
                stream.set_write_timeout(Some(io_timeout))?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.map_or_else(
        || TransportError::Http(format!("bad endpoint {endpoint}: no addresses")),
        TransportError::Io,
    ))
}

fn mesh_http_request_bytes(
    method: &str,
    endpoint: &str,
    path: &str,
    body: Option<&[u8]>,
    keep_alive: bool,
) -> Result<Vec<u8>, TransportError> {
    if !path.starts_with('/') {
        return Err(TransportError::Http(format!("bad mesh path {path}: missing leading slash")));
    }
    let (host, port) = endpoint_host_port(endpoint)?;
    let body = body.unwrap_or_default();
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let headers = match method {
        "GET" => format!(
            "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: application/json\r\nConnection: {connection}\r\n\r\n"
        ),
        "POST" => format!(
            "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n",
            body.len()
        ),
        other => return Err(TransportError::Http(format!("unsupported HTTP method {other}"))),
    };
    let mut request = headers.into_bytes();
    request.extend_from_slice(body);
    Ok(request)
}

fn read_mesh_http_response(
    stream: &mut rustls::StreamOwned<rustls::ClientConnection, DeadlineSocket>,
) -> Result<Vec<u8>, TransportError> {
    let mut reader = BufReader::new(stream);
    read_mesh_http_response_from_reader(&mut reader)
}

fn read_mesh_http_status_and_body<R: BufRead>(
    reader: &mut R,
) -> Result<(u16, Vec<u8>), TransportError> {
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let mut parts = status_line.split_whitespace();
    let _version =
        parts.next().ok_or_else(|| TransportError::Http("missing HTTP version".to_owned()))?;
    let status_code =
        parts.next().ok_or_else(|| TransportError::Http("missing HTTP status code".to_owned()))?;
    let status: u16 =
        status_code.parse().map_err(|_| TransportError::Http("invalid HTTP status code".into()))?;
    let mut content_length = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed.strip_prefix("Content-Length:") {
            content_length =
                Some(value.trim().parse::<usize>().map_err(|source| {
                    TransportError::Http(format!("bad content length: {source}"))
                })?);
        }
    }
    let Some(content_length) = content_length else {
        return Err(TransportError::Http("missing response content length".to_owned()));
    };
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body)?;
    Ok((status, body))
}

fn read_mesh_http_response_from_reader<R: BufRead>(
    reader: &mut R,
) -> Result<Vec<u8>, TransportError> {
    let (status, body) = read_mesh_http_status_and_body(reader)?;
    if (200..300).contains(&status) {
        Ok(body)
    } else {
        Err(TransportError::HttpStatus {
            status,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }
}

/// # Errors
/// Returns an error when the TLS connection, HTTP exchange, or JSON codec fails.
pub fn mesh_http_get_json<R>(
    endpoint: &str,
    path: &str,
    tls: &MeshTlsConfig,
    server_name: &str,
) -> Result<R, TransportError>
where
    R: serde::de::DeserializeOwned,
{
    let response = mesh_http_json_request("GET", endpoint, path, tls, server_name, None)?;
    Ok(ramflux_protocol::parse_i_json(&response)?)
}

/// # Errors
/// Returns an error when the stream cannot be read or the request is malformed.
pub fn read_mesh_http_request<R: Read>(
    reader: &mut R,
) -> Result<Option<MeshHttpRequest>, TransportError> {
    read_mesh_http_request_limited(reader, usize::MAX)
}

/// As [`read_mesh_http_request`], refusing a declared body above `max_body` before allocating.
/// # Errors
/// Returns an error when the stream cannot be read, the request is malformed, or the body is
/// larger than `max_body`.
pub fn read_mesh_http_request_limited<R: Read>(
    reader: &mut R,
    max_body: usize,
) -> Result<Option<MeshHttpRequest>, TransportError> {
    let mut reader = BufReader::new(reader);
    let mut request_line = String::new();
    let bytes = reader.read_line(&mut request_line)?;
    if bytes == 0 {
        return Ok(None);
    }
    let mut parts = request_line.split_whitespace();
    let method =
        parts.next().ok_or_else(|| TransportError::Http("missing method".to_owned()))?.to_owned();
    let path =
        parts.next().ok_or_else(|| TransportError::Http("missing path".to_owned()))?.to_owned();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed.strip_prefix("Content-Length:") {
            content_length = value
                .trim()
                .parse()
                .map_err(|source| TransportError::Http(format!("bad content length: {source}")))?;
        }
    }
    if content_length > max_body {
        return Err(TransportError::Http("request body too large".to_owned()));
    }
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body)?;
    Ok(Some(MeshHttpRequest { method, path, body }))
}

/// # Errors
/// Returns an error when response serialization or socket writes fail.
pub fn write_mesh_json_response<T: serde::Serialize>(
    stream: &mut MeshTlsServerStream,
    status: &str,
    value: &T,
) -> Result<(), TransportError> {
    let body = serde_json::to_vec(value)?;
    write_mesh_response(stream, status, "application/json", &body)
}

/// # Errors
/// Returns an error when socket writes fail.
pub fn write_mesh_text_response(
    stream: &mut MeshTlsServerStream,
    status: &str,
    body: &str,
) -> Result<(), TransportError> {
    write_mesh_response(stream, status, "text/plain; charset=utf-8", body.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use std::path::Path;
    use std::process::Command;

    use crate::{MeshTlsConfig, MeshTlsServer, MeshTlsServerStream};
    use ramflux_protocol::ProtocolError;

    use super::{
        MeshHttpClient, MeshHttpClientRequest, MeshHttpTimeouts, MeshResolver, ResolverPool,
        connect_mesh_tcp, mesh_http_get_json, mesh_http_json_request_with_timeouts,
        mesh_http_pool_key, mesh_http_post_json, mesh_http_post_json_with_peer_ca_pems,
        mesh_http_request_bytes, read_mesh_http_request, read_mesh_http_response_from_reader,
        read_mesh_http_status_and_body, system_resolve, write_mesh_json_response,
    };

    fn assert_mesh_http_reader_rows(
        reader: impl Fn(
            &str,
            &MeshTlsConfig,
            &str,
            &[String],
        ) -> Result<serde_json::Value, crate::TransportError>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let cases = [
            (r#"{"outer":{"x_probe":null,"x_probe":null}}"#, Some("duplicate I-JSON member")),
            (r#"{"created_at":9007199254740992}"#, Some("unsafe exact JSON integer")),
            (r#"{"created_at":9007199254740991}"#, None),
        ];
        for (body, rejected_reason) in cases {
            let server_tls = test_mesh_tls_config(ca.path(), "router")?;
            let server = MeshTlsServer::bind("127.0.0.1:0", &server_tls)?;
            let endpoint = server.local_addr()?.to_string();
            let response_body = body.as_bytes().to_vec();
            let (server_done_tx, server_done_rx) = std::sync::mpsc::channel();
            let server_thread = thread::spawn(move || -> Result<(), String> {
                let result = (|| {
                    let mut accepted =
                        server.accept_authenticated().map_err(|error| error.to_string())?.stream;
                    accepted
                        .sock
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .map_err(|error| error.to_string())?;
                    accepted
                        .sock
                        .set_write_timeout(Some(Duration::from_secs(10)))
                        .map_err(|error| error.to_string())?;
                    read_mesh_http_request(&mut accepted)
                        .map_err(|error| error.to_string())?
                        .ok_or_else(|| "missing HTTP request".to_owned())?;
                    write!(
                        accepted,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        response_body.len()
                    )
                    .map_err(|error| error.to_string())?;
                    accepted.write_all(&response_body).map_err(|error| error.to_string())?;
                    accepted.flush().map_err(|error| error.to_string())
                })();
                let _ = server_done_tx.send(result.clone());
                result
            });
            let client_tls = test_mesh_tls_config(ca.path(), "gateway")?;
            let peer_roots = [std::fs::read_to_string(&server_tls.ca_cert)?];
            let result = reader(&endpoint, &client_tls, "ramflux-router", &peer_roots);
            match rejected_reason {
                Some(reason) => match result {
                    Err(crate::TransportError::Protocol(ProtocolError::IJson(source))) => {
                        assert!(source.to_string().contains(reason), "{source}");
                    }
                    other => return Err(format!("expected I-JSON rejection, got {other:?}").into()),
                },
                None => assert_eq!(
                    result?,
                    serde_json::json!({"created_at": 9_007_199_254_740_991_i64})
                ),
            }
            server_done_rx
                .recv_timeout(Duration::from_secs(10))
                .map_err(|error| {
                    format!("mesh response fixture did not finish within 10 seconds: {error}")
                })?
                .map_err(|error| format!("mesh response fixture failed: {error}"))?;
            server_thread.join().map_err(|_| "mesh response server panicked")??;
        }
        Ok(())
    }

    #[test]
    fn mesh_http_json_readers_enforce_ijson_at_each_entry_point()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_mesh_http_reader_rows(|endpoint, tls, server_name, _| {
            MeshHttpClient::new().post_json(
                endpoint,
                "/probe",
                tls,
                server_name,
                &serde_json::json!({}),
            )
        })?;
        assert_mesh_http_reader_rows(|endpoint, tls, server_name, _| {
            MeshHttpClient::new().get_json(endpoint, "/probe", tls, server_name)
        })?;
        assert_mesh_http_reader_rows(|endpoint, tls, server_name, roots| {
            MeshHttpClient::new().post_json_with_peer_ca_pems(
                endpoint,
                "/probe",
                tls,
                server_name,
                roots,
                &serde_json::json!({}),
            )
        })?;
        assert_mesh_http_reader_rows(|endpoint, tls, server_name, _| {
            MeshHttpClient::new().post_json_with_deadline(
                endpoint,
                "/probe",
                tls,
                server_name,
                &serde_json::json!({}),
                Instant::now() + Duration::from_secs(10),
            )
        })?;
        assert_mesh_http_reader_rows(|endpoint, tls, server_name, _| {
            mesh_http_post_json(endpoint, "/probe", tls, server_name, &serde_json::json!({}))
        })?;
        assert_mesh_http_reader_rows(|endpoint, tls, server_name, roots| {
            mesh_http_post_json_with_peer_ca_pems(
                endpoint,
                "/probe",
                tls,
                server_name,
                roots,
                &serde_json::json!({}),
            )
        })?;
        assert_mesh_http_reader_rows(|endpoint, tls, server_name, _| {
            mesh_http_get_json(endpoint, "/probe", tls, server_name)
        })?;
        Ok(())
    }

    #[test]
    fn mesh_request_builder_preserves_endpoint_host_port() -> Result<(), Box<dyn std::error::Error>>
    {
        let request = mesh_http_request_bytes(
            "POST",
            "ramflux-router:7443",
            "/mvp1/identity/register",
            Some(b"{}"),
            true,
        )?;
        let request = String::from_utf8(request)?;
        assert!(request.starts_with("POST /mvp1/identity/register HTTP/1.1\r\n"));
        assert!(request.contains("\r\nHost: ramflux-router:7443\r\n"));
        assert!(request.contains("\r\nConnection: keep-alive\r\n"));
        Ok(())
    }

    #[test]
    fn mesh_endpoint_rejects_bad_port() {
        let rejected =
            mesh_http_request_bytes("GET", "ramflux-router:not-a-port", "/healthz", None, false);
        assert!(rejected.is_err());
    }

    #[test]
    fn mesh_tcp_client_connect_enables_nodelay() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let endpoint = listener.local_addr()?.to_string();
        let server = thread::spawn(move || {
            let _accepted = listener.accept();
        });
        let stream = connect_mesh_tcp(&endpoint, MeshHttpTimeouts::DEFAULT, None, None)?;
        assert!(stream.nodelay()?);
        drop(stream);
        server.join().map_err(|_| "server thread panicked")?;
        Ok(())
    }

    #[test]
    fn mesh_client_accepts_complete_body_without_tls_close_notify()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut response = std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                .to_vec(),
        );
        let body = read_mesh_http_response_from_reader(&mut response)?;
        assert_eq!(body, br#"{"ok":true}"#);
        Ok(())
    }

    #[test]
    fn mesh_client_status_reader_returns_exact_non_200() -> Result<(), Box<dyn std::error::Error>> {
        let mut response = std::io::Cursor::new(
            b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
        );
        let (status, body) = read_mesh_http_status_and_body(&mut response)?;
        assert_eq!(status, 201);
        assert_eq!(body, b"{}");
        let mut filtered = std::io::Cursor::new(
            b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
        );
        assert!(read_mesh_http_response_from_reader(&mut filtered).is_ok());
        Ok(())
    }

    #[test]
    fn mesh_server_close_notify_and_client_read_complete_body()
    -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let server_tls = test_mesh_tls_config(ca.path(), "router")?;
        let server = MeshTlsServer::bind("127.0.0.1:0", &server_tls)?;
        let endpoint = server.local_addr()?.to_string();
        let server_thread = thread::spawn(move || -> Result<(), String> {
            let mut accepted =
                server.accept_authenticated().map_err(|error| error.to_string())?.stream;
            let request = read_mesh_http_request(&mut accepted)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "missing request".to_owned())?;
            if request.method != "GET" || request.path != "/healthz" {
                return Err(format!("unexpected request {} {}", request.method, request.path));
            }
            write_mesh_json_response(&mut accepted, "200 OK", &serde_json::json!({"status":"ok"}))
                .map_err(|error| error.to_string())
        });
        let body: serde_json::Value = mesh_http_get_json(
            &endpoint,
            "/healthz",
            &test_mesh_tls_config(ca.path(), "gateway")?,
            "ramflux-router",
        )?;
        assert_eq!(body["status"], "ok");
        server_thread.join().map_err(|_| "server thread panicked")??;
        Ok(())
    }

    #[test]
    fn pooled_mesh_client_reuses_same_peer_connection() -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let server_tls = test_mesh_tls_config(ca.path(), "router")?;
        let server = MeshTlsServer::bind("127.0.0.1:0", &server_tls)?;
        let endpoint = server.local_addr()?.to_string();
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_accepts = Arc::clone(&accepts);
        let server_thread = thread::spawn(move || -> Result<(), String> {
            server_accepts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut accepted =
                server.accept_authenticated().map_err(|error| error.to_string())?.stream;
            for index in 0..2 {
                let request = read_mesh_http_request(&mut accepted)
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| "missing request".to_owned())?;
                if request.path != "/healthz" {
                    return Err(format!("unexpected request path {}", request.path));
                }
                write_mesh_json_response(
                    &mut accepted,
                    "200 OK",
                    &serde_json::json!({"status":"ok","index":index}),
                )
                .map_err(|error| error.to_string())?;
            }
            crate::close_mesh_server_stream(&mut accepted).map_err(|error| error.to_string())
        });
        let client = MeshHttpClient::new();
        let client_tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let first: serde_json::Value =
            client.get_json(&endpoint, "/healthz", &client_tls, "ramflux-router")?;
        let second: serde_json::Value =
            client.get_json(&endpoint, "/healthz", &client_tls, "ramflux-router")?;
        assert_eq!(first["index"], 0);
        assert_eq!(second["index"], 1);
        server_thread.join().map_err(|_| "server thread panicked")??;
        assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn mesh_pool_key_separates_server_name_and_peer_roots() -> Result<(), Box<dyn std::error::Error>>
    {
        let ca = test_ca_dir()?;
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let local_router = mesh_http_pool_key("ramflux-router:7443", "ramflux-router", &tls, None);
        let local_federation =
            mesh_http_pool_key("ramflux-router:7443", "ramflux-federation", &tls, None);
        assert_ne!(local_router, local_federation);
        let peer_a =
            vec!["-----BEGIN CERTIFICATE-----\npeer-a\n-----END CERTIFICATE-----".to_owned()];
        let peer_b =
            vec!["-----BEGIN CERTIFICATE-----\npeer-b\n-----END CERTIFICATE-----".to_owned()];
        let pinned_a = mesh_http_pool_key("peer:7443", "ramflux-federation", &tls, Some(&peer_a));
        let pinned_b = mesh_http_pool_key("peer:7443", "ramflux-federation", &tls, Some(&peer_b));
        assert_ne!(pinned_a, pinned_b);
        assert_ne!(local_router, pinned_a);
        Ok(())
    }

    #[test]
    fn mesh_pool_default_idle_capacity_covers_mvp5_baseline_b_concurrency() {
        let client = MeshHttpClient::new();
        assert!(client.max_idle_per_peer >= 96);
    }

    #[test]
    fn pooled_mesh_client_rebuilds_stale_connection() -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let server_tls = test_mesh_tls_config(ca.path(), "router")?;
        let server = MeshTlsServer::bind("127.0.0.1:0", &server_tls)?;
        let endpoint = server.local_addr()?.to_string();
        let server_thread = thread::spawn(move || -> Result<(), String> {
            for index in 0..2 {
                let mut accepted =
                    server.accept_authenticated().map_err(|error| error.to_string())?.stream;
                let request = read_mesh_http_request(&mut accepted)
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| "missing request".to_owned())?;
                if request.path != "/healthz" {
                    return Err(format!("unexpected request path {}", request.path));
                }
                write_mesh_json_response(
                    &mut accepted,
                    "200 OK",
                    &serde_json::json!({"status":"ok","index":index}),
                )
                .map_err(|error| error.to_string())?;
                crate::close_mesh_server_stream(&mut accepted)
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        });
        let client = MeshHttpClient::new();
        let client_tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let first: serde_json::Value =
            client.get_json(&endpoint, "/healthz", &client_tls, "ramflux-router")?;
        let second: serde_json::Value =
            client.get_json(&endpoint, "/healthz", &client_tls, "ramflux-router")?;
        assert_eq!(first["index"], 0);
        assert_eq!(second["index"], 1);
        server_thread.join().map_err(|_| "server thread panicked")??;
        Ok(())
    }

    #[test]
    fn bounded_migration_http_requires_the_independently_pinned_peer_ca()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = temp_cert_root("bounded_migration_http_peer_ca")?;
        let root = temp.path().to_path_buf();
        let a = issue_test_ca_and_service_cert(&root, "node-a")?;
        let b = issue_test_ca_and_service_cert(&root, "node-b")?;
        let c = issue_test_ca_and_service_cert(&root, "node-c")?;
        for correct_pin in [true, false] {
            let server = MeshTlsServer::bind("127.0.0.1:0", &b.tls)?;
            let endpoint = server.local_addr()?.to_string();
            let server_tls = b.tls.clone();
            let client_ca = a.ca_pem.clone();
            let peer = thread::spawn(move || -> Result<(), String> {
                let accepted =
                    server.accept_authenticated_with_pem_roots(&server_tls, &[client_ca]);
                if !correct_pin {
                    return if accepted.is_err() {
                        Ok(())
                    } else {
                        Err("wrong pin handshake succeeded".into())
                    };
                }
                let mut stream = accepted.map_err(|e| e.to_string())?.stream;
                let _deadline =
                    crate::mesh_request_deadline(&stream, Instant::now() + Duration::from_secs(5))
                        .map_err(|e| e.to_string())?;
                let request = crate::read_bounded_mesh_http_request(&mut stream, 1024)
                    .map_err(|e| e.to_string())?
                    .ok_or("missing request")?;
                if request.path != "/migration" {
                    return Err("wrong request path".into());
                }
                write_mesh_json_response(
                    &mut stream,
                    "200 OK",
                    &serde_json::json!({"accepted":true}),
                )
                .map_err(|e| e.to_string())
            });
            let roots = [if correct_pin { b.ca_pem.clone() } else { c.ca_pem.clone() }];
            let tls = crate::BoundedHttpTls::new(&a.tls, "ramflux-federation", Some(&roots))?;
            let result = crate::bounded_http_post(crate::BoundedHttpPost {
                endpoint: &endpoint,
                path: "/migration",
                body: b"{}",
                tls: Some(&tls),
                deadline: Instant::now() + Duration::from_secs(5),
                max_bytes: 1024,
            });
            if correct_pin {
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&result?)?["accepted"],
                    true
                );
            } else {
                assert!(result.is_err());
            }
            peer.join().map_err(|_| "peer panicked")??;
        }
        Ok(())
    }

    #[test]
    fn federation_peer_mtls_uses_independent_pinned_ca_roots()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = temp_cert_root("federation_peer_mtls_uses_independent_pinned_ca_roots")?;
        let root = temp.path().to_path_buf();
        let node_a = issue_test_ca_and_service_cert(&root, "node-a")?;
        let node_b = issue_test_ca_and_service_cert(&root, "node-b")?;

        let server = MeshTlsServer::bind("127.0.0.1:0", &node_b.tls)?;
        let endpoint = server.local_addr()?.to_string();
        let trusted_client_ca = node_a.ca_pem.clone();
        let server_tls = node_b.tls.clone();
        let server_thread = thread::spawn(move || -> Result<(), String> {
            let mut accepted = server
                .accept_authenticated_with_pem_roots(&server_tls, &[trusted_client_ca])
                .map_err(|error| error.to_string())?
                .stream;
            let request = read_mesh_http_request(&mut accepted)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "missing federation request".to_owned())?;
            if request.path != "/s8/federation/envelope" {
                return Err(format!("unexpected path {}", request.path));
            }
            write_mesh_json_response(&mut accepted, "200 OK", &serde_json::json!({"accepted":true}))
                .map_err(|error| error.to_string())
        });
        let response: serde_json::Value = mesh_http_post_json_with_peer_ca_pems(
            &endpoint,
            "/s8/federation/envelope",
            &node_a.tls,
            "ramflux-federation",
            std::slice::from_ref(&node_b.ca_pem),
            &serde_json::json!({"source_node_id":"node-a","target_node_id":"node-b"}),
        )?;
        assert_eq!(response["accepted"], true);
        server_thread.join().map_err(|_| "server thread panicked")??;

        let wrong_client = issue_test_ca_and_service_cert(&root, "node-c")?;
        let rejecting_server = MeshTlsServer::bind("127.0.0.1:0", &node_b.tls)?;
        let rejecting_endpoint = rejecting_server.local_addr()?.to_string();
        let trusted_client_ca = node_a.ca_pem.clone();
        let server_tls = node_b.tls.clone();
        let reject_thread = thread::spawn(move || {
            rejecting_server
                .accept_authenticated_with_pem_roots(&server_tls, &[trusted_client_ca])
                .is_err()
        });
        let rejected = mesh_http_post_json_with_peer_ca_pems::<_, serde_json::Value>(
            &rejecting_endpoint,
            "/s8/federation/envelope",
            &wrong_client.tls,
            "ramflux-federation",
            &[node_b.ca_pem],
            &serde_json::json!({"source_node_id":"node-c","target_node_id":"node-b"}),
        );
        assert!(rejected.is_err());
        assert!(reject_thread.join().map_err(|_| "reject thread panicked")?);
        Ok(())
    }

    #[test]
    fn federation_server_reads_pinned_peer_roots_after_tcp_accept()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = temp_cert_root("federation_server_reads_pinned_peer_roots_after_tcp_accept")?;
        let root = temp.path().to_path_buf();
        let node_a = issue_test_ca_and_service_cert(&root, "node-a")?;
        let node_b = issue_test_ca_and_service_cert(&root, "node-b")?;
        let runtime_roots = Arc::new(Mutex::new(Vec::<String>::new()));

        let server = MeshTlsServer::bind("127.0.0.1:0", &node_b.tls)?;
        let endpoint = server.local_addr()?.to_string();
        let server_tls = node_b.tls.clone();
        let server_roots = Arc::clone(&runtime_roots);
        let server_thread = thread::spawn(move || -> Result<(), String> {
            let mut accepted = server
                .accept_authenticated_with_pem_roots_provider(&server_tls, || {
                    server_roots
                        .lock()
                        .map(|roots| roots.clone())
                        .map_err(|error| crate::TransportError::Http(error.to_string()))
                })
                .map_err(|error| error.to_string())?
                .stream;
            let request = read_mesh_http_request(&mut accepted)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "missing federation request".to_owned())?;
            if request.path != "/s8/federation/envelope" {
                return Err(format!("unexpected path {}", request.path));
            }
            write_mesh_json_response(&mut accepted, "200 OK", &serde_json::json!({"accepted":true}))
                .map_err(|error| error.to_string())
        });

        runtime_roots.lock().map_err(|error| error.to_string())?.push(node_a.ca_pem.clone());
        let response: serde_json::Value = mesh_http_post_json_with_peer_ca_pems(
            &endpoint,
            "/s8/federation/envelope",
            &node_a.tls,
            "ramflux-federation",
            std::slice::from_ref(&node_b.ca_pem),
            &serde_json::json!({"source_node_id":"node-a","target_node_id":"node-b"}),
        )?;
        assert_eq!(response["accepted"], true);
        server_thread.join().map_err(|_| "server thread panicked")??;
        Ok(())
    }

    /// Runs `call` on its own thread and fails assertively if it has not returned within the
    /// hang guard, so a regression shows as a message instead of a stuck test run.
    fn within_hang_guard<T: Send + 'static>(
        what: &str,
        call: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Box<dyn std::error::Error>> {
        const HANG_GUARD: Duration = Duration::from_secs(10);
        let (sender, receiver) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ignored = sender.send(call());
        });
        receiver
            .recv_timeout(HANG_GUARD)
            .map_err(|_| format!("hang guard: {what} did not return within {HANG_GUARD:?}").into())
    }

    fn expect_deadline_timeout(
        what: &str,
        result: Result<serde_json::Value, crate::TransportError>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match result {
            Err(crate::TransportError::Io(source))
                if source.kind() == std::io::ErrorKind::TimedOut =>
            {
                Ok(())
            }
            other => Err(format!("{what}: expected a deadline TimedOut, got {other:?}").into()),
        }
    }

    /// Blocks until the peer closes its end (EOF or error), without sending anything.
    fn hold_until_client_closes(stream: &mut MeshTlsServerStream) {
        let mut buffer = [0_u8; 256];
        while matches!(stream.read(&mut buffer), Ok(read) if read > 0) {}
    }

    fn post_probe(
        client: &MeshHttpClient,
        endpoint: &str,
        tls: &MeshTlsConfig,
        deadline: Instant,
    ) -> Result<serde_json::Value, crate::TransportError> {
        client.post_json_with_deadline(
            endpoint,
            "/mvp1/identity/register",
            tls,
            "ramflux-router",
            &serde_json::json!({"probe": true}),
            deadline,
        )
    }

    #[test]
    fn deadline_bounds_a_silent_router_during_handshake() -> Result<(), Box<dyn std::error::Error>>
    {
        let ca = test_ca_dir()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let endpoint = listener.local_addr()?.to_string();
        // The router accepts and then sends nothing; it ends only when the client closes.
        let router = thread::spawn(move || -> std::io::Result<()> {
            let (mut stream, _) = listener.accept()?;
            let mut buffer = [0_u8; 1024];
            while stream.read(&mut buffer).is_ok_and(|read| read > 0) {}
            Ok(())
        });
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = within_hang_guard("handshake against a silent router", move || {
            post_probe(&MeshHttpClient::new(), &endpoint, &tls, deadline)
        })?;
        expect_deadline_timeout("handshake", result)?;
        router.join().map_err(|_| "router panicked")??;
        Ok(())
    }

    #[test]
    fn deadline_bounds_a_tls_complete_router_that_never_replies()
    -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let server =
            MeshTlsServer::bind("127.0.0.1:0", &test_mesh_tls_config(ca.path(), "router")?)?;
        let endpoint = server.local_addr()?.to_string();
        // The TLS handshake completes and the request is read; only then does the router go
        // silent, so the deadline must fire in the response-read stage.
        let router = thread::spawn(move || -> Result<String, String> {
            let mut accepted =
                server.accept_authenticated().map_err(|error| error.to_string())?.stream;
            let request = read_mesh_http_request(&mut accepted)
                .map_err(|error| error.to_string())?
                .ok_or("missing request")?;
            hold_until_client_closes(&mut accepted);
            Ok(request.path)
        });
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let deadline = Instant::now() + Duration::from_secs(1);
        let recorder = stalling_resolver(usize::MAX);
        let (resolver, seen) = (recorder.resolver, recorder.deadlines);
        let result =
            within_hang_guard("response read after a complete TLS handshake", move || {
                let client = MeshHttpClient::new().with_resolver(resolver, ResolverPool::new(4));
                post_probe(&client, &endpoint, &tls, deadline)
            })?;
        expect_deadline_timeout("response read", result)?;
        assert_eq!(seen_deadlines(&seen)?, vec![Some(deadline)]);
        let path = router.join().map_err(|_| "router panicked")??;
        assert_eq!(path, "/mvp1/identity/register", "router never saw the request");
        Ok(())
    }

    #[test]
    fn deadline_bounds_the_pooled_stale_connection_retry() -> Result<(), Box<dyn std::error::Error>>
    {
        let ca = test_ca_dir()?;
        let server =
            MeshTlsServer::bind("127.0.0.1:0", &test_mesh_tls_config(ca.path(), "router")?)?;
        let endpoint = server.local_addr()?.to_string();
        let router = thread::spawn(move || -> Result<(), String> {
            let mut first =
                server.accept_authenticated().map_err(|error| error.to_string())?.stream;
            read_mesh_http_request(&mut first).map_err(|error| error.to_string())?;
            write_mesh_json_response(&mut first, "200 OK", &serde_json::json!({"first":true}))
                .map_err(|error| error.to_string())?;
            crate::close_mesh_server_stream(&mut first).map_err(|error| error.to_string())?;
            drop(first);
            // The client's pooled socket is now stale. Its retry must dial again; this accept
            // and request read prove the retry stage was reached, then the router goes silent.
            let mut retry =
                server.accept_authenticated().map_err(|error| error.to_string())?.stream;
            read_mesh_http_request(&mut retry)
                .map_err(|error| error.to_string())?
                .ok_or("retry carried no request")?;
            hold_until_client_closes(&mut retry);
            Ok(())
        });
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let first_deadline = Instant::now() + Duration::from_secs(30);
        let second_deadline = Instant::now() + Duration::from_secs(1);
        let recorder = stalling_resolver(usize::MAX);
        let (resolver, seen) = (recorder.resolver, recorder.deadlines);
        let result = within_hang_guard("stale-connection retry", move || {
            let client = MeshHttpClient::new().with_resolver(resolver, ResolverPool::new(4));
            let first = post_probe(&client, &endpoint, &tls, first_deadline);
            let second = post_probe(&client, &endpoint, &tls, second_deadline);
            (first, second)
        })?;
        assert_eq!(result.0?["first"], true);
        expect_deadline_timeout("retry", result.1)?;
        // The first request dials once; the second reuses the pooled socket, so its only lookup is
        // the stale-connection retry's dial, which must carry that request's original deadline.
        assert_eq!(seen_deadlines(&seen)?, vec![Some(first_deadline), Some(second_deadline)]);
        router.join().map_err(|_| "router panicked")??;
        Ok(())
    }

    #[test]
    fn ordinary_request_restores_the_default_timeouts_on_a_pooled_socket()
    -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let server =
            MeshTlsServer::bind("127.0.0.1:0", &test_mesh_tls_config(ca.path(), "router")?)?;
        let endpoint = server.local_addr()?.to_string();
        let router = thread::spawn(move || -> Result<(), String> {
            let mut accepted =
                server.accept_authenticated().map_err(|error| error.to_string())?.stream;
            for _ in 0..2 {
                read_mesh_http_request(&mut accepted).map_err(|error| error.to_string())?;
                write_mesh_json_response(&mut accepted, "200 OK", &serde_json::json!({"ok":true}))
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        });
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let client = MeshHttpClient::new();
        // A deadline request arms the pooled socket with a short remaining-time timeout...
        post_probe(&client, &endpoint, &tls, Instant::now() + Duration::from_secs(10))?;
        // ...and an ordinary request on the same pooled socket must not inherit it.
        let _: serde_json::Value =
            client.get_json(&endpoint, "/healthz", &tls, "ramflux-router")?;
        router.join().map_err(|_| "router panicked")??;
        let pool = client.pool.lock().map_err(|error| error.to_string())?;
        let pooled: Vec<_> = pool.values().flatten().collect();
        assert_eq!(pooled.len(), 1, "the ordinary GET must have reused the pooled socket");
        let socket = &pooled[0].stream.sock.tcp;
        let expected = Some(MeshHttpTimeouts::DEFAULT.total);
        assert_eq!(socket.read_timeout()?, expected, "pooled read timeout leaked from the POST");
        assert_eq!(socket.write_timeout()?, expected, "pooled write timeout leaked from the POST");
        Ok(())
    }

    /// What a test resolver saw: the absolute deadline handed to every lookup, in call order.
    type SeenDeadlines = Arc<Mutex<Vec<Option<Instant>>>>;

    struct StallingResolver {
        resolver: MeshResolver,
        entered: std::sync::mpsc::Receiver<()>,
        gate: std::sync::mpsc::Sender<()>,
        deadlines: SeenDeadlines,
    }

    /// Resolver that delegates to the system until `stall_from` calls have happened, then blocks
    /// on a gate. `entered` receives a message for every stalled call.
    fn stalling_resolver(stall_from: usize) -> StallingResolver {
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (gate, gate_rx) = std::sync::mpsc::channel::<()>();
        let entered_tx = Mutex::new(entered_tx);
        let gate_rx = Mutex::new(gate_rx);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let deadlines = SeenDeadlines::default();
        let seen = Arc::clone(&deadlines);
        let resolver: MeshResolver = Arc::new(move |endpoint: &str, deadline| {
            let _ignored = seen.lock().map(|mut seen| seen.push(deadline));
            if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < stall_from {
                return system_resolve(endpoint);
            }
            let _ignored = entered_tx.lock().map(|sender| sender.send(()));
            // Released when the test drops the gate sender.
            let _ignored = gate_rx.lock().map(|gate| gate.recv());
            system_resolve(endpoint)
        });
        StallingResolver { resolver, entered, gate, deadlines }
    }

    fn seen_deadlines(seen: &SeenDeadlines) -> Result<Vec<Option<Instant>>, String> {
        seen.lock().map(|seen| seen.clone()).map_err(|error| error.to_string())
    }

    #[test]
    fn deadline_bounds_a_stalled_dns_resolver() -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let stall = stalling_resolver(0);
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let deadline = Instant::now() + Duration::from_millis(200);
        let (resolver, pool) = (stall.resolver, ResolverPool::new(4));
        let result = within_hang_guard("stalled DNS resolution", move || {
            let client = MeshHttpClient::new().with_resolver(resolver, pool);
            post_probe(&client, "router.invalid:7443", &tls, deadline)
        })?;
        stall.entered.try_recv().map_err(|_| "the resolver was never consulted")?;
        expect_deadline_timeout("DNS", result)?;
        // Causal: the resolver was handed the caller's original absolute deadline.
        assert_eq!(seen_deadlines(&stall.deadlines)?, vec![Some(deadline)]);
        drop(stall.gate);
        Ok(())
    }

    #[test]
    fn deadline_bounds_a_stalled_dns_resolver_on_the_stale_connection_retry()
    -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let server =
            MeshTlsServer::bind("127.0.0.1:0", &test_mesh_tls_config(ca.path(), "router")?)?;
        let endpoint = server.local_addr()?.to_string();
        let router = thread::spawn(move || -> Result<(), String> {
            let mut first =
                server.accept_authenticated().map_err(|error| error.to_string())?.stream;
            read_mesh_http_request(&mut first).map_err(|error| error.to_string())?;
            write_mesh_json_response(&mut first, "200 OK", &serde_json::json!({"first":true}))
                .map_err(|error| error.to_string())?;
            crate::close_mesh_server_stream(&mut first).map_err(|error| error.to_string())
        });
        // The first dial resolves normally; the retry's resolution stalls.
        let stall = stalling_resolver(1);
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let first_deadline = Instant::now() + Duration::from_secs(30);
        let second_deadline = Instant::now() + Duration::from_millis(750);
        let (resolver, pool) = (stall.resolver, ResolverPool::new(4));
        let result = within_hang_guard("DNS during the stale-connection retry", move || {
            let client = MeshHttpClient::new().with_resolver(resolver, pool);
            let first = post_probe(&client, &endpoint, &tls, first_deadline);
            let second = post_probe(&client, &endpoint, &tls, second_deadline);
            (first, second)
        })?;
        assert_eq!(result.0?["first"], true);
        stall.entered.try_recv().map_err(|_| "the retry never consulted the resolver")?;
        expect_deadline_timeout("retry DNS", result.1)?;
        // The retry dial got the second request's original deadline, not a fresh one.
        assert_eq!(
            seen_deadlines(&stall.deadlines)?,
            vec![Some(first_deadline), Some(second_deadline)]
        );
        drop(stall.gate);
        router.join().map_err(|_| "router panicked")??;
        Ok(())
    }

    #[test]
    fn resolver_pool_refuses_when_stalled_lookups_fill_capacity_and_recovers()
    -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let stall = stalling_resolver(0);
        let pool = ResolverPool::new(2);
        let probe_pool = Arc::clone(&pool);
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let outcomes = within_hang_guard("resolver pool exhaustion", move || {
            let client = MeshHttpClient::new().with_resolver(stall.resolver, probe_pool);
            let mut outcomes = Vec::new();
            for _ in 0..3 {
                let deadline = Instant::now() + Duration::from_millis(100);
                outcomes.push(post_probe(&client, "router.invalid:7443", &tls, deadline));
            }
            (outcomes, client, stall.entered, stall.gate)
        })?;
        let (mut outcomes, client, entered, gate) = outcomes;
        let refused = outcomes.pop().ok_or("missing third outcome")?;
        for (index, outcome) in outcomes.into_iter().enumerate() {
            expect_deadline_timeout(&format!("stalled lookup {index}"), outcome)?;
        }
        // Two timed-out lookups still own their slots, so the third is refused with the exact
        // typed error, and its resolver was never consulted.
        assert!(
            matches!(
                refused,
                Err(crate::TransportError::BackpressureRejected { capacity: 2, in_flight: 2 })
            ),
            "expected BackpressureRejected {{ capacity: 2, in_flight: 2 }}, got {refused:?}"
        );
        entered.try_recv()?;
        entered.try_recv()?;
        assert!(entered.try_recv().is_err(), "the refused lookup must not reach the resolver");
        assert_eq!(pool.in_flight.load(std::sync::atomic::Ordering::SeqCst), 2);
        // Releasing the stalled resolvers lets the workers exit and return their capacity.
        drop(gate);
        let guard = Instant::now() + Duration::from_secs(10);
        while pool.in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            if Instant::now() > guard {
                return Err("hang guard: resolver capacity never returned".into());
            }
            thread::yield_now();
        }
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let recovered = post_probe(
            &client,
            "router.invalid:7443",
            &tls,
            Instant::now() + Duration::from_secs(30),
        );
        assert!(
            matches!(&recovered, Err(crate::TransportError::Http(message)) if message.contains("bad endpoint")),
            "expected a resolver error after recovery, got {recovered:?}"
        );
        Ok(())
    }

    #[test]
    fn mesh_request_to_unresponsive_endpoint_times_out() -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::spawn(move || {
            if let Ok((_stream, _peer_addr)) = listener.accept() {
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        let started = Instant::now();
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let endpoint = addr.to_string();
        let rejected = mesh_http_json_request_with_timeouts(MeshHttpClientRequest {
            signed_envelope: false,
            method: "GET",
            endpoint: &endpoint,
            path: "/healthz",
            tls: &tls,
            server_name: "ramflux-router",
            peer_ca_pems: None,
            body: None,
            timeouts: MeshHttpTimeouts {
                connect: Duration::from_millis(50),
                total: Duration::from_millis(100),
                deadline: None,
            },
            resolver: None,
            resolver_pool: None,
        });
        assert!(rejected.is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        Ok(())
    }

    fn assert_pooled_http_status_not_retried(
        status_line: &str,
        expected_status: u16,
        expected_body: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ca = test_ca_dir()?;
        let server =
            MeshTlsServer::bind("127.0.0.1:0", &test_mesh_tls_config(ca.path(), "router")?)?;
        let endpoint = server.local_addr()?.to_string();
        let status_owned = status_line.to_owned();
        let body_owned = expected_body.to_owned();
        let router = thread::spawn(move || -> Result<(), String> {
            let mut accepted =
                server.accept_authenticated().map_err(|error| error.to_string())?.stream;
            accepted
                .sock
                .set_read_timeout(Some(Duration::from_secs(10)))
                .map_err(|error| error.to_string())?;
            accepted
                .sock
                .set_write_timeout(Some(Duration::from_secs(10)))
                .map_err(|error| error.to_string())?;
            read_mesh_http_request(&mut accepted)
                .map_err(|error| error.to_string())?
                .ok_or("missing first request")?;
            write_mesh_json_response(&mut accepted, "200 OK", &serde_json::json!({"first":true}))
                .map_err(|error| error.to_string())?;
            read_mesh_http_request(&mut accepted)
                .map_err(|error| error.to_string())?
                .ok_or("missing pooled request")?;
            write!(
                accepted,
                "HTTP/1.1 {status_owned}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body_owned}",
                body_owned.len()
            )
            .map_err(|error| error.to_string())?;
            accepted.flush().map_err(|error| error.to_string())?;
            let extra = read_mesh_http_request(&mut accepted).map_err(|error| error.to_string())?;
            if extra.is_some() {
                return Err("client replayed request after HttpStatus".to_owned());
            }
            Ok(())
        });
        let tls = test_mesh_tls_config(ca.path(), "gateway")?;
        let first_deadline = Instant::now() + Duration::from_secs(30);
        let second_deadline = Instant::now() + Duration::from_secs(10);
        let recorder = stalling_resolver(usize::MAX);
        let (resolver, seen) = (recorder.resolver, recorder.deadlines);
        let (first, second) = within_hang_guard("pooled HttpStatus non-retry", move || {
            let client = MeshHttpClient::new().with_resolver(resolver, ResolverPool::new(4));
            let first = post_probe(&client, &endpoint, &tls, first_deadline);
            let second = post_probe(&client, &endpoint, &tls, second_deadline);
            (first, second)
        })?;
        assert_eq!(first?["first"], true, "first request must warm the pooled connection");
        match second {
            Err(crate::TransportError::HttpStatus { status, body }) => {
                assert_eq!(
                    status, expected_status,
                    "expected HTTP {expected_status}, got {status}"
                );
                assert_eq!(body, expected_body, "HttpStatus body must match server response");
            }
            other => {
                return Err(format!("expected HttpStatus {expected_status}, got {other:?}").into());
            }
        }
        assert_eq!(
            seen_deadlines(&seen)?,
            vec![Some(first_deadline)],
            "HttpStatus on a reused connection must not dial a retry connection"
        );
        router.join().map_err(|_| "router panicked")??;
        Ok(())
    }

    #[test]
    fn pooled_post_does_not_retry_on_http_status_response() -> Result<(), Box<dyn std::error::Error>>
    {
        for (status_line, code, body) in [
            ("429 Too Many Requests", 429, r#"{"error":"rate_limited"}"#),
            ("503 Service Unavailable", 503, r#"{"error":"busy"}"#),
        ] {
            assert_pooled_http_status_not_retried(status_line, code, body)?;
        }
        Ok(())
    }

    /// A test owns its CA until all server threads and clients have finished.
    fn test_ca_dir() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
        let temp = tempfile::Builder::new().prefix("ramflux-mesh-ca-").tempdir()?;
        let ca_key = temp.path().join("ca-key.pem");
        let ca_cert = temp.path().join("ca.pem");
        run_openssl(&["genpkey", "-algorithm", "ED25519", "-out"], &ca_key)?;
        run_openssl(
            &[
                "req",
                "-x509",
                "-new",
                "-key",
                path_str(&ca_key)?,
                "-out",
                path_str(&ca_cert)?,
                "-days",
                "30",
                "-subj",
                "/CN=Ramflux Test Mesh CA",
            ],
            Path::new(""),
        )?;
        Ok(temp)
    }

    /// Generate a mesh TLS config for `service` at runtime, signed by the
    /// test-owned CA so server (`router`) and client (`gateway`) interoperate.
    ///
    /// Layout-independent: requires no on-disk deploy certs, only `openssl`.
    fn test_mesh_tls_config(
        ca_dir: &Path,
        service: &str,
    ) -> Result<MeshTlsConfig, Box<dyn std::error::Error>> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

        let ca_cert = ca_dir.join("ca.pem");
        let ca_key = ca_dir.join("ca-key.pem");

        // Unique per-call subdir so concurrently running tests never race on the
        // same on-disk files; the test-owned CA ties client and server together.
        let dir = ca_dir.join(format!("{service}_{seq}"));
        std::fs::create_dir_all(&dir)?;
        let service_key = dir.join(format!("{service}-key.pem"));
        let service_csr = dir.join(format!("{service}.csr"));
        let service_cert = dir.join(format!("{service}.pem"));
        let ext = dir.join(format!("{service}.ext"));

        run_openssl(&["genpkey", "-algorithm", "ED25519", "-out"], &service_key)?;
        let subject = format!("/CN=ramflux-{service}");
        run_openssl(
            &[
                "req",
                "-new",
                "-key",
                path_str(&service_key)?,
                "-out",
                path_str(&service_csr)?,
                "-subj",
                &subject,
            ],
            Path::new(""),
        )?;
        std::fs::write(
            &ext,
            format!(
                "subjectAltName = DNS:ramflux-{service}, DNS:localhost\nextendedKeyUsage = serverAuth, clientAuth\nkeyUsage = digitalSignature\n"
            ),
        )?;
        // Unique serial per cert avoids racing on a shared `-CAcreateserial` file.
        let serial = format!("0x{seq:032x}");
        run_openssl(
            &[
                "x509",
                "-req",
                "-in",
                path_str(&service_csr)?,
                "-CA",
                path_str(&ca_cert)?,
                "-CAkey",
                path_str(&ca_key)?,
                "-set_serial",
                &serial,
                "-out",
                path_str(&service_cert)?,
                "-days",
                "30",
                "-extfile",
                path_str(&ext)?,
            ],
            Path::new(""),
        )?;
        Ok(MeshTlsConfig { ca_cert, service_cert, service_key })
    }

    struct TestPeerCerts {
        tls: MeshTlsConfig,
        ca_pem: String,
    }

    fn temp_cert_root(name: &str) -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
        Ok(tempfile::Builder::new().prefix(&format!("ramflux-transport-{name}-")).tempdir()?)
    }

    fn issue_test_ca_and_service_cert(
        root: &Path,
        name: &str,
    ) -> Result<TestPeerCerts, Box<dyn std::error::Error>> {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir)?;
        let ca_key = dir.join("ca-key.pem");
        let ca_cert = dir.join("ca.pem");
        let service_key = dir.join("federation-key.pem");
        let service_csr = dir.join("federation.csr");
        let service_cert = dir.join("federation.pem");
        let ext = dir.join("federation.ext");
        run_openssl(&["genpkey", "-algorithm", "ED25519", "-out"], &ca_key)?;
        run_openssl(
            &[
                "req",
                "-x509",
                "-new",
                "-key",
                path_str(&ca_key)?,
                "-out",
                path_str(&ca_cert)?,
                "-days",
                "30",
                "-subj",
                "/CN=Ramflux Test Federation CA",
            ],
            Path::new(""),
        )?;
        run_openssl(&["genpkey", "-algorithm", "ED25519", "-out"], &service_key)?;
        run_openssl(
            &[
                "req",
                "-new",
                "-key",
                path_str(&service_key)?,
                "-out",
                path_str(&service_csr)?,
                "-subj",
                "/CN=ramflux-federation",
            ],
            Path::new(""),
        )?;
        std::fs::write(
            &ext,
            "subjectAltName = DNS:ramflux-federation, DNS:localhost\nextendedKeyUsage = serverAuth, clientAuth\nkeyUsage = digitalSignature\n",
        )?;
        run_openssl(
            &[
                "x509",
                "-req",
                "-in",
                path_str(&service_csr)?,
                "-CA",
                path_str(&ca_cert)?,
                "-CAkey",
                path_str(&ca_key)?,
                "-CAcreateserial",
                "-out",
                path_str(&service_cert)?,
                "-days",
                "30",
                "-extfile",
                path_str(&ext)?,
            ],
            Path::new(""),
        )?;
        Ok(TestPeerCerts {
            tls: MeshTlsConfig { ca_cert: ca_cert.clone(), service_cert, service_key },
            ca_pem: std::fs::read_to_string(ca_cert)?,
        })
    }

    fn run_openssl(args: &[&str], output_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let mut command = Command::new("openssl");
        command.args(args);
        if !output_path.as_os_str().is_empty() {
            command.arg(path_str(output_path)?);
        }
        let output = command.output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("openssl failed: {}", String::from_utf8_lossy(&output.stderr)).into())
        }
    }

    fn path_str(path: &Path) -> Result<&str, Box<dyn std::error::Error>> {
        path.to_str().ok_or_else(|| format!("non-utf8 path {}", path.display()).into())
    }
}
