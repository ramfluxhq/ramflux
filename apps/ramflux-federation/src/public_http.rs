// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;

use crate::http_response::HttpResponse;
use crate::pairing_http::PairingHttpSurface;
use crate::public_source_limits::{
    PublicSourceLimitConfig, PublicSourceLimits, SourceConnectionPermit,
};
use crate::{FederationDiscoverySurface, RouterMeshClient, router_get_json};

// Deliberately has no admin credential or mutable federation trust store.
#[derive(Clone)]
pub(crate) struct FederationPublicHttpContext {
    pub(crate) router: Arc<RouterMeshClient>,
    pub(crate) discovery: FederationDiscoverySurface,
    pub(crate) pairing: Option<Arc<PairingHttpSurface>>,
}

/// Shared public-surface assembly. The binary and the continuity test both call this.
/// # Errors
/// Rejects a malformed pairing opt-in or trusted-proxy allowlist.
pub(crate) fn public_context(
    router: Arc<RouterMeshClient>,
    discovery: FederationDiscoverySurface,
) -> Result<FederationPublicHttpContext, ramflux_node_core::NodeCoreError> {
    Ok(FederationPublicHttpContext {
        pairing: crate::pairing_http::PairingHttpSurface::open_if_enabled(Arc::clone(&router))?,
        router,
        discovery,
    })
}

pub(crate) fn serve_public_http(
    addr: &str,
    context: FederationPublicHttpContext,
) -> Result<SocketAddr, ramflux_node_core::NodeCoreError> {
    let bind = open_public_bind(addr)?;
    let bound = bind.addr;
    ramflux_node_core::spawn_service_worker("ramflux-federation-public-http", move |shutdown| {
        run_public_http_listener(
            &bind.listener,
            &context,
            &bind.connections,
            bind.limits,
            &bind.source_limits,
            &shutdown,
        );
    })?;
    Ok(bound)
}

struct PublicBind {
    addr: SocketAddr,
    listener: TcpListener,
    connections: Arc<ramflux_node_core::ConnectionSet>,
    limits: ramflux_node_core::HttpRequestLimits,
    source_limits: Arc<PublicSourceLimits>,
}

fn open_public_bind(addr: &str) -> Result<PublicBind, ramflux_node_core::NodeCoreError> {
    let limit = crate::http_connections::connection_limit(
        true,
        ramflux_node_core::environment::var("RAMFLUX_FEDERATION_PUBLIC_MAX_CONNECTIONS")
            .ok()
            .as_deref(),
    )?;
    let source_limits = PublicSourceLimits::new(PublicSourceLimitConfig::configured(limit)?);
    let limits = crate::http_limits::configured(true)?;
    let listener = TcpListener::bind(addr).map_err(|error| {
        ramflux_node_core::NodeCoreError::ItestHttp(format!(
            "federation public HTTP bind failed at {addr}: {error}"
        ))
    })?;
    let bound = listener.local_addr().map_err(|error| {
        ramflux_node_core::NodeCoreError::ItestHttp(format!(
            "federation public HTTP local addr failed: {error}"
        ))
    })?;
    listener
        .set_nonblocking(true)
        .map_err(|error| ramflux_node_core::NodeCoreError::ItestHttp(error.to_string()))?;
    tracing::info!(addr, limit, "federation public client HTTP surface listening");
    Ok(PublicBind {
        addr: bound,
        listener,
        connections: ramflux_node_core::ConnectionSet::new(limit),
        limits,
        source_limits,
    })
}

#[cfg(test)]
pub(crate) struct PublicHttpGuard {
    shutdown: tokio_util::sync::CancellationToken,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(test)]
impl Drop for PublicHttpGuard {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
pub(crate) fn serve_public_http_owned(
    addr: &str,
    context: FederationPublicHttpContext,
) -> Result<(SocketAddr, PublicHttpGuard), ramflux_node_core::NodeCoreError> {
    let bind = open_public_bind(addr)?;
    let bound = bind.addr;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let worker = shutdown.clone();
    let thread = std::thread::Builder::new()
        .name("ramflux-federation-public-http".into())
        .spawn(move || {
            run_public_http_listener(
                &bind.listener,
                &context,
                &bind.connections,
                bind.limits,
                &bind.source_limits,
                &worker,
            );
        })
        .map_err(|error| ramflux_node_core::NodeCoreError::ItestHttp(error.to_string()))?;
    Ok((bound, PublicHttpGuard { shutdown, thread: Some(thread) }))
}

fn run_public_http_listener(
    listener: &TcpListener,
    context: &FederationPublicHttpContext,
    connections: &Arc<ramflux_node_core::ConnectionSet>,
    limits: ramflux_node_core::HttpRequestLimits,
    source_limits: &Arc<PublicSourceLimits>,
    shutdown: &tokio_util::sync::CancellationToken,
) {
    let mut backoff = ramflux_node_core::ListenerAcceptBackoff::default();
    while !shutdown.is_cancelled() {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(25));
                continue;
            }
            Err(error) => {
                backoff.wait_after_failure(&error);
                continue;
            }
        };
        finish_public_accept(
            spawn_public_connection(stream, context.clone(), connections, limits, source_limits),
            &mut backoff,
        );
    }
}

fn finish_public_accept(
    result: Result<bool, PublicConnectionError>,
    backoff: &mut ramflux_node_core::ListenerAcceptBackoff,
) {
    match result {
        Ok(_) => backoff.success(),
        Err(PublicConnectionError::Peer(error)) => {
            let _ = backoff.peer_failure(&error);
        }
        Err(PublicConnectionError::Resource(error)) => {
            std::thread::sleep(backoff.resource_failure(&error));
        }
    }
}

#[cfg(test)]
#[path = "public_accept_tests.rs"]
mod accept_tests;

pub(crate) enum PublicConnectionError {
    Peer(std::io::Error),
    Resource(std::io::Error),
}

impl From<std::io::Error> for PublicConnectionError {
    fn from(error: std::io::Error) -> Self {
        Self::Resource(error)
    }
}

pub(crate) fn spawn_public_connection(
    stream: TcpStream,
    context: FederationPublicHttpContext,
    connections: &Arc<ramflux_node_core::ConnectionSet>,
    limits: ramflux_node_core::HttpRequestLimits,
    source_limits: &Arc<PublicSourceLimits>,
) -> Result<bool, PublicConnectionError> {
    let peer = stream.peer_addr();
    spawn_public_connection_with_peer(stream, peer, context, connections, limits, source_limits)
}

fn spawn_public_connection_with_peer(
    stream: TcpStream,
    peer: std::io::Result<std::net::SocketAddr>,
    context: FederationPublicHttpContext,
    connections: &Arc<ramflux_node_core::ConnectionSet>,
    limits: ramflux_node_core::HttpRequestLimits,
    source_limits: &Arc<PublicSourceLimits>,
) -> Result<bool, PublicConnectionError> {
    let accepted_at = std::time::Instant::now();
    let source = peer.map_err(PublicConnectionError::Peer)?.ip();
    tracing::debug!(%source, "federation public connection source observed");
    if source_limits.observe_accepted_source(source) {
        tracing::warn!(
            "more than 90 percent of public connections share one private source; verify proxy or rootless port forwarding and RAMFLUX_FEDERATION_PER_SOURCE_LIMITS"
        );
    }
    let Ok(source_permit) = source_limits.acquire_connection(source, accepted_at) else {
        // Source refusals keep their generic 503, but response I/O belongs to a tracked worker.
        crate::http_connections::spawn_connection(
            stream,
            connections,
            (),
            accepted_at,
            |stream, (), at, connection| {
                let Some(_response) = connection.begin_request() else {
                    return;
                };
                let _ = ramflux_node_core::write_http_response_with_deadline(
                    stream,
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    b"service unavailable",
                    at + std::time::Duration::from_secs(1),
                );
            },
        )?;
        return Ok(false);
    };
    crate::http_connections::spawn_connection(
        stream,
        connections,
        (context, source_permit),
        accepted_at,
        move |stream, context, at, connection| {
            handle_public_connection_tracked(
                stream,
                &context.0,
                limits,
                at,
                Some(&context.1),
                Some(connection),
            );
        },
    )
    .map_err(PublicConnectionError::Resource)
}

#[cfg(test)]
pub(crate) fn handle_public_connection(
    stream: &mut TcpStream,
    context: &FederationPublicHttpContext,
) {
    handle_public_connection_with_limits(
        stream,
        context,
        crate::http_limits::defaults(true),
        std::time::Instant::now(),
    );
}
#[cfg(test)]
pub(crate) fn handle_public_connection_with_limits(
    stream: &mut TcpStream,
    context: &FederationPublicHttpContext,
    limits: ramflux_node_core::HttpRequestLimits,
    accepted_at: std::time::Instant,
) {
    handle_public_connection_with_source_limits(stream, context, limits, accepted_at, None);
}

#[cfg(test)]
fn handle_public_connection_with_source_limits(
    stream: &mut TcpStream,
    context: &FederationPublicHttpContext,
    limits: ramflux_node_core::HttpRequestLimits,
    accepted_at: std::time::Instant,
    source_permit: Option<&SourceConnectionPermit>,
) {
    handle_public_connection_tracked(stream, context, limits, accepted_at, source_permit, None);
}

struct RequestAdmission<'a> {
    connection: Option<&'a ramflux_node_core::ConnectionGuard>,
    request: Option<ramflux_node_core::ConnectionRequestGuard>,
}

impl RequestAdmission<'_> {
    fn begin(&mut self) -> bool {
        self.request = ramflux_node_core::begin_connection_request(self.connection);
        self.request.is_some()
    }
}

fn handle_public_connection_tracked(
    stream: &mut TcpStream,
    context: &FederationPublicHttpContext,
    limits: ramflux_node_core::HttpRequestLimits,
    accepted_at: std::time::Instant,
    source_permit: Option<&SourceConnectionPermit>,
    connection: Option<&ramflux_node_core::ConnectionGuard>,
) {
    let mut admission = RequestAdmission { connection, request: None };
    let response = match public_response(
        stream,
        context,
        limits,
        accepted_at,
        source_permit,
        &mut admission,
    ) {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(%error, "federation public request failed");
            let status =
                crate::http_limits::rejection(&error).unwrap_or("500 Internal Server Error");
            let body = if crate::http_limits::rejection(&error).is_some() {
                "request rejected"
            } else {
                "internal server error"
            };
            Some(HttpResponse::text(status, body))
        }
    };
    if let Some(response) = response
        && let Err(error) = response.write(stream, limits, accepted_at)
    {
        tracing::warn!(%error, "federation public response failed");
    }
}

#[cfg(test)]
pub(crate) fn handle_public_request(
    stream: &mut TcpStream,
    context: &FederationPublicHttpContext,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    let limits = crate::http_limits::defaults(true);
    let accepted_at = std::time::Instant::now();
    let mut admission = RequestAdmission { connection: None, request: None };
    if let Some(response) =
        public_response(stream, context, limits, accepted_at, None, &mut admission)?
    {
        response.write(stream, limits, accepted_at)?;
    }
    Ok(())
}

fn public_response(
    stream: &mut TcpStream,
    context: &FederationPublicHttpContext,
    limits: ramflux_node_core::HttpRequestLimits,
    accepted_at: std::time::Instant,
    source_permit: Option<&SourceConnectionPermit>,
    admission: &mut RequestAdmission<'_>,
) -> Result<Option<HttpResponse>, ramflux_node_core::NodeCoreError> {
    let pairing_on = context.pairing.is_some();
    let mut pairing_limits =
        if pairing_on { crate::pairing_http::pairing_limits() } else { limits };
    if pairing_on {
        pairing_limits.max_body_bytes =
            ramflux_protocol::custody::pairing::full_transfer::PACKET_BYTES;
    }
    let peer = stream
        .peer_addr()
        .map_or(std::net::IpAddr::from(std::net::Ipv4Addr::UNSPECIFIED), |address| address.ip());
    let deadline = accepted_at + pairing_limits.request_timeout;
    let refusal = std::cell::RefCell::new(None);
    let source_charged = std::cell::Cell::new(false);
    let read = ramflux_node_core::read_http_request_with_full_admission(
        stream,
        limits,
        pairing_limits,
        |_, path| pairing_on && crate::pairing_http::pairing_route("", path),
        accepted_at,
        |method, path, header, length| match &context.pairing {
            Some(surface) => crate::pairing_full::admit(
                &crate::pairing_full::ReadContext {
                    surface,
                    peer,
                    deadline,
                    refusal: &refusal,
                    source_permit,
                    source_charged: &source_charged,
                },
                method,
                path,
                header,
                length,
            ),
            None => Ok(None),
        },
    );
    let mut admitted = match read {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(None),
        Err(error) => {
            return match refusal.into_inner() {
                Some(reply) => Ok(Some(reply)),
                None => Err(error),
            };
        }
    };
    if !admission.begin() {
        zeroize::Zeroize::zeroize(&mut admitted.request.body);
        return Ok(Some(HttpResponse::text("503 Service Unavailable", "shutting down")));
    }
    #[cfg(feature = "itest-http")]
    ramflux_node_core::shutdown_request_test_delay();

    // Ordinary routes do not invoke the pairing admission callback.
    if !source_charged.get()
        && source_permit.is_some_and(|permit| !permit.allow_request(std::time::Instant::now()))
    {
        zeroize::Zeroize::zeroize(&mut admitted.request.body);
        return Ok(Some(HttpResponse::text("429 Too Many Requests", "too many requests")));
    }
    if let (Some(surface), Some(permit)) = (&context.pairing, admitted.permit.take()) {
        return Ok(Some(crate::pairing_full::forward(
            surface,
            permit,
            &mut admitted.request,
            deadline,
        )));
    }
    let mut request = admitted.request;
    let response = ordinary_public_response(context, &request, peer, deadline);
    zeroize::Zeroize::zeroize(&mut request.body);
    response.map(Some)
}

/// Public key package fetch of a peer's client (MLS-SPEC 3.5); the replacement of the prekey route.
const KEY_PACKAGES_PREFIX: &str = "/v1/key-packages/";

/// Per source address limit of the public fetch; the address lives only in this in-memory limiter.
static KEY_PACKAGE_FETCH_LIMITS: std::sync::LazyLock<ramflux_node_core::KeyPackageFetchLimits> =
    std::sync::LazyLock::new(ramflux_node_core::KeyPackageFetchLimits::new);

/// An anchor is 43 base64url characters.
fn anchor_ok(anchor: &str) -> bool {
    anchor.len() == 43
        && anchor.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn key_packages(
    router: &RouterMeshClient,
    source: std::net::IpAddr,
    path: &str,
) -> Result<HttpResponse, ramflux_node_core::NodeCoreError> {
    let anchor = path.trim_start_matches(KEY_PACKAGES_PREFIX);
    if !anchor_ok(anchor) {
        return Ok(HttpResponse::text("400 Bad Request", "invalid anchor"));
    }
    let now = crate::now_unix_seconds()?;
    if KEY_PACKAGE_FETCH_LIMITS.admit(Some(&source.to_string()), None, now).is_err() {
        return Ok(HttpResponse::text("429 Too Many Requests", "too many requests"));
    }
    let call =
        ramflux_node_core::KeyPackageFetchCall { anchor: anchor.to_owned(), requester: None };
    let response: ramflux_node_core::KeyPackageFetchResponse =
        crate::router_post_json(router, ramflux_node_core::KEY_PACKAGE_FETCH_PATH, &call)?;
    HttpResponse::json(&response)
}

fn ordinary_public_response(
    context: &FederationPublicHttpContext,
    request: &ramflux_node_core::NodeHttpRequest,
    source: std::net::IpAddr,
    deadline: std::time::Instant,
) -> Result<HttpResponse, ramflux_node_core::NodeCoreError> {
    let discovery = &context.discovery;
    let router = context.router.as_ref();
    Ok(match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/healthz") => HttpResponse::json(&serde_json::json!({
            "service": "ramflux-federation-public", "status": "ok"
        }))?,
        ("GET", "/.well-known/ramflux/client") => HttpResponse::json(&discovery.client_record()?)?,
        ("GET", ramflux_protocol::BUILTIN_NODE_KEY_ROTATION_PATH) => {
            match crate::discovery::builtin_key_rotation_document() {
                Some(bytes) => HttpResponse::raw_json("200 OK", bytes),
                None => HttpResponse::text("404 Not Found", "not found"),
            }
        }
        ("GET", "/.well-known/ramflux/server") => {
            HttpResponse::json(&discovery.well_known_record()?)?
        }
        ("GET", path)
            if path.starts_with("/mvp1/prekey/") || path.starts_with("/mvp1/device-manifest/") =>
        {
            let response: serde_json::Value = router_get_json(router, path)?;
            HttpResponse::json(&response)?
        }
        ("GET", path) if path.starts_with(KEY_PACKAGES_PREFIX) => {
            key_packages(router, source, path)?
        }
        (method, path) if crate::pairing_http::pairing_route(method, path) => {
            match &context.pairing {
                Some(surface) => {
                    crate::pairing_http::respond(surface, source, request, false, deadline)
                }
                None => HttpResponse::text("404 Not Found", "not found"),
            }
        }
        _ => HttpResponse::text("404 Not Found", "not found"),
    })
}
#[cfg(test)]
mod limits_tests {
    #[test]
    fn connection_limits_are_bounded_and_invalid_configuration_fails_closed() {
        for public in [true, false] {
            assert_eq!(crate::http_connections::connection_limit(public, None).ok(), Some(64));
            assert_eq!(crate::http_connections::connection_limit(public, Some("1")).ok(), Some(1));
            for invalid in ["", "0", "-1", "4097", "abc", "${UNRESOLVED}"] {
                assert!(crate::http_connections::connection_limit(public, Some(invalid)).is_err());
            }
        }
    }
}

#[cfg(test)]
mod key_package_route_tests {
    use super::anchor_ok;

    #[test]
    fn only_a_43_character_base64url_anchor_is_forwarded() {
        assert!(anchor_ok(&"A".repeat(43)));
        assert!(anchor_ok(&format!("{}-_", "a".repeat(41))));
        assert!(!anchor_ok(&"A".repeat(42)));
        assert!(!anchor_ok(&"A".repeat(44)));
        assert!(!anchor_ok(&format!("{}/", "A".repeat(42))));
        assert!(!anchor_ok(""));
    }
}
