// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Carrier selection for the relay object pool: a QUIC connection or a lane of TCP-TLS streams.
//!
//! The relay serves one request at a time per connection, so the TCP-TLS carrier is a small set
//! of persistent streams, each carrying one length-prefixed JSON request and its response at a
//! time (the gateway's TCP-TLS framing and TLS configuration). Which carrier is used is decided
//! by the gateway's `Auto` policy ([`DialPlan::auto`]): QUIC first, TCP-TLS one stagger later,
//! the first completed handshake wins; a remembered TCP-TLS path only moves TCP-TLS first and
//! never removes QUIC ([`relay_dial_legs`]). Both carriers verify the same pinned CA and carry
//! the same self-authenticating request bodies, so the carrier never changes an authorization
//! decision.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::connection_policy::{
    AUTO_RACE_STAGGER, CarrierKind, DialInputs, DialLeg, DialPlan, NetworkDigest,
};
use crate::quic_gateway::{QuicConnectPhase, QuicGatewayClient, QuicRequestPhase};
use crate::relay_quic_pool::RelayQuicRequestError;
use crate::{
    GatewayQuicRequest, GatewayQuicResponse, TcpTlsGatewayBidiStream, TcpTlsGatewayClient,
    TransportError, read_gateway_session_json, write_gateway_session_json,
};

/// Concurrent TCP-TLS streams one relay key may hold. The relay serializes requests per
/// connection, so a few streams give the same parallelism as one multiplexed QUIC connection.
const RELAY_TCP_LANE_STREAMS: usize = 4;

/// What the host knows about the current network when a relay connection is dialed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayCarrierHint {
    /// The network the dial runs on; the relay's own carrier memory is kept per network.
    pub network: NetworkDigest,
    /// The carrier the gateway last completed a handshake with on this network, if fresh.
    pub gateway_remembered: Option<CarrierKind>,
}

impl Default for RelayCarrierHint {
    fn default() -> Self {
        Self { network: NetworkDigest::unknown(), gateway_remembered: None }
    }
}

/// Supplies the current [`RelayCarrierHint`]; called once per relay dial.
pub type RelayCarrierHintSource = Arc<dyn Fn() -> RelayCarrierHint + Send + Sync>;

/// The connection a pooled relay key currently uses.
pub(crate) enum RelayCarrierConnection {
    Quic(Arc<QuicGatewayClient>),
    TcpTls(Arc<RelayTcpLane>),
}

impl RelayCarrierConnection {
    pub(crate) fn carrier(&self) -> CarrierKind {
        match self {
            Self::Quic(_) => CarrierKind::Quic,
            Self::TcpTls(_) => CarrierKind::TcpTls,
        }
    }

    pub(crate) fn is_live(&self) -> bool {
        match self {
            Self::Quic(client) => client.is_live(),
            Self::TcpTls(lane) => lane.is_live(),
        }
    }

    pub(crate) fn close(&self) {
        match self {
            Self::Quic(client) => client.close(),
            Self::TcpTls(lane) => lane.close(),
        }
    }

    /// Sends one request. A complete response of any status is `Ok`; see
    /// [`RelayQuicRequestError`] for the typed failures.
    pub(crate) async fn request(
        &self,
        request: &GatewayQuicRequest,
    ) -> Result<GatewayQuicResponse, RelayQuicRequestError> {
        match self {
            Self::Quic(client) => client.request_pooled(request).await.map_err(map_request_phase),
            Self::TcpTls(lane) => lane.request(request).await,
        }
    }
}

/// Where and how one relay key is dialed.
#[derive(Clone)]
pub(crate) struct RelayDialTarget {
    pub(crate) bind_addr: SocketAddr,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) server_name: String,
    pub(crate) ca_cert: PathBuf,
    pub(crate) quic_config: quinn::ClientConfig,
    pub(crate) handshake_timeout: Duration,
    pub(crate) request_timeout: Duration,
    pub(crate) idle_timeout: Duration,
}

struct IdleStream {
    stream: TcpTlsGatewayBidiStream,
    returned_at: Instant,
}

/// A bounded set of TCP-TLS streams to one relay. Each stream carries one request at a time; a
/// stream is reused after a complete response and dropped on any failure.
pub(crate) struct RelayTcpLane {
    target: RelayDialTarget,
    idle: Mutex<Vec<IdleStream>>,
    permits: tokio::sync::Semaphore,
    closed: AtomicBool,
}

impl RelayTcpLane {
    fn new(target: RelayDialTarget, first: TcpTlsGatewayBidiStream) -> Self {
        Self {
            target,
            idle: Mutex::new(vec![IdleStream { stream: first, returned_at: Instant::now() }]),
            permits: tokio::sync::Semaphore::new(RELAY_TCP_LANE_STREAMS),
            closed: AtomicBool::new(false),
        }
    }

    fn is_live(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.idle.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }

    fn take_idle(&self) -> Option<TcpTlsGatewayBidiStream> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        idle.retain(|entry| {
            now.saturating_duration_since(entry.returned_at) < self.target.idle_timeout
        });
        idle.pop().map(|entry| entry.stream)
    }

    fn put_idle(&self, stream: TcpTlsGatewayBidiStream) {
        if !self.is_live() {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() < RELAY_TCP_LANE_STREAMS {
            idle.push(IdleStream { stream, returned_at: Instant::now() });
        }
    }

    async fn request(
        &self,
        request: &GatewayQuicRequest,
    ) -> Result<GatewayQuicResponse, RelayQuicRequestError> {
        let Ok(Ok(_permit)) =
            tokio::time::timeout(self.target.request_timeout, self.permits.acquire()).await
        else {
            return Err(RelayQuicRequestError::Backpressure {
                capacity: RELAY_TCP_LANE_STREAMS as u64,
                in_flight: RELAY_TCP_LANE_STREAMS as u64,
            });
        };
        let mut stream = match self.take_idle() {
            Some(stream) => stream,
            None => dial_tcp_tls(&self.target).await?,
        };
        let exchanged = tokio::time::timeout(self.target.request_timeout, async {
            write_gateway_session_json(&mut stream, request).await?;
            read_gateway_session_json::<GatewayQuicResponse>(&mut stream).await
        })
        .await;
        match exchanged {
            Ok(Ok(response)) => {
                self.put_idle(stream);
                Ok(response)
            }
            Ok(Err(error)) => Err(map_tcp_request_error(error)),
            Err(_elapsed) => Err(RelayQuicRequestError::RequestTimeout(
                "no complete application response before deadline".to_owned(),
            )),
        }
    }
}

async fn dial_tcp_tls(
    target: &RelayDialTarget,
) -> Result<TcpTlsGatewayBidiStream, RelayQuicRequestError> {
    let dialed = tokio::time::timeout(
        target.handshake_timeout,
        TcpTlsGatewayClient::connect(
            target.bind_addr,
            target.peer_addr,
            &target.server_name,
            &target.ca_cert,
            target.request_timeout,
        ),
    )
    .await;
    match dialed {
        Ok(Ok((_client, stream))) => Ok(stream),
        Ok(Err(error)) => Err(map_tcp_connect_error(error)),
        Err(_elapsed) => Err(RelayQuicRequestError::Handshake(
            "TCP-TLS handshake did not complete before deadline".to_owned(),
        )),
    }
}

async fn dial_quic(target: &RelayDialTarget) -> Result<QuicGatewayClient, RelayQuicRequestError> {
    QuicGatewayClient::connect_pooled(
        target.bind_addr,
        target.peer_addr,
        &target.server_name,
        target.quic_config.clone(),
        target.handshake_timeout,
        target.request_timeout,
    )
    .await
    .map_err(map_connect_phase)
}

async fn dial_leg(
    target: Arc<RelayDialTarget>,
    carrier: CarrierKind,
    start_after: Duration,
) -> (CarrierKind, Result<RelayCarrierConnection, RelayQuicRequestError>) {
    if !start_after.is_zero() {
        tokio::time::sleep(start_after).await;
    }
    let result = match carrier {
        CarrierKind::Quic => {
            dial_quic(&target).await.map(|client| RelayCarrierConnection::Quic(Arc::new(client)))
        }
        CarrierKind::TcpTls => dial_tcp_tls(&target).await.map(|stream| {
            RelayCarrierConnection::TcpTls(Arc::new(RelayTcpLane::new(
                RelayDialTarget::clone(&target),
                stream,
            )))
        }),
    };
    (carrier, result)
}

/// The relay's dial legs. Without memory this is the gateway's `Auto` race (QUIC, then TCP-TLS
/// one stagger later). A remembered TCP-TLS path is dialed first, but QUIC still races one
/// stagger later: the memory may come from the gateway, and the relay port need not share the
/// gateway's carrier, so a refused or failing TCP leg must never leave the relay unreachable.
pub(crate) fn relay_dial_legs(remembered: Option<CarrierKind>) -> Vec<DialLeg> {
    if remembered == Some(CarrierKind::TcpTls) {
        return vec![
            DialLeg { carrier: CarrierKind::TcpTls, start_after: Duration::ZERO },
            DialLeg { carrier: CarrierKind::Quic, start_after: AUTO_RACE_STAGGER },
        ];
    }
    DialPlan::auto(DialInputs { remembered, http_proxy: false }).legs().to_vec()
}

/// Dials the relay over `legs`; the first leg to complete its handshake wins and every other
/// leg is dropped before this returns. Dropping the future aborts every leg.
pub(crate) async fn dial_relay(
    target: RelayDialTarget,
    legs_plan: &[DialLeg],
) -> Result<RelayCarrierConnection, Vec<(CarrierKind, RelayQuicRequestError)>> {
    let target = Arc::new(target);
    let mut legs = tokio::task::JoinSet::new();
    for leg in legs_plan {
        legs.spawn(dial_leg(Arc::clone(&target), leg.carrier, leg.start_after));
    }
    let mut failures = Vec::new();
    while let Some(joined) = legs.join_next().await {
        match joined {
            Ok((_carrier, Ok(connection))) => {
                legs.abort_all();
                while legs.join_next().await.is_some() {}
                return Ok(connection);
            }
            Ok((carrier, Err(error))) => {
                tracing::debug!(carrier = carrier.label(), %error, "relay dial leg failed");
                failures.push((carrier, error));
            }
            Err(join_error) => failures.push((
                CarrierKind::TcpTls,
                RelayQuicRequestError::Connect(format!("relay dial leg ended: {join_error}")),
            )),
        }
    }
    Err(failures)
}

/// Collapses the failed legs of a dial: a peer-authentication failure on any leg wins (it must
/// never be hidden behind a reachability error), then the QUIC leg, then the last failure.
pub(crate) fn collapse_dial_failures(
    mut failures: Vec<(CarrierKind, RelayQuicRequestError)>,
) -> RelayQuicRequestError {
    let index = failures
        .iter()
        .position(|(_, error)| matches!(error, RelayQuicRequestError::PeerAuth(_)))
        .or_else(|| failures.iter().position(|(carrier, _)| *carrier == CarrierKind::Quic))
        .or_else(|| failures.len().checked_sub(1));
    match index {
        Some(index) => failures.swap_remove(index).1,
        None => RelayQuicRequestError::Connect("relay dial plan had no carrier".to_owned()),
    }
}

/// Preserves typed TLS alerts as `PeerAuth` while keeping transport handshake failures distinct.
pub(crate) fn map_connect_phase(phase: QuicConnectPhase) -> RelayQuicRequestError {
    match phase {
        QuicConnectPhase::Setup(message) => RelayQuicRequestError::Connect(message),
        QuicConnectPhase::HandshakeTimeout => RelayQuicRequestError::Handshake(
            "handshake did not complete before deadline".to_owned(),
        ),
        QuicConnectPhase::HandshakeFailed(message) => RelayQuicRequestError::Handshake(message),
        QuicConnectPhase::HandshakeSecurity(message) => RelayQuicRequestError::PeerAuth(message),
    }
}

pub(crate) fn map_request_phase(phase: QuicRequestPhase) -> RelayQuicRequestError {
    match phase {
        QuicRequestPhase::RequestTimeout => RelayQuicRequestError::RequestTimeout(
            "no complete application response before deadline".to_owned(),
        ),
        QuicRequestPhase::ConnectionLost(message) => RelayQuicRequestError::ConnectionLost(message),
        QuicRequestPhase::Protocol(message) => RelayQuicRequestError::Protocol(message),
        QuicRequestPhase::Security(message) => RelayQuicRequestError::PeerAuth(message),
    }
}

fn is_tls_error(error: &TransportError) -> bool {
    error.is_tls_failure()
        || matches!(error, TransportError::Io(io) if crate::error::tls_source(io))
}

fn map_tcp_connect_error(error: TransportError) -> RelayQuicRequestError {
    if is_tls_error(&error) {
        return RelayQuicRequestError::PeerAuth(error.to_string());
    }
    match error {
        TransportError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut => {
            RelayQuicRequestError::Handshake(io.to_string())
        }
        other => RelayQuicRequestError::Connect(other.to_string()),
    }
}

fn map_tcp_request_error(error: TransportError) -> RelayQuicRequestError {
    if is_tls_error(&error) {
        return RelayQuicRequestError::PeerAuth(error.to_string());
    }
    match error {
        TransportError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut => {
            RelayQuicRequestError::RequestTimeout(io.to_string())
        }
        TransportError::Io(io) => RelayQuicRequestError::ConnectionLost(io.to_string()),
        other => RelayQuicRequestError::Protocol(other.to_string()),
    }
}
