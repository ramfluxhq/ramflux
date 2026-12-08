// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Shared connections for one-shot gateway requests (directory and prekey reads).
//!
//! A request dials with the raced `Auto` plan and the host's per-network path memory, so a
//! network that drops UDP pays the QUIC attempt once per memory lifetime, not once per request.
//! A QUIC winner is kept per runtime, account and gateway and carries later requests as new
//! streams; the gateway serves every stream of a connection. A TCP-TLS winner carries exactly one
//! request, because the gateway closes a stream-carrier request connection after its reply.
//!
//! A kept connection is closed after [`IDLE_CLOSE`] without a request, when the host reports
//! another network, when a request on it fails, and when the runtime that dialed it stops.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use ramflux_transport::{DialedGateway, GatewaySessionTransport, QuicGatewayClient};

use super::GatewaySessionConfig;
use crate::SdkError;
use crate::platform::network::NetworkKey;

/// A kept connection with no request for this long is closed.
const IDLE_CLOSE: Duration = Duration::from_secs(60);
/// Bound on tracked slots; dead runtimes leave slots behind until their owners drop.
const MAX_SLOTS: usize = 64;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct SlotKey {
    runtime: tokio::runtime::Id,
    principal_id: String,
    device_id: String,
    bind_addr: SocketAddr,
    quic_addr: SocketAddr,
    tcp_addr: SocketAddr,
    server_name: String,
    ca_cert: PathBuf,
}

impl SlotKey {
    fn for_config(config: &GatewaySessionConfig) -> Option<Self> {
        let runtime = tokio::runtime::Handle::try_current().ok()?.id();
        Some(Self {
            runtime,
            principal_id: config.principal_id.clone(),
            device_id: config.device_id.clone(),
            bind_addr: config.bind_addr,
            quic_addr: config.gateway_addr,
            tcp_addr: config.tcp_gateway_addr.unwrap_or(config.gateway_addr),
            server_name: config.server_name.clone(),
            ca_cert: config.ca_cert.clone(),
        })
    }
}

struct Kept {
    client: Arc<QuicGatewayClient>,
    network: NetworkKey,
    last_used: Instant,
}

#[derive(Default)]
struct SlotState {
    kept: Option<Kept>,
    /// The idle-close task of this slot is running.
    closer: bool,
}

type Slot = tokio::sync::Mutex<SlotState>;

/// Slots are owned by their idle-close task (on the dialing runtime) and by in-flight requests.
static SLOTS: LazyLock<Mutex<HashMap<SlotKey, Weak<Slot>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn slot(key: SlotKey) -> Arc<Slot> {
    let mut slots = SLOTS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(slot) = slots.get(&key).and_then(Weak::upgrade) {
        return slot;
    }
    slots.retain(|_, slot| slot.strong_count() > 0);
    if slots.len() >= MAX_SLOTS {
        slots.clear();
    }
    let slot = Arc::new(tokio::sync::Mutex::new(SlotState::default()));
    slots.insert(key, Arc::downgrade(&slot));
    slot
}

/// Close every kept connection, for a host that must release its sockets (background suspend).
#[cfg(feature = "c-abi")]
pub(crate) fn close_all() {
    let slots: Vec<Arc<Slot>> = SLOTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .values()
        .filter_map(Weak::upgrade)
        .collect();
    for slot in slots {
        // A slot busy with a dial or a reuse check keeps its connection until its idle close.
        if let Ok(mut state) = slot.try_lock()
            && let Some(kept) = state.kept.take()
        {
            kept.client.close();
        }
    }
}

enum Carrier {
    /// A QUIC connection kept in a slot for later requests.
    Kept(Arc<Slot>, Arc<QuicGatewayClient>),
    /// A QUIC connection used for this request only.
    Owned(QuicGatewayClient),
    /// A stream carrier; the connection ends with the stream.
    Stream,
}

/// One request's stream and the connection it runs on.
pub(crate) struct Lease {
    stream: Box<dyn GatewaySessionTransport + Send>,
    carrier: Carrier,
    reused: bool,
}

impl Lease {
    pub(crate) fn stream(&mut self) -> &mut (dyn GatewaySessionTransport + Send) {
        &mut *self.stream
    }

    /// True when the stream rode a connection kept from an earlier request.
    pub(crate) const fn reused(&self) -> bool {
        self.reused
    }

    /// The request completed. A kept connection stays for the next request.
    pub(crate) fn finish(mut self) {
        let _ = self.stream.finish();
        drop(self.stream);
        if let Carrier::Owned(client) = self.carrier {
            client.close();
        }
    }

    /// The request failed. A kept connection is not handed out again.
    pub(crate) async fn discard(self) {
        let Self { stream, carrier, reused: _ } = self;
        drop(stream);
        match carrier {
            Carrier::Kept(slot, client) => {
                let mut state = slot.lock().await;
                if state.kept.as_ref().is_some_and(|kept| Arc::ptr_eq(&kept.client, &client)) {
                    state.kept = None;
                }
                drop(state);
                client.close();
            }
            Carrier::Owned(client) => client.close(),
            Carrier::Stream => {}
        }
    }
}

/// A stream for one request. With `reuse`, a usable kept connection carries it; otherwise a
/// raced dial does, and a QUIC winner is kept for later requests. Without `reuse` the request
/// gets a connection of its own and the kept one is left alone.
///
/// # Errors
/// Every carrier of the dial failed, or the kept connection refused a new stream.
pub(crate) async fn acquire(config: &GatewaySessionConfig, reuse: bool) -> Result<Lease, SdkError> {
    let key = SlotKey::for_config(config).filter(|_| reuse);
    let Some(key) = key else {
        return dial_unkept(config).await;
    };
    let slot = slot(key);
    let network = config.network_monitor.current_network();
    let mut state = slot.lock().await;
    if let Some(kept) = state.kept.as_mut() {
        if kept.network == network && kept.client.is_live() {
            kept.last_used = Instant::now();
            let client = Arc::clone(&kept.client);
            drop(state);
            let stream = client.open_bidi_stream().await?;
            tracing::debug!(gateway_addr = %config.gateway_addr, "gateway request on kept connection");
            return Ok(Lease {
                stream: Box::new(stream),
                carrier: Carrier::Kept(slot, client),
                reused: true,
            });
        }
        if let Some(stale) = state.kept.take() {
            stale.client.close();
        }
    }
    // The slot stays locked through the dial, so concurrent requests share one dial.
    let dialed = dial_logged(config).await?;
    match dialed {
        DialedGateway::Quic { client, stream } => {
            let client = Arc::new(*client);
            state.kept =
                Some(Kept { client: Arc::clone(&client), network, last_used: Instant::now() });
            if !state.closer {
                state.closer = true;
                drop(tokio::spawn(close_when_idle(Arc::clone(&slot))));
            }
            drop(state);
            Ok(Lease { stream, carrier: Carrier::Kept(slot, client), reused: false })
        }
        DialedGateway::TcpTls { stream } => {
            Ok(Lease { stream, carrier: Carrier::Stream, reused: false })
        }
    }
}

async fn dial_unkept(config: &GatewaySessionConfig) -> Result<Lease, SdkError> {
    let (client, stream) = dial_logged(config).await?.into_parts();
    let carrier = client.map_or(Carrier::Stream, Carrier::Owned);
    Ok(Lease { stream, carrier, reused: false })
}

async fn dial_logged(config: &GatewaySessionConfig) -> Result<DialedGateway, SdkError> {
    let started = Instant::now();
    let dialed = super::auto_dial::dial_auto_raced(config).await?;
    tracing::debug!(
        carrier = dialed.carrier().label(),
        elapsed_ms = started.elapsed().as_millis(),
        gateway_addr = %config.gateway_addr,
        "gateway request connection dialed"
    );
    Ok(dialed)
}

/// Holds the slot while a connection is kept in it, and closes that connection after
/// [`IDLE_CLOSE`] without a request. Dropped with the runtime that dialed the connection.
async fn close_when_idle(slot: Arc<Slot>) {
    loop {
        let wait = {
            let mut state = slot.lock().await;
            match state.kept.as_ref() {
                Some(kept) => IDLE_CLOSE.saturating_sub(kept.last_used.elapsed()),
                None => {
                    state.closer = false;
                    return;
                }
            }
        };
        tokio::time::sleep(wait).await;
        let mut state = slot.lock().await;
        if state.kept.as_ref().is_some_and(|kept| kept.last_used.elapsed() >= IDLE_CLOSE)
            && let Some(kept) = state.kept.take()
        {
            tracing::debug!("gateway request connection closed after idle");
            kept.client.close();
        }
    }
}
