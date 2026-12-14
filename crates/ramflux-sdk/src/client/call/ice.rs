// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Cached ICE servers for one authenticated account.
//!
//! The call actor reads [`IceAccount`] under the account writer, drops the writer,
//! then calls [`ice_servers`]. This module never holds the writer across a network
//! wait. Cache until 60 seconds before `expires_at`. An ICE restart refetches only
//! when that margin has passed. A failed fetch returns direct candidates, unless
//! `calls.always_relay` is set, which returns [`IceServersError::RelayUnavailable`].
//! Credential fields are not logged. Lock and sign-out call [`clear_account`].
//!
//! The voice call transport is the caller and is not on this branch, so the fetch API has no use yet.
#![allow(
    dead_code,
    reason = "voice call transport calls this fetch API; that lane is not on this branch"
)]

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use zeroize::Zeroize;

use crate::SdkError;
use crate::bus::connection_manager::SessionContext;
use crate::bus::state::LocalBusAccountState;
use ramflux_protocol::{TURN_CREDENTIAL_TTL_SECONDS, TurnCredentials};
use rtc::peer_connection::configuration::RTCIceTransportPolicy;
use rtc::peer_connection::transport::RTCIceServer;

const CACHE_CAP: usize = 32;
const EXPIRY_MARGIN_SECONDS: u64 = 60;
const CLOCK_SKEW_TOLERANCE_SECONDS: u64 = ramflux_protocol::custody::CLOCK_SKEW_SECONDS;
const USERNAME_MAX: usize = 128;
const CREDENTIAL_MAX: usize = 128;
const URL_MAX: usize = 512;

/// Account facts captured under the writer, before any network wait.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct IceAccount {
    /// Cache key: the session root commitment, or the principal id when that is empty.
    pub account_key: String,
    /// `calls.always_relay`. Absent storage means false.
    pub always_relay: bool,
}

/// ICE servers for one peer connection.
///
/// Clone `servers` into the peer connection before this value drops. Dropping
/// zeroizes TURN usernames and credentials. `Debug` does not print them.
#[derive(Clone)]
#[must_use]
pub(crate) struct IceServers {
    /// STUN, then TURN, from [`ice_servers_from_turn`]. Empty means direct candidates only.
    pub servers: Vec<RTCIceServer>,
    /// Copied from [`IceAccount::always_relay`] on a successful fetch. False for direct-only.
    pub relay_only: bool,
    /// [`RTCIceTransportPolicy::Relay`] when `relay_only` is set, otherwise `All`.
    pub transport_policy: RTCIceTransportPolicy,
    /// Unix expiry of the TURN credential. `None` when the list is direct-only.
    pub expires_at: Option<u64>,
}

impl std::fmt::Debug for IceServers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IceServers")
            .field("server_count", &self.servers.len())
            .field("relay_only", &self.relay_only)
            .field("transport_policy", &self.transport_policy)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Drop for IceServers {
    fn drop(&mut self) {
        for server in &mut self.servers {
            server.username.zeroize();
            server.credential.zeroize();
        }
    }
}

/// Fetch failed and the account requires a relay. Fail the call with this error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IceServersError {
    /// `calls.always_relay` is set and no usable TURN credential is available.
    RelayUnavailable,
}

impl std::fmt::Display for IceServersError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RelayUnavailable => formatter.write_str("relay_unavailable"),
        }
    }
}

impl std::error::Error for IceServersError {}

struct Cached {
    credentials: TurnCredentials,
}

#[derive(Default)]
struct Row {
    generation: u64,
    cached: Option<Cached>,
}

fn cache() -> &'static Mutex<BTreeMap<String, Row>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, Row>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn lock() -> std::sync::MutexGuard<'static, BTreeMap<String, Row>> {
    cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Drops cached credentials for one account. A fetch that started earlier cannot write back.
pub(crate) fn clear_account(key: &str) {
    if key.is_empty() {
        return;
    }
    let mut rows = lock();
    let row = rows.entry(key.to_owned()).or_default();
    row.generation = row.generation.saturating_add(1);
    row.cached = None;
}

/// Reads the cache key and `calls.always_relay` for [`ice_servers`].
///
/// Call this inside the account writer, then drop the writer before the fetch.
///
/// # Errors
/// The account key is missing, or the encrypted setting is unreadable or malformed.
pub(crate) fn ice_account(account: &LocalBusAccountState) -> Result<IceAccount, SdkError> {
    let account_key = if account.principal_commitment.is_empty() {
        account.gateway_config.principal_id.clone()
    } else {
        account.principal_commitment.clone()
    };
    if account_key.is_empty() {
        return Err(SdkError::LocalBus("turn credential account is missing".into()));
    }
    let always_relay = account.client.account_db()?.calls_always_relay()?;
    Ok(IceAccount { account_key, always_relay })
}

fn generation_of(key: &str) -> u64 {
    lock().get(key).map_or(0, |row| row.generation)
}

fn fresh(key: &str, now: u64) -> Option<TurnCredentials> {
    let mut rows = lock();
    let row = rows.get_mut(key)?;
    let live = row.cached.as_ref().is_some_and(|cached| cache_live(&cached.credentials, now));
    if !live {
        row.cached = None;
        return None;
    }
    row.cached.as_ref().map(|cached| cached.credentials.clone())
}

fn store(key: &str, generation: u64, credentials: TurnCredentials) {
    let mut rows = lock();
    if rows.len() >= CACHE_CAP && !rows.contains_key(key) {
        let evict = rows
            .iter()
            .find(|(id, row)| id.as_str() != key && row.cached.is_none())
            .map(|(id, _)| id.clone())
            .or_else(|| rows.keys().find(|id| id.as_str() != key).cloned());
        if let Some(evict) = evict {
            let _ = rows.remove(&evict);
        }
    }
    let row = rows.entry(key.to_owned()).or_default();
    if row.generation != generation {
        return;
    }
    row.cached = Some(Cached { credentials });
}

fn unix_now() -> u64 {
    u64::try_from(crate::time::now_unix_timestamp()).unwrap_or(0)
}

fn cache_live(credentials: &TurnCredentials, now: u64) -> bool {
    credentials.expires_at.checked_sub(EXPIRY_MARGIN_SECONDS).is_some_and(|deadline| now < deadline)
}

fn usable(credentials: &TurnCredentials, now: u64) -> bool {
    if credentials.ttl_seconds == 0 || credentials.ttl_seconds > TURN_CREDENTIAL_TTL_SECONDS {
        return false;
    }
    let Some(latest) = now
        .checked_add(credentials.ttl_seconds)
        .and_then(|end| end.checked_add(CLOCK_SKEW_TOLERANCE_SECONDS))
    else {
        return false;
    };
    let Some(earliest) = now.checked_add(EXPIRY_MARGIN_SECONDS) else {
        return false;
    };
    credentials.expires_at > earliest
        && credentials.expires_at <= latest
        && stun_url(&credentials.urls).is_some()
        && relay_urls(&credentials.urls)
        && !credentials.username.is_empty()
        && credentials.username.len() <= USERNAME_MAX
        && !credentials.credential.is_empty()
        && credentials.credential.len() <= CREDENTIAL_MAX
}

fn relay_urls(urls: &[String]) -> bool {
    urls.len() == 3
        && urls.iter().all(|url| {
            !url.is_empty() && url.len() <= URL_MAX && !url.contains(['\r', '\n', '@', '#'])
        })
        && urls.iter().any(|url| url.starts_with("turn:") && url.ends_with("?transport=udp"))
        && urls.iter().any(|url| url.starts_with("turn:") && url.ends_with("?transport=tcp"))
        && urls.iter().any(|url| url.starts_with("turns:") && url.ends_with("?transport=tcp"))
}

fn stun_url(urls: &[String]) -> Option<String> {
    let udp =
        urls.iter().find(|url| url.starts_with("turn:") && url.ends_with("?transport=udp"))?;
    let host = udp.strip_prefix("turn:")?.strip_suffix("?transport=udp")?;
    if host.is_empty() || host.contains(['/', '?', '#', '@', ' ']) {
        return None;
    }
    Some(format!("stun:{host}"))
}

fn transport_policy(relay_only: bool) -> RTCIceTransportPolicy {
    if relay_only { RTCIceTransportPolicy::Relay } else { RTCIceTransportPolicy::All }
}

fn direct_only() -> IceServers {
    IceServers {
        servers: Vec::new(),
        relay_only: false,
        transport_policy: RTCIceTransportPolicy::All,
        expires_at: None,
    }
}

fn from_credentials(credentials: &TurnCredentials, relay_only: bool) -> IceServers {
    IceServers {
        servers: ice_servers_from_turn(credentials),
        relay_only,
        transport_policy: transport_policy(relay_only),
        expires_at: Some(credentials.expires_at),
    }
}

fn fetch_failed(always_relay: bool) -> Result<IceServers, IceServersError> {
    if always_relay { Err(IceServersError::RelayUnavailable) } else { Ok(direct_only()) }
}

/// The only builder of [`RTCIceServer`] values from [`TurnCredentials`].
///
/// Index 0 is STUN with an empty username and credential. Index 1 is the three
/// TURN URLs with the REST username and credential. An unusable credential
/// returns an empty list. `relay_only` is not applied here; it maps to
/// [`RTCIceTransportPolicy::Relay`] on [`IceServers::transport_policy`].
#[must_use]
pub(crate) fn ice_servers_from_turn(credentials: &TurnCredentials) -> Vec<RTCIceServer> {
    let Some(stun) = stun_url(&credentials.urls) else {
        return Vec::new();
    };
    if !relay_urls(&credentials.urls)
        || credentials.username.is_empty()
        || credentials.credential.is_empty()
    {
        return Vec::new();
    }
    vec![
        RTCIceServer { urls: vec![stun], username: String::new(), credential: String::new() },
        RTCIceServer {
            urls: credentials.urls.clone(),
            username: credentials.username.clone(),
            credential: credentials.credential.clone(),
        },
    ]
}

async fn fetch(session: &SessionContext, key: &str) -> Result<TurnCredentials, ()> {
    let generation = generation_of(key);
    let timeout = session.call_deadline().saturating_duration_since(tokio::time::Instant::now());
    let credentials = session
        .priority_call(|engine| Box::pin(async move { engine.turn_credentials().await }), timeout)
        .await
        .map_err(|_| ())?;
    if !usable(&credentials, unix_now()) {
        return Err(());
    }
    let stored = credentials.clone();
    store(key, generation, stored);
    Ok(credentials)
}

/// Returns the account's ICE servers.
///
/// `session` is the live gateway session. `account` comes from [`ice_account`]
/// and must be read without holding the writer across this await. `restart`
/// is true on ICE restart: a still-fresh cache is kept, and an expired cache
/// is refetched. A fetch failure with `always_relay` false is direct candidates.
///
/// # Errors
/// [`IceServersError::RelayUnavailable`] when the fetch fails and `calls.always_relay` is set.
pub(crate) async fn ice_servers(
    session: &SessionContext,
    account: &IceAccount,
    restart: bool,
) -> Result<IceServers, IceServersError> {
    if account.account_key.is_empty() {
        return fetch_failed(account.always_relay);
    }
    let now = unix_now();
    if let Some(credentials) = fresh(&account.account_key, now) {
        tracing::debug!(restart, "turn credentials cache hit");
        return Ok(from_credentials(&credentials, account.always_relay));
    }
    tracing::debug!(restart, "turn credentials cache miss");
    if let Ok(credentials) = fetch(session, &account.account_key).await {
        Ok(from_credentials(&credentials, account.always_relay))
    } else {
        tracing::debug!(restart, "turn credential fetch failed");
        fetch_failed(account.always_relay)
    }
}
