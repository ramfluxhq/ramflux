// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Cached ICE servers for one authenticated account.
//!
//! W-VOICE calls [`ice_servers`] at its single ICE-list fill point. The list is
//! the TURN REST URLs, username and credential. `relay_only` is
//! `calls.always_relay` (absent means false) and selects relay-only ICE policy.
//! Cache until the monotonic deadline of request start plus `ttl_seconds`.
//! Clear the account on lock and sign-out. Credential fields are not logged.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use crate::SdkError;
use crate::bus::state::LocalBusAccountState;
use crate::gateway::GatewaySessionAccess;
use ramflux_protocol::{TURN_CREDENTIAL_TTL_SECONDS, TurnCredentials};

const CACHE_CAP: usize = 32;
const USERNAME_MAX: usize = 128;
const CREDENTIAL_MAX: usize = 128;
const URL_MAX: usize = 512;

/// ICE servers from the cached relay-credential call, plus the account policy.
///
/// Clone the username and credential into the peer connection before this value
/// drops. Dropping zeroizes those two fields.
#[must_use]
pub(crate) struct IceServerList {
    /// The three TURN URLs: UDP, TCP, and TLS over TCP.
    pub urls: Vec<String>,
    /// TURN REST username. Never log it.
    pub username: String,
    /// TURN REST password. Never log it.
    pub credential: String,
    /// True when `calls.always_relay` is set. The peer connection then uses relay-only policy.
    pub relay_only: bool,
}

impl std::fmt::Debug for IceServerList {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("IceServerList(<redacted>)")
    }
}

impl Drop for IceServerList {
    fn drop(&mut self) {
        self.username.zeroize();
        self.credential.zeroize();
    }
}

struct Cached {
    urls: Vec<String>,
    username: String,
    credential: String,
    deadline: Instant,
}

impl Drop for Cached {
    fn drop(&mut self) {
        self.username.zeroize();
        self.credential.zeroize();
    }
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

/// Drops cached credentials for one account. Lock and sign-out call this.
/// A fetch that started earlier cannot write the row back.
pub(crate) fn clear_account(key: &str) {
    if key.is_empty() {
        return;
    }
    let mut rows = lock();
    let row = rows.entry(key.to_owned()).or_default();
    row.generation = row.generation.saturating_add(1);
    row.cached = None;
}

fn cache_key(account: &LocalBusAccountState) -> Result<String, SdkError> {
    let key = if account.principal_commitment.is_empty() {
        account.gateway_config.principal_id.clone()
    } else {
        account.principal_commitment.clone()
    };
    if key.is_empty() {
        return Err(SdkError::LocalBus("turn credential account is missing".into()));
    }
    Ok(key)
}

fn generation_of(key: &str) -> u64 {
    lock().get(key).map(|row| row.generation).unwrap_or(0)
}

fn fresh(key: &str) -> Option<(Vec<String>, String, String)> {
    let mut rows = lock();
    let row = rows.get_mut(key)?;
    let live = row.cached.as_ref().is_some_and(|cached| Instant::now() < cached.deadline);
    if !live {
        row.cached = None;
        return None;
    }
    let cached = row.cached.as_ref()?;
    Some((cached.urls.clone(), cached.username.clone(), cached.credential.clone()))
}

fn store(
    key: &str,
    generation: u64,
    urls: Vec<String>,
    username: String,
    credential: String,
    deadline: Instant,
) {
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
    row.cached = Some(Cached { urls, username, credential, deadline });
}

fn unix_now() -> u64 {
    u64::try_from(crate::time::now_unix_timestamp()).unwrap_or(0)
}

fn usable(credentials: &TurnCredentials, now: u64) -> bool {
    credentials.ttl_seconds > 0
        && credentials.ttl_seconds <= TURN_CREDENTIAL_TTL_SECONDS
        && credentials.expires_at > now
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

async fn fetch(
    account: &mut LocalBusAccountState,
    key: &str,
) -> Result<(Vec<String>, String, String), SdkError> {
    let generation = generation_of(key);
    let mut engine = account.session_client().await?;
    let started = Instant::now();
    let result = engine.turn_credentials().await;
    account.apply_session_metadata(engine);
    let credentials = result?;
    if !usable(&credentials, unix_now()) {
        return Err(SdkError::GatewaySessionRejected("turn credentials unusable".into()));
    }
    let Some(deadline) = started.checked_add(Duration::from_secs(credentials.ttl_seconds)) else {
        return Err(SdkError::GatewaySessionRejected("turn credentials unusable".into()));
    };
    if Instant::now() >= deadline {
        return Err(SdkError::GatewaySessionRejected("turn credentials unusable".into()));
    }
    let urls = credentials.urls.clone();
    let username = credentials.username.clone();
    let credential = credentials.credential.clone();
    store(key, generation, urls.clone(), username.clone(), credential.clone(), deadline);
    Ok((urls, username, credential))
}

/// Returns the account's ICE servers, fetching when the TTL cache is empty or due.
///
/// `relay_only` is read on every call, including a cache hit.
///
/// # Errors
/// The account is missing, storage fails, the live session refuses the request,
/// or the returned credentials are already expired or the wrong shape.
pub(crate) async fn ice_servers(
    account: &mut LocalBusAccountState,
) -> Result<IceServerList, SdkError> {
    let key = cache_key(account)?;
    let (urls, username, credential) = match fresh(&key) {
        Some(hit) => hit,
        None => fetch(account, &key).await?,
    };
    let relay_only = account.client.account_db()?.calls_always_relay()?;
    Ok(IceServerList { urls, username, credential, relay_only })
}
