// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded HTTP(S) client-record retrieval.
use super::{Duration, SdkError, WellKnownClientRecord, node_error, now_unix_timestamp};
pub(crate) fn discovery_origin(input: &str) -> Result<String, SdkError> {
    let origin = if input.contains("://") { input.to_owned() } else { format!("https://{input}") };
    let url = reqwest::Url::parse(&origin).map_err(|_| node_error("invalid node URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return Err(node_error("node URL must be an HTTP(S) origin without credentials"));
    }
    Ok(url.origin().ascii_serialization())
}

pub(crate) async fn fetch_client_record(input: &str) -> Result<WellKnownClientRecord, SdkError> {
    if crate::mls::group::transport_cause::active() {
        return crate::mls::group::transport_cause::phase(
            "discovery",
            "discovery.http",
            1,
            fetch_client_record_once(input, None),
        )
        .await;
    }
    fetch_client_record_once(input, None).await
}

pub(crate) async fn fetch_client_record_with_ca(
    input: &str,
    extra_root_ca_pem: Option<&str>,
) -> Result<WellKnownClientRecord, SdkError> {
    fetch_client_record_once(input, extra_root_ca_pem).await
}

/// Signed client record of the node `node_id`, reached through the origin `root` stores for it.
///
/// A node this data root has added or confirmed is fetched from its stored `discovery_url`,
/// port included; the record must then name `node_id`. A node with no stored origin is fetched
/// by its id, as before. A verified record is reused for the same origin for a short while.
///
/// # Errors
/// An unreadable node store, a discovery failure, or a record that names another node.
pub(crate) async fn fetch_node_client_record(
    root: &std::path::Path,
    node_id: &str,
) -> Result<WellKnownClientRecord, SdkError> {
    // Harness `.test` names keep their explicit loopback map.
    let mapped = ramflux_transport::test_node_discovery_origin(node_id)?.is_some();
    let stored =
        if mapped { None } else { super::NodeStore::stored_discovery_origin(root, node_id)? };
    let Some(origin) = stored else {
        tracing::debug!(node_id, "node discovery by node id; no stored origin");
        return fetch_client_record_kept(node_id).await;
    };
    tracing::debug!(node_id, origin = %origin, "node discovery through stored origin");
    let record = fetch_client_record_kept(&origin).await?;
    if record.node_id != node_id {
        return Err(node_error("discovery node_id mismatch"));
    }
    Ok(record)
}

/// How long a verified client record is reused for the same origin. The record is signed for a
/// day, so a kept copy stays authentic, but a node redeploy can move its addresses or change its
/// capabilities and version. Reuse is therefore kept to five minutes and never outlives the
/// record's own expiry; a failed dial to an address it named drops it at once
/// ([`forget_node_client_record`]).
const KEPT_RECORD_TTL: Duration = Duration::from_secs(300);
/// Bound on kept records; expired entries are dropped first, then everything.
const KEPT_RECORD_MAX: usize = 64;

struct KeptRecord {
    record: WellKnownClientRecord,
    until: std::time::Instant,
}

/// Kept per runtime and origin, so independent runtimes (and tests) never share an entry.
type KeptRecords = std::collections::HashMap<(tokio::runtime::Id, String), KeptRecord>;
static KEPT_RECORDS: std::sync::LazyLock<std::sync::Mutex<KeptRecords>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(KeptRecords::new()));

fn kept_records() -> std::sync::MutexGuard<'static, KeptRecords> {
    KEPT_RECORDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// [`fetch_client_record`] through the per-origin record cache.
async fn fetch_client_record_kept(input: &str) -> Result<WellKnownClientRecord, SdkError> {
    let Ok(runtime) = tokio::runtime::Handle::try_current().map(|handle| handle.id()) else {
        return fetch_client_record(input).await;
    };
    #[cfg(test)]
    if super::DISCOVERY_CLIENT.try_with(|_| ()).is_ok() {
        return fetch_client_record(input).await;
    }
    let key = (runtime, record_origin(input)?);
    let now = std::time::Instant::now();
    if let Some(kept) = kept_records().get(&key).filter(|kept| kept.until > now) {
        tracing::debug!(origin = %key.1, "node discovery record reused");
        return Ok(kept.record.clone());
    }
    let record = fetch_client_record(input).await?;
    let wall = now_unix_timestamp().unsigned_abs();
    let ttl =
        ramflux_protocol::discovery_cache_ttl(record.expires_at, wall, KEPT_RECORD_TTL.as_secs());
    let now = std::time::Instant::now();
    if let Some(until) = now.checked_add(Duration::from_secs(ttl)).filter(|_| ttl > 0) {
        let mut kept = kept_records();
        kept.retain(|_, entry| entry.until > now);
        if kept.len() >= KEPT_RECORD_MAX {
            kept.clear();
        }
        kept.insert(key, KeptRecord { record: record.clone(), until });
    }
    Ok(record)
}

/// Drop every kept record of `node_id` after a dial to an address it named failed, so the next
/// discovery reads the node's current record.
pub(crate) fn forget_node_client_record(node_id: &str) {
    kept_records().retain(|_, entry| entry.record.node_id != node_id);
}

async fn fetch_client_record_once(
    input: &str,
    extra_root_ca_pem: Option<&str>,
) -> Result<WellKnownClientRecord, SdkError> {
    let mut url = reqwest::Url::parse(&record_origin(input)?)
        .map_err(|_| node_error("invalid discovery origin"))?;
    url.set_path("/.well-known/ramflux/client");
    url.set_query(None);
    url.set_fragment(None);
    let client = if let Some(pem) = extra_root_ca_pem {
        let cert = reqwest::Certificate::from_pem(pem.as_bytes())
            .map_err(|error| node_error(&error.to_string()))?;
        discovery_builder(reqwest::Client::builder(), &url)
            .https_only(true)
            .add_root_certificate(cert)
            .build()
            .map_err(discovery_error)?
    } else {
        shared_client(&url)?
    };
    #[cfg(test)]
    let client = super::DISCOVERY_CLIENT.try_with(Clone::clone).unwrap_or(client);
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(discovery_error)?
        .error_for_status()
        .map_err(discovery_error)?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(discovery_error)? {
        if bytes.len().saturating_add(chunk.len()) > 1024 * 1024 {
            return Err(node_error("discovery record exceeds size limit"));
        }
        bytes.extend_from_slice(&chunk);
    }
    let record: WellKnownClientRecord = serde_json::from_slice(&bytes)?;
    let now = now_unix_timestamp().unsigned_abs();
    let verified = ramflux_protocol::VerifiedWellKnownClientRecord::verify(&record, now)?;
    if !input.contains("://") && verified.record().node_id != input {
        return Err(node_error("discovery node_id mismatch"));
    }
    ramflux_protocol::message::outer::admit_discovered_profile(&verified)?;
    Ok(verified.record().clone())
}

/// Fetch the built-in operator rotation statement, if the node presents one.
///
/// A missing document, a transport failure, or an I-JSON rejection is `None`.
/// Callers then leave `key_changed` set. The statement is not a discovery record.
pub(crate) async fn fetch_builtin_key_rotation(
    input: &str,
) -> Option<ramflux_protocol::BuiltinNodeKeyRotation> {
    let Ok(origin) = record_origin(input) else {
        return None;
    };
    let Ok(mut url) = reqwest::Url::parse(&origin) else {
        return None;
    };
    url.set_path(ramflux_protocol::BUILTIN_NODE_KEY_ROTATION_PATH);
    url.set_query(None);
    url.set_fragment(None);
    let Ok(client) = shared_client(&url) else {
        return None;
    };
    #[cfg(test)]
    let client = super::DISCOVERY_CLIENT.try_with(Clone::clone).unwrap_or(client);
    let Ok(mut response) = client.get(url).send().await.map_err(discovery_error) else {
        tracing::warn!("built-in key rotation document was not fetched");
        return None;
    };
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return None;
    }
    if !response.status().is_success() {
        tracing::warn!(status = %response.status(), "built-in key rotation document was not served");
        return None;
    }
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if bytes.len().saturating_add(chunk.len())
                    > ramflux_protocol::BUILTIN_NODE_KEY_ROTATION_MAX_BYTES
                {
                    tracing::warn!("built-in key rotation document exceeds size limit");
                    return None;
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(error) => {
                let error = discovery_error(error);
                tracing::warn!(%error, "built-in key rotation document was not read");
                return None;
            }
        }
    }
    match ramflux_protocol::parse_i_json::<ramflux_protocol::BuiltinNodeKeyRotation>(&bytes) {
        Ok(statement) => Some(statement),
        Err(error) => {
            tracing::warn!(%error, "built-in key rotation document rejected");
            None
        }
    }
}

/// Harness `.test` names use the explicit loopback map. Any other name stays on HTTPS.
fn record_origin(input: &str) -> Result<String, SdkError> {
    if !input.contains("://")
        && let Some(origin) = ramflux_transport::test_node_discovery_origin(input)?
    {
        return Ok(origin);
    }
    discovery_origin(input)
}

fn discovery_error(error: reqwest::Error) -> SdkError {
    ramflux_transport::TransportError::HttpClient(error.without_url()).into()
}

/// Bound on shared discovery clients (one per runtime and proxy choice).
const SHARED_CLIENT_MAX: usize = 16;

type SharedClients = std::sync::Mutex<Vec<((tokio::runtime::Id, bool), reqwest::Client)>>;
static SHARED_CLIENTS: SharedClients = std::sync::Mutex::new(Vec::new());

/// One discovery client per runtime and proxy choice, so its connection pool is reused across
/// lookups. A pooled connection is driven by the runtime that opened it, hence the runtime key.
fn shared_client(url: &reqwest::Url) -> Result<reqwest::Client, SdkError> {
    let build = || discovery_builder(reqwest::Client::builder(), url).build();
    let Ok(runtime) = tokio::runtime::Handle::try_current().map(|handle| handle.id()) else {
        return build().map_err(discovery_error);
    };
    let key = (runtime, private_host(url));
    let mut clients = SHARED_CLIENTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, client)) = clients.iter().find(|(held, _)| *held == key) {
        return Ok(client.clone());
    }
    let client = build().map_err(discovery_error)?;
    if clients.len() >= SHARED_CLIENT_MAX {
        clients.remove(0);
    }
    clients.push((key, client.clone()));
    Ok(client)
}

fn discovery_builder(
    builder: reqwest::ClientBuilder,
    url: &reqwest::Url,
) -> reqwest::ClientBuilder {
    // reqwest reads the process-default rustls provider when the client is built.
    ramflux_transport::ensure_tls_crypto_provider_installed();
    // Private discovery addresses must not be disclosed to an environment-configured proxy.
    let builder = if private_host(url) { builder.no_proxy() } else { builder };
    builder.timeout(Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none())
}

fn private_host(url: &reqwest::Url) -> bool {
    let host = url.host_str().unwrap_or_default().trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => {
                ip.is_loopback() || ip.is_private() || ip.is_link_local()
            }
            Ok(std::net::IpAddr::V6(ip)) => {
                ip.is_loopback()
                    || ip.is_unique_local()
                    || ip.is_unicast_link_local()
                    || ip
                        .to_ipv4_mapped()
                        .is_some_and(|ip| ip.is_loopback() || ip.is_private() || ip.is_link_local())
            }
            Err(_) => false,
        }
}

#[cfg(test)]
#[path = "discovery_proxy_tests.rs"]
mod proxy_tests;
