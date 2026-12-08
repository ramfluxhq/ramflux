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
            fetch_client_record_once(input),
        )
        .await;
    }
    fetch_client_record_once(input).await
}

/// Signed client record of the node `node_id`, reached through the origin `root` stores for it.
///
/// A node this data root has added or confirmed is fetched from its stored `discovery_url`,
/// port included; the record must then name `node_id`. A node with no stored origin is fetched
/// by its id, as before.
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
        return fetch_client_record(node_id).await;
    };
    tracing::debug!(node_id, origin = %origin, "node discovery through stored origin");
    let record = fetch_client_record(&origin).await?;
    if record.node_id != node_id {
        return Err(node_error("discovery node_id mismatch"));
    }
    Ok(record)
}

async fn fetch_client_record_once(input: &str) -> Result<WellKnownClientRecord, SdkError> {
    let mut url = reqwest::Url::parse(&record_origin(input)?)
        .map_err(|_| node_error("invalid discovery origin"))?;
    url.set_path("/.well-known/ramflux/client");
    url.set_query(None);
    url.set_fragment(None);
    let client =
        discovery_builder(reqwest::Client::builder(), &url).build().map_err(discovery_error)?;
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
    let Ok(client) =
        discovery_builder(reqwest::Client::builder(), &url).build().map_err(discovery_error)
    else {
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

fn discovery_builder(
    builder: reqwest::ClientBuilder,
    url: &reqwest::Url,
) -> reqwest::ClientBuilder {
    // reqwest reads the process-default rustls provider when the client is built.
    ramflux_transport::ensure_tls_crypto_provider_installed();
    let host = url.host_str().unwrap_or_default().trim_start_matches('[').trim_end_matches(']');
    let local = host == "localhost"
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
        };
    // Private discovery addresses must not be disclosed to an environment-configured proxy.
    let builder = if local { builder.no_proxy() } else { builder };
    builder.timeout(Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none())
}

#[cfg(test)]
#[path = "discovery_proxy_tests.rs"]
mod proxy_tests;
