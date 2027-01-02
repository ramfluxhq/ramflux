// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use std::sync::{Arc, Mutex};

use crate::{NotifyHttpClient, NotifyMeshClient, RouterAsyncMeshClient, RouterMeshClient};

const ROUTER_ASYNC_ENDPOINT_ENV: &str = "RAMFLUX_ROUTER_ASYNC_ENDPOINT";
const ROUTER_ASYNC_SERVER_NAME_ENV: &str = "RAMFLUX_ROUTER_ASYNC_SERVER_NAME";
const ROUTER_ASYNC_PEER_CA_PEM_ENV: &str = "RAMFLUX_ROUTER_ASYNC_PEER_CA_PEM";
const ROUTER_ASYNC_PEER_CA_PEM_FILE_ENV: &str = "RAMFLUX_ROUTER_ASYNC_PEER_CA_PEM_FILE";
const NOTIFY_MESH_ENDPOINT_ENV: &str = "RAMFLUX_NOTIFY_MESH_ENDPOINT";
const NOTIFY_MESH_SERVER_NAME_ENV: &str = "RAMFLUX_NOTIFY_MESH_SERVER_NAME";
const NOTIFY_MESH_PEER_CA_PEM_ENV: &str = "RAMFLUX_NOTIFY_MESH_PEER_CA_PEM";
const NOTIFY_MESH_PEER_CA_PEM_FILE_ENV: &str = "RAMFLUX_NOTIFY_MESH_PEER_CA_PEM_FILE";
const DEFAULT_ROUTER_ASYNC_ENDPOINT: &str = "ramflux-router:17444";
const DEFAULT_NOTIFY_MESH_ENDPOINT: &str = "ramflux-notify:18085";

pub(crate) fn router_mesh_client(
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<RouterMeshClient> {
    let endpoint = config.mesh.endpoints.get("router").cloned().unwrap_or_default();
    if endpoint.is_empty() {
        return Err(anyhow::anyhow!("missing router mesh endpoint"));
    }
    Ok(RouterMeshClient {
        endpoint,
        server_name: "ramflux-router".to_owned(),
        tls: ramflux_transport::MeshTlsConfig {
            ca_cert: config.mesh.ca_cert.clone().into(),
            service_cert: config.mesh.service_cert.clone().into(),
            service_key: config.mesh.service_key.clone().into(),
        },
        client: ramflux_transport::MeshHttpClient::new(),
        async_mesh: router_async_mesh_client(config)?,
    })
}

fn router_async_mesh_client(
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<Option<RouterAsyncMeshClient>> {
    let Some(endpoint) =
        env_default_endpoint(ROUTER_ASYNC_ENDPOINT_ENV, DEFAULT_ROUTER_ASYNC_ENDPOINT)
    else {
        return Ok(None);
    };
    Ok(Some(RouterAsyncMeshClient {
        endpoint,
        server_name: non_empty_env(ROUTER_ASYNC_SERVER_NAME_ENV)
            .unwrap_or_else(|| "ramflux-router".to_owned()),
        tls: ramflux_transport::MeshTlsConfig {
            ca_cert: config.mesh.ca_cert.clone().into(),
            service_cert: config.mesh.service_cert.clone().into(),
            service_key: config.mesh.service_key.clone().into(),
        },
        peer_ca_pems: router_async_peer_ca_pems(config)?,
    }))
}

pub(crate) fn notify_http_client(
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<NotifyHttpClient> {
    Ok(NotifyHttpClient {
        endpoint: ramflux_node_core::environment::var("RAMFLUX_NOTIFY_HTTP_URL")
            .unwrap_or_else(|_| "http://ramflux-notify:18083".to_owned()),
        signer: ramflux_node_core::require_node_service_signing_key(config)?,
        mesh: notify_mesh_client(config)?,
        #[cfg(test)]
        wake_calls: Arc::new(std::sync::atomic::AtomicU64::new(0)),
    })
}

fn notify_mesh_client(
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<Option<NotifyMeshClient>> {
    notify_mesh_client_from_endpoint_value(
        config,
        ramflux_node_core::environment::var(NOTIFY_MESH_ENDPOINT_ENV).ok().as_deref(),
    )
}

fn notify_mesh_client_from_endpoint_value(
    config: &ramflux_node_core::NodeServiceConfig,
    endpoint_value: Option<&str>,
) -> anyhow::Result<Option<NotifyMeshClient>> {
    let Some(endpoint) = endpoint_from_env_value(endpoint_value, DEFAULT_NOTIFY_MESH_ENDPOINT)
    else {
        return Ok(None);
    };
    Ok(Some(NotifyMeshClient {
        endpoint,
        server_name: non_empty_env(NOTIFY_MESH_SERVER_NAME_ENV)
            .unwrap_or_else(|| "ramflux-notify".to_owned()),
        tls: ramflux_transport::MeshTlsConfig {
            ca_cert: config.mesh.ca_cert.clone().into(),
            service_cert: config.mesh.service_cert.clone().into(),
            service_key: config.mesh.service_key.clone().into(),
        },
        peer_ca_pems: notify_mesh_peer_ca_pems(config)?,
    }))
}

fn non_empty_env(name: &str) -> Option<String> {
    ramflux_node_core::environment::var(name).ok().and_then(|value| {
        let trimmed = value.trim();
        // podman-compose does not expand ${VAR:-default}, so an unset compose var can
        // arrive as the literal "${VAR:-...}". Treat that as absent instead of a real
        // value (otherwise e.g. an empty async router endpoint reads as configured and
        // then tries to open a literal PEM path).
        if trimmed.starts_with("${") {
            return None;
        }
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn env_default_endpoint(name: &str, default: &str) -> Option<String> {
    match ramflux_node_core::environment::var(name) {
        Ok(value) => endpoint_from_env_value(Some(&value), default),
        Err(std::env::VarError::NotPresent) => endpoint_from_env_value(None, default),
        Err(std::env::VarError::NotUnicode(_)) => None,
    }
}

fn endpoint_from_env_value(value: Option<&str>, default: &str) -> Option<String> {
    let Some(value) = value else {
        return Some(default.to_owned());
    };
    let trimmed = value.trim();
    if trimmed.starts_with("${") {
        return Some(default.to_owned());
    }
    if trimmed.is_empty() || is_env_disabled(trimmed) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn is_env_disabled(value: &str) -> bool {
    value == "0"
        || value.eq_ignore_ascii_case("false")
        || value.eq_ignore_ascii_case("off")
        || value.eq_ignore_ascii_case("no")
}

fn notify_mesh_peer_ca_pems(
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<Vec<String>> {
    if let Some(pem) = non_empty_env(NOTIFY_MESH_PEER_CA_PEM_ENV) {
        return Ok(vec![pem]);
    }
    let path = non_empty_env(NOTIFY_MESH_PEER_CA_PEM_FILE_ENV)
        .unwrap_or_else(|| config.mesh.ca_cert.clone());
    Ok(vec![std::fs::read_to_string(&path)?])
}

fn router_async_peer_ca_pems(
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<Vec<String>> {
    if let Some(pem) = non_empty_env(ROUTER_ASYNC_PEER_CA_PEM_ENV) {
        return Ok(vec![pem]);
    }
    let path = non_empty_env(ROUTER_ASYNC_PEER_CA_PEM_FILE_ENV)
        .unwrap_or_else(|| config.mesh.ca_cert.clone());
    Ok(vec![std::fs::read_to_string(&path)?])
}

#[cfg(feature = "itest-http")]
pub(crate) fn pre_auth_gate(
    request: &ramflux_node_core::NodeHttpRequest,
    peer: std::net::IpAddr,
    state: &Arc<Mutex<ramflux_node_core::GatewayState>>,
) -> anyhow::Result<Option<ramflux_node_core::GatewayPreAuthChallengeResponse>> {
    crate::pre_auth::admit(peer, request.pre_auth_cookie.as_deref(), state)
}

pub(crate) fn gateway_state(
    state: &Arc<Mutex<ramflux_node_core::GatewayState>>,
) -> anyhow::Result<std::sync::MutexGuard<'_, ramflux_node_core::GatewayState>> {
    state.lock().map_err(|error| anyhow::anyhow!("gateway state lock poisoned: {error}"))
}

#[cfg(feature = "itest-http")]
pub(crate) fn is_timeout_error(error: &ramflux_node_core::NodeCoreError) -> bool {
    matches!(error, ramflux_node_core::NodeCoreError::ItestHttp(message) if message.contains("timed out") || message.contains("WouldBlock"))
}

pub(crate) fn router_post_json<T, R>(
    router: &RouterMeshClient,
    path: &str,
    value: &T,
) -> Result<R, ramflux_transport::TransportError>
where
    T: serde::Serialize,
    R: serde::de::DeserializeOwned,
{
    router.client.post_json(&router.endpoint, path, &router.tls, &router.server_name, value)
}

pub(crate) async fn router_post_json_async<T, R>(
    router: &RouterMeshClient,
    path: &str,
    value: &T,
) -> Result<R, ramflux_transport::TransportError>
where
    T: serde::Serialize,
    R: serde::de::DeserializeOwned,
{
    router_post_json_until(router, path, value, std::time::Instant::now() + ROUTER_POST_BUDGET)
        .await
}

/// Total budget for a router POST whose caller names no deadline of its own.
const ROUTER_POST_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

fn deadline_exceeded() -> ramflux_transport::TransportError {
    ramflux_transport::TransportError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "router request deadline exceeded",
    ))
}

/// Posts to the router, bounded end to end by the caller's absolute `deadline`: the QUIC attempt,
/// the blocking fallback after a QUIC failure and its stale-connection retry all share it.
pub(crate) async fn router_post_json_until<T, R>(
    router: &RouterMeshClient,
    path: &str,
    value: &T,
    deadline: std::time::Instant,
) -> Result<R, ramflux_transport::TransportError>
where
    T: serde::Serialize,
    R: serde::de::DeserializeOwned,
{
    let quic = router.async_mesh.as_ref().map(|async_mesh| {
        move |_deadline: std::time::Instant| async move {
            // Only the router's envelope hot path accepts the postcard wire format.
            if path == "/mvp0/envelope" {
                ramflux_transport::mesh_quic_post_postcard_with_peer_ca_pems_async(
                    &async_mesh.endpoint,
                    path,
                    &async_mesh.tls,
                    &async_mesh.server_name,
                    &async_mesh.peer_ca_pems,
                    value,
                )
                .await
            } else {
                ramflux_transport::mesh_quic_post_json_with_peer_ca_pems_async(
                    &async_mesh.endpoint,
                    path,
                    &async_mesh.tls,
                    &async_mesh.server_name,
                    &async_mesh.peer_ca_pems,
                    value,
                )
                .await
            }
        }
    });
    // Without a configured async router endpoint, or after a QUIC failure, fall back to the
    // blocking mesh client. That client blocks on a std mpsc recv, so it must not run directly on
    // the async gateway QUIC worker (it would stall the runtime and the gateway never becomes
    // ready). It runs on a blocking thread that carries the same absolute deadline.
    let fallback = |deadline: std::time::Instant| async move {
        let body = serde_json::to_value(value)?;
        let response = router_post_json_blocking_until(router, path, &body, deadline).await?;
        Ok(serde_json::from_value(response)?)
    };
    post_quic_then_fallback(deadline, quic, fallback).await
}

/// Runs the QUIC stage (when configured) and then the blocking fallback. Both stages are handed
/// the caller's original absolute `deadline`; the QUIC stage is additionally cut off at it, and a
/// QUIC transport failure leaves the fallback only what remains of that same bound.
async fn post_quic_then_fallback<R, Q, QF, B, BF>(
    deadline: std::time::Instant,
    quic: Option<Q>,
    fallback: B,
) -> Result<R, ramflux_transport::TransportError>
where
    Q: FnOnce(std::time::Instant) -> QF,
    QF: std::future::Future<Output = Result<R, ramflux_transport::TransportError>>,
    B: FnOnce(std::time::Instant) -> BF,
    BF: std::future::Future<Output = Result<R, ramflux_transport::TransportError>>,
{
    if let Some(quic) = quic {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match tokio::time::timeout(remaining, quic(deadline)).await {
            Err(_elapsed) => return Err(deadline_exceeded()),
            Ok(Ok(response)) => return Ok(response),
            Ok(Err(error @ ramflux_transport::TransportError::Quic(_))) => {
                tracing::warn!(%error, "router async QUIC mesh failed; falling back to blocking mesh");
            }
            Ok(Err(error)) => return Err(error),
        }
    }
    fallback(deadline).await
}

/// Raises a flag when the awaiting future is dropped, so a worker that has not started yet
/// skips its request instead of dialing for a caller that is gone.
struct CancelOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// Runs one blocking router POST that cannot outlive `deadline`, across DNS, connect, handshake,
/// every read and the stale-connection retry.
///
/// Ownership: the shutdown admission (`begin_service_request`) is taken here and moved into the
/// blocking worker, so it is released only when the worker actually exits, even when the awaiting
/// caller times out or is dropped first.
async fn router_post_json_blocking_until(
    router: &RouterMeshClient,
    path: &str,
    body: &serde_json::Value,
    deadline: std::time::Instant,
) -> Result<serde_json::Value, ramflux_transport::TransportError> {
    let admission = ramflux_node_core::begin_service_request().ok_or_else(|| {
        ramflux_transport::TransportError::Quic("gateway is shutting down".to_owned())
    })?;
    router_post_json_blocking_owned(router, path, body, deadline, admission).await
}

/// Same as [`router_post_json_blocking_until`] with the admission guard supplied by the caller.
///
/// Resource owners: the blocking worker owns the router clone, the request body, the `admission`
/// guard and the socket it dials; it drops the guard last, as it exits. The awaiting future owns
/// only the `CancelOnDrop` flag, which tells a worker that has not started to skip its dial.
async fn router_post_json_blocking_owned<A: Send + 'static>(
    router: &RouterMeshClient,
    path: &str,
    body: &serde_json::Value,
    deadline: std::time::Instant,
    admission: A,
) -> Result<serde_json::Value, ramflux_transport::TransportError> {
    if std::time::Instant::now() >= deadline {
        return Err(deadline_exceeded());
    }
    let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _cancel_on_drop = CancelOnDrop(std::sync::Arc::clone(&cancelled));
    let router = router.clone();
    let path = path.to_owned();
    let body = body.clone();
    tokio::task::spawn_blocking(move || {
        let _admission = admission;
        if cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return Err(deadline_exceeded());
        }
        router.client.post_json_with_deadline(
            &router.endpoint,
            &path,
            &router.tls,
            &router.server_name,
            &body,
            deadline,
        )
    })
    .await
    .map_err(|error| {
        ramflux_transport::TransportError::Quic(format!("router blocking join failed: {error}"))
    })?
}

pub(crate) fn router_get_json<R>(
    router: &RouterMeshClient,
    path: &str,
) -> Result<R, ramflux_transport::TransportError>
where
    R: serde::de::DeserializeOwned,
{
    router.client.get_json(&router.endpoint, path, &router.tls, &router.server_name)
}

pub(crate) async fn router_get_json_async<R>(
    router: &RouterMeshClient,
    path: &str,
) -> Result<R, ramflux_transport::TransportError>
where
    R: serde::de::DeserializeOwned,
{
    if let Some(async_mesh) = &router.async_mesh {
        match ramflux_transport::mesh_quic_get_json_with_peer_ca_pems_async(
            &async_mesh.endpoint,
            path,
            &async_mesh.tls,
            &async_mesh.server_name,
            &async_mesh.peer_ca_pems,
        )
        .await
        {
            Ok(response) => return Ok(response),
            Err(error @ ramflux_transport::TransportError::Quic(_)) => {
                tracing::warn!(
                    %error,
                    "router async QUIC GET mesh failed; falling back to blocking mesh"
                );
            }
            Err(error) => return Err(error),
        }
    }
    router_get_json_blocking_async(router, path).await
}

async fn router_get_json_blocking_async<R>(
    router: &RouterMeshClient,
    path: &str,
) -> Result<R, ramflux_transport::TransportError>
where
    R: serde::de::DeserializeOwned,
{
    let router = router.clone();
    let path = path.to_owned();
    let response: serde_json::Value =
        tokio::task::spawn_blocking(move || router_get_json::<serde_json::Value>(&router, &path))
            .await
            .map_err(|error| {
                ramflux_transport::TransportError::Quic(format!(
                    "router blocking GET join failed: {error}"
                ))
            })??;
    Ok(serde_json::from_value(response)?)
}

pub(crate) async fn router_cursor_async(
    router: &RouterMeshClient,
    target_delivery_id: &str,
) -> Result<Option<ramflux_node_core::InboxCursorResponse>, ramflux_transport::TransportError> {
    router_get_json_async(router, &format!("/mvp0/cursor/{target_delivery_id}")).await
}

pub(crate) async fn router_inbox_async(
    router: &RouterMeshClient,
    target_delivery_id: &str,
    after_inbox_seq: u64,
    limit: usize,
) -> Result<ramflux_node_core::InboxFetchResponse, ramflux_transport::TransportError> {
    router_get_json_async(
        router,
        &format!("/mvp1/inbox/{target_delivery_id}?after={after_inbox_seq}&limit={limit}"),
    )
    .await
}

pub(crate) async fn router_session_async(
    router: &RouterMeshClient,
    target_delivery_id: &str,
) -> Result<Option<ramflux_node_core::SessionDescriptor>, ramflux_transport::TransportError> {
    crate::registration::note_identity_rejection(
        router_get_json_async(router, &format!("/s1/session/{target_delivery_id}")).await,
    )
}

pub(crate) async fn lookup_target_owner_epoch(
    router: &RouterMeshClient,
    target_delivery_id: &str,
) -> Option<ramflux_node_core::DeliveryOwnerEpoch> {
    if target_delivery_id.is_empty()
        || target_delivery_id.contains('/')
        || target_delivery_id.contains('?')
        || target_delivery_id.chars().any(char::is_control)
    {
        return None;
    }
    let path = format!("{}{target_delivery_id}", ramflux_node_core::DELIVERY_OWNER_EPOCH_PREFIX);
    router_get_json_async::<ramflux_node_core::DeliveryOwnerEpoch>(router, &path).await.ok()
}

pub(crate) fn notify_offline_wake(
    notify: &NotifyHttpClient,
    store: &ramflux_node_core::GatewayRedbStore,
    input: &crate::notify_wake::OfflineWakeInput<'_>,
) -> anyhow::Result<()> {
    let Some(signed_wake) = crate::notify_wake::signed_offline_wake(store, &notify.signer, input)?
    else {
        return Ok(());
    };
    post_signed_wake(notify, input.target_delivery_id, signed_wake, input.now)
}

pub(crate) fn post_signed_wake(
    notify: &NotifyHttpClient,
    target_delivery_id: &str,
    signed_wake: ramflux_protocol::SignedWakeV2,
    now: u64,
) -> anyhow::Result<()> {
    const BUSY_BACKOFF_MS: [u64; 4] = [15, 30, 60, 120];
    #[cfg(test)]
    notify.wake_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let request = S13WakeRequest {
        device_delivery_id: target_delivery_id.to_owned(),
        signed_wake,
        queued_at: now,
    };
    let mut attempt = 0_usize;
    let response = loop {
        match post_signed_wake_once(notify, &request) {
            Ok(response) => break response,
            Err(error)
                if error.to_string().contains("call_authority_busy")
                    && BUSY_BACKOFF_MS.get(attempt).is_some() =>
            {
                if let Some(&delay_ms) = BUSY_BACKOFF_MS.get(attempt) {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                attempt = attempt.saturating_add(1);
            }
            Err(error) => return Err(error),
        }
    };
    observe_s13_wake_response(&response);
    Ok(())
}

fn post_signed_wake_once(
    notify: &NotifyHttpClient,
    request: &S13WakeRequest,
) -> anyhow::Result<S13WakeResponse> {
    if let Some(mesh) = &notify.mesh {
        match ramflux_transport::mesh_quic_post_json_with_peer_ca_pems(
            &mesh.endpoint,
            "/s13/notify/wake",
            &mesh.tls,
            &mesh.server_name,
            &mesh.peer_ca_pems,
            request,
        ) {
            Ok(response) => Ok(response),
            Err(error @ ramflux_transport::TransportError::Quic(_)) => {
                tracing::warn!(%error, "notify QUIC mesh failed; falling back to HTTP notify path");
                notify_offline_wake_http(notify, request)
            }
            Err(error) => Err(error.into()),
        }
    } else {
        notify_offline_wake_http(notify, request)
    }
}

fn notify_offline_wake_http(
    notify: &NotifyHttpClient,
    request: &S13WakeRequest,
) -> anyhow::Result<S13WakeResponse> {
    Ok(ramflux_node_core::itest_http_post_json(
        &format!("{}/s13/notify/wake", notify.endpoint),
        request,
    )?)
}

fn observe_s13_wake_response(response: &S13WakeResponse) {
    let _observed = (&response.entry.queue_id, response.attempts.len());
}

#[derive(serde::Deserialize, serde::Serialize)]
struct S13WakeRequest {
    device_delivery_id: String,
    signed_wake: ramflux_protocol::SignedWakeV2,
    queued_at: u64,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct S13WakeResponse {
    entry: ramflux_node_core::NotifyQueueEntry,
    attempts: Vec<ramflux_node_core::ProviderPushAttempt>,
}

#[cfg(test)]
#[path = "clients_deadline_tests.rs"]
mod deadline_tests;

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::TcpListener;
    use std::path::Path;
    use std::process::Command;
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn mesh_endpoint_defaults_keep_router_and_notify_quic_with_opt_out() {
        assert_eq!(
            endpoint_from_env_value(None, DEFAULT_ROUTER_ASYNC_ENDPOINT).as_deref(),
            Some(DEFAULT_ROUTER_ASYNC_ENDPOINT)
        );
        assert_eq!(
            endpoint_from_env_value(
                Some("${RAMFLUX_ROUTER_ASYNC_ENDPOINT:-}"),
                DEFAULT_ROUTER_ASYNC_ENDPOINT
            )
            .as_deref(),
            Some(DEFAULT_ROUTER_ASYNC_ENDPOINT)
        );
        assert_eq!(
            endpoint_from_env_value(Some(" custom-router:17444 "), DEFAULT_ROUTER_ASYNC_ENDPOINT)
                .as_deref(),
            Some("custom-router:17444")
        );
        assert!(endpoint_from_env_value(Some(""), DEFAULT_ROUTER_ASYNC_ENDPOINT).is_none());
        assert!(endpoint_from_env_value(Some("0"), DEFAULT_ROUTER_ASYNC_ENDPOINT).is_none());
        assert_eq!(
            endpoint_from_env_value(None, DEFAULT_NOTIFY_MESH_ENDPOINT).as_deref(),
            Some(DEFAULT_NOTIFY_MESH_ENDPOINT)
        );
        assert_eq!(
            endpoint_from_env_value(
                Some("${RAMFLUX_NOTIFY_MESH_ENDPOINT:-}"),
                DEFAULT_NOTIFY_MESH_ENDPOINT
            )
            .as_deref(),
            Some(DEFAULT_NOTIFY_MESH_ENDPOINT)
        );
        assert!(endpoint_from_env_value(Some(""), DEFAULT_NOTIFY_MESH_ENDPOINT).is_none());
        assert!(endpoint_from_env_value(Some("0"), DEFAULT_NOTIFY_MESH_ENDPOINT).is_none());
        assert!(endpoint_from_env_value(Some("off"), DEFAULT_NOTIFY_MESH_ENDPOINT).is_none());
        assert!(endpoint_from_env_value(Some("false"), DEFAULT_NOTIFY_MESH_ENDPOINT).is_none());
        assert_eq!(
            endpoint_from_env_value(Some(" ramflux-notify:18085 "), DEFAULT_NOTIFY_MESH_ENDPOINT)
                .as_deref(),
            Some("ramflux-notify:18085")
        );
    }

    #[test]
    fn notify_offline_wake_posts_over_mesh_when_configured()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_cert_root("gateway_notify_mesh")?;
        let gateway = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-gateway")?;
        let notify = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-notify")?;
        let (endpoint, received) =
            spawn_notify_mesh_echo_server(notify.tls.clone(), gateway.ca_pem.clone())?;
        let signer = ramflux_node_core::NodeServiceSigningKey::from_seed(test_signing_seed());
        let client = NotifyHttpClient {
            endpoint: "http://unused-notify-http".to_owned(),
            signer: signer.clone(),
            mesh: Some(NotifyMeshClient {
                endpoint,
                server_name: "ramflux-notify".to_owned(),
                tls: gateway.tls,
                peer_ca_pems: vec![notify.ca_pem],
            }),
            wake_calls: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let envelope = test_envelope("env_notify_mesh");
        let (store, _temp) = wake_store("mesh")?;
        let now = ramflux_node_core::now_unix_seconds();

        notify_offline_wake(
            &client,
            &store,
            &crate::notify_wake::OfflineWakeInput {
                source_identity: "source-mesh",
                source_epoch: 1,
                target_owner_epoch: 4,
                target_delivery_id: "target_notify_mesh",
                envelope: &envelope,
                now,
            },
        )?;

        let request = received.recv_timeout(Duration::from_secs(5))?;
        assert_eq!(request.device_delivery_id, "target_notify_mesh");
        assert_ne!(request.signed_wake.body.wake_id, "wake_env_notify_mesh");
        assert!(!request.signed_wake.body.wake_id.contains("env_notify_mesh"));
        assert_eq!(request.signed_wake.body.target_delivery_id, "target_notify_mesh");
        assert_eq!(request.signed_wake.body.target_owner_epoch, 4);
        assert_eq!(request.signed_wake.body.class, ramflux_protocol::WakeClass::Message);
        signer.verify_wake_v2(&request.signed_wake)?;
        Ok(())
    }

    #[test]
    fn notify_offline_wake_falls_back_to_http_when_quic_transport_fails()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_cert_root("gateway_notify_mesh_fallback")?;
        let gateway = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-gateway")?;
        let notify = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-notify")?;
        let (endpoint, received) = spawn_notify_http_echo_server()?;
        let signer = ramflux_node_core::NodeServiceSigningKey::from_seed(test_signing_seed());
        let client = NotifyHttpClient {
            endpoint: format!("http://{endpoint}"),
            signer: signer.clone(),
            mesh: Some(NotifyMeshClient {
                endpoint: "127.0.0.1:0".to_owned(),
                server_name: "ramflux-notify".to_owned(),
                tls: gateway.tls,
                peer_ca_pems: vec![notify.ca_pem],
            }),
            wake_calls: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let envelope = test_envelope("env_notify_mesh_fallback");
        let (store, _temp) = wake_store("fallback")?;
        let now = ramflux_node_core::now_unix_seconds();

        notify_offline_wake(
            &client,
            &store,
            &crate::notify_wake::OfflineWakeInput {
                source_identity: "source-fallback",
                source_epoch: 1,
                target_owner_epoch: 4,
                target_delivery_id: "target_notify_mesh_fallback",
                envelope: &envelope,
                now,
            },
        )?;

        let request = received.recv_timeout(Duration::from_secs(5))?;
        assert_eq!(request.device_delivery_id, "target_notify_mesh_fallback");
        assert_ne!(request.signed_wake.body.wake_id, "wake_env_notify_mesh_fallback");
        assert!(!request.signed_wake.body.wake_id.contains("env_notify_mesh_fallback"));
        signer.verify_wake_v2(&request.signed_wake)?;
        Ok(())
    }

    #[test]
    fn notify_offline_wake_retries_transient_call_authority_busy_and_fails_on_non_busy_500()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let endpoint = listener.local_addr()?.to_string();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_hits = Arc::clone(&hits);
        std::thread::spawn(move || {
            for idx in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else { break };
                let Ok(Some(req)) = ramflux_node_core::read_itest_http_request(&mut stream) else {
                    break;
                };
                server_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                match idx {
                    0 | 1 => {
                        let _ = ramflux_node_core::write_itest_json_response(
                            &mut stream,
                            "500 Internal Server Error",
                            &serde_json::json!({ "error": "call_authority_busy" }),
                        );
                    }
                    2 => {
                        let Ok(parsed) = serde_json::from_slice::<S13WakeRequest>(&req.body) else {
                            break;
                        };
                        let resp = S13WakeResponse {
                            entry: notify_queue_entry_from_request(&parsed),
                            attempts: Vec::new(),
                        };
                        let _ = ramflux_node_core::write_itest_json_response(
                            &mut stream,
                            "200 OK",
                            &resp,
                        );
                    }
                    _ => {
                        let _ = ramflux_node_core::write_itest_json_response(
                            &mut stream,
                            "500 Internal Server Error",
                            &serde_json::json!({ "error": "send_authority_invalid" }),
                        );
                    }
                }
            }
        });

        let signer = ramflux_node_core::NodeServiceSigningKey::from_seed(test_signing_seed());
        let client = NotifyHttpClient {
            endpoint: format!("http://{endpoint}"),
            signer,
            mesh: None,
            wake_calls: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let (store, _temp) = wake_store("busy_retry")?;
        let now = ramflux_node_core::now_unix_seconds();

        // Positive case: 2 transient `call_authority_busy` 500s followed by 200 OK succeeds.
        let env_ok = test_envelope("env_notify_busy_ok");
        notify_offline_wake(
            &client,
            &store,
            &crate::notify_wake::OfflineWakeInput {
                source_identity: "source-busy",
                source_epoch: 1,
                target_owner_epoch: 4,
                target_delivery_id: "target_notify_busy",
                envelope: &env_ok,
                now,
            },
        )?;
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);

        // Negative control: non-busy 500 (`send_authority_invalid`) fails immediately after 1 try.
        let env_fail = test_envelope("env_notify_non_busy_fail");
        let err = notify_offline_wake(
            &client,
            &store,
            &crate::notify_wake::OfflineWakeInput {
                source_identity: "source-busy",
                source_epoch: 1,
                target_owner_epoch: 4,
                target_delivery_id: "target_notify_busy",
                envelope: &env_fail,
                now,
            },
        )
        .expect_err("non-busy 500 must not be swallowed");
        assert!(err.to_string().contains("send_authority_invalid"));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 4);
        Ok(())
    }

    #[test]
    fn router_post_json_async_posts_over_mesh_when_configured()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_cert_root("gateway_router_async_mesh")?;
        let gateway = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-gateway")?;
        let router = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-router")?;
        let (endpoint, received) =
            spawn_router_mesh_echo_server(router.tls.clone(), gateway.ca_pem.clone())?;
        let client = RouterMeshClient {
            endpoint: "unused-blocking-router".to_owned(),
            server_name: "ramflux-router".to_owned(),
            tls: gateway.tls.clone(),
            client: ramflux_transport::MeshHttpClient::new(),
            async_mesh: Some(RouterAsyncMeshClient {
                endpoint,
                server_name: "ramflux-router".to_owned(),
                tls: gateway.tls,
                peer_ca_pems: vec![router.ca_pem],
            }),
        };
        let envelope = test_envelope("env_router_async_mesh");
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let response: ramflux_node_core::EnvelopeSubmitResponse =
            runtime.block_on(router_post_json_async(&client, "/mvp0/envelope", &envelope))?;

        assert_eq!(response.outcome, "offline_queued");
        assert_eq!(response.target_delivery_id, "target_notify_mesh");
        let request = received.recv_timeout(Duration::from_secs(5))?;
        assert_eq!(request.envelope_id, "env_router_async_mesh");
        Ok(())
    }

    #[test]
    fn router_post_json_async_falls_back_to_blocking_mesh_when_quic_transport_fails()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_cert_root("gateway_router_async_mesh_fallback")?;
        let gateway = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-gateway")?;
        let router = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-router")?;
        let (endpoint, received) =
            spawn_router_blocking_mesh_echo_server(router.tls.clone(), gateway.ca_pem.clone())?;
        let gateway_tls_trusting_router = ramflux_transport::MeshTlsConfig {
            ca_cert: router.tls.ca_cert.clone(),
            service_cert: gateway.tls.service_cert.clone(),
            service_key: gateway.tls.service_key.clone(),
        };
        let client = RouterMeshClient {
            endpoint,
            server_name: "ramflux-router".to_owned(),
            tls: gateway_tls_trusting_router.clone(),
            client: ramflux_transport::MeshHttpClient::new(),
            async_mesh: Some(RouterAsyncMeshClient {
                endpoint: "127.0.0.1:0".to_owned(),
                server_name: "ramflux-router".to_owned(),
                tls: gateway_tls_trusting_router,
                peer_ca_pems: vec![router.ca_pem],
            }),
        };
        let envelope = test_envelope("env_router_async_mesh_fallback");
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let response: ramflux_node_core::EnvelopeSubmitResponse =
            runtime.block_on(router_post_json_async(&client, "/mvp0/envelope", &envelope))?;

        assert_eq!(response.outcome, "offline_queued");
        assert_eq!(response.target_delivery_id, "target_notify_mesh");
        let request = received.recv_timeout(Duration::from_secs(5))?;
        assert_eq!(request.envelope_id, "env_router_async_mesh_fallback");
        Ok(())
    }

    #[test]
    fn router_get_json_async_gets_over_mesh_when_configured()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_cert_root("gateway_router_async_get_mesh")?;
        let gateway = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-gateway")?;
        let router = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-router")?;
        let (endpoint, received) = spawn_router_mesh_get_server(
            router.tls.clone(),
            gateway.ca_pem.clone(),
            "/mvp0/cursor/target_async_get",
            "quic",
        )?;
        let client = RouterMeshClient {
            endpoint: "unused-blocking-router".to_owned(),
            server_name: "ramflux-router".to_owned(),
            tls: gateway.tls.clone(),
            client: ramflux_transport::MeshHttpClient::new(),
            async_mesh: Some(RouterAsyncMeshClient {
                endpoint,
                server_name: "ramflux-router".to_owned(),
                tls: gateway.tls,
                peer_ca_pems: vec![router.ca_pem],
            }),
        };
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;

        let response: serde_json::Value =
            runtime.block_on(router_get_json_async(&client, "/mvp0/cursor/target_async_get"))?;

        assert_eq!(response["transport"], "quic");
        assert_eq!(received.recv_timeout(Duration::from_secs(5))?, "/mvp0/cursor/target_async_get");
        Ok(())
    }

    #[test]
    fn router_get_json_async_without_async_mesh_uses_blocking_mesh()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_cert_root("gateway_router_async_get_opt_out")?;
        let gateway = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-gateway")?;
        let router = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-router")?;
        let (endpoint, received) = spawn_router_blocking_mesh_get_server(
            router.tls.clone(),
            gateway.ca_pem.clone(),
            "/mvp0/cursor/target_get_opt_out",
            "blocking",
        )?;
        let gateway_tls_trusting_router = ramflux_transport::MeshTlsConfig {
            ca_cert: router.tls.ca_cert.clone(),
            service_cert: gateway.tls.service_cert.clone(),
            service_key: gateway.tls.service_key.clone(),
        };
        let client = RouterMeshClient {
            endpoint,
            server_name: "ramflux-router".to_owned(),
            tls: gateway_tls_trusting_router,
            client: ramflux_transport::MeshHttpClient::new(),
            async_mesh: None,
        };
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;

        let response: serde_json::Value =
            runtime.block_on(router_get_json_async(&client, "/mvp0/cursor/target_get_opt_out"))?;

        assert_eq!(response["transport"], "blocking");
        assert_eq!(
            received.recv_timeout(Duration::from_secs(5))?,
            "/mvp0/cursor/target_get_opt_out"
        );
        Ok(())
    }

    #[test]
    fn router_get_json_async_falls_back_to_blocking_mesh_when_quic_transport_fails()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_cert_root("gateway_router_async_get_fallback")?;
        let gateway = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-gateway")?;
        let router = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-router")?;
        let (endpoint, received) = spawn_router_blocking_mesh_get_server(
            router.tls.clone(),
            gateway.ca_pem.clone(),
            "/mvp0/cursor/target_get_fallback",
            "fallback",
        )?;
        let gateway_tls_trusting_router = ramflux_transport::MeshTlsConfig {
            ca_cert: router.tls.ca_cert.clone(),
            service_cert: gateway.tls.service_cert.clone(),
            service_key: gateway.tls.service_key.clone(),
        };
        let client = RouterMeshClient {
            endpoint,
            server_name: "ramflux-router".to_owned(),
            tls: gateway_tls_trusting_router.clone(),
            client: ramflux_transport::MeshHttpClient::new(),
            async_mesh: Some(RouterAsyncMeshClient {
                endpoint: "127.0.0.1:0".to_owned(),
                server_name: "ramflux-router".to_owned(),
                tls: gateway_tls_trusting_router,
                peer_ca_pems: vec![router.ca_pem],
            }),
        };
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;

        let response: serde_json::Value =
            runtime.block_on(router_get_json_async(&client, "/mvp0/cursor/target_get_fallback"))?;

        assert_eq!(response["transport"], "fallback");
        assert_eq!(
            received.recv_timeout(Duration::from_secs(5))?,
            "/mvp0/cursor/target_get_fallback"
        );
        Ok(())
    }

    #[test]
    fn gateway_clients_default_router_and_notify_to_quic_when_env_absent()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_cert_root("gateway_default_quic_clients")?;
        let gateway = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-gateway")?;
        let config = test_gateway_config(&gateway.tls);

        let router = router_async_mesh_client(&config)?.ok_or_else(|| {
            test_error("router async mesh client should default to production QUIC")
        })?;
        let notify = notify_mesh_client(&config)?
            .ok_or_else(|| test_error("notify mesh client should default to production QUIC"))?;

        assert_eq!(router.endpoint, DEFAULT_ROUTER_ASYNC_ENDPOINT);
        assert_eq!(notify.endpoint, DEFAULT_NOTIFY_MESH_ENDPOINT);
        Ok(())
    }

    #[test]
    fn gateway_notify_mesh_endpoint_can_opt_out() -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_cert_root("gateway_notify_mesh_opt_out")?;
        let gateway = issue_test_ca_and_service_cert(&root, "node-mesh-a", "ramflux-gateway")?;
        let config = test_gateway_config(&gateway.tls);

        assert!(notify_mesh_client_from_endpoint_value(&config, Some("off"))?.is_none());
        Ok(())
    }

    fn spawn_notify_http_echo_server()
    -> Result<(String, mpsc::Receiver<S13WakeRequest>), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let endpoint = listener.local_addr()?.to_string();
        let (request_tx, request_rx) = mpsc::channel::<S13WakeRequest>();
        std::thread::spawn(move || {
            let result: Result<(), String> = (|| {
                let (mut stream, _) = listener.accept().map_err(|source| source.to_string())?;
                let request = ramflux_node_core::read_itest_http_request(&mut stream)
                    .map_err(|source| source.to_string())?
                    .ok_or_else(|| "missing notify HTTP request".to_owned())?;
                if request.method != "POST" || request.path != "/s13/notify/wake" {
                    return Err(format!(
                        "unexpected notify HTTP request {} {}",
                        request.method, request.path
                    ));
                }
                let request: S13WakeRequest =
                    serde_json::from_slice(&request.body).map_err(|source| source.to_string())?;
                let response = S13WakeResponse {
                    entry: notify_queue_entry_from_request(&request),
                    attempts: Vec::new(),
                };
                request_tx.send(request).map_err(|source| source.to_string())?;
                ramflux_node_core::write_itest_json_response(&mut stream, "200 OK", &response)
                    .map_err(|source| source.to_string())
            })();
            if let Err(error) = result {
                tracing::debug!(%error, "gateway notify HTTP fallback test server stopped");
            }
        });
        Ok((endpoint, request_rx))
    }

    fn spawn_notify_mesh_echo_server(
        server_tls: ramflux_transport::MeshTlsConfig,
        trusted_gateway_ca: String,
    ) -> Result<(String, mpsc::Receiver<S13WakeRequest>), Box<dyn std::error::Error>> {
        let (endpoint_tx, endpoint_rx) = mpsc::channel::<Result<String, String>>();
        let (request_tx, request_rx) = mpsc::channel::<S13WakeRequest>();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|source| source.to_string());
            let Ok(runtime) = runtime else {
                let _ = endpoint_tx.send(runtime.map(|_| String::new()));
                return;
            };
            let result: Result<(), String> = runtime.block_on(async move {
                let roots = Arc::new(move || Ok(vec![trusted_gateway_ca.clone()]));
                let server = ramflux_transport::MeshQuicServer::bind_with_pem_roots_provider(
                    "127.0.0.1:0",
                    &server_tls,
                    roots,
                )
                .map_err(|source| source.to_string())?;
                endpoint_tx
                    .send(
                        server
                            .local_addr()
                            .map(|addr| addr.to_string())
                            .map_err(|source| source.to_string()),
                    )
                    .map_err(|source| source.to_string())?;
                let connection =
                    server.accept_connection().await.map_err(|source| source.to_string())?;
                let accepted =
                    ramflux_transport::MeshQuicServer::accept_request_on_connection(&connection)
                        .await
                        .map_err(|source| source.to_string())?;
                if accepted.request.method != "POST" || accepted.request.path != "/s13/notify/wake"
                {
                    return Err(format!(
                        "unexpected notify mesh request {} {}",
                        accepted.request.method, accepted.request.path
                    ));
                }
                let request: S13WakeRequest = serde_json::from_value(accepted.request.body.clone())
                    .map_err(|source| source.to_string())?;
                let response = S13WakeResponse {
                    entry: notify_queue_entry_from_request(&request),
                    attempts: Vec::new(),
                };
                request_tx.send(request).map_err(|source| source.to_string())?;
                accepted
                    .write_json_response(200, &response)
                    .await
                    .map_err(|source| source.to_string())?;
                std::future::pending::<()>().await;
                Ok(())
            });
            if let Err(error) = result {
                tracing::debug!(%error, "gateway notify mesh test server stopped");
            }
        });
        let endpoint = endpoint_rx
            .recv()
            .map_err(|source| test_error(source.to_string()))?
            .map_err(test_error)?;
        Ok((endpoint, request_rx))
    }

    fn spawn_router_blocking_mesh_echo_server(
        server_tls: ramflux_transport::MeshTlsConfig,
        trusted_gateway_ca: String,
    ) -> Result<(String, mpsc::Receiver<ramflux_protocol::Envelope>), Box<dyn std::error::Error>>
    {
        let server = ramflux_transport::MeshTlsServer::bind("127.0.0.1:0", &server_tls)?;
        let endpoint = server.local_addr()?.to_string();
        let (request_tx, request_rx) = mpsc::channel::<ramflux_protocol::Envelope>();
        std::thread::spawn(move || {
            let result: Result<(), String> = (|| {
                let mut accepted = server
                    .accept_authenticated_with_pem_roots(&server_tls, &[trusted_gateway_ca])
                    .map_err(|source| source.to_string())?
                    .stream;
                let request = ramflux_transport::read_mesh_http_request(&mut accepted)
                    .map_err(|source| source.to_string())?
                    .ok_or_else(|| "missing router blocking mesh request".to_owned())?;
                if request.method != "POST" || request.path != "/mvp0/envelope" {
                    return Err(format!(
                        "unexpected router blocking mesh request {} {}",
                        request.method, request.path
                    ));
                }
                let request: ramflux_protocol::Envelope =
                    serde_json::from_slice(&request.body).map_err(|source| source.to_string())?;
                let response = ramflux_node_core::EnvelopeSubmitResponse {
                    migration_refusal: None,
                    outcome: "offline_queued".to_owned(),
                    target_delivery_id: request.target_delivery_id.clone(),
                    inbox_seq: Some(1),
                    cursor: None,
                    nack: None,
                };
                request_tx.send(request).map_err(|source| source.to_string())?;
                ramflux_transport::write_mesh_json_response(&mut accepted, "200 OK", &response)
                    .map_err(|source| source.to_string())?;
                ramflux_transport::close_mesh_server_stream(&mut accepted)
                    .map_err(|source| source.to_string())
            })();
            if let Err(error) = result {
                tracing::debug!(%error, "gateway router blocking mesh fallback test server stopped");
            }
        });
        Ok((endpoint, request_rx))
    }

    fn spawn_router_blocking_mesh_get_server(
        server_tls: ramflux_transport::MeshTlsConfig,
        trusted_gateway_ca: String,
        expected_path: &str,
        transport: &str,
    ) -> Result<(String, mpsc::Receiver<String>), Box<dyn std::error::Error>> {
        let server = ramflux_transport::MeshTlsServer::bind("127.0.0.1:0", &server_tls)?;
        let endpoint = server.local_addr()?.to_string();
        let expected_path = expected_path.to_owned();
        let transport = transport.to_owned();
        let (request_tx, request_rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            let result: Result<(), String> = (|| {
                let mut accepted = server
                    .accept_authenticated_with_pem_roots(&server_tls, &[trusted_gateway_ca])
                    .map_err(|source| source.to_string())?
                    .stream;
                let request = ramflux_transport::read_mesh_http_request(&mut accepted)
                    .map_err(|source| source.to_string())?
                    .ok_or_else(|| "missing router blocking mesh GET request".to_owned())?;
                if request.method != "GET" || request.path != expected_path {
                    return Err(format!(
                        "unexpected router blocking mesh GET request {} {}",
                        request.method, request.path
                    ));
                }
                request_tx.send(request.path).map_err(|source| source.to_string())?;
                let response = serde_json::json!({ "transport": transport });
                ramflux_transport::write_mesh_json_response(&mut accepted, "200 OK", &response)
                    .map_err(|source| source.to_string())?;
                ramflux_transport::close_mesh_server_stream(&mut accepted)
                    .map_err(|source| source.to_string())
            })();
            if let Err(error) = result {
                tracing::debug!(%error, "gateway router blocking mesh GET test server stopped");
            }
        });
        Ok((endpoint, request_rx))
    }

    fn spawn_router_mesh_echo_server(
        server_tls: ramflux_transport::MeshTlsConfig,
        trusted_gateway_ca: String,
    ) -> Result<(String, mpsc::Receiver<ramflux_protocol::Envelope>), Box<dyn std::error::Error>>
    {
        let (endpoint_tx, endpoint_rx) = mpsc::channel::<Result<String, String>>();
        let (request_tx, request_rx) = mpsc::channel::<ramflux_protocol::Envelope>();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|source| source.to_string());
            let Ok(runtime) = runtime else {
                let _ = endpoint_tx.send(runtime.map(|_| String::new()));
                return;
            };
            let result: Result<(), String> = runtime.block_on(async move {
                let roots = Arc::new(move || Ok(vec![trusted_gateway_ca.clone()]));
                let server = ramflux_transport::MeshQuicServer::bind_with_pem_roots_provider(
                    "127.0.0.1:0",
                    &server_tls,
                    roots,
                )
                .map_err(|source| source.to_string())?;
                endpoint_tx
                    .send(
                        server
                            .local_addr()
                            .map(|addr| addr.to_string())
                            .map_err(|source| source.to_string()),
                    )
                    .map_err(|source| source.to_string())?;
                let connection =
                    server.accept_connection().await.map_err(|source| source.to_string())?;
                let accepted = ramflux_transport::MeshQuicServer::accept_json_or_postcard_request_on_connection(&connection)
                    .await
                    .map_err(|source| source.to_string())?;
                match accepted {
                    ramflux_transport::MeshQuicAcceptedWireRequest::Json(accepted) => {
                        if accepted.request.method != "POST"
                            || accepted.request.path != "/mvp0/envelope"
                        {
                            return Err(format!(
                                "unexpected router mesh request {} {}",
                                accepted.request.method, accepted.request.path
                            ));
                        }
                        let request: ramflux_protocol::Envelope =
                            serde_json::from_value(accepted.request.body.clone())
                                .map_err(|source| source.to_string())?;
                        let response = ramflux_node_core::EnvelopeSubmitResponse {
 migration_refusal: None,
                            outcome: "offline_queued".to_owned(),
                            target_delivery_id: request.target_delivery_id.clone(),
                            inbox_seq: Some(1),
                            cursor: None,
                            nack: None,
                        };
                        request_tx.send(request).map_err(|source| source.to_string())?;
                        accepted
                            .write_json_response(200, &response)
                            .await
                            .map_err(|source| source.to_string())?;
                    }
                    ramflux_transport::MeshQuicAcceptedWireRequest::Postcard(accepted) => {
                        if accepted.method != "POST" || accepted.path != "/mvp0/envelope" {
                            return Err(format!(
                                "unexpected router mesh request {} {}",
                                accepted.method, accepted.path
                            ));
                        }
                        let request: ramflux_protocol::Envelope =
                            serde_json::from_slice(&accepted.body)
                                .map_err(|source| source.to_string())?;
                        let response = ramflux_node_core::EnvelopeSubmitResponse {
 migration_refusal: None,
                            outcome: "offline_queued".to_owned(),
                            target_delivery_id: request.target_delivery_id.clone(),
                            inbox_seq: Some(1),
                            cursor: None,
                            nack: None,
                        };
                        request_tx.send(request).map_err(|source| source.to_string())?;
                        accepted
                            .write_postcard_response(200, &response)
                            .await
                            .map_err(|source| source.to_string())?;
                    }
                }
                std::future::pending::<()>().await;
                Ok(())
            });
            if let Err(error) = result {
                tracing::debug!(%error, "gateway router async mesh test server stopped");
            }
        });
        let endpoint = endpoint_rx
            .recv()
            .map_err(|source| test_error(source.to_string()))?
            .map_err(test_error)?;
        Ok((endpoint, request_rx))
    }

    fn spawn_router_mesh_get_server(
        server_tls: ramflux_transport::MeshTlsConfig,
        trusted_gateway_ca: String,
        expected_path: &str,
        transport: &str,
    ) -> Result<(String, mpsc::Receiver<String>), Box<dyn std::error::Error>> {
        let expected_path = expected_path.to_owned();
        let transport = transport.to_owned();
        let (endpoint_tx, endpoint_rx) = mpsc::channel::<Result<String, String>>();
        let (request_tx, request_rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|source| source.to_string());
            let Ok(runtime) = runtime else {
                let _ = endpoint_tx.send(runtime.map(|_| String::new()));
                return;
            };
            let result: Result<(), String> = runtime.block_on(async move {
                let roots = Arc::new(move || Ok(vec![trusted_gateway_ca.clone()]));
                let server = ramflux_transport::MeshQuicServer::bind_with_pem_roots_provider(
                    "127.0.0.1:0",
                    &server_tls,
                    roots,
                )
                .map_err(|source| source.to_string())?;
                endpoint_tx
                    .send(
                        server
                            .local_addr()
                            .map(|addr| addr.to_string())
                            .map_err(|source| source.to_string()),
                    )
                    .map_err(|source| source.to_string())?;
                let connection =
                    server.accept_connection().await.map_err(|source| source.to_string())?;
                let accepted =
                    ramflux_transport::MeshQuicServer::accept_request_on_connection(&connection)
                        .await
                        .map_err(|source| source.to_string())?;
                if accepted.request.method != "GET" || accepted.request.path != expected_path {
                    return Err(format!(
                        "unexpected router mesh GET request {} {}",
                        accepted.request.method, accepted.request.path
                    ));
                }
                request_tx
                    .send(accepted.request.path.clone())
                    .map_err(|source| source.to_string())?;
                let response = serde_json::json!({ "transport": transport });
                accepted
                    .write_json_response(200, &response)
                    .await
                    .map_err(|source| source.to_string())?;
                std::future::pending::<()>().await;
                Ok(())
            });
            if let Err(error) = result {
                tracing::debug!(%error, "gateway router async mesh GET test server stopped");
            }
        });
        let endpoint = endpoint_rx
            .recv()
            .map_err(|source| test_error(source.to_string()))?
            .map_err(test_error)?;
        Ok((endpoint, request_rx))
    }

    fn wake_store(
        name: &str,
    ) -> Result<(ramflux_node_core::GatewayRedbStore, tempfile::TempDir), Box<dyn std::error::Error>>
    {
        let temp = tempfile::Builder::new().prefix(name).tempdir()?;
        let store = ramflux_node_core::GatewayRedbStore::open(temp.path().join("gateway.redb"))?;
        Ok((store, temp))
    }

    fn notify_queue_entry_from_request(
        request: &S13WakeRequest,
    ) -> ramflux_node_core::NotifyQueueEntry {
        let wake = ramflux_node_core::project_wake_v2(&request.signed_wake, request.queued_at)
            .unwrap_or_else(|_| ramflux_protocol::NotificationWake {
                schema: ramflux_protocol::domain::NOTIFICATION_WAKE_V2.to_owned(),
                version: 2,
                domain: ramflux_protocol::domain::NOTIFICATION_WAKE_V2.to_owned(),
                ext: ramflux_protocol::Ext::default(),
                signed: ramflux_protocol::SignedFields {
                    signing_key_id: request.signed_wake.body.signing_key_id.clone(),
                    signature_alg: ramflux_protocol::SignatureAlg::Ed25519,
                    signature: request.signed_wake.signature.clone(),
                },
                wake_id: request.signed_wake.body.wake_id.clone(),
                push_alias: request.device_delivery_id.clone(),
                delivery_class:
                    ramflux_protocol::NotificationDeliveryClass::UserContentNotification,
                priority: ramflux_protocol::PushPriority::Normal,
                ttl: 60,
                absolute_expires_at: request.signed_wake.body.expires_at,
                collapse_key: None,
                encrypted_hint: None,
            });
        let expires_at = wake.absolute_expires_at;
        ramflux_node_core::NotifyQueueEntry {
            queue_id: wake.wake_id.clone(),
            device_delivery_id: request.device_delivery_id.clone(),
            wake,
            push_alias_hash: "test_push_alias_hash".to_owned(),
            queued_at: request.queued_at,
            expires_at,
            attempt_count: 0,
            status: ramflux_node_core::NotifyQueueStatus::Pending,
            dnd_active: false,
            not_before_ms: 0,
        }
    }

    pub(crate) struct TestPeerCerts {
        pub(crate) tls: ramflux_transport::MeshTlsConfig,
        pub(crate) ca_pem: String,
    }

    static TEMP_CERT_ROOT_SEQUENCE: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);

    pub(crate) fn temp_cert_root(
        name: &str,
    ) -> Result<ramflux_test_support::TestPath, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        temp_cert_root_at(name, nanos)
    }

    fn temp_cert_root_at(
        name: &str,
        nanos: u128,
    ) -> Result<ramflux_test_support::TestPath, Box<dyn std::error::Error>> {
        for _ in 0..32 {
            let sequence =
                TEMP_CERT_ROOT_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = ramflux_test_support::TestPath::new()
                .expect("test: allocate fixture directory")
                .child(format!(
                    "ramflux_gateway_{name}_{}_{}_{}",
                    std::process::id(),
                    nanos,
                    sequence
                ));
            match std::fs::create_dir(&root) {
                Ok(()) => return Ok(root),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err("could not allocate a unique gateway test certificate directory".into())
    }

    #[test]
    fn temp_cert_roots_with_the_same_clock_tick_are_unique_and_never_replace_each_other()
    -> Result<(), Box<dyn std::error::Error>> {
        let first = temp_cert_root_at("same-tick", 1)?;
        let marker = first.join("owned-by-first-test");
        std::fs::write(&marker, b"first")?;
        let second = temp_cert_root_at("same-tick", 1)?;
        assert_ne!(first, second);
        assert_eq!(std::fs::read(&marker)?, b"first");
        Ok(())
    }

    pub(crate) fn issue_test_ca_and_service_cert(
        root: &Path,
        node_id: &str,
        service_id: &str,
    ) -> Result<TestPeerCerts, Box<dyn std::error::Error>> {
        let dir = root.join(service_id);
        std::fs::create_dir_all(&dir)?;
        let ca_key = dir.join("ca-key.pem");
        let ca_cert = dir.join("ca.pem");
        let service_key = dir.join(format!("{service_id}-key.pem"));
        let service_csr = dir.join(format!("{service_id}.csr"));
        let service_cert = dir.join(format!("{service_id}.pem"));
        let ext = dir.join(format!("{service_id}.ext"));
        run_openssl(&["genpkey", "-algorithm", "ED25519", "-out", path_str(&ca_key)?])?;
        run_openssl(&[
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
            "/CN=Ramflux Gateway Notify Mesh Test CA",
        ])?;
        run_openssl(&["genpkey", "-algorithm", "ED25519", "-out", path_str(&service_key)?])?;
        run_openssl(&[
            "req",
            "-new",
            "-key",
            path_str(&service_key)?,
            "-out",
            path_str(&service_csr)?,
            "-subj",
            &format!("/CN={service_id}"),
        ])?;
        let spiffe_uri = if service_id == "ramflux-gateway" {
            format!("spiffe://{node_id}/ramflux-gateway/ramflux-gateway")
        } else {
            format!("spiffe://{node_id}/{service_id}")
        };
        std::fs::write(
            &ext,
            format!(
                "subjectAltName = DNS:{service_id}, DNS:localhost, URI:{spiffe_uri}\nextendedKeyUsage = serverAuth, clientAuth\nkeyUsage = digitalSignature\n"
            ),
        )?;
        run_openssl(&[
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
        ])?;
        Ok(TestPeerCerts {
            tls: ramflux_transport::MeshTlsConfig {
                ca_cert: ca_cert.clone(),
                service_cert,
                service_key,
            },
            ca_pem: std::fs::read_to_string(ca_cert)?,
        })
    }

    fn run_openssl(args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
        let status = Command::new("openssl").args(args).status()?;
        if !status.success() {
            return Err(format!("openssl failed with status {status}: {}", args.join(" ")).into());
        }
        Ok(())
    }

    fn path_str(path: &Path) -> Result<&str, Box<dyn std::error::Error>> {
        path.to_str().ok_or_else(|| format!("non-UTF-8 path {}", path.display()).into())
    }

    fn test_signing_seed() -> [u8; 32] {
        [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25, 26, 27, 28, 29, 30, 31, 32,
        ]
    }

    fn test_envelope(envelope_id: &str) -> ramflux_protocol::Envelope {
        ramflux_protocol::Envelope {
            schema: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
            version: 2,
            domain: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
            ext: ramflux_protocol::Ext::default(),
            signed: ramflux_protocol::SignedFields {
                signing_key_id: "test-envelope-key".to_owned(),
                signature_alg: ramflux_protocol::SignatureAlg::Ed25519,
                signature: "test-envelope-signature".to_owned(),
            },
            envelope_id: envelope_id.to_owned(),
            source_principal_id: "principal_gateway_test".to_owned(),
            source_device_id: "device_gateway_test".to_owned(),
            target_delivery_id: "target_notify_mesh".to_owned(),
            routing_set_id: None,
            delivery_class: ramflux_protocol::DeliveryClass::Message,
            priority: ramflux_protocol::Priority::Normal,
            ttl: 86_400,
            created_at: i64::try_from(ramflux_node_core::now_unix_seconds()).unwrap_or(0),
            encrypted_payload: "encrypted_payload".to_owned(),
            payload_hash: "payload_hash".to_owned(),
            delivery_mode: Some("durable".into()),
            collapse_tag: Some("IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI".into()),
            report_commitment: Some("MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM".into()),
        }
    }

    fn test_gateway_config(
        tls: &ramflux_transport::MeshTlsConfig,
    ) -> ramflux_node_core::NodeServiceConfig {
        let mut allowed_service_ids = BTreeSet::new();
        allowed_service_ids.insert("ramflux-gateway".to_owned());
        let mut endpoints = BTreeMap::new();
        endpoints.insert("router".to_owned(), "ramflux-router:7443".to_owned());
        endpoints.insert("notify".to_owned(), "ramflux-notify:7443".to_owned());
        ramflux_node_core::NodeServiceConfig {
            send_authority: None,
            node_id: "test-node".to_owned(),
            service_id: "ramflux-gateway".to_owned(),
            redb_path: "test.redb".to_owned(),
            node_service_signing_seed_b64url: None,
            mesh: ramflux_node_core::MeshConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                ca_cert: tls.ca_cert.display().to_string(),
                service_cert: tls.service_cert.display().to_string(),
                service_key: tls.service_key.display().to_string(),
                allowed_service_ids,
                endpoints,
            },
            gateway: None,
            signaling: None,
            relay: None,
            gateway_client_capabilities: None,
        }
    }

    fn test_error(message: impl Into<String>) -> Box<dyn std::error::Error> {
        Box::new(std::io::Error::other(message.into()))
    }
}
