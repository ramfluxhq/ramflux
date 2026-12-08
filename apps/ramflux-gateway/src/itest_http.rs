// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use crate::{RouterMeshClient, router_get_json, router_post_json};
#[cfg(feature = "itest-http")]
use crate::{gateway_state, is_timeout_error, pre_auth_gate};

#[cfg(feature = "itest-http")]
use std::net::{TcpListener, TcpStream};
#[cfg(feature = "itest-http")]
use std::sync::{Arc, Mutex};

#[cfg(feature = "itest-http")]
pub(crate) fn bind_itest_listener(addr: &str) -> anyhow::Result<TcpListener> {
    let address: std::net::SocketAddr = addr.parse()?;
    if !address.ip().is_loopback() {
        return Err(ramflux_node_core::NodeCoreError::ItestListenerNonLoopback.into());
    }
    Ok(TcpListener::bind(address)?)
}

#[cfg(feature = "itest-http")]
pub(crate) fn serve_itest_http(
    listener: &TcpListener,
    router: &RouterMeshClient,
    store: &Arc<ramflux_node_core::GatewayRedbStore>,
    state: &Arc<Mutex<ramflux_node_core::GatewayState>>,
    gateway_id: &str,
) -> anyhow::Result<()> {
    listener.set_nonblocking(true)?;
    tracing::info!(addr = %listener.local_addr()?, "gateway itest HTTP surface listening");
    let mut backoff = ramflux_node_core::ListenerAcceptBackoff::default();
    while !ramflux_node_core::service_shutdown_token().is_cancelled() {
        let mut stream = match listener.accept().map(|(stream, _)| stream) {
            Ok(stream) => {
                backoff.success();
                stream
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(25));
                continue;
            }
            Err(error) => {
                backoff.wait_after_failure(&error);
                continue;
            }
        };
        let router = router.clone();
        let state = Arc::clone(state);
        let store = Arc::clone(store);
        let gateway_id = gateway_id.to_owned();
        std::thread::spawn(move || {
            let Some(_in_flight) = ramflux_node_core::begin_service_request() else {
                return;
            };
            if let Err(error) =
                handle_itest_request(&mut stream, &router, &state, &store, &gateway_id)
            {
                let body = format!("{error}");
                if let Err(write_error) = ramflux_node_core::write_itest_text_response(
                    &mut stream,
                    "500 Internal Server Error",
                    &body,
                ) {
                    tracing::warn!(%write_error, "failed to write gateway itest error response");
                }
            }
        });
    }
    Ok(())
}

#[cfg(feature = "itest-http")]
pub(crate) fn handle_itest_request(
    stream: &mut TcpStream,
    router: &RouterMeshClient,
    state: &Arc<Mutex<ramflux_node_core::GatewayState>>,
    store: &ramflux_node_core::GatewayRedbStore,
    gateway_id: &str,
) -> anyhow::Result<()> {
    if !stream.local_addr()?.ip().is_loopback() || !stream.peer_addr()?.ip().is_loopback() {
        return Err(ramflux_node_core::NodeCoreError::ItestListenerNonLoopback.into());
    }
    let read_timeout = gateway_state(state)?.pre_auth_read_timeout();
    let request =
        match ramflux_node_core::read_itest_http_request_with_timeout(stream, read_timeout) {
            Ok(Some(request)) => request,
            Ok(None) => {
                let mut gateway = gateway_state(state)?;
                gateway.record_slowloris_timeout();
                return Ok(());
            }
            Err(error) => {
                if is_timeout_error(&error) {
                    let mut gateway = gateway_state(state)?;
                    gateway.record_slowloris_timeout();
                    return Ok(());
                }
                return Err(error.into());
            }
        };
    tracing::info!(
        method = %request.method,
        path = %request.path,
        "gateway HTTP itest request received"
    );
    let _registration_write =
        if request.method == "POST" && request.path == "/mvp6/registration/policy" {
            match store.try_admit_management_write() {
                Ok(admission) => Some(admission),
                Err(error) => {
                    ramflux_node_core::write_itest_text_response(
                        stream,
                        "503 Service Unavailable",
                        &error.to_string(),
                    )?;
                    return Ok(());
                }
            }
        } else {
            None
        };
    if handle_preauth_control_request(stream, &request, state, store)? {
        return Ok(());
    }
    if let Some(challenge) = pre_auth_gate(&request, stream.peer_addr()?.ip(), state)? {
        ramflux_node_core::write_itest_json_response(stream, "401 Unauthorized", &challenge)?;
        return Ok(());
    }
    dispatch_protected_itest_request(stream, router, &request, gateway_id)
}

#[cfg(feature = "itest-http")]
pub(crate) fn handle_preauth_control_request(
    stream: &mut TcpStream,
    request: &ramflux_node_core::NodeHttpRequest,
    state: &Arc<Mutex<ramflux_node_core::GatewayState>>,
    store: &ramflux_node_core::GatewayRedbStore,
) -> anyhow::Result<bool> {
    if request.method == "POST" && request.path == "/mvp6/preauth/policy" {
        let policy: ramflux_node_core::GatewayPreAuthConfig =
            serde_json::from_slice(&request.body)?;
        let _management = match store.try_admit_management_write() {
            Ok(admission) => admission,
            Err(error) => {
                ramflux_node_core::write_itest_text_response(
                    stream,
                    "503 Service Unavailable",
                    &error.to_string(),
                )?;
                return Ok(true);
            }
        };
        let writer = store.write_guard()?;
        let mut configured = { gateway_state(state)?.clone() };
        configured.configure_pre_auth_policy(&policy)?;
        configured.validate_pre_auth_configuration()?;
        let response = ramflux_node_core::GatewayPreAuthConfig::from(configured.pre_auth_policy());
        writer.save_state(&configured)?;
        // Merge only the policy: Open/timers/metrics can advance during durable I/O.
        gateway_state(state)?.install_committed_pre_auth_policy_from(&configured);
        ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        return Ok(true);
    }
    if request.method == "GET" && request.path == "/mvp6/preauth/metrics" {
        let gateway = gateway_state(state)?;
        ramflux_node_core::write_itest_json_response(stream, "200 OK", gateway.pre_auth_metrics())?;
        return Ok(true);
    }
    if request.method == "GET" && request.path == "/perf/metrics" {
        let snapshot = serde_json::json!({
            "service": "ramflux-gateway",
            "ingress": crate::ingress_log::snapshot(),
            "node": ramflux_node_core::node_perf_snapshot(),
            "transport": ramflux_transport::mesh_perf_snapshot()
        });
        ramflux_node_core::write_itest_json_response(stream, "200 OK", &snapshot)?;
        return Ok(true);
    }
    if request.method == "POST" && request.path == "/perf/metrics/reset" {
        ramflux_node_core::node_perf_reset();
        ramflux_transport::mesh_perf_reset();
        ramflux_node_core::write_itest_json_response(
            stream,
            "200 OK",
            &serde_json::json!({"reset": true}),
        )?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(feature = "itest-http")]
#[allow(clippy::too_many_lines)]
pub(crate) fn dispatch_protected_itest_request(
    stream: &mut TcpStream,
    router: &RouterMeshClient,
    request: &ramflux_node_core::NodeHttpRequest,
    gateway_id: &str,
) -> anyhow::Result<()> {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/healthz") => {
            ramflux_node_core::write_itest_json_response(
                stream,
                "200 OK",
                &serde_json::json!({
                    "service": "ramflux-gateway",
                    "status": "ok"
                }),
            )?;
        }
        ("POST", "/mvp0/envelope") => {
            let Some(envelope) = decode_or_refuse_i_json(
                stream,
                ramflux_protocol::decode_signed_envelope_ijson(&request.body),
            )?
            else {
                return Ok(());
            };
            if ramflux_protocol::ephemeral::require_durable(&envelope).is_err() {
                ramflux_node_core::write_itest_json_response(
                    stream,
                    "200 OK",
                    &crate::durable_mode::rejected_security(&envelope),
                )?;
                return Ok(());
            }
            ramflux_node_core::record_gateway_submit_received();
            let response: ramflux_node_core::EnvelopeSubmitResponse =
                router_post_json(router, "/mvp0/envelope", &envelope)?;
            log_forwarded_envelope(&envelope, &response);
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp0/ack") => {
            let Some(ack) = decode_or_refuse_i_json(
                stream,
                ramflux_protocol::decode_signed_ack_ijson(&request.body),
            )?
            else {
                return Ok(());
            };
            let response: ramflux_node_core::RouterAckResponse =
                router_post_json(router, "/mvp0/ack", &ack)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp0/nack") => {
            let Some(nack) = decode_or_refuse_i_json(
                stream,
                ramflux_protocol::decode_signed_nack_ijson(&request.body),
            )?
            else {
                return Ok(());
            };
            let response: ramflux_node_core::InboxCursorResponse =
                router_post_json(router, "/mvp0/nack", &nack)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp0/cursor/") => {
            let response: Option<ramflux_node_core::InboxCursorResponse> =
                router_get_json(router, path)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp2/device-set") => {
            let source = stream.peer_addr()?.ip();
            let request: ramflux_node_core::DeviceSetPublishRequest =
                ramflux_protocol::parse_i_json(&request.body)?;
            crate::device_set_limit::admit(&request, source)?;
            let response: ramflux_protocol::SignedDeviceSetRecord =
                router_post_json(router, "/mvp2/device-set", &request)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp2/device-set/") => {
            let response: Option<ramflux_protocol::SignedDeviceSetRecord> =
                router_get_json(router, path)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp1/identity/register") => {
            let response = match ramflux_protocol::parse_i_json(&request.body) {
                Ok(body) => {
                    crate::registration::forward(router, body, stream.peer_addr()?.ip(), gateway_id)
                }
                Err(_) => crate::registration::rejected(
                    ramflux_protocol::IdentityDirectoryReason::InvalidRegistration,
                ),
            };
            ramflux_node_core::write_itest_json_response(
                stream,
                if response.status == 200 { "200 OK" } else { "409 Conflict" },
                &response.body,
            )?;
        }
        ("POST", "/mvp6/registration/policy") => {
            let request: ramflux_node_core::RegistrationPolicy =
                serde_json::from_slice(&request.body)?;
            let response: ramflux_node_core::RegistrationPolicy =
                router_post_json(router, "/mvp6/registration/policy", &request)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp6/friend/request") => {
            let request: ramflux_node_core::FriendRequestBudgetRequest =
                serde_json::from_slice(&request.body)?;
            let response: ramflux_node_core::FriendRequestBudgetResponse =
                router_post_json(router, "/mvp6/friend/request", &request)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        (method, path) if path.starts_with("/mvp10/") => {
            handle_mvp10_itest_request(stream, router, method, path, &request.body)?;
        }
        (method, path) if path.starts_with("/mvp7/") => {
            handle_mvp7_itest_request(stream, router, method, path, &request.body)?;
        }
        ("POST", "/mvp6/preauth/probe") => {
            ramflux_node_core::write_itest_json_response(
                stream,
                "200 OK",
                &serde_json::json!({"pre_auth": "accepted"}),
            )?;
        }
        ("POST", "/mvp1/device/revoke") => {
            let request: ramflux_node_core::DeviceRevokeRequest =
                serde_json::from_slice(&request.body)?;
            let response: ramflux_node_core::DeviceRevokeResponse =
                router_post_json(router, "/mvp1/device/revoke", &request)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp1/prekey/publish") => {
            let request: ramflux_node_core::PrekeyPublishRequest =
                serde_json::from_slice(&request.body)?;
            let response: ramflux_node_core::PrekeyResponse =
                router_post_json(router, "/mvp1/prekey/publish", &request)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp1/prekey/") => {
            write_prekey_fetch(stream, router, path)?;
        }
        ("GET", path) if path.starts_with("/mvp1/principal-manifest/") => {
            ramflux_node_core::write_itest_json_response(
                stream,
                "401 Unauthorized",
                &ramflux_protocol::PrincipalLookupResponse::<serde_json::Value> {
                    manifest: None,
                    reason_code: Some(
                        ramflux_protocol::IdentityDirectoryReason::AuthenticationRequired,
                    ),
                },
            )?;
        }
        ("GET", path)
            if path.starts_with(ramflux_protocol::custody::CUSTODY_HISTORY_PATH_PREFIX) =>
        {
            let response: Option<ramflux_node_core::CustodyPublication> =
                router_get_json(router, path)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp1/device-manifest/") => {
            let response: Option<ramflux_node_core::DeviceManifestResponse> =
                router_get_json(router, path)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp1/inbox/") => {
            write_inbox_fetch(stream, router, path)?;
        }
        _ => {
            ramflux_node_core::write_itest_text_response(stream, "404 Not Found", "not found")?;
        }
    }
    Ok(())
}

#[cfg(feature = "itest-http")]
fn write_prekey_fetch(
    stream: &mut TcpStream,
    router: &RouterMeshClient,
    path: &str,
) -> anyhow::Result<()> {
    let response: ramflux_node_core::PrekeyResponse = router_get_json(router, path)?;
    log_fetched_prekey(path, &response);
    ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
    Ok(())
}

#[cfg(feature = "itest-http")]
fn write_inbox_fetch(
    stream: &mut TcpStream,
    router: &RouterMeshClient,
    path: &str,
) -> anyhow::Result<()> {
    let response: ramflux_node_core::InboxFetchResponse = router_get_json(router, path)?;
    log_fetched_inbox(path, &response);
    ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
    Ok(())
}

#[cfg(feature = "itest-http")]
fn log_forwarded_envelope(
    envelope: &ramflux_protocol::Envelope,
    response: &ramflux_node_core::EnvelopeSubmitResponse,
) {
    tracing::info!(
        envelope_id = %envelope.envelope_id,
        target_delivery_id = %envelope.target_delivery_id,
        outcome = %response.outcome,
        "gateway HTTP forwarded envelope to router"
    );
}

#[cfg(feature = "itest-http")]
fn log_fetched_prekey(path: &str, response: &ramflux_node_core::PrekeyResponse) {
    tracing::info!(
        path,
        device_id = %response.device_id,
        "gateway HTTP fetched prekey from router"
    );
}

#[cfg(feature = "itest-http")]
fn log_fetched_inbox(path: &str, response: &ramflux_node_core::InboxFetchResponse) {
    tracing::info!(
        path,
        entries = response.entries.len(),
        "gateway HTTP fetched inbox from router"
    );
}

#[cfg(feature = "itest-http")]
pub(crate) fn handle_mvp10_itest_request(
    stream: &mut TcpStream,
    router: &RouterMeshClient,
    method: &str,
    path: &str,
    body: &[u8],
) -> anyhow::Result<()> {
    match (method, path) {
        ("POST", "/mvp10/own-devices/fanout") => {
            let Some(request) = decode_or_refuse_i_json(
                stream,
                ramflux_protocol::parse_i_json::<ramflux_node_core::ItestMvp10OwnDeviceFanoutRequest>(
                    body,
                ),
            )?
            else {
                return Ok(());
            };
            let response: ramflux_node_core::ItestMvp10OwnDeviceFanoutResponse =
                router_post_json(router, "/mvp10/own-devices/fanout", &request)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        _ => {
            ramflux_node_core::write_itest_text_response(stream, "404 Not Found", "not found")?;
        }
    }
    Ok(())
}

#[cfg(feature = "itest-http")]
fn decode_or_refuse_i_json<T>(
    stream: &mut TcpStream,
    decoded: Result<T, ramflux_protocol::ProtocolError>,
) -> anyhow::Result<Option<T>> {
    match decoded {
        Ok(value) => Ok(Some(value)),
        Err(error) if ramflux_protocol::is_i_json_rejection(&error) => {
            ramflux_node_core::write_itest_json_response(
                stream,
                "400 Bad Request",
                &ramflux_protocol::i_json_rejection_body(),
            )?;
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(feature = "itest-http")]
pub(crate) fn handle_mvp7_itest_request(
    stream: &mut TcpStream,
    router: &RouterMeshClient,
    method: &str,
    path: &str,
    body: &[u8],
) -> anyhow::Result<()> {
    match (method, path) {
        ("POST", "/mvp7/lifecycle/event") => {
            let request: ramflux_node_core::LifecycleEventRequest = serde_json::from_slice(body)?;
            let response: ramflux_node_core::LifecycleResponse =
                router_post_json(router, "/mvp7/lifecycle/event", &request)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp7/lifecycle/cancel") => {
            let request: ramflux_node_core::LifecycleCancelRequest = serde_json::from_slice(body)?;
            let response: ramflux_node_core::LifecycleResponse =
                router_post_json(router, "/mvp7/lifecycle/cancel", &request)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp7/lifecycle/finalize") => {
            let request: ramflux_node_core::LifecycleFinalizeRequest =
                serde_json::from_slice(body)?;
            let response: ramflux_node_core::LifecycleResponse =
                router_post_json(router, "/mvp7/lifecycle/finalize", &request)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp7/lifecycle/") => {
            let response: Option<ramflux_node_core::AccountLifecycleRecord> =
                router_get_json(router, path)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp7/metadata/") => {
            let response: ramflux_node_core::LifecycleMetadataSummary =
                router_get_json(router, path)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp7/abuse/report") => {
            let request: ramflux_node_core::AbuseReportRequest = serde_json::from_slice(body)?;
            let response: ramflux_node_core::AbuseReportResponse =
                router_post_json(router, "/mvp7/abuse/report", &request)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp7/abuse/report/") => {
            let response: Option<ramflux_node_core::AbuseReportRecord> =
                router_get_json(router, path)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        _ => {
            ramflux_node_core::write_itest_text_response(stream, "404 Not Found", "not found")?;
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "itest-http"))]
#[path = "itest_management_tests.rs"]
mod tests;
