// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

mod entry_fetch;
mod session_push;

use crate::identity_authority::handle_signed_device_set;
use std::io::Write;

use crate::lifecycle::{
    handle_mvp7_abuse_report, handle_mvp7_abuse_report_get, handle_mvp7_federated_tombstone,
    handle_mvp7_lifecycle_cancel, handle_mvp7_lifecycle_event, handle_mvp7_lifecycle_finalize,
    handle_mvp7_lifecycle_get, handle_mvp7_metadata_get,
};

#[cfg(feature = "itest-http")]
use std::net::TcpStream;

#[cfg(feature = "itest-http")]
pub(crate) fn handle_itest_request(
    stream: &mut TcpStream,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<()> {
    let Some(request) = ramflux_node_core::read_itest_http_request(stream)? else {
        return Ok(());
    };
    log_router_itest_request(&request);
    match handle_itest_request_body(stream, &request, router) {
        Err(error) => match i_json_rejection(&error) {
            Some(body) => {
                ramflux_node_core::write_itest_json_response(stream, "400 Bad Request", &body)?;
                Ok(())
            }
            None => Err(error),
        },
        result => result,
    }
}

#[cfg(feature = "itest-http")]
fn handle_itest_request_body(
    stream: &mut TcpStream,
    request: &ramflux_node_core::NodeHttpRequest,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<()> {
    if handle_healthz_request(stream, request)?
        || handle_perf_metrics_request(stream, request, router)?
    {
        return Ok(());
    }
    if handle_itest_mvp0_request(stream, request, router)?
        || handle_itest_s1_request(stream, request, router)?
        || handle_itest_admin_request(stream, request, router)?
        || handle_itest_directory_request(stream, request, router)?
    {
        return Ok(());
    }
    if crate::identity_authority::handle_itest_identity_authority(stream, request, router)? {
        return Ok(());
    }
    if handle_itest_device_lookup(stream, request, router)? {
        return Ok(());
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/mvp6/registration/policy") => {
            let response =
                handle_mvp6_registration_policy(&request.body, router.state(), router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp6/friend/request") => {
            let response =
                handle_mvp6_friend_request(&request.body, router.state(), router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp10/own-devices/fanout") => {
            let response = handle_mvp10_own_devices_fanout(&request.body, router)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp7/lifecycle/event") => {
            let response =
                handle_mvp7_lifecycle_event(&request.body, router.state(), router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp7/lifecycle/cancel") => {
            let response =
                handle_mvp7_lifecycle_cancel(&request.body, router.state(), router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp7/lifecycle/finalize") => {
            let response =
                handle_mvp7_lifecycle_finalize(&request.body, router.state(), router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp7/lifecycle/") => {
            let response = handle_mvp7_lifecycle_get(path, router.state());
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp7/metadata/") => {
            let response = handle_mvp7_metadata_get(path, router.state());
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp7/federation/tombstone/apply") => {
            let response =
                handle_mvp7_federated_tombstone(&request.body, router.state(), router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp7/abuse/report") => {
            let response = handle_mvp7_abuse_report(&request.body, router.state(), router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp7/abuse/report/") => {
            let response = handle_mvp7_abuse_report_get(path, router.state());
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp1/device/revoke") => {
            let response =
                handle_mvp1_device_revoke(&request.body, router.state(), router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp1/prekey/publish") => {
            let response =
                handle_mvp1_prekey_publish(&request.body, router.state(), router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp1/inbox-entry/") => {
            let (status, value) = entry_fetch::value(path, router.state())?;
            ramflux_node_core::write_itest_json_response(stream, status, &value)?;
        }
        ("GET", path) if path.starts_with("/mvp1/inbox/") => {
            let response = handle_mvp1_inbox_fetch(path, router.state())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        _ => {
            ramflux_node_core::write_itest_text_response(stream, "404 Not Found", "not found")?;
        }
    }
    Ok(())
}

#[cfg(feature = "itest-http")]
fn handle_itest_directory_request(
    stream: &mut TcpStream,
    request: &ramflux_node_core::NodeHttpRequest,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<bool> {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", path) if path.starts_with("/mvp1/prekey/") => {
            let response = handle_mvp1_prekey_fetch(path, router.state(), router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path)
            if path.starts_with(ramflux_protocol::custody::CUSTODY_HISTORY_PATH_PREFIX) =>
        {
            let response = handle_custody_consent_history(path, router)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp1/principal-manifest/") => {
            ramflux_node_core::write_itest_json_response(
                stream,
                "401 Unauthorized",
                &unauthenticated_principal_lookup(),
            )?;
        }
        ("GET", path) if is_identity_manifest_path(path) => {
            let response = handle_mvp1_device_manifest_fetch(path, router.state(), router.store())?;
            let value = match response {
                Some(response) => {
                    with_send_cost(router.state(), router.store(), serde_json::to_value(response)?)?
                }
                None => serde_json::Value::Null,
            };
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &value)?;
        }
        ("GET", path) if path.starts_with("/mvp1/device-auth-key/") => {
            let response = handle_mvp1_device_auth_key_fetch(path, router.state())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with(ramflux_node_core::DELIVERY_OWNER_EPOCH_PREFIX) => {
            let response = delivery_owner_epoch_response(path, router.state())?;
            match response {
                Some(response) => ramflux_node_core::write_itest_json_response(
                    stream,
                    response.status,
                    &serde_json::from_slice::<serde_json::Value>(&response.body)?,
                )?,
                None => ramflux_node_core::write_itest_text_response(
                    stream,
                    "404 Not Found",
                    "not found",
                )?,
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn unauthenticated_principal_lookup() -> ramflux_protocol::PrincipalLookupResponse<serde_json::Value>
{
    ramflux_protocol::PrincipalLookupResponse {
        manifest: None,
        reason_code: Some(ramflux_protocol::IdentityDirectoryReason::AuthenticationRequired),
    }
}
#[cfg(feature = "itest-http")]
fn handle_itest_admin_request(
    stream: &mut TcpStream,
    request: &ramflux_node_core::NodeHttpRequest,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<bool> {
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/admin/custody/budgets") => {
            let response = crate::lifecycle::handle_custody_budgets(&request.body, router.store())?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

#[cfg(feature = "itest-http")]
fn handle_itest_s1_request(
    stream: &mut TcpStream,
    request: &ramflux_node_core::NodeHttpRequest,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<bool> {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", path) if path.starts_with("/s1/session/") => {
            let response = handle_s1_session_get(path, router.state());
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

#[cfg(feature = "itest-http")]
pub(crate) fn handle_itest_mvp0_request(
    stream: &mut TcpStream,
    request: &ramflux_node_core::NodeHttpRequest,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<bool> {
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/mvp1/envelope-authority") => {
            let response = forward_authority_response(&request.body, router)?;
            ramflux_node_core::write_itest_text_response(
                stream,
                response.status,
                std::str::from_utf8(&response.body)?,
            )?;
        }
        ("POST", "/mvp0/envelope") => {
            let response = handle_mvp0_envelope(&request.body, router)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp0/ack") => {
            let response = handle_mvp0_ack(&request.body, router)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp0/ack-bound") => {
            let response = handle_mvp0_ack_bound(&request.body, router)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp0/nack") => {
            let response = handle_mvp0_nack(&request.body, router)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("POST", "/mvp0/nack-bound") => {
            let response = handle_mvp0_nack_bound(&request.body, router)?;
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        ("GET", path) if path.starts_with("/mvp0/cursor/") => {
            let response = handle_mvp0_cursor(path, router.state());
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &response)?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

#[cfg(feature = "itest-http")]
fn handle_healthz_request(
    stream: &mut TcpStream,
    request: &ramflux_node_core::NodeHttpRequest,
) -> anyhow::Result<bool> {
    if (request.method.as_str(), request.path.as_str()) != ("GET", "/healthz") {
        return Ok(false);
    }
    ramflux_node_core::write_itest_json_response(
        stream,
        "200 OK",
        &serde_json::json!({
            "service": "ramflux-router",
            "status": "ok"
        }),
    )?;
    Ok(true)
}

#[cfg(feature = "itest-http")]
fn handle_perf_metrics_request(
    stream: &mut TcpStream,
    request: &ramflux_node_core::NodeHttpRequest,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<bool> {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/perf/metrics") => {
            let snapshot = serde_json::json!({
                "service": "ramflux-router",
                "custody": router.custody_budget_snapshot(),
                "node": ramflux_node_core::node_perf_snapshot(),
                "transport": ramflux_transport::mesh_perf_snapshot()
            });
            ramflux_node_core::write_itest_json_response(stream, "200 OK", &snapshot)?;
            Ok(true)
        }
        ("POST", "/perf/metrics/reset") => {
            ramflux_node_core::node_perf_reset();
            ramflux_transport::mesh_perf_reset();
            ramflux_node_core::write_itest_json_response(
                stream,
                "200 OK",
                &serde_json::json!({"reset": true}),
            )?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[cfg(feature = "itest-http")]
fn log_router_itest_request(request: &ramflux_node_core::NodeHttpRequest) {
    tracing::info!(
        method = %request.method,
        path = %request.path,
        "router HTTP itest request received"
    );
}

pub(crate) fn handle_mesh_request(
    stream: &mut ramflux_transport::MeshTlsServerStream,
    router: &crate::router_runtime::RouterHandle,
    peer: &ramflux_node_core::MeshPeerIdentity,
    connection: &ramflux_node_core::ConnectionGuard,
) -> anyhow::Result<bool> {
    let _deadline = if router.home_migration_enabled() {
        Some(ramflux_transport::mesh_request_deadline(
            stream,
            std::time::Instant::now() + std::time::Duration::from_secs(10),
        )?)
    } else {
        None
    };
    let accepted = std::time::Instant::now();
    let Some(admitted) = ramflux_transport::read_bounded_mesh_http_request_with_admission(
        stream,
        &crate::pairing_full::cap,
        |reader, method, path, raw, bytes| {
            let context =
                crate::pairing_full::ReadContext { router, peer, socket: &reader.sock, accepted };
            crate::pairing_full::admit(&context, method, path, raw, bytes)
        },
    )?
    else {
        return Ok(false);
    };
    let Some(_request) = connection.begin_request() else {
        let _ = ramflux_transport::write_mesh_text_response(
            stream,
            "503 Service Unavailable",
            "shutting down",
        );
        return Ok(false);
    };
    let (mut request, full) = admitted.into_parts();
    if let Some(mut full) = full {
        let context =
            crate::pairing_full::ReadContext { router, peer, socket: &stream.sock, accepted };
        let reply = crate::pairing_full::handle(&context, &mut full, &mut request);
        crate::pairing_full::write(stream, &reply)?;
        return Ok(false);
    }
    #[cfg(feature = "itest-http")]
    if matches!(
        request.path.as_str(),
        "/__itest/shutdown-connections" | "/__itest/shutdown-connections/drain"
    ) {
        let remaining = if request.path.ends_with("/drain") {
            connection.wait_for_other_connections(
                std::time::Instant::now() + std::time::Duration::from_secs(20),
            )
        } else {
            connection.other_connection_count()
        };
        ramflux_transport::write_mesh_json_response(
            stream,
            "200 OK",
            &serde_json::json!({
                "other_connections": remaining,
                "root_workers": ramflux_node_core::service_worker_count(),
            }),
        )?;
        return Ok(true);
    }
    #[cfg(feature = "itest-http")]
    ramflux_node_core::shutdown_request_test_delay();

    tracing::info!(
        method = %request.method,
        path = %ramflux_node_core::log_path(&request.path),
        "router mesh request received"
    );
    let response = match handle_mesh_request_value(request, router, peer) {
        Ok(response) => response,
        Err(error) => match i_json_rejection(&error) {
            Some(body) => {
                ramflux_transport::write_mesh_json_response(stream, "400 Bad Request", &body)?;
                return Ok(true);
            }
            None => return Err(error),
        },
    };
    write_mesh_value_response(stream, &response)?;
    Ok(response.keep_alive)
}

pub(crate) struct MeshResponse {
    pub(crate) status: &'static str,
    pub(crate) content_type: &'static str,
    pub(crate) body: Vec<u8>,
    pub(crate) keep_alive: bool,
}

pub(crate) trait MeshPeerArgument {
    fn identity(self) -> ramflux_node_core::MeshPeerIdentity;
}

impl MeshPeerArgument for &ramflux_node_core::MeshPeerIdentity {
    fn identity(self) -> ramflux_node_core::MeshPeerIdentity {
        self.clone()
    }
}

#[cfg(test)]
impl MeshPeerArgument for &str {
    fn identity(self) -> ramflux_node_core::MeshPeerIdentity {
        if self == "ramflux-gateway" {
            ramflux_node_core::MeshPeerIdentity::gateway_for_test("gateway")
        } else {
            ramflux_node_core::MeshPeerIdentity {
                node_id: "test-node".to_owned(),
                service_id: self.to_owned(),
                instance_id: None,
                spiffe_uri: format!("spiffe://test-node/{self}"),
            }
        }
    }
}

impl MeshResponse {
    pub(crate) fn json(status: &'static str, body: Vec<u8>) -> Self {
        Self { status, content_type: "application/json", body, keep_alive: true }
    }

    pub(crate) fn text(status: &'static str, body: &str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.as_bytes().to_vec(),
            keep_alive: true,
        }
    }
}

/// Per-route caller policy (default deny, like federation `mesh_auth`): each entry names the
/// only mesh service identities admitted to that route. Routes without an entry keep their
/// own handler checks.
const ROUTE_CALLER_POLICY: &[(&str, &str, &[&str])] =
    &[("POST", "/mvp6/registration/policy", &["ramflux-admin"])];

fn route_caller_refusal(method: &str, path: &str, peer_service_id: &str) -> Option<MeshResponse> {
    ROUTE_CALLER_POLICY
        .iter()
        .find(|(policy_method, policy_path, _)| *policy_method == method && *policy_path == path)
        .and_then(|(_, _, admitted)| {
            (!admitted.contains(&peer_service_id))
                .then(|| MeshResponse::text("403 Forbidden", "route requires an admitted caller"))
        })
}

pub(crate) fn handle_mesh_request_value(
    request: ramflux_transport::MeshHttpRequest,
    router: &crate::router_runtime::RouterHandle,
    peer: impl MeshPeerArgument,
) -> anyhow::Result<MeshResponse> {
    let peer = peer.identity();
    if let Some(response) = crate::attachment_reader::route(&request, router, &peer)? {
        return Ok(response);
    }
    if let Some(response) = route_caller_refusal(&request.method, &request.path, &peer.service_id) {
        return Ok(response);
    }
    if let Some(response) = registration_peer_gate(&request, router, &peer) {
        return Ok(response);
    }
    let peer_service_id = peer.service_id.as_str();
    if let Some(response) =
        session_push::route(&request.method, &request.path, &request.body, router, &peer)?
    {
        return Ok(response);
    }
    if let Some(response) = crate::dm_routes::route(
        peer_service_id,
        &request.method,
        &request.path,
        &request.body,
        router,
    )? {
        return Ok(response);
    }
    if let Some(response) = crate::group_routes::route(
        peer_service_id,
        &request.method,
        &request.path,
        &request.body,
        router,
    )? {
        return Ok(response);
    }
    handle_mesh_request_inner(request, router, peer_service_id)
}

fn registration_peer_gate(
    request: &ramflux_transport::MeshHttpRequest,
    router: &crate::router_runtime::RouterHandle,
    peer: &ramflux_node_core::MeshPeerIdentity,
) -> Option<MeshResponse> {
    let registration = request.method == "POST"
        && matches!(
            request.path.as_str(),
            "/s1/session"
                | "/s1/session/upsert"
                | "/mvp0/ephemeral-registrations"
                | "/mvp1/identity/register"
        );
    let principal_lookup = request.method == "POST" && request.path == "/mvp1/principal-lookup";
    let reassertion = request.method == "POST" && request.path == "/mvp0/ephemeral-registrations";
    let session_get = request.method == "GET"
        && request.path.starts_with("/s1/session/")
        && request.path.len() > "/s1/session/".len();
    if !(registration || principal_lookup || session_get) {
        return None;
    }
    if peer.service_id != "ramflux-gateway" {
        return Some(gateway_identity_forbidden("gateway_role_required"));
    }
    if registration || principal_lookup {
        let Some(instance_id) = peer.instance_id.as_deref() else {
            return Some(gateway_identity_forbidden("gateway_instance_missing"));
        };
        if !reassertion {
            let Ok(value) = ramflux_protocol::parse_i_json::<serde_json::Value>(&request.body)
            else {
                return Some(MeshResponse::json(
                    "400 Bad Request",
                    serde_json::json!({"reason": "invalid_json"}).to_string().into_bytes(),
                ));
            };
            let gateway_id =
                value.get("gateway_id").and_then(serde_json::Value::as_str).unwrap_or("");
            if gateway_id.is_empty() && registration {
                return Some(MeshResponse::json(
                    "400 Bad Request",
                    serde_json::json!({"reason": "gateway_id_empty"}).to_string().into_bytes(),
                ));
            }
            if gateway_id != instance_id {
                return Some(gateway_instance_mismatch());
            }
        }
    }
    if reassertion {
        return None;
    }
    if peer.node_id != router.node_id() {
        return Some(gateway_identity_forbidden("gateway_node_mismatch"));
    }
    None
}

fn gateway_identity_forbidden(reason: &'static str) -> MeshResponse {
    MeshResponse::json(
        "403 Forbidden",
        serde_json::json!({"reason": reason}).to_string().into_bytes(),
    )
}

fn gateway_instance_mismatch() -> MeshResponse {
    gateway_identity_forbidden("gateway_instance_mismatch")
}

fn username_history(
    peer_service_id: &str,
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<MeshResponse> {
    if peer_service_id != "ramflux-federation" {
        return Ok(MeshResponse::text(
            "403 Forbidden",
            "username history requires federation identity",
        ));
    }
    let request: ramflux_node_core::username_directory::UsernameHistoryRequest =
        ramflux_protocol::home_migration::decode(body, 1024)?;
    Ok(MeshResponse::json(
        "200 OK",
        ramflux_protocol::canonical_json_bytes(&router.username_home_history(&request.root)?)?,
    ))
}

fn open_account_policy(
    peer_service_id: &str,
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<MeshResponse> {
    if peer_service_id != "ramflux-federation" {
        return Ok(MeshResponse::text(
            "403 Forbidden",
            "open account policy requires federation identity",
        ));
    }
    let push: ramflux_node_core::open_account::OpenAccountPush =
        ramflux_protocol::parse_i_json(body).map_err(|error| anyhow::anyhow!(error.to_string()))?;
    if push.owner.is_empty() || push.owner.len() > 128 {
        return Ok(MeshResponse::text("400 Bad Request", "open account owner"));
    }
    router.store().put_open_account_policy(&push.owner, &push.policy)?;
    Ok(MeshResponse::json("200 OK", serde_json::to_vec(&serde_json::json!({"ok": true}))?))
}
fn handle_mesh_request_inner(
    request: ramflux_transport::MeshHttpRequest,
    router: &crate::router_runtime::RouterHandle,
    peer_service_id: &str,
) -> anyhow::Result<MeshResponse> {
    let ramflux_transport::MeshHttpRequest { method, path, body } = request;
    if let Some(response) =
        crate::pairing_mesh::route(peer_service_id, &method, &path, &body, router)?
    {
        return Ok(response);
    }
    if method == "POST"
        && path == "/mvp10/own-devices/fanout"
        && peer_service_id != "ramflux-gateway"
    {
        return Ok(MeshResponse::text("403 Forbidden", "own-device fanout requires gateway peer"));
    }

    if method == "POST"
        && (path == crate::attachment_renew_home::CHALLENGE_PATH
            || path == crate::attachment_renew_home::FORWARD_PATH)
    {
        // Dormant: no backend is configured until the P20/S10a activation card.
        let reply = crate::attachment_renew_home::route(
            peer_service_id,
            &path,
            &body,
            None,
            std::time::Instant::now() + crate::attachment_renew_home::ROUTE_BUDGET,
        );
        return Ok(MeshResponse::json(reply.status, reply.body));
    }
    if method == "POST" && path == crate::attachment_source::SOURCE_PATH {
        // Dormant: no backend is configured until the P20/S10a activation card.
        let reply = crate::attachment_source::route(
            peer_service_id,
            &body,
            None,
            std::time::Instant::now() + crate::attachment_source::ROUTE_BUDGET,
        );
        return Ok(MeshResponse::json(reply.status, reply.body));
    }
    if method == "POST" && path == "/internal/open-account/policy" {
        return open_account_policy(peer_service_id, &body, router);
    }
    if method == "POST" && path == ramflux_node_core::username_directory::USERNAME_HISTORY_PATH {
        return username_history(peer_service_id, &body, router);
    }
    if method == "POST" && path == ramflux_node_core::MIGRATION_PEER_PATH {
        if peer_service_id != "ramflux-federation" {
            return Ok(MeshResponse::text(
                "403 Forbidden",
                "migration peer requires federation identity",
            ));
        }
        let request = ramflux_protocol::home_migration::decode(
            &body,
            ramflux_protocol::home_migration::MAX_FRAME_BYTES,
        )?;
        return Ok(MeshResponse::json(
            "200 OK",
            serde_json::to_vec(&router.migration_peer(&request)?)?,
        ));
    }
    if method == "POST" && path == ramflux_protocol::custody::CUSTODY_RPC_PATH {
        if peer_service_id != "ramflux-gateway" {
            anyhow::bail!("custody proxy ingress requires authenticated gateway")
        }
        let request = ramflux_protocol::custody::decode(
            &body,
            ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES,
        )?;
        return Ok(MeshResponse::json(
            "200 OK",
            serde_json::to_vec(&router.custody(request, peer_service_id))?,
        ));
    }

    if method == "POST" && path == "/mvp1/envelope-authority" {
        if peer_service_id != "ramflux-federation" {
            anyhow::bail!("source authority refresh requires federation peer");
        }
        return forward_authority_response(&body, router);
    }
    if let Some(response) =
        handle_mesh_retention_value(&method, &path, &body, peer_service_id, router)?
    {
        return Ok(response);
    }
    if let Some(response) =
        handle_mesh_fast_path_value(&method, &path, &body, router, peer_service_id)?
    {
        return Ok(response);
    }
    if let Some(response) = handle_mesh_mvp0_value(&method, &path, &body, router)? {
        return Ok(response);
    }
    handle_mesh_general_value(&method, &path, &body, router)
}

/// `raw_body` is the request body exactly as received, for routes whose byte cap must be
/// enforced on the wire bytes; `None` re-serializes the decoded value as before.
#[cfg(test)]
pub(crate) async fn handle_mesh_quic_request_value(
    request: &ramflux_transport::GatewayQuicRequest,
    router: &crate::router_runtime::RouterHandle,
    peer: impl MeshPeerArgument,
) -> anyhow::Result<ramflux_transport::GatewayQuicResponse> {
    let peer = peer.identity();
    handle_mesh_quic_request_raw(request, None, router, &peer).await
}

/// As [`handle_mesh_quic_request_value`], with the body bytes as received (see below).
pub(crate) async fn handle_mesh_quic_request_raw(
    request: &ramflux_transport::GatewayQuicRequest,
    raw_body: Option<&[u8]>,
    router: &crate::router_runtime::RouterHandle,
    peer: &ramflux_node_core::MeshPeerIdentity,
) -> anyhow::Result<ramflux_transport::GatewayQuicResponse> {
    if request.method == "POST"
        && request.path == ramflux_node_core::send_authority::NOTIFY_OWNER_READ_PATH
    {
        let bytes =
            raw_body.ok_or_else(|| anyhow::anyhow!("authority request requires original body"))?;
        return crate::send_authority::read(bytes, router, peer).await;
    }
    let peer_service_id = peer.service_id.as_str();
    let body = match raw_body {
        Some(raw) => raw.to_vec(),
        None => serde_json::to_vec(&request.body)?,
    };
    if (request.method.as_str(), request.path.as_str()) == ("POST", "/mvp0/envelope") {
        let response = handle_mvp0_envelope_async_from(
            &body,
            router,
            envelope_origin_for_peer(peer_service_id)?,
        )
        .await?;
        return Ok(ramflux_transport::GatewayQuicResponse {
            status: 200,
            body: serde_json::to_value(response)?,
        });
    }
    if (request.method.as_str(), request.path.as_str()) == ("POST", "/mvp0/envelope/forwarded") {
        if peer_service_id != "ramflux-federation" {
            return Ok(ramflux_transport::GatewayQuicResponse {
                status: 403,
                body: serde_json::json!({"error": "forwarded ingress requires federation peer"}),
            });
        }
        let request: ramflux_node_core::ForwardedEnvelopeRequest =
            ramflux_protocol::parse_i_json(&body)?;
        if ramflux_protocol::ephemeral::require_durable(&request.envelope).is_err() {
            return Ok(crate::durable_mode::refused_quic(&request.envelope));
        }
        return Ok(ramflux_transport::GatewayQuicResponse {
            status: 200,
            body: router.submit_forwarded_async(request).await?,
        });
    }
    if (request.method.as_str(), request.path.as_str()) == ("POST", "/mvp10/own-devices/fanout") {
        if peer_service_id != "ramflux-gateway" {
            return Ok(ramflux_transport::GatewayQuicResponse {
                status: 403,
                body: serde_json::json!({"reason":"gateway peer required"}),
            });
        }

        let request: ramflux_node_core::ItestMvp10OwnDeviceFanoutRequest =
            ramflux_protocol::parse_i_json(&body)?;
        if ramflux_protocol::ephemeral::require_durable(&request.envelope).is_err() {
            return Ok(crate::durable_mode::refused_quic(&request.envelope));
        }
        let router = router.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            ramflux_node_core::publication::capture(|| {
                crate::router_engine::own_device_fanout_inner(
                    router.state(),
                    router.store(),
                    &request,
                )
            })
        })
        .await??;
        return Ok(ramflux_transport::GatewayQuicResponse {
            status: 200,
            body: serde_json::to_value(
                prepared.published().await?.resolved_with_metadata().await?,
            )?,
        });
    }
    let mesh_request = ramflux_transport::MeshHttpRequest {
        method: request.method.clone(),
        path: request.path.clone(),
        body,
    };
    let response = handle_mesh_blocking(mesh_request, router, peer).await?;
    Ok(ramflux_transport::GatewayQuicResponse {
        status: mesh_response_status_code(response.status),
        body: serde_json::from_slice(&response.body).unwrap_or_else(
            |_| serde_json::json!({ "error": String::from_utf8_lossy(&response.body) }),
        ),
    })
}

async fn handle_mesh_blocking(
    request: ramflux_transport::MeshHttpRequest,
    router: &crate::router_runtime::RouterHandle,
    peer: &ramflux_node_core::MeshPeerIdentity,
) -> anyhow::Result<MeshResponse> {
    // Every remaining route uses the synchronous mesh adapter. Forwarding and
    // publication may drive a runtime, so none may run on the async QUIC worker.
    // Bound jobs before spawning; cancellation must not release a running job's slot.
    static ADMISSION: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);
    static FORWARD_ADMISSION: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    let forward_permit =
        if request.method == "POST" && request.path == "/internal/cross-node/submit" {
            let Ok(permit) = FORWARD_ADMISSION.try_acquire() else {
                return Ok(MeshResponse::text("503 Service Unavailable", "router forward busy"));
            };
            Some(permit)
        } else {
            None
        };
    let Ok(permit) = ADMISSION.try_acquire() else {
        return Ok(MeshResponse::text("503 Service Unavailable", "router mesh busy"));
    };
    let router = router.clone();
    let peer = peer.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _forward_permit = forward_permit;
        handle_mesh_request_value(request, &router, &peer)
    })
    .await?
}

fn handle_mesh_retention_value(
    method: &str,
    path: &str,
    body: &[u8],
    peer_service_id: &str,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<Option<MeshResponse>> {
    if peer_service_id == "ramflux-retention" && path != "/internal/retention/gc_sweep" {
        return Ok(MeshResponse::text(
            "403 Forbidden",
            "retention peer is only authorized for gc_sweep",
        )
        .into());
    }
    if method == "POST" && path == "/internal/retention/gc_sweep" {
        if peer_service_id != "ramflux-retention" {
            return Ok(MeshResponse::text(
                "403 Forbidden",
                "gc_sweep requires ramflux-retention peer",
            )
            .into());
        }
        let sweep: ramflux_node_core::RetentionGcSweepRequest = serde_json::from_slice(body)?;
        return Ok(Some(MeshResponse::json(
            "200 OK",
            serde_json::to_vec(&crate::retention::sweep(router, &sweep)?)?,
        )));
    }
    Ok(None)
}

fn handle_mesh_fast_path_value(
    method: &str,
    path: &str,
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
    peer_service_id: &str,
) -> anyhow::Result<Option<MeshResponse>> {
    match (method, path) {
        ("POST", "/mvp0/envelope/forwarded") => {
            if peer_service_id != "ramflux-federation" {
                return Ok(Some(MeshResponse::text(
                    "403 Forbidden",
                    "forwarded ingress requires federation peer",
                )));
            }
            let request: ramflux_node_core::ForwardedEnvelopeRequest =
                ramflux_protocol::parse_i_json(body)?;
            if ramflux_protocol::ephemeral::require_durable(&request.envelope).is_err() {
                return Ok(Some(MeshResponse::json(
                    "200 OK",
                    serde_json::to_vec(&crate::durable_mode::rejected_security(&request.envelope))?,
                )));
            }
            Ok(Some(MeshResponse::json(
                "200 OK",
                serde_json::to_vec(&router.submit_forwarded(request)?)?,
            )))
        }
        ("POST", "/s1/session/upsert") => {
            let response = handle_s1_session_upsert(body, router.state(), router.store())?;
            tracing::debug!(
                target_delivery_id = %response.target_delivery_id,
                session_id = %response.session_id,
                "router mesh session upsert returned"
            );
            Ok(Some(MeshResponse::json("200 OK", serde_json::to_vec(&response)?)))
        }
        ("GET", path) if path.starts_with("/s1/session/") => {
            let response = handle_s1_session_get(path, router.state());
            Ok(Some(MeshResponse::json("200 OK", serde_json::to_vec(&response)?)))
        }
        ("GET", "/healthz") => Ok(MeshResponse::json(
            "200 OK",
            serde_json::to_vec(&serde_json::json!({
                "service": "ramflux-router",
                "status": "ok"
            }))?,
        )
        .into()),
        ("POST", "/internal/cross-node/submit") => {
            crate::cross_node_submit::respond(body, router, peer_service_id).map(Some)
        }
        ("POST", "/mvp0/envelope") => {
            let response = handle_mvp0_envelope_mesh_from(
                body,
                router,
                envelope_origin_for_peer(peer_service_id)?,
            )?;
            tracing::info!(
                outcome = %response.delivery.outcome,
                inbox_seq = ?response.delivery.inbox_seq,
                "router mesh mvp0 envelope returned"
            );
            // Diagnostics (C-9): online delivery versus inbox store, per target device.
            tracing::debug!(
                target: "ramflux_router_diag",
                outcome = %response.delivery.outcome,
                inbox_seq = ?response.delivery.inbox_seq,
                target_delivery_id = %response.delivery.target_delivery_id,
                "router envelope delivery decision"
            );
            tracing::debug!(
                target_delivery_id = %response.delivery.target_delivery_id,
                "router mesh mvp0 envelope ids"
            );
            Ok(Some(MeshResponse::json("200 OK", serde_json::to_vec(&response)?)))
        }
        #[cfg(feature = "itest-http")]
        ("POST", "/mvp0/ack") => {
            let response = handle_mvp0_ack(body, router)?;
            Ok(Some(MeshResponse::json("200 OK", serde_json::to_vec(&response)?)))
        }
        ("POST", "/mvp0/ack-bound") => {
            let response = handle_mvp0_ack_bound(body, router)?;
            Ok(Some(MeshResponse::json("200 OK", serde_json::to_vec(&response)?)))
        }
        _ => Ok(None),
    }
}

fn handle_mesh_mvp0_value(
    method: &str,
    path: &str,
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<Option<MeshResponse>> {
    match (method, path) {
        #[cfg(feature = "itest-http")]
        ("POST", "/mvp0/nack") => {
            let response = handle_mvp0_nack(body, router)?;
            Ok(Some(MeshResponse::json("200 OK", serde_json::to_vec(&response)?)))
        }
        ("POST", "/mvp0/nack-bound") => {
            let response = handle_mvp0_nack_bound(body, router)?;
            Ok(Some(MeshResponse::json("200 OK", serde_json::to_vec(&response)?)))
        }
        ("GET", path) if path.starts_with("/mvp0/cursor/") => {
            let response = handle_mvp0_cursor(path, router.state());
            Ok(Some(MeshResponse::json("200 OK", serde_json::to_vec(&response)?)))
        }
        _ => Ok(None),
    }
}

/// Public prekey and current device-authority lookups (single and batched).
fn handle_mesh_device_lookup(
    method: &str,
    path: &str,
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> Option<anyhow::Result<MeshResponse>> {
    if method == "GET"
        && let Some(response) = delivery_owner_epoch_response(path, router.state()).transpose()
    {
        return Some(response);
    }
    let state = router.state();
    let value = match (method, path) {
        ("GET", path)
            if path.starts_with(ramflux_protocol::custody::CUSTODY_HISTORY_PATH_PREFIX) =>
        {
            handle_custody_consent_history(path, router).and_then(|r| Ok(serde_json::to_value(r)?))
        }

        ("GET", path) if path.starts_with("/mvp1/prekey/") => {
            handle_mvp1_prekey_fetch(path, state, router.store())
                .and_then(|r| with_send_cost(state, router.store(), serde_json::to_value(r)?))
        }
        ("GET", path) if path.starts_with("/mvp1/device-auth-key/") => {
            handle_mvp1_device_auth_key_fetch(path, state)
                .and_then(|r| Ok(serde_json::to_value(r)?))
        }
        ("POST", ramflux_node_core::DEVICE_AUTH_KEYS_PATH) => {
            handle_mvp1_device_auth_key_batch(body, state)
                .and_then(|r| Ok(serde_json::to_value(r)?))
        }
        _ => return None,
    };
    Some(device_lookup_mesh_response(value))
}

fn handle_mesh_general_value(
    method: &str,
    path: &str,
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<MeshResponse> {
    if let Some(response) = handle_mesh_device_lookup(method, path, body, router) {
        return response;
    }
    match (method, path) {
        ("POST", "/mvp2/device-set") => {
            let response = handle_signed_device_set(body, router)?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("GET", path) if path.starts_with("/mvp2/device-set/") => {
            let response =
                router.state().signed_device_set(path.trim_start_matches("/mvp2/device-set/"));
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/mvp1/identity/register") => {
            let response =
                handle_mvp1_identity_register(body, router.state(), router.store(), None)?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/mvp6/registration/policy") => {
            let response = handle_mvp6_registration_policy(body, router.state(), router.store())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/mvp6/friend/request") => {
            let response = handle_mvp6_friend_request(body, router.state(), router.store())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/mvp10/own-devices/fanout") => mesh_fanout_response(body, router),
        ("POST", "/mvp7/lifecycle/event") => {
            let response = handle_mvp7_lifecycle_event(body, router.state(), router.store())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/mvp7/lifecycle/cancel") => {
            let response = handle_mvp7_lifecycle_cancel(body, router.state(), router.store())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/mvp7/lifecycle/finalize") => {
            let response = handle_mvp7_lifecycle_finalize(body, router.state(), router.store())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("GET", path) if path.starts_with("/mvp7/lifecycle/") => {
            let response = handle_mvp7_lifecycle_get(path, router.state());
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("GET", path) if path.starts_with("/mvp7/metadata/") => {
            let response = handle_mvp7_metadata_get(path, router.state());
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/mvp7/federation/tombstone/apply") => {
            let response = handle_mvp7_federated_tombstone(body, router.state(), router.store())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/admin/custody/budgets") => {
            let response = crate::lifecycle::handle_custody_budgets(body, router.store())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/mvp7/abuse/report") => {
            let response = handle_mvp7_abuse_report(body, router.state(), router.store())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("GET", path) if path.starts_with("/mvp7/abuse/report/") => {
            let response = handle_mvp7_abuse_report_get(path, router.state());
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/mvp1/device/revoke") => {
            let response = handle_mvp1_device_revoke(body, router.state(), router.store())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("POST", "/mvp1/prekey/publish") => {
            let response = handle_mvp1_prekey_publish(body, router.state(), router.store())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        ("GET", path) if path.starts_with("/mvp1/principal-manifest/") => Ok(MeshResponse::json(
            "401 Unauthorized",
            serde_json::to_vec(&unauthenticated_principal_lookup())?,
        )),
        ("POST", "/mvp1/principal-lookup") => authenticated_principal_mesh_response(body, router),
        ("GET", path) if is_identity_manifest_path(path) => {
            let response = handle_mvp1_device_manifest_fetch(path, router.state(), router.store())?;
            let value = match response {
                Some(response) => {
                    with_send_cost(router.state(), router.store(), serde_json::to_value(response)?)?
                }
                None => serde_json::Value::Null,
            };
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&value)?))
        }
        ("GET", path) if path.starts_with("/mvp1/inbox-entry/") => {
            entry_fetch::reply(path, router.state())
        }
        ("GET", path) if path.starts_with("/mvp1/inbox/") => {
            let response = handle_mvp1_inbox_fetch(path, router.state())?;
            Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
        }
        _ => Ok(MeshResponse::text("404 Not Found", "not found")),
    }
}

fn write_mesh_value_response(
    stream: &mut ramflux_transport::MeshTlsServerStream,
    response: &MeshResponse,
) -> anyhow::Result<()> {
    let connection = if response.keep_alive { "keep-alive" } else { "close" };
    write!(
        stream,
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        response.status,
        response.content_type,
        response.body.len(),
        connection
    )?;
    stream.write_all(&response.body)?;
    stream.flush()?;
    Ok(())
}

#[cfg(feature = "itest-http")]
pub(crate) fn handle_mvp0_envelope(
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<ramflux_node_core::EnvelopeSubmitResponse> {
    let envelope = ramflux_protocol::decode_signed_envelope_ijson(body)?;
    if ramflux_protocol::ephemeral::require_durable(&envelope).is_err() {
        return Ok(crate::durable_mode::rejected_security(&envelope));
    }
    handle_mvp0_envelope_from(body, router, ramflux_node_core::RouterEnvelopeOrigin::Gateway)
}
pub(crate) fn envelope_origin_for_peer(
    peer_service_id: &str,
) -> anyhow::Result<ramflux_node_core::RouterEnvelopeOrigin> {
    match peer_service_id {
        "ramflux-federation" => Ok(ramflux_node_core::RouterEnvelopeOrigin::Federation),
        "ramflux-gateway" => Ok(ramflux_node_core::RouterEnvelopeOrigin::Gateway),
        _ => anyhow::bail!("mesh peer cannot submit envelopes"),
    }
}
pub(crate) use crate::ingress_decode::handle_mvp0_envelope_async_from;
#[cfg(feature = "itest-http")]
pub(crate) use crate::ingress_decode::handle_mvp0_envelope_from;
pub(crate) use crate::ingress_decode::handle_mvp0_envelope_mesh_from;

fn mesh_response_status_code(status: &str) -> u16 {
    status.split_ascii_whitespace().next().and_then(|code| code.parse::<u16>().ok()).unwrap_or(500)
}

pub(crate) fn i_json_rejection(error: &anyhow::Error) -> Option<serde_json::Value> {
    error
        .chain()
        .any(ramflux_protocol::is_i_json_rejection)
        .then(ramflux_protocol::i_json_rejection_body)
}

#[cfg(feature = "itest-http")]
fn handle_mvp0_ack(
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<ramflux_node_core::RouterAckResponse> {
    let ack = ramflux_protocol::decode_signed_ack_ijson(body)?;
    ack_response(router.apply_ack(&ack))
}

fn handle_mvp0_ack_bound(
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<ramflux_node_core::RouterAckResponse> {
    let request: ramflux_node_core::TargetAckRequest = ramflux_protocol::parse_i_json(body)?;
    ack_response(router.apply_bound_ack(&request))
}

fn ack_response(
    result: anyhow::Result<ramflux_node_core::InboxCursorResponse>,
) -> anyhow::Result<ramflux_node_core::RouterAckResponse> {
    match result {
        Ok(cursor) => Ok(ramflux_node_core::RouterAckResponse::Cursor(cursor)),
        Err(error)
            if matches!(
                error.downcast_ref::<ramflux_node_core::NodeCoreError>(),
                Some(ramflux_node_core::NodeCoreError::AckBackpressureRetry)
            ) =>
        {
            Ok(ramflux_node_core::RouterAckResponse::Rejected {
                reason: "ack_backpressure_retry".into(),
            })
        }
        Err(error) => Err(error),
    }
}

#[cfg(feature = "itest-http")]
fn handle_mvp0_nack(
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<ramflux_node_core::InboxCursorResponse> {
    let nack = ramflux_protocol::decode_signed_nack_ijson(body)?;
    router.apply_nack(&nack)
}

fn handle_mvp0_nack_bound(
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<ramflux_node_core::InboxCursorResponse> {
    let request: ramflux_node_core::TargetNackRequest = ramflux_protocol::parse_i_json(body)?;
    router.apply_bound_nack(&request)
}

fn handle_mvp0_cursor(
    path: &str,
    state: &ramflux_node_core::RouterCore,
) -> Option<ramflux_node_core::InboxCursorResponse> {
    let target_delivery_id = path.trim_start_matches("/mvp0/cursor/");
    state
        .cursor_state(target_delivery_id)
        .as_ref()
        .map(ramflux_node_core::InboxCursorResponse::from)
}

fn handle_s1_session_upsert(
    body: &[u8],
    state: &ramflux_node_core::RouterCore,
    store: &ramflux_node_core::RouterRedbStore,
) -> anyhow::Result<ramflux_node_core::SessionDescriptor> {
    let descriptor = serde_json::from_slice(body)?;
    state
        .open_gateway_session(store, descriptor, ramflux_node_core::now_unix_seconds())
        .map_err(Into::into)
}

fn handle_s1_session_get(
    path: &str,
    state: &ramflux_node_core::RouterCore,
) -> Option<ramflux_node_core::SessionDescriptor> {
    let target_delivery_id = path.trim_start_matches("/s1/session/");
    state.session(target_delivery_id)
}

pub(crate) fn handle_mvp1_identity_register(
    body: &[u8],
    state: &ramflux_node_core::RouterCore,
    store: &ramflux_node_core::RouterRedbStore,
    source_override: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    let mut request: ramflux_node_core::IdentityRegisterRequest =
        match ramflux_protocol::parse_i_json(body) {
            Ok(request) => request,
            Err(_) => {
                return Ok(serde_json::json!(ramflux_protocol::IdentityRegistrationFailure {
                    error: ramflux_protocol::IdentityRegistrationFailureBody {
                        reason_code: ramflux_protocol::IdentityDirectoryReason::InvalidRegistration
                    }
                }));
            }
        };
    if let Some(source) = source_override {
        request.source_ip_hash = Some(source.into());
    }
    request.now = match std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
    {
        Some(now) => now,
        None => {
            return Ok(serde_json::json!(ramflux_protocol::IdentityRegistrationFailure {
                error: ramflux_protocol::IdentityRegistrationFailureBody {
                    reason_code: ramflux_protocol::IdentityDirectoryReason::RegistrationUnavailable
                }
            }));
        }
    };
    tracing::debug!(
        principal_id = %request.proof.principal_id,
        device_id = %request.proof.device_id,
        target_delivery_id = %request.target_delivery_id,
        "router decoded mvp1 identity registration"
    );
    let response = match state.register_identity_durable(&request, store) {
        Ok(response) => response,
        Err(
            error @ (ramflux_node_core::NodeCoreError::PrincipalIdTaken
            | ramflux_node_core::NodeCoreError::DeviceIdTaken),
        ) => {
            return Ok(serde_json::to_value(ramflux_protocol::IdentityRegistrationFailure {
                error: ramflux_protocol::IdentityRegistrationFailureBody {
                    reason_code: if matches!(error, ramflux_node_core::NodeCoreError::DeviceIdTaken)
                    {
                        ramflux_protocol::IdentityDirectoryReason::DeviceIdTaken
                    } else {
                        ramflux_protocol::IdentityDirectoryReason::PrincipalIdTaken
                    },
                },
            })?);
        }
        Err(error) => {
            tracing::warn!(%error, stage="identity_registration_admission", "router registration rejected");
            let reason_code = match &error {
                ramflux_node_core::NodeCoreError::Capacity { .. } => {
                    ramflux_protocol::IdentityDirectoryReason::Capacity
                }
                ramflux_node_core::NodeCoreError::Redb(_)
                | ramflux_node_core::NodeCoreError::SnapshotSerialization(_) => {
                    ramflux_protocol::IdentityDirectoryReason::RegistrationUnavailable
                }
                ramflux_node_core::NodeCoreError::ItestHttp(reason)
                    if reason.contains("branch proof replay") =>
                {
                    ramflux_protocol::IdentityDirectoryReason::RegistrationReplay
                }
                _ => ramflux_protocol::IdentityDirectoryReason::InvalidRegistration,
            };
            return Ok(serde_json::to_value(ramflux_protocol::IdentityRegistrationFailure {
                error: ramflux_protocol::IdentityRegistrationFailureBody { reason_code },
            })?);
        }
    };
    tracing::info!(
        session_bound = response.session_bound,
        "router mvp1 identity registration outcome"
    );
    tracing::debug!(
        principal_id = %response.principal_id,
        device_id = %response.device_id,
        target_delivery_id = %response.target_delivery_id,
        "router mvp1 identity registration ids"
    );
    Ok(serde_json::to_value(response)?)
}

#[cfg(feature = "itest-http")]
fn handle_itest_device_lookup(
    stream: &mut TcpStream,
    request: &ramflux_node_core::NodeHttpRequest,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<bool> {
    let state = router.state();
    if request.method != "GET" {
        return Ok(false);
    }
    let result = if request.path.starts_with("/mvp1/prekey/") {
        handle_mvp1_prekey_fetch(&request.path, state, router.store())
            .and_then(|r| serde_json::to_value(r).map_err(anyhow::Error::from))
    } else if request.path.starts_with("/mvp1/device-auth-key/") {
        handle_mvp1_device_auth_key_fetch(&request.path, state)
            .and_then(|r| serde_json::to_value(r).map_err(anyhow::Error::from))
    } else {
        return Ok(false);
    };
    match result {
        Ok(value) => ramflux_node_core::write_itest_json_response(stream, "200 OK", &value)?,
        Err(error) => ramflux_node_core::write_itest_json_response(
            stream,
            "400 Bad Request",
            &serde_json::json!({"error":error.to_string()}),
        )?,
    }
    Ok(true)
}

fn delivery_owner_epoch_response(
    path: &str,
    state: &ramflux_node_core::RouterCore,
) -> anyhow::Result<Option<MeshResponse>> {
    let Some(id) = path.strip_prefix(ramflux_node_core::DELIVERY_OWNER_EPOCH_PREFIX) else {
        return Ok(None);
    };
    if id.is_empty() || id.contains('/') || id.contains('?') {
        return Ok(Some(missing_delivery_epoch()));
    }
    Ok(Some(match state.mvp1_owner_for_delivery(id) {
        Some(owner) => MeshResponse::json("200 OK", serde_json::to_vec(&owner)?),
        None => missing_delivery_epoch(),
    }))
}

fn missing_delivery_epoch() -> MeshResponse {
    MeshResponse::json("404 Not Found", br#"{"error":"delivery owner unavailable"}"#.to_vec())
}

fn device_lookup_mesh_response(
    result: anyhow::Result<serde_json::Value>,
) -> anyhow::Result<MeshResponse> {
    match result {
        Ok(response) => Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?)),
        Err(error) => Ok(MeshResponse::json(
            "400 Bad Request",
            serde_json::to_vec(&serde_json::json!({"error":error.to_string()}))?,
        )),
    }
}

fn handle_mvp1_device_auth_key_fetch(
    path: &str,
    state: &ramflux_node_core::RouterCore,
) -> anyhow::Result<ramflux_node_core::DeviceAuthKeyLookup> {
    let device_id = path.trim_start_matches("/mvp1/device-auth-key/");
    Ok(state.mvp1_device_auth_key_lookup_checked(device_id)?)
}

/// Answers up to 256 current-authority lookups; invalid selectors read as absent devices.
fn handle_mvp1_device_auth_key_batch(
    body: &[u8],
    state: &ramflux_node_core::RouterCore,
) -> anyhow::Result<ramflux_node_core::DeviceAuthKeyBatchResponse> {
    let request: ramflux_node_core::DeviceAuthKeyBatchRequest = serde_json::from_slice(body)?;
    anyhow::ensure!(
        request.devices.len() <= ramflux_node_core::DEVICE_AUTH_KEY_BATCH_LIMIT,
        "device authority batch too large"
    );
    Ok(ramflux_node_core::DeviceAuthKeyBatchResponse {
        keys: request
            .devices
            .iter()
            .map(|device| state.mvp1_device_auth_key_checked(device).ok().flatten())
            .collect(),
    })
}

fn handle_mvp6_registration_policy(
    body: &[u8],
    state: &ramflux_node_core::RouterCore,
    store: &ramflux_node_core::RouterRedbStore,
) -> anyhow::Result<ramflux_node_core::RegistrationPolicy> {
    let request: ramflux_node_core::RegistrationPolicy = serde_json::from_slice(body)?;
    state.mvp6_set_registration_policy(request);
    let response = state.mvp6_registration_policy();
    state.persist_identity_registry(store)?;
    Ok(response)
}

fn handle_mvp6_friend_request(
    body: &[u8],
    state: &ramflux_node_core::RouterCore,
    store: &ramflux_node_core::RouterRedbStore,
) -> anyhow::Result<ramflux_node_core::FriendRequestBudgetResponse> {
    let request: ramflux_node_core::FriendRequestBudgetRequest = serde_json::from_slice(body)?;
    let response = state.mvp6_record_friend_request(&request)?;
    state.persist_identity_registry(store)?;
    Ok(response)
}

#[cfg(feature = "itest-http")]
fn handle_mvp10_own_devices_fanout(
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<serde_json::Value> {
    let request: ramflux_node_core::ItestMvp10OwnDeviceFanoutRequest =
        ramflux_protocol::parse_i_json(body)?;
    if ramflux_protocol::ephemeral::require_durable(&request.envelope).is_err() {
        return Ok(serde_json::to_value(crate::durable_mode::rejected_security(
            &request.envelope,
        ))?);
    }
    Ok(serde_json::to_value(router.own_device_fanout(&request)?)?)
}

fn handle_mvp1_device_revoke(
    body: &[u8],
    state: &ramflux_node_core::RouterCore,
    store: &ramflux_node_core::RouterRedbStore,
) -> anyhow::Result<ramflux_node_core::DeviceRevokeResponse> {
    let request: ramflux_node_core::DeviceRevokeRequest = serde_json::from_slice(body)?;
    let response = state.mvp1_revoke_device(&request)?;
    state.persist_identity_registry(store)?;
    Ok(response)
}

fn with_send_cost(
    state: &ramflux_node_core::RouterCore,
    store: &ramflux_node_core::RouterRedbStore,
    mut value: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let root = value
        .pointer("/publication/record/body/account_anchor")
        .or_else(|| value.get("principal_commitment"))
        .and_then(serde_json::Value::as_str);
    let reach = root
        .map(|root| store.open_account_policy(root))
        .transpose()?
        .flatten()
        .and_then(|policy| policy.reach);
    if let Some(object) = value.as_object_mut() {
        if let Some(params) =
            state.current_send_cost_parameters(ramflux_node_core::now_unix_seconds())
        {
            object.insert("send_cost".to_owned(), serde_json::to_value(params)?);
        }
        if let Some(reach) = reach {
            object.insert("reach".to_owned(), serde_json::to_value(reach)?);
        }
    }
    Ok(value)
}

fn handle_mvp1_prekey_publish(
    body: &[u8],
    state: &ramflux_node_core::RouterCore,
    store: &ramflux_node_core::RouterRedbStore,
) -> anyhow::Result<ramflux_node_core::PrekeyResponse> {
    let request: ramflux_node_core::PrekeyPublishRequest = serde_json::from_slice(body)?;
    tracing::debug!(
        device_id = %request.device_id,
        "router decoded mvp1 prekey publish"
    );
    let response = if let Some(native) =
        state.publish_custody_prekey(&request, ramflux_node_core::now_unix_seconds(), store)?
    {
        native
    } else {
        let response = state.mvp1_publish_prekey(request)?;
        state.persist_identity_registry(store)?;
        response
    };
    tracing::info!(has_bundle = response.bundle.is_some(), "router mvp1 prekey publish outcome");
    tracing::debug!(
        device_id = %response.device_id,
        target_delivery_id = ?response.target_delivery_id,
        "router mvp1 prekey publish ids"
    );
    Ok(response)
}

fn handle_mvp1_prekey_fetch(
    path: &str,
    state: &ramflux_node_core::RouterCore,
    store: &ramflux_node_core::RouterRedbStore,
) -> anyhow::Result<ramflux_node_core::PrekeyResponse> {
    let device_id = path.trim_start_matches("/mvp1/prekey/");
    let response = if let Some(native) =
        state.custody_prekey_response(device_id, ramflux_node_core::now_unix_seconds(), store)?
    {
        native
    } else {
        state.mvp1_prekey_checked(device_id)?
    };
    tracing::info!(has_bundle = response.bundle.is_some(), "router mvp1 prekey fetch outcome");
    tracing::debug!(
        device_id = %response.device_id,
        target_delivery_id = ?response.target_delivery_id,
        "router mvp1 prekey fetch ids"
    );
    Ok(response)
}

fn handle_custody_consent_history(
    path: &str,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<Option<ramflux_node_core::CustodyPublication>> {
    let selector = path
        .strip_prefix(ramflux_protocol::custody::CUSTODY_HISTORY_PATH_PREFIX)
        .ok_or_else(|| anyhow::anyhow!("invalid custody history path"))?;
    let (anchor, hash) = selector
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid custody history selector"))?;
    Ok(router.state().custody_consent_history(
        anchor,
        hash,
        ramflux_node_core::now_unix_seconds(),
        router.store(),
    )?)
}

fn is_identity_manifest_path(path: &str) -> bool {
    path.starts_with("/mvp1/device-manifest/")
}

fn manifest_device_count(manifest: &ramflux_node_core::DeviceManifestResponse) -> usize {
    manifest.custody.as_ref().map_or(manifest.devices.len(), |custody| custody.devices.len())
}

fn handle_mvp1_device_manifest_fetch(
    path: &str,
    state: &ramflux_node_core::RouterCore,
    store: &ramflux_node_core::RouterRedbStore,
) -> anyhow::Result<Option<ramflux_node_core::DeviceManifestResponse>> {
    let principal_commitment = path.trim_start_matches("/mvp1/device-manifest/");
    let response = state.ordinary_device_manifest(
        principal_commitment,
        ramflux_node_core::now_unix_seconds(),
        store,
    )?;
    tracing::info!(
        found = response.is_some(),
        device_count = response.as_ref().map_or(0, manifest_device_count),
        "router mvp1 device manifest fetch outcome"
    );
    tracing::debug!(principal_commitment, "router mvp1 device manifest fetch ids");
    Ok(response)
}

fn handle_mvp1_inbox_fetch(
    path: &str,
    state: &ramflux_node_core::RouterCore,
) -> anyhow::Result<ramflux_node_core::InboxFetchResponse> {
    let request = path.trim_start_matches("/mvp1/inbox/");
    let (target_delivery_id, query) = request.split_once('?').unwrap_or((request, ""));
    let mut after_inbox_seq = 0;
    let mut limit = 100;
    for part in query.split('&').filter(|part| !part.is_empty()) {
        if let Some(value) = part.strip_prefix("after=") {
            after_inbox_seq = value.parse()?;
        } else if let Some(value) = part.strip_prefix("limit=") {
            limit = value.parse()?;
        }
    }
    // Reads filter by deadline only; the periodic sweep owns deletion.
    let response = state.try_mvp1_inbox_at(
        target_delivery_id,
        after_inbox_seq,
        limit,
        i64::try_from(ramflux_node_core::now_unix_seconds())?,
    )?;
    tracing::info!(
        after_inbox_seq,
        limit,
        entries = response.entries.len(),
        "router mvp1 inbox fetch outcome"
    );
    tracing::debug!(
        target_delivery_id = %response.target_delivery_id,
        "router mvp1 inbox fetch ids"
    );
    Ok(response)
}

fn authenticated_principal_mesh_response(
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<MeshResponse> {
    let request: ramflux_node_core::PrincipalLookupRequest = serde_json::from_slice(body)?;
    let response = router.state().authenticated_principal_lookup(
        &request,
        ramflux_node_core::now_unix_seconds(),
        router.store(),
    )?;
    Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
}

fn forward_authority_response(
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<MeshResponse> {
    let envelope = ramflux_protocol::decode_signed_envelope_ijson(body)?;
    if ramflux_protocol::ephemeral::require_durable(&envelope).is_err() {
        return Ok(MeshResponse::json(
            "200 OK",
            serde_json::to_vec(&crate::durable_mode::rejected_security(&envelope))?,
        ));
    }
    authority_refresh_response(refresh_decoded_forward_authority(envelope, router))
}

fn authority_refresh_response(
    result: anyhow::Result<ramflux_protocol::Envelope>,
) -> anyhow::Result<MeshResponse> {
    match result {
        Ok(envelope) => Ok(MeshResponse::json("200 OK", serde_json::to_vec(&envelope)?)),
        Err(error) => {
            let reason = match error.downcast_ref::<ramflux_node_core::NodeCoreError>() {
                Some(ramflux_node_core::NodeCoreError::SourceAuthorityRefused { reason_code }) => {
                    *reason_code
                }
                _ => return Err(error),
            };
            Ok(MeshResponse::json(
                "409 Conflict",
                serde_json::to_vec(&ramflux_node_core::EnvelopeAuthorityRefusal {
                    reason_code: reason,
                })?,
            ))
        }
    }
}

fn refresh_decoded_forward_authority(
    mut envelope: ramflux_protocol::Envelope,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<ramflux_protocol::Envelope> {
    ramflux_protocol::ephemeral::require_durable(&envelope)?;
    router.state().authenticated_envelope_source_from(
        &envelope,
        Some(router.store()),
        ramflux_node_core::RouterEnvelopeOrigin::Federation,
    )?;
    router.state().refresh_registered_envelope_authority(&mut envelope)?;
    Ok(envelope)
}

fn mesh_fanout_response(
    body: &[u8],
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<MeshResponse> {
    let request: ramflux_node_core::ItestMvp10OwnDeviceFanoutRequest =
        ramflux_protocol::parse_i_json(body)?;
    if ramflux_protocol::ephemeral::require_durable(&request.envelope).is_err() {
        return Ok(MeshResponse::json(
            "200 OK",
            serde_json::to_vec(&crate::durable_mode::rejected_security(&request.envelope))?,
        ));
    }
    let response = ramflux_node_core::publication::capture(|| {
        crate::router_engine::own_device_fanout_inner(router.state(), router.store(), &request)
    })?
    .published_blocking()??;
    let response = tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(response.resolved_with_metadata())?;
    Ok(MeshResponse::json("200 OK", serde_json::to_vec(&response)?))
}

#[cfg(test)]
mod tests {
    mod forwarded_reply;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn custody_budget_inspection_requires_admin_token_and_mesh_peer() -> anyhow::Result<()> {
        const CHILD: &str = "RAMFLUX_BUDGET_ADMIN_TEST_CHILD";
        const TOKEN: &str = "custody-budget-inspection-private-test-token";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "handlers::tests::custody_budget_inspection_requires_admin_token_and_mesh_peer",
                ])
                .env(CHILD, "1")
                .env("RAMFLUX_ROUTER_ADMIN_TOKEN", TOKEN)
                .output()?;
            anyhow::ensure!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
            return Ok(());
        }
        let path = temp_path("custody_budget_admin")?;
        let store = Arc::new(ramflux_node_core::RouterRedbStore::open(&path)?);
        let handle = crate::router_runtime::RouterHandle::tokio(
            Arc::new(ramflux_node_core::RouterCore::new()),
            store,
            None,
        );
        for token in ["", "wrong"] {
            let request = ramflux_transport::MeshHttpRequest {
                method: "POST".into(),
                path: "/admin/custody/budgets".into(),
                body: serde_json::to_vec(&serde_json::json!({"admin_token": token}))?,
            };
            assert!(handle_mesh_request_value(request, &handle, "ramflux-gateway").is_err());
        }
        let request = || ramflux_transport::MeshHttpRequest {
            method: "POST".into(),
            path: "/admin/custody/budgets".into(),
            body: serde_json::to_vec(&serde_json::json!({"admin_token": TOKEN}))
                .unwrap_or_default(),
        };
        let response = handle_mesh_request_value(request(), &handle, "ramflux-retention")?;
        assert_eq!(response.status, "403 Forbidden");
        let response = handle_mesh_request_value(request(), &handle, "ramflux-gateway")?;
        assert_eq!(response.status, "200 OK");
        let value: serde_json::Value = serde_json::from_slice(&response.body)?;
        assert_eq!(value["rows"], serde_json::json!([]));
        assert!(value["observed_at"].is_u64());
        assert_eq!(handle.store().custody_publication_write_count(), 0);
        drop(handle);
        Ok(())
    }

    #[test]
    fn forwarded_endpoint_is_not_reachable_from_client_listener() -> anyhow::Result<()> {
        let (_path, state, store) = crate::router_runtime::tests::test_router("forwarded-role")?;
        let mut envelope =
            crate::router_runtime::tests::current_envelope("forwarded-role", "active-target")?;
        state.refresh_registered_envelope_authority(&mut envelope)?;
        let handle = crate::router_runtime::RouterHandle::tokio(state, store, None);
        let body = serde_json::to_vec(&ramflux_node_core::ForwardedEnvelopeRequest {
            peer_node_id: "test-peer".into(),
            envelope,
            migration_evidence: None,
            send_cost: None,
        })?;
        for peer in ["ramflux-gateway", "ramflux-relay", "ramflux-retention"] {
            let response = handle_mesh_request_value(
                ramflux_transport::MeshHttpRequest {
                    method: "POST".into(),
                    path: "/mvp0/envelope/forwarded".into(),
                    body: body.clone(),
                },
                &handle,
                peer,
            )?;
            assert_eq!(response.status, "403 Forbidden");
        }
        #[cfg(feature = "itest-http")]
        {
            use std::io::{Read, Write};
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let mut client = std::net::TcpStream::connect(listener.local_addr()?)?;
            client.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
            let (mut server, _) = listener.accept()?;
            write!(
                client,
                "POST /mvp0/envelope/forwarded HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )?;
            client.write_all(&body)?;
            handle_itest_request(&mut server, &handle)?;
            drop(server);
            let mut reply = String::new();
            client.read_to_string(&mut reply)?;
            assert!(reply.starts_with("HTTP/1.1 404"), "{reply}");
        }
        assert_eq!(handle.state().resume("active-target", 0, 10), []);
        let response = handle_mesh_request_value(
            ramflux_transport::MeshHttpRequest {
                method: "POST".into(),
                path: "/mvp0/envelope/forwarded".into(),
                body,
            },
            &handle,
            "ramflux-federation",
        )?;
        assert_eq!(response.status, "200 OK");
        let body: serde_json::Value = serde_json::from_slice(&response.body)?;
        assert_eq!(body["accepted"], true);
        assert_eq!(handle.state().resume("active-target", 0, 10).len(), 1);
        drop(handle);
        Ok(())
    }

    #[test]
    fn migration_peer_ingress_requires_the_federation_role_before_decoding() -> anyhow::Result<()> {
        let (_path, state, store) = crate::router_runtime::tests::test_router("migration-role")?;
        let handle = crate::router_runtime::RouterHandle::tokio(state, store, None);
        for peer in ["ramflux-gateway", "ramflux-relay", "ramflux-retention"] {
            let response = handle_mesh_request_value(
                ramflux_transport::MeshHttpRequest {
                    method: "POST".into(),
                    path: ramflux_node_core::MIGRATION_PEER_PATH.into(),
                    body: b"{}".to_vec(),
                },
                &handle,
                peer,
            )?;
            assert_eq!(response.status, "403 Forbidden");
        }
        drop(handle);
        Ok(())
    }

    #[test]
    fn only_explicit_authority_refusals_are_terminal() -> anyhow::Result<()> {
        use ramflux_node_core::{EnvelopeAuthorityReason, NodeCoreError};
        for error in [
            NodeCoreError::Unauthorized("partial restore".into()),
            NodeCoreError::ItestHttp("directory missing".into()),
            NodeCoreError::ItestJson("incomplete state".into()),
            NodeCoreError::Capacity { resource: "directory" },
        ] {
            assert!(authority_refresh_response(Err(error.into())).is_err());
        }
        for reason_code in [
            EnvelopeAuthorityReason::Revoked,
            EnvelopeAuthorityReason::AuthorityMismatch,
            EnvelopeAuthorityReason::StaleEpoch,
        ] {
            let response =
                authority_refresh_response(Err(NodeCoreError::SourceAuthorityRefused {
                    reason_code,
                }
                .into()))?;
            assert_eq!(response.status, "409 Conflict");
        }
        Ok(())
    }

    #[test]
    fn authority_refresh_requires_federation_mesh_and_replaces_attached_authority()
    -> anyhow::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let (_path, state, store) = crate::router_runtime::tests::test_router("authority-refresh")?;
        let handle = crate::router_runtime::RouterHandle::tokio(state, store, None);
        let mut envelope =
            crate::router_runtime::tests::current_envelope("refresh-authority", "peer")?;
        envelope
            .ext
            .ext
            .insert("source_device_authority".into(), serde_json::json!({"obsolete":true}));
        let request = ramflux_transport::GatewayQuicRequest {
            method: "POST".into(),
            path: "/mvp1/envelope-authority".into(),
            body: serde_json::to_value(envelope)?,
        };
        assert!(
            runtime
                .block_on(handle_mesh_quic_request_value(&request, &handle, "ramflux-gateway"))
                .is_err()
        );
        let response = runtime.block_on(handle_mesh_quic_request_value(
            &request,
            &handle,
            "ramflux-federation",
        ))?;
        assert_eq!(response.status, 200);
        let refreshed: ramflux_protocol::Envelope = serde_json::from_value(response.body)?;
        let (authority, _) =
            ramflux_node_core::DeviceAuthKeyResponse::forwarded_envelope_source(&refreshed)?;
        assert!(authority.signed_device_set.is_some());
        let mut invalid = request.clone();
        invalid.body["signature"] = serde_json::json!(ramflux_protocol::encode_base64url([0; 64]));
        let refused = runtime.block_on(handle_mesh_quic_request_value(
            &invalid,
            &handle,
            "ramflux-federation",
        ))?;
        assert_eq!(refused.status, 409);
        let refusal: ramflux_node_core::EnvelopeAuthorityRefusal =
            serde_json::from_value(refused.body)?;
        assert_eq!(
            refusal.reason_code,
            ramflux_node_core::EnvelopeAuthorityReason::AuthorityMismatch
        );
        drop(handle);
        Ok(())
    }

    #[test]
    fn mesh_quic_request_submit_uses_async_router_path() -> anyhow::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let (_path, state, store) = crate::router_runtime::tests::test_router("mesh_async_submit")?;
        let handle = crate::router_runtime::RouterHandle::tokio(state, store, None);
        let envelope = crate::router_runtime::tests::current_envelope(
            "env_router_async_ingress",
            "target_router_async_ingress",
        )?;
        let request = ramflux_transport::GatewayQuicRequest {
            method: "POST".to_owned(),
            path: "/mvp0/envelope".to_owned(),
            body: serde_json::to_value(&envelope)?,
        };

        let accepted = runtime.block_on(handle_mesh_quic_request_value(
            &request,
            &handle,
            "ramflux-gateway",
        ))?;
        assert_eq!(accepted.status, 200);
        let point = serde_json::to_value(handle.state().fetch_entry(
            "target_router_async_ingress",
            1,
            0,
        )?)?;
        assert_eq!(accepted.body["incarnation_id"], point["incarnation_id"]);
        assert_eq!(accepted.body["retain_until"], point["record"]["retain_until"]);
        let accepted: ramflux_node_core::EnvelopeSubmitResponse =
            serde_json::from_value(accepted.body)?;
        assert_eq!(accepted.outcome, "offline_queued");

        let replay = runtime.block_on(handle_mesh_quic_request_value(
            &request,
            &handle,
            "ramflux-gateway",
        ))?;
        let replay: ramflux_node_core::EnvelopeSubmitResponse =
            serde_json::from_value(replay.body)?;
        assert_eq!(replay.outcome, accepted.outcome);
        assert_eq!(replay.inbox_seq, accepted.inbox_seq);
        assert_eq!(replay.target_delivery_id, accepted.target_delivery_id);
        let rows = handle.state().resume("target_router_async_ingress", 0, 10);
        assert_eq!(rows.len(), 1, "identical retry adds no second delivery");
        assert_eq!(Some(rows[0].inbox_seq), accepted.inbox_seq);
        assert_eq!(rows[0].envelope.envelope_id, "env_router_async_ingress");

        Ok(())
    }

    #[test]
    fn mesh_device_lookup_errors_are_explicit_responses() -> anyhow::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let path = temp_path("device_lookup_errors")?;
        let store = Arc::new(ramflux_node_core::RouterRedbStore::open(&path)?);
        let state = Arc::new(ramflux_node_core::RouterCore::new());
        let handle = crate::router_runtime::RouterHandle::tokio(state, store, None);
        for path in ["/mvp1/prekey/missing", "/mvp1/device-auth-key/missing"] {
            let request = ramflux_transport::GatewayQuicRequest {
                method: "GET".into(),
                path: path.into(),
                body: serde_json::Value::Null,
            };
            let response = runtime.block_on(handle_mesh_quic_request_value(
                &request,
                &handle,
                "ramflux-gateway",
            ))?;
            assert_eq!(response.status, 400);
            assert!(
                response.body["error"]
                    .as_str()
                    .is_some_and(|s| s.contains("qualified device required"))
            );
        }
        drop(handle);
        Ok(())
    }

    #[test]
    fn mesh_quic_request_enforces_retention_peer_path_gate() -> anyhow::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let path = temp_path("mesh_quic_request_enforces_retention_peer_path_gate")?;
        let store = Arc::new(ramflux_node_core::RouterRedbStore::open(&path)?);
        let router = Arc::new(ramflux_node_core::RouterCore::new());
        let handle = crate::router_runtime::RouterHandle::tokio(router, store, None);
        let request = ramflux_transport::GatewayQuicRequest {
            method: "GET".to_owned(),
            path: "/mvp1/prekey/device-a".to_owned(),
            body: serde_json::Value::Null,
        };

        let response = runtime.block_on(handle_mesh_quic_request_value(
            &request,
            &handle,
            "ramflux-retention",
        ))?;
        assert_eq!(response.status, 403);
        assert_eq!(response.body["error"], "retention peer is only authorized for gc_sweep");

        Ok(())
    }

    #[test]
    fn ack_backpressure_is_a_typed_legacy_refusal() -> anyhow::Result<()> {
        let response =
            ack_response(Err(ramflux_node_core::NodeCoreError::AckBackpressureRetry.into()))?;
        let json = serde_json::to_value(&response)?;
        assert_eq!(json, serde_json::json!({"reason": "ack_backpressure_retry"}));
        assert!(matches!(serde_json::from_value::<ramflux_node_core::RouterAckResponse>(json)?,
            ramflux_node_core::RouterAckResponse::Rejected { reason } if reason == "ack_backpressure_retry"));
        let cursor = ramflux_node_core::InboxCursorResponse::from(
            &ramflux_node_core::CursorAckState::default(),
        );
        let json = serde_json::to_value(&cursor)?;
        assert_eq!(
            serde_json::to_value(ack_response(Ok(cursor))?)?,
            json,
            "legacy successful cursor JSON stays unchanged"
        );
        assert!(
            ack_response(Err(anyhow::anyhow!("ack_backpressure_retry"))).is_err(),
            "only a typed refusal may take the retry branch"
        );
        Ok(())
    }

    fn test_custody_manifest(
        anchor: &str,
        root_public_key: &str,
        device_ids: &[&str],
    ) -> ramflux_protocol::custody::CustodyManifest {
        use ramflux_protocol::PrincipalKind;
        use ramflux_protocol::custody::{
            CustodyKind, CustodyManifest, CustodyManifestDevice, DeviceRef, DeviceSet, Envelope,
            MasterCertificate, Profile, Publication, SectionHashes,
        };

        let devices = device_ids
            .iter()
            .map(|device_id| CustodyManifestDevice {
                device_ref: DeviceRef {
                    account_anchor: anchor.to_owned(),
                    device_id: (*device_id).to_owned(),
                    device_epoch: 1,
                },
                target_delivery_id: format!("target-{device_id}"),
                prekey_bundle: serde_json::Value::Null,
                message_layer: None,
            })
            .collect();
        CustodyManifest {
            publication: Publication {
                record: Envelope {
                    body: DeviceSet {
                        schema: "ramflux.custody.device_set.v3".to_owned(),
                        version: 3,
                        principal_id: "alice".to_owned(),
                        account_anchor: anchor.to_owned(),
                        principal_kind: PrincipalKind::Human,
                        origin: "native".to_owned(),
                        custody_mode: "local".to_owned(),
                        device_set_epoch: 1,
                        previous_record_hash: None,
                        issued_at: 1,
                        master_certificate: Envelope {
                            body: MasterCertificate {
                                schema: "ramflux.custody.master_cert.v3".to_owned(),
                                version: 3,
                                account_anchor: anchor.to_owned(),
                                principal_id: "alice".to_owned(),
                                principal_kind: PrincipalKind::Human,
                                master_public_key: root_public_key.to_owned(),
                                self_signing_public_key: root_public_key.to_owned(),
                                primary_device_ref: DeviceRef {
                                    account_anchor: anchor.to_owned(),
                                    device_id: "d1".to_owned(),
                                    device_epoch: 1,
                                },
                                custody_kind: CustodyKind::LocalHuman,
                                scopes: Vec::new(),
                                range_index: 0,
                                issued_at: 1,
                                cert_id: "cert".to_owned(),
                                legacy_binding_hash: None,
                                previous_certificate_hash: None,
                            },
                            signature: "sig".to_owned(),
                        },
                        legacy_binding: None,
                        profile: Profile {
                            kind: PrincipalKind::Human,
                            display_name: "Alice".to_owned(),
                            custodian: None,
                        },
                        devices: Vec::new(),
                        delegations: Vec::new(),
                        revoked_delegation_ids: Vec::new(),
                        migration: None,
                        revoked_device_checkpoint: None,
                        section_hashes: SectionHashes {
                            profile: "p".to_owned(),
                            devices: "d".to_owned(),
                            delegations: "dl".to_owned(),
                            revoked_delegation_ids: "rd".to_owned(),
                            migration: "m".to_owned(),
                            revoked_device_checkpoint: "rc".to_owned(),
                        },
                    },
                    signature: "sig".to_owned(),
                },
                compacted_ids: None,
            },
            custodian_publication: None,
            devices,
        }
    }

    #[test]
    fn manifest_device_count_prefers_custody_devices_and_falls_back_to_legacy() -> anyhow::Result<()>
    {
        let (_path, state, store) = crate::router_runtime::tests::test_router("manifest-count")?;
        let root_seed = ramflux_crypto::blake3_256("ramflux.test.registration_root.v1", b"alice");
        let root = ramflux_crypto::create_identity_root("alice", root_seed);
        let anchor = ramflux_crypto::identity_root_commitment(&root.signing_key.verifying_key());
        let mut legacy = state
            .ordinary_device_manifest(&anchor, 1_760_000_011, &store)?
            .ok_or_else(|| anyhow::anyhow!("missing legacy manifest"))?;
        assert!(legacy.custody.is_none());
        assert_eq!(manifest_device_count(&legacy), 0);

        let registered = crate::router_runtime::tests::register_test_device_at(
            &state,
            "alice",
            "alice_tablet",
            "target_alice_2",
            2,
            1_760_000_012,
        )?;
        let device = ramflux_crypto::create_device_branch("alice", "alice_tablet", 1, [7_u8; 32]);
        let key = ramflux_crypto::X25519KeyPair::from_seed([9_u8; 32]);
        let bundle =
            ramflux_crypto::create_prekey_bundle(&device, &key, "spk-1", &key, None, None)?;
        legacy.devices.push(ramflux_node_core::DeviceManifestEntry {
            principal_id: "alice".to_owned(),
            principal_commitment: anchor.clone(),
            device_id: "alice_tablet".to_owned(),
            device_epoch: 1,
            branch_public_key: registered.branch_public_key,
            target_delivery_id: "target_alice_2".to_owned(),
            branch_proof: registered.proof,
            prekey_bundle: bundle,
            branch_authorized_event_id: "evt-1".to_owned(),
        });
        assert_eq!(manifest_device_count(&legacy), 1);

        let mut native = legacy.clone();
        native.devices.clear();
        native.custody =
            Some(Box::new(test_custody_manifest(&anchor, &legacy.root_public_key, &["d1", "d2"])));
        assert_eq!(manifest_device_count(&native), 2);

        let mut native_with_legacy = legacy;
        native_with_legacy.custody = Some(Box::new(test_custody_manifest(
            &anchor,
            &native_with_legacy.root_public_key,
            &["d1", "d2"],
        )));
        assert_eq!(manifest_device_count(&native_with_legacy), 2);
        Ok(())
    }

    fn temp_path(test_name: &str) -> anyhow::Result<ramflux_test_support::TestPath> {
        let elapsed = SystemTime::now().duration_since(UNIX_EPOCH)?;
        Ok(ramflux_test_support::TestPath::new().expect("test: allocate fixture directory").child(
            format!("ramflux-router-{test_name}-{}-{}", std::process::id(), elapsed.as_nanos()),
        ))
    }
}
