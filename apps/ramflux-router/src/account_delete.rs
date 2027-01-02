// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Same-node mTLS 7-service account deletion coordinator and periodic durable outbox worker
//! for `ramflux-router`.

use crate::router_runtime::RouterHandle;
use ramflux_node_core::{
    ATTACHMENT_MESH_PATH, ATTACHMENT_READER_REPLY_MAX, ATTACHMENT_READER_REQUEST_MAX,
    AccountDeleteCoordinator, AttachmentCall, AttachmentMeshReply, AttachmentMeshRequest,
    FEDERATION_ACCOUNT_DELETE_PATH, FederationAccountDeleteRequest,
    FederationAccountDeleteResponse, GATEWAY_PURGE_SESSIONS_PATH, GatewayPurgeSessionsRequest,
    GatewayPurgeSessionsResponse, MAX_FEDERATION_ACCOUNT_DELETE_BYTES,
    MAX_FEDERATION_ACCOUNT_DELETE_RESPONSE_BYTES, NOTIFY_ACCOUNT_DELETE_PATH, NodeCoreError,
    NodeServiceConfig, NotifyAccountDeleteRequest, NotifyAccountDeleteResponse,
};
use ramflux_transport::{
    MAX_RAW_MESH_BODY_BYTES, MeshHttpClient, MeshTlsConfig, RawMeshPost,
    mesh_quic_post_json_with_peer_ca_pems,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const MESH_NOTIFY_TIMEOUT_WARNING: &str = "notify account-delete RPC failed";
const RELAY_TIMEOUT: Duration = Duration::from_secs(10);
const FEDERATION_TIMEOUT: Duration = Duration::from_secs(15);
const OUTBOX_TICK_INTERVAL: Duration = Duration::from_secs(5);
const OUTBOX_BATCH_LIMIT: usize = 16;
const _: () = assert!(MAX_FEDERATION_ACCOUNT_DELETE_BYTES <= MAX_RAW_MESH_BODY_BYTES);
const _: () = assert!(MAX_FEDERATION_ACCOUNT_DELETE_RESPONSE_BYTES <= MAX_RAW_MESH_BODY_BYTES);

pub(crate) struct RouterAccountDeleteCoordinator {
    tls: MeshTlsConfig,
    peer_ca_pems: Vec<String>,
    http: MeshHttpClient,
    notify_endpoint: Option<String>,
    gateway_endpoint: Option<String>,
    relay_endpoint: Option<String>,
    federation_endpoint: Option<String>,
}

fn non_empty(value: Option<&String>) -> Option<String> {
    value.map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned)
}

fn mesh_err(error: impl std::fmt::Display) -> NodeCoreError {
    NodeCoreError::ItestHttp(error.to_string())
}

pub(crate) fn configured(config: &NodeServiceConfig) -> Option<Arc<dyn AccountDeleteCoordinator>> {
    let notify_endpoint = non_empty(config.mesh.endpoints.get("notify-authority"))
        .or_else(|| non_empty(config.mesh.endpoints.get("notify")));
    let gateway_endpoint = non_empty(config.mesh.endpoints.get("gateway"))
        .or_else(|| non_empty(config.mesh.endpoints.get("ramflux-gateway")));
    let relay_endpoint = ramflux_node_core::environment::var("RAMFLUX_RELAY_ATTACHMENT_ENDPOINT")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| non_empty(config.mesh.endpoints.get("relay")))
        .or_else(|| non_empty(config.mesh.endpoints.get("ramflux-relay")));
    let federation_endpoint = non_empty(config.mesh.endpoints.get("federation"));

    if notify_endpoint.is_none()
        && gateway_endpoint.is_none()
        && relay_endpoint.is_none()
        && federation_endpoint.is_none()
    {
        return None;
    }

    let peer_ca_pems = if !config.mesh.ca_cert.trim().is_empty()
        && let Ok(pem) = std::fs::read_to_string(&config.mesh.ca_cert)
        && !pem.trim().is_empty()
    {
        vec![pem]
    } else {
        Vec::new()
    };

    let tls = MeshTlsConfig {
        ca_cert: config.mesh.ca_cert.clone().into(),
        service_cert: config.mesh.service_cert.clone().into(),
        service_key: config.mesh.service_key.clone().into(),
    };

    Some(Arc::new(RouterAccountDeleteCoordinator {
        tls,
        peer_ca_pems,
        http: MeshHttpClient::new(),
        notify_endpoint,
        gateway_endpoint,
        relay_endpoint,
        federation_endpoint,
    }))
}

impl AccountDeleteCoordinator for RouterAccountDeleteCoordinator {
    fn notify_purge(
        &self,
        request: &NotifyAccountDeleteRequest,
    ) -> Result<NotifyAccountDeleteResponse, NodeCoreError> {
        let Some(endpoint) = self.notify_endpoint.as_deref() else {
            return Ok(NotifyAccountDeleteResponse { routes: Vec::new() });
        };
        if self.peer_ca_pems.is_empty() {
            return Err(mesh_err("missing mesh CA PEM for notify account-delete RPC"));
        }
        mesh_quic_post_json_with_peer_ca_pems(
            endpoint,
            NOTIFY_ACCOUNT_DELETE_PATH,
            &self.tls,
            "ramflux-notify",
            &self.peer_ca_pems,
            request,
        )
        .map_err(|error| {
            tracing::warn!(%error, MESH_NOTIFY_TIMEOUT_WARNING);
            mesh_err(error)
        })
    }

    fn gateway_purge_sessions(
        &self,
        request: &GatewayPurgeSessionsRequest,
    ) -> Result<GatewayPurgeSessionsResponse, NodeCoreError> {
        let Some(endpoint) = self.gateway_endpoint.as_deref() else {
            return Ok(GatewayPurgeSessionsResponse { closed_sessions: 0, purged_sessions: 0 });
        };
        if self.peer_ca_pems.is_empty() {
            return Err(mesh_err("missing mesh CA PEM for gateway session purge RPC"));
        }
        mesh_quic_post_json_with_peer_ca_pems(
            endpoint,
            GATEWAY_PURGE_SESSIONS_PATH,
            &self.tls,
            "ramflux-gateway",
            &self.peer_ca_pems,
            request,
        )
        .map_err(mesh_err)
    }

    fn relay_retire_owners(&self, account_anchors: &[String]) -> Result<(), NodeCoreError> {
        let Some(endpoint) = self.relay_endpoint.as_deref() else {
            return Ok(());
        };
        let body = serde_json::to_vec(&AttachmentMeshRequest {
            requester: None,
            call: AttachmentCall::RetireOwners { account_anchors: account_anchors.to_vec() },
        })
        .map_err(mesh_err)?;
        if body.len() > ATTACHMENT_READER_REQUEST_MAX {
            return Err(mesh_err("relay retire_owners request exceeds body bound"));
        }
        let response = self
            .http
            .post_raw(&RawMeshPost {
                endpoint,
                path: ATTACHMENT_MESH_PATH,
                tls: &self.tls,
                server_name: "ramflux-relay",
                headers: &[],
                body: &body,
                max_response_bytes: ATTACHMENT_READER_REPLY_MAX,
                deadline: Instant::now() + RELAY_TIMEOUT,
            })
            .map_err(mesh_err)?;
        if response.status != 200 {
            return Err(mesh_err(format!(
                "relay retire_owners refused (HTTP {})",
                response.status
            )));
        }
        let reply: AttachmentMeshReply =
            ramflux_protocol::custody::decode(&response.body, ATTACHMENT_READER_REPLY_MAX)
                .map_err(mesh_err)?;
        if let Some(code) = reply.code {
            return Err(mesh_err(format!("relay retire_owners refused ({code})")));
        }
        Ok(())
    }

    fn federation_sync(
        &self,
        request: &FederationAccountDeleteRequest,
    ) -> Result<FederationAccountDeleteResponse, NodeCoreError> {
        let Some(endpoint) = self.federation_endpoint.as_deref() else {
            return Ok(FederationAccountDeleteResponse {
                username_receipt: None,
                username_done: true,
                push_done: true,
                central_configured: false,
                error: None,
            });
        };
        let body = serde_json::to_vec(request).map_err(mesh_err)?;
        if body.len() > MAX_FEDERATION_ACCOUNT_DELETE_BYTES {
            return Err(mesh_err("federation account-delete request exceeds body bound"));
        }
        let response = self
            .http
            .post_raw(&RawMeshPost {
                endpoint,
                path: FEDERATION_ACCOUNT_DELETE_PATH,
                tls: &self.tls,
                server_name: "ramflux-federation",
                headers: &[],
                body: &body,
                max_response_bytes: MAX_FEDERATION_ACCOUNT_DELETE_RESPONSE_BYTES,
                deadline: Instant::now() + FEDERATION_TIMEOUT,
            })
            .map_err(mesh_err)?;
        if !(200..300).contains(&response.status) {
            return Err(mesh_err(format!(
                "federation account-delete refused (HTTP {})",
                response.status
            )));
        }
        ramflux_protocol::custody::decode(
            &response.body,
            MAX_FEDERATION_ACCOUNT_DELETE_RESPONSE_BYTES,
        )
        .map_err(mesh_err)
    }
}

pub(crate) fn attach(
    config: &NodeServiceConfig,
    mut service: ramflux_node_core::CustodyService,
) -> anyhow::Result<ramflux_node_core::CustodyService> {
    let expected_node_key = service.pairing_node().envelope().body.node_signing_public_key.clone();
    if let Some(signer) = ramflux_node_core::node_service_signing_key_from_config(config)?
        && signer.public_key_base64url() == expected_node_key
    {
        service = service.with_account_delete_signer(signer)?;
    } else if let Ok(secret) = crate::pairing_key::load(&expected_node_key) {
        let signer = ramflux_node_core::NodeServiceSigningKey::from_seed(*secret.guarded_seed());
        service = service.with_account_delete_signer(signer)?;
    }
    if let Some(coordinator) = configured(config) {
        service = service.with_account_delete_coordinator(coordinator);
    }
    Ok(service)
}

pub(crate) fn start(router: Arc<RouterHandle>) {
    if let Err(error) =
        ramflux_node_core::spawn_service_worker("router-account-delete-outbox", move |_| {
            while ramflux_node_core::service_shutdown_sleep(OUTBOX_TICK_INTERVAL) {
                if let Err(error) = router.account_delete_outbox_tick(
                    ramflux_node_core::now_unix_seconds(),
                    OUTBOX_BATCH_LIMIT,
                ) {
                    tracing::warn!(%error, "router account-delete outbox tick deferred");
                }
            }
        })
    {
        tracing::error!(%error, "router account-delete outbox worker unavailable");
    }
}
