// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Same-node mTLS handoff to the federation's ordinary outbound envelope flow.
use ramflux_node_core::{FederatedEnvelopeForwardResponse, HomeSubmitForward, NodeCoreError};
use ramflux_transport::{MeshHttpClient, MeshTlsConfig, RawMeshPost};
use std::time::{Duration, Instant};
mod attachment_reader;

const FORWARD_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REPLY_BYTES: usize = 1024 * 1024;
/// A `since` answer: up to `SINCE_MAX_BYTES` of commits in base64url plus framing. The raw mesh
/// exchange refuses a larger reply bound than the custody frame limit, so that is the bound.
const DM_ORDER_MAX_REPLY_BYTES: usize = ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES;

pub(crate) struct Client {
    endpoint: String,
    tls: MeshTlsConfig,
    http: MeshHttpClient,
    relay_attachment_endpoint: Option<String>,
}

pub(crate) fn configure(
    config: &ramflux_node_core::NodeServiceConfig,
    router: &crate::router_runtime::RouterHandle,
) -> anyhow::Result<()> {
    let Some(endpoint) = config.mesh.endpoints.get("federation").filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if endpoint.contains("://") && !endpoint.starts_with("https://") {
        anyhow::bail!("federation mesh endpoint requires TLS");
    }
    router.install_cross_node_forward(Client {
        endpoint: endpoint.clone(),
        tls: MeshTlsConfig {
            ca_cert: config.mesh.ca_cert.clone().into(),
            service_cert: config.mesh.service_cert.clone().into(),
            service_key: config.mesh.service_key.clone().into(),
        },
        http: MeshHttpClient::new(),
        relay_attachment_endpoint: ramflux_node_core::environment::var(
            "RAMFLUX_RELAY_ATTACHMENT_ENDPOINT",
        )
        .ok()
        .filter(|endpoint| !endpoint.is_empty()),
    })
}

impl Client {
    pub(crate) fn forward(
        &self,
        request: &HomeSubmitForward,
    ) -> Result<FederatedEnvelopeForwardResponse, NodeCoreError> {
        let deadline = Instant::now() + FORWARD_TIMEOUT;
        let body = serde_json::to_vec(request).map_err(forward_error)?;
        if body.len() > ramflux_node_core::HOME_SUBMIT_FORWARD_MAX_BYTES {
            return Err(forward_error("federation forward exceeds body budget"));
        }
        let response = self
            .http
            .post_raw(&RawMeshPost {
                endpoint: &self.endpoint,
                path: ramflux_node_core::HOME_SUBMIT_FORWARD_PATH,
                tls: &self.tls,
                server_name: "ramflux-federation",
                headers: &[],
                body: &body,
                max_response_bytes: MAX_REPLY_BYTES,
                deadline,
            })
            .map_err(forward_error)?;
        if !(200..300).contains(&response.status) {
            return Err(NodeCoreError::ItestHttp(format!(
                "federation mesh refused (HTTP {})",
                response.status
            )));
        }
        ramflux_protocol::parse_i_json(&response.body).map_err(forward_error)
    }
}

impl Client {
    /// Hand a `dm_order` call for a remote orderer to the same-node federation service.
    pub(crate) fn forward_dm_order(
        &self,
        request: &ramflux_node_core::DmOrderForward,
    ) -> Result<ramflux_node_core::FederatedDmOrderResponse, NodeCoreError> {
        let deadline = Instant::now() + FORWARD_TIMEOUT;
        let body = serde_json::to_vec(request).map_err(forward_error)?;
        if body.len() > ramflux_node_core::DM_ORDER_BODY_MAX_BYTES {
            return Err(forward_error("dm_order forward exceeds body budget"));
        }
        let response = self
            .http
            .post_raw(&RawMeshPost {
                endpoint: &self.endpoint,
                path: ramflux_node_core::DM_ORDER_FORWARD_PATH,
                tls: &self.tls,
                server_name: "ramflux-federation",
                headers: &[],
                body: &body,
                max_response_bytes: DM_ORDER_MAX_REPLY_BYTES,
                deadline,
            })
            .map_err(forward_error)?;
        if !(200..300).contains(&response.status) {
            return Err(NodeCoreError::ItestHttp(format!(
                "federation mesh refused (HTTP {})",
                response.status
            )));
        }
        ramflux_protocol::parse_i_json(&response.body).map_err(forward_error)
    }
}

fn forward_error(error: impl std::fmt::Display) -> NodeCoreError {
    NodeCoreError::ItestHttp(error.to_string())
}
