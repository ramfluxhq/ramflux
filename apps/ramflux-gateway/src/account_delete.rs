// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Immediate active-session teardown, resume-token eviction, and internal mTLS session-purge
//! endpoint for account deletion and single-device branch self-revocation.

use crate::GatewayQuicContext;
use ramflux_node_core::{
    GATEWAY_PURGE_SESSIONS_PATH, GatewayPurgeSessionsRequest, GatewayPurgeSessionsResponse,
    MAX_GATEWAY_PURGE_SESSIONS_BYTES, parse_mesh_spiffe_uri,
};
use ramflux_transport::MeshQuicAcceptedRequest;
use std::sync::Arc;

pub(crate) async fn purge_local_and_peers(
    context: &GatewayQuicContext,
    request: GatewayPurgeSessionsRequest,
) -> GatewayPurgeSessionsResponse {
    let mut closed_sessions = 0_usize;
    if !request.anchors.is_empty() {
        closed_sessions = closed_sessions
            .saturating_add(context.hub.close_anchors(&request.anchors, &request.reason).await);
    }
    for target in &request.device_delivery_ids {
        if context.hub.close_target(target, &request.reason).await {
            closed_sessions = closed_sessions.saturating_add(1);
        }
    }
    let purged_memory = match context.state.lock() {
        Ok(mut guard) => guard.purge_targets(&request.anchors, &request.device_delivery_ids),
        Err(poisoned) => {
            poisoned.into_inner().purge_targets(&request.anchors, &request.device_delivery_ids)
        }
    };
    let store = Arc::clone(&context.store);
    let anchors = request.anchors.clone();
    let devices = request.device_delivery_ids.clone();
    let purged_durable =
        tokio::task::spawn_blocking(move || store.purge_targets(&anchors, &devices))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(0);

    if !request.forwarded && !context.peers.is_empty() {
        let mut peer_req = request;
        peer_req.forwarded = true;
        context.peers.broadcast_purge_sessions(&peer_req).await;
    }

    GatewayPurgeSessionsResponse {
        closed_sessions,
        purged_sessions: purged_memory.max(purged_durable),
    }
}

pub(crate) fn is_path(path: &str) -> bool {
    path == GATEWAY_PURGE_SESSIONS_PATH
}

pub(crate) async fn handle_mesh(
    accepted: MeshQuicAcceptedRequest,
    peer_spiffe_uri: Option<String>,
    context: &GatewayQuicContext,
) -> anyhow::Result<()> {
    let authorized = peer_spiffe_uri
        .as_deref()
        .and_then(|uri| parse_mesh_spiffe_uri(uri).ok())
        .is_some_and(|peer| {
            peer.node_id == context.node_id
                && matches!(peer.service_id.as_str(), "ramflux-router" | "ramflux-gateway")
        });
    if !authorized {
        accepted
            .write_text_response(403, "account-delete purge requires same-node router or gateway")
            .await?;
        return Ok(());
    }
    let request: GatewayPurgeSessionsRequest = if let Some(raw) = accepted.raw_body.as_ref() {
        if raw.len() > MAX_GATEWAY_PURGE_SESSIONS_BYTES {
            accepted.write_text_response(413, "purge body too large").await?;
            return Ok(());
        }
        match ramflux_protocol::custody::decode(raw, MAX_GATEWAY_PURGE_SESSIONS_BYTES) {
            Ok(req) => req,
            Err(err) => {
                accepted.write_text_response(400, &err.to_string()).await?;
                return Ok(());
            }
        }
    } else {
        let Ok(raw) = ramflux_protocol::canonical_json_bytes(&accepted.request.body) else {
            accepted.write_text_response(400, "invalid purge body").await?;
            return Ok(());
        };
        if raw.len() > MAX_GATEWAY_PURGE_SESSIONS_BYTES {
            accepted.write_text_response(413, "purge body too large").await?;
            return Ok(());
        }
        match ramflux_protocol::custody::decode(&raw, MAX_GATEWAY_PURGE_SESSIONS_BYTES) {
            Ok(req) => req,
            Err(err) => {
                accepted.write_text_response(400, &err.to_string()).await?;
                return Ok(());
            }
        }
    };
    let response = purge_local_and_peers(context, request).await;
    accepted.write_json_response(200, &response).await?;
    Ok(())
}
