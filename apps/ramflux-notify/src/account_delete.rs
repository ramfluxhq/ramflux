// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Internal same-node mTLS endpoint `POST /internal/notify/account-delete` for harvesting
//! sealed central push routes and wiping local notify state.

use ramflux_node_core::{
    MAX_NOTIFY_ACCOUNT_DELETE_BYTES, NOTIFY_ACCOUNT_DELETE_PATH, NodeCoreError,
    NotifyAccountDeleteRequest, NotifyAccountDeleteResponse, NotifyRedbStore,
};

pub(crate) fn is_path(path: &str) -> bool {
    path == NOTIFY_ACCOUNT_DELETE_PATH
}

pub(crate) fn is_authorized_router(local_node_id: &str, identity: &str) -> bool {
    ramflux_node_core::parse_mesh_spiffe_uri(identity)
        .is_ok_and(|peer| peer.service_id == "ramflux-router" && peer.node_id == local_node_id)
}

pub(crate) fn handle(
    local_node_id: Option<&str>,
    store: &NotifyRedbStore,
    identity: &str,
    bytes: &[u8],
) -> Result<serde_json::Value, NodeCoreError> {
    let local_node = local_node_id.ok_or_else(|| {
        NodeCoreError::Unauthorized("account-delete local node identity unconfigured".into())
    })?;
    if !is_authorized_router(local_node, identity) {
        return Err(NodeCoreError::Unauthorized(
            "account-delete notify RPC requires same-node ramflux-router".into(),
        ));
    }
    if bytes.len() > MAX_NOTIFY_ACCOUNT_DELETE_BYTES {
        return Err(NodeCoreError::PayloadTooLarge);
    }
    let request: NotifyAccountDeleteRequest =
        ramflux_protocol::custody::decode(bytes, MAX_NOTIFY_ACCOUNT_DELETE_BYTES)
            .map_err(|err| NodeCoreError::ItestJson(err.to_string()))?;
    let routes = store.purge_account_delete(
        &request.anchors,
        &request.device_delivery_ids,
        ramflux_node_core::now_unix_seconds(),
    )?;
    serde_json::to_value(NotifyAccountDeleteResponse { routes })
        .map_err(|err| NodeCoreError::ItestJson(err.to_string()))
}
