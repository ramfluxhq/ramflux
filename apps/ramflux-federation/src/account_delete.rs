// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Internal same-node mTLS handler `POST /internal/federation/account-delete` driving central
//! username directory account deletion (`/v1/accounts/delete`) and central push route purging
//! (`rfc-push-1` `purge_routes`).

use ramflux_node_core::{
    FederationAccountDeleteRequest, FederationAccountDeleteResponse,
    MAX_FEDERATION_ACCOUNT_DELETE_BYTES, NodeCoreError,
};

#[cfg(unix)]
fn is_username_configured() -> bool {
    crate::username_directory::is_home_configured()
}

#[cfg(not(unix))]
const fn is_username_configured() -> bool {
    false
}

#[cfg(unix)]
fn execute_username_delete(
    request: &mut FederationAccountDeleteRequest,
    username_configured: bool,
    errors: &mut Vec<String>,
) -> (bool, Option<ramflux_protocol::custody::CentralAccountDeleteReceiptV1>) {
    if let Some(auth) = &request.authorization {
        crate::username_directory::abort_home_local_root(&auth.body.account_anchor);
    }
    if !request.need_username || !username_configured {
        return (true, None);
    }
    if let (Some(auth), Some(committed_at), Some(history)) = (
        request.authorization.take(),
        request.node_tombstone_committed_at,
        request.history.take(),
    ) {
        let root = auth.body.account_anchor.clone();
        match crate::username_directory::home_delete_account_with_snapshot(
            &root,
            auth,
            committed_at,
            history,
            request.reach.take(),
        ) {
            Ok(receipt) => (true, receipt),
            Err(err) => {
                errors.push(format!("username_delete: {err}"));
                (false, None)
            }
        }
    } else {
        errors.push("username_delete: missing authorization or home history snapshot".into());
        (false, None)
    }
}

#[cfg(not(unix))]
fn execute_username_delete(
    request: &mut FederationAccountDeleteRequest,
    _username_configured: bool,
    errors: &mut Vec<String>,
) -> (bool, Option<ramflux_protocol::custody::CentralAccountDeleteReceiptV1>) {
    if request.need_username {
        errors.push("username_delete: unsupported on non-unix platform".into());
        (false, None)
    } else {
        (true, None)
    }
}

pub(crate) fn execute(
    mut request: FederationAccountDeleteRequest,
) -> FederationAccountDeleteResponse {
    let username_configured = is_username_configured();
    let push_configured = crate::node_push::is_configured();
    let central_configured = username_configured || push_configured;

    let mut errors = Vec::new();
    let (username_done, username_receipt) =
        execute_username_delete(&mut request, username_configured, &mut errors);

    let push_done = if !request.need_push || !push_configured || request.routes.is_empty() {
        true
    } else {
        match crate::node_push::purge_routes_blocking(&request.batch_id_prefix, &request.routes) {
            Ok(_) => true,
            Err(err) => {
                errors.push(format!("purge_routes: {err}"));
                false
            }
        }
    };

    FederationAccountDeleteResponse {
        username_receipt,
        username_done,
        push_done,
        central_configured,
        error: (!errors.is_empty()).then(|| errors.join("; ")),
    }
}

pub(crate) fn decode_and_execute(
    bytes: &[u8],
) -> Result<FederationAccountDeleteResponse, NodeCoreError> {
    if bytes.len() > MAX_FEDERATION_ACCOUNT_DELETE_BYTES {
        return Err(NodeCoreError::PayloadTooLarge);
    }
    let request: FederationAccountDeleteRequest =
        ramflux_protocol::custody::decode(bytes, MAX_FEDERATION_ACCOUNT_DELETE_BYTES)
            .map_err(|err| NodeCoreError::ItestJson(err.to_string()))?;
    Ok(execute(request))
}
