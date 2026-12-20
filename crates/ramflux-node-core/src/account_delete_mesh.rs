// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Internal same-node mTLS contract between `ramflux-router` and `ramflux-federation` for driving
//! central username directory deletion (`/v1/accounts/delete`) and central push route purging
//! (`rfc-push-1` `purge_routes`).

use ramflux_protocol::{
    account_reach::ReachRecord,
    custody::{AccountDeleteAuthorizationV1, CentralAccountDeleteReceiptV1, PurgeRouteItem},
    home_migration::ResolveResult,
};
use serde::{Deserialize, Serialize};

pub const FEDERATION_ACCOUNT_DELETE_PATH: &str = "/internal/federation/account-delete";
pub const MAX_FEDERATION_ACCOUNT_DELETE_BYTES: usize =
    crate::username_directory::MAX_REPORT_BYTES + 256 * 1024;
pub const MAX_FEDERATION_ACCOUNT_DELETE_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationAccountDeleteRequest {
    pub batch_id_prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<AccountDeleteAuthorizationV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_tombstone_committed_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<ResolveResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<ReachRecord>,
    #[serde(default)]
    pub routes: Vec<PurgeRouteItem>,
    pub need_username: bool,
    pub need_push: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationAccountDeleteResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_receipt: Option<CentralAccountDeleteReceiptV1>,
    pub username_done: bool,
    pub push_done: bool,
    pub central_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Derive a deterministic, retry-idempotent, zero-PII `rfc-push-1` `purge_routes` `batch_id`
/// (`del_push_<22-char base64url>`, 31 ASCII characters) keyed by the Home Node's signing seed so
/// valid 1..=128-byte client `operation_id`s never exceed push wire bounds or correlate across
/// Central subsystems.
#[must_use]
pub fn derive_purge_routes_batch_id(
    node_seed: &[u8; 32],
    batch_id_prefix: &str,
    chunk_index: usize,
) -> String {
    let mut hasher = blake3::Hasher::new_keyed(node_seed);
    hasher.update(b"ramflux.push.purge_routes.batch_id.v1\0");
    hasher.update(batch_id_prefix.as_bytes());
    hasher.update(&[0]);
    hasher.update(&(chunk_index as u64).to_be_bytes());
    let digest = hasher.finalize();
    format!("del_push_{}", ramflux_protocol::encode_base64url(&digest.as_bytes()[..16]))
}
