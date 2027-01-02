// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Closed wire objects for mobile-only self-service account deletion, home-node tombstoning,
//! central username directory deletion receipts, and sealed push-route purging.

use super::{
    DeviceRef, HYBRID_SIGNATURE_BYTES, MAX_RECORD_BYTES, MAX_REVOKED_LIST_BYTES, Publication,
    decode, invalid,
};
use crate::{
    MAX_SAFE_JSON_INTEGER, ProtocolError, canonical_json_bytes, decode_base64url, encode_base64url,
};
use serde::{Deserialize, Serialize};

/// Schema and signing domain of [`AccountDeleteAuthorizationV1`].
pub const ACCOUNT_DELETE_AUTHORIZATION_SCHEMA: &str = "ramflux.account_delete.authorization.v1";
/// Schema of [`CentralAccountDeleteReceiptV1`].
pub const CENTRAL_ACCOUNT_DELETE_RECEIPT_SCHEMA: &str = "ramflux.central.account_delete_receipt.v1";
/// Schema and signing domain of [`NodeAccountDeleteReceiptV1`].
pub const NODE_ACCOUNT_DELETE_RECEIPT_SCHEMA: &str = "ramflux.node.account_delete_receipt.v1";
/// Wire version of all v1 account deletion objects.
pub const ACCOUNT_DELETE_VERSION: u32 = 1;
/// Maximum authorization validity window in seconds (15 minutes).
pub const ACCOUNT_DELETE_MAX_TTL_SECONDS: u64 = 900;
/// Maximum backward clock skew tolerated when verifying an authorization (2 minutes).
pub const ACCOUNT_DELETE_CLOCK_SKEW_SECONDS: u64 = 120;
/// Upper bound on encoded [`AccountDeleteAuthorizationV1`] bytes.
pub const MAX_ACCOUNT_DELETE_AUTHORIZATION_BYTES: usize =
    MAX_RECORD_BYTES + MAX_REVOKED_LIST_BYTES + 32 * 1024;
/// Upper bound on encoded [`NodeAccountDeleteReceiptV1`] and [`CentralAccountDeleteReceiptV1`].
pub const MAX_ACCOUNT_DELETE_RECEIPT_BYTES: usize = 64 * 1024;

/// Account-level signing authority that endorsed [`AccountDeleteAuthorizationBodyV1`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountDeleteAuthorityKind {
    SelfSigning,
    Master,
}

/// Canonical body signed by both the account authority (`SelfSigningKey` or `MasterKey`)
/// and the primary mobile device's `DeviceBranch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeleteAuthorizationBodyV1 {
    pub operation_id: String,
    pub account_anchor: String,
    pub anchor_version: u32,
    pub home_node_id: String,
    pub home_node_public_key: String,
    pub issuer_device_ref: DeviceRef,
    pub device_set_epoch: u64,
    pub custody_record_hash: String,
    pub authority_kind: AccountDeleteAuthorityKind,
    pub release_username: bool,
    pub retire_owned_agents: bool,
    pub issued_at: u64,
    pub expires_at: u64,
}

/// Complete dual-hybrid-signed mobile account deletion authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeleteAuthorizationV1 {
    pub schema: String,
    pub version: u32,
    pub body: AccountDeleteAuthorizationBodyV1,
    pub custody_publication: Publication,
    pub authority_signature: String,
    pub primary_branch_signature: String,
}

/// Canonical body signed by the central username directory witness over
/// [`crate::domain::CENTRAL_ACCOUNT_DELETE_RECEIPT`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CentralAccountDeleteReceiptBodyV1 {
    pub centre_id: String,
    pub operation_id: String,
    pub account_anchor: String,
    pub directory_epoch: u64,
    pub username_vacated: bool,
    pub cooldown_until: Option<u64>,
    pub deleted_at: u64,
    pub witness_seq: u64,
}

/// Central username directory account deletion receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CentralAccountDeleteReceiptV1 {
    pub schema: String,
    pub version: u32,
    pub body: CentralAccountDeleteReceiptBodyV1,
    pub key_id: String,
    pub signature: String,
}

/// Convergence state of home-node -> central coordination at the moment the home node
/// signs [`NodeAccountDeleteReceiptV1`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CentralSyncState {
    Completed,
    QueuedDurable,
    NotConfigured,
}

/// Canonical body signed by the home node's Ed25519 key over
/// [`crate::domain::NODE_ACCOUNT_DELETE_RECEIPT`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeAccountDeleteReceiptBodyV1 {
    pub operation_id: String,
    pub account_anchor: String,
    pub home_node_id: String,
    pub home_node_public_key: String,
    pub node_deleted: bool,
    pub tombstone_committed_at: u64,
    pub revoked_device_count: u32,
    pub retired_agent_anchors: Vec<String>,
    pub purged_push_route_count: u32,
    pub central_sync_state: CentralSyncState,
    pub central_username_receipt: Option<CentralAccountDeleteReceiptV1>,
}

/// Home-node signed account deletion receipt returned to the deleting mobile client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeAccountDeleteReceiptV1 {
    pub schema: String,
    pub version: u32,
    pub body: NodeAccountDeleteReceiptBodyV1,
    pub signature: String,
}

/// Sealed push route item harvested from `notify_route_v1` before local wipe and sent to
/// `ramflux-central` over `rfc-push-1` `kind: "purge_routes"` (zero `account_anchor` on wire).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeRouteItem {
    pub rt: String,
    pub st: String,
}

fn id_text(value: &str, max_len: usize, reason: &'static str) -> Result<(), ProtocolError> {
    if value.is_empty()
        || value.len() > max_len
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(invalid(reason));
    }
    Ok(())
}

fn binary_exact(
    value: &str,
    expected_bytes: usize,
    reason: &'static str,
) -> Result<(), ProtocolError> {
    if value.len() != (expected_bytes * 8).div_ceil(6) {
        return Err(invalid(reason));
    }
    let decoded = decode_base64url(value).map_err(|_| invalid(reason))?;
    if decoded.len() != expected_bytes || encode_base64url(&decoded) != value {
        return Err(invalid(reason));
    }
    Ok(())
}

fn safe_int(value: u64, reason: &'static str) -> Result<(), ProtocolError> {
    if value > MAX_SAFE_JSON_INTEGER {
        return Err(invalid(reason));
    }
    Ok(())
}

/// Validate closed field grammar of [`AccountDeleteAuthorizationV1`] prior to cryptographic checks.
///
/// # Errors
/// Rejects schema/version mismatches, malformed identifiers, non-canonical base64url fields,
/// unsafe JSON integers, or an out-of-range validity window.
pub fn validate_account_delete_authorization(
    auth: &AccountDeleteAuthorizationV1,
) -> Result<(), ProtocolError> {
    if auth.schema != ACCOUNT_DELETE_AUTHORIZATION_SCHEMA || auth.version != ACCOUNT_DELETE_VERSION
    {
        return Err(invalid("account delete authorization schema or version"));
    }
    let body = &auth.body;
    id_text(&body.operation_id, 128, "account delete operation_id")?;
    binary_exact(&body.account_anchor, 32, "account delete account_anchor")?;
    if body.anchor_version != 2 {
        return Err(invalid("account delete anchor_version must be 2"));
    }
    id_text(&body.home_node_id, 253, "account delete home_node_id")?;
    binary_exact(&body.home_node_public_key, 32, "account delete home_node_public_key")?;
    binary_exact(
        &body.issuer_device_ref.account_anchor,
        32,
        "account delete issuer_device_ref.account_anchor",
    )?;
    id_text(&body.issuer_device_ref.device_id, 256, "account delete issuer_device_ref.device_id")?;
    safe_int(body.issuer_device_ref.device_epoch, "account delete issuer_device_ref.device_epoch")?;
    if body.issuer_device_ref.device_epoch == 0 {
        return Err(invalid("account delete issuer_device_ref.device_epoch"));
    }
    super::decode_epoch(body.device_set_epoch)?;
    binary_exact(&body.custody_record_hash, 32, "account delete custody_record_hash")?;
    safe_int(body.issued_at, "account delete issued_at")?;
    safe_int(body.expires_at, "account delete expires_at")?;
    let ttl = body
        .expires_at
        .checked_sub(body.issued_at)
        .ok_or_else(|| invalid("account delete validity window"))?;
    if ttl == 0 || ttl > ACCOUNT_DELETE_MAX_TTL_SECONDS {
        return Err(invalid("account delete validity window"));
    }
    binary_exact(&auth.authority_signature, HYBRID_SIGNATURE_BYTES, "authority_signature")?;
    binary_exact(
        &auth.primary_branch_signature,
        HYBRID_SIGNATURE_BYTES,
        "primary_branch_signature",
    )?;
    Ok(())
}

/// Validate closed field grammar of [`CentralAccountDeleteReceiptV1`].
///
/// # Errors
/// Rejects schema/version mismatches, malformed identifiers, non-canonical base64url fields,
/// or unsafe JSON integers.
pub fn validate_central_account_delete_receipt(
    receipt: &CentralAccountDeleteReceiptV1,
) -> Result<(), ProtocolError> {
    if receipt.schema != CENTRAL_ACCOUNT_DELETE_RECEIPT_SCHEMA
        || receipt.version != ACCOUNT_DELETE_VERSION
    {
        return Err(invalid("central account delete receipt schema or version"));
    }
    let body = &receipt.body;
    id_text(&body.centre_id, 253, "central account delete centre_id")?;
    id_text(&body.operation_id, 128, "central account delete operation_id")?;
    binary_exact(&body.account_anchor, 32, "central account delete account_anchor")?;
    safe_int(body.directory_epoch, "central account delete directory_epoch")?;
    if body.directory_epoch == 0 {
        return Err(invalid("central account delete directory_epoch"));
    }
    if let Some(until) = body.cooldown_until {
        safe_int(until, "central account delete cooldown_until")?;
    }
    safe_int(body.deleted_at, "central account delete deleted_at")?;
    safe_int(body.witness_seq, "central account delete witness_seq")?;
    id_text(&receipt.key_id, 256, "central account delete key_id")?;
    binary_exact(&receipt.signature, 64, "central account delete signature")?;
    Ok(())
}

/// Validate closed field grammar of [`NodeAccountDeleteReceiptV1`].
///
/// # Errors
/// Rejects schema/version mismatches, malformed identifiers, non-canonical base64url fields,
/// or unsafe JSON integers.
pub fn validate_node_account_delete_receipt(
    receipt: &NodeAccountDeleteReceiptV1,
) -> Result<(), ProtocolError> {
    if receipt.schema != NODE_ACCOUNT_DELETE_RECEIPT_SCHEMA
        || receipt.version != ACCOUNT_DELETE_VERSION
    {
        return Err(invalid("node account delete receipt schema or version"));
    }
    let body = &receipt.body;
    id_text(&body.operation_id, 128, "node account delete operation_id")?;
    binary_exact(&body.account_anchor, 32, "node account delete account_anchor")?;
    id_text(&body.home_node_id, 253, "node account delete home_node_id")?;
    binary_exact(&body.home_node_public_key, 32, "node account delete home_node_public_key")?;
    if !body.node_deleted {
        return Err(invalid("node account delete receipt must report node_deleted=true"));
    }
    safe_int(body.tombstone_committed_at, "node account delete tombstone_committed_at")?;
    if body.retired_agent_anchors.len() > 1024 {
        return Err(invalid("node account delete retired_agent_anchors bound"));
    }
    for agent in &body.retired_agent_anchors {
        binary_exact(agent, 32, "node account delete retired_agent_anchor")?;
    }
    if let Some(central) = &body.central_username_receipt {
        validate_central_account_delete_receipt(central)?;
    }
    binary_exact(&receipt.signature, 64, "node account delete signature")?;
    Ok(())
}

/// Encode a validated [`AccountDeleteAuthorizationV1`] into canonical JCS bytes.
///
/// # Errors
/// Rejects invalid fields or oversized canonical output.
pub fn encode_account_delete_authorization(
    auth: &AccountDeleteAuthorizationV1,
) -> Result<Vec<u8>, ProtocolError> {
    validate_account_delete_authorization(auth)?;
    let bytes = canonical_json_bytes(auth)?;
    if bytes.len() > MAX_ACCOUNT_DELETE_AUTHORIZATION_BYTES {
        return Err(invalid("account delete authorization byte budget exceeded"));
    }
    Ok(bytes)
}

/// Decode a canonical [`AccountDeleteAuthorizationV1`] from bounded I-JSON bytes.
///
/// # Errors
/// Rejects oversized, non-canonical, duplicate-key, unknown-field, or invalid inputs.
pub fn decode_account_delete_authorization(
    bytes: &[u8],
) -> Result<AccountDeleteAuthorizationV1, ProtocolError> {
    let decoded: AccountDeleteAuthorizationV1 =
        decode(bytes, MAX_ACCOUNT_DELETE_AUTHORIZATION_BYTES)?;
    validate_account_delete_authorization(&decoded)?;
    if canonical_json_bytes(&decoded)? != bytes {
        return Err(invalid("account delete authorization must be canonical"));
    }
    Ok(decoded)
}

/// Encode a validated [`NodeAccountDeleteReceiptV1`] into canonical JCS bytes.
///
/// # Errors
/// Rejects invalid fields or oversized canonical output.
pub fn encode_node_account_delete_receipt(
    receipt: &NodeAccountDeleteReceiptV1,
) -> Result<Vec<u8>, ProtocolError> {
    validate_node_account_delete_receipt(receipt)?;
    let bytes = canonical_json_bytes(receipt)?;
    if bytes.len() > MAX_ACCOUNT_DELETE_RECEIPT_BYTES {
        return Err(invalid("node account delete receipt byte budget exceeded"));
    }
    Ok(bytes)
}

/// Decode a canonical [`NodeAccountDeleteReceiptV1`] from bounded I-JSON bytes.
///
/// # Errors
/// Rejects oversized, non-canonical, duplicate-key, unknown-field, or invalid inputs.
pub fn decode_node_account_delete_receipt(
    bytes: &[u8],
) -> Result<NodeAccountDeleteReceiptV1, ProtocolError> {
    let decoded: NodeAccountDeleteReceiptV1 = decode(bytes, MAX_ACCOUNT_DELETE_RECEIPT_BYTES)?;
    validate_node_account_delete_receipt(&decoded)?;
    if canonical_json_bytes(&decoded)? != bytes {
        return Err(invalid("node account delete receipt must be canonical"));
    }
    Ok(decoded)
}
