// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Signed rotation of a built-in client-discovery operator key.
//!
//! The operator key is the pinned node public key. The running node serves a
//! statement it was given; it does not sign with its current seed.

use serde::{Deserialize, Serialize};

use crate::ProtocolError;

/// I-JSON schema for [`BuiltinNodeKeyRotation`].
pub const BUILTIN_NODE_KEY_ROTATION_SCHEMA: &str = "ramflux.builtin_node_key_rotation.v1";

/// Signature domain. Distinct from client discovery so the two documents cannot swap.
pub const BUILTIN_NODE_KEY_ROTATION_DOMAIN: &str = "ramflux.builtin_node_key_rotation.v1";

/// Well-known path served next to the client discovery record.
pub const BUILTIN_NODE_KEY_ROTATION_PATH: &str = "/.well-known/ramflux/client-key-rotation";

/// Environment variable holding the raw statement file. Unset means the node presents none.
pub const BUILTIN_NODE_KEY_ROTATION_FILE_ENV: &str = "RAMFLUX_BUILTIN_NODE_KEY_ROTATION_FILE";

/// Maximum accepted statement size, including the signature.
pub const BUILTIN_NODE_KEY_ROTATION_MAX_BYTES: usize = 16 * 1024;

/// Old operator key authorizing `new_node_public_key` for one node id and one time window.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltinNodeKeyRotation {
    /// [`BUILTIN_NODE_KEY_ROTATION_SCHEMA`].
    pub schema: String,
    /// Discovery `node_id` this rotation applies to.
    pub node_id: String,
    /// Pinned operator key that signs the statement. 32-byte base64url.
    pub old_node_public_key: String,
    /// Key the node now presents. 32-byte base64url.
    pub new_node_public_key: String,
    /// First unix second on which the statement may be accepted, before clock skew.
    pub not_before: u64,
    /// Last unix second on which the statement may be accepted, before clock skew.
    pub not_after: u64,
    /// Ed25519 signature over [`builtin_key_rotation_signing_bytes`], base64url.
    pub signature: String,
}

/// Canonical bytes covered by [`BuiltinNodeKeyRotation::signature`].
///
/// # Errors
/// Returns an error when canonical encoding fails.
#[must_use = "the signature is verified against these bytes"]
pub fn builtin_key_rotation_signing_bytes(
    statement: &BuiltinNodeKeyRotation,
) -> Result<Vec<u8>, ProtocolError> {
    let body = crate::signed_value(statement)?;
    crate::canonical_json_bytes(&serde_json::json!({
        "domain": BUILTIN_NODE_KEY_ROTATION_DOMAIN,
        "statement": body
    }))
}

/// Check schema, node id, both keys, the validity window, and the operator signature.
///
/// `pinned_key` is the stored built-in pin. `presented_key` is the discovery record's
/// current `node_public_key`. The window uses [`crate::DISCOVERY_CLOCK_SKEW_SECONDS`].
///
/// # Errors
/// Returns a typed error when the statement does not authorize `presented_key` for
/// `node_id` under `pinned_key` at `now`. A bad signature is
/// [`ProtocolError::SignatureVerificationFailed`].
pub fn verify_builtin_node_key_rotation(
    statement: &BuiltinNodeKeyRotation,
    node_id: &str,
    pinned_key: &str,
    presented_key: &str,
    now: u64,
) -> Result<(), ProtocolError> {
    if statement.schema != BUILTIN_NODE_KEY_ROTATION_SCHEMA {
        return Err(ProtocolError::InvalidDomain {
            expected: BUILTIN_NODE_KEY_ROTATION_SCHEMA,
            actual: statement.schema.clone(),
        });
    }
    if statement.node_id != node_id {
        return Err(ProtocolError::InvalidIdentityRecord(
            "built-in key rotation node id does not match",
        ));
    }
    if statement.old_node_public_key != pinned_key || !ed25519_public_key(pinned_key) {
        return Err(ProtocolError::InvalidIdentityRecord(
            "built-in key rotation old key does not match the stored pin",
        ));
    }
    if statement.new_node_public_key != presented_key || !ed25519_public_key(presented_key) {
        return Err(ProtocolError::InvalidIdentityRecord(
            "built-in key rotation does not authorize the presented key",
        ));
    }
    if statement.not_before > statement.not_after {
        return Err(ProtocolError::InvalidIdentityRecord(
            "built-in key rotation validity window is empty",
        ));
    }
    let skew = crate::DISCOVERY_CLOCK_SKEW_SECONDS;
    if statement.not_before > now.saturating_add(skew) {
        return Err(ProtocolError::SignedRequestFromFuture);
    }
    if statement.not_after.saturating_add(skew) < now {
        return Err(ProtocolError::SignedRequestExpired);
    }
    crate::verify_canonical_signature(
        &builtin_key_rotation_signing_bytes(statement)?,
        &statement.signature,
        pinned_key,
    )
}

fn ed25519_public_key(value: &str) -> bool {
    crate::decode_base64url(value).is_ok_and(|bytes| bytes.len() == 32)
}
