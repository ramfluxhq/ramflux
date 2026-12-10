// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Typed key of the one MLS message-ratchet row that fingerprint guards may mask. A sealed or
//! opened message legitimately advances the ratchet of the conversation's group; nothing else may
//! change, so the guard masks that single `value` cell and hashes every other cell and row.
use crate::mls::SqlMlsKv;
use crate::mls::order::{ConvStore, Scope};
use crate::{RamfluxClient, SdkError};
use ramflux_mls::MlsKv as _;
use std::collections::BTreeMap;

/// Label of the masked row; the same label the openmls storage writes.
const MESSAGE_SECRETS: &str = "MessageSecrets";

/// The `mls_kv` key of `local`'s DM group with `remote`'s account. Refuses a missing
/// conversation group and a missing `MessageSecrets` row, so a mask never stands for nothing.
pub(crate) fn dm_ratchet_key(
    local: &RamfluxClient,
    remote: &RamfluxClient,
) -> Result<Vec<u8>, SdkError> {
    let scope = Scope::dm(&local.own_account_anchor()?, &remote.own_account_anchor()?)?;
    let kv = SqlMlsKv::new(local.account_db()?.mls_kv());
    let state = ConvStore::new(&kv).get(&scope.conversation_id)?.ok_or_else(|| {
        SdkError::InboundRejected("test: the conversation has no established MLS group".into())
    })?;
    let key = ramflux_mls::message_secrets_row_key(&state.group_id)
        .map_err(|error| SdkError::InboundRejected(format!("test: ratchet key: {error}")))?;
    if kv
        .get(MESSAGE_SECRETS, &key)
        .map_err(|error| SdkError::InboundRejected(format!("test: ratchet row: {error}")))?
        .is_none()
    {
        return Err(SdkError::InboundRejected("test: the group has no MessageSecrets row".into()));
    }
    Ok(key)
}

/// Fingerprints of every table with only the canonical ratchet value masked.
pub(crate) fn fingerprints(
    client: &RamfluxClient,
    ratchet_key: &[u8],
) -> Result<BTreeMap<String, Vec<[u8; 32]>>, SdkError> {
    Ok(client.account_db()?.test_table_fingerprints_masking_ratchet(&[], ratchet_key)?)
}
