// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Persist a removal's new join key until its following encrypted state is accepted.

use ramflux_crypto::large_group::{EnvKind, TAG_SLOTS, TokenBucket};
use serde_json::{Value, json};

use super::{
    Parts, commit, host,
    store::{GroupRow, RetiredJoinSk, Store},
    tokens,
};
use crate::SdkError;

const NEXT: &str = "rf/lg/next-join-key";

/// Retire the old private key at the removal's log time, independent of next-state delivery.
pub(super) fn note_public(
    store: &Store,
    group: &mut GroupRow,
    public: &[u8],
    at_ms: u64,
) -> Result<(), SdkError> {
    if group.join_pk == public {
        return Ok(());
    }
    let old = super::join_key::public_of(&group.join_sk)?;
    let mut retired = store.retired(&group.group_id)?;
    if group.join_sk != [0; 32] && old != public && !retired.iter().any(|row| row.join_pk == old) {
        retired.push(RetiredJoinSk { join_pk: old, join_sk: group.join_sk, retired_at_ms: at_ms });
        store.put_retired(&group.group_id, &retired)?;
    }
    group.join_pk = public.to_vec();
    Ok(())
}

pub(super) fn prune(store: &Store, group: &mut GroupRow, now_ms: u64) -> Result<(), SdkError> {
    let mut retired = store.retired(&group.group_id)?;
    retired.retain(|row| now_ms.saturating_sub(row.retired_at_ms) < 24 * 60 * 60 * 1000);
    let old = super::join_key::public_of(&group.join_sk)?;
    if old != group.join_pk && !retired.iter().any(|row| row.join_pk == old) {
        group.join_sk = [0; 32];
    }
    store.put_retired(&group.group_id, &retired)?;
    store.put_group_progress(group)
}

pub(super) fn prepare(
    parts: &Parts<'_>,
    group: &GroupRow,
    now_ms: u64,
) -> Result<Vec<u8>, SdkError> {
    let (public, secret) = super::join::fresh_join_key()?;
    let next = RetiredJoinSk { join_pk: public.clone(), join_sk: secret, retired_at_ms: now_ms };
    parts.store.write(NEXT, &group.group_id, &next)?;
    Ok(public)
}

pub(super) async fn publish(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now_ms: u64,
) -> Result<(), SdkError> {
    let Some(next): Option<RetiredJoinSk> = parts.store.read(NEXT, &group.group_id)? else {
        return Ok(());
    };
    if parts.store.outbox(&group.group_id)?.is_some() {
        return Ok(());
    }
    if group.join_pk != next.join_pk {
        parts.store.remove(NEXT, &group.group_id)?;
        return Ok(());
    }
    let payload = json!({ "kind": "join_key", "join_pk": host::b64(&next.join_pk), "join_sk": host::b64(&next.join_sk) }).to_string().into_bytes();
    let mut wallet = tokens::take(
        parts.store,
        group,
        &parts.root,
        TokenBucket::Commit,
        1,
        now_ms,
        &group.owner_seed,
    )
    .await?;
    let token = wallet.pop().ok_or_else(|| host::fail("rate_limited", "commit"))?;
    let bytes = commit::seal_application(
        parts,
        group,
        EnvKind::State,
        host::random_bytes()?,
        &commit::padded(payload)?,
        &token,
        None,
        [[0; 16]; TAG_SLOTS],
    )?;
    commit::remember_outbox(parts.store, group, bytes.clone(), "state", now_ms)?;
    commit::submit(parts, group, &bytes, "commit", now_ms).await?;
    parts.store.clear_outbox(&group.group_id)?;
    install(parts, group, next.join_pk, next.join_sk, now_ms)?;
    parts.store.remove(NEXT, &group.group_id)
}

pub(super) fn receive(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    value: &Value,
    now_ms: u64,
) -> Result<(), SdkError> {
    let public = host::b64_bytes(
        value
            .get("join_pk")
            .and_then(Value::as_str)
            .ok_or_else(|| host::fail("bad_request", "join_pk"))?,
    )?;
    let secret = host::b64_fixed(
        value
            .get("join_sk")
            .and_then(Value::as_str)
            .ok_or_else(|| host::fail("bad_request", "join_sk"))?,
    )?;
    if public != group.join_pk {
        return Err(host::fail("policy_rejected", "join key does not match removal header"));
    }
    install(parts, group, public, secret, now_ms)
}

fn install(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    public: Vec<u8>,
    secret: [u8; 32],
    _now_ms: u64,
) -> Result<(), SdkError> {
    if super::join_key::public_of(&secret)? != public {
        return Err(host::fail("policy_rejected", "join key pair"));
    }
    super::presentation::sync_stored_warnings(parts.store, group)?;
    group.join_pk = public;
    group.join_sk = secret;
    parts.store.put_group_progress(group)
}
