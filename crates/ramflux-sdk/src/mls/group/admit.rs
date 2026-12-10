// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One durable admission operation owns its State, staged Commit and shared Welcome.

use ramflux_crypto::large_group::{
    EnvAuth, EnvKind, Envelope, TAG_SLOTS, TokenBucket, blob_put_body, op_bind,
};
use ramflux_mls::CommitMeta;
use serde::{Deserialize, Serialize};

use super::{
    Parts,
    admission::{self, Entry},
    commit, host, roster,
    store::{GroupRow, Store},
    tokens,
};
use crate::SdkError;

const WORK: &str = "rf/lg/admission-work";
const FAILED: &str = "rf/lg/admission-abandoned";
const MAX_LOCAL_FAILURES: u8 = 3;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Ready {
    pub entry: Entry,
    pub package: Vec<u8>,
    pub request_hash: [u8; 32],
    pub expires: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Blob {
    bytes: Vec<u8>,
    auth: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Message {
    envelope: Vec<u8>,
    blob: Option<Blob>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Work {
    epoch: u64,
    authority: [u8; 32],
    bans: [u8; 32],
    requests: Vec<Ready>,
    state: Option<Message>,
    state_seq: Option<u64>,
    commit: Option<Message>,
    committed: Option<u64>,
    wallet_before: u32,
    cancelled: bool,
    local_failures: u8,
}

pub(super) fn clear(store: &Store, id: &[u8; 32]) -> Result<(), SdkError> {
    store.remove(WORK, id)?;
    store.remove(FAILED, id)?;
    super::election::clear(store, id)?;
    super::admission::clear(store, id)?;
    super::inspection::clear(store, id)
}

pub(super) fn pending(store: &Store, id: &[u8; 32]) -> Result<bool, SdkError> {
    Ok(store.read::<Work>(WORK, id)?.is_some())
}

pub(super) fn begin(store: &Store, group: &GroupRow, requests: Vec<Ready>) -> Result<(), SdkError> {
    if pending(store, &group.group_id)? || store.outbox(&group.group_id)?.is_some() {
        return Err(host::fail("queued", "pending group submission"));
    }
    let entries: Vec<_> = requests.iter().map(|request| request.entry.clone()).collect();
    admission::encode(&entries)?;
    let id = admission::commit_id(
        &group.group_id,
        group.epoch,
        &group.authority_hash,
        &group.ban_set_hash,
        &entries,
    )?;
    if store.read::<([u8; 16], String)>(FAILED, &group.group_id)?.is_some_and(|(old, _)| old == id)
    {
        tracing::debug!(
            "unchanged locally abandoned batch awaits another committer or request set"
        );
        return Ok(());
    }
    store.write(
        WORK,
        &group.group_id,
        &Work {
            epoch: group.epoch,
            authority: group.authority_hash,
            bans: group.ban_set_hash,
            requests,
            state: None,
            state_seq: None,
            commit: None,
            committed: None,
            wallet_before: store.wallet(&group.group_id)?.spent_commit,
            cancelled: false,
            local_failures: 0,
        },
    )
}

pub(super) fn retire_request(
    store: &Store,
    group: &GroupRow,
    p: &[u8; 32],
    nonce: &[u8; 16],
    hash: &[u8; 32],
) -> Result<(), SdkError> {
    let Some(mut work) = store.read::<Work>(WORK, &group.group_id)? else {
        return Ok(());
    };
    if work.commit.is_none()
        && work.requests.iter().any(|ready| {
            ready.entry.nonce == *nonce
                && ready.request_hash == *hash
                && super::join::parse_opened(&ready.entry.admission.raw)
                    .is_ok_and(|row| row.p == *p)
        })
    {
        work.cancelled = true;
        store.write(WORK, &group.group_id, &work)?;
    }
    Ok(())
}

pub(super) fn accepted(
    store: &Store,
    header: &ramflux_crypto::large_group::EnvHeader,
    seq: u64,
) -> Result<(), SdkError> {
    let Some(mut work) = store.read::<Work>(WORK, &header.group_id)? else {
        return Ok(());
    };
    let message = if header.kind == EnvKind::State { &work.state } else { &work.commit };
    let Some(message) = message else {
        return Ok(());
    };
    let envelope = Envelope::decode(&message.envelope)
        .map_err(|error| host::fail("internal", error.to_string()))?;
    if envelope.header.post_id == header.post_id {
        if header.kind == EnvKind::State {
            work.state_seq = Some(seq);
        } else {
            if work.committed.is_none() {
                tracing::debug!(
                    log_seq = seq,
                    group_id = %host::b64(&header.group_id),
                    wallet_p = %host::b64(&super::display::our_p(&commit::load_group(store, &header.group_id)?.owner_seed)),
                    adds = work.requests.len(),
                    commit_tokens_before = work.wallet_before,
                    commit_tokens_at_commit = store.wallet(&header.group_id)?.spent_commit,
                    "group admission batch accepted"
                );
            }
            work.committed = Some(seq);
            let group = commit::load_group(store, &header.group_id)?;
            for request in &work.requests {
                let p = super::join::parse_opened(&request.entry.admission.raw)?.p;
                super::election::retire(
                    store,
                    &group,
                    p,
                    request.entry.nonce,
                    request.request_hash,
                )?;
            }
        }
        store.write(WORK, &header.group_id, &work)?;
    }
    Ok(())
}

/// A prepared admission waits for this device's next maintenance turn.
pub(super) fn work_pending(store: &Store, group_id: &[u8; 32]) -> Result<bool, SdkError> {
    Ok(store.read::<Work>(WORK, group_id)?.is_some())
}

/// Resume exact persisted bytes. Ordered replay alone merges/finalizes the accepted Commit.
pub(super) async fn resume(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now: u64,
) -> Result<bool, SdkError> {
    let Some(mut work) = parts.store.read::<Work>(WORK, &group.group_id)? else {
        return Ok(false);
    };
    if work.committed.is_some() {
        parts.store.remove(WORK, &group.group_id)?;
        return Ok(false);
    }
    // A prepared Commit may already have been accepted despite a lost acknowledgement.
    // Only a definitive host result or ordered replay can discard it from this point onward.
    if work.commit.is_none() {
        if work.cancelled
            || super::leave::pending(parts.store, &group.group_id)?
            || work.epoch != group.epoch
            || work.authority != group.authority_hash
            || work.bans != group.ban_set_hash
        {
            abandon(parts, group)?;
            return Ok(false);
        }
        for request in &work.requests {
            if !super::election::ready_allowed(parts.store, group, request)? {
                abandon(parts, group)?;
                return Ok(false);
            }
        }
        if !validate_work(client, parts, group, &work, now)? {
            abandon(parts, group)?;
            return Ok(false);
        }
        if work.state.is_none()
            && let Err(error) = prepare_state(parts, group, &mut work, now).await
        {
            return preparation_failed(parts, group, &mut work, error);
        }
        if work.state_seq.is_none() {
            upload_message(parts, group, &mut work, false, now).await?;
            let message =
                work.state.as_ref().ok_or_else(|| host::fail("internal", "batch State missing"))?;
            let receipt = commit::submit(parts, group, &message.envelope, "commit", now).await?;
            work.state_seq = Some(receipt.log_seq);
            let value: serde_json::Value =
                serde_json::from_slice(&state_body(&work)?).map_err(host::storage_err)?;
            parts.store.project(|store| {
                admission::install(store, group, &value)?;
                store.clear_outbox(&group.group_id)?;
                store.write(WORK, &group.group_id, &work)
            })?;
        }
        if !validate_work(client, parts, group, &work, now)? {
            abandon(parts, group)?;
            return Ok(false);
        }
        if let Err(error) = prepare_commit(parts, group, &mut work, now).await {
            return preparation_failed(parts, group, &mut work, error);
        }
    }
    upload_message(parts, group, &mut work, true, now).await?;
    let message =
        work.commit.as_ref().ok_or_else(|| host::fail("internal", "batch Commit missing"))?;
    let header = Envelope::decode(&message.envelope)
        .map_err(|error| host::fail("internal", error.to_string()))?
        .header;
    super::commit_blob::ensure_upload(parts, group, &header, now).await?;
    match commit::submit(parts, group, &message.envelope, "commit", now).await {
        Ok(_) => {
            // Handles both acknowledgement-before-crash and replay-before-retry using one path.
            Box::pin(super::apply::apply(parts, &group.group_id, now)).await?;
            *group = commit::load_group(parts.store, &group.group_id)?;
            Ok(true)
        }
        Err(error) => {
            if super::revocation::settle_refusal(parts, &group.group_id, &error)?
                || matches!(
                    &error,
                    SdkError::Mls {
                        code: "stale"
                            | "authority_conflict"
                            | "commit_bad_adds"
                            | "group_dissolved",
                        ..
                    }
                )
            {
                abandon(parts, group)?;
            }
            Err(error)
        }
    }
}

fn validate_work(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &GroupRow,
    work: &Work,
    now: u64,
) -> Result<bool, SdkError> {
    let mut valid = true;
    let current = crate::push_keyset::unix_millis_now().unwrap_or(now);
    for ready in &work.requests {
        let opened = super::join::parse_opened(&ready.entry.admission.raw)?;
        let kind = ramflux_crypto::large_group::JoinKind::from_code(ready.entry.admission.kind)
            .map_err(|error| host::fail("bad_request", error.to_string()))?;
        let result = if ready.expires <= current {
            Err(host::fail("request_expired", "staged admission expired"))
        } else {
            super::revocation::require_admission(client, &opened, kind).and_then(|()| {
                parts
                    .mls
                    .validate_add_package(&group.group_id, &ready.package)
                    .map(|_| ())
                    .map_err(SdkError::from)
            })
        };
        if let Err(error) = result {
            if !matches!(
                &error,
                SdkError::Mls {
                    code: "policy_rejected"
                        | "credential_rejected"
                        | "bad_request"
                        | "mls"
                        | "too_large"
                        | "request_expired",
                    ..
                }
            ) {
                return Err(error);
            }
            super::election::reject_ready(parts.store, group, ready, &error)?;
            valid = false;
        }
    }
    Ok(valid)
}

fn preparation_failed(
    parts: &Parts<'_>,
    group: &GroupRow,
    work: &mut Work,
    error: SdkError,
) -> Result<bool, SdkError> {
    if super::session::is_host_unreachable(&error)
        || matches!(&error, SdkError::Mls { code: "rate_limited" | "token_epoch_stale", .. })
    {
        return Err(error);
    }
    work.local_failures = work.local_failures.saturating_add(1);
    if work.local_failures < MAX_LOCAL_FAILURES {
        parts.store.write(WORK, &group.group_id, work)?;
    } else {
        let entries: Vec<_> = work.requests.iter().map(|ready| ready.entry.clone()).collect();
        let id = admission::commit_id(
            &group.group_id,
            work.epoch,
            &work.authority,
            &work.bans,
            &entries,
        )?;
        abandon_with_failure(parts, group, Some((id, error.to_string())))?;
        tracing::warn!(%error, "admission preparation durably abandoned after bounded local retries");
    }
    Err(error)
}

fn abandon(parts: &Parts<'_>, group: &GroupRow) -> Result<(), SdkError> {
    abandon_with_failure(parts, group, None)
}

fn abandon_with_failure(
    parts: &Parts<'_>,
    group: &GroupRow,
    failure: Option<([u8; 16], String)>,
) -> Result<(), SdkError> {
    let store = parts.store.staging();
    if let Some(failure) = failure {
        store.write(FAILED, &group.group_id, &failure)?;
    }
    store.remove(WORK, &group.group_id)?;
    store.clear_outbox(&group.group_id)?;
    let staged = parts.mls.discard_own(&group.group_id)?;
    store.commit_staged(parts.mls, &group.group_id, staged)?;
    Ok(())
}

fn state_body(work: &Work) -> Result<Vec<u8>, SdkError> {
    admission::encode(
        &work.requests.iter().map(|request| request.entry.clone()).collect::<Vec<_>>(),
    )
}

async fn prepare_state(
    parts: &Parts<'_>,
    group: &GroupRow,
    work: &mut Work,
    now: u64,
) -> Result<(), SdkError> {
    let body = state_body(work)?;
    let mut plaintext = body.clone();
    let padded_len = if body.len() > 64 * 1024 {
        admission::MAX_BYTES
    } else {
        ramflux_crypto::large_group::post_padded_len(body.len())
            .ok_or_else(|| host::fail("too_large", "unsupported State padding"))?
    };
    plaintext.resize(padded_len, 0);
    tokens::reserve(
        parts.store,
        group,
        &parts.root,
        TokenBucket::Commit,
        1,
        now,
        &group.owner_seed,
    )
    .await?;
    let mut header = commit::header_of(
        group,
        EnvKind::State,
        host::random_bytes()?,
        EnvAuth::Token(ramflux_crypto::large_group::Token {
            te: group.te,
            input: [0; 32],
            tag: [0; 32],
        }),
        Vec::new(),
        None,
        None,
        [[0; 16]; TAG_SLOTS],
    );
    let aad = header.aad_bytes();
    let staged = parts.mls.send(&group.group_id, &plaintext, &aad)?;
    let ciphertext = staged.output().message.clone();
    let blob = if ciphertext.len() > host::CHUNK_BYTES {
        header.blob_ref = Some(*blake3::hash(&ciphertext).as_bytes());
        Some(Blob { bytes: ciphertext.clone(), auth: Vec::new() })
    } else {
        None
    };
    let payload = if blob.is_some() { Vec::new() } else { ciphertext };
    let store = parts.store.staging();
    let secret = tokens::consume_reserved(&store, group, TokenBucket::Commit, 1, now)?
        .pop()
        .ok_or_else(|| host::fail("internal", "reserved State token missing"))?;
    header.auth = EnvAuth::Token(secret.bind(&header.bind_hash(&payload)));
    let envelope = Envelope { header: header.clone(), payload }.encode();
    let mut prepared = work.clone();
    prepared.state = Some(Message { envelope: envelope.clone(), blob });
    let mut key = group.group_id.to_vec();
    key.extend_from_slice(&header.post_id);
    store.write("rf/lg/own-state", &key, &body)?;
    commit::remember_outbox(&store, group, envelope, "state", now)?;
    store.write(WORK, &group.group_id, &prepared)?;
    store.commit_staged(parts.mls, &group.group_id, staged)?;
    *work = prepared;
    Ok(())
}

async fn prepare_commit(
    parts: &Parts<'_>,
    group: &GroupRow,
    work: &mut Work,
    now: u64,
) -> Result<(), SdkError> {
    if !group.admin {
        tokens::reserve(
            parts.store,
            group,
            &parts.root,
            TokenBucket::Commit,
            4,
            now,
            &group.owner_seed,
        )
        .await?;
    }
    let (mut header, replacement) = commit_header(parts, group, work, now)?;
    let aad = header.aad_bytes();
    roster::prepare(parts.store, &header)?;
    let packages: Vec<_> = work.requests.iter().map(|request| request.package.clone()).collect();
    let staged = if let Some(leaf) = replacement {
        let first =
            work.requests.first().ok_or_else(|| host::fail("internal", "empty replacement"))?;
        parts.mls.replace_with(&group.group_id, leaf, &first.package, CommitMeta { aad: &aad })?
    } else {
        parts.mls.add_with(&group.group_id, &packages, CommitMeta { aad: &aad })?
    };
    let output = staged.output();
    header.welcome_ref = Some(*blake3::hash(&output.welcome).as_bytes());
    header.check().map_err(|error| host::fail("internal", error.to_string()))?;
    let store = parts.store.staging();
    let payload = super::commit_blob::spill(&store, &mut header, &output.commit)?;
    header.auth = if group.admin {
        EnvAuth::AdminSig(ramflux_crypto::large_group::sign_envelope(
            &group.owner_seed,
            &header,
            &payload,
        ))
    } else {
        let hash = header.bind_hash(&payload);
        let [a, b, c, d] =
            commit::four(tokens::consume_reserved(&store, group, TokenBucket::Commit, 4, now)?)?;
        EnvAuth::CommitTokens([a.bind(&hash), b.bind(&hash), c.bind(&hash), d.bind(&hash)])
    };
    header.check().map_err(|error| host::fail("internal", error.to_string()))?;
    let envelope = Envelope { header, payload }.encode();
    let mut prepared = work.clone();
    prepared.commit = Some(Message {
        envelope: envelope.clone(),
        blob: Some(Blob { bytes: output.welcome.clone(), auth: Vec::new() }),
    });
    commit::remember_outbox(&store, group, envelope, "commit", now)?;
    store.write(WORK, &group.group_id, &prepared)?;
    store.commit_staged(parts.mls, &group.group_id, staged)?;
    *work = prepared;
    Ok(())
}

fn commit_header(
    parts: &Parts<'_>,
    group: &GroupRow,
    work: &Work,
    now: u64,
) -> Result<(ramflux_crypto::large_group::EnvHeader, Option<u32>), SdkError> {
    let added = work
        .requests
        .iter()
        .map(|request| {
            super::join::parse_opened(&request.entry.admission.raw).map(|opened| opened.p)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let id = admission::commit_id(
        &group.group_id,
        group.epoch,
        &group.authority_hash,
        &group.ban_set_hash,
        &work.requests.iter().map(|request| request.entry.clone()).collect::<Vec<_>>(),
    )?;
    let mut header = commit::blank_commit_header(group, id);
    header.added_p = added;
    header.added_nonces = work.requests.iter().map(|request| request.entry.nonce).collect();
    let first =
        work.requests.first().ok_or_else(|| host::fail("internal", "empty admission batch"))?;
    let replacement = roster::replacement(parts.store, group, &first.entry.admission)?;
    if replacement.is_some() && work.requests.len() != 1 {
        return Err(host::fail("policy_rejected", "replacement in Add-only batch"));
    }
    if let Some((old, _, ground)) = replacement {
        if old == group.owner_p {
            return Err(host::fail("owner_protected", "owner"));
        }
        header.removed.push(ramflux_crypto::large_group::Removal { p: old, ground });
        header.join_pk_new = Some(super::rotation::prepare(parts, group, now)?);
    }
    Ok((header, replacement.map(|(_, leaf, _)| leaf)))
}

async fn upload_message(
    parts: &Parts<'_>,
    group: &GroupRow,
    work: &mut Work,
    is_commit: bool,
    now: u64,
) -> Result<(), SdkError> {
    let message = if is_commit { &mut work.commit } else { &mut work.state };
    let Some(blob) = message.as_mut().and_then(|message| message.blob.as_mut()) else {
        return Ok(());
    };
    let reference = *blake3::hash(&blob.bytes).as_bytes();
    let bytes =
        u64::try_from(blob.bytes.len()).map_err(|_| host::fail("too_large", "batch blob"))?;
    let count = host::chunk_count(bytes)?;
    if blob.auth.is_empty() {
        tokens::reserve(
            parts.store,
            group,
            &parts.root,
            TokenBucket::Commit,
            1,
            now,
            &group.owner_seed,
        )
        .await?;
        let store = parts.store.staging();
        let secret = tokens::consume_reserved(&store, group, TokenBucket::Commit, 1, now)?
            .pop()
            .ok_or_else(|| host::fail("internal", "reserved blob token missing"))?;
        blob.auth = secret
            .bind(&op_bind("blob.put", &group.group_id, &blob_put_body(&reference, count, bytes)))
            .to_bytes()
            .to_vec();
        // The exact bound upload token survives every partial upload and daemon restart.
        store.write(WORK, &group.group_id, work)?;
        store.commit_projection()?;
    }
    let message = if is_commit { &work.commit } else { &work.state };
    let blob = message
        .as_ref()
        .and_then(|message| message.blob.as_ref())
        .ok_or_else(|| host::fail("internal", "batch blob missing"))?;
    for (index, chunk) in blob.bytes.chunks(host::CHUNK_BYTES).enumerate() {
        let index =
            u32::try_from(index).map_err(|_| host::fail("too_large", "batch blob chunks"))?;
        let auth = if index == 0 { blob.auth.as_slice() } else { &[] };
        let body = host::blob_put_chunk(&reference, index, count, bytes, auth, chunk);
        let reply = super::session::member_op(
            &group.host_node_id,
            super::session::MemberContext { root: &parts.root, store: parts.store },
            group.group_id,
            "blob.put",
            &body,
            || commit::open_frame(parts.store, group, &parts.root, now, &group.owner_seed),
        )
        .await?;
        if reply.status != "ok" {
            return Err(host::fail(super::session::status_code(&reply.status), reply.status));
        }
    }
    Ok(())
}
