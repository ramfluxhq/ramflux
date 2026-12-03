// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Create, invites, member submit, and the roster-add commit.

#![allow(clippy::too_many_arguments)]

use ed25519_dalek::{Signer, SigningKey};
use ramflux_crypto::large_group::{
    ElectCandidate, EnvAuth, EnvHeader, EnvKind, Envelope, Genesis, LgReader, LgWriter, SignedReq,
    TAG_SLOTS, TIER_1000, Token, TokenBucket, TokenSecret, blob_put_body, election_delay_ms,
    election_order, op_bind, post_padded_len,
};
use ramflux_mls::{CommitMeta, Tier, key_package_signature_key};

use super::host::{
    CHUNK_BYTES, GENESIS_SIG_DOMAIN, OPEN_PER_DAY_PLACEHOLDER, b64, blob_put_chunk, chunk_count,
    fail, finish_dec, invite_expiry_ok, kv_err, put_var, random_bytes, read_fixed, read_var,
    storage_err,
};
use super::join::{open_sealed, parse_opened, roster_checks};
use super::session::{ident_call, member_op, reply_bytes, status_code};
use super::store::{GroupRow, OutboxRow, RetiredJoinSk, Store};
use super::tokens::take;
use super::{InviteRecord, Parts};
use crate::SdkError;
use crate::gateway::GatewayClientFrame;

pub(crate) struct AppendReceipt {
    pub log_seq: u64,
    pub appended_at_ms: u64,
    pub ban_receipt: Vec<u8>,
}

pub(crate) struct QueuedJoin {
    pub p: [u8; 32],
    pub join_pk_id: [u8; 32],
    pub key_package: Vec<u8>,
    pub sealed: Vec<u8>,
    pub kind: ramflux_crypto::large_group::JoinKind,
    pub requested_at: u64,
    pub expires_at: u64,
    pub request_nonce: [u8; 16],
    pub reply_hpke_pk: [u8; 32],
    pub request_hash: [u8; 32],
    pub outcome: Option<ramflux_crypto::large_group::join_decision::JoinOutcomeReceipt>,
}

pub(crate) struct SealedCommit {
    pub envelope: Vec<u8>,
    pub welcome: Vec<u8>,
}

pub(crate) fn load_group(store: &Store, id: &[u8; 32]) -> Result<GroupRow, SdkError> {
    store.group(id)?.ok_or_else(|| fail("not_member", b64(id)))
}

pub(crate) fn require_member(group: &GroupRow) -> Result<(), SdkError> {
    if group.removed || !group.member {
        Err(fail("not_member", b64(&group.group_id)))
    } else {
        Ok(())
    }
}

/// `left` after this account's own leave, `removed` after removal or ban.
/// A current member returns `None`.
#[must_use]
pub(crate) fn departure_state(group: &GroupRow) -> Option<&'static str> {
    departure_label(group.member, group.removed)
}

#[must_use]
pub(crate) fn departure_label(member: bool, removed: bool) -> Option<&'static str> {
    if removed {
        Some("removed")
    } else if !member {
        Some("left")
    } else {
        None
    }
}

/// A departed account keeps committed rows only through the leave or removal log position.
#[must_use]
pub(crate) fn keep_history_seq(departed: bool, seq: u64, floor: u64, cap: u64) -> bool {
    seq >= floor && (!departed || seq <= cap)
}

pub(crate) fn remember_outbox(
    store: &Store,
    group: &GroupRow,
    bytes: Vec<u8>,
    kind: &str,
    now_ms: u64,
) -> Result<(), SdkError> {
    if let Some(existing) = store.outbox(&group.group_id)? {
        if existing.bytes == bytes {
            return Ok(());
        }
        return Err(fail("queued", "a previous group submission is still pending"));
    }
    store.put_outbox(&OutboxRow {
        prepared_at_ms: now_ms,
        group_id: group.group_id,
        epoch: group.epoch,
        bytes,
        kind: kind.to_owned(),
    })
}

pub(crate) async fn open_frame(
    store: &Store,
    group: &GroupRow,
    data_root: &std::path::Path,
    now_ms: u64,
    seed: &[u8; 32],
) -> Result<GatewayClientFrame, SdkError> {
    let mut row = store.group(&group.group_id)?.unwrap_or_else(|| group.clone());
    let nonce = random_bytes::<32>()?;
    let bind = super::host::open_bind(&row.group_id, &nonce);
    let wallet = store.wallet(&row.group_id)?;
    let issued = wallet.te != row.te || wallet.open.is_empty();
    let started = std::time::Instant::now();
    let mut secrets = take(store, &row, data_root, TokenBucket::Open, 1, now_ms, seed).await?;
    let secret = secrets.pop().ok_or_else(|| fail("rate_limited", "open"))?;
    let token = secret.bind(&bind);
    row.te = token.te;
    row.open_spent = row.open_spent.saturating_add(1);
    let privacy = store.privacy(&row.group_id)?;
    if issued && privacy.te == token.te && privacy.roll_appended_at_ms != 0 {
        let elapsed = u64::try_from(started.elapsed().as_millis())
            .map_err(|_| fail("internal", "token response elapsed time"))?;
        if ramflux_crypto::large_group::late_reply(
            privacy.roll_appended_at_ms,
            now_ms.saturating_add(elapsed),
        ) {
            super::presentation::warning(
                &mut row,
                "host_unusual",
                serde_json::json!({"kind":"late_reply"}),
            );
        }
    }
    let grant = super::store::OpenGrant {
        leaf: row.owner_p,
        open_token: b64(&token.to_bytes()),
        nonce: b64(&nonce),
    };
    store.project(|pending| {
        pending.put_group_progress(&row)?;
        pending.put_open_grant(&row.group_id, &grant)
    })?;
    tracing::debug!(group_id = %b64(&row.group_id), open_spent = row.open_spent, "group open measurement counter");
    Ok(grant.frame(&row.group_id))
}

#[allow(clippy::similar_names)]
pub(crate) async fn create(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    name: &str,
    approval: bool,
    now_ms: u64,
) -> Result<super::CreateResult, SdkError> {
    let endpoint = client
        .account_db()?
        .load_actor_state::<String>("account/node-id")
        .map_err(storage_err)?
        .filter(|value| !value.is_empty())
        .ok_or(SdkError::NoNodeSelected)?;
    let record = crate::node::fetch_client_record(&endpoint).await?;
    let zero = [0u8; 32];
    let (prep_id, host_head_pk, token_root_pk) = prepare_create(&endpoint, &parts.root).await?;
    let handle = crate::mls::process_crypto()?;
    let signer =
        ramflux_mls::signer::LeafSigner::generate(handle.crypto()).map_err(SdkError::from)?;
    let owner_p = *signer.public();
    let owner_seed = *signer.secret();
    let (join_pk, join_sk) = super::join::fresh_join_key()?;
    let nonce = random_bytes::<32>()?;
    let genesis = Genesis {
        host_node_id: record.node_id.clone(),
        host_head_pk,
        owner_p_pub: owner_p,
        token_root_pk,
        approval,
        join_pk_0: join_pk,
        tier: TIER_1000,
        created_at: now_ms,
        nonce,
    };
    genesis.check().map_err(|error| fail("internal", error.to_string()))?;
    let genesis_bytes = genesis.encode();
    let group_id = genesis.group_id();
    let mut message = LgWriter::new(GENESIS_SIG_DOMAIN);
    message.var(&genesis_bytes);
    let owner_sig = SigningKey::from_bytes(&owner_seed).sign(&message.finish()).to_bytes();
    let mut body = LgWriter::default();
    body.fixed(&prep_id);
    put_var(&mut body, &genesis_bytes);
    body.fixed(&owner_sig);
    let created = ident_call(&endpoint, &parts.root, zero, "create", &body.finish()).await?;
    if created.status != "ok" {
        return Err(fail(status_code(&created.status), created.status));
    }
    let got = reply_bytes(&created)?;
    let got_id =
        <[u8; 32]>::try_from(got.as_slice()).map_err(|_| fail("bad_request", "group id"))?;
    if got_id != group_id {
        return Err(fail("host_unusual", "group id"));
    }
    let mls_out = parts
        .mls
        .create_owned_group(Tier::Members1000, group_id, &owner_seed)
        .map_err(SdkError::from)?
        .commit_plain()
        .map_err(kv_err)?;
    if mls_out.group_id.as_slice() != group_id.as_slice() || mls_out.leaf_sig_pk != owner_p {
        return Err(fail("internal", "mls group id"));
    }
    let row = GroupRow {
        group_id,
        name: name.to_owned(),
        host_node_id: record.node_id,
        approval,
        created_at_ms: now_ms,
        joined_at_ms: now_ms,
        owner_seed,
        owner_p,
        authority_hash: group_id,
        ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
        dissolved_seq: None,
        join_pk,
        join_sk,
        mention_key: random_bytes()?,
        epoch: mls_out.epoch,
        log_seq: 0,
        applied_seq: 0,
        te: 0,
        floor_seq: 0,
        leaf_count: 1,
        own_leaf: 0,
        admin: true,
        read_log_seq: 0,
        genesis: genesis_bytes,
        token_root_pk,
        warnings: Vec::new(),
        open_per_day: OPEN_PER_DAY_PLACEHOLDER,
        open_spent: 0,
        member: true,
        removed: false,
        last_commit_ms: 0,
    };
    super::ban_policy::initialize(parts.store, &group_id)?;
    parts.store.put_group(&row)?;
    Ok(super::CreateResult { group_id })
}

async fn prepare_create(
    endpoint: &str,
    root: &std::path::Path,
) -> Result<([u8; 16], [u8; 32], [u8; 32]), SdkError> {
    let zero = [0u8; 32];
    let prepared = ident_call(endpoint, root, zero, "create.prepare", &[]).await?;
    if prepared.status != "ok" {
        return Err(fail(status_code(&prepared.status), prepared.status));
    }
    let prep = reply_bytes(&prepared)?;
    let mut dec = LgReader::new(&prep);
    let prep_id = read_fixed::<16>(&mut dec)?;
    let host_head_pk = read_fixed::<32>(&mut dec)?;
    let token_root_pk = read_fixed::<32>(&mut dec)?;
    finish_dec(&dec)?;
    Ok((prep_id, host_head_pk, token_root_pk))
}

#[allow(clippy::similar_names)]
pub(crate) async fn invite_put(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    max_uses: u32,
    ttl_ms: u64,
    now_ms: u64,
) -> Result<InviteRecord, SdkError> {
    let group = load_group(parts.store, group_id)?;
    super::ownership::require_active(&group)?;
    if !(1..=100).contains(&max_uses) {
        return Err(fail("bad_request", "max_uses must be 1..=100"));
    }
    let expires_at = invite_expiry_ok(now_ms, ttl_ms)?;
    let invite_id = random_bytes::<16>()?;
    let mut rows = parts.store.invites(group_id)?;
    if rows.iter().any(|row| row.invite_id == invite_id) {
        return Err(fail("invite_invalid", "duplicate invite"));
    }
    let invite_sk = random_bytes::<32>()?;
    let invite_pk = SigningKey::from_bytes(&invite_sk).verifying_key().to_bytes();
    let mut spec = LgWriter::default();
    spec.fixed(&invite_id).fixed(&invite_pk).u32(max_uses).u64(expires_at);
    let signed = SignedReq::sign("invite.put", group_id, &group.owner_seed, spec.finish());
    let reply =
        ident_call(&group.host_node_id, &parts.root, *group_id, "invite.put", &signed.encode())
            .await?;
    if reply.status != "ok" {
        return Err(fail(status_code(&reply.status), reply.status));
    }
    let link_bytes = super::host::invite_link_bytes(
        &group.host_node_id,
        group_id,
        &invite_id,
        &invite_sk,
        expires_at,
        &group.join_pk,
    );
    let link = super::host::format_invite_link(&link_bytes)?;
    let record =
        InviteRecord { invite_id, link: link.clone(), max_uses, expires_at, revoked: false };
    rows.push(super::store::InviteRow {
        group_id: *group_id,
        invite_id,
        invite_sk,
        invite_pk,
        max_uses,
        expires_at,
        link,
        revoked: false,
    });
    parts.store.put_invites(group_id, &rows)?;
    Ok(record)
}

pub(crate) async fn invite_revoke(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    invite_id: &[u8; 16],
) -> Result<(), SdkError> {
    let group = load_group(parts.store, group_id)?;
    super::ownership::require_active(&group)?;
    let mut rows = parts.store.invites(group_id)?;
    let Some(index) = rows.iter().position(|row| row.invite_id == *invite_id) else {
        return Err(fail("unknown_invite", String::new()));
    };
    if rows.get(index).is_some_and(|row| row.revoked) {
        return Ok(());
    }
    let signed = SignedReq::sign("invite.revoke", group_id, &group.owner_seed, invite_id.to_vec());
    let reply =
        ident_call(&group.host_node_id, &parts.root, *group_id, "invite.revoke", &signed.encode())
            .await?;
    if reply.status != "ok" {
        return Err(fail(status_code(&reply.status), reply.status));
    }
    if let Some(row) = rows.get_mut(index) {
        row.revoked = true;
    }
    parts.store.put_invites(group_id, &rows)?;
    Ok(())
}

pub(crate) fn invite_list(
    store: &Store,
    group_id: &[u8; 32],
) -> Result<Vec<InviteRecord>, SdkError> {
    let rows = store.invites(group_id)?;
    Ok(rows
        .into_iter()
        .map(|row| InviteRecord {
            invite_id: row.invite_id,
            link: row.link,
            max_uses: row.max_uses,
            expires_at: row.expires_at,
            revoked: row.revoked,
        })
        .collect())
}

pub(crate) async fn submit(
    parts: &Parts<'_>,
    group: &GroupRow,
    body: &[u8],
    bucket: &str,
    now_ms: u64,
) -> Result<AppendReceipt, SdkError> {
    super::ownership::require_active(group)?;
    let envelope =
        Envelope::decode(body).map_err(|error| fail("bad_request", error.to_string()))?;
    let reply = if matches!(envelope.header.auth, EnvAuth::AdminSig(_) | EnvAuth::PSig(_)) {
        ident_call(&group.host_node_id, &parts.root, group.group_id, "submit", body).await?
    } else {
        member_op(
            &group.host_node_id,
            super::session::MemberContext { root: &parts.root, store: parts.store },
            group.group_id,
            "submit",
            body,
            || open_frame(parts.store, group, &parts.root, now_ms, &group.owner_seed),
        )
        .await?
    };
    if reply.status != "ok" {
        let is_ban = envelope
            .header
            .removed
            .iter()
            .any(|row| row.ground == ramflux_crypto::large_group::RemoveGround::Ban);
        if (is_ban || envelope.header.kind == EnvKind::State) && definitive_refusal(&reply.status) {
            let pending = parts.store.staging();
            pending.clear_outbox(&group.group_id)?;
            if is_ban {
                super::ban::clear_prepared_blob(&pending, &group.group_id)?;
                let staged = parts.mls.discard_own(&group.group_id)?;
                pending.commit_staged(parts.mls, &group.group_id, staged)?;
            } else {
                pending.commit_projection()?;
            }
        }
        let code = status_code(&reply.status);
        if code == "rate_limited" {
            let retry = reply.retry_at_ms.map(|at| at.saturating_sub(now_ms).div_ceil(1000));
            let detail = match retry {
                Some(secs) => format!("{bucket}:{secs}"),
                None => bucket.to_owned(),
            };
            return Err(fail("rate_limited", detail));
        }
        return Err(fail(code, reply.status));
    }
    let receipt = parse_receipt(&reply_bytes(&reply)?)?;
    parts.store.note_accepted(&group.group_id, receipt.log_seq, body)?;
    Ok(receipt)
}

pub(super) fn definitive_refusal(status: &str) -> bool {
    matches!(
        status,
        "stale"
            | "authority_conflict"
            | "ban_capacity"
            | "paced"
            | "quota"
            | "unauthorized"
            | "forbidden"
            | "not_found"
            | "owner_unremovable"
            | "commit_bad_removes"
            | "commit_bad_adds"
            | "leaf_cap"
            | "blob_missing"
            | "header_mismatch"
            | "bad_request"
            | "group_dissolved"
            | "operation_conflict"
            | "session_scope"
            | "token_spent"
            | "token_epoch_stale"
    )
}

pub(super) fn parse_receipt(bytes: &[u8]) -> Result<AppendReceipt, SdkError> {
    let mut dec = LgReader::new(bytes);
    let log_seq = dec.u64().map_err(|error| fail("bad_request", error.to_string()))?;
    let appended_at_ms = dec.u64().map_err(|error| fail("bad_request", error.to_string()))?;
    let _head = read_fixed::<32>(&mut dec)?;
    let _sig = read_fixed::<64>(&mut dec)?;
    let ban_receipt = dec
        .var(ramflux_crypto::large_group::MAX_BAN_RECEIPT_BYTES)
        .map_err(|error| fail("bad_request", error.to_string()))?
        .to_vec();
    finish_dec(&dec)?;
    Ok(AppendReceipt { log_seq, appended_at_ms, ban_receipt })
}

pub(crate) fn seal_application(
    parts: &Parts<'_>,
    group: &GroupRow,
    kind: EnvKind,
    post_id: [u8; 16],
    plaintext: &[u8],
    secret: &TokenSecret,
    del_hash: Option<[u8; 32]>,
    tags: [[u8; 16]; TAG_SLOTS],
) -> Result<Vec<u8>, SdkError> {
    let mut header = header_of(
        group,
        kind,
        post_id,
        EnvAuth::Token(Token { te: group.te, input: [0; 32], tag: [0; 32] }),
        Vec::new(),
        None,
        del_hash,
        tags,
    );
    let aad = header.aad_bytes();
    let output = parts
        .mls
        .send(&group.group_id, plaintext, &aad)
        .map_err(SdkError::from)?
        .commit_plain()
        .map_err(kv_err)?;
    if output.epoch != header.epoch {
        return Err(fail("internal", "application epoch"));
    }
    let hash = header.bind_hash(&output.message);
    header.auth = EnvAuth::Token(secret.bind(&hash));
    header.check().map_err(|error| fail("internal", error.to_string()))?;
    Ok(Envelope { header, payload: output.message }.encode())
}

pub(crate) fn seal_commit(
    parts: &Parts<'_>,
    group: &GroupRow,
    added_p: [u8; 32],
    key_package: &[u8],
    secrets: Option<&[TokenSecret; 4]>,
    request_nonce: [u8; 16],
) -> Result<SealedCommit, SdkError> {
    let mut header = blank_commit_header(group, random_bytes()?);
    header.added_p = vec![added_p];
    header.added_nonces = vec![request_nonce];
    let admission = super::roster::admission(parts.store, &group.group_id, &added_p)?;
    let removed = if let Some((old, leaf, ground)) =
        super::roster::replacement(parts.store, group, &admission)?
    {
        if old == group.owner_p {
            return Err(fail("owner_protected", "owner"));
        }
        header.removed.push(ramflux_crypto::large_group::Removal { p: old, ground });
        header.join_pk_new = Some(super::rotation::prepare(parts, group, group.last_commit_ms)?);
        Some(leaf)
    } else {
        None
    };
    let aad = header.aad_bytes();
    super::roster::prepare(parts.store, &header)?;
    let output = match removed {
        Some(leaf) => {
            parts.mls.replace_with(&group.group_id, leaf, key_package, CommitMeta { aad: &aad })
        }
        None => {
            parts.mls.add_with(&group.group_id, &[key_package.to_vec()], CommitMeta { aad: &aad })
        }
    }
    .map_err(SdkError::from)?
    .commit_plain()
    .map_err(kv_err)?;
    if output.epoch != group.epoch {
        discard_quiet(parts, &group.group_id);
        return Err(fail("internal", "commit epoch"));
    }
    header.welcome_ref = Some(*blake3::hash(&output.welcome).as_bytes());
    header.auth = if group.admin {
        EnvAuth::AdminSig(ramflux_crypto::large_group::sign_envelope(
            &group.owner_seed,
            &header,
            &output.commit,
        ))
    } else {
        let hash = header.bind_hash(&output.commit);
        let [first, second, third, fourth] =
            secrets.ok_or_else(|| fail("internal", "commit tokens missing"))?;
        EnvAuth::CommitTokens([
            first.bind(&hash),
            second.bind(&hash),
            third.bind(&hash),
            fourth.bind(&hash),
        ])
    };
    if let Err(error) = header.check() {
        discard_quiet(parts, &group.group_id);
        return Err(fail("internal", error.to_string()));
    }
    Ok(SealedCommit {
        envelope: Envelope { header, payload: output.commit }.encode(),
        welcome: output.welcome,
    })
}

pub(crate) fn merge_own(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now_ms: u64,
) -> Result<(), SdkError> {
    match parts.mls.merge_own(&group.group_id) {
        Ok(staged) => {
            let merged = staged.commit_plain().map_err(kv_err)?;
            group.epoch = merged.epoch;
            group.last_commit_ms = now_ms;
            crate::mls::epoch_event::emit(&group.group_id, parts.mls);
            Ok(())
        }
        Err(ramflux_mls::MlsError::NotFound(_)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn discard_quiet(parts: &Parts<'_>, group_id: &[u8; 32]) {
    if let Ok(staged) = parts.mls.discard_own(group_id) {
        let _ = staged.commit_plain();
    }
}

pub(crate) async fn admit(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &mut GroupRow,
    key_package: &[u8],
    opened: &super::join::OpenedRoster,
    kind: ramflux_crypto::large_group::JoinKind,
    join_pk_id: [u8; 32],
    now_ms: u64,
    request_nonce: [u8; 16],
) -> Result<u64, SdkError> {
    if parts.store.outbox(&group.group_id)?.is_some() {
        return Err(fail("queued", "pending group submission"));
    }
    super::revocation::require_admission(client, opened, kind)?;
    super::ban_policy::admit(parts.store, group, opened)?;
    let added_p = opened.p;
    let admission =
        super::roster::Admission { kind: kind.code(), join_pk_id, raw: super::roster::raw(opened) };
    super::roster::verify(parts.store, group, &admission)?;
    let plain = padded(super::roster::state(&admission))?;
    let mut one =
        take(parts.store, group, &parts.root, TokenBucket::Commit, 1, now_ms, &group.owner_seed)
            .await?;
    let secret = one.pop().ok_or_else(|| fail("rate_limited", "commit"))?;
    let state_id = random_bytes::<16>()?;
    let state = seal_application(
        parts,
        group,
        EnvKind::State,
        state_id,
        &plain,
        &secret,
        None,
        [[0u8; 16]; TAG_SLOTS],
    )?;
    super::roster::remember(parts.store, &group.group_id, &admission)?;
    remember_outbox(parts.store, group, state.clone(), "state", now_ms)?;
    let _state_receipt = submit(parts, group, &state, "commit", now_ms).await?;
    super::roster::remember(parts.store, &group.group_id, &admission)?;
    parts.store.clear_outbox(&group.group_id)?;
    let secrets = if group.admin {
        None
    } else {
        Some(four(
            take(
                parts.store,
                group,
                &parts.root,
                TokenBucket::Commit,
                4,
                now_ms,
                &group.owner_seed,
            )
            .await?,
        )?)
    };
    super::revocation::require_admission(client, opened, kind)?;
    let sealed = seal_commit(parts, group, added_p, key_package, secrets.as_ref(), request_nonce)?;
    if let Err(error) = put_welcome(parts, group, &sealed.welcome, now_ms).await {
        discard_quiet(parts, &group.group_id);
        return Err(error);
    }
    remember_outbox(parts.store, group, sealed.envelope.clone(), "commit", now_ms)?;
    parts.store.write("rf/lg/snapshot-due", &group.group_id, &true)?;
    let receipt = submit(parts, group, &sealed.envelope, "commit", now_ms).await?;
    merge_own(parts, group, now_ms)?;
    parts.store.clear_outbox(&group.group_id)?;
    group.last_commit_ms = now_ms;
    if let Ok(status) = parts.mls.status(&group.group_id) {
        group.leaf_count =
            u32::try_from(status.leaves).map_err(|_| fail("internal", "leaf count"))?;
        group.own_leaf = status.own_leaf;
        group.epoch = status.epoch;
    }
    let accepted = ramflux_crypto::large_group::Envelope::decode(&sealed.envelope)
        .map_err(|error| fail("internal", error.to_string()))?;
    let mut roster = parts.store.roster(&group.group_id)?;
    roster.retain(|row| !accepted.header.removed.iter().any(|removal| removal.p == row.p));
    parts.store.put_roster(&group.group_id, &roster)?;
    super::roster::prune(parts.store, &group.group_id, &accepted.header.removed)?;
    if let Some(public) = accepted.header.join_pk_new {
        super::rotation::note_public(parts.store, group, public, receipt.appended_at_ms)?;
    }
    super::roster::activate(parts.store, &group.group_id, &[added_p])?;
    own_admit(parts, group, added_p, kind, receipt.log_seq, receipt.appended_at_ms)?;
    assign_added_leaves(parts, &group.group_id, &[added_p])?;
    parts.store.put_group_merged(parts.mls, group)?;
    super::rotation::publish(parts, group, now_ms).await?;
    super::roster::publish_snapshot(parts, group, now_ms).await?;
    Ok(receipt.log_seq)
}

fn own_admit(
    parts: &Parts<'_>,
    group: &GroupRow,
    added: [u8; 32],
    kind: ramflux_crypto::large_group::JoinKind,
    log_seq: u64,
    appended_at: u64,
) -> Result<(), SdkError> {
    let roster = parts.store.roster(&group.group_id)?;
    let Some(subject) = roster.iter().find(|row| row.p == added) else {
        return Ok(());
    };
    let shares_anchor = roster.iter().any(|old| old.p != added && old.anchor == subject.anchor);
    let label = super::presentation::admit_label(
        kind == ramflux_crypto::large_group::JoinKind::OwnDevice,
        shares_anchor,
    );
    let change = super::presentation::change(subject, group, label);
    let ours = super::display::our_p(&group.owner_seed);
    let by = (group.approval && kind == ramflux_crypto::large_group::JoinKind::Invite)
        .then(|| roster.iter().find(|row| row.p == ours))
        .flatten()
        .map(|row| super::presentation::member(row, group));
    super::presentation::own_membership(
        parts.store,
        group,
        log_seq,
        appended_at,
        &[change],
        by.as_ref(),
    )
}

pub(crate) async fn elect(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now_ms: u64,
) -> Result<(), SdkError> {
    let gap = if group.admin {
        ramflux_crypto::large_group::ADMIN_COMMIT_GAP_MS
    } else {
        ramflux_crypto::large_group::MEMBER_COMMIT_GAP_MS
    };
    if group.last_commit_ms != 0 && now_ms.saturating_sub(group.last_commit_ms) < gap {
        return Ok(());
    }
    let last: u64 = parts.store.read("rf/lg/election-polled-at", &group.group_id)?.unwrap_or(0);
    if now_ms >= last && now_ms - last < super::lifecycle::PENDING_POLL_MS {
        return Ok(());
    }
    parts.store.write("rf/lg/election-polled-at", &group.group_id, &now_ms)?;
    let roster = parts.store.roster(&group.group_id)?;
    let signed = SignedReq::sign("join.pending", &group.group_id, &group.owner_seed, Vec::new());
    let reply = ident_call(
        &group.host_node_id,
        &parts.root,
        group.group_id,
        "join.pending",
        &signed.encode(),
    )
    .await?;
    if reply.status != "ok" {
        return Ok(());
    }
    let queued = parse_pending(&reply_bytes(&reply)?, &group.group_id)?;
    let retired = parts.store.retired(&group.group_id)?;
    for row in queued {
        if !join_key_known(group, &retired, &row.join_pk_id, now_ms) {
            tracing::warn!("invalid queued group admission rejected");
            continue;
        }
        let Ok(plain) = open_with_keys(group, &retired, &row.sealed, now_ms) else {
            tracing::warn!("invalid queued group admission rejected");
            continue;
        };
        let Ok(opened) = parse_opened(&plain) else {
            tracing::warn!("invalid queued group admission rejected");
            continue;
        };
        if opened.p != row.p || roster_checks(&group.group_id, &opened, &row.join_pk_id).is_err() {
            tracing::warn!("invalid queued group admission rejected");
            continue;
        }
        let Ok(added) = key_package_signature_key(&row.key_package) else {
            tracing::warn!("invalid queued group admission rejected");
            continue;
        };
        if added != opened.p {
            tracing::warn!("invalid queued group admission rejected");
            continue;
        }
        if let Err(error) = super::revocation::require_admission(client, &opened, row.kind) {
            super::device_exchange::warn_failure(&error, 0, now_ms);
            continue;
        }
        // Every verified request uses the same note operation before admission policy branches.
        if let Err(error) =
            Box::pin(super::join_result::emit_inspection_note(parts, group, &row, &opened, now_ms))
                .await
        {
            tracing::debug!(%error, "generic join note deferred");
        }
        if super::ban_policy::banned(
            parts.store,
            &group.group_id,
            &super::join::credential_anchor(&opened.credential)?,
        )? {
            continue;
        }
        // Invite approval is an explicit admin action, never a background election.
        // Own-device requests still use the existing automatic admission path.
        if group.approval && row.kind == ramflux_crypto::large_group::JoinKind::Invite {
            continue;
        }
        if !election_ready(group, &roster, &opened, row.kind, now_ms)? {
            continue;
        }
        admit(
            client,
            parts,
            group,
            &row.key_package,
            &opened,
            row.kind,
            row.join_pk_id,
            now_ms,
            row.request_nonce,
        )
        .await?;
        return Ok(());
    }
    parts.store.put_group_merged(parts.mls, group)?;
    Ok(())
}

fn election_ready(
    group: &GroupRow,
    roster: &[super::store::RosterEntry],
    opened: &super::join::OpenedRoster,
    kind: ramflux_crypto::large_group::JoinKind,
    now_ms: u64,
) -> Result<bool, SdkError> {
    let own_anchor = roster
        .iter()
        .find(|entry| entry.p == super::display::our_p(&group.owner_seed))
        .map(|entry| entry.anchor.as_str());
    let target_anchor = super::join::credential_anchor(&opened.credential)?;
    let target_device = super::join::credential_device(&opened.credential)?;
    let sibling_removal = kind == ramflux_crypto::large_group::JoinKind::OwnDevice
        && roster
            .iter()
            .any(|entry| entry.anchor == target_anchor && entry.devices.contains(&target_device));
    if sibling_removal && own_anchor != Some(target_anchor.as_str()) {
        return Ok(false);
    }
    let candidates: Vec<ElectCandidate> = roster
        .iter()
        .filter(|entry| !sibling_removal || entry.anchor == target_anchor)
        .filter_map(|entry| {
            entry.leaf.map(|leaf| ElectCandidate {
                leaf,
                admin: entry.role == super::host::ROLE_ADMIN || entry.p == group.owner_p,
            })
        })
        .collect();
    let order = election_order(&group.group_id, group.epoch, &candidates)
        .map_err(|error| fail("internal", error.to_string()))?;
    let Some(position) = order.iter().position(|item| item.leaf == group.own_leaf) else {
        return Ok(false);
    };
    if now_ms
        < group.last_commit_ms.max(group.created_at_ms).saturating_add(election_delay_ms(position))
    {
        return Ok(false);
    }
    Ok(true)
}

pub(super) async fn put_welcome(
    parts: &Parts<'_>,
    group: &GroupRow,
    welcome: &[u8],
    now_ms: u64,
) -> Result<[u8; 32], SdkError> {
    let blob_ref = *blake3::hash(welcome).as_bytes();
    let total_bytes = u64::try_from(welcome.len()).map_err(|_| fail("bad_request", "welcome"))?;
    let total = chunk_count(total_bytes)?;
    let mut secrets =
        take(parts.store, group, &parts.root, TokenBucket::Commit, 1, now_ms, &group.owner_seed)
            .await?;
    let token = secrets.pop().ok_or_else(|| fail("rate_limited", "commit"))?;
    let bind = op_bind("blob.put", &group.group_id, &blob_put_body(&blob_ref, total, total_bytes));
    let bound = token.bind(&bind).to_bytes();
    let chunk_len = u64::try_from(CHUNK_BYTES).map_err(|_| fail("internal", "chunk"))?;
    for idx in 0..total {
        let start = usize::try_from(u64::from(idx).saturating_mul(chunk_len))
            .map_err(|_| fail("internal", "chunk"))?;
        let end = start.saturating_add(CHUNK_BYTES).min(welcome.len());
        let chunk = welcome.get(start..end).ok_or_else(|| fail("internal", "chunk"))?;
        let auth: &[u8] = if idx == 0 { &bound } else { &[] };
        let body = blob_put_chunk(&blob_ref, idx, total, total_bytes, auth, chunk);
        let reply = member_op(
            &group.host_node_id,
            super::session::MemberContext { root: &parts.root, store: parts.store },
            group.group_id,
            "blob.put",
            &body,
            || open_frame(parts.store, group, &parts.root, now_ms, &group.owner_seed),
        )
        .await?;
        if reply.status != "ok" {
            return Err(fail(status_code(&reply.status), reply.status));
        }
    }
    Ok(blob_ref)
}

fn four(mut secrets: Vec<TokenSecret>) -> Result<[TokenSecret; 4], SdkError> {
    if secrets.len() != 4 {
        return Err(fail("rate_limited", "commit"));
    }
    let d = secrets.pop().ok_or_else(|| fail("rate_limited", "commit"))?;
    let c = secrets.pop().ok_or_else(|| fail("rate_limited", "commit"))?;
    let b = secrets.pop().ok_or_else(|| fail("rate_limited", "commit"))?;
    let a = secrets.pop().ok_or_else(|| fail("rate_limited", "commit"))?;
    Ok([a, b, c, d])
}

fn dummy_token(te: u32, mark: u8) -> Token {
    let mut input = [0u8; 32];
    if let Some(slot) = input.first_mut() {
        *slot = mark;
    }
    Token { te, input, tag: [0; 32] }
}

pub(super) fn dummy_commits(te: u32) -> [Token; 4] {
    [dummy_token(te, 1), dummy_token(te, 2), dummy_token(te, 3), dummy_token(te, 4)]
}

pub(super) fn blank_commit_header(group: &GroupRow, post_id: [u8; 16]) -> EnvHeader {
    let auth = if group.admin {
        EnvAuth::AdminSig([0; 64])
    } else {
        EnvAuth::CommitTokens(dummy_commits(group.te))
    };
    let mut header = header_of(
        group,
        EnvKind::Commit,
        post_id,
        auth,
        Vec::new(),
        None,
        None,
        [[0; 16]; TAG_SLOTS],
    );
    // Policy preparation decodes this header before the final signature or
    // tokens are bound. Keep the placeholder structurally valid at that point.
    header.bucket = (!group.admin).then_some(TokenBucket::Commit);
    header
}

fn header_of(
    group: &GroupRow,
    kind: EnvKind,
    post_id: [u8; 16],
    auth: EnvAuth,
    added_p: Vec<[u8; 32]>,
    welcome_ref: Option<[u8; 32]>,
    del_hash: Option<[u8; 32]>,
    tags: [[u8; 16]; TAG_SLOTS],
) -> EnvHeader {
    let added_nonces = vec![[0; 16]; added_p.len()];
    EnvHeader {
        group_id: group.group_id,
        authority_hash: group.authority_hash,
        ban_set_hash: group.ban_set_hash,
        revoke_ban_ids: Vec::new(),
        lifecycle: ramflux_crypto::large_group::Lifecycle::None,
        kind,
        epoch: group.epoch,
        post_id,
        bucket: kind.token_bucket(),
        tags,
        del_hash,
        blob_ref: None,
        welcome_ref,
        added_p,
        added_nonces,
        removed: Vec::new(),
        join_pk_new: None,
        auth,
    }
}

pub(crate) fn assign_added_leaves(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    added: &[[u8; 32]],
) -> Result<(), SdkError> {
    if added.is_empty() {
        return Ok(());
    }
    let status = parts.mls.status(group_id).map_err(SdkError::from)?;
    let mut rows = parts.store.roster(group_id)?;
    for p in added {
        let leaf = status
            .members
            .iter()
            .find(|member| member.pseudonym_pk == Some(*p))
            .map(|member| member.leaf)
            .ok_or_else(|| fail("policy_rejected", "added leaf absent"))?;
        if let Some(row) = rows.iter_mut().find(|row| row.p == *p) {
            row.leaf = Some(leaf);
        } else {
            return Err(fail("policy_rejected", "added roster absent"));
        }
    }
    parts.store.put_roster(group_id, &rows)
}

pub(crate) fn padded(raw: Vec<u8>) -> Result<Vec<u8>, SdkError> {
    let len =
        post_padded_len(raw.len()).ok_or_else(|| fail("bad_request", "post exceeds 64 KiB"))?;
    let mut out = raw;
    out.resize(len, 0);
    Ok(out)
}

fn join_key_known(
    group: &GroupRow,
    retired: &[RetiredJoinSk],
    join_pk_id: &[u8; 32],
    now_ms: u64,
) -> bool {
    if *blake3::hash(&group.join_pk).as_bytes() == *join_pk_id {
        return true;
    }
    let day = 24 * 60 * 60 * 1000;
    retired.iter().any(|row| {
        now_ms.saturating_sub(row.retired_at_ms) <= day
            && *blake3::hash(&row.join_pk).as_bytes() == *join_pk_id
    })
}

pub(crate) fn open_with_keys(
    group: &GroupRow,
    retired: &[RetiredJoinSk],
    sealed: &[u8],
    now_ms: u64,
) -> Result<Vec<u8>, SdkError> {
    if ramflux_crypto::X25519KeyPair::from_seed(group.join_sk).public == group.join_pk
        && let Ok(plain) = open_sealed(&group.join_sk, sealed)
    {
        return Ok(plain);
    }
    let day = 24 * 60 * 60 * 1000;
    for row in retired {
        if now_ms.saturating_sub(row.retired_at_ms) > day {
            continue;
        }
        if let Ok(plain) = open_sealed(&row.join_sk, sealed) {
            return Ok(plain);
        }
    }
    Err(fail("host_unusual", "join key"))
}

pub(crate) fn parse_pending(
    bytes: &[u8],
    group_id: &[u8; 32],
) -> Result<Vec<QueuedJoin>, SdkError> {
    let mut dec = LgReader::new(bytes);
    let count = dec.u32().map_err(|error| fail("bad_request", error.to_string()))?;
    if count > 200 {
        return Err(fail("bad_request", "pending"));
    }
    let mut rows = Vec::new();
    for _ in 0..count {
        let p = read_fixed::<32>(&mut dec)?;
        let _queue = dec.u8().map_err(|error| fail("bad_request", error.to_string()))?;
        let kind = ramflux_crypto::large_group::JoinKind::from_code(
            dec.u8().map_err(|error| fail("bad_request", error.to_string()))?,
        )
        .map_err(|error| fail("bad_request", error.to_string()))?;
        let join_pk_id = read_fixed::<32>(&mut dec)?;
        let key_package = read_var(&mut dec, 16 * 1024)?.to_vec();
        let sealed = read_var(&mut dec, 16 * 1024)?.to_vec();
        let requested_at = dec.u64().map_err(|error| fail("bad_request", error.to_string()))?;
        let expires_at = dec.u64().map_err(|error| fail("bad_request", error.to_string()))?;
        if expires_at < requested_at {
            return Err(fail("bad_request", "pending request lifetime"));
        }
        let request_nonce = read_fixed(&mut dec)?;
        let reply_hpke_pk = read_fixed(&mut dec)?;
        let request_signature = read_fixed(&mut dec)?;
        let request_hash = read_fixed(&mut dec)?;
        let receipt = read_var(&mut dec, 2048)?;
        let outcome = if receipt.is_empty() {
            None
        } else {
            Some(
                ramflux_crypto::large_group::join_decision::JoinOutcomeReceipt::decode(receipt)
                    .map_err(|e| fail("policy_rejected", e.to_string()))?,
            )
        };
        let request = ramflux_crypto::large_group::JoinRequest {
            kind,
            key_package: key_package.clone(),
            auth: Vec::new(),
            join_pk_id,
            sealed: sealed.clone(),
            request_nonce,
            reply_hpke_pk,
            request_signature,
        };
        request
            .verify(group_id, &p)
            .map_err(|_| fail("policy_rejected", "pending reply-key signature"))?;
        if request.request_hash(group_id) != request_hash {
            return Err(fail("policy_rejected", "pending request hash"));
        }
        rows.push(QueuedJoin {
            p,
            join_pk_id,
            key_package,
            sealed,
            kind,
            requested_at,
            expires_at,
            request_nonce,
            reply_hpke_pk,
            request_hash,
            outcome,
        });
    }
    finish_dec(&dec)?;
    Ok(rows)
}

pub(crate) async fn fetch_pending(
    parts: &Parts<'_>,
    group: &GroupRow,
) -> Result<Vec<QueuedJoin>, SdkError> {
    let signed = SignedReq::sign("join.pending", &group.group_id, &group.owner_seed, Vec::new());
    let reply = ident_call(
        &group.host_node_id,
        &parts.root,
        group.group_id,
        "join.pending",
        &signed.encode(),
    )
    .await?;
    if reply.status != "ok" {
        return Err(fail(status_code(&reply.status), reply.status));
    }
    parse_pending(&reply_bytes(&reply)?, &group.group_id)
}

/// State can exceed one frame (a full roster); ciphertext then lives in the host blob store.
pub(super) async fn publish_state(
    parts: &Parts<'_>,
    group: &GroupRow,
    plaintext: &[u8],
    now_ms: u64,
) -> Result<u64, SdkError> {
    const STATE_PLAIN_MAX: usize = 15 * 1024 * 1024;
    if plaintext.len() > STATE_PLAIN_MAX {
        return Err(fail("too_large", STATE_PLAIN_MAX.to_string()));
    }
    let mut one =
        take(parts.store, group, &parts.root, TokenBucket::Commit, 1, now_ms, &group.owner_seed)
            .await?;
    let token = one.pop().ok_or_else(|| fail("rate_limited", "commit"))?;
    let mut header = header_of(
        group,
        EnvKind::State,
        random_bytes()?,
        EnvAuth::Token(token.bind(&[0; 32])),
        Vec::new(),
        None,
        None,
        [[0; 16]; TAG_SLOTS],
    );
    let aad = header.aad_bytes();
    let output =
        parts.mls.send(&group.group_id, plaintext, &aad)?.commit_plain().map_err(kv_err)?;
    let payload = if output.message.len() > CHUNK_BYTES {
        header.blob_ref = Some(put_welcome(parts, group, &output.message, now_ms).await?);
        Vec::new()
    } else {
        output.message
    };
    header.auth = EnvAuth::Token(token.bind(&header.bind_hash(&payload)));
    let bytes = Envelope { header, payload }.encode();
    remember_outbox(parts.store, group, bytes.clone(), "state", now_ms)?;
    let result = submit(parts, group, &bytes, "commit", now_ms).await?;
    parts.store.clear_outbox(&group.group_id)?;
    Ok(result.log_seq)
}

pub(super) async fn fetch_request(
    parts: &Parts<'_>,
    group: &GroupRow,
    request_id: &str,
) -> Result<QueuedJoin, SdkError> {
    let p: [u8; 32] = super::host::b64_fixed(request_id)?;
    let request = SignedReq::sign("join.pending", &group.group_id, &group.owner_seed, p.to_vec());
    let reply = ident_call(
        &group.host_node_id,
        &parts.root,
        group.group_id,
        "join.pending",
        &request.encode(),
    )
    .await?;
    if reply.status == "not_found" {
        return Err(fail("request_not_found", request_id));
    }
    if reply.status != "ok" {
        return Err(fail(status_code(&reply.status), reply.status));
    }
    let row = parse_pending(&reply_bytes(&reply)?, &group.group_id)?
        .into_iter()
        .find(|r| r.p == p)
        .ok_or_else(|| fail("request_not_found", request_id))?;
    if let Some(receipt) = &row.outcome {
        let genesis =
            Genesis::decode(&group.genesis).map_err(|e| fail("policy_rejected", e.to_string()))?;
        receipt
            .verify(&genesis.host_head_pk)
            .map_err(|e| fail("policy_rejected", e.to_string()))?;
        if receipt.group_id != group.group_id
            || receipt.pending_p != row.p
            || receipt.request_nonce != row.request_nonce
            || receipt.request_hash != row.request_hash
        {
            return Err(fail("policy_rejected", "request decision binding"));
        }
        let state = match receipt.decision {
            ramflux_crypto::large_group::join_decision::JoinDecision::Joined { .. } => "joined",
            ramflux_crypto::large_group::join_decision::JoinDecision::Refused { .. } => "refused",
            ramflux_crypto::large_group::join_decision::JoinDecision::Cancelled { .. } => {
                "cancelled"
            }
            ramflux_crypto::large_group::join_decision::JoinDecision::Expired { .. } => "expired",
            ramflux_crypto::large_group::join_decision::JoinDecision::Dissolved { .. } => {
                "group_dissolved"
            }
        };
        return Err(fail("request_decided", state));
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::{departure_label, keep_history_seq};

    #[test]
    fn left_and_removed_are_distinct_and_a_member_is_neither() {
        assert_eq!(departure_label(false, false), Some("left"));
        assert_eq!(departure_label(false, true), Some("removed"));
        assert_eq!(departure_label(true, true), Some("removed"), "test: a ban is removal");
        assert_eq!(departure_label(true, false), None);
    }

    #[test]
    fn departed_history_stops_at_the_leave_position() {
        assert!(keep_history_seq(true, 4, 1, 4), "test: the leave row stays");
        assert!(!keep_history_seq(true, 5, 1, 4), "test: a later row is hidden");
        assert!(!keep_history_seq(true, 0, 1, 4), "test: a row under the floor is hidden");
        assert!(keep_history_seq(false, 9, 1, 4), "test: a current member is not capped");
    }
}
