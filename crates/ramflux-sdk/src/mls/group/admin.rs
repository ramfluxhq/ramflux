// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Leave, remove, ban, role, settings, void, and the pending-join desk.
//! Ident bodies are the ones `large_group` already decodes. No second op.

#![allow(clippy::too_many_arguments)]

use ramflux_crypto::large_group::{
    EnvAuth, EnvHeader, EnvKind, Envelope, LgWriter, Removal, RemoveGround, SignedReq, TAG_SLOTS,
    TokenBucket, sign_envelope, void_payload,
};
use ramflux_mls::CommitMeta;
use serde_json::{Value, json};

use super::Parts;
use super::commit::{self, require_member};
use super::display::our_p;
use super::host::{b64, fail, random_bytes};
use super::join::{self, parse_opened, roster_checks};
use super::routes;
use super::session::{ident_call, reply_bytes};
use super::store::{GroupRow, RosterEntry};
use crate::SdkError;

pub(crate) async fn leave(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    now_ms: u64,
) -> Result<(), SdkError> {
    let mut group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    if our_p(&group.owner_seed) == group.owner_p {
        return Err(fail("owner_protected", "owner"));
    }
    routes::delete_route(parts, &group).await?;
    let p = our_p(&group.owner_seed);
    let envelope = signed_plain(&group, EnvKind::Leave, p.as_ref(), false)?;
    let reply =
        ident_call(&group.host_node_id, &parts.root, group.group_id, "leave", &envelope).await?;
    if reply.status != "ok" {
        return Err(host_error(
            &reply.status,
            reply.retry_at_ms,
            group.log_seq,
            "admin",
            Some(now_ms),
        ));
    }
    let receipt = commit::parse_receipt(&reply_bytes(&reply)?)?;
    let pending = parts.store.staging();
    let subject = super::presentation::subject(&pending, &group, &p)?;
    pending.service(
        &group,
        super::presentation::ServiceRow {
            log_seq: receipt.log_seq,
            appended_at: receipt.appended_at_ms,
            kind: "membership".to_owned(),
            body: json!({"changes":[super::presentation::change(&subject,&group,"left")]}),
        },
    )?;
    group.member = false;
    super::media::fence_unpublished(&pending, &group.group_id)?;
    group.log_seq = group.log_seq.max(receipt.log_seq);
    pending.put_group_progress(&group)?;
    pending.commit_projection()?;
    crate::mls::epoch_event::emit(&group.group_id, parts.mls);
    let _ = stage_leave_proposal(parts, &group, now_ms).await;
    Ok(())
}

pub(crate) async fn remove(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    anchor: &str,
    ban: bool,
    now_ms: u64,
) -> Result<u64, SdkError> {
    let mut group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    require_admin(&group)?;
    let entry = find_anchor(parts, group_id, anchor)?;
    if entry.p == group.owner_p {
        return Err(fail("owner_protected", "owner"));
    }
    let leaf = entry.leaf.ok_or_else(|| fail("bad_request", "leaf index is not stored"))?;
    let seq = admin_remove(parts, &mut group, entry.p, leaf, now_ms).await?;
    if ban {
        let mut bans = parts.store.bans(group_id)?;
        if !bans.contains(&entry.p) {
            bans.push(entry.p);
            parts.store.put_bans(group_id, &bans)?;
        }
        let body = json!({ "kind": "ban", "p": b64(&entry.p) }).to_string().into_bytes();
        let _ = admin_state(parts, &mut group, &body, now_ms).await;
    }
    drop_roster(parts, group_id, &entry.p)?;
    Ok(seq)
}

pub(crate) async fn set_role(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    anchor: &str,
    role: &str,
    now_ms: u64,
) -> Result<u64, SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    let (action, required) = match role {
        "admin" => {
            if our_p(&group.owner_seed) != group.owner_p {
                return Err(fail("not_admin", "owner"));
            }
            (1u8, "owner")
        }
        "member" => {
            require_admin(&group)?;
            (2u8, "admin")
        }
        _ => return Err(fail("bad_request", "role")),
    };
    let entry = find_anchor(parts, group_id, anchor)?;
    if entry.p == group.owner_p {
        return Err(fail("owner_protected", "owner"));
    }
    let mut body = LgWriter::default();
    body.u8(action).fixed(&entry.p);
    let signed = SignedReq::sign("admin", &group.group_id, &group.owner_seed, body.finish());
    let reply =
        ident_call(&group.host_node_id, &parts.root, group.group_id, "admin", &signed.encode())
            .await?;
    if reply.status != "ok" {
        return Err(host_error(
            &reply.status,
            reply.retry_at_ms,
            group.log_seq,
            required,
            Some(now_ms),
        ));
    }
    let seq = receipt_seq(&reply_bytes(&reply)?).unwrap_or(group.log_seq.saturating_add(1));
    let role_u8 = if action == 1 { super::host::ROLE_ADMIN } else { super::host::ROLE_MEMBER };
    let mut rows = parts.store.roster(group_id)?;
    if let Some(row) = rows.iter_mut().find(|row| row.p == entry.p) {
        row.role = role_u8;
    }
    parts.store.put_roster(group_id, &rows)?;
    own_role(parts, &group, &entry, role, seq, &signed.encode())?;
    Ok(seq)
}

pub(crate) async fn set_named(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    name: Option<&str>,
    approval: Option<bool>,
    now_ms: u64,
) -> Result<u64, SdkError> {
    let mut group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    require_admin(&group)?;
    if name.is_none() && approval.is_none() {
        return Err(fail("bad_request", "settings"));
    }
    let body = json!({ "kind": "settings", "name": name, "approval": approval }).to_string();
    let seq = admin_state(parts, &mut group, body.as_bytes(), now_ms).await?;
    if let Some(name) = name {
        group.name = name.to_owned();
    }
    if let Some(approval) = approval {
        group.approval = approval;
    }
    group.log_seq = group.log_seq.max(seq);
    parts.store.put_group_merged(parts.mls, &group)?;
    Ok(seq)
}

pub(crate) async fn void_head(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    log_seq: u64,
) -> Result<u64, SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    require_admin(&group)?;
    let payload = void_payload(log_seq);
    let envelope = signed_plain(&group, EnvKind::Void, &payload, true)?;
    let reply =
        ident_call(&group.host_node_id, &parts.root, group.group_id, "void", &envelope).await?;
    if reply.status != "ok" {
        return Err(host_error(&reply.status, reply.retry_at_ms, group.log_seq, "admin", None));
    }
    Ok(reply.epoch.unwrap_or(group.epoch))
}

pub(crate) async fn requests(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    now_ms: u64,
) -> Result<Vec<Value>, SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    require_admin(&group)?;
    let queued = commit::fetch_pending(parts, &group).await?;
    let declined = parts.store.declined(group_id)?;
    let mut out = Vec::new();
    for row in queued {
        let id = b64(&row.p);
        if declined.iter().any(|item| item == &id) {
            continue;
        }
        let opened = open_row(parts, &group, &row, now_ms)?;
        let anchor = join::credential_anchor(&opened.credential)?;
        out.push(json!({
            "request_id": id,
            "anchor": anchor,
            "self_name": opened.self_name,
            "ai_flag": opened.ai_flag == 1,
            "requested_at": row.requested_at,
            "expires_at": row.expires_at,
        }));
    }
    Ok(out)
}

pub(crate) async fn approve(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    request_id: &str,
    now_ms: u64,
) -> Result<u64, SdkError> {
    let mut group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    require_admin(&group)?;
    let queued = commit::fetch_pending(parts, &group).await?;
    let row = queued
        .into_iter()
        .find(|row| b64(&row.p) == request_id)
        .ok_or_else(|| fail("request_not_found", request_id))?;
    if parts.store.bans(group_id)?.contains(&row.p) {
        return Err(fail("banned", String::new()));
    }
    let opened = open_row(parts, &group, &row, now_ms)?;
    if opened.p != row.p {
        return Err(fail("host_unusual", "roster p"));
    }
    roster_checks(&group.group_id, &opened, &row.join_pk_id)?;
    let added = ramflux_mls::key_package_signature_key(&row.key_package).map_err(SdkError::from)?;
    if added != opened.p {
        return Err(fail("host_unusual", "key package"));
    }
    let seq = commit::admit(
        parts,
        &mut group,
        &row.key_package,
        &opened,
        row.kind,
        row.join_pk_id,
        now_ms,
    )
    .await?;
    remember_opened(parts, group_id, &opened)?;
    Ok(seq)
}

pub(crate) async fn decline(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    request_id: &str,
) -> Result<(), SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    require_admin(&group)?;
    let queued = commit::fetch_pending(parts, &group).await?;
    if !queued.iter().any(|row| b64(&row.p) == request_id) {
        return Err(fail("request_not_found", request_id));
    }
    let mut rows = parts.store.declined(group_id)?;
    if !rows.iter().any(|item| item == request_id) {
        rows.push(request_id.to_owned());
    }
    parts.store.put_declined(group_id, &rows)
}

fn own_removal(
    parts: &Parts<'_>,
    group: &GroupRow,
    target: [u8; 32],
    log_seq: u64,
    appended_at: u64,
) -> Result<(), SdkError> {
    let roster = parts.store.roster(&group.group_id)?;
    let Some(subject) = roster.iter().find(|row| row.p == target) else {
        return Ok(());
    };
    let ours = our_p(&group.owner_seed);
    let by =
        roster.iter().find(|row| row.p == ours).map(|row| super::presentation::member(row, group));
    let change = super::presentation::change(subject, group, "removed");
    super::presentation::own_membership(
        parts.store,
        group,
        log_seq,
        appended_at,
        &[change],
        by.as_ref(),
    )
}

fn own_role(
    parts: &Parts<'_>,
    group: &GroupRow,
    subject: &RosterEntry,
    role: &str,
    log_seq: u64,
    signed: &[u8],
) -> Result<(), SdkError> {
    let roster = parts.store.roster(&group.group_id)?;
    let mut changed = super::presentation::change(subject, group, "role_changed");
    changed
        .as_object_mut()
        .ok_or_else(|| fail("internal", "membership change"))?
        .insert("role".to_owned(), json!(role));
    let ours = our_p(&group.owner_seed);
    let by =
        roster.iter().find(|row| row.p == ours).map(|row| super::presentation::member(row, group));
    let mut event =
        super::events::membership_event(&group.group_id, &json!([changed]), by.as_ref());
    event.log_seq = Some(log_seq);
    parts.store.queue_event(&group.group_id, event)?;
    super::presentation::remember_own_role(parts.store, &group.group_id, signed)
}

fn require_admin(group: &GroupRow) -> Result<(), SdkError> {
    if group.admin || our_p(&group.owner_seed) == group.owner_p {
        Ok(())
    } else {
        Err(fail("not_admin", "admin"))
    }
}

fn find_anchor(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    anchor: &str,
) -> Result<RosterEntry, SdkError> {
    parts
        .store
        .roster(group_id)?
        .into_iter()
        .find(|row| row.anchor == anchor)
        .ok_or_else(|| fail("bad_request", "anchor"))
}

fn host_error(
    status: &str,
    retry_at_ms: Option<u64>,
    head: u64,
    required: &'static str,
    now_ms: Option<u64>,
) -> SdkError {
    match status {
        "owner_unremovable" => fail("owner_protected", "owner"),
        "forbidden" | "unauthorized" => fail("not_admin", required),
        "stale" => fail("void_not_head", head.to_string()),
        "paced" => match retry_at_ms {
            Some(at) => fail("paced", at.to_string()),
            None => fail("paced", String::new()),
        },
        "quota" => fail("rate_limited", quota_detail(retry_at_ms, now_ms)),
        "leaf_cap" => fail("group_full", ramflux_crypto::large_group::LEAF_CAP.to_string()),
        other => fail(super::session::status_code(other), other),
    }
}

fn quota_detail(retry_at_ms: Option<u64>, now_ms: Option<u64>) -> String {
    match (retry_at_ms, now_ms) {
        (Some(at), Some(now)) => {
            let secs = at.saturating_sub(now).div_ceil(1000);
            format!("commit:{secs}")
        }
        _ => "commit".to_owned(),
    }
}

fn signed_plain(
    group: &GroupRow,
    kind: EnvKind,
    payload: &[u8],
    admin: bool,
) -> Result<Vec<u8>, SdkError> {
    let mut header = blank_header(group, kind, random_bytes()?);
    let sig = sign_envelope(&group.owner_seed, &header, payload);
    header.auth = if admin { EnvAuth::AdminSig(sig) } else { EnvAuth::PSig(sig) };
    header.check().map_err(|error| fail("internal", error.to_string()))?;
    Ok(Envelope { header, payload: payload.to_vec() }.encode())
}

fn blank_header(group: &GroupRow, kind: EnvKind, post_id: [u8; 16]) -> EnvHeader {
    EnvHeader {
        group_id: group.group_id,
        kind,
        epoch: group.epoch,
        post_id,
        bucket: None,
        tags: [[0u8; 16]; TAG_SLOTS],
        del_hash: None,
        blob_ref: None,
        welcome_ref: None,
        added_p: Vec::new(),
        removed: Vec::new(),
        join_pk_new: None,
        auth: EnvAuth::AdminSig([0; 64]),
    }
}

async fn admin_remove(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    target: [u8; 32],
    leaf: u32,
    now_ms: u64,
) -> Result<u64, SdkError> {
    remove_leaf(parts, group, target, leaf, RemoveGround::Admin, now_ms).await
}

pub(super) async fn remove_leaf(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    target: [u8; 32],
    leaf: u32,
    ground: RemoveGround,
    now_ms: u64,
) -> Result<u64, SdkError> {
    if parts.store.outbox(&group.group_id)?.is_some() {
        return Err(fail("queued", "pending group submission"));
    }
    let secrets = if group.admin {
        None
    } else {
        Some(
            super::tokens::take(
                parts.store,
                group,
                &parts.root,
                TokenBucket::Commit,
                4,
                now_ms,
                &group.owner_seed,
            )
            .await?,
        )
    };
    let rotated = super::rotation::prepare(parts, group, now_ms)?;
    let mut header = blank_header(group, EnvKind::Commit, random_bytes()?);
    header.removed = vec![Removal { p: target, ground }];
    header.join_pk_new = Some(rotated);
    let aad = header.aad_bytes();
    super::roster::prepare(parts.store, &header)?;
    let output = parts
        .mls
        .remove_with(&group.group_id, leaf, CommitMeta { aad: &aad })
        .map_err(SdkError::from)?
        .commit_plain()
        .map_err(super::host::kv_err)?;
    if output.epoch != group.epoch {
        commit::discard_quiet(parts, &group.group_id);
        return Err(fail("internal", "commit epoch"));
    }
    header.auth = if group.admin {
        EnvAuth::AdminSig(sign_envelope(&group.owner_seed, &header, &output.message))
    } else {
        let secrets = secrets.ok_or_else(|| fail("internal", "removal tokens"))?;
        let hash = header.bind_hash(&output.message);
        let tokens: Vec<_> = secrets.iter().map(|secret| secret.bind(&hash)).collect();
        EnvAuth::CommitTokens(
            tokens.try_into().map_err(|_| fail("internal", "four removal tokens"))?,
        )
    };
    if let Err(error) = header.check() {
        commit::discard_quiet(parts, &group.group_id);
        return Err(fail("internal", error.to_string()));
    }
    let bytes = Envelope { header, payload: output.message }.encode();
    commit::remember_outbox(parts.store, group, bytes.clone(), "commit", now_ms)?;
    let receipt = commit::submit(parts, group, &bytes, "commit", now_ms).await?;
    let seq = receipt.log_seq;
    commit::merge_own(parts, group, now_ms)?;
    parts.store.clear_outbox(&group.group_id)?;
    own_removal(parts, group, target, seq, receipt.appended_at_ms)?;
    super::rotation::note_public(parts.store, group, rotated, receipt.appended_at_ms)?;
    group.last_commit_ms = now_ms;
    group.log_seq = group.log_seq.max(seq);
    drop_roster(parts, &group.group_id, &target)?;
    super::roster::prune(parts.store, &group.group_id, &[Removal { p: target, ground }])?;
    parts.store.put_group_merged(parts.mls, group)?;
    super::rotation::publish(parts, group, now_ms).await?;
    Ok(seq)
}

pub(super) async fn admin_state(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    plaintext: &[u8],
    now_ms: u64,
) -> Result<u64, SdkError> {
    let plain = commit::padded(plaintext.to_vec())?;
    let mut header = blank_header(group, EnvKind::State, random_bytes()?);
    let aad = header.aad_bytes();
    let output = parts
        .mls
        .send(&group.group_id, &plain, &aad)
        .map_err(SdkError::from)?
        .commit_plain()
        .map_err(super::host::kv_err)?;
    if output.epoch != header.epoch {
        return Err(fail("internal", "application epoch"));
    }
    let sig = sign_envelope(&group.owner_seed, &header, &output.message);
    header.auth = EnvAuth::AdminSig(sig);
    header.check().map_err(|error| fail("internal", error.to_string()))?;
    let mut plain_key = group.group_id.to_vec();
    plain_key.extend_from_slice(&header.post_id);
    parts.store.write("rf/lg/own-state", &plain_key, &plaintext)?;
    let bytes = Envelope { header, payload: output.message }.encode();
    commit::remember_outbox(parts.store, group, bytes.clone(), "state", now_ms)?;
    let reply =
        ident_call(&group.host_node_id, &parts.root, group.group_id, "submit", &bytes).await?;
    if reply.status != "ok" {
        parts.store.clear_outbox(&group.group_id)?;
        return Err(host_error(
            &reply.status,
            reply.retry_at_ms,
            group.log_seq,
            "admin",
            Some(now_ms),
        ));
    }
    let seq = receipt_seq(&reply_bytes(&reply)?)?;
    parts.store.note_accepted(&group.group_id, seq, &bytes)?;
    parts.store.clear_outbox(&group.group_id)?;
    let _ = now_ms;
    Ok(seq)
}

async fn stage_leave_proposal(
    parts: &Parts<'_>,
    group: &GroupRow,
    now_ms: u64,
) -> Result<(), SdkError> {
    let staged = parts.mls.leave(&group.group_id).map_err(SdkError::from)?;
    let output = staged.commit_plain().map_err(super::host::kv_err)?;
    let mut secrets = super::tokens::take(
        parts.store,
        group,
        &parts.root,
        TokenBucket::Commit,
        1,
        now_ms,
        &group.owner_seed,
    )
    .await?;
    let Some(secret) = secrets.pop() else {
        return Ok(());
    };
    let mut header = blank_header(group, EnvKind::Proposal, random_bytes()?);
    header.bucket = Some(TokenBucket::Commit);
    let hash = header.bind_hash(&output.message);
    header.auth = EnvAuth::Token(secret.bind(&hash));
    header.check().map_err(|error| fail("internal", error.to_string()))?;
    let envelope = Envelope { header, payload: output.message }.encode();
    let reply = super::session::member_op(
        &group.host_node_id,
        super::session::MemberContext { root: &parts.root, store: parts.store },
        group.group_id,
        "submit",
        &envelope,
        || commit::open_frame(parts.store, group, &parts.root, now_ms, &group.owner_seed),
    )
    .await?;
    if reply.status != "ok" {
        return Err(fail(super::session::status_code(&reply.status), reply.status));
    }
    Ok(())
}

fn open_row(
    parts: &Parts<'_>,
    group: &GroupRow,
    row: &commit::QueuedJoin,
    now_ms: u64,
) -> Result<join::OpenedRoster, SdkError> {
    let retired = parts.store.retired(&group.group_id)?;
    let plain = commit::open_with_keys(group, &retired, &row.sealed, now_ms)?;
    parse_opened(&plain)
}

fn remember_opened(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    opened: &join::OpenedRoster,
) -> Result<(), SdkError> {
    join::remember_roster(parts.store, group_id, opened)
}

fn drop_roster(parts: &Parts<'_>, group_id: &[u8; 32], p: &[u8; 32]) -> Result<(), SdkError> {
    let rows = parts.store.roster(group_id)?;
    let kept = rows.into_iter().filter(|row| row.p != *p).collect::<Vec<_>>();
    parts.store.put_roster(group_id, &kept)
}

fn receipt_seq(bytes: &[u8]) -> Result<u64, SdkError> {
    let mut dec = ramflux_crypto::large_group::LgReader::new(bytes);
    dec.u64().map_err(|error| fail("bad_request", error.to_string()))
}
