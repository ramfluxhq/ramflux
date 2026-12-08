// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Atomic all-device Ban removal, ordered unban, and the corresponding local undo.

use super::{
    Parts, admin,
    ban_evidence::reject,
    ban_policy, commit, display, host, presentation, roster,
    store::{GroupRow, RosterEntry, Store},
};
use crate::SdkError;
use ramflux_crypto::large_group::{
    EnvAuth, EnvHeader, EnvKind, Envelope, LogView, MAX_REMOVED, Removal, RemoveGround,
    sign_envelope,
};
use ramflux_mls::CommitMeta;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const UNDO: &str = "rf/lg/ban-undo";
const PENDING_BLOB: &str = "rf/lg/ban-upload";
const UPLOADED: &str = "rf/lg/ban-uploaded";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Undo {
    seq: u64,
    id: [u8; 16],
    previous_hash: [u8; 32],
    roster: Vec<RosterEntry>,
    admissions: Vec<roster::Admission>,
    join_pk: Vec<u8>,
    join_sk: [u8; 32],
}

pub(super) fn remember_undo(
    store: &Store,
    group: &GroupRow,
    entry: &LogView,
    before: &[RosterEntry],
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    let removed: Vec<_> =
        before.iter().filter(|row| header.removed.iter().any(|r| r.p == row.p)).cloned().collect();
    let admissions = removed
        .iter()
        .map(|r| roster::admission(store, &group.group_id, &r.p))
        .collect::<Result<Vec<_>, _>>()?;
    let bytes = serde_json::to_vec(&Undo {
        seq: entry.seq,
        id: header.post_id,
        previous_hash: header.ban_set_hash,
        roster: removed,
        admissions,
        join_pk: group.join_pk.clone(),
        join_sk: group.join_sk,
    })
    .map_err(reject)?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(host::fail("ban_capacity", "bounded Ban undo bytes"));
    }
    store.write_bytes(UNDO, &group.group_id, bytes)
}

pub(super) async fn remove(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    anchor: &str,
    now_ms: u64,
) -> Result<u64, SdkError> {
    ramflux_crypto::custody::validate_native_account_anchor(anchor).map_err(reject)?;
    super::apply::apply(parts, &group.group_id, now_ms).await?;
    *group = commit::load_group(parts.store, &group.group_id)?;
    super::ownership::require_active(group)?;
    admin::require_admin(group)?;
    ban_policy::require_ready(parts.store, &group.group_id)?;
    let before = parts.store.roster(&group.group_id)?;
    let targets: Vec<_> =
        before.iter().filter(|r| r.anchor == anchor && r.leaf.is_some()).collect();
    if targets.is_empty() {
        return Err(host::fail("member_not_found", "verified target anchor"));
    }
    if targets.iter().any(|r| r.p == group.owner_p) {
        return Err(host::fail("owner_protected", "owner anchor"));
    }
    if targets.len() > MAX_REMOVED {
        return Err(host::fail("too_many_devices", MAX_REMOVED.to_string()));
    }
    if targets.iter().any(|row| row.leaf == Some(group.own_leaf)) {
        return Err(host::fail(
            "policy_rejected",
            "another administrator must commit a ban of this anchor",
        ));
    }
    if parts.store.outbox(&group.group_id)?.is_some() {
        return Err(host::fail("queued", "pending group submission"));
    }
    let leaves = targets
        .iter()
        .map(|r| r.leaf.ok_or_else(|| reject("ban leaf")))
        .collect::<Result<Vec<_>, _>>()?;
    // Includes the entire current encrypted-roster body, not just the new evidence record.
    let snapshot_bytes = roster::snapshot_body(parts.store, group)?.len();
    let mut header = admin::blank_header(group, EnvKind::Commit, host::random_bytes()?);
    header.removed =
        targets.iter().map(|r| Removal { p: r.p, ground: RemoveGround::Ban }).collect();
    let binding_bytes = super::ban_evidence::binding_size(parts.store, group, &header)?;
    let receipt_bytes =
        ramflux_crypto::large_group::BanReceipt::encoded_len_for_removed(targets.len())
            .map_err(reject)?;
    ban_policy::preflight(
        parts.store,
        group,
        anchor,
        binding_bytes,
        receipt_bytes,
        snapshot_bytes,
    )?;
    header.join_pk_new = Some(super::rotation::prepare(parts, group, now_ms)?);
    let envelope = prepare_commit(parts, group, header, &leaves, now_ms)?;
    let bytes = envelope.encode();
    ensure_upload(parts, group, &envelope.header, now_ms).await?;
    let receipt = commit::submit(parts, group, &bytes, "commit", now_ms).await?;
    verify_acceptance(group, &envelope, &receipt)?;
    // Keep the staged commit/outbox until ordinary ordered replay reaches this entry. That
    // path joins MLS, anchor policy, captured subjects and cursor in the same transaction.
    // A lost read leaves the outbox as a mutation barrier and is recovered after restart.
    if let Err(error) = super::apply::apply(parts, &group.group_id, now_ms).await {
        tracing::warn!(%error, "accepted ban awaiting ordered projection");
    } else {
        *group = commit::load_group(parts.store, &group.group_id)?;
        if group.applied_seq >= receipt.log_seq {
            if let Err(error) = super::rotation::publish(parts, group, now_ms).await {
                tracing::warn!(%error, "committed ban join-key publication remains due");
            } else if let Err(error) = roster::publish_snapshot(parts, group, now_ms).await {
                tracing::warn!(%error, "committed ban snapshot remains due");
            }
        }
    }
    Ok(receipt.log_seq)
}

fn prepare_commit(
    parts: &Parts<'_>,
    group: &GroupRow,
    mut header: EnvHeader,
    leaves: &[u32],
    now_ms: u64,
) -> Result<Envelope, SdkError> {
    let aad = header.aad_bytes();
    roster::prepare(parts.store, &header)?;
    let staged = parts.mls.remove_many_with(&group.group_id, leaves, CommitMeta { aad: &aad })?;
    let output = staged.output();
    if output.epoch != group.epoch {
        return Err(reject("ban commit epoch"));
    }
    if output.message.len() > ramflux_mls::MAX_MLS_MESSAGE_BYTES {
        return Err(reject("ban commit byte bound"));
    }
    let large = output.message.len() > host::CHUNK_BYTES;
    let payload = if large {
        header.blob_ref = Some(*blake3::hash(&output.message).as_bytes());
        Vec::new()
    } else {
        output.message.clone()
    };
    header.auth = EnvAuth::AdminSig(sign_envelope(&group.owner_seed, &header, &payload));
    header.check().map_err(reject)?;
    let envelope = Envelope { header, payload };
    let pending = parts.store.staging();
    if large {
        pending.write_bytes(PENDING_BLOB, &group.group_id, output.message.clone())?;
    }
    commit::remember_outbox(&pending, group, envelope.encode(), "commit", now_ms)?;
    pending.commit_staged(parts.mls, &group.group_id, staged)?;
    Ok(envelope)
}

pub(super) async fn ensure_upload(
    parts: &Parts<'_>,
    group: &GroupRow,
    header: &EnvHeader,
    now_ms: u64,
) -> Result<(), SdkError> {
    let Some(expected) = header.blob_ref else {
        return Ok(());
    };
    let bytes = parts
        .store
        .read_bytes(PENDING_BLOB, &group.group_id, ramflux_mls::MAX_MLS_MESSAGE_BYTES)?
        .ok_or_else(|| reject("pending ban upload is missing"))?;
    if blake3::hash(&bytes).as_bytes() != &expected {
        return Err(reject("pending ban upload digest"));
    }
    if parts.store.read::<[u8; 32]>(UPLOADED, &group.group_id)? == Some(expected) {
        return Ok(());
    }
    let actual = commit::put_welcome(parts, group, &bytes, now_ms).await?;
    if actual != expected {
        return Err(reject("ban upload receipt digest"));
    }
    parts.store.write(UPLOADED, &group.group_id, &expected)
}

pub(super) fn clear_prepared_blob(store: &Store, gid: &[u8; 32]) -> Result<(), SdkError> {
    store.remove(PENDING_BLOB, gid)?;
    store.remove(UPLOADED, gid)
}

fn verify_acceptance(
    group: &GroupRow,
    envelope: &Envelope,
    receipt: &commit::AppendReceipt,
) -> Result<(), SdkError> {
    let evidence =
        ramflux_crypto::large_group::BanReceipt::decode(&receipt.ban_receipt).map_err(reject)?;
    let genesis = ramflux_crypto::large_group::Genesis::decode(&group.genesis).map_err(reject)?;
    evidence.verify(&genesis.host_head_pk, &group.group_id).map_err(reject)?;
    if evidence.body.ban_id != envelope.header.post_id
        || evidence.body.ban_log_seq != receipt.log_seq
        || evidence.body.authority_hash != envelope.header.authority_hash
        || evidence.body.removed_p
            != envelope.header.removed.iter().map(|row| row.p).collect::<Vec<_>>()
        || evidence.body.accepted_entry_hash
            != envelope.chain_hash(receipt.appended_at_ms, receipt.log_seq)
    {
        return Err(reject("accepted ban receipt binding"));
    }
    Ok(())
}

pub(super) async fn unban(
    parts: &Parts<'_>,
    gid: &[u8; 32],
    anchor: &str,
    now_ms: u64,
) -> Result<Option<u64>, SdkError> {
    ramflux_crypto::custody::validate_native_account_anchor(anchor).map_err(reject)?;
    super::apply::apply(parts, gid, now_ms).await?;
    let mut group = commit::load_group(parts.store, gid)?;
    super::ownership::require_active(&group)?;
    admin::require_admin(&group)?;
    let mut ids = ban_policy::active_for(parts.store, gid, anchor)?;
    if ids.is_empty() {
        return Ok(None);
    }
    ids.sort_unstable();
    let body = json!({"kind":"unban","anchor":anchor}).to_string().into_bytes();
    let seq = admin::admin_state_revoking(parts, &mut group, &body, ids, now_ms).await?;
    super::apply::apply(parts, gid, now_ms).await?;
    Ok(Some(seq))
}

pub(super) fn apply_unban(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &LogView,
    sender_leaf: u32,
    value: &Value,
) -> Result<(), SdkError> {
    let anchor =
        value.get("anchor").and_then(Value::as_str).ok_or_else(|| reject("unban anchor"))?;
    // Canonical anchor parsing prevents alternate text from creating duplicate policy keys.
    ramflux_crypto::custody::validate_native_account_anchor(anchor).map_err(reject)?;
    let rows = parts.store.roster(&group.group_id)?;
    let by = rows
        .iter()
        .find(|r| {
            r.leaf == Some(sender_leaf) && (r.p == group.owner_p || r.role == host::ROLE_ADMIN)
        })
        .ok_or_else(|| reject("unban authority"))?;
    let EnvAuth::AdminSig(signature) = &entry.envelope.header.auth else {
        return Err(reject("unban signature"));
    };
    ramflux_crypto::large_group::verify_envelope_sig(
        &by.p,
        &entry.envelope.header,
        if entry.envelope.header.blob_ref.is_some() { &[] } else { &entry.envelope.payload },
        signature,
    )
    .map_err(reject)?;
    let mut expected = ban_policy::active_for(parts.store, &group.group_id, anchor)?;
    expected.sort_unstable();
    if expected.is_empty() || expected != entry.envelope.header.revoke_ban_ids {
        return Err(reject("unban must revoke all active identifiers of the anchor"));
    }
    let subjects = ban_policy::revoke(parts.store, group, &expected)?;
    clear_undo(parts.store, &group.group_id)?;
    let changes: Vec<_> =
        subjects.iter().map(|s| presentation::change(s, group, "unbanned")).collect();
    presentation::membership(
        parts.store,
        group,
        entry,
        &changes,
        Some(&presentation::member(by, group)),
    )
}

pub(super) fn undo(parts: &Parts<'_>, group: &mut GroupRow, seq: u64) -> Result<(), SdkError> {
    let Some(undo) = parts.store.read::<Undo>(UNDO, &group.group_id)? else {
        return Ok(());
    };
    if undo.seq != seq {
        return Ok(());
    }
    ban_policy::revoke(parts.store, group, &[undo.id])?;
    if group.ban_set_hash != undo.previous_hash {
        return Err(reject("void ban prefix changed"));
    }
    let mut rows = parts.store.roster(&group.group_id)?;
    for row in undo.roster {
        rows.retain(|r| r.p != row.p);
        rows.push(row);
    }
    parts.store.put_roster(&group.group_id, &rows)?;
    for admission in undo.admissions {
        roster::remember(parts.store, &group.group_id, &admission)?;
    }
    group.join_pk = undo.join_pk;
    group.join_sk = undo.join_sk;
    group.removed = !rows.iter().any(|r| r.p == display::our_p(&group.owner_seed));
    group.member = !group.removed;
    parts.store.write("rf/lg/rewind-owner", &group.group_id, &seq)?;
    parts.store.remove(UNDO, &group.group_id)
}

pub(super) fn authenticated(
    group: &GroupRow,
    entry: &LogView,
    context: &ramflux_mls::group::AuthenticatedCommit,
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    if !header.removed.iter().any(|r| r.ground == RemoveGround::Ban) {
        return Ok(());
    }
    let ramflux_mls::MemberIdentity::Pseudonym { pseudonym_pk } = &context.committer else {
        return Err(reject("ban committer credential"));
    };
    let EnvAuth::AdminSig(signature) = &header.auth else {
        return Err(reject("ban committer signature"));
    };
    if context.aad != header.aad_bytes()
        || !context.added.is_empty()
        || context.removed.len() != header.removed.len()
        || header.authority_hash != group.authority_hash
    {
        return Err(reject("authenticated ban context"));
    }
    ramflux_crypto::large_group::verify_envelope_sig(
        pseudonym_pk,
        header,
        if header.blob_ref.is_some() { &[] } else { &entry.envelope.payload },
        signature,
    )
    .map_err(reject)
}

pub(super) fn clear_undo(store: &Store, gid: &[u8; 32]) -> Result<(), SdkError> {
    store.remove(UNDO, gid)?;
    store.remove(ramflux_mls::group::undo::OWNER_UNDO_LABEL, gid)
}

pub(super) fn clear_projection_undo(store: &Store, gid: &[u8; 32]) -> Result<(), SdkError> {
    super::ban_policy::clear_candidate(store, gid)?;
    store.remove(UNDO, gid)
}
