// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authority is evaluated at the entry's named prefix, never at a read page's final set.

use ramflux_crypto::large_group::{
    AuthorityChange, AuthorityLink, AuthorityState, EnvAuth, EnvKind, Genesis, Lifecycle, LogView,
    RoleRequest, SignedReq, host_head_verify, verify_envelope_sig,
};
use serde_json::json;

use super::{
    Parts, display, host, presentation,
    store::{GroupRow, Store},
};
use crate::SdkError;

fn rejected(error: impl std::fmt::Display) -> SdkError {
    host::fail("policy_rejected", error.to_string())
}

pub(super) fn state(
    group: &GroupRow,
    chain: &[Vec<u8>],
    at: Option<[u8; 32]>,
) -> Result<AuthorityState, SdkError> {
    let genesis = Genesis::decode(&group.genesis).map_err(rejected)?;
    if chain.len() > ramflux_crypto::large_group::AUTHORITY_LIMIT {
        return Err(rejected("authority proof bound"));
    }
    let mut state = AuthorityState::new(group.group_id, genesis.owner_p_pub);
    if at == Some(state.hash) {
        return Ok(state);
    }
    for bytes in chain {
        let link = AuthorityLink::decode(bytes).map_err(rejected)?;
        state.advance(&group.group_id, &link).map_err(rejected)?;
        if at == Some(state.hash) {
            return Ok(state);
        }
    }
    if at.is_some_and(|hash| hash != state.hash) {
        return Err(rejected("unknown authority prefix"));
    }
    Ok(state)
}

pub(super) fn current(store: &Store, group: &GroupRow) -> Result<AuthorityState, SdkError> {
    let chain: Vec<Vec<u8>> = store.read("rf/lg/admin-chain", &group.group_id)?.unwrap_or_default();
    state(group, &chain, Some(group.authority_hash))
}

pub(super) fn check_entry(
    store: &Store,
    group: &GroupRow,
    entry: &LogView,
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    let corrective = if header.kind == EnvKind::Void {
        let target = ramflux_crypto::large_group::parse_void_payload(&entry.envelope.payload)
            .map_err(rejected)?;
        corrective_void_prefix(store, group, target)? == Some(header.authority_hash)
    } else {
        false
    };
    if header.group_id != group.group_id
        || (header.authority_hash != group.authority_hash && !corrective)
    {
        return Err(rejected("entry authority prefix"));
    }
    if group.dissolved_seq.is_some() {
        return Err(host::fail("group_dissolved", "terminal group"));
    }
    super::ban_policy::check_prefix(store, group, entry)?;
    verify_position(store, group, entry)
}

fn verify_position(store: &Store, group: &GroupRow, entry: &LogView) -> Result<(), SdkError> {
    verify_head(group, entry)?;
    if entry.seq
        == group.applied_seq.checked_add(1).ok_or_else(|| rejected("apply cursor overflow"))?
    {
        let previous = store.read::<(u64, [u8; 32])>("rf/lg/head-cursor", &group.group_id)?;
        let expected = if group.applied_seq == 0 {
            Some([0; 32])
        } else {
            previous.filter(|(seq, _)| *seq == group.applied_seq).map(|(_, head)| head)
        };
        if expected != Some(entry.previous_head) {
            return Err(rejected("host head prefix"));
        }
    }
    Ok(())
}

pub(super) fn verify_head(group: &GroupRow, entry: &LogView) -> Result<(), SdkError> {
    let genesis = Genesis::decode(&group.genesis).map_err(rejected)?;
    host_head_verify(
        &genesis.host_head_pk,
        &group.group_id,
        entry.seq,
        &entry.head,
        &entry.host_sig,
    )
    .map_err(rejected)?;
    let hash = entry.entry_hash();
    if ramflux_crypto::large_group::next_head(&entry.previous_head, entry.seq, &hash) != entry.head
    {
        return Err(rejected("entry/head binding"));
    }
    Ok(())
}

fn advance(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &LogView,
    change: AuthorityChange,
) -> Result<AuthorityState, SdkError> {
    let link = AuthorityLink {
        previous_hash: group.authority_hash,
        change,
        log_seq: entry.seq,
        appended_at_ms: entry.appended_at_ms,
        entry_hash: entry.entry_hash(),
    };
    let mut authority = current(parts.store, group)?;
    authority.advance(&group.group_id, &link).map_err(rejected)?;
    // Preserve future proofs only as an un-applied cache. The accepted row is authoritative.
    let chain: Vec<Vec<u8>> =
        parts.store.read("rf/lg/admin-chain", &group.group_id)?.unwrap_or_default();
    let mut accepted = Vec::new();
    for bytes in chain {
        if AuthorityLink::decode(&bytes).map_err(rejected)?.log_seq < entry.seq {
            accepted.push(bytes);
        }
    }
    accepted.push(link.encode());
    parts.store.write("rf/lg/admin-chain", &group.group_id, &accepted)?;
    group.owner_p = authority.owner_p;
    group.authority_hash = authority.hash;
    group.admin = authority.role(&display::our_p(&group.owner_seed)) != 0;
    let mut roster = parts.store.roster(&group.group_id)?;
    for row in &mut roster {
        row.role = authority.role(&row.p);
    }
    parts.store.put_roster(&group.group_id, &roster)?;
    Ok(authority)
}

pub(super) fn role(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &LogView,
) -> Result<(), SdkError> {
    let signed = SignedReq::decode(&entry.envelope.payload).map_err(rejected)?;
    signed.verify("admin").map_err(rejected)?;
    let request = RoleRequest::decode(&signed.body).map_err(rejected)?;
    let EnvAuth::AdminSig(signature) = &entry.envelope.header.auth else {
        return Err(rejected("role envelope signature"));
    };
    verify_envelope_sig(&signed.p, &entry.envelope.header, &entry.envelope.payload, signature)
        .map_err(rejected)?;
    if signed.gid != group.group_id
        || request.operation_nonce != entry.envelope.header.post_id
        || request.expected_authority_hash != group.authority_hash
        || entry.envelope.header.epoch != group.epoch
    {
        return Err(rejected("role entry binding"));
    }
    let subject = presentation::subject(parts.store, group, &request.target_p)?;
    let author = presentation::subject(parts.store, group, &signed.p)?;
    let leaving: Vec<[u8; 32]> =
        parts.store.read("rf/lg/leaves", &group.group_id)?.unwrap_or_default();
    if subject.leaf.is_none()
        || author.leaf.is_none()
        || leaving.contains(&subject.p)
        || leaving.contains(&author.p)
    {
        return Err(rejected("role subject membership"));
    }
    let mut changed = presentation::change(&subject, group, "role_changed");
    changed
        .as_object_mut()
        .ok_or_else(|| rejected("role change object"))?
        .insert("role".to_owned(), json!(if request.action == 1 { "admin" } else { "member" }));
    let by = presentation::member(&author, group);
    advance(parts, group, entry, AuthorityChange::Role(signed))?;
    super::ban::clear_undo(parts.store, &group.group_id)?;
    presentation::membership(parts.store, group, entry, &[changed], Some(&by))
}

pub(super) fn transfer(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &LogView,
) -> Result<(), SdkError> {
    let Lifecycle::Transfer(record) = &entry.envelope.header.lifecycle else {
        return Ok(());
    };
    let old = presentation::subject(parts.store, group, &record.body.old_owner_p)?;
    let new = presentation::subject(parts.store, group, &record.body.new_owner_p)?;
    let by = presentation::member(&old, group);
    let mut changes = Vec::new();
    for (subject, role) in [(&old, "admin"), (&new, "owner")] {
        let mut payload = presentation::change(subject, group, "role_changed");
        payload
            .as_object_mut()
            .ok_or_else(|| rejected("transfer change object"))?
            .insert("role".to_owned(), json!(role));
        changes.push(payload);
    }
    advance(parts, group, entry, AuthorityChange::Transfer(*record.clone()))?;
    presentation::membership(parts.store, group, entry, &changes, Some(&by))
}

pub(super) fn dissolve(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &LogView,
) -> Result<(), SdkError> {
    dissolve_from(parts, group, entry, super::closure::Source::Live)
}

fn dissolve_from(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &LogView,
    source: super::closure::Source,
) -> Result<(), SdkError> {
    if group.dissolved_seq == Some(entry.seq) {
        return Ok(());
    }
    if entry.envelope.header.kind != EnvKind::State
        || !matches!(entry.envelope.header.lifecycle, Lifecycle::Dissolve { .. })
    {
        return Err(rejected("terminal entry kind"));
    }
    let EnvAuth::AdminSig(signature) = &entry.envelope.header.auth else {
        return Err(rejected("terminal owner signature"));
    };
    verify_envelope_sig(&group.owner_p, &entry.envelope.header, &entry.envelope.payload, signature)
        .map_err(rejected)?;
    let body = super::closure::body(parts.store, group, entry.seq, source)?;
    group.dissolved_seq = Some(entry.seq);
    group.log_seq = entry.seq;
    let mut wallet = parts.store.wallet(&group.group_id)?;
    wallet.post.clear();
    wallet.commit.clear();
    super::media::fence_unpublished(parts.store, &group.group_id)?;
    super::settings::erase(parts, &group.group_id)?;
    parts.store.put_wallet(&group.group_id, &wallet)?;
    let mut history = parts.store.history(&group.group_id)?;
    for row in &mut history {
        if row.log_seq.is_none() && row.is_me && row.state == "pending" {
            "failed".clone_into(&mut row.state);
            row.send = Some(json!({"state":"failed","reason":"group_dissolved"}));
            parts.store.queue_event(
                &group.group_id,
                super::events::post_state_event(
                    &group.group_id,
                    &row.post_id,
                    "failed",
                    json!({"reason":"group_dissolved"}),
                    None,
                ),
            )?;
        }
    }
    parts.store.put_history(&group.group_id, &history)?;
    let mut jobs: Vec<super::lifecycle::DeviceJob> =
        parts.store.read(super::lifecycle::DEVICE_JOBS, b"all")?.unwrap_or_default();
    jobs.retain(|job| job.group_id != group.group_id);
    parts.store.write(super::lifecycle::DEVICE_JOBS, b"all", &jobs)?;
    // Pending joins reconcile the signed dissolution outcome; local closure is not its receipt.
    for code in ["admission_needs_online", "head_commit_rejected", "rejoin_needed"] {
        presentation::clear_warning(group, code);
    }
    presentation::clear_host_unusual(parts.store, group)?;
    super::unconfirmed::clear(parts.store, group)?;
    parts.store.clear_outbox(&group.group_id)?;
    parts.store.remove(ramflux_mls::group::undo::OWNER_UNDO_LABEL, &group.group_id)?;
    parts.store.remove("rf/lg/snapshot-due", &group.group_id)?;
    let mut view = parts.store.view(&group.group_id)?;
    view.pending = None;
    parts.store.put_view(&group.group_id, &view)?;
    parts.store.service(
        group,
        presentation::ServiceRow {
            log_seq: entry.seq,
            appended_at: entry.appended_at_ms,
            kind: "dissolved".to_owned(),
            body,
        },
    )?;
    Ok(())
}

pub(super) fn terminal(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    page: &ramflux_crypto::large_group::ReadReply,
) -> Result<(), SdkError> {
    let Some(entry) = &page.closure else {
        return Ok(());
    };
    if group.dissolved_seq.is_some() {
        return Ok(());
    }
    let header = &entry.envelope.header;
    if page.genesis != group.genesis
        || header.group_id != group.group_id
        || entry.seq != page.last_seq
        || entry.seq <= group.applied_seq
        || header.epoch != page.epoch
        || header.epoch < group.epoch
    {
        return Err(rejected("terminal certificate binding or rollback"));
    }
    let authority = state(group, &page.admin_chain, None)?;
    if header.authority_hash != authority.hash {
        return Err(rejected("terminal authority prefix"));
    }
    verify_position(parts.store, group, entry)?;
    let pending = parts.store.staging();
    let projected = Parts { mls: parts.mls, store: &pending, root: parts.root.clone() };
    // A failed certificate must not mutate the caller's live projection.
    let mut closed = group.clone();
    closed.owner_p = authority.owner_p;
    closed.authority_hash = authority.hash;
    closed.admin = authority.role(&display::our_p(&closed.owner_seed)) != 0;
    let mut roster = pending.roster(&closed.group_id)?;
    for row in &mut roster {
        row.role = authority.role(&row.p);
    }
    pending.put_roster(&closed.group_id, &roster)?;
    dissolve_from(&projected, &mut closed, entry, super::closure::Source::Retained)?;
    // The signed closure can cross pruned bans, but cannot reconstruct their private snapshot.
    if closed.ban_set_hash != header.ban_set_hash {
        super::ban_policy::freeze(&pending, &closed.group_id)?;
        closed.ban_set_hash = header.ban_set_hash;
    }
    closed.epoch = header.epoch;
    closed.applied_seq = entry.seq;
    pending.write("rf/lg/head-cursor", &closed.group_id, &(entry.seq, entry.head))?;
    super::ownership::complete(&pending, &closed, entry)?;
    pending.write("rf/lg/admin-chain", &closed.group_id, &page.admin_chain)?;
    pending.put_group_progress(&closed)?;
    pending.commit_projection()?;
    *group = closed;
    Ok(())
}

pub(super) fn authenticated_transfer(
    group: &GroupRow,
    entry: &LogView,
    context: &ramflux_mls::group::AuthenticatedCommit,
) -> Result<(), SdkError> {
    let Lifecycle::Transfer(record) = &entry.envelope.header.lifecycle else {
        return Ok(());
    };
    if context.aad != entry.envelope.header.aad_bytes()
        || !context.added.is_empty()
        || !context.removed.is_empty()
        || !matches!(&context.committer, ramflux_mls::MemberIdentity::Pseudonym { pseudonym_pk }
            if *pseudonym_pk == group.owner_p && *pseudonym_pk == record.body.old_owner_p)
    {
        return Err(rejected("authenticated ownership commit"));
    }
    Ok(())
}

pub(super) fn undo(parts: &Parts<'_>, group: &mut GroupRow, target: u64) -> Result<(), SdkError> {
    let mut chain: Vec<Vec<u8>> =
        parts.store.read("rf/lg/admin-chain", &group.group_id)?.unwrap_or_default();
    let Some(bytes) = chain.last() else {
        return Ok(());
    };
    let link = AuthorityLink::decode(bytes).map_err(rejected)?;
    if link.log_seq != target {
        return Ok(());
    }
    if !matches!(link.change, AuthorityChange::Transfer(_)) {
        return Err(rejected("role entries cannot be voided"));
    }
    if link.hash() != group.authority_hash {
        return Err(rejected("dependent authority change"));
    }
    chain.pop();
    parts.store.write("rf/lg/rewind-owner", &group.group_id, &target)?;
    let authority = state(group, &chain, None)?;
    group.owner_p = authority.owner_p;
    group.authority_hash = authority.hash;
    group.admin = authority.role(&display::our_p(&group.owner_seed)) != 0;
    let mut roster = parts.store.roster(&group.group_id)?;
    for row in &mut roster {
        row.role = authority.role(&row.p);
    }
    parts.store.put_roster(&group.group_id, &roster)?;
    parts.store.write("rf/lg/admin-chain", &group.group_id, &chain)
}

/// A verified owner intent may need voiding even when its MLS commit failed the gate. This
/// evidence authorizes only the corrective Void, never application of the failed transition.
pub(super) fn remember_transfer_candidate(
    store: &Store,
    group: &GroupRow,
    entry: &LogView,
) -> Result<(), SdkError> {
    let Lifecycle::Transfer(record) = &entry.envelope.header.lifecycle else {
        return Ok(());
    };
    let link = AuthorityLink {
        previous_hash: group.authority_hash,
        change: AuthorityChange::Transfer(*record.clone()),
        log_seq: entry.seq,
        appended_at_ms: entry.appended_at_ms,
        entry_hash: entry.entry_hash(),
    };
    let mut prefix = current(store, group)?;
    prefix.advance(&group.group_id, &link).map_err(rejected)?;
    store.write("rf/lg/transfer-candidate", &group.group_id, &link.encode())
}

pub(super) fn corrective_void_prefix(
    store: &Store,
    group: &GroupRow,
    target: u64,
) -> Result<Option<[u8; 32]>, SdkError> {
    let Some(bytes) = store.read::<Vec<u8>>("rf/lg/transfer-candidate", &group.group_id)? else {
        return Ok(None);
    };
    let link = AuthorityLink::decode(&bytes).map_err(rejected)?;
    if link.log_seq != target
        || link.previous_hash != group.authority_hash
        || !matches!(link.change, AuthorityChange::Transfer(_))
    {
        return Ok(None);
    }
    let mut prefix = current(store, group)?;
    prefix.advance(&group.group_id, &link).map_err(rejected)?;
    Ok(Some(prefix.hash))
}
