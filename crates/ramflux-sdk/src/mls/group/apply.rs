// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Replay the host log with durable per-entry projections. Maintenance is a separate turn.

use ramflux_crypto::large_group::{
    EnvKind, LgReader, ReadReply, ReadRequest, RollPayload, late_reply, late_roll,
    parse_void_payload,
};
use serde_json::{Value, json};

use super::Parts;
use super::commit::{self, require_member};
use super::display;
use super::events::{self, GroupEvent};
use super::host::{b64, fail};
use super::post::{self, draw_u};
use super::presentation::{self, ServiceRow};
use super::session::{LiveBaseline, TrackedMemberOp, member_op_tracked, reply_bytes};
use super::store::{GroupRow, HistoryRow};
use crate::SdkError;

#[derive(Clone, Copy)]
struct ReplayPass {
    live_baseline: Option<LiveBaseline>,
    page_te: u32,
    now_ms: u64,
    read_prompt: bool,
    raised_host_unusual: bool,
}

struct ReadPageMeta {
    live_baseline: Option<LiveBaseline>,
    read_prompt: bool,
    late_open: bool,
}

#[derive(Clone, Copy)]
pub(super) struct RollCheck {
    pub baseline: Option<LiveBaseline>,
    pub joined_at_ms: u64,
    pub page_te: u32,
    pub roll_te: u32,
    pub entry_seq: u64,
    pub appended_at_ms: u64,
    pub now_ms: u64,
}

#[must_use]
pub(super) fn roll_is_live_withheld(check: RollCheck) -> bool {
    let Some(baseline) = check.baseline else {
        return false;
    };
    if check.entry_seq <= baseline.head_seq || check.roll_te < check.page_te {
        return false;
    }
    let effective_start_ms = check.appended_at_ms.max(baseline.since_ms).max(check.joined_at_ms);
    late_roll(effective_start_ms, check.now_ms)
}

pub(crate) async fn apply(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    now_ms: u64,
) -> Result<Vec<GroupEvent>, SdkError> {
    let mut group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    if group.dissolved_seq.is_some() {
        return Ok(Vec::new());
    }
    if matches!(parts.mls.status(group_id), Err(ramflux_mls::MlsError::NotFound(_))) {
        return Err(fail("state_lost", "group MLS state is missing"));
    }
    let mut events = Vec::new();
    let mut raised_host_unusual = false;
    let mut saw_timely_live_entry = false;
    let mut all_reads_prompt = true;
    for _ in 0..8 {
        let (page, page_meta) = match read_page(parts, &mut group, now_ms).await {
            Ok(outcome) => {
                super::unconfirmed::served(parts.store, &mut group)?;
                outcome
            }
            Err(error) => {
                if super::unconfirmed::is_refusal(&error) {
                    presentation::sync_stored_warnings(parts.store, &mut group)?;
                    super::unconfirmed::refused(parts.store, &mut group, now_ms)?;
                    parts.store.put_group_progress(&group)?;
                }
                return Err(error);
            }
        };
        if page_meta.late_open {
            raised_host_unusual = true;
        }
        if !page_meta.read_prompt {
            all_reads_prompt = false;
        }
        if page.entries.first().is_none_or(|entry| entry.seq > group.applied_seq.saturating_add(1))
            && page.closure.is_some()
        {
            super::authority::terminal(parts, &mut group, &page)?;
            return Ok(events);
        }
        if page.entries.is_empty() {
            group.te = page.te;
            group.log_seq = page.last_seq;
            break;
        }
        let mut pass = ReplayPass {
            live_baseline: page_meta.live_baseline,
            page_te: page.te,
            now_ms,
            read_prompt: page_meta.read_prompt,
            raised_host_unusual: page_meta.late_open,
        };
        if apply_page_entries(
            parts,
            &mut group,
            &page,
            &mut pass,
            &mut saw_timely_live_entry,
            &mut events,
        )
        .await?
        {
            return Ok(events);
        }
        if !pass.read_prompt {
            all_reads_prompt = false;
        }
        raised_host_unusual |= pass.raised_host_unusual;
        group.te = page.te;
        group.log_seq = page.last_seq;
        if group.removed || group.dissolved_seq.is_some() || group.applied_seq >= page.last_seq {
            break;
        }
    }
    if let Ok(status) = parts.mls.status(group_id) {
        group.epoch = status.epoch;
        group.own_leaf = status.own_leaf;
        group.leaf_count =
            u32::try_from(status.leaves).map_err(|_| fail("internal", "leaf count"))?;
    }
    if !group.removed
        && group.dissolved_seq.is_none()
        && group.applied_seq == group.log_seq
        && !raised_host_unusual
        && all_reads_prompt
    {
        let _ = presentation::maybe_heal_host_unusual(
            parts.store,
            &mut group,
            now_ms,
            saw_timely_live_entry,
        )?;
    }
    parts.store.put_group_progress(&group)?;
    // Replaying a backlog must never produce commits or application posts.
    if group.applied_seq < group.log_seq || group.removed {
        return Ok(events);
    }
    Ok(events)
}

async fn apply_page_entries(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    page: &ReadReply,
    pass: &mut ReplayPass,
    saw_timely_live_entry: &mut bool,
    events: &mut Vec<GroupEvent>,
) -> Result<bool, SdkError> {
    for entry in &page.entries {
        if entry.seq <= group.applied_seq {
            continue;
        }
        if entry.seq != group.applied_seq.saturating_add(1) {
            return Err(fail("apply_failed", "host log sequence gap"));
        }
        let started = std::time::Instant::now();
        let mut entry = entry.clone();
        if let Some(reference) = entry.envelope.header.blob_ref {
            let (payload, blob_late_open, blob_prompt) =
                fetch_blob(parts, group, &reference, pass.now_ms).await?;
            entry.envelope.payload = payload;
            pass.raised_host_unusual |= blob_late_open;
            pass.read_prompt &= blob_prompt;
        }
        let before_raised = pass.raised_host_unusual;
        if apply_checked(parts, group, &entry, pass, events).is_err()
            && let Err(error) = retry_entry(parts, group, &entry, pass, events).await
        {
            if page.closure.as_ref().is_some_and(|closure| closure.seq == entry.seq) {
                super::authority::terminal(parts, group, page)?;
                return Ok(true);
            }
            return Err(error);
        }
        if pass.raised_host_unusual == before_raised
            && !late_roll(entry.appended_at_ms, pass.now_ms)
        {
            *saw_timely_live_entry = true;
        }
        group.applied_seq = entry.seq;
        group.log_seq = page.last_seq;
        parts.store.put_group_progress(group)?;
        if entry.envelope.header.kind == EnvKind::Commit {
            tracing::debug!(
                log_seq = entry.seq,
                elapsed_us = started.elapsed().as_micros(),
                "group catch-up commit applied"
            );
        }
        if group.removed || group.dissolved_seq.is_some() {
            break;
        }
    }
    Ok(false)
}

async fn retry_entry(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    pass: &mut ReplayPass,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let now_ms = pass.now_ms;
    let (retry, retry_meta) = read_page(parts, group, now_ms).await?;
    if retry_meta.late_open {
        pass.raised_host_unusual = true;
    }
    pass.read_prompt &= retry_meta.read_prompt;
    let retry_head = retry.last_seq;
    let corrective_target = super::ban_policy::corrective_target(parts.store, group, entry)?;
    let target = corrective_target.unwrap_or(entry.seq);
    let mut corrected = false;
    for row in &retry.entries {
        if row.envelope.header.kind == EnvKind::Void
            && super::roster::verify_void(parts.store, group, &row.envelope).is_ok()
            && parse_void_payload(&row.envelope.payload).ok() == Some(target)
            && (corrective_target.is_none()
                || super::ban_policy::matches_corrective_void(parts.store, group, target, row)?)
        {
            super::authority::verify_head(group, row)?;
            super::authority::verify_head(group, entry)?;
            corrected = true;
            break;
        }
    }
    if corrected {
        group.applied_seq = entry.seq;
        let pending = parts.store.staging();
        pending.write("rf/lg/head-cursor", &group.group_id, &(entry.seq, entry.head))?;
        pending.put_group_progress(group)?;
        pending.commit_projection()?;
        return Ok(());
    }
    let mut refetched = retry
        .entries
        .into_iter()
        .find(|row| row.seq == entry.seq)
        .ok_or_else(|| fail("apply_failed", "failed commit disappeared on refetch"))?;
    if let Some(reference) = refetched.envelope.header.blob_ref {
        let (payload, blob_late_open, blob_prompt) =
            fetch_blob(parts, group, &reference, now_ms).await?;
        refetched.envelope.payload = payload;
        pass.raised_host_unusual |= blob_late_open;
        pass.read_prompt &= blob_prompt;
    }
    let mut retry_pass = ReplayPass {
        live_baseline: retry_meta.live_baseline.or(pass.live_baseline),
        page_te: retry.te,
        now_ms,
        read_prompt: pass.read_prompt,
        raised_host_unusual: pass.raised_host_unusual,
    };
    let retry_result = apply_checked(parts, group, &refetched, &mut retry_pass, events);
    pass.raised_host_unusual = retry_pass.raised_host_unusual;
    if let Err(error) = retry_result {
        let gate =
            matches!(&error, SdkError::Mls { code: "policy_rejected" | "credential_rejected", .. });
        let mut rejected: Option<(u64, u64)> =
            parts.store.read("rf/lg/rejected-commit", &group.group_id)?;
        if rejected.is_none_or(|(seq, _)| seq != entry.seq) {
            rejected = Some((entry.seq, now_ms));
        }
        parts.store.write("rf/lg/rejected-commit", &group.group_id, &rejected)?;
        group.log_seq = retry_head;
        if entry.envelope.header.kind == EnvKind::Commit {
            presentation::warning(group, "head_commit_rejected", json!({"log_seq":entry.seq}));
        } else if entry.envelope.header.kind == EnvKind::Post {
            presentation::warning(
                group,
                "undecryptable",
                json!({"count":1,"from_log_seq":entry.seq}),
            );
        }
        parts.store.put_group_progress(group)?;
        if gate
            && rejected.is_some_and(|(_, since)| now_ms.saturating_sub(since) < 24 * 60 * 60 * 1000)
        {
            return Err(fail("head_commit_rejected", entry.seq.to_string()));
        }
        return Err(fail(if gate { "gate_rejected" } else { "apply_failed" }, error.to_string()));
    }
    Ok(())
}

/// Commit-producing maintenance runs only after a separate replay has reached the head.
pub(crate) async fn maintain(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    now_ms: u64,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let mut group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    if group.dissolved_seq.is_some() {
        return Ok(());
    }
    if group.warnings.iter().any(|row| row.code == "fork_alarm") {
        return Err(fail("host_unusual", "verified host equivocation"));
    }
    super::rotation::prune(parts.store, &mut group, now_ms)?;
    if group.applied_seq != group.log_seq {
        return Ok(());
    }
    let late_open = std::cell::Cell::new(false);
    let (status, status_meta) = member_op_tracked(
        &group.host_node_id,
        super::session::MemberContext { root: &parts.root, store: parts.store },
        group.group_id,
        TrackedMemberOp { op: "status", body: &[], now_ms },
        || async {
            let outcome = commit::open_frame_outcome(
                parts.store,
                &group,
                &parts.root,
                now_ms,
                &group.owner_seed,
            )
            .await?;
            late_open.set(outcome.late_reply);
            Ok(outcome.frame)
        },
    )
    .await?;
    presentation::sync_stored_warnings(parts.store, &mut group)?;
    if status.status != "ok" {
        return Err(fail(super::session::status_code(&status.status), status.status));
    }
    let bytes = reply_bytes(&status)?;
    let mut dec = LgReader::new(&bytes);
    let epoch = dec.u64().map_err(|error| fail("bad_request", error.to_string()))?;
    let log_seq = dec.u64().map_err(|error| fail("bad_request", error.to_string()))?;
    group.te = dec.u32().map_err(|error| fail("bad_request", error.to_string()))?;
    if epoch != group.epoch || log_seq != group.applied_seq {
        group.log_seq = log_seq;
        parts.store.put_group_progress(&group)?;
        return Ok(());
    }
    if !late_open.get()
        && !late_reply(0, status_meta.call_elapsed_ms)
        && presentation::maybe_heal_host_unusual(parts.store, &mut group, now_ms, false)?
    {
        parts.store.put_group_progress(&group)?;
    }
    let had_outbox = parts.store.outbox(&group.group_id)?.is_some();
    if let Err(error) = resubmit(client, parts, &mut group, now_ms, events).await
        && !soft(&error)
    {
        presentation::sync_stored_warnings(parts.store, &mut group)?;
        parts.store.put_group_merged(parts.mls, &group)?;
        return Err(error);
    }
    if parts.store.outbox(&group.group_id)?.is_some() {
        return Ok(());
    }
    if super::revocation::turn(client, parts, &mut group, now_ms).await? {
        return Ok(());
    }
    super::rotation::publish(parts, &mut group, now_ms).await?;
    if super::leave::pending(parts.store, group_id)? {
        return Ok(());
    }
    if parts.store.read::<bool>("rf/lg/snapshot-due", group_id)?.unwrap_or(false) {
        super::roster::publish_snapshot(parts, &mut group, now_ms).await?;
    }
    // A submission resent this turn is not yet in the replayed log: resending its queued row now
    // would seal a second envelope. The next turn replays the log first.
    if !had_outbox {
        post::flush_delayed(parts, &group, now_ms, events).await?;
    }
    if parts.store.outbox(&group.group_id)?.is_some() {
        return Ok(());
    }
    if let Err(error) = remove_departed(parts, &mut group, now_ms).await
        && !soft(&error)
    {
        return Err(error);
    }
    if let Err(error) = commit::elect(client, parts, &mut group, now_ms).await
        && !soft(&error)
    {
        presentation::sync_stored_warnings(parts.store, &mut group)?;
        parts.store.put_group_merged(parts.mls, &group)?;
        return Err(error);
    }
    presentation::sync_stored_warnings(parts.store, &mut group)?;
    parts.store.put_group_progress(&group)?;
    super::rotation::publish(parts, &mut group, now_ms).await?;
    super::display::flush_pending(parts, group_id, now_ms).await;
    Ok(())
}

async fn remove_departed(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now_ms: u64,
) -> Result<(), SdkError> {
    let leaves: Vec<[u8; 32]> =
        parts.store.read("rf/lg/leaves", &group.group_id)?.unwrap_or_default();
    let roster = parts.store.roster(&group.group_id)?;
    if let Some(row) = roster
        .iter()
        .find(|row| leaves.contains(&row.p) && row.p != super::display::our_p(&group.owner_seed))
    {
        let leaf = row.leaf.ok_or_else(|| fail("policy_rejected", "departed leaf index"))?;
        super::admin::remove_leaf(
            parts,
            group,
            row.p,
            leaf,
            ramflux_crypto::large_group::RemoveGround::Leave,
            now_ms,
        )
        .await?;
    }
    Ok(())
}

fn apply_checked(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    pass: &mut ReplayPass,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let before = group.clone();
    let before_raised = pass.raised_host_unusual;
    let count = events.len();
    match apply_one(parts, group, entry, pass, events) {
        Ok(()) => Ok(()),
        Err(error) => {
            *group = before;
            pass.raised_host_unusual = before_raised;
            events.truncate(count);
            Err(error)
        }
    }
}

fn apply_one(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    pass: &mut ReplayPass,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let now_ms = pass.now_ms;
    super::authority::check_entry(parts.store, group, entry)?;
    super::authority::remember_transfer_candidate(parts.store, group, entry)?;
    super::ban_policy::remember_candidate(parts.store, group, entry)?;
    let header = &entry.envelope.header;
    let mut wire = entry.envelope.clone();
    if wire.header.blob_ref.is_some() {
        wire.payload.clear();
    }
    let encoded = wire.encode();
    if apply_own(parts, group, entry, pass, events, &encoded)? {
        return Ok(());
    }
    match header.kind {
        EnvKind::Leave | EnvKind::Void | EnvKind::Roll | EnvKind::Admin => {
            let pending = parts.store.staging();
            let projected = Parts { mls: parts.mls, store: &pending, root: parts.root.clone() };
            record_plain(&projected, group, entry, pass, events)?;
            group.applied_seq = entry.seq;
            note_head(&pending, group, entry)?;
            if let Some(target) = pending.read::<u64>("rf/lg/rewind-owner", &group.group_id)? {
                let staged = parts.mls.rewind_owner(&group.group_id, target)?;
                group.epoch = *staged.output();
                pending.remove("rf/lg/rewind-owner", &group.group_id)?;
                pending.put_group_progress(group)?;
                pending.commit_staged(parts.mls, &group.group_id, staged).map(|_| ())
            } else {
                pending.put_group_progress(group)?;
                pending.commit_projection()
            }
        }
        EnvKind::Commit
        | EnvKind::Proposal
        | EnvKind::Post
        | EnvKind::State
        | EnvKind::Tombstone => {
            if matches!(header.kind, EnvKind::State | EnvKind::Tombstone | EnvKind::Post) {
                super::roster::cache_tree(parts, &group.group_id)?;
            }
            if header.kind == EnvKind::Commit {
                super::roster::prepare(parts.store, header)?;
            }
            match parts.mls.receive(&entry.envelope.payload) {
                Ok(staged) => {
                    let pending = parts.store.staging();
                    let projected =
                        Parts { mls: parts.mls, store: &pending, root: parts.root.clone() };
                    project_received(&projected, group, entry, staged.output(), now_ms, events)?;
                    group.applied_seq = entry.seq;
                    group.log_seq = group.log_seq.max(entry.seq);
                    note_head(&pending, group, entry)?;
                    pending.put_group_progress(group)?;
                    // Self-removal erases the old epoch secrets. Owner rewind is
                    // retained only by survivors; re-entry needs a fresh admission.
                    let staged = if !group.removed
                        && (matches!(
                            header.lifecycle,
                            ramflux_crypto::large_group::Lifecycle::Transfer(_)
                        ) || header
                            .removed
                            .iter()
                            .any(|r| r.ground == ramflux_crypto::large_group::RemoveGround::Ban))
                    {
                        staged
                            .with_owner_undo(&group.group_id, entry.seq, header.epoch, group.epoch)
                            .map_err(super::host::kv_err)?
                    } else {
                        if header.kind == EnvKind::Commit {
                            pending.remove(
                                ramflux_mls::group::undo::OWNER_UNDO_LABEL,
                                &group.group_id,
                            )?;
                        }
                        staged
                    };
                    pending.commit_staged(parts.mls, &group.group_id, staged)?;
                    if header.kind == EnvKind::Commit && !group.removed {
                        commit::assign_added_leaves(parts, &group.group_id, &header.added_p)?;
                    }
                    Ok(())
                }
                Err(error) => Err(error.into()),
            }
        }
    }
}

fn apply_own(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    pass: &mut ReplayPass,
    events: &mut Vec<GroupEvent>,
    encoded: &[u8],
) -> Result<bool, SdkError> {
    let now_ms = pass.now_ms;
    let header = &entry.envelope.header;
    if parts.store.accepted(&group.group_id, entry.seq)? == Some(*blake3::hash(encoded).as_bytes())
        && (header.kind != EnvKind::Commit
            || parts.mls.status(&group.group_id)?.epoch > header.epoch)
    {
        let pending = parts.store.staging();
        let projected = Parts { mls: parts.mls, store: &pending, root: parts.root.clone() };
        if header.kind == EnvKind::Commit {
            project_commit(&projected, group, entry, now_ms)?;
        } else if header.kind == EnvKind::State {
            project_own_state(&projected, group, entry, events)?;
        } else if matches!(
            header.kind,
            EnvKind::Leave | EnvKind::Void | EnvKind::Roll | EnvKind::Admin
        ) {
            record_plain(&projected, group, entry, pass, events)?;
        }
        group.applied_seq = entry.seq;
        group.log_seq = group.log_seq.max(entry.seq);
        super::mutation::apply_own(&projected, group, entry)?;
        note_sent(&projected, group, header.post_id, header.kind, entry.seq, entry.appended_at_ms)?;
        note_head(&pending, group, entry)?;
        pending.put_group_progress(group)?;
        pending.commit_projection()?;
        return Ok(true);
    }
    if let Some(out) = parts.store.outbox(&group.group_id)? {
        if out.bytes.as_slice() == encoded {
            let pending = parts.store.staging();
            let projected = Parts { mls: parts.mls, store: &pending, root: parts.root.clone() };
            pending.clear_outbox(&group.group_id)?;
            super::mutation::apply_own(&projected, group, entry)?;
            note_sent(
                &projected,
                group,
                header.post_id,
                header.kind,
                entry.seq,
                entry.appended_at_ms,
            )?;
            group.applied_seq = entry.seq;
            group.log_seq = group.log_seq.max(entry.seq);
            if header.kind == EnvKind::Commit {
                let staged = parts.mls.merge_own(&group.group_id)?;
                super::authority::authenticated_transfer(
                    group,
                    entry,
                    &staged.output().authenticated,
                )?;
                super::ban::authenticated(group, entry, &staged.output().authenticated)?;
                group.epoch = staged.output().epoch;
                group.last_commit_ms = now_ms;
                project_commit(&projected, group, entry, now_ms)?;
                commit::assign_from_members(
                    &pending,
                    &group.group_id,
                    &header.added_p,
                    &staged.output().members,
                )?;
                group.leaf_count = u32::try_from(staged.output().members.len())
                    .map_err(|_| fail("internal", "merged leaf count"))?;
                note_head(&pending, group, entry)?;
                pending.put_group_progress(group)?;
                let staged = if matches!(
                    header.lifecycle,
                    ramflux_crypto::large_group::Lifecycle::Transfer(_)
                ) || header
                    .removed
                    .iter()
                    .any(|r| r.ground == ramflux_crypto::large_group::RemoveGround::Ban)
                {
                    staged
                        .with_owner_undo(&group.group_id, entry.seq, header.epoch, group.epoch)
                        .map_err(super::host::kv_err)?
                } else {
                    pending.remove(ramflux_mls::group::undo::OWNER_UNDO_LABEL, &group.group_id)?;
                    staged
                };
                pending.commit_staged(parts.mls, &group.group_id, staged)?;
            } else {
                if header.kind == EnvKind::State {
                    project_own_state(&projected, group, entry, events)?;
                }
                note_head(&pending, group, entry)?;
                pending.put_group_progress(group)?;
                pending.commit_projection()?;
            }
            return Ok(true);
        }
        if header.kind == EnvKind::Commit && out.kind == "commit" && out.epoch == header.epoch {
            commit::discard_quiet(parts, &group.group_id);
            parts.store.clear_outbox(&group.group_id)?;
        }
    }
    Ok(false)
}

fn note_head(
    store: &super::store::Store,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
) -> Result<(), SdkError> {
    if store
        .read::<(u64, u64)>("rf/lg/rejected-commit", &group.group_id)?
        .is_some_and(|(seq, _)| seq <= entry.seq)
    {
        store.remove("rf/lg/rejected-commit", &group.group_id)?;
        presentation::clear_warning(group, "head_commit_rejected");
        presentation::clear_warning(group, "undecryptable");
    }
    store.write("rf/lg/head-cursor", &group.group_id, &(entry.seq, entry.head))?;
    super::ownership::complete(store, group, entry)?;
    let mut view = store.view(&group.group_id)?;
    view.head_commit_log_seq = (entry.envelope.header.kind == EnvKind::Commit).then_some(entry.seq);
    store.put_view(&group.group_id, &view)
}

fn project_own_state(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let mut key = group.group_id.to_vec();
    key.extend_from_slice(&entry.envelope.header.post_id);
    if let Some(plaintext) = parts.store.read::<Vec<u8>>("rf/lg/own-state", &key)? {
        super::roster::cache_tree(parts, &group.group_id)?;
        apply_state(parts, group, &plaintext, group.own_leaf, entry, events)?;
        super::admit::accepted(parts.store, &entry.envelope.header, entry.seq)?;
        parts.store.remove("rf/lg/own-state", &key)?;
    } else if !entry.envelope.header.revoke_ban_ids.is_empty() {
        return Err(fail("policy_rejected", "missing own unban plaintext"));
    }
    Ok(())
}

fn project_commit(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    now_ms: u64,
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    super::admit::accepted(parts.store, header, entry.seq)?;
    let mut key = group.group_id.to_vec();
    key.extend_from_slice(&entry.seq.to_be_bytes());
    let before = parts
        .store
        .read::<Vec<super::store::RosterEntry>>("rf/lg/accepted-roster", &key)?
        .map_or_else(|| parts.store.roster(&group.group_id), Ok)?;
    if !header.removed.iter().any(|r| r.ground == ramflux_crypto::large_group::RemoveGround::Ban) {
        super::ban::clear_projection_undo(parts.store, &group.group_id)?;
    }
    super::ban_policy::accept(parts.store, group, entry, &before)?;
    if let Some(public) = &header.join_pk_new {
        super::rotation::note_public(parts.store, group, public, entry.appended_at_ms)?;
    }
    group.last_commit_ms = now_ms;
    let mut retired: Vec<super::store::RosterEntry> =
        parts.store.read("rf/lg/retired-roster", &group.group_id)?.unwrap_or_default();
    for row in before.iter().filter(|row| header.removed.iter().any(|removal| removal.p == row.p)) {
        retired.retain(|old| old.p != row.p);
        if retired.len() >= 3000 {
            retired = retired.into_iter().skip(1).collect();
        }
        retired.push(row.clone());
    }
    parts.store.write("rf/lg/retired-roster", &group.group_id, &retired)?;
    let mut roster = parts.store.roster(&group.group_id)?;
    roster.retain(|row| !header.removed.iter().any(|removal| removal.p == row.p));
    parts.store.put_roster(&group.group_id, &roster)?;
    super::roster::prune(parts.store, &group.group_id, &header.removed)?;
    for entry in super::admission::covering(parts.store, group, header)? {
        super::roster::remember(parts.store, &group.group_id, &entry.admission)?;
    }
    super::roster::activate(parts.store, &group.group_id, &header.added_p)?;
    super::authority::transfer(parts, group, entry)?;
    presentation::commit_membership(parts.store, group, entry, &before)?;
    parts.store.remove("rf/lg/accepted-roster", &key)?;
    let snapshot_seq: u64 = parts.store.read("rf/lg/snapshot-seq", &group.group_id)?.unwrap_or(0);
    if (!header.added_p.is_empty()
        || header
            .removed
            .iter()
            .any(|r| r.ground == ramflux_crypto::large_group::RemoveGround::Ban))
        && snapshot_seq < entry.seq
        && !group.removed
    {
        parts.store.write("rf/lg/snapshot-due", &group.group_id, &true)?;
    }
    Ok(())
}

pub(super) fn service_event(
    parts: &Parts<'_>,
    group: &GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    event: GroupEvent,
) -> Result<(), SdkError> {
    parts.store.service(
        group,
        ServiceRow {
            log_seq: entry.seq,
            appended_at: entry.appended_at_ms,
            kind: event.kind,
            body: event.body.ok_or_else(|| fail("internal", "service event body"))?,
        },
    )
}

pub(super) fn signed_admin(
    group: &GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    roster: &[super::store::RosterEntry],
) -> Result<Value, SdkError> {
    let ramflux_crypto::large_group::EnvAuth::AdminSig(signature) = &entry.envelope.header.auth
    else {
        return Err(fail("policy_rejected", "service requires admin signature"));
    };
    for row in
        roster.iter().filter(|row| row.p == group.owner_p || row.role == super::host::ROLE_ADMIN)
    {
        if ramflux_crypto::large_group::verify_envelope_sig(
            &row.p,
            &entry.envelope.header,
            if entry.envelope.header.blob_ref.is_some() { &[] } else { &entry.envelope.payload },
            signature,
        )
        .is_ok()
        {
            return Ok(presentation::member(row, group));
        }
    }
    Err(fail("policy_rejected", "service signer"))
}

fn record_plain(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    pass: &mut ReplayPass,
    _events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let now_ms = pass.now_ms;
    match entry.envelope.header.kind {
        EnvKind::Admin => super::authority::role(parts, group, entry)?,
        EnvKind::Void => {
            super::roster::verify_void(parts.store, group, &entry.envelope)?;
            let voided = parse_void_payload(&entry.envelope.payload).unwrap_or(entry.seq);
            let by = signed_admin(group, entry, &parts.store.roster(&group.group_id)?)?;
            service_event(
                parts,
                group,
                entry,
                events::void_event(
                    &group.group_id,
                    voided,
                    entry
                        .envelope
                        .header
                        .epoch
                        .checked_sub(1)
                        .ok_or_else(|| fail("policy_rejected", "void epoch"))?,
                    Some(&by),
                ),
            )?;
            super::ban::undo(parts, group, voided)?;
            super::authority::undo(parts, group, voided)?;
            super::ban_policy::clear_candidate(parts.store, &group.group_id)?;
            presentation::clear_warning(group, "head_commit_rejected");
        }
        EnvKind::Roll => {
            let roll = RollPayload::decode(&entry.envelope.payload)
                .map_err(|error| fail("bad_request", error.to_string()))?;
            group.te = group.te.max(roll.te);
            if roll_is_live_withheld(RollCheck {
                baseline: pass.live_baseline,
                joined_at_ms: group.joined_at_ms,
                page_te: pass.page_te,
                roll_te: roll.te,
                entry_seq: entry.seq,
                appended_at_ms: entry.appended_at_ms,
                now_ms,
            }) {
                presentation::raise_host_unusual(parts.store, group, "late_roll", now_ms)?;
                pass.raised_host_unusual = true;
            } else if !pass.raised_host_unusual
                && pass.read_prompt
                && roll.te == pass.page_te
                && !late_roll(entry.appended_at_ms, now_ms)
            {
                let _ = presentation::maybe_heal_host_unusual(parts.store, group, now_ms, true)?;
            }
            let mut privacy = parts.store.privacy(&group.group_id)?;
            if privacy.roll_appended_at_ms != entry.appended_at_ms {
                draw_u(&mut privacy, entry.appended_at_ms, group.te)?;
                parts.store.put_privacy(&group.group_id, &privacy)?;
            }
        }
        EnvKind::Leave => {
            super::roster::record_leave(parts.store, group, &entry.envelope)?;
            let p: [u8; 32] = entry
                .envelope
                .payload
                .as_slice()
                .try_into()
                .map_err(|_| fail("policy_rejected", "leave subject"))?;
            let row = presentation::subject(parts.store, group, &p)?;
            presentation::membership(
                parts.store,
                group,
                entry,
                &[presentation::change(&row, group, "left")],
                None,
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn record_application(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    plaintext: &[u8],
    sender_leaf: u32,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    if header.kind == EnvKind::Tombstone {
        let post_id = b64(&header.post_id);
        let mut rows = parts.store.history(&group.group_id)?;
        if let Some(row) = rows.iter_mut().find(|row| row.post_id == post_id) {
            let tree: Vec<([u8; 32], u32)> =
                parts.store.read("rf/lg/tree", &group.group_id)?.unwrap_or_default();
            let sender = tree
                .iter()
                .find(|(_, leaf)| *leaf == sender_leaf)
                .map(|(p, _)| p)
                .ok_or_else(|| fail("policy_rejected", "delete sender"))?;
            if b64(sender) != row.author_p {
                require_state_admin(parts, group, sender_leaf)?;
            }
            "deleted".clone_into(&mut row.state);
            row.body.clear();
            row.reactions.clear();
            row.attachments.clear();
            row.send = None;
        }
        super::media::erase(parts.store, &group.group_id, &header.post_id)?;
        parts.store.put_history(&group.group_id, &rows)?;
        let post_log_seq = parts
            .store
            .history(&group.group_id)?
            .iter()
            .find(|row| row.post_id == post_id)
            .and_then(|row| row.log_seq)
            .unwrap_or(entry.seq);
        events.push(events::post_deleted_event(&group.group_id, &post_id, post_log_seq, entry.seq));
        return Ok(());
    }
    if header.kind == EnvKind::State {
        return apply_state(parts, group, trim_pad(plaintext), sender_leaf, entry, events);
    }
    if header.kind != EnvKind::Post {
        return Ok(());
    }
    if !accept_post_identity(parts, group, entry, sender_leaf, &b64(&header.post_id))? {
        return Ok(());
    }
    let Some(frame) = parse_frame(plaintext) else {
        return Ok(());
    };
    if matches!(frame.kind, "edit" | "reaction") {
        return super::mutation::receive(
            parts,
            group,
            entry,
            frame.kind,
            frame.content,
            sender_leaf,
        );
    }
    if frame.kind == "application" {
        return apply_profile_post(parts, group, frame.content, sender_leaf);
    }
    store_received(parts, group, entry, &frame, sender_leaf, events)
}

fn note_sent(
    parts: &Parts<'_>,
    group: &GroupRow,
    post_id: [u8; 16],
    kind: EnvKind,
    log_seq: u64,
    appended_at: u64,
) -> Result<(), SdkError> {
    let id = b64(&post_id);
    let mut rows = parts.store.history(&group.group_id)?;
    let Some(row) = rows.iter_mut().find(|row| row.post_id == id) else {
        return Ok(());
    };
    if kind == EnvKind::Post && row.log_seq.is_some_and(|sequence| sequence != log_seq) {
        return super::mutation::reject(parts, group, log_seq, "duplicate_post_id");
    }
    if kind == EnvKind::Tombstone {
        row.state = "deleted".into();
        row.body.clear();
        row.reactions.clear();
        row.attachments.clear();
        row.send = None;
        super::media::mark_deleted(parts.store, &group.group_id, &id, log_seq)?;
        return parts.store.put_history(&group.group_id, &rows);
    }
    if kind != EnvKind::Post || row.state == "deleted" {
        return Ok(());
    }
    row.log_seq = Some(log_seq);
    row.appended_at = Some(appended_at);
    "sent".clone_into(&mut row.state);
    super::media::accept(parts.store, &group.group_id, &post_id)?;
    super::media::restore_projection(parts.store, &group.group_id, &post_id, row)?;
    parts.store.put_history(&group.group_id, &rows)
}

async fn read_page(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now_ms: u64,
) -> Result<(ReadReply, ReadPageMeta), SdkError> {
    let body = ReadRequest { from_seq: group.applied_seq.saturating_add(1), limit: 64 }.encode();
    let late_open = std::cell::Cell::new(false);
    let (reply, meta) = member_op_tracked(
        &group.host_node_id,
        super::session::MemberContext { root: &parts.root, store: parts.store },
        group.group_id,
        TrackedMemberOp { op: "read", body: &body, now_ms },
        || async {
            let outcome = commit::open_frame_outcome(
                parts.store,
                group,
                &parts.root,
                now_ms,
                &group.owner_seed,
            )
            .await?;
            late_open.set(outcome.late_reply);
            Ok(outcome.frame)
        },
    )
    .await?;
    presentation::sync_stored_warnings(parts.store, group)?;
    if reply.status != "ok" {
        return Err(fail(super::session::status_code(&reply.status), reply.status));
    }
    presentation::warning(group, "host_ip_visible", json!({"host_node":group.host_node_id}));
    let page = ReadReply::decode(&reply_bytes(&reply)?)
        .map_err(|error| fail("bad_request", error.to_string()))?;
    if page.genesis != group.genesis || page.last_seq < group.applied_seq {
        return Err(fail("policy_rejected", "host log binding or cursor rollback"));
    }
    presentation::observe_heads(parts.store, group, &page.entries)?;
    group.log_seq = page.last_seq;
    group.floor_seq = page.floor_seq;
    super::authority::state(group, &page.admin_chain, None)?;
    // Later links remain proof material; only accepted log entries alter current roles.
    parts.store.write("rf/lg/authority-proof-cache", &group.group_id, &page.admin_chain)?;
    Ok((
        page,
        ReadPageMeta {
            live_baseline: meta.live_baseline,
            read_prompt: !late_reply(0, meta.call_elapsed_ms),
            late_open: late_open.get(),
        },
    ))
}

async fn fetch_blob(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    reference: &[u8; 32],
    now_ms: u64,
) -> Result<(Vec<u8>, bool, bool), SdkError> {
    let mut bytes = Vec::new();
    let mut any_late_open = false;
    let mut all_prompt = true;
    for idx in 0..=32 {
        let mut body = ramflux_crypto::large_group::LgWriter::default();
        body.fixed(reference).u32(idx);
        let late_open = std::cell::Cell::new(false);
        let (reply, meta) = member_op_tracked(
            &group.host_node_id,
            super::session::MemberContext { root: &parts.root, store: parts.store },
            group.group_id,
            TrackedMemberOp { op: "blob.get", body: &body.finish(), now_ms },
            || async {
                let outcome = commit::open_frame_outcome(
                    parts.store,
                    group,
                    &parts.root,
                    now_ms,
                    &group.owner_seed,
                )
                .await?;
                late_open.set(outcome.late_reply);
                Ok(outcome.frame)
            },
        )
        .await?;
        presentation::sync_stored_warnings(parts.store, group)?;
        any_late_open |= late_open.get();
        if late_reply(0, meta.call_elapsed_ms) {
            all_prompt = false;
        }
        if reply.status == "not_found" && idx > 0 {
            break;
        }
        if reply.status != "ok" {
            return Err(fail(super::session::status_code(&reply.status), reply.status));
        }
        let chunk = reply_bytes(&reply)?;
        if chunk.len() > super::host::CHUNK_BYTES
            || bytes.len().saturating_add(chunk.len()) > 16 * 1024 * 1024
        {
            return Err(fail("too_large", "group blob"));
        }
        bytes.extend_from_slice(&chunk);
        if chunk.len() < super::host::CHUNK_BYTES {
            break;
        }
    }
    if blake3::hash(&bytes).as_bytes() != reference {
        return Err(fail("bad_request", "group blob content address"));
    }
    Ok((bytes, any_late_open, all_prompt))
}

async fn resubmit(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now_ms: u64,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    if super::admit::resume(client, parts, group, now_ms).await? {
        return Ok(());
    }
    let Some(out) = parts.store.outbox(&group.group_id)? else {
        return Ok(());
    };
    if super::media::reconcile_outbox(parts.store, group, &out)?
        || post::reconcile_text_outbox(parts.store, group, &out, now_ms, events)?
    {
        return Ok(());
    }
    let envelope = ramflux_crypto::large_group::Envelope::decode(&out.bytes)
        .map_err(|error| fail("internal", error.to_string()))?;
    if !matches!(envelope.header.lifecycle, ramflux_crypto::large_group::Lifecycle::None) {
        return Ok(());
    }
    if now_ms.saturating_sub(out.prepared_at_ms) < 30_000 {
        return Ok(());
    }
    let bucket = if out.kind == "commit" || out.kind == "state" { "commit" } else { "post" };
    if envelope.header.kind == ramflux_crypto::large_group::EnvKind::Commit {
        super::commit_blob::ensure_upload(parts, group, &envelope.header, now_ms).await?;
    }
    // `maintain` only reaches here with the host head equal to our applied state, so a queued
    // commit that fails the gate is not in the log and can be discarded.
    match super::revocation::retry_gate(client, parts.store, &envelope.header)? {
        super::revocation::Retry::Go => {}
        super::revocation::Retry::Wait
            if !super::revocation::wait_expired(out.prepared_at_ms, now_ms) =>
        {
            return Ok(());
        }
        _ => {
            commit::discard_quiet(parts, &group.group_id);
            parts.store.clear_outbox(&group.group_id)?;
            return Ok(());
        }
    }
    let receipt = match commit::submit(parts, group, &out.bytes, bucket, now_ms).await {
        Ok(receipt) => receipt,
        Err(error) => {
            if post::settle_refusal(parts.store, group, &error, now_ms, events)?
                || super::revocation::settle_refusal(parts, &group.group_id, &error)?
            {
                return Ok(());
            }
            return Err(error);
        }
    };
    if envelope
        .header
        .removed
        .iter()
        .any(|row| row.ground == ramflux_crypto::large_group::RemoveGround::Ban)
    {
        return Ok(()); // Ordered replay alone joins the pending MLS commit and anchor policy.
    }
    if out.kind == "commit" {
        commit::merge_own(parts, group, now_ms)?;
        let envelope = ramflux_crypto::large_group::Envelope::decode(&out.bytes)
            .map_err(|error| fail("bad_request", error.to_string()))?;
        if let Some(public) = &envelope.header.join_pk_new {
            super::rotation::note_public(parts.store, group, public, receipt.appended_at_ms)?;
        }
    }
    parts.store.clear_outbox(&group.group_id)?;
    let _ = receipt;
    Ok(())
}

struct ReceivedFrame<'a> {
    kind: &'static str,
    content: &'a [u8],
    refs: Vec<[u8; 32]>,
    mentions: Vec<String>,
    reply_to: Option<String>,
}

fn trim_pad(bytes: &[u8]) -> &[u8] {
    match bytes.iter().rposition(|byte| *byte != 0) {
        Some(index) => &bytes[..=index],
        None => &[],
    }
}

fn parse_frame(bytes: &[u8]) -> Option<ReceivedFrame<'_>> {
    let mut dec = LgReader::new(bytes);
    let kind = match dec.u8().ok()? {
        1 => "text",
        2 => "card",
        3 => "attachment",
        4 => "application",
        5 => "edit",
        6 => "reaction",
        _ => return None,
    };
    let content = dec.var(64 * 1024).ok()?;
    let count = usize::try_from(dec.u32().ok()?).ok()?;
    if count > 64 {
        return None;
    }
    let mut refs = Vec::with_capacity(count);
    for _ in 0..count {
        refs.push(dec.fixed::<32>().ok()?);
    }
    let (mentions, reply_to) = read_frame_tail(&mut dec);
    Some(ReceivedFrame { kind, content, refs, mentions, reply_to })
}

fn read_frame_tail(dec: &mut LgReader<'_>) -> (Vec<String>, Option<String>) {
    let Ok(named) = dec.u32() else {
        return (Vec::new(), None);
    };
    if named > 50 {
        return (Vec::new(), None);
    }
    let mut mentions = Vec::new();
    for _ in 0..named {
        let Ok(raw) = dec.var(256) else {
            return (mentions, None);
        };
        if let Ok(text) = String::from_utf8(raw.to_vec()) {
            mentions.push(text);
        }
    }
    let reply_to = dec
        .var(128)
        .ok()
        .and_then(|raw| String::from_utf8(raw.to_vec()).ok())
        .filter(|text| !text.is_empty());
    (mentions, reply_to)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum StateTag {
    Roster,
    #[serde(other)]
    Other,
}

#[derive(serde::Deserialize)]
struct StateKind {
    kind: Option<StateTag>,
}

fn apply_state(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    bytes: &[u8],
    sender_leaf: u32,
    entry: &ramflux_crypto::large_group::LogView,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let now_ms = entry.appended_at_ms;
    let log_seq = entry.seq;
    let roster_state = serde_json::from_slice::<StateKind>(bytes)
        .is_ok_and(|state| matches!(state.kind, Some(StateTag::Roster)));
    if bytes.len() > super::admission::MAX_BYTES && roster_state {
        return Err(fail("too_large", "admission State exceeds 1 MiB"));
    }
    if !roster_state
        && entry.envelope.header.revoke_ban_ids.is_empty()
        && matches!(entry.envelope.header.auth, ramflux_crypto::large_group::EnvAuth::AdminSig(_))
        && entry.envelope.header.post_id == super::settings::document_id(bytes)?
    {
        return apply_settings(parts, group, bytes, sender_leaf, entry);
    }
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        if !entry.envelope.header.revoke_ban_ids.is_empty() {
            return Err(fail("policy_rejected", "malformed unban plaintext"));
        }
        return Ok(());
    };
    if !entry.envelope.header.revoke_ban_ids.is_empty()
        && value.get("kind").and_then(Value::as_str) != Some("unban")
    {
        return Err(fail("policy_rejected", "revocations require a verified unban state"));
    }
    match value.get("kind").and_then(Value::as_str) {
        Some("dissolved") => {
            require_state_admin(parts, group, sender_leaf)?;
            let author = parts
                .store
                .roster(&group.group_id)?
                .into_iter()
                .find(|row| row.leaf == Some(sender_leaf))
                .ok_or_else(|| fail("policy_rejected", "dissolve sender"))?;
            if author.p != group.owner_p {
                return Err(fail("policy_rejected", "dissolve owner"));
            }
            super::authority::dissolve(parts, group, entry)?;
        }
        Some("settings") => {
            apply_settings(parts, group, bytes, sender_leaf, entry)?;
        }
        Some("unban") => super::ban::apply_unban(parts, group, entry, sender_leaf, &value)?,
        Some("roster") => {
            if bytes.len() > super::admission::MAX_BYTES {
                return Err(fail("too_large", "admission State exceeds 1 MiB"));
            }
            super::roster::apply_state(parts.store, group, &value)?;
            if entry.seq == 1 && (value.get("name").is_some() || value.get("approval").is_some()) {
                apply_settings(parts, group, bytes, sender_leaf, entry)?;
            }
        }
        Some("snapshot") => {
            // A fresh joiner holds an empty verified roster until this first snapshot.
            let was_empty = parts.store.roster(&group.group_id)?.is_empty();
            super::roster::apply_snapshot(
                parts,
                group,
                &value,
                now_ms,
                &entry.envelope.header.ban_set_hash,
            )?;
            parts.store.write("rf/lg/snapshot-seq", &group.group_id, &log_seq)?;
            parts.store.remove("rf/lg/snapshot-due", &group.group_id)?;
            if was_empty {
                // Existing settings event: clients reload info, members and owner.
                events.push(events::settings_event(&group.group_id, None, None, None));
            }
        }
        Some("join_key") => super::rotation::receive(parts, group, &value, now_ms)?,
        _ => {}
    }
    Ok(())
}

fn apply_settings(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    bytes: &[u8],
    sender_leaf: u32,
    entry: &ramflux_crypto::large_group::LogView,
) -> Result<(), SdkError> {
    if let Err(error) = require_state_admin(parts, group, sender_leaf) {
        // Roster storage failures use the group's internal backend error code.
        if matches!(error, SdkError::Mls { code: "internal", .. } | SdkError::Storage(_)) {
            return Err(error);
        }
        return super::settings::drop_error(parts, group, entry.seq, error);
    }
    super::settings::receive(parts, group, bytes, entry)
}

fn require_state_admin(
    parts: &Parts<'_>,
    group: &GroupRow,
    sender_leaf: u32,
) -> Result<(), SdkError> {
    let tree: Vec<([u8; 32], u32)> =
        parts.store.read("rf/lg/tree", &group.group_id)?.unwrap_or_default();
    let p = tree
        .iter()
        .find(|(_, leaf)| *leaf == sender_leaf)
        .map(|(p, _)| p)
        .ok_or_else(|| fail("policy_rejected", "state sender"))?;
    let chain: Vec<Vec<u8>> =
        parts.store.read("rf/lg/admin-chain", &group.group_id)?.unwrap_or_default();
    if super::roster::verify_admin_chain(group, &chain)?.contains(p) {
        Ok(())
    } else {
        Err(fail("policy_rejected", "state requires an admin"))
    }
}

fn apply_profile_post(
    parts: &Parts<'_>,
    group: &GroupRow,
    content: &[u8],
    sender_leaf: u32,
) -> Result<(), SdkError> {
    let Ok(value) = serde_json::from_slice::<Value>(content) else {
        return Ok(());
    };
    if value.get("kind").and_then(Value::as_str) != Some("profile") {
        return Ok(());
    }
    let Some(raw) = value.get("self_name").and_then(Value::as_str) else {
        return Ok(());
    };
    let Ok(cleaned) = display::clean_self_name(raw) else {
        return Ok(());
    };
    let mut rows = parts.store.roster(&group.group_id)?;
    let Some(row) = rows.iter_mut().find(|row| row.leaf == Some(sender_leaf)) else {
        return Ok(());
    };
    row.self_name = cleaned;
    parts.store.put_roster(&group.group_id, &rows)
}

fn accept_post_identity(
    parts: &Parts<'_>,
    group: &GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    sender_leaf: u32,
    post_id: &str,
) -> Result<bool, SdkError> {
    let rows = parts.store.history(&group.group_id)?;
    let Some(row) = rows.iter().find(|row| row.post_id == post_id) else {
        return Ok(true);
    };
    if row.log_seq == Some(entry.seq) {
        return Ok(false);
    }
    if row.log_seq.is_none() && row.is_me {
        let roster = parts.store.roster(&group.group_id)?;
        if roster
            .iter()
            .any(|sender| sender.leaf == Some(sender_leaf) && b64(&sender.p) == row.author_p)
        {
            return Ok(true);
        }
    }
    super::mutation::reject(parts, group, entry.seq, "duplicate_post_id")?;
    Ok(false)
}

fn store_received(
    parts: &Parts<'_>,
    group: &GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    frame: &ReceivedFrame<'_>,
    sender_leaf: u32,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let post_id = b64(&entry.envelope.header.post_id);
    let roster = parts.store.roster(&group.group_id)?;
    let author = roster.iter().find(|row| row.leaf == Some(sender_leaf));
    let cached_members: Vec<(u32, Option<[u8; 32]>, Option<String>)> =
        parts.store.read("rf/lg/tree-anchors", &group.group_id)?.unwrap_or_default();
    let own_anchor = cached_members
        .iter()
        .find(|(leaf, _, _)| *leaf == group.own_leaf)
        .and_then(|(_, _, root)| root.clone())
        .unwrap_or_default();
    let tree_member = if author.is_none() {
        cached_members.into_iter().find(|(leaf, _, _)| *leaf == sender_leaf)
    } else {
        None
    };
    let mine = display::our_p(&group.owner_seed);
    let resolved_p =
        author.map(|row| row.p).or_else(|| tree_member.as_ref().and_then(|(_, p, _)| *p));
    let resolved_anchor = author
        .map(|row| row.anchor.clone())
        .or_else(|| tree_member.and_then(|(_, _, root)| root))
        .unwrap_or_default();
    let is_me = resolved_p.is_some_and(|p| p == mine)
        || (!own_anchor.is_empty() && resolved_anchor == own_anchor);
    let author_p = resolved_p.map_or_default(|p| b64(&p));
    let (body, attachments) = if frame.kind == "attachment" {
        (String::new(), {
            if !frame.refs.is_empty() {
                return Err(fail("layout_invalid", "native media refs"));
            }
            super::media::remember_received(
                parts.store,
                &group.group_id,
                &entry.envelope.header.post_id,
                entry.envelope.header.epoch,
                frame.content,
            )?;
            Vec::new()
        })
    } else {
        (String::from_utf8_lossy(frame.content).into_owned(), Vec::new())
    };
    let mut rows = parts.store.history(&group.group_id)?;
    let stored = HistoryRow {
        log_seq: Some(entry.seq),
        appended_at: Some(entry.appended_at_ms),
        post_id: post_id.clone(),
        kind: frame.kind.to_owned(),
        body: body.clone(),
        author_p,
        author_anchor: resolved_anchor,
        is_me,
        state: "sent".to_owned(),
        send: Some(json!({ "state": "sent" })),
        attachments,
        mentions: frame.mentions.clone(),
        reply_to: frame.reply_to.clone(),
        revision: 1,
        edited_at: None,
        reactions: std::collections::BTreeMap::new(),
    };
    if let Some(existing) = rows.iter_mut().find(|row| row.post_id == stored.post_id) {
        *existing = stored;
    } else {
        rows.push(stored);
    }
    parts.store.put_history(&group.group_id, &rows)?;
    if frame.kind == "attachment" {
        return Ok(());
    }
    let author_body = leaf_author(parts, group, sender_leaf);
    events.push(events::post_event(
        &group.group_id,
        json!({
            "log_seq": entry.seq,
            "appended_at": entry.appended_at_ms,
            "kind": frame.kind,
            "post_id": post_id,
            "author": author_body,
            "body": body.clone(),
            "text": body,
            "reply_to": frame.reply_to,
            "mentions": frame.mentions,
            "state": "visible",
            "revision": 1,
            "edited_at": Value::Null,
            "reactions": [],
        }),
    ));
    Ok(())
}

fn leaf_author(parts: &Parts<'_>, group: &GroupRow, sender_leaf: u32) -> Value {
    let Ok(roster) = parts.store.roster(&group.group_id) else {
        return json!({
            "anchor": "",
            "display": Value::Null,
            "display_source": Value::Null,
            "ai_flag": false,
            "is_me": false,
        });
    };
    let row = roster.iter().find(|row| row.leaf == Some(sender_leaf));
    let mine = display::our_p(&group.owner_seed);
    let anchor = row.map_or("", |row| row.anchor.as_str());
    let mine_anchor = roster.iter().find(|row| row.p == mine).map_or("", |row| row.anchor.as_str());
    let is_me =
        row.is_some_and(|row| row.p == mine) || !mine_anchor.is_empty() && anchor == mine_anchor;
    let self_name = row.and_then(|row| row.self_name.as_deref());
    let resolved = display::resolve_display(None, self_name, is_me);
    json!({
        "anchor": anchor,
        "display": resolved.display,
        "display_source": resolved.display_source,
        "ai_flag": row.is_some_and(|row| row.ai_flag != 0),
        "is_me": is_me,
    })
}

fn soft(error: &SdkError) -> bool {
    match error {
        SdkError::Mls { code, .. } => matches!(*code, "rate_limited" | "internal" | "queued"),
        _ => true,
    }
}

fn project_received(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    received: &ramflux_mls::ReceivedMessage,
    now_ms: u64,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    match received {
        ramflux_mls::ReceivedMessage::Application { plaintext, aad, epoch, sender_leaf } => {
            if *epoch != header.epoch || *aad != header.aad_bytes() {
                return Err(fail("policy_rejected", "application envelope AAD"));
            }
            record_application(parts, group, entry, plaintext, *sender_leaf, events)?;
        }
        ramflux_mls::ReceivedMessage::Commit { epoch, removed, authenticated } => {
            super::authority::authenticated_transfer(group, entry, authenticated)?;
            super::ban::authenticated(group, entry, authenticated)?;
            group.epoch = *epoch;
            if *removed {
                group.removed = true;
                group.member = false;
                super::settings::erase(parts, &group.group_id)?;
                super::media::fence_unpublished(parts.store, &group.group_id)?;
            }
            project_commit(parts, group, entry, now_ms)?;
            if *removed {
                group.join_sk = [0; 32];
                parts.store.put_retired(&group.group_id, &[])?;
                parts.store.clear_membership_outbox(&group.group_id)?;
                super::ban::clear_projection_undo(parts.store, &group.group_id)?;
            }
        }
        ramflux_mls::ReceivedMessage::Proposal { .. }
        | ramflux_mls::ReceivedMessage::Own { .. } => {
            note_sent(parts, group, header.post_id, header.kind, entry.seq, entry.appended_at_ms)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
