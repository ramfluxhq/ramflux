// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Oldest-ready admission selection, explicit approvals and bounded funded commit turns.

use ramflux_crypto::large_group::JoinKind;
use serde::{Deserialize, Serialize};

use super::{
    Parts, admission,
    admit::{self, Ready},
    commit::{self, QueuedJoin},
    fill, host, join, roster,
    store::{GroupRow, Store},
    tokens,
};
use crate::SdkError;

const APPROVALS: &str = "rf/lg/admission-approvals";
const OUTCOMES: &str = "rf/lg/admission-outcomes";
const HOT: &str = "rf/lg/election-hot";

/// True while the last host poll showed joins waiting for this device's election turn.
pub(super) fn hot(store: &Store, id: &[u8; 32]) -> Result<bool, SdkError> {
    Ok(store.read::<bool>(HOT, id)?.unwrap_or(false))
}

#[derive(Serialize, Deserialize)]
struct Approval {
    p: [u8; 32],
    nonce: [u8; 16],
    request_hash: [u8; 32],
    authority: [u8; 32],
    approver: [u8; 32],
    withdrawn: bool,
    expires: u64,
}

#[derive(Serialize, Deserialize)]
struct Rejected {
    p: [u8; 32],
    nonce: [u8; 16],
    request_hash: [u8; 32],
    reason: String,
    expires: u64,
}

pub(super) fn clear(store: &Store, id: &[u8; 32]) -> Result<(), SdkError> {
    fill::clear(store, id)?;
    store.remove(APPROVALS, id)?;
    store.remove(OUTCOMES, id)?;
    store.remove(HOT, id)?;
    store.remove("rf/lg/election-polled-at", id)
}

pub(super) fn reserve(group: &GroupRow) -> u32 {
    if group.admin { 5 } else { 9 }
}

pub(super) fn approve(
    store: &Store,
    group: &GroupRow,
    row: &QueuedJoin,
    now: u64,
) -> Result<(), SdkError> {
    super::admin::require_admin(group)?;
    let mut approvals = live_approvals(store, group, now)?;
    if let Some(existing) = approvals.iter().find(|approval| {
        approval.p == row.p
            && approval.nonce == row.request_nonce
            && approval.request_hash == row.request_hash
    }) {
        if existing.withdrawn {
            return Err(host::fail("request_decided", "declining"));
        }
        if existing.authority == group.authority_hash
            && existing.approver == super::display::our_p(&group.owner_seed)
        {
            return Ok(());
        }
    }
    approvals.retain(|approval| {
        approval.withdrawn || (approval.authority == group.authority_hash && approval.p != row.p)
    });
    if approvals.len() >= 200 {
        return Err(host::fail("rate_limited", "pending approvals"));
    }
    approvals.push(Approval {
        p: row.p,
        nonce: row.request_nonce,
        request_hash: row.request_hash,
        authority: group.authority_hash,
        approver: super::display::our_p(&group.owner_seed),
        withdrawn: false,
        expires: row.expires_at,
    });
    store.project(|pending| {
        pending.write(APPROVALS, &group.group_id, &approvals)?;
        let mut view = pending.view(&group.group_id)?;
        if let Some(rows) = &mut view.pending {
            let id = host::b64(&row.p);
            rows.retain(|value| {
                value.get("request_id").and_then(serde_json::Value::as_str) != Some(id.as_str())
            });
        }
        pending.put_view(&group.group_id, &view)
    })
}

pub(super) fn approved(
    store: &Store,
    group: &GroupRow,
    row: &QueuedJoin,
) -> Result<bool, SdkError> {
    if !group.admin {
        return Ok(false);
    }
    let approvals: Vec<Approval> = store.read(APPROVALS, &group.group_id)?.unwrap_or_default();
    Ok(approvals.iter().any(|approval| {
        !approval.withdrawn
            && approval.p == row.p
            && approval.nonce == row.request_nonce
            && approval.request_hash == row.request_hash
            && approval.authority == group.authority_hash
            && approval.approver == super::display::our_p(&group.owner_seed)
    }))
}

pub(super) fn withdrawn(
    store: &Store,
    group: &GroupRow,
    row: &QueuedJoin,
) -> Result<bool, SdkError> {
    let approvals: Vec<Approval> = store.read(APPROVALS, &group.group_id)?.unwrap_or_default();
    Ok(approvals.iter().any(|approval| {
        approval.withdrawn
            && approval.p == row.p
            && approval.nonce == row.request_nonce
            && approval.request_hash == row.request_hash
    }))
}

#[derive(Clone, Copy)]
pub(super) struct Withdrawal {
    pub p: [u8; 32],
    pub nonce: [u8; 16],
    pub request_hash: [u8; 32],
    pub expires: u64,
}

pub(super) fn withdraw(
    store: &Store,
    group: &GroupRow,
    target: Withdrawal,
    now: u64,
) -> Result<(), SdkError> {
    let Withdrawal { p, nonce, request_hash, expires } = target;
    let mut approvals = live_approvals(store, group, now)?;
    approvals.retain(|approval| approval.p != p);
    if approvals.len() >= 200 {
        return Err(host::fail("rate_limited", "approval intent capacity"));
    }
    approvals.push(Approval {
        p,
        nonce,
        request_hash,
        authority: group.authority_hash,
        approver: super::display::our_p(&group.owner_seed),
        withdrawn: true,
        expires,
    });
    store.write(APPROVALS, &group.group_id, &approvals)
}

fn live_approvals(store: &Store, group: &GroupRow, now: u64) -> Result<Vec<Approval>, SdkError> {
    let mut approvals: Vec<Approval> = store.read(APPROVALS, &group.group_id)?.unwrap_or_default();
    approvals.retain(|approval| approval.expires > now);
    store.write(APPROVALS, &group.group_id, &approvals)?;
    Ok(approvals)
}

pub(super) fn retire(
    store: &Store,
    group: &GroupRow,
    p: [u8; 32],
    nonce: [u8; 16],
    request_hash: [u8; 32],
) -> Result<(), SdkError> {
    store.project(|pending| {
        super::admit::retire_request(pending, group, &p, &nonce, &request_hash)?;
        let mut approvals: Vec<Approval> =
            pending.read(APPROVALS, &group.group_id)?.unwrap_or_default();
        approvals.retain(|approval| {
            !(approval.p == p && approval.nonce == nonce && approval.request_hash == request_hash)
        });
        pending.write(APPROVALS, &group.group_id, &approvals)
    })
}

pub(super) fn ready_allowed(
    store: &Store,
    group: &GroupRow,
    ready: &Ready,
) -> Result<bool, SdkError> {
    let p = join::parse_opened(&ready.entry.admission.raw)?.p;
    let approvals: Vec<Approval> = store.read(APPROVALS, &group.group_id)?.unwrap_or_default();
    let matches = |approval: &&Approval| {
        approval.p == p
            && approval.nonce == ready.entry.nonce
            && approval.request_hash == ready.request_hash
    };
    if approvals.iter().filter(matches).any(|approval| approval.withdrawn) {
        return Ok(false);
    }
    if group.approval && ready.entry.admission.kind == JoinKind::Invite.code() {
        return Ok(group.admin
            && approvals.iter().filter(matches).any(|approval| {
                !approval.withdrawn
                    && approval.authority == group.authority_hash
                    && approval.approver == super::display::our_p(&group.owner_seed)
            }));
    }
    Ok(true)
}

pub(super) fn prepare(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &GroupRow,
    row: &QueuedJoin,
    now: u64,
) -> Result<Ready, SdkError> {
    if row.outcome.is_some() || row.expires_at <= now {
        return Err(host::fail("request_decided", "not live"));
    }
    let retired = parts.store.retired(&group.group_id)?;
    if !commit::join_key_known(group, &retired, &row.join_pk_id, now) {
        return Err(host::fail("policy_rejected", "unknown admission join key"));
    }
    let plain = commit::open_with_keys(group, &retired, &row.sealed, now)?;
    let opened = join::parse_opened(&plain)?;
    if opened.p != row.p {
        return Err(host::fail("policy_rejected", "request pseudonym"));
    }
    if parts.store.roster(&group.group_id)?.iter().any(|member| member.p == row.p) {
        return Err(host::fail("policy_rejected", "request pseudonym is already a member"));
    }
    let entry = roster::Admission {
        kind: row.kind.code(),
        join_pk_id: row.join_pk_id,
        raw: roster::raw(&opened),
    };
    roster::verify(parts.store, group, &entry)?;
    if ramflux_mls::key_package_signature_key(&row.key_package).map_err(SdkError::from)? != opened.p
    {
        return Err(host::fail("policy_rejected", "KeyPackage pseudonym"));
    }
    super::revocation::require_admission(client, &opened, row.kind)
        .map_err(|error| SdkError::InboundPending(error.to_string()))?;
    let package_ref = parts.mls.validate_add_package(&group.group_id, &row.key_package)?;
    Ok(Ready {
        entry: admission::Entry { admission: entry, nonce: row.request_nonce, package_ref },
        package: row.key_package.clone(),
        request_hash: row.request_hash,
        expires: row.expires_at,
    })
}

pub(super) fn reject_ready(
    store: &Store,
    group: &GroupRow,
    ready: &Ready,
    error: &SdkError,
) -> Result<(), SdkError> {
    let row = QueuedJoin {
        p: join::parse_opened(&ready.entry.admission.raw)?.p,
        join_pk_id: ready.entry.admission.join_pk_id,
        key_package: Vec::new(),
        sealed: Vec::new(),
        kind: JoinKind::from_code(ready.entry.admission.kind)
            .map_err(|e| host::fail("internal", e.to_string()))?,
        requested_at: 0,
        expires_at: ready.expires,
        request_nonce: ready.entry.nonce,
        reply_hpke_pk: Vec::new(),
        request_hash: ready.request_hash,
        outcome: None,
    };
    reject(store, group, &row, error)
}

fn reject(
    store: &Store,
    group: &GroupRow,
    row: &QueuedJoin,
    error: &SdkError,
) -> Result<(), SdkError> {
    let mut rejected: Vec<Rejected> = store.read(OUTCOMES, &group.group_id)?.unwrap_or_default();
    rejected.retain(|old| old.p != row.p);
    rejected.retain(|old| old.expires > row.requested_at);
    if rejected.len() >= 200 {
        rejected.drain(..rejected.len().saturating_sub(199));
    }
    let reason = match error {
        SdkError::Mls { code, .. } => *code,
        _ => "invalid_request",
    };
    rejected.push(Rejected {
        p: row.p,
        nonce: row.request_nonce,
        request_hash: row.request_hash,
        reason: reason.to_owned(),
        expires: row.expires_at,
    });
    store.write(OUTCOMES, &group.group_id, &rejected)
}

pub(super) async fn run(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now: u64,
) -> Result<(), SdkError> {
    if admit::pending(parts.store, &group.group_id)? {
        admit::resume(client, parts, group, now).await?;
        return Ok(());
    }
    if super::leave::pending(parts.store, &group.group_id)? {
        return Ok(());
    }
    let gap = if group.admin {
        ramflux_crypto::large_group::ADMIN_COMMIT_GAP_MS
    } else {
        ramflux_crypto::large_group::MEMBER_COMMIT_GAP_MS
    };
    if group.last_commit_ms != 0 && now.saturating_sub(group.last_commit_ms) < gap {
        return Ok(());
    }
    let last: u64 = parts.store.read("rf/lg/election-polled-at", &group.group_id)?.unwrap_or(0);
    if now >= last && now - last < super::lifecycle::PENDING_POLL_MS {
        return Ok(());
    }
    parts.store.write("rf/lg/election-polled-at", &group.group_id, &now)?;
    let mut queued = commit::fetch_pending(parts, group).await?;
    // Pending joins keep this group on the poll every turn, not only when the sweep reaches it.
    if queued.is_empty() {
        parts.store.remove(HOT, &group.group_id)?;
    } else {
        parts.store.write(HOT, &group.group_id, &true)?;
    }
    queued.sort_by_key(|row| (row.requested_at, row.p, row.request_nonce));
    let live: Vec<_> = queued.iter().map(|row| (row.p, row.request_nonce)).collect();
    let mut rejected: Vec<Rejected> =
        parts.store.read(OUTCOMES, &group.group_id)?.unwrap_or_default();
    rejected.retain(|old| live.contains(&(old.p, old.nonce)));
    parts.store.write(OUTCOMES, &group.group_id, &rejected)?;
    live_approvals(parts.store, group, now)?;
    let mut selected = select(client, parts, group, queued, &rejected, now)?;
    let oldest = fill::observe(parts.store, group, &selected, now)?;
    if !selected.is_empty() {
        let (limit, remaining) = tokens::commit_balance(parts.store, group, now)?;
        let delay = fill::delay(limit, remaining);
        if (selected.len() == admission::MAX_ENTRIES || now.saturating_sub(oldest) >= delay)
            && fill::funded(parts.store, group, &selected, now)?
        {
            let roster = parts.store.roster(&group.group_id)?;
            let mut eligible = Vec::new();
            for request in selected.drain(..) {
                let opened = join::parse_opened(&request.entry.admission.raw)?;
                let kind = JoinKind::from_code(request.entry.admission.kind)
                    .map_err(|error| host::fail("internal", error.to_string()))?;
                if commit::election_ready(group, &roster, &opened, kind, now)? {
                    eligible.push(request);
                }
            }
            if !eligible.is_empty() {
                tracing::debug!(
                    group_id = %host::b64(&group.group_id),
                    ready_at_ms = oldest, fill_delay_ms = delay,
                    ready_age_ms = now.saturating_sub(oldest), remaining_commit = remaining,
                    "group admission fill window released"
                );
                admit::begin(parts.store, group, eligible)?;
                admit::resume(client, parts, group, now).await?;
            }
        }
        // Optional inspection must not spend the tokens this ready queue needs to finish.
        return Ok(());
    }
    super::inspection::drain(parts, group, now).await
}

fn select(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group: &GroupRow,
    queued: Vec<QueuedJoin>,
    rejected: &[Rejected],
    now: u64,
) -> Result<Vec<Ready>, SdkError> {
    let mut selected: Vec<Ready> = Vec::new();
    for row in queued {
        if selected.len() >= admission::MAX_ENTRIES {
            break;
        }
        if row.outcome.is_some()
            || row.expires_at <= now
            || rejected.iter().any(|old| {
                old.p == row.p
                    && old.nonce == row.request_nonce
                    && old.request_hash == row.request_hash
            })
        {
            continue;
        }
        let ready = match prepare(client, parts, group, &row, now) {
            Ok(ready) => ready,
            Err(SdkError::InboundPending(_)) => continue,
            Err(
                error @ SdkError::Mls {
                    code:
                        "policy_rejected"
                        | "credential_rejected"
                        | "bad_request"
                        | "host_unusual"
                        | "mls"
                        | "too_large",
                    ..
                },
            ) => {
                reject(parts.store, group, &row, &error)?;
                continue;
            }
            Err(error) => return Err(error),
        };
        let opened = join::parse_opened(&ready.entry.admission.raw)?;
        super::inspection::enqueue(parts.store, group, &row, &opened, now)?;
        if super::ban_policy::banned(
            parts.store,
            &group.group_id,
            &join::credential_anchor(&opened.credential)?,
        )? {
            continue;
        }
        if withdrawn(parts.store, group, &row)?
            || (group.approval
                && row.kind == JoinKind::Invite
                && !approved(parts.store, group, &row)?)
        {
            continue;
        }
        let replacement = roster::replacement(parts.store, group, &ready.entry.admission)?;
        if replacement.is_some() && !selected.is_empty() {
            continue;
        }
        if replacement.is_none()
            && usize::try_from(group.leaf_count)
                .unwrap_or(usize::MAX)
                .saturating_add(selected.len())
                .saturating_add(1)
                > ramflux_mls::LEAF_CAP
        {
            break;
        }
        if selected.iter().any(|old| {
            old.entry.package_ref == ready.entry.package_ref
                || join::parse_opened(&old.entry.admission.raw).is_ok_and(|old| old.p == opened.p)
        }) {
            reject(
                parts.store,
                group,
                &row,
                &host::fail("policy_rejected", "duplicate batch request"),
            )?;
            continue;
        }
        selected.push(ready);
        admission::encode(&selected.iter().map(|ready| ready.entry.clone()).collect::<Vec<_>>())?;
        if replacement.is_some() {
            break;
        }
    }
    Ok(selected)
}
