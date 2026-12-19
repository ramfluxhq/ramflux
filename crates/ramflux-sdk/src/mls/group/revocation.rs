// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Live device authority at group-use/admission boundaries and bounded sibling removal.

use ramflux_crypto::custody::VerifiedRecord;
use ramflux_crypto::large_group::{EnvHeader, JoinKind, LgReader, RemoveGround};
use ramflux_protocol::custody::DeviceRef;

use super::{
    Parts, display, host, join, roster,
    store::{GroupRow, Store},
};
use crate::{RamfluxClient, SdkError};

const SCAN: &str = "rf/lg/revocation-pass";
const DUE: &str = "rf/lg/revocation-due";
const RETRY: &str = "rf/lg/revocation-retry";
const RETRY_GAP_MS: u64 = 60_000;
const CLEAN_TTL_MS: u64 = 300_000;
const OWNER_WARNED: &str = "rf/lg/revoked-owner-warned";
const GROUPS_PER_TURN: usize = 20;

fn current(client: &RamfluxClient, anchor: &str) -> Result<VerifiedRecord, SdkError> {
    client
        .current_custody_authority(anchor, crate::custody::network_now()?)?
        .ok_or_else(|| SdkError::InboundPending("group device authority unavailable".into()))
}

/// Fence group use only on a proven revocation of this device: the durable revoked marker or
/// the durable local pair fence. Unavailable authority, lapsed leases or clock errors never fence.
pub(super) fn require_not_revoked(client: &RamfluxClient) -> Result<(), SdkError> {
    let root = match &client.reader_account_root {
        Some(root) => root.as_path(),
        None => client.account_index()?.root(),
    };
    if crate::custody::agent_creation::host_branch_marked(
        root,
        &client.account_db()?.local_account_id,
    ) {
        return Err(host::fail("credential_rejected", "local group device is revoked"));
    }
    client.require_native_pair_device_not_revoked()
}

/// Whether this device is currently authorized for group use. `false` means uncertain: do
/// nothing this turn. The device-root record is only consulted here, never for the roster.
fn removal_ready(client: &RamfluxClient) -> bool {
    removal_check(client).is_some()
}

fn removal_check(client: &RamfluxClient) -> Option<()> {
    let own = client.owned_device_identity().ok()?;
    let branch = client.device_branch.as_ref()?;
    let authority = current(client, own.root_commitment()).ok()?;
    let reference = DeviceRef {
        account_anchor: own.root_commitment().to_owned(),
        device_id: own.device_id().to_owned(),
        device_epoch: branch.device_epoch,
    };
    let now = crate::custody::network_now().ok()?;
    let cert = authority.authorize(&reference, "group", now).ok()?;
    let branch_pk = branch.hybrid_public_key().ok()?;
    (branch.device_id == own.device_id() && cert.branch_signing_public_key == branch_pk)
        .then_some(())
}

fn credential_binding(
    credential: &[u8],
) -> Result<(DeviceRef, Box<[u8; ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BYTES]>), SdkError> {
    let mut dec = LgReader::new(credential);
    if dec.u8().map_err(|error| host::fail("bad_request", error.to_string()))?
        != ramflux_mls::CREDENTIAL_VERSION
    {
        return Err(host::fail("credential_rejected", "group credential version"));
    }
    let anchor = host::read_var(&mut dec, 256)?;
    let device = host::read_var(&mut dec, 256)?;
    let reference = DeviceRef {
        account_anchor: std::str::from_utf8(anchor)
            .map_err(|_| host::fail("bad_request", "group credential anchor"))?
            .to_owned(),
        device_id: std::str::from_utf8(device)
            .map_err(|_| host::fail("bad_request", "group credential device"))?
            .to_owned(),
        device_epoch: dec.u64().map_err(|error| host::fail("bad_request", error.to_string()))?,
    };
    let _set_epoch = dec.u64().map_err(|error| host::fail("bad_request", error.to_string()))?;
    let pk = Box::new(host::read_fixed::<{ ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BYTES }>(
        &mut dec,
    )?);
    let _signature = Box::new(host::read_fixed::<
        { ramflux_protocol::custody::HYBRID_SIGNATURE_BYTES },
    >(&mut dec)?);
    host::finish_dec(&dec)?;
    Ok((reference, pk))
}

enum Refusal {
    /// Authority could not be established: defer.
    Unknown(SdkError),
    /// A verified current record does not authorize the joiner.
    Denied(SdkError),
}

fn check_admission(
    client: &RamfluxClient,
    opened: &join::OpenedRoster,
    kind: JoinKind,
) -> Result<(), Refusal> {
    if kind != JoinKind::OwnDevice {
        return Ok(());
    }
    let (reference, pk) = credential_binding(&opened.credential).map_err(Refusal::Denied)?;
    let authority = current(client, &reference.account_anchor).map_err(Refusal::Unknown)?;
    let now = crate::custody::network_now().map_err(Refusal::Unknown)?;
    let certificate = authority
        .authorize(&reference, "group", now)
        .map_err(|error| Refusal::Denied(error.into()))?;
    if host::b64(pk.as_slice()) != certificate.branch_signing_public_key {
        return Err(Refusal::Denied(host::fail(
            "credential_rejected",
            "group admission branch key",
        )));
    }
    Ok(())
}

/// Only a new admission consults current authority; historical roster replay never does.
/// Unknown authority refuses (the caller defers).
pub(super) fn require_admission(
    client: &RamfluxClient,
    opened: &join::OpenedRoster,
    kind: JoinKind,
) -> Result<(), SdkError> {
    check_admission(client, opened, kind).map_err(|refusal| match refusal {
        Refusal::Unknown(error) | Refusal::Denied(error) => error,
    })
}

pub(super) enum Retry {
    Go,
    Wait,
    Drop,
}

/// Re-check a queued own-device join before it is submitted again.
pub(super) fn retry_gate(
    client: &RamfluxClient,
    store: &Store,
    header: &EnvHeader,
) -> Result<Retry, SdkError> {
    let admissions: Vec<roster::Admission> =
        store.read(roster::ADMISSIONS, &header.group_id)?.unwrap_or_default();
    for p in &header.added_p {
        let Some((entry, opened)) = admissions.iter().find_map(|entry| {
            join::parse_opened(&entry.raw).ok().filter(|opened| opened.p == *p).map(|o| (entry, o))
        }) else {
            return Ok(Retry::Drop);
        };
        let Ok(kind) = JoinKind::from_code(entry.kind) else { return Ok(Retry::Drop) };
        match check_admission(client, &opened, kind) {
            Ok(()) => {}
            Err(Refusal::Unknown(_)) => return Ok(Retry::Wait),
            Err(Refusal::Denied(_)) => return Ok(Retry::Drop),
        }
    }
    Ok(Retry::Go)
}

/// A queued own-device join or sibling removal is only discarded on a definitive refusal.
const WAIT_LIMIT_MS: u64 = 600_000;

pub(super) const fn wait_expired(prepared_at_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(prepared_at_ms) >= WAIT_LIMIT_MS
}

fn in_scope(store: &Store, header: &EnvHeader) -> Result<bool, SdkError> {
    if header.removed.iter().any(|row| row.ground == RemoveGround::OwnSibling) {
        return Ok(true);
    }
    if header.added_p.is_empty() {
        return Ok(false);
    }
    let admissions: Vec<roster::Admission> =
        store.read(roster::ADMISSIONS, &header.group_id)?.unwrap_or_default();
    Ok(admissions.iter().any(|entry| {
        JoinKind::from_code(entry.kind).is_ok_and(|kind| kind == JoinKind::OwnDevice)
            && join::parse_opened(&entry.raw).is_ok_and(|o| header.added_p.contains(&o.p))
    }))
}

/// A sibling-removal or own-device-join commit the host definitively refused can never succeed:
/// discard its staged commit and outbox so the group's own posts are not held. Only the host's
/// own refusal status decides: a timeout, an unreachable host or an unparsable reply may hide an
/// accepted commit, so those keep the staged commit and the log resolves it on a later turn.
pub(super) fn settle_refusal(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    error: &SdkError,
) -> Result<bool, SdkError> {
    let SdkError::Mls { detail, .. } = error else { return Ok(false) };
    if !super::commit::definitive_refusal(detail) {
        return Ok(false);
    }
    let Some(out) = parts.store.outbox(group_id)? else { return Ok(false) };
    if out.kind != "commit" {
        return Ok(false);
    }
    let Ok(envelope) = ramflux_crypto::large_group::Envelope::decode(&out.bytes) else {
        return Ok(false);
    };
    if !in_scope(parts.store, &envelope.header)? {
        return Ok(false);
    }
    super::commit::discard_quiet(parts, group_id);
    parts.store.clear_outbox(group_id)?;
    Ok(true)
}

fn revoked_rows(
    store: &Store,
    group: &GroupRow,
    authority: &VerifiedRecord,
) -> Result<Vec<super::store::RosterEntry>, SdkError> {
    let anchor = &authority.envelope().body.account_anchor;
    let mut revoked = Vec::new();
    for row in store.roster(&group.group_id)? {
        if row.anchor != *anchor
            || !row.devices.iter().any(|device| authority.revoked_ids().contains(device))
        {
            continue;
        }
        if row.p == group.owner_p {
            if store.read::<[u8; 32]>(OWNER_WARNED, &group.group_id)? != Some(row.p) {
                store.write(OWNER_WARNED, &group.group_id, &row.p)?;
                tracing::warn!("revoked own-device owner leaf remains protected");
            }
            continue;
        }
        revoked.push(row);
    }
    Ok(revoked)
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Pass {
    cursor: usize,
    dirty: bool,
    /// `(authority epoch, group count, completed at)` of the last pass that found nothing.
    clean: Option<(u64, usize, u64)>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Retrying {
    attempts: u8,
    next_ms: u64,
}

/// Page through the groups for revoked sibling rows and mark them due. Uncertain authority and
/// an empty revoked set do nothing: no roster read and no write.
pub(super) fn scan(
    client: &RamfluxClient,
    store: &Store,
    now_ms: u64,
) -> Result<Vec<[u8; 32]>, SdkError> {
    let Ok(anchor) = client.own_account_anchor() else { return Ok(Vec::new()) };
    let Ok(authority) = current(client, &anchor) else {
        tracing::debug!("revocation scan: authority unknown");
        return Ok(Vec::new());
    };
    if authority.revoked_ids().is_empty() {
        return Ok(Vec::new());
    }
    let epoch = authority.envelope().body.device_set_epoch;
    let ids = store.index_ids()?;
    let mut pass: Pass = store.read(SCAN, b"all")?.unwrap_or_default();
    if pass.clean.is_some_and(|(e, count, at)| {
        e == epoch && count == ids.len() && now_ms.saturating_sub(at) < CLEAN_TTL_MS
    }) {
        tracing::debug!("revocation scan: clean pass cached");
        return Ok(Vec::new());
    }
    let mut due = Vec::new();
    for _ in 0..ids.len().min(GROUPS_PER_TURN) {
        if pass.cursor >= ids.len() {
            pass.cursor = 0;
        }
        let Some(id) = ids.get(pass.cursor) else { break };
        pass.cursor = pass.cursor.saturating_add(1);
        if let Some(group) = store.group(id)?
            && group.member
            && !group.removed
            && group.dissolved_seq.is_none()
            && !revoked_rows(store, &group, &authority)?.is_empty()
        {
            store.write(DUE, id, &true)?;
            due.push(*id);
            pass.dirty = true;
        }
        if pass.cursor >= ids.len() {
            if !pass.dirty {
                pass.clean = Some((epoch, ids.len(), now_ms));
            }
            pass.dirty = false;
            pass.cursor = 0;
        }
    }
    store.write(SCAN, b"all", &pass)?;
    tracing::debug!(due = due.len(), groups = ids.len(), "revocation scan");
    Ok(due)
}

/// Remove one revoked sibling leaf. `Ok(false)` means nothing was committed: not due, not ready
/// or uncertain authority. Only a proven revocation of this device is an error here.
fn gate(name: &'static str) -> bool {
    tracing::debug!(gate = name, "revocation removal gate");
    false
}

pub(super) async fn remove(
    client: &RamfluxClient,
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now_ms: u64,
) -> Result<bool, SdkError> {
    require_not_revoked(client)?;
    if parts.store.read::<bool>(DUE, &group.group_id)? != Some(true) {
        return Ok(gate("not-due"));
    }
    let gap = if group.admin {
        ramflux_crypto::large_group::ADMIN_COMMIT_GAP_MS
    } else {
        ramflux_crypto::large_group::MEMBER_COMMIT_GAP_MS
    };
    let retrying: Option<Retrying> = parts.store.read(RETRY, &group.group_id)?;
    if group.applied_seq != group.log_seq {
        return Ok(gate("replay-behind"));
    }
    if parts.store.outbox(&group.group_id)?.is_some() {
        return Ok(gate("outbox-pending"));
    }
    if now_ms.saturating_sub(group.last_commit_ms) < gap {
        return Ok(gate("commit-gap"));
    }
    if retrying.as_ref().is_some_and(|r| r.next_ms > now_ms) {
        return Ok(gate("backoff"));
    }
    if !removal_ready(client) {
        return Ok(gate("device-not-ready"));
    }
    let Ok(anchor) = client.own_account_anchor() else { return Ok(gate("no-anchor")) };
    let Ok(authority) = current(client, &anchor) else { return Ok(gate("authority-unknown")) };
    let ours = display::our_p(&group.owner_seed);
    let roster = parts.store.roster(&group.group_id)?;
    if !roster
        .iter()
        .any(|row| row.p == ours && row.anchor == authority.envelope().body.account_anchor)
    {
        return Err(host::fail("policy_rejected", "group remover account binding"));
    }
    let Some(target) = revoked_rows(parts.store, group, &authority)?.into_iter().next() else {
        parts.store.remove(DUE, &group.group_id)?;
        parts.store.remove(RETRY, &group.group_id)?;
        return Ok(gate("no-revoked-row"));
    };
    let leaf = match target.leaf {
        Some(leaf) => leaf,
        // A roster row that has not been assigned its leaf yet: the MLS tree is authoritative.
        None => parts
            .mls
            .status(&group.group_id)
            .ok()
            .and_then(|status| {
                status
                    .members
                    .iter()
                    .find(|member| member.pseudonym_pk == Some(target.p))
                    .map(|member| member.leaf)
            })
            .ok_or_else(|| host::fail("policy_rejected", "revoked group leaf index"))?,
    };
    super::admin::remove_leaf(parts, group, target.p, leaf, RemoveGround::OwnSibling, now_ms)
        .await?;
    parts.store.remove(RETRY, &group.group_id)?;
    tracing::info!("revoked own-device group leaf removed");
    Ok(true)
}

/// One removal turn inside group maintenance. `true` ends the turn (a commit was made or a
/// retained submission is pending); a removal problem never starves the rest of the maintenance.
pub(super) async fn turn(
    client: &RamfluxClient,
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now_ms: u64,
) -> Result<bool, SdkError> {
    if require_not_revoked(client).is_err() {
        // This device is itself revoked: it never removes anything and stays quiet.
        return Ok(false);
    }
    match remove(client, parts, group, now_ms).await {
        Ok(true) => Ok(true),
        Ok(false) => Ok(false),
        Err(error) => {
            removal_failed(parts, &group.group_id, &error, now_ms)?;
            Ok(parts.store.outbox(&group.group_id)?.is_some())
        }
    }
}

/// Settle a failed removal turn: drop a definitively refused commit and back off, so the rest of
/// the group's maintenance keeps running. Idempotent: pending state is re-derived each turn.
pub(super) fn removal_failed(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    error: &SdkError,
    now_ms: u64,
) -> Result<(), SdkError> {
    settle_refusal(parts, group_id, error)?;
    let (class, why) = match error {
        SdkError::Mls { code: "policy_rejected", detail } => {
            ("policy_rejected", detail.chars().take(48).collect::<String>())
        }
        SdkError::Mls { code, .. } => (*code, String::new()),
        _ => ("other", String::new()),
    };
    tracing::debug!(class, why, "revocation removal failed");
    let attempts = parts
        .store
        .read::<Retrying>(RETRY, group_id)?
        .map_or(0, |r| r.attempts)
        .saturating_add(1)
        .min(4);
    let next_ms = now_ms.saturating_add(RETRY_GAP_MS << attempts.saturating_sub(1));
    parts.store.write(RETRY, group_id, &Retrying { attempts, next_ms })?;
    super::device_exchange::warn_failure(error, 1, now_ms);
    Ok(())
}
