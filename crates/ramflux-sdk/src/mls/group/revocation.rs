// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Live device authority at group-use/admission boundaries and bounded sibling removal.

use ramflux_crypto::custody::VerifiedRecord;
use ramflux_crypto::large_group::{EnvHeader, JoinKind, LgReader, RemoveGround};
use ramflux_protocol::custody::DeviceRef;

use super::{
    Parts, display, host, join, roster,
    store::{GroupRow, Store},
};
use crate::{RamfluxClient, SdkError};

const SCAN: &str = "rf/lg/revocation-scan";
const OWNER_WARNED: &str = "rf/lg/revoked-owner-warned";
const GROUPS_PER_TURN: usize = 20;

fn current(client: &RamfluxClient, anchor: &str) -> Result<VerifiedRecord, SdkError> {
    client
        .current_custody_authority(anchor, crate::custody::network_now()?)?
        .ok_or_else(|| SdkError::InboundPending("group device authority unavailable".into()))
}

pub(super) fn require_local(client: &RamfluxClient) -> Result<(), SdkError> {
    if crate::custody::agent_creation::host_branch_marked(
        client.account_index()?.root(),
        &client.account_db()?.local_account_id,
    ) {
        return Err(host::fail("credential_rejected", "local group device is revoked"));
    }
    client.require_native_pair_device_not_revoked()?;
    let own = client.owned_device_identity()?;
    let branch = client
        .device_branch
        .as_ref()
        .ok_or_else(|| host::fail("credential_rejected", "group local branch absent"))?;
    let authority = current(client, own.root_commitment())?;
    let reference = DeviceRef {
        account_anchor: own.root_commitment().to_owned(),
        device_id: own.device_id().to_owned(),
        device_epoch: branch.device_epoch,
    };
    let cert = authority.authorize(&reference, "group", crate::custody::network_now()?)?;
    if branch.device_id != own.device_id()
        || host::b64_fixed::<32>(&cert.branch_signing_public_key)?
            != branch.signing_key.verifying_key().to_bytes()
    {
        return Err(host::fail("credential_rejected", "group local branch binding"));
    }
    Ok(())
}

fn credential_binding(credential: &[u8]) -> Result<(DeviceRef, [u8; 32]), SdkError> {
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
    let pk = host::read_fixed::<32>(&mut dec)?;
    let _signature = host::read_fixed::<64>(&mut dec)?;
    host::finish_dec(&dec)?;
    Ok((reference, pk))
}

/// Only a new admission consults current authority; historical roster replay never does.
pub(super) fn require_admission(
    client: &RamfluxClient,
    opened: &join::OpenedRoster,
    kind: JoinKind,
) -> Result<(), SdkError> {
    if kind != JoinKind::OwnDevice {
        return Ok(());
    }
    let (reference, pk) = credential_binding(&opened.credential)?;
    let authority = current(client, &reference.account_anchor)?;
    let certificate = authority.authorize(&reference, "group", crate::custody::network_now()?)?;
    if host::b64_fixed::<32>(&certificate.branch_signing_public_key)? != pk {
        return Err(host::fail("credential_rejected", "group admission branch key"));
    }
    Ok(())
}

pub(super) fn require_retry(
    client: &RamfluxClient,
    store: &Store,
    header: &EnvHeader,
) -> Result<(), SdkError> {
    let admissions: Vec<roster::Admission> =
        store.read(roster::ADMISSIONS, &header.group_id)?.unwrap_or_default();
    for p in &header.added_p {
        let entry = admissions
            .iter()
            .find(|entry| join::parse_opened(&entry.raw).is_ok_and(|opened| opened.p == *p))
            .ok_or_else(|| host::fail("policy_rejected", "group retry admission absent"))?;
        let kind = JoinKind::from_code(entry.kind)
            .map_err(|error| host::fail("policy_rejected", error.to_string()))?;
        require_admission(client, &join::parse_opened(&entry.raw)?, kind)?;
    }
    Ok(())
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

/// Persist the next page before network work, so an offline group cannot pin the cursor.
pub(super) fn scan(client: &RamfluxClient, store: &Store) -> Result<Vec<[u8; 32]>, SdkError> {
    let authority = current(client, &client.own_account_anchor()?)?;
    let ids = store.index_ids()?;
    let mut cursor: usize = store.read(SCAN, b"all")?.unwrap_or(0);
    let mut due = Vec::new();
    for _ in 0..ids.len().min(GROUPS_PER_TURN) {
        if cursor >= ids.len() {
            cursor = 0;
        }
        let Some(id) = ids.get(cursor) else { break };
        cursor = cursor.saturating_add(1);
        let Some(group) = store.group(id)? else { continue };
        if group.member
            && !group.removed
            && group.dissolved_seq.is_none()
            && !revoked_rows(store, &group, &authority)?.is_empty()
        {
            due.push(*id);
        }
    }
    store.write(SCAN, b"all", &cursor)?;
    Ok(due)
}

pub(super) async fn remove(
    client: &RamfluxClient,
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now_ms: u64,
) -> Result<bool, SdkError> {
    require_local(client)?;
    let gap = if group.admin {
        ramflux_crypto::large_group::ADMIN_COMMIT_GAP_MS
    } else {
        ramflux_crypto::large_group::MEMBER_COMMIT_GAP_MS
    };
    if group.applied_seq != group.log_seq
        || parts.store.outbox(&group.group_id)?.is_some()
        || now_ms.saturating_sub(group.last_commit_ms) < gap
    {
        return Ok(false);
    }
    let authority = current(client, &client.own_account_anchor()?)?;
    let ours = display::our_p(&group.owner_seed);
    let roster = parts.store.roster(&group.group_id)?;
    if !roster
        .iter()
        .any(|row| row.p == ours && row.anchor == authority.envelope().body.account_anchor)
    {
        return Err(host::fail("policy_rejected", "group remover account binding"));
    }
    let Some(target) = revoked_rows(parts.store, group, &authority)?.into_iter().next() else {
        return Ok(false);
    };
    let leaf =
        target.leaf.ok_or_else(|| host::fail("policy_rejected", "revoked group leaf index"))?;
    super::admin::remove_leaf(parts, group, target.p, leaf, RemoveGround::OwnSibling, now_ms)
        .await?;
    tracing::info!("revoked own-device group leaf removed");
    Ok(true)
}
