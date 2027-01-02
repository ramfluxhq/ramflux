// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Reconcile existing group rosters with current sibling authority using a persistent cursor.

use super::super::lifecycle::{DEVICE_JOBS, DeviceJob};
use super::{
    ACTIVE, Exchange, MAX_ACTIVE, OFFER, RECORDS, RamfluxClient, SdkError, Store, TARGET_WINDOW,
    TTL_MS, authorize, authorize_pair, can_rebind, g, host, record_key, refused, save,
};

fn siblings(
    client: &RamfluxClient,
    local: &g::QualifiedDevice,
) -> Result<Vec<g::QualifiedDevice>, SdkError> {
    let current = client
        .current_custody_authority(&local.account_anchor, crate::custody::network_now()?)?
        .ok_or_else(|| refused("device exchange roster authority absent"))?;
    let mut peers = Vec::new();
    for entry in &current.envelope().body.devices {
        let peer = g::QualifiedDevice {
            account_anchor: local.account_anchor.clone(),
            device_id: entry.device_id.clone(),
            device_epoch: entry.device_epoch,
        };
        if authorize(client, &peer).is_ok() {
            peers.push(peer);
        }
    }
    peers.sort_by(|left, right| left.device_id.cmp(&right.device_id));
    Ok(peers)
}

pub(super) fn schedule(
    client: &RamfluxClient,
    store: &Store,
    local: &g::QualifiedDevice,
    now: u64,
) -> Result<(), SdkError> {
    let peers = siblings(client, local)?;
    let ids = store.index_ids()?;
    let mut cursor: usize = store.read("rf/lg/device-exchange-scan", b"all")?.unwrap_or(0);
    let mut jobs: Vec<DeviceJob> = store.read(DEVICE_JOBS, b"all")?.unwrap_or_default();
    let mut backlog = 0usize;
    for _ in 0..ids.len().min(16) {
        if cursor >= ids.len() {
            cursor = 0;
        }
        let Some(id) = ids.get(cursor) else { break };
        cursor = cursor.saturating_add(1);
        let Some(group) = store.group(id)? else {
            continue;
        };
        if !group.member || group.removed || group.dissolved_seq.is_some() {
            continue;
        }
        if super::super::leave::pending(store, id)? {
            continue;
        }
        let roster = store.roster(id)?;
        for peer in peers.iter().filter(|peer| *peer != local) {
            if roster.iter().any(|row| {
                row.anchor == peer.account_anchor && row.devices.contains(&peer.device_id)
            }) {
                continue;
            }
            if jobs.iter().any(|job| job.group_id == *id && job.device_id == peer.device_id) {
                continue;
            }
            let packet = offer(&group, local, peer, 0)?;
            if store
                .read::<Exchange>(RECORDS, &record_key(&packet)?)?
                .is_some_and(|old| !can_rebind(&old, &packet, now))
            {
                continue;
            }
            if jobs.len() >= 1000 {
                backlog = backlog.saturating_add(1);
                continue;
            }
            jobs.push(DeviceJob {
                group_id: *id,
                device_id: peer.device_id.clone(),
                replace: false,
            });
        }
    }
    store.project(|pending| {
        pending.write(DEVICE_JOBS, b"all", &jobs)?;
        pending.write("rf/lg/device-exchange-scan", b"all", &cursor)
    })?;
    if backlog > 0 {
        tracing::warn!(backlog, "own-device group scheduling backlog in scanned page");
    }
    Ok(())
}

fn offer(
    group: &super::super::store::GroupRow,
    local: &g::QualifiedDevice,
    target: &g::QualifiedDevice,
    now: u64,
) -> Result<g::OwnGroupDeviceExchange, SdkError> {
    Ok(g::OwnGroupDeviceExchange {
        exchange_id: host::random_bytes::<16>()?.to_vec(),
        group_id: group.group_id.to_vec(),
        host_node: group.host_node_id.clone(),
        join_pk: group.join_pk.clone(),
        source: Some(local.clone()),
        target: Some(target.clone()),
        expires_at_ms: now.saturating_add(TTL_MS),
        phase: OFFER,
        key_package: Vec::new(),
        roster: Vec::new(),
        join_request: Vec::new(),
    })
}

pub(super) fn start(
    client: &RamfluxClient,
    store: &Store,
    local: &g::QualifiedDevice,
    now: u64,
) -> Result<(), SdkError> {
    let peers = siblings(client, local)?;
    let mut jobs: Vec<DeviceJob> = store.read(DEVICE_JOBS, b"all")?.unwrap_or_default();
    let count = jobs.len().min(4);
    for _ in 0..count {
        let Some(job) = jobs.first().cloned() else {
            break;
        };
        jobs.remove(0);
        if !start_one(client, store, local, &peers, &job, now)? {
            jobs.push(job);
        }
    }
    store.write(DEVICE_JOBS, b"all", &jobs)
}

fn select_initiator<'a>(
    peers: &'a [g::QualifiedDevice],
    roster: &[super::super::store::RosterEntry],
    primary_device_id: Option<&str>,
) -> Option<&'a g::QualifiedDevice> {
    let in_roster = |peer: &&g::QualifiedDevice| {
        roster
            .iter()
            .any(|row| row.anchor == peer.account_anchor && row.devices.contains(&peer.device_id))
    };
    if let Some(primary_id) = primary_device_id
        && let Some(primary) =
            peers.iter().filter(in_roster).find(|peer| peer.device_id == primary_id)
    {
        return Some(primary);
    }
    peers.iter().find(in_roster)
}

fn start_one(
    client: &RamfluxClient,
    store: &Store,
    local: &g::QualifiedDevice,
    peers: &[g::QualifiedDevice],
    job: &DeviceJob,
    now: u64,
) -> Result<bool, SdkError> {
    let Some(group) = store.group(&job.group_id)? else {
        return Ok(true);
    };
    if !group.member || group.removed || group.dissolved_seq.is_some() {
        return Ok(true);
    }
    if super::super::leave::pending(store, &job.group_id)? {
        return Ok(true);
    }
    if job.replace {
        let present = store
            .roster(&job.group_id)?
            .iter()
            .any(|row| row.anchor == local.account_anchor && row.devices.contains(&job.device_id));
        return Ok(!present);
    }
    let Some(target) = peers.iter().find(|peer| peer.device_id == job.device_id) else {
        return Ok(true);
    };
    let roster = store.roster(&job.group_id)?;
    if roster
        .iter()
        .any(|row| row.anchor == target.account_anchor && row.devices.contains(&target.device_id))
    {
        return Ok(true);
    }
    let primary_id = client
        .current_custody_authority(&local.account_anchor, crate::custody::network_now()?)?
        .map(|record| {
            record.envelope().body.master_certificate.body.primary_device_ref.device_id.clone()
        });
    let selected = select_initiator(peers, &roster, primary_id.as_deref());
    if selected != Some(local) || group.applied_seq != group.log_seq {
        return Ok(false);
    }
    let packet = offer(&group, local, target, now)?;
    if store
        .read::<Exchange>(RECORDS, &record_key(&packet)?)?
        .is_some_and(|old| !can_rebind(&old, &packet, now))
    {
        return Ok(true);
    }
    let active: Vec<[u8; 32]> = store.read(ACTIVE, b"all")?.unwrap_or_default();
    if active.len() >= MAX_ACTIVE {
        return Ok(false);
    }
    let mut in_flight = 0usize;
    for key in active {
        if store
            .read::<Exchange>(RECORDS, &key)?
            .is_some_and(|row| row.packet.target.as_ref() == Some(target))
        {
            in_flight += 1;
        }
    }
    if in_flight >= TARGET_WINDOW {
        return Ok(false);
    }
    authorize_pair(client, &packet)?;
    save(store, &Exchange { packet, terminal: None, submitted: false, last_sent_ms: 0 })?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: &str) -> g::QualifiedDevice {
        g::QualifiedDevice {
            account_anchor: "anchor-a".into(),
            device_id: id.into(),
            device_epoch: 1,
        }
    }

    fn roster_row(p: u8, id: &str) -> super::super::super::store::RosterEntry {
        super::super::super::store::RosterEntry {
            p: [p; 32],
            anchor: "anchor-a".into(),
            self_name: None,
            role: 0,
            ai_flag: 0,
            mention_key: [1; 32],
            devices: vec![id.into()],
            leaf: Some(u32::from(p)),
        }
    }

    #[test]
    fn initiator_prefers_primary_over_lexicographically_smaller_secondary_and_falls_back_cleanly() {
        let peers =
            vec![device("00-offline-desktop"), device("55-new-desktop"), device("zz-primary-ios")];
        let both_in_roster =
            vec![roster_row(1, "00-offline-desktop"), roster_row(2, "zz-primary-ios")];

        // Positive control: primary in roster wins even when an older secondary has a smaller device_id.
        assert_eq!(
            select_initiator(&peers, &both_in_roster, Some("zz-primary-ios")),
            Some(&device("zz-primary-ios"))
        );

        // Negative control: when primary is not in the group roster, fallback picks the deterministic first member.
        let secondary_only = vec![roster_row(1, "00-offline-desktop")];
        assert_eq!(
            select_initiator(&peers, &secondary_only, Some("zz-primary-ios")),
            Some(&device("00-offline-desktop"))
        );
    }
}
