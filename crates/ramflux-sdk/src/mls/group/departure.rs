// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account leave notification over the existing typed own-command transport.

use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::message as g;
use serde_json::json;

use super::{
    commit, display, host, own_control,
    store::{GroupRow, RosterEntry, Store},
};
use crate::{RamfluxClient, SdkError};

pub(super) fn stage(
    client: &RamfluxClient,
    group: &GroupRow,
    before: &[RosterEntry],
    now: u64,
) -> Result<(), SdkError> {
    let local = client.owned_device_identity()?;
    let initiating = g::QualifiedDevice {
        account_anchor: local.root_commitment().into(),
        device_id: local.device_id().into(),
        device_epoch: client.device_epoch_of(&local)?,
    };
    let source_p = host::b64(&display::our_p(&group.owner_seed));
    for row in before.iter().filter(|row| {
        row.anchor == local.root_commitment() && row.p != display::our_p(&group.owner_seed)
    }) {
        for device in &row.devices {
            let identity = client.device_identity_for_root(&row.anchor, device)?;
            let target = g::QualifiedDevice {
                account_anchor: row.anchor.clone(),
                device_id: device.clone(),
                device_epoch: client.device_epoch_of(&identity)?,
            };
            let target_p = host::b64(&row.p);
            let body = json!({"group_id":host::b64(&group.group_id),"source_p":source_p,"target_p":target_p});
            let request = g::OwnGroupRequest {
                group_id: group.group_id.to_vec(),
                method: "group.leave".into(),
                to_anchor: target_p,
                target_anchor: source_p.clone(),
                operation_id: host::b64(&host::random_bytes::<16>()?),
                deadline_ms: now.saturating_add(super::join::DAY_MS),
                initiating_device: Some(initiating.clone()),
                owner_device: Some(target.clone()),
                input_fingerprint: own_control::input_fingerprint("group.leave", &body)?.to_vec(),
                role: String::new(),
            };
            own_control::stage(
                client,
                g::OwnGroupControl {
                    delivery_nonce: host::random_bytes::<16>()?.to_vec(),
                    packet: Some(g::own_group_control::Packet::Request(request)),
                },
                &target,
                now,
            )?;
        }
    }
    Ok(())
}

pub(super) fn receive(
    client: &RamfluxClient,
    source: &RootQualifiedDeviceRef,
    request: &g::OwnGroupRequest,
) -> Result<(), SdkError> {
    client.require_native_operation(
        source,
        crate::client::identity_authority::NativeOperation::Sync,
    )?;
    let local = client.owned_device_identity()?;
    let matches = |device: &g::QualifiedDevice,
                   identity: &RootQualifiedDeviceRef|
     -> Result<bool, SdkError> {
        Ok(device.account_anchor == identity.root_commitment()
            && device.device_id == identity.device_id()
            && device.device_epoch == client.device_epoch_of(identity)?)
    };
    if source.root_commitment() != local.root_commitment()
        || !request
            .initiating_device
            .as_ref()
            .map(|device| matches(device, source))
            .transpose()?
            .unwrap_or(false)
        || !request
            .owner_device
            .as_ref()
            .map(|device| matches(device, &local))
            .transpose()?
            .unwrap_or(false)
    {
        return Err(host::fail("unauthorized", "own leave endpoints"));
    }
    let db = client.account_db()?;
    let store = Store::with_owner(db.mls_kv(), db.local_account_id.clone());
    let id: [u8; 32] = request
        .group_id
        .as_slice()
        .try_into()
        .map_err(|_| host::fail("bad_request", "leave group id"))?;
    db.join_write(|| {
        let mut group = commit::load_group(&store, &id)?;
        if host::b64(&display::our_p(&group.owner_seed)) != request.to_anchor {
            // A delayed copy from a former membership cannot retire a new leaf.
            return Ok(());
        }
        let mut rows = store.roster(&id)?;
        rows.extend(
            store.read::<Vec<RosterEntry>>("rf/lg/retired-roster", &id)?.unwrap_or_default(),
        );
        if !rows.iter().any(|row| {
            host::b64(&row.p) == request.target_anchor
                && row.anchor == source.root_commitment()
                && row.devices.iter().any(|id| id == source.device_id())
        }) {
            return Err(host::fail("unauthorized", "own leave source membership"));
        }
        group.member = false;
        group.removed = false;
        group.join_sk = [0; 32];
        let pending = store.staging();
        pending.put_retired(&id, &[])?;
        pending.clear_membership_outbox(&id)?;
        super::ban::clear_projection_undo(&pending, &id)?;
        for row in pending.history(&id)? {
            if let Ok(post_bytes) = super::host::b64_fixed::<16>(&row.post_id) {
                super::media::erase(&pending, &id, &post_bytes)?;
            }
        }
        super::media::fence_unpublished(&pending, &id)?;
        crate::attachment_send::fence_group(&id);
        crate::attachment_send::offline_cache::purge_cached_imports_for_group_db(db, &id);
        let _ = crate::attachment_send::group_journal::fence_group(client, &id);
        crate::client::voice_played::clear_deferred_group(client, &id)?;
        pending.put_group_progress(&group)?;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        super::settings::erase(
            &super::Parts {
                mls: runtime.mls(),
                store: &pending,
                root: super::join::data_root(client)?,
            },
            &id,
        )?;
        match runtime.mls().delete_group(&id) {
            Ok(retired) => pending.commit_staged(runtime.mls(), &id, retired),
            Err(ramflux_mls::MlsError::NotFound(_)) => pending.commit_projection(),
            Err(error) => Err(error.into()),
        }
    })
}
