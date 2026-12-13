// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Monotonic group read positions on the authenticated own-device queue.

use prost::Message as _;
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::message as g;

use super::{GroupEngine, Parts, commit, events, host, json_out, lifecycle, store::Store};
use crate::{RamfluxClient, SdkError};

pub(super) const POSITION: &str = "rf/lg/read-through";

pub(super) fn validate(packet: &g::OwnGroupReadThrough) -> Result<(), SdkError> {
    if packet.group_id.len() != 32 {
        return Err(host::fail("bad_request", "own group read position"));
    }
    Ok(())
}

pub(super) fn stage(
    client: &RamfluxClient,
    group: &[u8; 32],
    position: u64,
) -> Result<(), SdkError> {
    let packet = g::OwnGroupControl {
        delivery_nonce: host::random_bytes::<16>()?.to_vec(),
        packet: Some(g::own_group_control::Packet::ReadThrough(g::OwnGroupReadThrough {
            group_id: group.to_vec(),
            log_seq: position,
        })),
    };
    let control = crate::client::generated_control::control_from_payload(
        g::control::Payload::OwnGroup(packet),
    )?;
    let body = control.encode_to_vec();
    let id = ramflux_protocol::hash_base64url("ramflux.sdk.own_group.v1", &body);
    crate::bus::own_device_copy::stage_coalesced(
        client,
        crate::client::own_device_copy::OwnMessageInput {
            payload_kind: crate::client::own_device_copy::OwnPayloadKind::Control,
            id: &id,
            created_at: crate::time::now_unix_timestamp(),
            conversation: &format!("own-group-read/{}", host::b64(group)),
            body: &body,
        },
        None,
    )
}

pub(super) fn receive(
    client: &RamfluxClient,
    source: &RootQualifiedDeviceRef,
    packet: &g::OwnGroupReadThrough,
) -> Result<(), SdkError> {
    validate(packet)?;
    if source.root_commitment() != client.own_account_anchor()? {
        return Err(host::fail("unauthorized", "own group read sender"));
    }
    client.require_native_operation(
        source,
        crate::client::identity_authority::NativeOperation::Sync,
    )?;
    let id: [u8; 32] = packet
        .group_id
        .as_slice()
        .try_into()
        .map_err(|_| host::fail("bad_request", "group read id"))?;
    let db = client.account_db()?;
    let store = Store::with_owner(db.mls_kv(), db.local_account_id.clone());
    db.join_write(|| {
        // One marker per locally known group; arbitrary ids cannot grow this map.
        let Some(mut group) = store.group(&id)? else { return Ok(()) };
        let previous: u64 = store.read(POSITION, &id)?.unwrap_or(0);
        if packet.log_seq <= previous {
            return Ok(());
        }
        store.write(POSITION, &id, &packet.log_seq)?;
        // A read may overtake catch-up. Retain its high-water mark, but apply
        // only the prefix this device has observed.
        let applied = packet.log_seq.min(group.log_seq);
        if commit::require_member(&group).is_err() || applied <= group.read_log_seq {
            return Ok(());
        }
        group.read_log_seq = applied;
        store.put_group_progress(&group)?;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        let engine = GroupEngine::new(client, runtime);
        let parts =
            Parts { mls: runtime.mls(), store: &store, root: super::join::data_root(client)? };
        let (unread, mentions) = json_out::unread_counts(&engine, &parts, &group)?;
        lifecycle::persist_event(
            client,
            &events::read_event(&id, group.read_log_seq, unread, mentions),
            None,
        )
    })
}
