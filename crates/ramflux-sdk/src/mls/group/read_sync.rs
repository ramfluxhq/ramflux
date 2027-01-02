// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Monotonic group read positions on the authenticated own-device queue.

use prost::Message as _;
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::message as g;

use super::{GroupEngine, Parts, commit, events, host, json_out, lifecycle, store::Store};
use crate::{RamfluxClient, SdkError};

pub(super) const POSITION: &str = "rf/lg/read-through";
const DEFERRED_PREFIX: &str = "own-device/deferred-group-read/";

pub(super) fn validate(packet: &g::OwnGroupReadThrough) -> Result<(), SdkError> {
    if packet.group_id.len() != 32 {
        return Err(host::fail("bad_request", "own group read position"));
    }
    Ok(())
}

pub(crate) fn clear_deferred(client: &RamfluxClient, group: &[u8; 32]) -> Result<(), SdkError> {
    let deferred_key = format!("{DEFERRED_PREFIX}{}", host::b64(group));
    client.account_db()?.remove_actor_state(&deferred_key)?;
    Ok(())
}

pub(super) fn stage_or_defer(
    client: &RamfluxClient,
    group: &[u8; 32],
    position: u64,
) -> Result<(), SdkError> {
    let deferred_key = format!("{DEFERRED_PREFIX}{}", host::b64(group));
    match stage(client, group, position) {
        Ok(()) => {
            client.account_db()?.remove_actor_state(&deferred_key)?;
            Ok(())
        }
        Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
            let db = client.account_db()?;
            let prev = db.load_actor_state::<u64>(&deferred_key)?.unwrap_or(0);
            db.persist_actor_state(&deferred_key, &position.max(prev))?;
            tracing::warn!(
                %error,
                log_seq = position,
                "local group read cursor committed; sibling read_sync deferred under full own-device queue"
            );
            Ok(())
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn flush_deferred(client: &RamfluxClient) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let store = Store::with_owner(db.mls_kv(), db.local_account_id.clone());
    let keys = db.actor_state_keys(DEFERRED_PREFIX)?;
    for key in keys {
        if !crate::bus::own_device_copy::has_stage_headroom(client)? {
            break;
        }
        let Some(encoded_group) = key.strip_prefix(DEFERRED_PREFIX) else {
            continue;
        };
        let Ok(raw_group) = ramflux_protocol::decode_base64url(encoded_group) else {
            db.remove_actor_state(&key)?;
            continue;
        };
        let Ok(group_id): Result<[u8; 32], _> = raw_group.try_into() else {
            db.remove_actor_state(&key)?;
            continue;
        };
        let Some(position) = db.load_actor_state::<u64>(&key)? else {
            continue;
        };
        let Some(group) = store.group(&group_id)? else {
            db.remove_actor_state(&key)?;
            continue;
        };
        if !group.member || group.removed || group.dissolved_seq.is_some() {
            db.remove_actor_state(&key)?;
            continue;
        }
        let target_position = group.read_log_seq.max(position);
        match stage(client, &group_id, target_position) {
            Ok(()) => {
                db.remove_actor_state(&key)?;
            }
            Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => break,
            Err(error) => {
                tracing::debug!(%error, "deferred group read_sync flush skipped");
            }
        }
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

#[cfg(test)]
pub(crate) fn seed_test_group_for_mark_read(
    client: &RamfluxClient,
    group_id: [u8; 32],
    post_count: u64,
) -> Result<String, SdkError> {
    use super::display;
    use super::store::{GroupRow, HistoryRow};

    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(client, runtime);
    let store = engine.store_handle()?;
    let row = GroupRow {
        group_id,
        name: "Burst-Group".to_owned(),
        description: String::new(),
        host_node_id: "node.test".to_owned(),
        approval: false,
        created_at_ms: 1_700_000_000_000,
        joined_at_ms: 1_700_000_000_000,
        owner_seed: [3_u8; 32],
        owner_p: [4_u8; 32],
        authority_hash: group_id,
        ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
        dissolved_seq: None,
        join_pk: vec![5_u8; 32],
        join_sk: [6_u8; 32],
        mention_key: [7_u8; 32],
        epoch: 1,
        log_seq: post_count,
        applied_seq: post_count,
        te: 1,
        floor_seq: 1,
        leaf_count: 2,
        own_leaf: 0,
        admin: true,
        read_log_seq: 0,
        genesis: Vec::new(),
        token_root_pk: [8_u8; 32],
        warnings: Vec::new(),
        open_per_day: 0,
        open_spent: 0,
        member: true,
        removed: false,
        last_commit_ms: 0,
    };
    let mine_p = host::b64(&display::our_p(&row.owner_seed));
    store.put_group(&row)?;
    let mut posts = Vec::with_capacity(usize::try_from(post_count).unwrap_or(0));
    for seq in 1..=post_count {
        let mut pid = [0_u8; 16];
        pid[..8].copy_from_slice(&seq.to_be_bytes());
        posts.push(HistoryRow {
            log_seq: Some(seq),
            appended_at: Some(seq),
            post_id: host::b64(&pid),
            kind: "text".to_owned(),
            body: format!("group post {seq}"),
            author_p: String::new(),
            author_anchor: "peer-anchor".to_owned(),
            is_me: false,
            state: "sent".to_owned(),
            send: None,
            attachments: Vec::new(),
            mentions: if seq == post_count { vec![mine_p.clone()] } else { Vec::new() },
            reply_to: None,
            revision: 1,
            edited_at: None,
            reactions: std::collections::BTreeMap::new(),
        });
    }
    store.put_history(&group_id, &posts)?;
    Ok(host::b64(&group_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::own_device_copy::{self, MAX_PENDING};
    use crate::client::native_test_support::people::{
        install_native_directories, native_person, native_sibling,
    };
    use crate::client::own_device_copy::{OwnMessageInput, OwnPayloadKind};
    use crate::mls::group::{
        display,
        store::{GroupRow, HistoryRow},
    };

    fn seed_qa_group_r4_with_unread(store: &Store, group_id: [u8; 32]) -> Result<(), SdkError> {
        let row = GroupRow {
            group_id,
            name: "QA-Group-R4".to_owned(),
            description: String::new(),
            host_node_id: "node.test".to_owned(),
            approval: false,
            created_at_ms: 1_700_000_000_000,
            joined_at_ms: 1_700_000_000_000,
            owner_seed: [3_u8; 32],
            owner_p: [4_u8; 32],
            authority_hash: group_id,
            ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
            dissolved_seq: None,
            join_pk: vec![5_u8; 32],
            join_sk: [6_u8; 32],
            mention_key: [7_u8; 32],
            epoch: 1,
            log_seq: 87,
            applied_seq: 87,
            te: 1,
            floor_seq: 1,
            leaf_count: 2,
            own_leaf: 0,
            admin: true,
            read_log_seq: 43,
            genesis: Vec::new(),
            token_root_pk: [8_u8; 32],
            warnings: Vec::new(),
            open_per_day: 0,
            open_spent: 0,
            member: true,
            removed: false,
            last_commit_ms: 0,
        };
        let mine_p = host::b64(&display::our_p(&row.owner_seed));
        store.put_group(&row)?;
        let post_1 = HistoryRow {
            log_seq: Some(60),
            appended_at: Some(1),
            post_id: host::b64(&[60_u8; 16]),
            kind: "text".to_owned(),
            body: "unread plain".to_owned(),
            author_p: String::new(),
            author_anchor: "peer-a".to_owned(),
            is_me: false,
            state: "sent".to_owned(),
            send: None,
            attachments: Vec::new(),
            mentions: Vec::new(),
            reply_to: None,
            revision: 1,
            edited_at: None,
            reactions: std::collections::BTreeMap::new(),
        };
        let mut post_2 = post_1.clone();
        post_2.log_seq = Some(87);
        post_2.post_id = host::b64(&[87_u8; 16]);
        post_2.body = "unread mention".to_owned();
        post_2.mentions = vec![mine_p];
        store.put_history(&group_id, &[post_1, post_2])
    }

    #[test]
    fn group_mark_read_advances_local_cursor_and_clears_unread_under_full_256_own_device_queue()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut phone = native_person("group-read-full-owner", "phone")?;
        let desktop = native_sibling(&mut phone, "group-read-full-desk", "desktop")?;
        install_native_directories(&[&phone, &desktop])?;

        // Fill own-device/send/ to MAX_PENDING (256) with non-group rows so read_sync::stage
        // cannot coalesce an existing row for this group and hits capacity backpressure.
        for slot in 0..MAX_PENDING {
            own_device_copy::stage(
                &phone.client,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::RawInner,
                    id: &format!("filler-{slot}"),
                    created_at: 1_760_000_000,
                    conversation: "dm:filler-saturation",
                    body: b"saturated",
                },
                None,
            )?;
        }
        assert!(!own_device_copy::has_stage_headroom(&phone.client)?);

        let group_id = [87_u8; 32];
        let mut slot = None;
        let runtime = phone.client.mls_runtime(&mut slot)?;
        let engine = GroupEngine::new(&phone.client, runtime);
        let store = engine.store_handle()?;
        seed_qa_group_r4_with_unread(&store, group_id)?;

        // Pre-check: 2 unread posts and 1 unread mention at read_log_seq = 43.
        let before = engine.mark_read(&group_id, 43)?;
        assert_eq!(before.unread, Some(2));
        assert_eq!(before.unread_mentions, Some(1));

        // Positive control: group.mark_read(87) succeeds under a 256-full own-device queue,
        // durably commits read_log_seq = 87 & POSITION = 87, clears unread/mentions to 0,
        // and records deferred sibling read_sync for automatic flush once headroom returns.
        let after = engine.mark_read(&group_id, 87)?;
        assert_eq!(after.read_log_seq, Some(87));
        assert_eq!(after.unread, Some(0));
        assert_eq!(after.unread_mentions, Some(0));
        let persisted = store.group(&group_id)?.ok_or("persisted group row")?;
        assert_eq!(persisted.read_log_seq, 87);
        assert_eq!(store.read::<u64>(POSITION, &group_id)?, Some(87));
        let deferred_key = format!("{DEFERRED_PREFIX}{}", host::b64(&group_id));
        let db = phone.client.account_db()?;
        assert_eq!(db.load_actor_state::<u64>(&deferred_key)?, Some(87));

        // Free 1 slot (256 -> 255) and verify deferred read_sync flushes into own-device/send/.
        let freed = own_device_copy::send_key(&phone.client, "filler-0")?;
        db.remove_actor_state(&freed)?;
        assert!(own_device_copy::has_stage_headroom(&phone.client)?);
        flush_deferred(&phone.client)?;
        assert!(db.load_actor_state::<u64>(&deferred_key)?.is_none());
        assert!(!own_device_copy::has_stage_headroom(&phone.client)?);

        // Negative control: departing/non-member group clears or skips deferred read_sync without staging.
        db.persist_actor_state(&deferred_key, &88_u64)?;
        let freed_2 = own_device_copy::send_key(&phone.client, "filler-1")?;
        db.remove_actor_state(&freed_2)?;
        let mut departed = store.group(&group_id)?.ok_or("departed row")?;
        departed.member = false;
        store.put_group(&departed)?;
        flush_deferred(&phone.client)?;
        assert!(
            db.load_actor_state::<u64>(&deferred_key)?.is_none(),
            "inactive/departed group must drop deferred read_sync without staging"
        );
        assert!(
            own_device_copy::has_stage_headroom(&phone.client)?,
            "departed group flush must not consume own-device queue slot"
        );

        drop(desktop);
        drop(phone);
        Ok(())
    }

    #[test]
    fn burst_group_mark_read_uses_cached_max_seq_and_preserves_partial_and_post_append_unread()
    -> Result<(), Box<dyn std::error::Error>> {
        let phone = native_person("group-read-burst-owner", "phone")?;
        install_native_directories(&[&phone])?;
        let group_id = [91_u8; 32];
        let mut slot = None;
        let runtime = phone.client.mls_runtime(&mut slot)?;
        let engine = GroupEngine::new(&phone.client, runtime);
        let store = engine.store_handle()?;
        seed_qa_group_r4_with_unread(&store, group_id)?;

        // Mark post 60 deleted in DELETIONS; post 87 remains a live unread mention.
        let deleted_id = host::b64(&[60_u8; 16]);
        crate::mls::group::media::mark_deleted(&store, &group_id, &deleted_id, 61)?;

        // Partial read below 60 must skip the deleted post (60) and still count post 87 + mention.
        let partial = engine.mark_read(&group_id, 50)?;
        assert_eq!(partial.read_log_seq, Some(50));
        assert_eq!(partial.unread, Some(1), "deleted post 60 must not count as unread");
        assert_eq!(partial.unread_mentions, Some(1), "live mention at 87 must still count");

        // 25 back-to-back mark_read(87) burst calls must all settle at (0, 0).
        for _ in 0..25 {
            let settled = engine.mark_read(&group_id, 87)?;
            assert_eq!(settled.read_log_seq, Some(87));
            assert_eq!(settled.unread, Some(0));
            assert_eq!(settled.unread_mentions, Some(0));
        }

        // Negative sensitivity control: appending a new peer post at log_seq = 88 updates
        // cached max sequence and immediately reports unread = 1 before mark_read(88).
        let mut rows = store.history(&group_id)?;
        let mut post_88 = rows[0].clone();
        post_88.log_seq = Some(88);
        post_88.post_id = host::b64(&[88_u8; 16]);
        post_88.body = "fresh peer post after burst".to_owned();
        rows.push(post_88);
        store.put_history(&group_id, &rows)?;
        let mut group = store.group(&group_id)?.ok_or("group row")?;
        group.log_seq = 88;
        group.applied_seq = 88;
        store.put_group(&group)?;

        let after_append = engine.mark_read(&group_id, 87)?;
        assert_eq!(
            after_append.unread,
            Some(1),
            "new post at log_seq 88 must advance cached max seq and report 1 unread"
        );
        let caught_up = engine.mark_read(&group_id, 88)?;
        assert_eq!(caught_up.unread, Some(0));
        drop(phone);
        Ok(())
    }
}
