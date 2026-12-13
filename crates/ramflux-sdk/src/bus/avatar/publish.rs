// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Relay publication and friend delivery. A failed network step stays `pending`.

use ramflux_protocol::message as g;

use super::state::{self, OwnAvatar};
use crate::SdkError;
use crate::bus::state::LocalBusAccountState;
use crate::gateway::engine::GatewayDirectMessage;

const FANOUT_BATCH: u32 = 16;
const CHUNK: usize = 64 * 1024;

pub(crate) async fn deliver_current(account: &mut LocalBusAccountState) {
    after_local_commit(account).await;
}

pub(super) async fn after_local_commit(account: &mut LocalBusAccountState) {
    let Ok(row) = state::load_own(&account.client) else {
        return;
    };
    if row.seq == 0 || (row.fanout_seq == row.seq && row.publication == "published") {
        return;
    }
    let Ok(mut engine) = account.session_client().await else {
        return;
    };
    let mut row = row;
    try_upload(account, &mut engine, &mut row).await;
    try_fanout(account, &mut engine, &mut row).await;
    let _ = state::save_own(&account.client, &row);
    account.apply_session_metadata(engine);
}

pub(crate) async fn fence_peer(
    account: &mut LocalBusAccountState,
    vault: &dyn crate::custody::PrimaryVault,
    peer: &str,
) {
    let _ = state::hide_peer(&account.client, peer);
    if super::dispatch::rotate_for_removed(account, vault, peer).is_err() {
        return;
    }
    after_local_commit(account).await;
}

async fn try_upload(
    account: &mut LocalBusAccountState,
    engine: &mut crate::bus::connection_manager::SessionClient,
    row: &mut OwnAvatar,
) {
    if row.tombstone || row.publication == "published" || row.object_id.is_empty() {
        return;
    }
    let Ok(Some(options)) = account.client.relay_transfer_options(None, None, None) else {
        return;
    };
    let Ok(pool) = account.relay_quic_pool() else {
        return;
    };
    if account
        .client
        .upload_object_to_relay_via_gateway(engine, pool.as_ref(), &row.object_id, CHUNK, &options)
        .await
        .is_err()
    {
        return;
    }
    "published".clone_into(&mut row.publication);
    row.storage_expires_at =
        u64::try_from(crate::time::now_unix_timestamp()).unwrap_or(0).saturating_add(240);
}

async fn try_fanout(
    account: &mut LocalBusAccountState,
    engine: &mut crate::bus::connection_manager::SessionClient,
    row: &mut OwnAvatar,
) {
    if row.signed_record.is_empty() || row.fanout_seq == row.seq {
        return;
    }
    let Ok(friends) = accepted_peers(&account.client) else {
        return;
    };
    let mut cursor = row.fanout_cursor;
    let mut sent = 0_u32;
    let record = row.signed_record.clone();
    for friend in friends.iter().skip(usize::try_from(cursor).unwrap_or(usize::MAX)) {
        if sent >= FANOUT_BATCH {
            break;
        }
        let Ok(manifest) =
            account.client.cache_verified_device_manifest(&engine.config, friend, "avatar").await
        else {
            break;
        };
        let mut devices_ok = true;
        for device in &manifest.devices {
            if !send_record(
                account,
                engine,
                friend,
                &device.device_id,
                &device.target_delivery_id,
                &record,
            )
            .await
            {
                devices_ok = false;
                break;
            }
        }
        if !devices_ok {
            break;
        }
        sent = sent.saturating_add(1);
        cursor = cursor.saturating_add(1);
    }
    row.fanout_cursor = cursor;
    if usize::try_from(cursor).unwrap_or(0) >= friends.len() {
        row.fanout_seq = row.seq;
        row.fanout_cursor = 0;
    }
}

fn accepted_peers(client: &crate::RamfluxClient) -> Result<Vec<String>, SdkError> {
    let Some(born) = client.born_v3_account.as_ref() else {
        return Ok(Vec::new());
    };
    let own = born.record().body.account_anchor.as_str();
    let mut peers = Vec::new();
    for link in client.account_db()?.friend_links()? {
        if link.state != "accepted" || link.blocked {
            continue;
        }
        if link.requester_id == own && link.target_id != own {
            peers.push(link.target_id);
        } else if link.target_id == own && link.requester_id != own {
            peers.push(link.requester_id);
        }
    }
    Ok(peers)
}

async fn send_record(
    account: &LocalBusAccountState,
    engine: &mut crate::bus::connection_manager::SessionClient,
    friend: &str,
    device: &str,
    delivery: &str,
    record: &str,
) -> bool {
    let client = &account.client;
    let Ok(own) = client.owned_device_identity() else {
        return false;
    };
    let Ok(qualified) = ramflux_protocol::qualified_device_id(friend, device) else {
        return false;
    };
    let Ok(peer) = client.device_identity(&qualified) else {
        return false;
    };
    let Ok(conversation) = client.generated_direct_conversation_id(&peer) else {
        return false;
    };
    let token = ramflux_protocol::encode_base64url(
        blake3::hash(format!("{friend}:{device}:{record}").as_bytes()).as_bytes(),
    );
    let Ok(control) =
        crate::client::generated_control::control_from_payload(g::control::Payload::Avatar(
            g::AvatarAuthor { signed_record_json: record.as_bytes().to_vec() },
        ))
    else {
        return false;
    };
    let content = g::Content { value: Some(g::content::Value::Control(control)) };
    let message = GatewayDirectMessage {
        conversation_id: conversation,
        message_id: token,
        envelope_id: String::new(),
        source_principal_id: own.root_commitment().to_owned(),
        sender_id: own.device_id().to_owned(),
        recipient_device_id: Some(device.to_owned()),
        recipient_principal_commitment: Some(friend.to_owned()),
        target_delivery_id: delivery.to_owned(),
        encrypted_body: Vec::new(),
        created_at: crate::time::now_unix_timestamp(),
        ttl: 0,
    };
    client.send_generated_content_via_gateway(engine, message, &content).await.is_ok()
}
