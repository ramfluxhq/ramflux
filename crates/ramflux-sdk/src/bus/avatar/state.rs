// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Private avatar rows in the account's encrypted actor state. No group scope.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::RamfluxClient;
use crate::SdkError;

const OWN: &str = "avatar/own";
const BUDGET: &str = "avatar/budget";

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(super) struct OwnAvatar {
    pub seq: u64,
    pub writer_epoch: String,
    pub certificate_hash: String,
    pub publication: String,
    pub width: u16,
    pub height: u16,
    pub byte_len: u32,
    pub png_b64: String,
    pub content_digest: String,
    pub object_id: String,
    pub manifest_hash: String,
    pub nonce: String,
    pub key_b64: String,
    pub operation_id: String,
    pub request_hash: String,
    pub signed_record: String,
    pub tombstone: bool,
    #[serde(default)]
    pub fanout_seq: u64,
    #[serde(default)]
    pub fanout_cursor: u32,
    #[serde(default)]
    pub storage_expires_at: u64,
}

pub(super) fn accepted_contact(client: &RamfluxClient, contact: &str) -> Result<bool, SdkError> {
    let Some(born) = client.born_v3_account.as_ref() else {
        return Ok(false);
    };
    let own = born.record().body.account_anchor.as_str();
    if contact == own || contact.contains('@') {
        return Ok(false);
    }
    let links = client.account_db()?.friend_links()?;
    Ok(links.into_iter().any(|link| {
        link.state == "accepted"
            && !link.blocked
            && ((link.requester_id == contact && link.target_id == own)
                || (link.target_id == contact && link.requester_id == own))
    }))
}

pub(crate) fn peer_of(client: &RamfluxClient, requester: &str, target: &str) -> Option<String> {
    let own = client.born_v3_account.as_ref()?.record().body.account_anchor.clone();
    if requester == own && target != own {
        Some(target.to_owned())
    } else if target == own && requester != own {
        Some(requester.to_owned())
    } else {
        None
    }
}

pub(crate) fn reopen_fanout(client: &RamfluxClient) -> Result<(), SdkError> {
    let mut row = load_own(client)?;
    if row.seq == 0 {
        return Ok(());
    }
    row.fanout_seq = 0;
    row.fanout_cursor = 0;
    save_own(client, &row)
}

pub(super) fn hide_peer(client: &RamfluxClient, peer: &str) -> Result<(), SdkError> {
    let Some(mut row) = load_peer(client, peer)? else {
        return Ok(());
    };
    row.png_b64.clear();
    row.key_b64.clear();
    row.signed_record.clear();
    row.content_digest.clear();
    row.byte_len = 0;
    row.width = 0;
    row.height = 0;
    row.tombstone = true;
    "none".clone_into(&mut row.availability);
    save_peer(client, peer, &row)
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(super) struct Budget {
    pub window_start_ms: u64,
    pub used_in_window: u32,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(super) struct PeerAvatar {
    pub signed_record: String,
    pub availability: String,
    pub width: u16,
    pub height: u16,
    pub byte_len: u32,
    pub png_b64: String,
    pub writer_epoch: String,
    pub seq: u64,
    pub tombstone: bool,
    #[serde(default)]
    pub content_digest: String,
    #[serde(default)]
    pub key_b64: String,
}

pub(super) fn load_own(client: &RamfluxClient) -> Result<OwnAvatar, SdkError> {
    Ok(client.account_db()?.load_actor_state(OWN)?.unwrap_or_default())
}

pub(super) fn save_own(client: &RamfluxClient, row: &OwnAvatar) -> Result<(), SdkError> {
    client.account_db()?.persist_actor_state(OWN, row)?;
    Ok(())
}

pub(super) fn load_budget(client: &RamfluxClient) -> Result<Budget, SdkError> {
    Ok(client.account_db()?.load_actor_state(BUDGET)?.unwrap_or_default())
}

pub(super) fn save_budget(client: &RamfluxClient, row: &Budget) -> Result<(), SdkError> {
    client.account_db()?.persist_actor_state(BUDGET, row)?;
    Ok(())
}

pub(super) fn peer_key(contact: &str) -> String {
    format!("avatar/contact/{contact}")
}

pub(super) fn load_peer(
    client: &RamfluxClient,
    contact: &str,
) -> Result<Option<PeerAvatar>, SdkError> {
    Ok(client.account_db()?.load_actor_state(&peer_key(contact))?)
}

pub(super) fn save_peer(
    client: &RamfluxClient,
    contact: &str,
    row: &PeerAvatar,
) -> Result<(), SdkError> {
    client.account_db()?.persist_actor_state(&peer_key(contact), row)?;
    Ok(())
}

pub(super) fn view_of(row: &OwnAvatar) -> Value {
    if row.seq == 0 {
        return json!({
            "revision": {"writer_epoch": "0", "seq": "0"},
            "has_avatar": false,
            "availability": "none",
            "mime": Value::Null,
            "byte_len": 0,
            "width": 0,
            "height": 0
        });
    }
    let availability = if row.tombstone {
        "none"
    } else if row.png_b64.is_empty() {
        "pending"
    } else {
        "ready"
    };
    json!({
        "revision": {"writer_epoch": row.writer_epoch, "seq": row.seq.to_string()},
        "has_avatar": !row.tombstone,
        "availability": availability,
        "mime": if row.tombstone { Value::Null } else { json!("image/png") },
        "byte_len": row.byte_len,
        "width": row.width,
        "height": row.height
    })
}

pub(super) fn peer_view(row: &PeerAvatar) -> Value {
    json!({
        "revision": {"writer_epoch": row.writer_epoch, "seq": row.seq.to_string()},
        "has_avatar": !row.tombstone && row.availability != "none",
        "availability": row.availability,
        "mime": if row.tombstone || row.availability == "none" { Value::Null } else { json!("image/png") },
        "byte_len": row.byte_len,
        "width": row.width,
        "height": row.height
    })
}
