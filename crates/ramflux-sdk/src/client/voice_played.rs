// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Monotonic own-account Voice Note played state across DM, Agent DM, and MLS Group surfaces.
//!
//! Durable keys hash identifiers under domain-separated BLAKE3 prefixes outside `routed/*` so zero
//! raw conversation/message identifiers or bodies are stored, and deleted items erase their marker.

use prost::Message as _;
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::message as g;
use ramflux_storage::AccountDb;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::bindings::{AdapterError, GeneratedErrorCode};
use crate::mls::group::store::{GroupFileRef, HistoryRow, Store as GroupStore};
use crate::mls::group::{GroupEngine, b64_id, parse_id, parse_id16};
use crate::{RamfluxClient, SdkError};

pub(crate) const MLS_VOICE_PLAYED_LABEL: &str = "rf/lg/voice-played";
const MLS_VOICE_PLAYED_EARLY_LABEL: &str = "rf/lg/voice-played-early";
const DM_PLAYED_PREFIX: &str = "voice-played/dm/";
const DM_EARLY_RING_KEY: &str = "voice-played/early-dm";
const DEFERRED_PREFIX: &str = "own-device/deferred-voice-played/";
const MAX_EARLY_MARKERS: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize)]
enum DeferredVoicePlayed {
    Dm { conversation_id: String, message_id: String, played_at: i64 },
    Group { group_id: [u8; 32], post_id: [u8; 16], played_at: i64 },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DmVoicePlayedRequest {
    conversation_id: String,
    message_id: String,
}

fn refused(code: GeneratedErrorCode, message: &'static str) -> SdkError {
    AdapterError::new(code, message).into()
}

fn now_played_at_ms() -> i64 {
    crate::push_keyset::unix_millis_now()
        .and_then(|ms| i64::try_from(ms).ok())
        .filter(|ms| *ms > 0)
        .unwrap_or_else(|| crate::time::now_unix_timestamp().saturating_mul(1000).max(1))
}

fn dm_digest_b64(conversation_id: &str, message_id: &str) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("ramflux.sdk.voice-played.dm.v1");
    hasher.update(&(conversation_id.len() as u64).to_be_bytes());
    hasher.update(conversation_id.as_bytes());
    hasher.update(&(message_id.len() as u64).to_be_bytes());
    hasher.update(message_id.as_bytes());
    ramflux_protocol::encode_base64url(hasher.finalize().as_bytes())
}

#[cfg(test)]
pub(crate) fn dm_played_key(conversation_id: &str, message_id: &str) -> String {
    format!("{DM_PLAYED_PREFIX}{}", dm_digest_b64(conversation_id, message_id))
}

fn dm_deferred_key(conversation_id: &str, message_id: &str) -> String {
    format!("{DEFERRED_PREFIX}dm/{}", dm_digest_b64(conversation_id, message_id))
}

pub(crate) fn group_post_key(group_id: &[u8; 32], post_id: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(group_id);
    out.extend_from_slice(post_id);
    out
}

fn group_deferred_key(group_id: &[u8; 32], post_id: &[u8; 16]) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("ramflux.sdk.voice-played.group.v1");
    hasher.update(group_id);
    hasher.update(post_id);
    format!(
        "{DEFERRED_PREFIX}group/{}",
        ramflux_protocol::encode_base64url(hasher.finalize().as_bytes())
    )
}

fn canonical_32_b64(text: &str) -> bool {
    ramflux_protocol::decode_base64url(text)
        .is_ok_and(|bytes| bytes.len() == 32 && ramflux_protocol::encode_base64url(&bytes) == text)
}

fn valid_conversation_id(text: &str) -> bool {
    !text.is_empty() && text.len() <= 256 && !text.chars().any(char::is_control)
}

pub(crate) fn validate_packet(packet: &g::OwnVoiceNotePlayed) -> Result<(), SdkError> {
    if packet.played_at <= 0 {
        return Err(SdkError::Mls { code: "bad_request", detail: "voice played timestamp".into() });
    }
    let has_dm = !packet.conversation_id.is_empty() || !packet.message_id.is_empty();
    let has_group = !packet.group_id.is_empty() || !packet.post_id.is_empty();
    match (has_dm, has_group) {
        (true, false)
            if valid_conversation_id(&packet.conversation_id)
                && canonical_32_b64(&packet.message_id) =>
        {
            Ok(())
        }
        (false, true) if packet.group_id.len() == 32 && packet.post_id.len() == 16 => Ok(()),
        _ => Err(SdkError::Mls { code: "bad_request", detail: "voice played scope".into() }),
    }
}

fn drain_early_dm(db: &AccountDb, digest: &str) -> Result<Option<i64>, SdkError> {
    let Some(mut ring) = db.load_actor_state::<Vec<(String, i64)>>(DM_EARLY_RING_KEY)? else {
        return Ok(None);
    };
    let mut found = None;
    let before = ring.len();
    ring.retain(|(entry, played_at)| {
        if entry == digest {
            if found.is_none() {
                found = Some(*played_at);
            }
            false
        } else {
            true
        }
    });
    if ring.len() != before {
        if ring.is_empty() {
            db.remove_actor_state(DM_EARLY_RING_KEY)?;
        } else {
            db.persist_actor_state(DM_EARLY_RING_KEY, &ring)?;
        }
    }
    Ok(found)
}

fn drain_early_group_post(
    store: &GroupStore,
    group_id: &[u8; 32],
    post_id: &[u8; 16],
) -> Result<Option<i64>, SdkError> {
    let Some(mut ring) =
        store.read::<Vec<([u8; 16], i64)>>(MLS_VOICE_PLAYED_EARLY_LABEL, group_id)?
    else {
        return Ok(None);
    };
    let mut found = None;
    let before = ring.len();
    ring.retain(|(id, played_at)| {
        if id == post_id {
            if found.is_none() {
                found = Some(*played_at);
            }
            false
        } else {
            true
        }
    });
    if ring.len() != before {
        if ring.is_empty() {
            store.remove(MLS_VOICE_PLAYED_EARLY_LABEL, group_id)?;
        } else {
            store.write(MLS_VOICE_PLAYED_EARLY_LABEL, group_id, &ring)?;
        }
    }
    Ok(found)
}

pub(crate) fn promote_early_dm_if_voice_note(
    db: &AccountDb,
    conversation_id: &str,
    message_id: &str,
) -> Result<(), SdkError> {
    if !dm_row_is_voice_note(db, message_id)? {
        return Ok(());
    }
    let digest = dm_digest_b64(conversation_id, message_id);
    if let Some(early_at) = drain_early_dm(db, &digest)? {
        let key = format!("{DM_PLAYED_PREFIX}{digest}");
        if db.load_actor_state::<i64>(&key)?.is_none() {
            db.persist_actor_state(&key, &early_at)?;
        }
    }
    Ok(())
}

pub(crate) fn promote_early_group_posts(
    store: &GroupStore,
    group_id: &[u8; 32],
    rows: &[HistoryRow],
) -> Result<(), SdkError> {
    let Some(mut ring) =
        store.read::<Vec<([u8; 16], i64)>>(MLS_VOICE_PLAYED_EARLY_LABEL, group_id)?
    else {
        return Ok(());
    };
    if ring.is_empty() {
        store.remove(MLS_VOICE_PLAYED_EARLY_LABEL, group_id)?;
        return Ok(());
    }
    let mut changed = false;
    for row in rows {
        if row.kind != "attachment"
            || !row.attachments.iter().any(|item| item.voice_note == Some(true))
        {
            continue;
        }
        let Ok(post_id) = parse_id16(&row.post_id) else {
            continue;
        };
        if crate::mls::group::media::is_deleted_or_fenced(store, group_id, &post_id)? {
            continue;
        }
        let mut early_at = None;
        let before = ring.len();
        ring.retain(|(id, at)| {
            if id == &post_id {
                if early_at.is_none() {
                    early_at = Some(*at);
                }
                false
            } else {
                true
            }
        });
        if ring.len() != before {
            changed = true;
        }
        if let Some(at) = early_at {
            let key = group_post_key(group_id, &post_id);
            if store.read::<i64>(MLS_VOICE_PLAYED_LABEL, &key)?.is_none() {
                store.write(MLS_VOICE_PLAYED_LABEL, &key, &at)?;
            }
        }
    }
    if changed {
        if ring.is_empty() {
            store.remove(MLS_VOICE_PLAYED_EARLY_LABEL, group_id)?;
        } else {
            store.write(MLS_VOICE_PLAYED_EARLY_LABEL, group_id, &ring)?;
        }
    }
    Ok(())
}

pub(crate) fn clear_dm_played(
    db: &AccountDb,
    conversation_id: &str,
    message_id: &str,
) -> Result<(), SdkError> {
    let digest = dm_digest_b64(conversation_id, message_id);
    db.remove_actor_state(&format!("{DM_PLAYED_PREFIX}{digest}"))?;
    db.remove_actor_state(&format!("{DEFERRED_PREFIX}dm/{digest}"))?;
    let _ = drain_early_dm(db, &digest)?;
    crate::client::voice_transcript::clear_dm_transcript(db, conversation_id, message_id)?;
    crate::attachment_send::offline_cache::purge_cached_imports_for_message_db(db, message_id);
    crate::bus::dispatch::notepad::clear_deferred_notepad_media(db, message_id)?;
    Ok(())
}

pub(crate) fn clear_group_post_played(
    store: &GroupStore,
    group_id: &[u8; 32],
    post_id: &[u8; 16],
) -> Result<(), SdkError> {
    store.remove(MLS_VOICE_PLAYED_LABEL, &group_post_key(group_id, post_id))?;
    let _ = drain_early_group_post(store, group_id, post_id)?;
    crate::client::voice_transcript::clear_group_post_transcript(store, group_id, post_id)?;
    Ok(())
}

pub(crate) fn clear_group_post_deferred(
    client: &RamfluxClient,
    group_id: &[u8; 32],
    post_id: &[u8; 16],
) -> Result<(), SdkError> {
    if let Ok(db) = client.account_db() {
        db.remove_actor_state(&group_deferred_key(group_id, post_id))?;
        let group_msg_id = crate::attachment_send::group_import::message_id(group_id, post_id);
        crate::attachment_send::offline_cache::purge_cached_imports_for_message_db(
            db,
            &group_msg_id,
        );
    }
    Ok(())
}

pub(crate) fn clear_deferred_group(
    client: &RamfluxClient,
    group_id: &[u8; 32],
) -> Result<(), SdkError> {
    let Ok(db) = client.account_db() else {
        return Ok(());
    };
    let store = GroupStore::with_owner(db.mls_kv(), db.local_account_id.clone());
    let _ = store.remove(MLS_VOICE_PLAYED_EARLY_LABEL, group_id);
    for key in db.actor_state_keys(DEFERRED_PREFIX)? {
        if let Some(DeferredVoicePlayed::Group { group_id: gid, .. }) =
            db.load_actor_state::<DeferredVoicePlayed>(&key)?
            && &gid == group_id
        {
            db.remove_actor_state(&key)?;
        }
    }
    Ok(())
}

pub(crate) fn is_dm_played(
    db: &AccountDb,
    conversation_id: &str,
    message_id: &str,
) -> Result<bool, SdkError> {
    let digest = dm_digest_b64(conversation_id, message_id);
    if db.load_actor_state::<i64>(&format!("{DM_PLAYED_PREFIX}{digest}"))?.is_some() {
        return Ok(true);
    }
    Ok(db
        .load_actor_state::<Vec<(String, i64)>>(DM_EARLY_RING_KEY)?
        .is_some_and(|ring| ring.iter().any(|(entry, _)| entry == &digest)))
}

pub(crate) fn is_group_post_played(
    store: &GroupStore,
    group_id: &[u8; 32],
    post_id_b64: &str,
) -> Result<bool, SdkError> {
    let Ok(post_id) = parse_id16(post_id_b64) else {
        return Ok(false);
    };
    if store.read::<i64>(MLS_VOICE_PLAYED_LABEL, &group_post_key(group_id, &post_id))?.is_some() {
        return Ok(true);
    }
    Ok(store
        .read::<Vec<([u8; 16], i64)>>(MLS_VOICE_PLAYED_EARLY_LABEL, group_id)?
        .is_some_and(|ring| ring.iter().any(|(id, _)| id == &post_id)))
}

fn dm_row_is_voice_note(db: &AccountDb, message_id: &str) -> Result<bool, SdkError> {
    let Some(bytes) = db.message_content_within(
        message_id,
        ramflux_protocol::message::validation::MAX_INNER_BYTES,
    )?
    else {
        return Ok(false);
    };
    let Ok((_, mut content)) = RamfluxClient::decode_generated_inner(&bytes) else {
        return Ok(false);
    };
    if let Some(g::content::Value::Edit(edit)) = content.value.as_ref()
        && let Some(replacement) = edit.replacement.clone()
    {
        content.value = Some(g::content::Value::Message(replacement));
    }
    Ok(matches!(
        content.value.as_ref(),
        Some(g::content::Value::Message(body))
            if body.media.iter().any(|media| media.voice_note == Some(true))
    ))
}

pub(crate) fn mark_dm_voice_played_json(
    client: &RamfluxClient,
    request_body: &Value,
) -> Result<Value, SdkError> {
    let body: DmVoicePlayedRequest =
        serde_json::from_value(request_body.clone()).map_err(|_| {
            refused(
                GeneratedErrorCode::InvalidArgument,
                "conversation_id and message_id are required",
            )
        })?;
    if !valid_conversation_id(&body.conversation_id) || body.message_id.is_empty() {
        return Err(refused(GeneratedErrorCode::InvalidArgument, "invalid voice_played arguments"));
    }
    let resolved_id =
        client.resolve_authored_message_id(&body.conversation_id, &body.message_id)?;
    if !canonical_32_b64(&resolved_id) {
        return Err(refused(GeneratedErrorCode::InvalidArgument, "invalid message_id"));
    }
    let db = client.account_db()?;
    let played_at = now_played_at_ms();
    let (effective_at, newly_marked) = db.write_transaction(|| {
        let row = db
            .direct_message_by_id(&resolved_id)?
            .filter(|row| row.conversation_id == body.conversation_id)
            .ok_or_else(|| refused(GeneratedErrorCode::TargetNotFound, "message not found"))?;
        if row.deleted || !dm_row_is_voice_note(db, &resolved_id)? {
            return Err(refused(
                GeneratedErrorCode::InvalidArgument,
                "target message is not an active voice note",
            ));
        }
        let digest = dm_digest_b64(&body.conversation_id, &resolved_id);
        let key = format!("{DM_PLAYED_PREFIX}{digest}");
        let early = drain_early_dm(db, &digest)?;
        if let Some(existing) = db.load_actor_state::<i64>(&key)?.or(early) {
            if early.is_some() {
                db.persist_actor_state(&key, &existing)?;
            }
            return Ok::<_, SdkError>((existing, false));
        }
        db.persist_actor_state(&key, &played_at)?;
        if db.actor_state_exists(&format!("routed/generated-identity/{resolved_id}"))? {
            let source = format!("voice-played/{resolved_id}");
            if !db.journal_source_exists(&source)? {
                let update = client.generated_message_update(&row, &body.conversation_id, 0)?;
                db.append_message_update(
                    &source,
                    "message.updated",
                    &update,
                    crate::time::now_unix_timestamp(),
                )?;
            }
        }
        Ok((played_at, true))
    })?;
    if newly_marked {
        stage_or_defer_dm(client, &body.conversation_id, &resolved_id, effective_at)?;
    }
    Ok(json!({
        "conversation_id": body.conversation_id,
        "message_id": resolved_id,
        "voice_played": true,
        "played_at_ms": effective_at,
    }))
}

pub(crate) fn mark_group_voice_played_json(
    engine: &GroupEngine<'_>,
    client: &RamfluxClient,
    group_id: &[u8; 32],
    post_id_text: &str,
) -> Result<Value, SdkError> {
    let post_id = parse_id16(post_id_text)?;
    let post_b64 = b64_id(&post_id);
    let db = client.account_db()?;
    let store = GroupStore::with_owner(db.mls_kv(), db.local_account_id.clone());
    let group = store
        .group(group_id)?
        .ok_or_else(|| SdkError::Mls { code: "not_member", detail: b64_id(group_id) })?;
    if !group.member || group.removed || group.dissolved_seq.is_some() {
        return Err(SdkError::Mls { code: "not_member", detail: b64_id(group_id) });
    }
    let history = store.visible_history(group_id)?;
    let row = history
        .iter()
        .find(|item| item.post_id == post_b64)
        .ok_or_else(|| SdkError::Mls { code: "message_not_found", detail: "post".into() })?;
    if row.kind != "attachment" || !row.attachments.iter().any(|item| item.voice_note == Some(true))
    {
        return Err(SdkError::Mls {
            code: "bad_request",
            detail: "post is not a voice note".into(),
        });
    }
    let key = group_post_key(group_id, &post_id);
    let played_at = now_played_at_ms();
    let (effective_at, newly_marked) = db.join_write(|| -> Result<(i64, bool), SdkError> {
        let early = drain_early_group_post(&store, group_id, &post_id)?;
        if let Some(existing) = store.read::<i64>(MLS_VOICE_PLAYED_LABEL, &key)?.or(early) {
            if early.is_some() {
                store.write(MLS_VOICE_PLAYED_LABEL, &key, &existing)?;
            }
            return Ok((existing, false));
        }
        store.write(MLS_VOICE_PLAYED_LABEL, &key, &played_at)?;
        let post_json = engine.history_row_value(&group, row)?;
        crate::mls::group::journal_events(
            client,
            &[crate::mls::group::GroupEvent {
                kind: "post".to_owned(),
                group_id: b64_id(group_id),
                post: Some(post_json),
                body: None,
                read_log_seq: None,
                unread: None,
                unread_mentions: None,
                post_id: None,
                state: None,
                params: None,
                log_seq: None,
                post_log_seq: None,
            }],
        )?;
        Ok((played_at, true))
    })?;
    if newly_marked {
        stage_or_defer_group(client, group_id, &post_id, effective_at)?;
    }
    Ok(json!({
        "group_id": b64_id(group_id),
        "post_id": post_b64,
        "voice_played": true,
        "played_at_ms": effective_at,
    }))
}

fn stage_packet(
    client: &RamfluxClient,
    conversation_tag: &str,
    packet: g::OwnVoiceNotePlayed,
) -> Result<(), SdkError> {
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|_| SdkError::Mls { code: "internal", detail: "voice played nonce".into() })?;
    let control = crate::client::generated_control::control_from_payload(
        g::control::Payload::OwnGroup(g::OwnGroupControl {
            delivery_nonce: nonce.to_vec(),
            packet: Some(g::own_group_control::Packet::VoicePlayed(packet)),
        }),
    )?;
    let body = control.encode_to_vec();
    let id = ramflux_protocol::hash_base64url("ramflux.sdk.own_group.v1", &body);
    crate::bus::own_device_copy::stage_coalesced(
        client,
        crate::client::own_device_copy::OwnMessageInput {
            payload_kind: crate::client::own_device_copy::OwnPayloadKind::Control,
            id: &id,
            created_at: crate::time::now_unix_timestamp(),
            conversation: conversation_tag,
            body: &body,
        },
        None,
    )
}

fn stage_or_defer_dm(
    client: &RamfluxClient,
    conversation_id: &str,
    message_id: &str,
    played_at: i64,
) -> Result<(), SdkError> {
    let deferred_key = dm_deferred_key(conversation_id, message_id);
    let tag = format!("own-voice-played/dm/{}", dm_digest_b64(conversation_id, message_id));
    let packet = g::OwnVoiceNotePlayed {
        conversation_id: conversation_id.to_owned(),
        message_id: message_id.to_owned(),
        group_id: Vec::new(),
        post_id: Vec::new(),
        played_at,
    };
    match stage_packet(client, &tag, packet) {
        Ok(()) => {
            client.account_db()?.remove_actor_state(&deferred_key)?;
            Ok(())
        }
        Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
            client.account_db()?.persist_actor_state(
                &deferred_key,
                &DeferredVoicePlayed::Dm {
                    conversation_id: conversation_id.to_owned(),
                    message_id: message_id.to_owned(),
                    played_at,
                },
            )?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn stage_or_defer_group(
    client: &RamfluxClient,
    group_id: &[u8; 32],
    post_id: &[u8; 16],
    played_at: i64,
) -> Result<(), SdkError> {
    let deferred_key = group_deferred_key(group_id, post_id);
    let tag = format!("own-voice-played/group/{}/{}", b64_id(group_id), b64_id(post_id));
    let packet = g::OwnVoiceNotePlayed {
        conversation_id: String::new(),
        message_id: String::new(),
        group_id: group_id.to_vec(),
        post_id: post_id.to_vec(),
        played_at,
    };
    match stage_packet(client, &tag, packet) {
        Ok(()) => {
            client.account_db()?.remove_actor_state(&deferred_key)?;
            Ok(())
        }
        Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
            client.account_db()?.persist_actor_state(
                &deferred_key,
                &DeferredVoicePlayed::Group { group_id: *group_id, post_id: *post_id, played_at },
            )?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn flush_deferred(client: &RamfluxClient) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let keys = db.actor_state_keys(DEFERRED_PREFIX)?;
    for key in keys {
        if !crate::bus::own_device_copy::has_stage_headroom(client)? {
            break;
        }
        let Some(entry) = db.load_actor_state::<DeferredVoicePlayed>(&key)? else {
            db.remove_actor_state(&key)?;
            continue;
        };
        let staged = match entry {
            DeferredVoicePlayed::Dm { conversation_id, message_id, played_at } => {
                if db
                    .direct_message_by_id(&message_id)?
                    .is_none_or(|row| row.deleted || row.conversation_id != conversation_id)
                {
                    db.remove_actor_state(&key)?;
                    continue;
                }
                let tag =
                    format!("own-voice-played/dm/{}", dm_digest_b64(&conversation_id, &message_id));
                stage_packet(
                    client,
                    &tag,
                    g::OwnVoiceNotePlayed {
                        conversation_id,
                        message_id,
                        group_id: Vec::new(),
                        post_id: Vec::new(),
                        played_at,
                    },
                )
            }
            DeferredVoicePlayed::Group { group_id, post_id, played_at } => {
                let store = GroupStore::with_owner(db.mls_kv(), db.local_account_id.clone());
                let Some(group) = store.group(&group_id)? else {
                    db.remove_actor_state(&key)?;
                    continue;
                };
                if !group.member
                    || group.removed
                    || group.dissolved_seq.is_some()
                    || crate::mls::group::media::is_deleted_or_fenced(&store, &group_id, &post_id)?
                {
                    db.remove_actor_state(&key)?;
                    continue;
                }
                let tag =
                    format!("own-voice-played/group/{}/{}", b64_id(&group_id), b64_id(&post_id));
                stage_packet(
                    client,
                    &tag,
                    g::OwnVoiceNotePlayed {
                        conversation_id: String::new(),
                        message_id: String::new(),
                        group_id: group_id.to_vec(),
                        post_id: post_id.to_vec(),
                        played_at,
                    },
                )
            }
        };
        match staged {
            Ok(()) => db.remove_actor_state(&key)?,
            Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => break,
            Err(error) => {
                tracing::debug!(%error, "deferred voice_played sync flush skipped");
            }
        }
    }
    Ok(())
}

pub(crate) fn receive_packet(
    client: &RamfluxClient,
    source: &RootQualifiedDeviceRef,
    packet: &g::OwnVoiceNotePlayed,
) -> Result<(), SdkError> {
    validate_packet(packet)?;
    if source.root_commitment() != client.own_account_anchor()? {
        return Err(SdkError::InboundRejected("own voice_played sender root mismatch".into()));
    }
    client.require_native_operation(
        source,
        crate::client::identity_authority::NativeOperation::Sync,
    )?;
    if packet.conversation_id.is_empty() {
        let group_id: [u8; 32] = packet
            .group_id
            .as_slice()
            .try_into()
            .map_err(|_| SdkError::InboundRejected("voice_played group_id".into()))?;
        let post_id: [u8; 16] = packet
            .post_id
            .as_slice()
            .try_into()
            .map_err(|_| SdkError::InboundRejected("voice_played post_id".into()))?;
        receive_group(client, &group_id, &post_id, packet.played_at)
    } else {
        receive_dm(client, &packet.conversation_id, &packet.message_id, packet.played_at)
    }
}

fn receive_dm(
    client: &RamfluxClient,
    conversation_id: &str,
    message_id: &str,
    played_at: i64,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.join_write(|| {
        if let Some(row) = db.direct_message_by_id(message_id)? {
            if row.deleted
                || row.conversation_id != conversation_id
                || !dm_row_is_voice_note(db, message_id)?
            {
                return Ok(());
            }
            let digest = dm_digest_b64(conversation_id, message_id);
            let _ = drain_early_dm(db, &digest)?;
            let key = format!("{DM_PLAYED_PREFIX}{digest}");
            if db.load_actor_state::<i64>(&key)?.is_some() {
                return Ok(());
            }
            db.persist_actor_state(&key, &played_at)?;
            if db.actor_state_exists(&format!("routed/generated-identity/{message_id}"))? {
                let source = format!("voice-played/{message_id}");
                if !db.journal_source_exists(&source)? {
                    let update = client.generated_message_update(&row, conversation_id, 0)?;
                    db.append_message_update(
                        &source,
                        "message.updated",
                        &update,
                        crate::time::now_unix_timestamp(),
                    )?;
                }
            }
            return Ok(());
        }
        let digest = dm_digest_b64(conversation_id, message_id);
        let mut ring =
            db.load_actor_state::<Vec<(String, i64)>>(DM_EARLY_RING_KEY)?.unwrap_or_default();
        if ring.iter().any(|(entry, _)| entry == &digest) {
            return Ok(());
        }
        if ring.len() >= MAX_EARLY_MARKERS {
            let drain = ring.len().saturating_add(1).saturating_sub(MAX_EARLY_MARKERS);
            ring.drain(0..drain);
        }
        ring.push((digest, played_at));
        db.persist_actor_state(DM_EARLY_RING_KEY, &ring)?;
        Ok(())
    })
}

fn receive_group(
    client: &RamfluxClient,
    group_id: &[u8; 32],
    post_id: &[u8; 16],
    played_at: i64,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let store = GroupStore::with_owner(db.mls_kv(), db.local_account_id.clone());
    db.join_write(|| {
        let Some(group) = store.group(group_id)? else {
            return Ok(());
        };
        if !group.member
            || group.removed
            || group.dissolved_seq.is_some()
            || crate::mls::group::media::is_deleted_or_fenced(&store, group_id, post_id)?
        {
            return Ok(());
        }
        let key = group_post_key(group_id, post_id);
        let _ = drain_early_group_post(&store, group_id, post_id)?;
        if store.read::<i64>(MLS_VOICE_PLAYED_LABEL, &key)?.is_some() {
            return Ok(());
        }
        let post_b64 = b64_id(post_id);
        let visible = store.visible_history(group_id)?;
        if let Some(row) = visible.iter().find(|item| item.post_id == post_b64) {
            if row.kind == "attachment"
                && row.attachments.iter().any(|item| item.voice_note == Some(true))
            {
                store.write(MLS_VOICE_PLAYED_LABEL, &key, &played_at)?;
                let mut slot = None;
                let runtime = client.mls_runtime(&mut slot)?;
                let engine = GroupEngine::new(client, runtime);
                let post_json = engine.history_row_value(&group, row)?;
                crate::mls::group::journal_events(
                    client,
                    &[crate::mls::group::GroupEvent {
                        kind: "post".to_owned(),
                        group_id: b64_id(group_id),
                        post: Some(post_json),
                        body: None,
                        read_log_seq: None,
                        unread: None,
                        unread_mentions: None,
                        post_id: None,
                        state: None,
                        params: None,
                        log_seq: None,
                        post_log_seq: None,
                    }],
                )?;
            }
            return Ok(());
        }
        let mut ring = store
            .read::<Vec<([u8; 16], i64)>>(MLS_VOICE_PLAYED_EARLY_LABEL, group_id)?
            .unwrap_or_default();
        if ring.iter().any(|(id, _)| id == post_id) {
            return Ok(());
        }
        if ring.len() >= MAX_EARLY_MARKERS {
            let drain = ring.len().saturating_add(1).saturating_sub(MAX_EARLY_MARKERS);
            ring.drain(0..drain);
        }
        ring.push((*post_id, played_at));
        store.write(MLS_VOICE_PLAYED_EARLY_LABEL, group_id, &ring)
    })
}

pub(crate) fn group_attachment_value(
    item: &GroupFileRef,
    voice_played: Option<bool>,
    voice_transcript: Option<&Value>,
) -> Value {
    let mut out = json!({
        "attachment_id": item.attachment_id,
        "name": item.name,
        "mime": item.mime,
        "size": item.size,
        "thumb": item.thumb,
        "state": if item.state == "expired" { "expired" } else { "available" },
    });
    if let Some(obj) = out.as_object_mut() {
        if let Some(w) = item.width {
            obj.insert("width".to_owned(), json!(w));
        }
        if let Some(h) = item.height {
            obj.insert("height".to_owned(), json!(h));
        }
        if let Some(ms) = item.duration_ms {
            obj.insert("duration_ms".to_owned(), json!(ms));
        }
        if let Some(animated) = item.animated {
            obj.insert("animated".to_owned(), json!(animated));
        }
        if item.voice_note == Some(true) {
            let ms = item.duration_ms.unwrap_or(0);
            obj.insert("voice_note".to_owned(), json!(true));
            obj.insert(
                "duration_text".to_owned(),
                json!(g::media_metadata::format_voice_duration(ms)),
            );
            if let Some(played) = voice_played {
                obj.insert("voice_played".to_owned(), json!(played));
            }
        }
        if (item.voice_note == Some(true)
            || crate::voice_asr::audio::is_supported_audio_mime(&item.mime))
            && let Some(transcript) = voice_transcript
        {
            obj.insert("voice_transcript".to_owned(), transcript.clone());
        }
        if let Some(wf) = &item.waveform {
            obj.insert("waveform".to_owned(), json!(wf));
        }
    }
    out
}

pub(crate) fn group_last_post_value(row: &HistoryRow, author: &Value) -> Value {
    if row.kind == "attachment" {
        if let Some(voice) = row.attachments.iter().find(|item| item.voice_note == Some(true)) {
            let duration_ms = voice.duration_ms.unwrap_or(0);
            let label = g::media_metadata::default_voice_note_preview_label(
                (duration_ms > 0).then_some(duration_ms),
            );
            let trimmed = row.body.trim();
            let snippet = if trimmed.is_empty() {
                label
            } else {
                let caption: String = trimmed.chars().take(80).collect();
                format!("{label} · {caption}")
            };
            return json!({
                "log_seq": row.log_seq,
                "kind": "voice_note",
                "voice_note": true,
                "duration_ms": duration_ms,
                "duration_text": g::media_metadata::format_voice_duration(duration_ms),
                "author": author,
                "snippet": snippet,
                "appended_at": row.appended_at,
            });
        }
        let snippet: String = if !row.body.trim().is_empty() {
            row.body.chars().take(100).collect()
        } else if let Some(first) = row.attachments.first() {
            first.name.chars().take(100).collect()
        } else {
            "Attachment".to_owned()
        };
        return json!({
            "log_seq": row.log_seq,
            "kind": "attachment",
            "author": author,
            "snippet": snippet,
            "appended_at": row.appended_at,
        });
    }
    let snippet: String = row.body.chars().take(100).collect();
    json!({
        "log_seq": row.log_seq,
        "kind": "text",
        "author": author,
        "snippet": snippet,
        "appended_at": row.appended_at,
    })
}

pub(crate) fn dispatch_group_voice_played(
    engine: &GroupEngine<'_>,
    body: &Value,
) -> Result<Value, SdkError> {
    let (group, post) = parse_group_voice_played_args(body)?;
    mark_group_voice_played_json(engine, engine.client, &group, post)
}

fn parse_group_voice_played_args(body: &Value) -> Result<([u8; 32], &str), SdkError> {
    let group_text = body
        .get("group_id")
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::Mls { code: "bad_request", detail: "group_id".into() })?;
    let post_text = body
        .get("post_id")
        .and_then(Value::as_str)
        .ok_or_else(|| SdkError::Mls { code: "bad_request", detail: "post_id".into() })?;
    Ok((parse_id(group_text)?, post_text))
}
