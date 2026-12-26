// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::wildcard_imports)]
use crate::database::Connection;
use crate::*;
use ramflux_protocol::message::{EventIdentity, identity::EventOrder, identity::order_key};
use rusqlite::{OptionalExtension, params};

/// Excludes identity-less non-chat `routed/unsupported/` ghost rows (`KIND_RECEIPT = 6`,
/// `KIND_TYPING = 7`, `KIND_CONTROL = 8`, `KIND_SELF_SYNC = 12`) that carry no `EventIdentity`
/// and no `runtime_message_content`, which `generated_message_identities` never returns to
/// `message.read` and which therefore cannot be acknowledged by read receipts.
pub(crate) const ADDRESSABLE_PROJECTION_M_SQL: &str = "NOT (
    length(m.encrypted_body) = 0
    AND EXISTS (
        SELECT 1 FROM runtime_actor_state u
         WHERE u.state_kind = 'routed/unsupported/' || m.message_id
           AND json_valid(CAST(u.state_json AS TEXT))
           AND json_extract(CAST(u.state_json AS TEXT), '$.kind') IN (6, 7, 8, 12)
    )
    AND NOT EXISTS (
        SELECT 1 FROM runtime_actor_state gi
         WHERE gi.state_kind = 'routed/generated-identity/' || m.message_id
    )
    AND NOT EXISTS (
        SELECT 1 FROM runtime_message_content c
         WHERE c.message_id = m.message_id
    )
)";

struct StoredProjectionRow {
    message_id: String,
    created_at: i64,
    encrypted_len: i64,
    order: Option<EventOrder>,
}

struct StoredMarker {
    created_at: i64,
    message_id: String,
    order: Option<EventOrder>,
}

fn decode_stored_event_order(bytes: &[u8]) -> Result<EventOrder, StorageError> {
    let identity: EventIdentity = serde_json::from_slice(bytes)?;
    order_key(&identity).map_err(|_| StorageError::AuthorizationRejected)
}

fn load_stored_marker(
    connection: &Connection,
    conversation_id: &str,
    marker_message_id: &str,
) -> Result<Option<StoredMarker>, StorageError> {
    let row: Option<(i64, Option<Vec<u8>>)> = connection
        .query_row(
            "SELECT m.created_at, gi.state_json
               FROM direct_message_projection m
               LEFT JOIN runtime_actor_state gi
                 ON gi.state_kind = 'routed/generated-identity/' || m.message_id
              WHERE m.conversation_id = ?1 AND m.message_id = ?2",
            params![conversation_id, marker_message_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((created_at, gi_bytes)) = row else {
        return Ok(None);
    };
    let order = gi_bytes.as_deref().map(decode_stored_event_order).transpose()?;
    Ok(Some(StoredMarker { created_at, message_id: marker_message_id.to_owned(), order }))
}

fn row_is_at_or_before_marker(row: &StoredProjectionRow, marker: &StoredMarker) -> bool {
    match (&row.order, &marker.order) {
        (Some(row_order), Some(marker_order)) => row_order <= marker_order,
        _ => {
            (row.created_at, row.message_id.as_str())
                <= (marker.created_at, marker.message_id.as_str())
        }
    }
}

pub(crate) fn unread_messages_after_marker(
    connection: &Connection,
    conversation_id: &str,
    read_through_message_id: Option<&str>,
    cleared_at: i64,
    missing_marker_counts_unread: bool,
) -> Result<(u64, Option<String>), StorageError> {
    let marker = match read_through_message_id.filter(|id| !id.is_empty()) {
        Some(id) => match load_stored_marker(connection, conversation_id, id)? {
            Some(marker) => Some(marker),
            None if !missing_marker_counts_unread => return Ok((0, None)),
            None => None,
        },
        None => None,
    };
    let mut statement = connection.prepare(&format!(
        "SELECT m.message_id, m.created_at, length(m.encrypted_body), gi.state_json
           FROM direct_message_projection m
           LEFT JOIN runtime_actor_state gi
             ON gi.state_kind = 'routed/generated-identity/' || m.message_id
          WHERE m.conversation_id = ?1
            AND m.deleted = 0
            AND m.is_own = 0
            AND m.created_at > ?2
            AND {ADDRESSABLE_PROJECTION_M_SQL}"
    ))?;
    let rows = statement.query_map(params![conversation_id, cleared_at], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, Option<Vec<u8>>>(3)?,
        ))
    })?;
    let mut count: u64 = 0;
    let mut first_generated: Option<(EventOrder, i64, String)> = None;
    let mut first_legacy: Option<(i64, String)> = None;
    for item in rows {
        let (message_id, created_at, encrypted_len, gi_bytes) = item?;
        let order = gi_bytes.as_deref().map(decode_stored_event_order).transpose()?;
        let row = StoredProjectionRow { message_id, created_at, encrypted_len, order };
        if marker.as_ref().is_some_and(|m| row_is_at_or_before_marker(&row, m)) {
            continue;
        }
        count = count.saturating_add(1);
        if let Some(order) = row.order {
            let replace =
                first_generated.as_ref().is_none_or(|(best_order, _, _)| &order < best_order);
            if replace {
                first_generated = Some((order, row.created_at, row.message_id));
            }
        } else {
            let replace = first_legacy.as_ref().is_none_or(|(best_at, best_id)| {
                (row.created_at, row.message_id.as_str()) < (*best_at, best_id.as_str())
            });
            if replace {
                first_legacy = Some((row.created_at, row.message_id));
            }
        }
    }
    let first_id = match (first_generated, first_legacy) {
        (Some((_, g_at, g_id)), Some((l_at, l_id))) => {
            if (g_at, g_id.as_str()) <= (l_at, l_id.as_str()) { Some(g_id) } else { Some(l_id) }
        }
        (Some((_, _, g_id)), None) => Some(g_id),
        (None, Some((_, l_id))) => Some(l_id),
        (None, None) => None,
    };
    Ok((count, first_id))
}

pub(crate) fn unread_messages_after_read(
    connection: &Connection,
    conversation_id: &str,
    reader_id: Option<&str>,
    cleared_at: i64,
) -> Result<(u64, Option<String>), StorageError> {
    let read_through = match reader_id {
        Some(reader) => connection
            .query_row(
                "SELECT NULLIF(read_through_message_id, '')
                   FROM conversation_read_state
                  WHERE conversation_id = ?1 AND reader_id = ?2",
                params![conversation_id, reader],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten(),
        None => None,
    };
    unread_messages_after_marker(
        connection,
        conversation_id,
        read_through.as_deref(),
        cleared_at,
        true,
    )
}

pub(crate) fn has_unread_after_read(
    connection: &Connection,
    conversation_id: &str,
    read_through_message_id: Option<&str>,
) -> Result<bool, StorageError> {
    let (count, _) = unread_messages_after_marker(
        connection,
        conversation_id,
        read_through_message_id,
        i64::MIN,
        false,
    )?;
    Ok(count > 0)
}

fn is_non_preview_state_frame(
    connection: &Connection,
    message_id: &str,
    encrypted_len: i64,
) -> Result<bool, StorageError> {
    if encrypted_len > 0 {
        return Ok(false);
    }
    let body: Option<Vec<u8>> = connection
        .query_row(
            "SELECT body FROM runtime_message_content WHERE message_id = ?1",
            params![message_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(body) = body else {
        return Ok(false);
    };
    Ok(ramflux_protocol::message::validation::scan_inner(&body)
        .is_ok_and(|scanned| matches!(scanned.kind, 6..=10 | 12)))
}

fn load_visible_rows_descending(
    connection: &Connection,
    conversation_id: &str,
    cleared_at: i64,
) -> Result<Vec<StoredProjectionRow>, StorageError> {
    let mut statement = connection.prepare(&format!(
        "SELECT m.message_id, m.created_at, length(m.encrypted_body), gi.state_json
           FROM direct_message_projection m
           LEFT JOIN runtime_actor_state gi
             ON gi.state_kind = 'routed/generated-identity/' || m.message_id
          WHERE m.conversation_id = ?1
            AND m.deleted = 0
            AND m.created_at > ?2
            AND {ADDRESSABLE_PROJECTION_M_SQL}"
    ))?;
    let rows = statement.query_map(params![conversation_id, cleared_at], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, Option<Vec<u8>>>(3)?,
        ))
    })?;
    let mut generated = Vec::new();
    let mut legacy = Vec::new();
    for item in rows {
        let (message_id, created_at, encrypted_len, gi_bytes) = item?;
        let order = gi_bytes.as_deref().map(decode_stored_event_order).transpose()?;
        let row = StoredProjectionRow { message_id, created_at, encrypted_len, order };
        if row.order.is_some() {
            generated.push(row);
        } else {
            legacy.push(row);
        }
    }
    generated.sort_by(|a, b| b.order.cmp(&a.order));
    legacy.sort_by(|a, b| {
        (b.created_at, b.message_id.as_str()).cmp(&(a.created_at, a.message_id.as_str()))
    });
    let mut merged = Vec::with_capacity(generated.len() + legacy.len());
    let mut gi = generated.into_iter().peekable();
    let mut li = legacy.into_iter().peekable();
    loop {
        match (gi.peek(), li.peek()) {
            (Some(g), Some(l)) => {
                if (g.created_at, g.message_id.as_str()) >= (l.created_at, l.message_id.as_str()) {
                    if let Some(next) = gi.next() {
                        merged.push(next);
                    }
                } else if let Some(next) = li.next() {
                    merged.push(next);
                }
            }
            (Some(_), None) => {
                merged.extend(gi);
                break;
            }
            (None, Some(_)) => {
                merged.extend(li);
                break;
            }
            (None, None) => break,
        }
    }
    Ok(merged)
}

/// Latest visible projection row in canonical `EventIdentity` HLC order, preferring chat/media
/// rows over empty-body `Surface` (`kind = 9`) and `Task` (`kind = 10`) state frames so state
/// updates never clobber conversation previews.
pub(crate) fn latest_visible_projection(
    connection: &Connection,
    conversation_id: &str,
    cleared_at: i64,
) -> Result<Option<(String, i64)>, StorageError> {
    let ordered = load_visible_rows_descending(connection, conversation_id, cleared_at)?;
    let fallback = ordered.first().map(|row| (row.message_id.clone(), row.created_at));
    for row in &ordered {
        if !is_non_preview_state_frame(connection, &row.message_id, row.encrypted_len)? {
            return Ok(Some((row.message_id.clone(), row.created_at)));
        }
    }
    Ok(fallback)
}

/// Latest visible projection row in canonical `EventIdentity` HLC order across all addressable
/// rows (including `Task` / `Surface` activity), used for conversation activity timestamps.
pub(crate) fn latest_any_projection(
    connection: &Connection,
    conversation_id: &str,
    cleared_at: i64,
) -> Result<Option<(String, i64)>, StorageError> {
    let ordered = load_visible_rows_descending(connection, conversation_id, cleared_at)?;
    Ok(ordered.into_iter().next().map(|row| (row.message_id, row.created_at)))
}

pub(crate) fn disappearing_tombstone_id(conversation_id: &str, message_id: &str) -> String {
    format!("event_tombstone:{conversation_id}:{message_id}")
}

#[cfg(test)]
mod tests {
    use crate::{AccountDb, AccountDbKey, AccountIndex, DirectMessageWrite, MessageMetadata};
    use ramflux_protocol::message::{self as g, EventIdentity, QualifiedDevice};

    fn canonical_task_inner() -> Vec<u8> {
        let layer = u8::try_from(g::registry::COMPILED_LAYER).unwrap_or(7);
        vec![0x08, layer, 0x10, 10, 0x22, 0x03, 0x9a, 0x01, 0x00]
    }

    fn canonical_text_message_inner(text: &str) -> Vec<u8> {
        let layer = u8::try_from(g::registry::COMPILED_LAYER).unwrap_or(7);
        let text_bytes = text.as_bytes();
        let text_len = u8::try_from(text_bytes.len()).unwrap_or(0);
        // Message body: tag 1 `text` (2 + text_len) + tag 17 `revision_nonce` (3 + 32 = 35).
        let body_len = text_len.saturating_add(2).saturating_add(35);
        let mut inner = vec![0x08, layer, 0x10, 1, 0x22, body_len, 0x0a, text_len];
        inner.extend_from_slice(text_bytes);
        inner.extend_from_slice(&[0x8a, 0x01, 0x20]);
        inner.extend_from_slice(&[0x55; 32]);
        inner
    }

    fn synthetic_event_identity(
        raw_id: [u8; 32],
        conversation_id: &str,
        account_anchor: &str,
        device_id: &str,
        device_sequence: u64,
        hlc_ms: u64,
    ) -> EventIdentity {
        EventIdentity {
            id: raw_id.to_vec(),
            conversation_id: conversation_id.to_owned(),
            author: Some(QualifiedDevice {
                account_anchor: account_anchor.to_owned(),
                device_id: device_id.to_owned(),
                device_epoch: 1,
            }),
            device_sequence,
            hlc: hlc_ms << 16,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn same_second_hlc_order_beats_base64_message_id_tiebreak_and_task_frames_never_clobber_preview()
    -> Result<(), Box<dyn std::error::Error>> {
        let root_dir = crate::tests::temp_root("same-second-hlc-order-vs-sha-tiebreak");
        let index = AccountIndex::open(&root_dir)?;
        let own_identity = ramflux_crypto::create_identity_root("human-oppo-r17b", [0x31; 32]);
        let peer_identity = ramflux_crypto::create_identity_root("qa-bot-r4-r17b", [0x42; 32]);
        let reader = ramflux_crypto::RootQualifiedDeviceRef::for_owned_account_device(
            &own_identity,
            "oppo-cph2701",
        )?;
        let bot = ramflux_crypto::RootQualifiedDeviceRef::for_owned_account_device(
            &peer_identity,
            "qa-bot-r4-host",
        )?;
        let own_anchor = reader.root_commitment().to_owned();
        let bot_anchor = bot.root_commitment().to_owned();

        index.create_account("acct", &own_anchor)?;
        let key = AccountDbKey::derive("acct", b"r17b-tiebreak-secret");
        let db = AccountDb::open(&index, "acct", &key)?;
        let conversation_id = "dm-qa-bot-r4";
        let same_second: i64 = 1_798_274_769;

        // Exact Round 17B reproduction:
        // 1. TaskState::Done (v5): base64url starts with 'o' ([0xa1, ...]), hlc_ms = 1798274768633, seq = 441.
        let mut raw_task = [0x11_u8; 32];
        raw_task[0] = 0xa1; // base64url leading char 'o'
        let task_msg_id = ramflux_protocol::encode_base64url(raw_task);
        assert!(task_msg_id.starts_with('o'), "expected 'o...' id, got {task_msg_id}");
        let task_identity = synthetic_event_identity(
            raw_task,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            441,
            1_798_274_768_633,
        );
        let task_inner = canonical_task_inner();
        assert_eq!(g::validation::scan_inner(&task_inner)?.kind, 10);

        // 2. Text/chat reply 570ms later in the SAME integer second: base64url starts with '2' ([0xda, ...]),
        // hlc_ms = 1798274769203, seq = 442. Notice 'o' > '2' in ASCII/UTF-8!
        let mut raw_chat = [0x22_u8; 32];
        raw_chat[0] = 0xd8; // 0xd8 >> 2 = 54 -> base64url alphabet[54] == '2'
        let chat_msg_id = ramflux_protocol::encode_base64url(raw_chat);
        assert!(chat_msg_id.starts_with('2'), "expected '2...' id, got {chat_msg_id}");
        assert!(
            task_msg_id > chat_msg_id,
            "precondition: older Task id ({task_msg_id}) must sort lexicographically after newer Message id ({chat_msg_id})"
        );
        let chat_identity = synthetic_event_identity(
            raw_chat,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            442,
            1_798_274_769_203,
        );
        let chat_inner = canonical_text_message_inner("Deployment complete");
        assert_eq!(g::validation::scan_inner(&chat_inner)?.kind, 1);

        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &task_msg_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: b"",
            metadata: &MessageMetadata::default(),
            created_at: same_second,
        })?;
        db.store_message_content(conversation_id, &task_msg_id, &task_inner)?;
        db.persist_message_actor_state(
            &task_msg_id,
            &format!("routed/generated-identity/{task_msg_id}"),
            &task_identity,
        )?;

        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &chat_msg_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: b"",
            metadata: &MessageMetadata::default(),
            created_at: same_second,
        })?;
        db.store_message_content(conversation_id, &chat_msg_id, &chat_inner)?;
        db.persist_message_actor_state(
            &chat_msg_id,
            &format!("routed/generated-identity/{chat_msg_id}"),
            &chat_identity,
        )?;

        // Before reading: oldest unread in HLC order is task_msg_id, total unread = 2,
        // and preview/last_message_id is chat_msg_id ('2...'), NOT task_msg_id ('o...')!
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 2);
        assert_eq!(
            db.conversation_read_position(conversation_id, Some(&reader))?.first_unread_message_id,
            Some(task_msg_id.clone())
        );
        assert_eq!(
            db.latest_visible_message(conversation_id)?,
            Some((chat_msg_id.clone(), same_second))
        );
        assert_eq!(
            db.conversation_projection(conversation_id, Some(&reader))?.last_message_id,
            Some(chat_msg_id.clone())
        );

        // Positive Control A: Reader marks read through `chat_msg_id` ('2pfx...', newest HLC).
        // Even though `task_msg_id` ('oZqE...') has `'o' > '2'` at the same `created_at`, EVERY
        // unread surface must report 0 unread!
        db.mark_read(conversation_id, &reader, &chat_msg_id)?;
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 0);
        assert_eq!(
            db.client_conversation_metadata(conversation_id, Some(&reader))?["unread_count"],
            0
        );
        assert!(!db.conversation_projection(conversation_id, Some(&reader))?.is_unread);
        assert_eq!(
            db.conversation_read_position(conversation_id, Some(&reader))?.first_unread_message_id,
            None
        );

        // Positive Control B: Even if a trailing KIND_TASK=10 or KIND_SURFACE=9 frame arrives
        // AFTER `chat_msg_id` (newer HLC = 1798274769500) and is marked read, `latest_visible_message`,
        // `conversation_projection.last_message_id`, and `conversation_summaries.last_message_id`
        // must STILL preserve `chat_msg_id` instead of clobbering the chat preview with an empty state frame!
        let mut raw_trailing_task = [0x33_u8; 32];
        raw_trailing_task[0] = 0xbc; // 'v...'
        let trailing_task_id = ramflux_protocol::encode_base64url(raw_trailing_task);
        let trailing_task_identity = synthetic_event_identity(
            raw_trailing_task,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            443,
            1_798_274_769_500,
        );
        let trailing_task_inner = canonical_task_inner();
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &trailing_task_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: b"",
            metadata: &MessageMetadata::default(),
            created_at: same_second + 1,
        })?;
        db.store_message_content(conversation_id, &trailing_task_id, &trailing_task_inner)?;
        db.persist_message_actor_state(
            &trailing_task_id,
            &format!("routed/generated-identity/{trailing_task_id}"),
            &trailing_task_identity,
        )?;
        db.mark_read(conversation_id, &reader, &trailing_task_id)?;
        assert_eq!(
            db.latest_visible_message(conversation_id)?,
            Some((chat_msg_id.clone(), same_second)),
            "trailing empty-body KIND_TASK=10 state frame must not clobber chat/voice preview"
        );
        assert_eq!(
            db.conversation_projection(conversation_id, Some(&reader))?.last_message_id,
            Some(chat_msg_id.clone())
        );
        assert_eq!(
            db.conversation_summaries()?
                .into_iter()
                .find(|s| s.conversation_id == conversation_id)
                .and_then(|s| s.last_message_id),
            Some(chat_msg_id.clone())
        );

        // Negative Sensitivity Control: A genuinely NEWER HLC peer chat message in the same second
        // `same_second + 1` whose base64url ID starts with '0' ('0' < '2' and '0' < 'v'!) MUST be
        // detected as unread == 1 across ALL read models AND become the new preview!
        let mut raw_newer_chat = [0x44_u8; 32];
        raw_newer_chat[0] = 0xd0; // 0xd0 >> 2 = 52 -> base64url alphabet[52] == '0'
        let newer_chat_id = ramflux_protocol::encode_base64url(raw_newer_chat);
        assert!(newer_chat_id.starts_with('0'), "expected '0...' id, got {newer_chat_id}");
        assert!(newer_chat_id < trailing_task_id);
        let newer_chat_identity = synthetic_event_identity(
            raw_newer_chat,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            444,
            1_798_274_769_900,
        );
        let newer_chat_inner = canonical_text_message_inner("Follow-up summary");
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &newer_chat_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: b"",
            metadata: &MessageMetadata::default(),
            created_at: same_second + 1,
        })?;
        db.store_message_content(conversation_id, &newer_chat_id, &newer_chat_inner)?;
        db.persist_message_actor_state(
            &newer_chat_id,
            &format!("routed/generated-identity/{newer_chat_id}"),
            &newer_chat_identity,
        )?;
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 1);
        assert_eq!(
            db.client_conversation_metadata(conversation_id, Some(&reader))?["unread_count"],
            1
        );
        assert!(db.conversation_projection(conversation_id, Some(&reader))?.is_unread);
        assert_eq!(
            db.conversation_read_position(conversation_id, Some(&reader))?.first_unread_message_id,
            Some(newer_chat_id.clone())
        );
        assert_eq!(
            db.latest_visible_message(conversation_id)?,
            Some((newer_chat_id, same_second + 1))
        );
        Ok(())
    }
}
