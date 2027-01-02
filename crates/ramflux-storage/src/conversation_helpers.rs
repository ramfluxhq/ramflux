// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::wildcard_imports)]
use crate::database::Connection;
use crate::*;
use ramflux_protocol::message::{EventIdentity, identity::EventOrder, identity::order_key};
use rusqlite::{OptionalExtension, params};

/// Excludes non-chat `routed/unsupported/` ghost rows (`KIND_RECEIPT = 6`,
/// `KIND_TYPING = 7`, `KIND_CONTROL = 8`, `KIND_SELF_SYNC = 12`) that carry no
/// `runtime_message_content`, regardless of whether `encrypted_body` or
/// `routed/generated-identity/` was populated prior to unsupported retention.
pub(crate) const ADDRESSABLE_PROJECTION_M_SQL: &str = "NOT (
    EXISTS (
        SELECT 1 FROM runtime_actor_state u
         WHERE u.state_kind = 'routed/unsupported/' || m.message_id
           AND json_valid(CAST(u.state_json AS TEXT))
           AND json_extract(CAST(u.state_json AS TEXT), '$.kind') IN (6, 7, 8, 12)
    )
    AND NOT EXISTS (
        SELECT 1 FROM runtime_message_content c
         WHERE c.message_id = m.message_id
    )
)";

pub(crate) struct StoredProjectionRow {
    pub(crate) message_id: String,
    pub(crate) created_at: i64,
    pub(crate) order: Option<EventOrder>,
}

pub(crate) struct StoredMarker {
    created_at: i64,
    message_id: String,
    order: Option<EventOrder>,
}

fn decode_stored_event_order(bytes: &[u8]) -> Result<EventOrder, StorageError> {
    let identity: EventIdentity = serde_json::from_slice(bytes)?;
    order_key(&identity).map_err(|_| StorageError::AuthorizationRejected)
}

pub(crate) fn load_stored_marker(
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

pub(crate) fn row_is_at_or_before_marker(row: &StoredProjectionRow, marker: &StoredMarker) -> bool {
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
        "SELECT m.message_id, m.created_at, gi.state_json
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
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, Option<Vec<u8>>>(2)?))
    })?;
    let mut count: u64 = 0;
    let mut first_generated: Option<(EventOrder, i64, String)> = None;
    let mut first_legacy: Option<(i64, String)> = None;
    for item in rows {
        let (message_id, created_at, gi_bytes) = item?;
        let order = gi_bytes.as_deref().map(decode_stored_event_order).transpose()?;
        let row = StoredProjectionRow { message_id, created_at, order };
        if marker.as_ref().is_some_and(|m| row_is_at_or_before_marker(&row, m)) {
            continue;
        }
        if is_non_chat_unread_excluded_frame(connection, &row.message_id, row.order.as_ref())? {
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

fn has_task_or_surface_actor_state(
    connection: &Connection,
    message_id: &str,
) -> Result<bool, StorageError> {
    Ok(connection.query_row(
        "SELECT EXISTS(
             SELECT 1
               FROM message_footprint
              WHERE message_id = ?1
                AND kind = 'actor'
                AND (locator GLOB 'task/*' OR locator GLOB 'surface/*')
         )",
        params![message_id],
        |row| row.get(0),
    )?)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PreviewEligibility {
    /// Real renderable chat/edit/voice/attachment message.
    Chat,
    /// Valid `CallSummary` or upgradeable future-layer chat `routed/unsupported/<id>` placeholder;
    /// used only when no `Chat` row exists in the conversation.
    FallbackOnly,
    /// Non-chat state/control/undecodable/empty frame that must never become a preview.
    Excluded,
}

enum BoundedContentRow {
    Missing,
    Oversized,
    Bytes(Vec<u8>),
}

fn load_bounded_message_content(
    connection: &Connection,
    message_id: &str,
) -> Result<BoundedContentRow, StorageError> {
    let max_len =
        i64::try_from(ramflux_protocol::message::validation::MAX_INNER_BYTES).unwrap_or(524_252);
    let row: Option<(Option<Vec<u8>>, bool)> = connection
        .query_row(
            "SELECT CASE WHEN length(body) <= ?2 THEN body ELSE NULL END,
                    length(body) > ?2
               FROM runtime_message_content
              WHERE message_id = ?1",
            params![message_id, max_len],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(match row {
        None => BoundedContentRow::Missing,
        Some((_, true) | (None, false)) => BoundedContentRow::Oversized,
        Some((Some(bytes), false)) => BoundedContentRow::Bytes(bytes),
    })
}

/// True when a projection row fails full canonical `Inner` renderability decoding or is a
/// non-chat state/control/service/placeholder row that `message.read` cannot expose as a
/// `mark_read`-eligible chat/call-summary item.
fn is_non_chat_unread_excluded_frame(
    connection: &Connection,
    message_id: &str,
    order: Option<&EventOrder>,
) -> Result<bool, StorageError> {
    if has_task_or_surface_actor_state(connection, message_id)? {
        return Ok(true);
    }
    let is_bit63_own_seq = order.is_some_and(|o| o.device_sequence & (1_u64 << 63) != 0);
    match load_bounded_message_content(connection, message_id)? {
        BoundedContentRow::Oversized => return Ok(true),
        BoundedContentRow::Bytes(body) => {
            if order.is_some() {
                return Ok(matches!(
                    ramflux_protocol::message::classify_renderable_inner(&body),
                    ramflux_protocol::message::RenderableInnerClass::Excluded
                ));
            }
            return match ramflux_protocol::message::classify_renderable_inner(&body) {
                ramflux_protocol::message::RenderableInnerClass::ChatMessage
                | ramflux_protocol::message::RenderableInnerClass::ValidCallSummary => Ok(false),
                ramflux_protocol::message::RenderableInnerClass::Excluded => {
                    if ramflux_protocol::message::validation::scan_inner(&body).is_ok() {
                        Ok(true)
                    } else {
                        Ok(is_bit63_own_seq)
                    }
                }
            };
        }
        BoundedContentRow::Missing => {}
    }
    if is_bit63_own_seq {
        return Ok(true);
    }
    let unsupported_key = format!("routed/unsupported/{message_id}");
    let unsupported_kind: Option<Option<i64>> = connection
        .query_row(
            "SELECT CASE
                        WHEN json_valid(CAST(state_json AS TEXT))
                        THEN CAST(json_extract(CAST(state_json AS TEXT), '$.kind') AS INTEGER)
                        ELSE NULL
                    END
               FROM runtime_actor_state
              WHERE state_kind = ?1",
            params![unsupported_key],
            |row| row.get::<_, Option<i64>>(0),
        )
        .optional()?;
    if let Some(kind_opt) = unsupported_kind {
        if order.is_none() {
            return Ok(true);
        }
        return Ok(match kind_opt {
            Some(kind) => matches!(kind, 2..=10 | 12),
            None => true,
        });
    }
    if order.is_some() {
        return Ok(true);
    }
    let has_original_header: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM runtime_actor_state WHERE state_kind = ?1)",
        params![format!("routed/original-header/{message_id}")],
        |row| row.get(0),
    )?;
    if has_original_header {
        return Ok(true);
    }
    let encrypted_body: Option<Vec<u8>> = connection
        .query_row(
            "SELECT encrypted_body FROM direct_message_projection WHERE message_id = ?1",
            params![message_id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(enc) = encrypted_body.filter(|b| !b.is_empty())
        && let Ok(scanned) = ramflux_protocol::message::validation::scan_inner(&enc)
    {
        return Ok(matches!(scanned.kind, 2 | 4..=10 | 12));
    }
    Ok(false)
}

fn preview_eligibility(
    connection: &Connection,
    message_id: &str,
    order: Option<&EventOrder>,
) -> Result<PreviewEligibility, StorageError> {
    if has_task_or_surface_actor_state(connection, message_id)? {
        return Ok(PreviewEligibility::Excluded);
    }
    let has_unsupported: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM runtime_actor_state WHERE state_kind = ?1)",
        params![format!("routed/unsupported/{message_id}")],
        |row| row.get(0),
    )?;
    if has_unsupported {
        return Ok(PreviewEligibility::Excluded);
    }
    let body = match load_bounded_message_content(connection, message_id)? {
        BoundedContentRow::Missing | BoundedContentRow::Oversized => {
            return Ok(PreviewEligibility::Excluded);
        }
        BoundedContentRow::Bytes(bytes) => bytes,
    };
    if order.is_some() {
        return Ok(match ramflux_protocol::message::classify_renderable_inner(&body) {
            ramflux_protocol::message::RenderableInnerClass::ChatMessage => {
                PreviewEligibility::Chat
            }
            ramflux_protocol::message::RenderableInnerClass::ValidCallSummary => {
                PreviewEligibility::FallbackOnly
            }
            ramflux_protocol::message::RenderableInnerClass::Excluded => {
                PreviewEligibility::Excluded
            }
        });
    }
    Ok(match ramflux_protocol::message::classify_renderable_inner(&body) {
        ramflux_protocol::message::RenderableInnerClass::ChatMessage => PreviewEligibility::Chat,
        ramflux_protocol::message::RenderableInnerClass::ValidCallSummary => {
            PreviewEligibility::FallbackOnly
        }
        ramflux_protocol::message::RenderableInnerClass::Excluded => {
            if ramflux_protocol::message::validation::scan_inner(&body).is_ok() {
                PreviewEligibility::Excluded
            } else {
                PreviewEligibility::Chat
            }
        }
    })
}

pub(crate) fn load_visible_rows_descending(
    connection: &Connection,
    conversation_id: &str,
    cleared_at: i64,
) -> Result<Vec<StoredProjectionRow>, StorageError> {
    let mut statement = connection.prepare(&format!(
        "SELECT m.message_id, m.created_at, gi.state_json
           FROM direct_message_projection m
           LEFT JOIN runtime_actor_state gi
             ON gi.state_kind = 'routed/generated-identity/' || m.message_id
          WHERE m.conversation_id = ?1
            AND m.deleted = 0
            AND m.created_at > ?2
            AND {ADDRESSABLE_PROJECTION_M_SQL}"
    ))?;
    let rows = statement.query_map(params![conversation_id, cleared_at], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, Option<Vec<u8>>>(2)?))
    })?;
    let mut generated = Vec::new();
    let mut legacy = Vec::new();
    for item in rows {
        let (message_id, created_at, gi_bytes) = item?;
        let order = gi_bytes.as_deref().map(decode_stored_event_order).transpose()?;
        let row = StoredProjectionRow { message_id, created_at, order };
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
    let empty_fallback = ordered.first().map(|row| (row.message_id.clone(), row.created_at));
    let mut call_fallback = None;
    for row in &ordered {
        match preview_eligibility(connection, &row.message_id, row.order.as_ref())? {
            PreviewEligibility::Chat => return Ok(Some((row.message_id.clone(), row.created_at))),
            PreviewEligibility::FallbackOnly if call_fallback.is_none() => {
                call_fallback = Some((row.message_id.clone(), row.created_at));
            }
            PreviewEligibility::FallbackOnly | PreviewEligibility::Excluded => {}
        }
    }
    Ok(call_fallback.or(empty_fallback))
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

    fn wrap_inner(
        identity: Option<EventIdentity>,
        content: &g::Content,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        Ok(g::renderable::encode_canonical_inner(identity, content)?)
    }

    fn canonical_service_inner(
        identity: &EventIdentity,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        wrap_inner(
            Some(identity.clone()),
            &g::Content {
                value: Some(g::content::Value::Service(g::Service {
                    action: 1,
                    ..Default::default()
                })),
            },
        )
    }

    fn canonical_call_summary_inner(
        identity: &EventIdentity,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        wrap_inner(
            Some(identity.clone()),
            &g::Content {
                value: Some(g::content::Value::Call(g::Call {
                    payload: Some(g::call::Payload::Summary(g::CallSummary {
                        call_id: vec![0x77; 16],
                        outcome: g::CallSummaryOutcome::Missed as i32,
                        created_at: 1_798_274_770,
                        ended_at: 1_798_274_773,
                        ..Default::default()
                    })),
                })),
            },
        )
    }

    fn canonical_call_control_inner(
        identity: &EventIdentity,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        wrap_inner(
            Some(identity.clone()),
            &g::Content {
                value: Some(g::content::Value::Call(g::Call {
                    payload: Some(g::call::Payload::Control(g::CallControl {
                        call_id: "call-ringing-1".into(),
                        seq: 1,
                        body: Some(g::CallAction {
                            value: Some(g::call_action::Value::Ringing(g::CallActionRinging {})),
                        }),
                        ..Default::default()
                    })),
                })),
            },
        )
    }

    fn canonical_edit_inner(
        identity: &EventIdentity,
        conversation_id: &str,
        target_raw_id: [u8; 32],
        text: &str,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        wrap_inner(
            Some(identity.clone()),
            &g::Content {
                value: Some(g::content::Value::Edit(g::Edit {
                    target: Some(g::MessageRef {
                        id: target_raw_id.to_vec(),
                        conversation_id: conversation_id.to_owned(),
                        author_anchor: identity
                            .author
                            .as_ref()
                            .map_or_else(|| "a".repeat(43), |author| author.account_anchor.clone()),
                    }),
                    revision: 1,
                    previous_content_digest: vec![0x33; 32],
                    replacement: Some(g::Message {
                        text: text.to_owned(),
                        erasure_nonce: vec![0x44; 32],
                        ..Default::default()
                    }),
                })),
            },
        )
    }

    fn canonical_text_message_inner(
        identity: &EventIdentity,
        text: &str,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        wrap_inner(
            Some(identity.clone()),
            &g::Content {
                value: Some(g::content::Value::Message(g::Message {
                    text: text.to_owned(),
                    erasure_nonce: vec![0x55; 32],
                    ..Default::default()
                })),
            },
        )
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
        let chat_inner = canonical_text_message_inner(&chat_identity, "Deployment complete")?;
        assert_eq!(g::validation::scan_inner(&chat_inner)?.kind, 1);

        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &task_msg_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &task_inner,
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
            encrypted_body: &chat_inner,
            metadata: &MessageMetadata::default(),
            created_at: same_second,
        })?;
        db.store_message_content(conversation_id, &chat_msg_id, &chat_inner)?;
        db.persist_message_actor_state(
            &chat_msg_id,
            &format!("routed/generated-identity/{chat_msg_id}"),
            &chat_identity,
        )?;

        // Before reading: only the user-visible chat message counts toward unread (1),
        // and preview/last_message_id is chat_msg_id ('2...'), NOT task_msg_id ('o...')!
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 1);
        assert_eq!(
            db.conversation_read_position(conversation_id, Some(&reader))?.first_unread_message_id,
            Some(chat_msg_id.clone())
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

        // Positive Control B: Even if a trailing wire-received KIND_TASK=10 frame (non-empty
        // `encrypted_body`) or a bit-63 / control `routed/unsupported/<id>` frame arrives AFTER
        // `chat_msg_id` WITHOUT `mark_read` advancing past `chat_msg_id`, unread MUST remain 0
        // and `latest_visible_message` / `last_message_id` must preserve `chat_msg_id`!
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
            encrypted_body: &trailing_task_inner,
            metadata: &MessageMetadata::default(),
            created_at: same_second + 1,
        })?;
        db.store_message_content(conversation_id, &trailing_task_id, &trailing_task_inner)?;
        db.persist_message_actor_state(
            &trailing_task_id,
            &format!("routed/generated-identity/{trailing_task_id}"),
            &trailing_task_identity,
        )?;

        let raw_bit63_unsup = [0x66_u8; 32];
        let bit63_unsup_id = ramflux_protocol::encode_base64url(raw_bit63_unsup);
        let bit63_unsup_identity = synthetic_event_identity(
            raw_bit63_unsup,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            0x8000_0000_0000_01d7,
            1_798_274_769_700,
        );
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &bit63_unsup_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: b"wire-sealed-control-bytes",
            metadata: &MessageMetadata::default(),
            created_at: same_second + 1,
        })?;
        db.persist_message_actor_state(
            &bit63_unsup_id,
            &format!("routed/generated-identity/{bit63_unsup_id}"),
            &bit63_unsup_identity,
        )?;
        db.persist_message_actor_state(
            &bit63_unsup_id,
            &format!("routed/unsupported/{bit63_unsup_id}"),
            &g::UnsupportedView {
                layer: 99,
                kind: 999,
                raw_digest: vec![0x77; 32],
                raw_length: 25,
                raw_handle: Vec::new(),
                reason: "higher_layer".into(),
            },
        )?;

        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 0);
        assert_eq!(
            db.client_conversation_metadata(conversation_id, Some(&reader))?["unread_count"],
            0
        );
        assert!(!db.conversation_projection(conversation_id, Some(&reader))?.is_unread);
        assert_eq!(
            db.latest_visible_message(conversation_id)?,
            Some((chat_msg_id.clone(), same_second)),
            "trailing wire-encrypted KIND_TASK=10 and bit-63 unsupported frames must not clobber chat/voice preview"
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

        // Negative Sensitivity Control 1: A future-layer peer unknown CHAT unsupported frame
        // (`kind = 900`, non-bit-63 `seq = 444`) MUST increment unread to 1, MUST NOT blank out
        // the existing real chat preview `chat_msg_id`, and MUST clear back to 0 on `mark_read`!
        let raw_future_chat = [0x77_u8; 32];
        let future_chat_id = ramflux_protocol::encode_base64url(raw_future_chat);
        let future_chat_identity = synthetic_event_identity(
            raw_future_chat,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            444,
            1_798_274_769_800,
        );
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &future_chat_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: b"wire-future-chat-ciphertext",
            metadata: &MessageMetadata::default(),
            created_at: same_second + 1,
        })?;
        db.persist_message_actor_state(
            &future_chat_id,
            &format!("routed/generated-identity/{future_chat_id}"),
            &future_chat_identity,
        )?;
        db.persist_message_actor_state(
            &future_chat_id,
            &format!("routed/unsupported/{future_chat_id}"),
            &g::UnsupportedView {
                layer: 99,
                kind: 900,
                raw_digest: vec![0x88; 32],
                raw_length: 27,
                raw_handle: Vec::new(),
                reason: "higher_layer".into(),
            },
        )?;
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 1);
        assert_eq!(
            db.conversation_read_position(conversation_id, Some(&reader))?.first_unread_message_id,
            Some(future_chat_id.clone())
        );
        assert_eq!(
            db.latest_visible_message(conversation_id)?,
            Some((chat_msg_id.clone(), same_second)),
            "future unknown unsupported placeholder must not blank out an earlier real chat preview"
        );
        db.mark_read(conversation_id, &reader, &future_chat_id)?;
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 0);

        // Negative Sensitivity Control 2: A genuinely NEWER HLC peer chat message in the same second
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
            445,
            1_798_274_769_900,
        );
        let newer_chat_inner =
            canonical_text_message_inner(&newer_chat_identity, "Follow-up summary")?;
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &newer_chat_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &newer_chat_inner,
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
            Some((newer_chat_id.clone(), same_second + 1))
        );
        db.mark_read(conversation_id, &reader, &newer_chat_id)?;
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 0);

        // Round 18C/18D Positive Control C: Trailing KIND_SERVICE=2 frame, trailing body-free
        // edited-header row, AND trailing generated-receive body-free row with opaque wire
        // ciphertext (`encrypted_body` where `scan_inner` is proven `Err`, no `runtime_message_content`,
        // no `routed/unsupported/`, no `routed/original-header/`) must ALL leave unread at 0 and
        // preserve `newer_chat_id` preview!
        let raw_service = [0x81_u8; 32];
        let service_id = ramflux_protocol::encode_base64url(raw_service);
        let service_identity = synthetic_event_identity(
            raw_service,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            446,
            1_798_274_770_100,
        );
        let service_inner = canonical_service_inner(&service_identity)?;
        assert_eq!(g::validation::scan_inner(&service_inner)?.kind, 2);
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &service_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &service_inner,
            metadata: &MessageMetadata::default(),
            created_at: same_second + 2,
        })?;
        db.store_message_content(conversation_id, &service_id, &service_inner)?;
        db.persist_message_actor_state(
            &service_id,
            &format!("routed/generated-identity/{service_id}"),
            &service_identity,
        )?;

        let raw_bodyless = [0x82_u8; 32];
        let bodyless_id = ramflux_protocol::encode_base64url(raw_bodyless);
        let bodyless_identity = synthetic_event_identity(
            raw_bodyless,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            447,
            1_798_274_770_200,
        );
        let opaque_ciphertext: &[u8] = b"\xf9\x83\x1a\x00\xff\x4c\x92\xe1\x77\xb4\x2d\xc8\x13\x5e";
        assert!(
            g::validation::scan_inner(opaque_ciphertext).is_err(),
            "precondition: wire ciphertext in direct_message_projection.encrypted_body must fail plaintext scan_inner"
        );
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &bodyless_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: opaque_ciphertext,
            metadata: &MessageMetadata::default(),
            created_at: same_second + 2,
        })?;
        db.persist_message_actor_state(
            &bodyless_id,
            &format!("routed/generated-identity/{bodyless_id}"),
            &bodyless_identity,
        )?;

        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 0);
        assert_eq!(
            db.client_conversation_metadata(conversation_id, Some(&reader))?["unread_count"],
            0
        );
        assert!(!db.conversation_projection(conversation_id, Some(&reader))?.is_unread);
        assert_eq!(
            db.latest_visible_message(conversation_id)?,
            Some((newer_chat_id.clone(), same_second + 1)),
            "trailing KIND_SERVICE=2 and wire-ciphertext body-free generated rows must not clobber chat preview"
        );

        // Round 18C Negative Sensitivity Control 3: Genuine KIND_CALL=11 summary frame from peer
        // MUST increment unread to 1 (proving Call=11 is distinguished from Service=2) and clear
        // on `mark_read`!
        let raw_call = [0x83_u8; 32];
        let call_id = ramflux_protocol::encode_base64url(raw_call);
        let call_identity = synthetic_event_identity(
            raw_call,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            448,
            1_798_274_770_300,
        );
        let call_inner = canonical_call_summary_inner(&call_identity)?;
        assert_eq!(g::validation::scan_inner(&call_inner)?.kind, 11);
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &call_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &call_inner,
            metadata: &MessageMetadata::default(),
            created_at: same_second + 3,
        })?;
        db.store_message_content(conversation_id, &call_id, &call_inner)?;
        db.persist_message_actor_state(
            &call_id,
            &format!("routed/generated-identity/{call_id}"),
            &call_identity,
        )?;
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 1);
        assert_eq!(
            db.latest_visible_message(conversation_id)?,
            Some((newer_chat_id.clone(), same_second + 1)),
            "KIND_CALL=11 summary must not overwrite an existing chat/voice preview with textless PreviewClass::System"
        );
        db.mark_read(conversation_id, &reader, &call_id)?;
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 0);

        // Call-only conversation fallback: when Call=11 is the sole visible row, latest_visible_message
        // still returns it via `ordered.first()` fallback.
        let sole_call_conv = "dm-call-only";
        let raw_sole_call = [0x85_u8; 32];
        let sole_call_id = ramflux_protocol::encode_base64url(raw_sole_call);
        let sole_call_identity = synthetic_event_identity(
            raw_sole_call,
            sole_call_conv,
            &bot_anchor,
            "qa-bot-r4-host",
            1,
            1_798_274_770_320,
        );
        let sole_call_inner = canonical_call_summary_inner(&sole_call_identity)?;
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id: sole_call_conv,
            message_id: &sole_call_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &sole_call_inner,
            metadata: &MessageMetadata::default(),
            created_at: same_second + 3,
        })?;
        db.store_message_content(sole_call_conv, &sole_call_id, &sole_call_inner)?;
        db.persist_message_actor_state(
            &sole_call_id,
            &format!("routed/generated-identity/{sole_call_id}"),
            &sole_call_identity,
        )?;
        assert_eq!(
            db.latest_visible_message(sole_call_conv)?,
            Some((sole_call_id.clone(), same_second + 3))
        );
        db.mark_read(sole_call_conv, &reader, &sole_call_id)?;

        // Negative Sensitivity Control 4:
        // (a) An unread peer message edited in place (`runtime_message_content` overwritten with
        // `KIND_EDIT = 3`) MUST remain unread == 1 and MUST serve as `latest_visible_message`!
        // (b) A peer `KIND_MESSAGE = 1` with bit-63 set on `device_sequence` MUST still increment
        // unread (cannot suppress unread badges via bit-63 spoofing)!
        let raw_edited_chat = [0x86_u8; 32];
        let edited_chat_id = ramflux_protocol::encode_base64url(raw_edited_chat);
        let edited_chat_identity = synthetic_event_identity(
            raw_edited_chat,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            449,
            1_798_274_770_350,
        );
        let edited_inner = canonical_edit_inner(
            &edited_chat_identity,
            conversation_id,
            raw_edited_chat,
            "Edited summary",
        )?;
        assert_eq!(g::validation::scan_inner(&edited_inner)?.kind, 3);
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &edited_chat_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &edited_inner,
            metadata: &MessageMetadata::default(),
            created_at: same_second + 3,
        })?;
        db.store_message_content(conversation_id, &edited_chat_id, &edited_inner)?;
        db.persist_message_actor_state(
            &edited_chat_id,
            &format!("routed/generated-identity/{edited_chat_id}"),
            &edited_chat_identity,
        )?;
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 1);
        assert_eq!(
            db.latest_visible_message(conversation_id)?,
            Some((edited_chat_id.clone(), same_second + 3)),
            "in-place edited chat message (KIND_EDIT=3 in runtime_message_content) must remain preview-eligible"
        );
        db.mark_read(conversation_id, &reader, &edited_chat_id)?;
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 0);

        let raw_bit63_chat = [0x87_u8; 32];
        let bit63_chat_id = ramflux_protocol::encode_base64url(raw_bit63_chat);
        let bit63_chat_identity = synthetic_event_identity(
            raw_bit63_chat,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            0x8000_0000_0000_01c2,
            1_798_274_770_380,
        );
        let bit63_chat_inner =
            canonical_text_message_inner(&bit63_chat_identity, "Bit-63 peer chat")?;
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &bit63_chat_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &bit63_chat_inner,
            metadata: &MessageMetadata::default(),
            created_at: same_second + 3,
        })?;
        db.store_message_content(conversation_id, &bit63_chat_id, &bit63_chat_inner)?;
        db.persist_message_actor_state(
            &bit63_chat_id,
            &format!("routed/generated-identity/{bit63_chat_id}"),
            &bit63_chat_identity,
        )?;
        assert_eq!(
            db.client_conversation_totals(Some(&reader))?.unread,
            1,
            "peer KIND_MESSAGE=1 with bit-63 device_sequence must not suppress unread count"
        );
        db.mark_read(conversation_id, &reader, &bit63_chat_id)?;
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 0);

        // Round 18E Positive Controls:
        // (1) Derived/undecodable generated row where outer `scan_inner` passes (`kind == 1`),
        //     but full `decode_generated_inner` fails (missing 32-byte `identity`);
        // (2) Empty-text & empty-media `Message` (`kind == 1`);
        // (3) Raw `CallControl` signaling frame (`kind == 11`, NOT a `CallSummary`);
        // (4) Identity-less `task/control.rs` `replace_surface_message_content` fallback row
        //     (`order == None`, `task/message/...` actor state, plain UTF-8 `[Task ...]`).
        // ALL 4 must be excluded from both unread count (staying 0) and `latest_visible_message`
        // (preserving `bit63_chat_id` preview)!
        let raw_no_id_inner = [0x88_u8; 32];
        let no_id_msg_id = ramflux_protocol::encode_base64url(raw_no_id_inner);
        let no_id_identity = synthetic_event_identity(
            raw_no_id_inner,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            450,
            1_798_274_770_385,
        );
        let outer_ok_inner_fail = wrap_inner(
            None,
            &g::Content {
                value: Some(g::content::Value::Message(g::Message {
                    text: "Missing inner identity".into(),
                    erasure_nonce: vec![0x55; 32],
                    ..Default::default()
                })),
            },
        )?;
        assert_eq!(g::validation::scan_inner(&outer_ok_inner_fail)?.kind, 1);
        assert_eq!(
            g::classify_renderable_inner(&outer_ok_inner_fail),
            g::RenderableInnerClass::Excluded
        );
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &no_id_msg_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &outer_ok_inner_fail,
            metadata: &MessageMetadata::default(),
            created_at: same_second + 3,
        })?;
        db.store_message_content(conversation_id, &no_id_msg_id, &outer_ok_inner_fail)?;
        db.persist_message_actor_state(
            &no_id_msg_id,
            &format!("routed/generated-identity/{no_id_msg_id}"),
            &no_id_identity,
        )?;

        let raw_empty_msg = [0x89_u8; 32];
        let empty_msg_id = ramflux_protocol::encode_base64url(raw_empty_msg);
        let empty_msg_identity = synthetic_event_identity(
            raw_empty_msg,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            451,
            1_798_274_770_390,
        );
        let empty_msg_inner = canonical_text_message_inner(&empty_msg_identity, "   ")?;
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &empty_msg_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &empty_msg_inner,
            metadata: &MessageMetadata::default(),
            created_at: same_second + 3,
        })?;
        db.store_message_content(conversation_id, &empty_msg_id, &empty_msg_inner)?;
        db.persist_message_actor_state(
            &empty_msg_id,
            &format!("routed/generated-identity/{empty_msg_id}"),
            &empty_msg_identity,
        )?;

        let raw_call_ctrl = [0x8a_u8; 32];
        let call_ctrl_id = ramflux_protocol::encode_base64url(raw_call_ctrl);
        let call_ctrl_identity = synthetic_event_identity(
            raw_call_ctrl,
            conversation_id,
            &bot_anchor,
            "qa-bot-r4-host",
            452,
            1_798_274_770_395,
        );
        let call_ctrl_inner = canonical_call_control_inner(&call_ctrl_identity)?;
        assert_eq!(g::validation::scan_inner(&call_ctrl_inner)?.kind, 11);
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &call_ctrl_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &call_ctrl_inner,
            metadata: &MessageMetadata::default(),
            created_at: same_second + 3,
        })?;
        db.store_message_content(conversation_id, &call_ctrl_id, &call_ctrl_inner)?;
        db.persist_message_actor_state(
            &call_ctrl_id,
            &format!("routed/generated-identity/{call_ctrl_id}"),
            &call_ctrl_identity,
        )?;

        let task_fallback_id = "task:round18e-derived-timeline";
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: task_fallback_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: &[],
            metadata: &MessageMetadata::default(),
            created_at: same_second + 4,
        })?;
        db.replace_surface_message_content(conversation_id, task_fallback_id, b"[Task completed]")?;
        db.persist_message_actor_state(
            task_fallback_id,
            &format!("task/message/{conversation_id}/{task_fallback_id}"),
            &serde_json::json!({"content_type": "task", "accepted": true}),
        )?;

        assert_eq!(
            db.client_conversation_totals(Some(&reader))?.unread,
            0,
            "undecodable Inner, empty Message, CallControl, and identity-less task fallback rows must all keep unread at 0"
        );
        assert_eq!(
            db.latest_visible_message(conversation_id)?,
            Some((bit63_chat_id.clone(), same_second + 3)),
            "unrenderable/derived trailing rows must never clobber the latest real chat preview"
        );

        // Round 18C Positive Control D (Warm-DB Self-Healing): Historical sibling OwnSentAttestation
        // row imported with `is_own = 0` heals to `is_own = 1` (`0` unread) upon reopening `AccountDb`,
        // while peer rows stay `is_own = 0`.
        let raw_own_att = [0x84_u8; 32];
        let own_att_id = ramflux_protocol::encode_base64url(raw_own_att);
        let own_att_identity = synthetic_event_identity(
            raw_own_att,
            conversation_id,
            &own_anchor,
            "qa-desktop-5",
            449,
            1_798_274_770_400,
        );
        db.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &own_att_id,
            sender_id: "qa-desktop-5",
            encrypted_body: &[],
            metadata: &MessageMetadata::default(),
            created_at: same_second + 4,
        })?;
        db.persist_message_actor_state(
            &own_att_id,
            &format!("routed/generated-identity/{own_att_id}"),
            &own_att_identity,
        )?;
        db.write_transaction(|| {
            db.put_unsupported_raw_copy(crate::RawInnerCopyWrite {
                owner_id: &own_att_id,
                verified_source_anchor: &own_anchor,
                copy_id: &format!("routed/own-sent-attestation/{own_att_id}/{own_att_id}/inner"),
                kind: crate::RawInnerCopyKind::OuterInner,
                bytes: &[0x08, 99, 0x10, 99, 0x22, 0x00],
                bounded_metadata: &[],
            })
        })?;
        db.persist_message_actor_state(
            &own_att_id,
            &format!("routed/unsupported/{own_att_id}"),
            &g::UnsupportedView {
                layer: 99,
                kind: 99,
                raw_digest: vec![0x99; 32],
                raw_length: 6,
                raw_handle: Vec::new(),
                reason: "higher_layer".into(),
            },
        )?;
        // Before reopen, stale `is_own = 0` would count as 1 unread:
        assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 1);
        drop(db);

        let reopened = AccountDb::open(&index, "acct", &key)?;
        assert_eq!(
            reopened.client_conversation_totals(Some(&reader))?.unread,
            0,
            "warm AccountDb::open must heal historical sibling OwnSentAttestation is_own=0 rows to is_own=1"
        );
        assert!(
            reopened
                .direct_messages(conversation_id)?
                .iter()
                .find(|r| r.message_id == own_att_id)
                .is_some_and(|r| r.is_own),
            "sibling OwnSentAttestation row must be healed to is_own = true"
        );
        assert!(
            reopened
                .direct_messages(conversation_id)?
                .iter()
                .find(|r| r.message_id == chat_msg_id)
                .is_some_and(|r| !r.is_own),
            "peer rows must remain is_own = false after warm-DB self-healing"
        );
        Ok(())
    }
}
