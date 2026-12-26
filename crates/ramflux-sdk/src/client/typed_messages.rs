// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Generated history contract shared by SDK readers and the TUI. Raw bytes stay private.
use crate::{RamfluxClient, SdkError};
use ramflux_protocol::message as g;
use std::collections::BTreeMap;

/// Bounded journal cursor refusal. A consumer discards cached state and takes a new snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("resync required: cursor {cursor}, retained {floor}..={head}")]
pub struct ResyncRequired {
    pub cursor: u64,
    pub floor: u64,
    pub head: u64,
}

/// Consumer cache with explicit tombstone invalidation and stale-cursor reset.
#[derive(Default)]
pub struct MessageCache {
    entries: BTreeMap<(String, Vec<u8>), g::MessageUpdate>,
    cursor: u64,
    account_id: Option<String>,
}

impl MessageCache {
    /// Apply one generated update. A tombstone atomically replaces every cached preview.
    pub fn apply(&mut self, mut update: g::MessageUpdate) {
        g::private_revision::redact_update(&mut update);
        // Typing belongs to the expiring live indicator model, never history previews.
        // Reject it even if a caller supplies a forged durable sequence.
        if matches!(
            update.state.as_ref(),
            Some(g::message_update::State::Content(g::Content {
                value: Some(g::content::Value::Typing(_))
            }))
        ) {
            return;
        }
        if self.account_id.as_ref().is_some_and(|account| *account != update.account_id) {
            return;
        }
        self.account_id.get_or_insert_with(|| update.account_id.clone());
        if let Some(identity) = update.identity.as_ref() {
            self.cursor = self.cursor.max(update.journal_sequence);
            let key = (identity.conversation_id.clone(), identity.id.clone());
            if let Some(previous) = self.entries.get(&key)
                && (matches!(previous.state, Some(g::message_update::State::Tombstone(_)))
                    || (previous.journal_sequence > update.journal_sequence
                        && !matches!(update.state, Some(g::message_update::State::Tombstone(_)))))
            {
                return;
            }
            self.entries.insert(key, update);
        }
    }

    /// Drop all private cached projections before requesting a fresh snapshot.
    pub fn resync(&mut self, refusal: ResyncRequired) {
        self.entries.clear();
        self.cursor = refusal.head;
    }

    #[must_use]
    pub fn get(&self, conversation: &str, id: &[u8]) -> Option<&g::MessageUpdate> {
        self.entries.get(&(conversation.to_owned(), id.to_vec()))
    }

    /// Resume sequence, including settled updates whose projection was already terminal.
    #[must_use]
    pub const fn cursor(&self) -> u64 {
        self.cursor
    }
}

/// Bounded generated history snapshot. Cursors contain only original immutable headers.
#[derive(Clone, Debug, serde::Serialize)]
pub struct GeneratedMessagePage {
    pub messages: Vec<g::MessageUpdate>,
    pub next_before: Option<g::EventIdentity>,
    pub snapshot_sequence: u64,
}

impl RamfluxClient {
    /// Typed history snapshot. Includes Unsupported views and narrow tombstones, never raw bytes.
    /// # Errors
    /// Refuses non-generated stored content or returns storage/codec errors.
    pub fn generated_message_page(
        &self,
        conversation: &str,
        before_order_key: Option<&g::EventIdentity>,
        limit: u32,
    ) -> Result<GeneratedMessagePage, SdkError> {
        use crate::bindings::{AdapterError, GeneratedErrorCode};
        if !(1..=100).contains(&limit) {
            return Err(AdapterError::new(
                GeneratedErrorCode::InvalidArgument,
                "page limit must be 1..=100",
            )
            .into());
        }
        let before = before_order_key
            .map(|identity| {
                g::identity::verify(identity).map_err(|_| {
                    SdkError::from(AdapterError::new(
                        GeneratedErrorCode::InvalidArgument,
                        "invalid page cursor",
                    ))
                })?;
                if identity.conversation_id != conversation {
                    return Err(AdapterError::new(
                        GeneratedErrorCode::InvalidArgument,
                        "cursor conversation mismatch",
                    )
                    .into());
                }
                g::identity::order_key(identity).map_err(|_| {
                    SdkError::from(AdapterError::new(
                        GeneratedErrorCode::InvalidArgument,
                        "invalid page cursor",
                    ))
                })
            })
            .transpose()?;
        let db = self.account_db()?;
        db.read_snapshot(|| {
            let mut rows = Vec::new();
            for (identity, sequence) in db.generated_message_identities(conversation)? {
                g::identity::verify(&identity)
                    .map_err(|_| SdkError::InboundRejected("invalid stored identity".into()))?;
                let order = g::identity::order_key(&identity)
                    .map_err(|_| SdkError::InboundRejected("invalid stored order".into()))?;
                if before.as_ref().is_none_or(|before| order < *before) {
                    rows.push((order, identity, sequence));
                }
            }
            rows.sort_unstable_by(|left, right| right.0.cmp(&left.0));
            let mut page = GeneratedMessagePage {
                messages: Vec::new(),
                next_before: None,
                snapshot_sequence: db.journal_bounds()?.head_seq,
            };
            let mut valid_rows = Vec::with_capacity(rows.len());
            for (_, identity, sequence) in rows {
                let id = ramflux_protocol::encode_base64url(&identity.id);
                if let Some(message) = db.direct_message_by_id(&id)? {
                    valid_rows.push((identity, sequence, message));
                }
            }
            let total = valid_rows.len();
            for (identity, sequence, message) in valid_rows.into_iter().take(limit as usize) {
                let previous = page.next_before.replace(identity);
                page.messages.push(self.generated_message_update(
                    &message,
                    conversation,
                    sequence,
                )?);
                if serde_json::to_vec(&page)?.len() > 768 * 1024 {
                    page.messages.pop();
                    page.next_before = previous;
                    if page.messages.is_empty() {
                        return Err(SdkError::PayloadTooLarge);
                    }
                    return Ok(page);
                }
            }
            if page.messages.len() == total {
                page.next_before = None;
            }
            Ok(page)
        })
    }

    pub(crate) fn generated_message_update(
        &self,
        message: &ramflux_storage::DirectMessageRecord,
        conversation: &str,
        sequence: u64,
    ) -> Result<g::MessageUpdate, SdkError> {
        let db = self.account_db()?;
        let saved_identity = db
            .load_actor_state::<g::EventIdentity>(&format!(
                "routed/generated-identity/{}",
                message.message_id
            ))?
            .ok_or_else(|| {
                SdkError::InboundRejected("generated original identity missing".into())
            })?;
        let mut identity = saved_identity.clone();
        let state = if message.deleted {
            let (original, tombstone) = self.generated_tombstone_projection(
                conversation,
                &message.message_id,
                Some(saved_identity),
            )?;
            identity = original;
            g::message_update::State::Tombstone(tombstone)
        } else if let Some(view) = db.load_actor_state::<g::UnsupportedView>(&format!(
            "routed/unsupported/{}",
            message.message_id
        ))? {
            g::message_update::State::Unsupported(view)
        } else {
            match db.message_content(&message.message_id)? {
                Some(bytes) => match Self::decode_generated_inner(&bytes) {
                    Ok((_, mut content)) => {
                        if let Some(g::content::Value::Edit(edit)) = content.value.as_ref() {
                            content.value =
                                edit.replacement.clone().map(g::content::Value::Message);
                        }
                        g::private_revision::redact_content(&mut content);
                        g::message_update::State::Content(content)
                    }
                    Err(_) => g::message_update::State::Unsupported(
                        Self::fallback_unsupported_view(&bytes),
                    ),
                },
                None => g::message_update::State::Unsupported(g::UnsupportedView {
                    reason: "body_undecodable".into(),
                    ..Default::default()
                }),
            }
        };
        Ok(g::MessageUpdate {
            account_id: db.local_account_id.clone(),
            journal_sequence: sequence,
            identity: Some(identity),
            state: Some(state),
        })
    }

    fn fallback_unsupported_view(bytes: &[u8]) -> g::UnsupportedView {
        use prost::Message as _;
        let raw_digest = ramflux_crypto::blake3_256("ramflux.message.raw-inner.v1", bytes).to_vec();
        let raw_length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        if let Ok(scanned) = g::validation::scan_inner(bytes) {
            return g::UnsupportedView {
                layer: scanned.layer,
                kind: scanned.kind,
                raw_digest,
                raw_length,
                raw_handle: Vec::new(),
                reason: g::unsupported::reason(&scanned).into(),
            };
        }
        let (layer, kind) =
            g::Inner::decode(bytes).map_or((0, 0), |inner| (inner.layer, inner.kind));
        g::UnsupportedView {
            layer,
            kind,
            raw_digest,
            raw_length,
            raw_handle: Vec::new(),
            reason: "body_undecodable".into(),
        }
    }

    fn generated_tombstone_projection(
        &self,
        conversation: &str,
        message_id: &str,
        saved_identity: Option<g::EventIdentity>,
    ) -> Result<(g::EventIdentity, g::Delete), SdkError> {
        let db = self.account_db()?;
        let fence = db.load_actor_state::<crate::client::generated_delete_fence::Fence>(
            &format!("message-delete-tombstone/{message_id}"),
        )?;
        let identity =
            fence.as_ref().and_then(|fence| fence.identity.clone()).or(saved_identity).ok_or_else(
                || SdkError::InboundRejected("generated tombstone identity missing".into()),
            )?;
        let author_anchor = identity
            .author
            .as_ref()
            .ok_or_else(|| SdkError::InboundRejected("generated tombstone author missing".into()))?
            .account_anchor
            .clone();
        let tombstone = if let Some(fence) = fence {
            g::Delete {
                targets: vec![g::MessageRef {
                    id: identity.id.clone(),
                    conversation_id: conversation.to_owned(),
                    author_anchor,
                }],
                scope: fence.scope,
                tombstone_id: fence.tombstone_id,
            }
        } else {
            let recorded =
                db.message_tombstone_for_message(conversation, message_id)?.ok_or_else(|| {
                    SdkError::InboundRejected("generated tombstone record missing".into())
                })?;
            let scope = match recorded.delete_scope.as_str() {
                "local" => g::DeleteScope::Local,
                "everyone" => g::DeleteScope::Everyone,
                _ => {
                    return Err(SdkError::InboundRejected(
                        "generated tombstone scope invalid".into(),
                    ));
                }
            };
            g::Delete {
                targets: vec![g::MessageRef {
                    id: identity.id.clone(),
                    conversation_id: conversation.to_owned(),
                    author_anchor,
                }],
                scope: scope as i32,
                tombstone_id: ramflux_protocol::decode_base64url(&recorded.tombstone_id)
                    .ok()
                    .filter(|id| id.len() == 32)
                    .ok_or_else(|| {
                        SdkError::InboundRejected("generated tombstone id invalid".into())
                    })?,
            }
        };
        g::identity::verify(&identity)
            .map_err(|_| SdkError::InboundRejected("invalid tombstone identity".into()))?;
        if identity.conversation_id != conversation
            || ramflux_protocol::encode_base64url(&identity.id) != message_id
        {
            return Err(SdkError::InboundRejected("tombstone identity differs from row".into()));
        }
        Ok((identity, tombstone))
    }

    /// Validate a subscription cursor before replay; future and pruned cursors require resync.
    /// # Errors
    /// Returns storage errors. The inner error carries the resync bounds.
    pub fn generated_cursor_status(
        &self,
        cursor: u64,
    ) -> Result<Result<(), ResyncRequired>, SdkError> {
        let bounds = self.account_db()?.journal_bounds()?;
        if cursor < bounds.pruned_through || cursor > bounds.head_seq {
            Ok(Err(ResyncRequired { cursor, floor: bounds.floor_seq, head: bounds.head_seq }))
        } else {
            Ok(Ok(()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_updates_invalidate_deleted_cache_and_resync_stale_cursor()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture =
            crate::client::native_test_support::account::blocking("typed-cache", "local")?;
        let client = &fixture.client;
        let refusal =
            client.generated_cursor_status(1)?.err().ok_or("future cursor needs resync")?;
        let identity = g::EventIdentity {
            id: b"message".to_vec(),
            conversation_id: "c".into(),
            ..Default::default()
        };
        let mut cache = MessageCache::default();
        cache.apply(g::MessageUpdate {
            account_id: "acct".into(),
            journal_sequence: 1,
            identity: Some(identity.clone()),
            state: Some(g::message_update::State::Content(g::Content {
                value: Some(g::content::Value::Message(g::Message {
                    text: "private preview".into(),
                    ..Default::default()
                })),
            })),
        });
        cache.apply(g::MessageUpdate {
            account_id: "acct".into(),
            journal_sequence: 2,
            identity: Some(identity),
            state: Some(g::message_update::State::Tombstone(g::Delete::default())),
        });
        cache.apply(g::MessageUpdate {
            account_id: "acct".into(),
            journal_sequence: 3,
            identity: Some(g::EventIdentity {
                id: b"message".to_vec(),
                conversation_id: "c".into(),
                ..Default::default()
            }),
            state: Some(g::message_update::State::Content(g::Content::default())),
        });
        assert_eq!(
            cache.cursor(),
            3,
            "settled stale previews must still advance the resume cursor"
        );
        cache.apply(g::MessageUpdate {
            account_id: "other-account".into(),
            journal_sequence: 99,
            identity: Some(g::EventIdentity {
                id: b"message".to_vec(),
                conversation_id: "c".into(),
                ..Default::default()
            }),
            state: Some(g::message_update::State::Tombstone(g::Delete::default())),
        });
        assert_eq!(cache.cursor(), 3, "another account must not advance this cursor");
        let tombstone = cache.get("c", b"message").ok_or("tombstone")?;
        assert!(matches!(tombstone.state, Some(g::message_update::State::Tombstone(_))));
        assert!(!serde_json::to_string(tombstone)?.contains("private preview"));
        cache.resync(refusal);
        assert!(cache.get("c", b"message").is_none());
        drop(fixture);
        Ok(())
    }

    fn seed_flanking_and_corrupt_dm_rows(
        client: &RamfluxClient,
        conv: &str,
        own_anchor: &str,
    ) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let db = client.account_db()?;
        let mut stored_ids = Vec::new();
        for (idx, text) in
            [(1_u64, "good-before"), (2_u64, "corrupt-middle"), (3_u64, "good-after")]
        {
            let author = g::QualifiedDevice {
                account_anchor: own_anchor.to_owned(),
                device_id: "d1".into(),
                device_epoch: 1,
            };
            let raw_id = g::identity::derive(&author, conv, idx)?;
            let msg_id = ramflux_protocol::encode_base64url(raw_id);
            let identity = g::EventIdentity {
                id: raw_id.to_vec(),
                conversation_id: conv.to_owned(),
                author: Some(author),
                device_sequence: idx,
                hlc: 1_798_166_300_000 + idx,
            };
            g::identity::verify(&identity)?;
            let inner_bytes = if idx == 2 {
                // Truncated varint / malformed protobuf bytes that fail `decode_generated_inner`.
                vec![0x08, 0x01, 0x10, 0x01, 0x22, 0xff, 0xff, 0x7f]
            } else {
                RamfluxClient::encode_generated_inner(
                    identity.clone(),
                    &g::Content {
                        value: Some(g::content::Value::Message(g::Message {
                            text: text.into(),
                            ..Default::default()
                        })),
                    },
                )?
            };
            if idx == 2 {
                assert!(
                    RamfluxClient::decode_generated_inner(&inner_bytes).is_err(),
                    "negative control: corrupted bytes must fail strict decode_generated_inner"
                );
            } else {
                assert!(
                    RamfluxClient::decode_generated_inner(&inner_bytes).is_ok(),
                    "precondition: flanking messages must be valid generated Inner payloads"
                );
            }
            let _seq = db.append_journal(
                &format!("test-typed-malformed:{idx}"),
                "message.received",
                &serde_json::json!({"conversation_id": conv, "message_id": msg_id}),
                1_798_166_300 + i64::try_from(idx)?,
                None,
            )?;
            db.send_direct_message(conv, &msg_id, "typed-malformed-a", &inner_bytes)?;
            db.store_message_content(conv, &msg_id, &inner_bytes)?;
            db.persist_actor_state(&format!("routed/generated-identity/{msg_id}"), &identity)?;
            stored_ids.push(msg_id);
        }
        Ok(stored_ids)
    }

    #[test]
    fn malformed_single_row_degrades_to_unsupported_without_aborting_message_read()
    -> Result<(), Box<dyn std::error::Error>> {
        let alice =
            crate::client::native_test_support::account::blocking("typed-malformed-a", "d1")?;
        let bob = crate::client::native_test_support::account::blocking("typed-malformed-b", "d2")?;
        let client = &alice.client;
        let own_anchor = client.own_account_anchor()?;
        let peer_anchor = bob.client.own_account_anchor()?;
        let conv = ramflux_protocol::message::dm_scope::derive(&own_anchor, &peer_anchor)?;
        let stored_ids = seed_flanking_and_corrupt_dm_rows(client, &conv, &own_anchor)?;

        let page = client.generated_message_page(&conv, None, 20)?;
        assert_eq!(
            page.messages.len(),
            3,
            "single corrupt row must not abort generated_message_page"
        );
        let view_page = client.generated_message_view_page(&conv, None, 20)?;
        assert_eq!(
            view_page.messages.len(),
            3,
            "single corrupt row must not abort message.read generated_message_view_page"
        );

        let after_view = view_page
            .messages
            .iter()
            .find(|m| m.id == stored_ids[2])
            .ok_or("missing good-after row")?;
        assert_eq!(after_view.state, "content");
        assert_eq!(after_view.text.as_deref(), Some("good-after"));

        let before_view = view_page
            .messages
            .iter()
            .find(|m| m.id == stored_ids[0])
            .ok_or("missing good-before row")?;
        assert_eq!(before_view.state, "content");
        assert_eq!(before_view.text.as_deref(), Some("good-before"));

        let raw_corrupt = page
            .messages
            .iter()
            .find(|u| {
                u.identity
                    .as_ref()
                    .is_some_and(|id| ramflux_protocol::encode_base64url(&id.id) == stored_ids[1])
            })
            .ok_or("missing raw degraded update")?;
        let Some(g::message_update::State::Unsupported(raw_unsupported)) = &raw_corrupt.state
        else {
            return Err("expected Unsupported state on raw update".into());
        };
        assert!(
            raw_unsupported.raw_handle.is_empty(),
            "fallback view must not expose an unbacked raw handle"
        );
        assert_eq!(raw_unsupported.raw_digest.len(), 32);

        let corrupt_view = view_page
            .messages
            .iter()
            .find(|m| m.id == stored_ids[1])
            .ok_or("missing degraded corrupt-middle row")?;
        assert_eq!(
            corrupt_view.state, "unsupported",
            "corrupt row must degrade to per-row unsupported view"
        );
        let unsupported =
            corrupt_view.unsupported.as_ref().ok_or("missing UnsupportedPlaceholder")?;
        assert_eq!(unsupported.reason, "body_undecodable");

        drop(alice);
        drop(bob);
        Ok(())
    }
}

#[cfg(test)]
mod transient_tests {
    use super::*;
    #[test]
    fn history_cache_never_keeps_typing_or_uses_its_cursor_or_account() {
        let mut cache = MessageCache::default();
        let identity =
            g::EventIdentity { id: vec![7; 32], conversation_id: "c".into(), ..Default::default() };
        for sequence in [0, 99] {
            cache.apply(g::MessageUpdate {
                account_id: "wrong-account".into(),
                journal_sequence: sequence,
                identity: Some(identity.clone()),
                state: Some(g::message_update::State::Content(g::Content {
                    value: Some(g::content::Value::Typing(g::Typing {
                        active: true,
                        expires_at: 5,
                    })),
                })),
            });
        }
        assert_eq!(cache.cursor(), 0);
        assert!(cache.get("c", &identity.id).is_none(), "Typing entered durable history cache");
        cache.apply(g::MessageUpdate {
            account_id: "real-account".into(),
            journal_sequence: 40,
            identity: Some(identity.clone()),
            state: Some(g::message_update::State::Tombstone(g::Delete::default())),
        });
        assert_eq!(cache.cursor(), 40);
        assert!(matches!(
            cache.get("c", &identity.id).and_then(|update| update.state.as_ref()),
            Some(g::message_update::State::Tombstone(_))
        ));
    }
}
