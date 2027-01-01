// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use crate::prelude::*;

/// Read-only, account-wide summary of a conversation for list views.
///
/// Fields mirror exactly what the storage schema persists: the conversation
/// id, derived message activity, and the archived/pinned list flags. The
/// schema has no peer/display-name column and no reader-scoped unread count
/// without a reader id, so neither is exposed here.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct ConversationSummary {
    pub conversation_id: String,
    pub message_count: u64,
    pub last_message_id: Option<String>,
    pub last_activity_at: Option<i64>,
    pub is_archived: bool,
    pub pin_order: Option<i64>,
}

impl From<ConversationSummaryRecord> for ConversationSummary {
    fn from(record: ConversationSummaryRecord) -> Self {
        Self {
            conversation_id: record.conversation_id,
            message_count: record.message_count,
            last_message_id: record.last_message_id,
            last_activity_at: record.last_activity_at,
            is_archived: record.is_archived,
            pin_order: record.pin_order,
        }
    }
}

impl RamfluxClient {
    /// Lists every conversation for the unlocked account, newest activity first.
    ///
    /// # Errors
    /// Returns an error when no account DB is unlocked or the query fails.
    pub fn conversation_list(&self) -> Result<Vec<ConversationSummary>, SdkError> {
        Ok(self
            .account_db()?
            .conversation_summaries()?
            .into_iter()
            .map(ConversationSummary::from)
            .collect())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn set_disappearing_policy(
        &self,
        conversation_id: &str,
        timer_seconds: i64,
        countdown_mode: &str,
        scope: &str,
        updated_at: i64,
    ) -> Result<DisappearingPolicyRecord, SdkError> {
        Ok(self.account_db()?.set_disappearing_policy(
            conversation_id,
            timer_seconds,
            countdown_mode,
            scope,
            updated_at,
        )?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn expire_disappearing_messages(
        &self,
        conversation_id: &str,
        now: i64,
    ) -> Result<Vec<MessageTombstoneRecord>, SdkError> {
        let db = self.account_db()?;
        let expired = db.expire_disappearing_messages(conversation_id, now)?;
        let now_u64 = u64::try_from(now.max(0)).unwrap_or(0);
        for tomb in &expired {
            let _ = crate::attachment_send::fence_deleted(db, &tomb.message_id, now_u64);
            let _ =
                crate::client::voice_played::clear_dm_played(db, conversation_id, &tomb.message_id);
        }
        Ok(expired)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn typing_started(
        &self,
        conversation_id: &str,
        actor_identity: &str,
        started_at: i64,
        ttl_seconds: i64,
        privacy_scope: &str,
    ) -> Result<(), SdkError> {
        self.account_db()?.typing_started(
            conversation_id,
            actor_identity,
            started_at,
            ttl_seconds,
            privacy_scope,
        );
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn typing_stopped(
        &self,
        conversation_id: &str,
        actor_identity: &str,
    ) -> Result<(), SdkError> {
        self.account_db()?.typing_stopped(conversation_id, actor_identity);
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn active_typing(
        &self,
        conversation_id: &str,
        now: i64,
    ) -> Result<Vec<TypingStateRecord>, SdkError> {
        Ok(self.account_db()?.active_typing(conversation_id, now))
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn update_contact_presence(
        &self,
        update: ContactPresenceUpdate<'_>,
    ) -> Result<(), SdkError> {
        self.account_db()?.update_contact_presence(update);
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn contact_presence(
        &self,
        identity_commitment: &str,
        now: i64,
    ) -> Result<Option<ContactPresenceRecord>, SdkError> {
        Ok(self.account_db()?.contact_presence(identity_commitment, now))
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn apply_identity_lifecycle_event(
        &self,
        identity_commitment: &str,
        event_id: &str,
        event_type: &str,
        lifecycle_epoch: u64,
        timing: IdentityLifecycleTiming<'_>,
    ) -> Result<IdentityLifecycleRecord, SdkError> {
        Ok(self.account_db()?.apply_identity_lifecycle_event(
            identity_commitment,
            event_id,
            event_type,
            lifecycle_epoch,
            timing,
        )?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn identity_lifecycle(
        &self,
        identity_commitment: &str,
    ) -> Result<Option<IdentityLifecycleRecord>, SdkError> {
        Ok(self.account_db()?.identity_lifecycle(identity_commitment)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn message_mentions(
        &self,
        conversation_id: &str,
        message_id: &str,
        identity_commitment: &str,
    ) -> Result<bool, SdkError> {
        Ok(self.account_db()?.message_mentions(conversation_id, message_id, identity_commitment)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn direct_messages(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<DirectMessageRecord>, SdkError> {
        Ok(self.account_db()?.direct_messages(conversation_id)?)
    }

    /// # Errors
    /// Returns an error when storage lookup fails.
    pub fn direct_message_by_id(
        &self,
        message_id: &str,
    ) -> Result<Option<DirectMessageRecord>, SdkError> {
        Ok(self.account_db()?.direct_message_by_id(message_id)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn set_conversation_archived(
        &self,
        conversation_id: &str,
        archived: bool,
    ) -> Result<(), SdkError> {
        Ok(self.account_db()?.set_conversation_archived(conversation_id, archived)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn pin_conversation(&self, conversation_id: &str, pin_order: i64) -> Result<(), SdkError> {
        Ok(self.account_db()?.pin_conversation(conversation_id, pin_order)?)
    }

    /// # Errors
    /// Returns an error when no account DB is unlocked or the conversation cannot be unpinned.
    pub fn unpin_conversation(&self, conversation_id: &str) -> Result<(), SdkError> {
        Ok(self.account_db()?.unpin_conversation(conversation_id)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn mute_conversation(
        &self,
        conversation_id: &str,
        mute_until: i64,
    ) -> Result<(), SdkError> {
        Ok(self.account_db()?.mute_conversation(conversation_id, mute_until)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn unmute_conversation(&self, conversation_id: &str) -> Result<(), SdkError> {
        Ok(self.account_db()?.unmute_conversation(conversation_id)?)
    }

    /// # Errors
    /// Returns an error when no account DB is unlocked or the conversation cannot be hidden.
    pub fn hide_conversation_at(
        &self,
        conversation_id: &str,
        hidden_at: i64,
    ) -> Result<(), SdkError> {
        Ok(self.account_db()?.hide_conversation_at(conversation_id, hidden_at)?)
    }

    /// Clears `hidden_at` on `conversation_id` without altering `archived` or underlying history.
    ///
    /// # Errors
    /// Returns an error when storage fails.
    pub fn unhide_conversation(&self, conversation_id: &str) -> Result<bool, SdkError> {
        Ok(self.account_db()?.unhide_conversation(conversation_id)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn clear_conversation_at(
        &self,
        conversation_id: &str,
        cleared_at: i64,
        scope: &str,
    ) -> Result<(), SdkError> {
        Ok(self.account_db()?.clear_conversation_at(conversation_id, cleared_at, scope)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn conversation_list_state(
        &self,
        conversation_id: &str,
    ) -> Result<ConversationListState, SdkError> {
        Ok(self.account_db()?.conversation_list_state(conversation_id)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn delete_direct_message(
        &self,
        conversation_id: &str,
        message_id: &str,
        delete_scope: &str,
        tombstone_id: &str,
    ) -> Result<MessageTombstoneRecord, SdkError> {
        let valid_tombstone = ramflux_protocol::decode_base64url(tombstone_id).is_ok_and(|bytes| {
            bytes.len() == 32 && ramflux_protocol::encode_base64url(bytes) == tombstone_id
        });
        if delete_scope != "local" || !valid_tombstone {
            return Err(SdkError::GeneratedRefused {
            code: crate::GeneratedRefusalCode::Content,
            reason: "local erasure requires local scope and a canonical 32-byte tombstone; use generated Delete for peer effects".into(),
        });
        }
        let db = self.account_db()?;
        db.write_transaction(|| {
            if let Some(old) = db.message_tombstone_for_message(conversation_id, message_id)? {
                return if old.tombstone_id == tombstone_id {
                    Ok(old)
                } else {
                    Err(SdkError::ReplayMismatch)
                };
            }
            let tombstone =
                db.delete_direct_message(conversation_id, message_id, "local", tombstone_id)?;
            crate::client::voice_played::clear_dm_played(db, conversation_id, message_id)?;
            if db.actor_state_exists(&format!("routed/generated-identity/{message_id}"))? {
                let row = db.direct_message_by_id(message_id)?.ok_or_else(|| {
                    SdkError::InboundRejected("local erase target missing".into())
                })?;
                let update = self.generated_message_update(&row, conversation_id, 0)?;
                db.append_message_update(
                    &format!("generated/local-delete/{tombstone_id}/{message_id}"),
                    "message.updated",
                    &update,
                    crate::time::now_unix_timestamp(),
                )?;
            }
            Ok(tombstone)
        })
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn mark_read(
        &self,
        conversation_id: &str,
        reader: &ramflux_crypto::RootQualifiedDeviceRef,
        message_id: &str,
    ) -> Result<(), SdkError> {
        Ok(self.account_db()?.mark_read(conversation_id, reader, message_id)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn mark_delivered(
        &self,
        conversation_id: &str,
        receiver: &ramflux_crypto::RootQualifiedDeviceRef,
        message_id: &str,
        delivered_at: i64,
        ttl_seconds: i64,
    ) -> Result<DeliveryReceiptRecord, SdkError> {
        Ok(self.account_db()?.mark_delivered(
            conversation_id,
            receiver,
            message_id,
            delivered_at,
            ttl_seconds,
        )?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn set_unread_marker(
        &self,
        conversation_id: &str,
        owner: &ramflux_crypto::RootQualifiedDeviceRef,
        message_id: &str,
        marker_epoch: u64,
    ) -> Result<(), SdkError> {
        Ok(self.account_db()?.set_unread_marker(
            conversation_id,
            owner,
            message_id,
            marker_epoch,
        )?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn clear_unread_marker(
        &self,
        conversation_id: &str,
        owner: &ramflux_crypto::RootQualifiedDeviceRef,
        marker_epoch: u64,
    ) -> Result<(), SdkError> {
        Ok(self.account_db()?.clear_unread_marker(conversation_id, owner, marker_epoch)?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn conversation_projection(
        &self,
        conversation_id: &str,
        reader: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<ConversationProjection, SdkError> {
        Ok(self.account_db()?.conversation_projection(conversation_id, Some(reader))?)
    }

    /// Account-wide list with `peer` on direct conversations.
    ///
    /// `peer.anchor` is the other stored root. `peer.ai_flag` comes from current
    /// signed custody. A group row has no `peer`.
    ///
    /// # Errors
    /// Returns storage or custody errors. A missing root is a null peer, not an error.
    pub fn conversation_list_rows(&self) -> Result<Vec<serde_json::Value>, SdkError> {
        let db = self.account_db()?;
        let mut rows = Vec::new();
        for summary in self.conversation_list()? {
            let list_state = db.peek_conversation_list_state(&summary.conversation_id)?;
            let mut row = serde_json::to_value(&summary)?;
            row["id"] = serde_json::json!(summary.conversation_id);
            row["is_notepad"] = serde_json::json!(
                ramflux_protocol::message::dm_scope::is_notepad_id(&summary.conversation_id)
            );
            row["pinned"] = serde_json::json!(list_state.pin_order.is_some());
            row["pin_order"] = serde_json::json!(list_state.pin_order);
            row["archived"] = serde_json::json!(summary.is_archived);
            row["hidden"] = serde_json::json!(list_state.hidden_at.is_some());
            row["hidden_at"] = serde_json::json!(list_state.hidden_at);
            row["cleared_at"] = serde_json::json!(list_state.cleared_at);
            if let Some(peer) = self.direct_list_peer(&summary.conversation_id)? {
                let voice_capable = peer
                    .get("anchor")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|anchor| self.principal_voice_call_capable(anchor, Some(anchor)));
                row["voice_call_capable"] = serde_json::json!(voice_capable);
                row["peer"] = peer;
            } else {
                row["voice_call_capable"] = serde_json::json!(false);
            }
            rows.push(row);
        }
        Ok(rows)
    }

    /// Derive the reserved direct conversation id. No directory lookup and no network.
    ///
    /// # Errors
    /// Refuses a body other than `{peer_anchor}` and a root `dm_scope` rejects.
    pub fn conversation_dm_id(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, SdkError> {
        let fields = body
            .as_object()
            .ok_or_else(|| crate::bindings::invalid("conversation.dm.id requires peer_anchor"))?;
        if fields.len() != 1 {
            return Err(crate::bindings::invalid("conversation.dm.id requires peer_anchor"));
        }
        let Some(peer_anchor) = fields.get("peer_anchor").and_then(serde_json::Value::as_str)
        else {
            return Err(crate::bindings::invalid("conversation.dm.id requires peer_anchor"));
        };
        let own = self.own_account_anchor()?;
        let conversation_id = ramflux_protocol::message::dm_scope::derive(&own, peer_anchor)
            .map_err(dm_scope_error)?;
        Ok(serde_json::json!({ "conversation_id": conversation_id }))
    }

    /// Derive the canonical personal Notepad conversation id for the unlocked account.
    ///
    /// # Errors
    /// Returns identity errors when no account anchor is loaded or valid.
    pub fn own_notepad_conversation_id(&self) -> Result<String, SdkError> {
        let own = self.own_account_anchor()?;
        ramflux_protocol::message::dm_scope::derive_notepad(&own).map_err(dm_scope_error)
    }

    /// Ensures the canonical personal Notepad `"conversation"` directory record exists on disk.
    ///
    /// # Errors
    /// Returns identity or storage errors.
    pub fn ensure_notepad_conversation_record(&self) -> Result<String, SdkError> {
        let own = self.own_account_anchor()?;
        let notepad_id =
            ramflux_protocol::message::dm_scope::derive_notepad(&own).map_err(dm_scope_error)?;
        let db = self.account_db()?;
        if db.client_record("conversation", &notepad_id)?.is_none() {
            let principal = self.direct_local_principal()?;
            db.persist_client_record(
                "conversation",
                &notepad_id,
                &serde_json::json!({
                    "id": notepad_id,
                    "kind": "notepad",
                    "title": serde_json::Value::Null,
                    "group_id": serde_json::Value::Null,
                    "participants": [principal],
                    "participant_roots": [own],
                }),
            )?;
        }
        db.ensure_conversation_list_state(&notepad_id)?;
        Ok(notepad_id)
    }

    /// Read-only O(1) lookup of the built-in personal Notepad conversation id and directory row.
    ///
    /// # Errors
    /// Refuses unexpected request fields or locked/missing account identity.
    pub fn conversation_notepad_get(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, SdkError> {
        let fields = body.as_object().ok_or_else(|| {
            crate::bindings::invalid("conversation.notepad.get requires an object body")
        })?;
        if fields.keys().any(|k| k != "account_id") {
            return Err(crate::bindings::invalid(
                "conversation.notepad.get accepts no extra parameters",
            ));
        }
        let conversation_id = self.own_notepad_conversation_id()?;
        let conversation = crate::bus::read_model::row(self, "conversation", &conversation_id)?;
        let mut out = conversation.clone();
        if let Some(map) = out.as_object_mut() {
            map.insert("conversation_id".to_owned(), serde_json::Value::String(conversation_id));
            map.insert("is_notepad".to_owned(), serde_json::Value::Bool(true));
            map.insert("conversation".to_owned(), conversation);
        }
        Ok(out)
    }

    fn direct_list_peer(
        &self,
        conversation_id: &str,
    ) -> Result<Option<serde_json::Value>, SdkError> {
        let saved = self.account_db()?.client_record("conversation", conversation_id)?;
        if !is_direct_conversation(conversation_id, saved.as_ref()) {
            return Ok(None);
        }
        let own = match self.own_account_anchor() {
            Ok(anchor) => anchor,
            Err(SdkError::IdentityRootMissing) => return Ok(Some(unknown_peer())),
            Err(error) => return Err(error),
        };
        let Some(anchor) = saved.as_ref().and_then(|row| peer_anchor(row, &own)) else {
            return Ok(Some(unknown_peer()));
        };
        Ok(Some(serde_json::json!({
            "anchor": anchor,
            "ai_flag": self.verified_classification_for_anchor(&anchor)?.as_flag(),
        })))
    }
}

fn unknown_peer() -> serde_json::Value {
    serde_json::json!({ "anchor": null, "ai_flag": null })
}

fn is_direct_conversation(conversation_id: &str, saved: Option<&serde_json::Value>) -> bool {
    let Some(saved) = saved else {
        return conversation_id.starts_with(ramflux_protocol::message::dm_scope::PREFIX);
    };
    if saved.get("group_id").and_then(serde_json::Value::as_str).is_some_and(|id| !id.is_empty()) {
        return false;
    }
    saved.get("kind").and_then(serde_json::Value::as_str) == Some("direct")
        || conversation_id.starts_with(ramflux_protocol::message::dm_scope::PREFIX)
}

fn peer_anchor(row: &serde_json::Value, own: &str) -> Option<String> {
    if let Some(peer) = other_root(row.get("participant_roots"), own) {
        return Some(peer);
    }
    let route = row
        .pointer("/direct_route/recipient_principal_commitment")
        .and_then(serde_json::Value::as_str)
        .filter(|anchor| !anchor.is_empty() && *anchor != own)?;
    Some(route.to_owned())
}

fn other_root(roots: Option<&serde_json::Value>, own: &str) -> Option<String> {
    let mut peer = None;
    for value in roots.and_then(serde_json::Value::as_array)? {
        let Some(root) = value.as_str().filter(|root| !root.is_empty() && *root != own) else {
            continue;
        };
        if peer.is_some() {
            return None;
        }
        peer = Some(root.to_owned());
    }
    peer
}

fn dm_scope_error(error: ramflux_protocol::message::dm_scope::DmScopeError) -> SdkError {
    crate::bindings::invalid(match error {
        ramflux_protocol::message::dm_scope::DmScopeError::Anchor => {
            "invalid canonical root anchor"
        }
        ramflux_protocol::message::dm_scope::DmScopeError::EqualRoots => {
            "ordinary DM requires two distinct roots"
        }
        ramflux_protocol::message::dm_scope::DmScopeError::WrongPair => {
            "reserved DM conversation belongs to another root pair"
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversation_list_returns_inserted_conversations() -> Result<(), SdkError> {
        let fixture = crate::client::native_test_support::account::blocking(
            "returns-inserted",
            "device_conv",
        )?;
        let client = &fixture.client;
        let metadata = MessageMetadata::default();
        client.account_db()?.import_direct_message_projection(DirectMessageWrite {
            conversation_id: "conv_one",
            message_id: "msg_one_a",
            sender_id: "alice",
            encrypted_body: b"first",
            metadata: &metadata,
            created_at: 1_900_000_000,
        })?;
        client.account_db()?.import_direct_message_projection(DirectMessageWrite {
            conversation_id: "conv_one",
            message_id: "msg_one_b",
            sender_id: "alice",
            encrypted_body: b"second",
            metadata: &metadata,
            created_at: 1_900_000_100,
        })?;
        client.account_db()?.import_direct_message_projection(DirectMessageWrite {
            conversation_id: "conv_two",
            message_id: "msg_two_a",
            sender_id: "bob",
            encrypted_body: b"hi",
            metadata: &metadata,
            created_at: 1_900_000_050,
        })?;

        let summaries = client.conversation_list()?;
        assert!(summaries.iter().any(|summary| summary.conversation_id == "conv_one"
            && summary.message_count == 2
            && summary.last_message_id.as_deref() == Some("msg_one_b")
            && summary.last_activity_at == Some(1_900_000_100)));
        assert!(
            summaries
                .iter()
                .any(|summary| summary.conversation_id == "conv_two" && summary.message_count == 1)
        );
        // Newest activity sorts first.
        assert_eq!(
            summaries.first().map(|summary| summary.conversation_id.as_str()),
            Some("conv_one")
        );
        Ok(())
    }
}
