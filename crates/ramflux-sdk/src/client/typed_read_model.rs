// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Unified message read model consumed by `rf`, `rf-tui`, and agent-host.
//!
//! Every view is rebuilt from the durable account store. No RAM-only delivery page is consulted,
//! so a restart or a long unread backlog cannot hide a committed message from a reader.
use crate::bindings::{AdapterError, GeneratedErrorCode};
pub use crate::client::voice_transcript::VoiceTranscriptView;
use crate::{RamfluxClient, SdkError};
use ramflux_protocol::message as g;
use serde::Serialize;
/// Contract name carried by every read-model response.
pub const READ_MODEL_SCHEMA: &str = "ramflux.message.read_model.v1";
/// Largest encoded page or change batch.
pub const MAX_RESPONSE_BYTES: usize = 768 * 1024;
/// Largest row count of one page or change batch.
pub const MAX_ROWS: u32 = 100;

/// Author of the original immutable event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuthorView {
    pub account_anchor: String,
    pub device_id: String,
    pub device_epoch: u64,
    /// Verified custody class. Null when the anchor has no current signed class.
    pub ai_flag: Option<bool>,
}

/// One resolved person reference. The anchor is the authenticated identity, not display text.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PersonMarker {
    pub anchor: String,
    pub ai_flag: Option<bool>,
}

/// Content-free placeholder for a kind this build cannot render.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct UnsupportedPlaceholder {
    pub layer: u32,
    pub kind: u32,
    pub raw_length: u32,
    pub reason: String,
}

/// Erasure state of a deleted message. Carries no body, digest or evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ErasureView {
    /// `local`, `everyone` or `unspecified`.
    pub scope: &'static str,
    /// Base64url tombstone identifier.
    pub tombstone_id: String,
}

/// Visible reaction token with the number of visible registers that carry it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReactionView {
    pub token: String,
    pub count: u32,
    pub mine: bool,
    pub actors: Vec<PersonMarker>,
}

/// Structured Voice Note summary surfaced on `MessageView` when a message carries a voice note.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VoiceNoteView {
    pub object_id: String,
    pub mime_type: String,
    pub size: u64,
    pub duration_ms: u64,
    pub duration_text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waveform: Option<Vec<u8>>,
}

/// Source attribution surfaced on saved Notepad notes (`conversation.save_to_notepad`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SavedSourceView {
    pub kind: &'static str,
    pub conversation_id: String,
    pub message_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author_anchor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author_principal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
}

/// A device sequence rendered as a zero-padded 20-digit decimal string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaddedSequence(pub u64);

impl Serialize for PaddedSequence {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{:020}", self.0))
    }
}

impl RamfluxClient {
    /// Resolve notification and preview attribution from the authenticated original identity.
    /// Missing authors and redacted placeholders expose no author. This never uses the current
    /// conversation peer, an Edit's author, or a bridge's asserted classification.
    /// # Errors
    /// Returns storage/custody errors or rejects an identity inconsistent with its message row.
    pub(crate) fn original_message_author(
        &self,
        message_id: &str,
    ) -> Result<Option<AuthorView>, SdkError> {
        let db = self.account_db()?;
        db.read_snapshot(|| {
            let Some(row) = db.client_message_metadata(message_id)? else {
                return Ok(None);
            };
            if row.get("deleted").and_then(serde_json::Value::as_bool) != Some(false)
                || db.actor_state_exists(&format!("routed/unsupported/{message_id}"))?
            {
                return Ok(None);
            }
            let Some(identity) = db.load_actor_state::<g::EventIdentity>(&format!(
                "routed/generated-identity/{message_id}"
            ))?
            else {
                return Ok(None);
            };
            if identity.author.is_none() {
                return Ok(None);
            }
            g::identity::verify(&identity).map_err(|_| {
                SdkError::InboundRejected("invalid stored original identity".into())
            })?;
            if ramflux_protocol::encode_base64url(&identity.id) != message_id
                || row.get("conversation_id").and_then(serde_json::Value::as_str)
                    != Some(identity.conversation_id.as_str())
            {
                return Err(SdkError::InboundRejected(
                    "original identity does not match message".into(),
                ));
            }
            identity.author.map(|author| self.verified_author_view(author)).transpose()
        })
    }

    fn verified_author_view(&self, author: g::QualifiedDevice) -> Result<AuthorView, SdkError> {
        Ok(AuthorView {
            ai_flag: self.verified_classification_for_anchor(&author.account_anchor)?.as_flag(),
            account_anchor: author.account_anchor,
            device_id: author.device_id,
            device_epoch: author.device_epoch,
        })
    }
}

/// One message as a client renders it.
#[derive(Clone, Debug, Serialize)]
pub struct MessageView {
    /// Base64url of the 32-byte original event identifier.
    pub id: String,
    /// Deterministic local `client_message_id` returned by fast-accept `conversation.send` or
    /// `conversation.start` when this message was authored on the local device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_message_id: Option<String>,
    pub conversation_id: String,
    pub author: Option<AuthorView>,
    /// Mention anchors resolved from the signed message, each with its verified class.
    pub mentions: Vec<PersonMarker>,
    /// Author of `reply_to`, classified from that signed anchor.
    pub reply_author: Option<PersonMarker>,
    /// Zero-padded 20-digit decimal: lexicographic order equals numeric order and the value
    /// stays I-JSON safe even with bit 63 set (own-device sequences).
    pub device_sequence: PaddedSequence,
    /// Wall-clock milliseconds of the hybrid logical clock; always below 2^53.
    pub hlc_ms: u64,
    /// 16-bit logical counter of the hybrid logical clock.
    pub hlc_logical: u64,
    /// Durable sequence of this row's last change; the change cursor.
    pub journal_sequence: u64,
    pub is_own: bool,
    /// `content`, `unsupported` or `tombstone`.
    pub state: &'static str,
    /// Content kind name, or `unsupported` / `tombstone`.
    pub kind: &'static str,
    pub text: Option<String>,
    /// Typed public content in force. Absent for placeholders and tombstones.
    pub content: Option<g::Content>,
    pub unsupported: Option<UnsupportedPlaceholder>,
    pub erasure: Option<ErasureView>,
    /// Highest applied Edit revision; zero for an unedited message.
    pub revision: u64,
    pub edited: bool,
    pub reactions: Vec<ReactionView>,
    pub receipts: Vec<ramflux_storage::MessageReceiptState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voice_note: Option<VoiceNoteView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voice_played: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voice_transcript: Option<VoiceTranscriptView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_from: Option<SavedSourceView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SavedSourceView>,
}

/// Newest-first bounded page.
#[derive(Clone, Debug, Serialize)]
pub struct MessageViewPage {
    pub schema: &'static str,
    pub conversation_id: String,
    pub messages: Vec<MessageView>,
    /// Cursor for the next older page; absent at the beginning of history.
    pub next_before: Option<g::EventIdentity>,
    pub snapshot_sequence: u64,
    /// Stored `read_through_message_id` for this reader. Absent when no cursor is stored.
    pub read_through_message_id: Option<String>,
    /// Active unread-marker id, otherwise the oldest visible message after that cursor.
    pub first_unread_message_id: Option<String>,
}

/// Durable changes after a cursor, oldest change first.
#[derive(Clone, Debug, Serialize)]
pub struct MessageChanges {
    pub schema: &'static str,
    pub conversation_id: String,
    pub changes: Vec<MessageView>,
    /// Cursor to pass as `after_sequence` on the next call.
    pub next_after: u64,
    /// True when more changes were committed than this batch carries.
    pub more: bool,
    pub snapshot_sequence: u64,
}

/// One message with its revision, reaction, receipt and erasure state.
#[derive(Clone, Debug, Serialize)]
pub struct MessageDetail {
    pub schema: &'static str,
    pub message: MessageView,
    pub snapshot_sequence: u64,
}

#[derive(serde::Deserialize)]
struct AppliedRevision {
    revision: u64,
}

fn refused(code: GeneratedErrorCode, message: &'static str) -> SdkError {
    AdapterError::new(code, message).into()
}

fn check_limit(limit: u32) -> Result<(), SdkError> {
    if (1..=MAX_ROWS).contains(&limit) {
        Ok(())
    } else {
        Err(refused(GeneratedErrorCode::InvalidArgument, "page limit must be 1..=100"))
    }
}

const fn kind_name(value: &g::content::Value) -> &'static str {
    match value {
        g::content::Value::Message(_) => "message",
        g::content::Value::Service(_) => "service",
        g::content::Value::Edit(_) => "edit",
        g::content::Value::Delete(_) => "delete",
        g::content::Value::Reaction(_) => "reaction",
        g::content::Value::Receipt(_) => "receipt",
        g::content::Value::Typing(_) => "typing",
        g::content::Value::Control(_) => "control",
        g::content::Value::Surface(_) => "surface",
        g::content::Value::Task(_) => "task",
        g::content::Value::Call(_) => "call",
        g::content::Value::SelfSync(_) => "self_sync",
    }
}

fn erasure_view(delete: &g::Delete) -> ErasureView {
    let scope = if delete.scope == g::DeleteScope::Local as i32 {
        "local"
    } else if delete.scope == g::DeleteScope::Everyone as i32 {
        "everyone"
    } else {
        "unspecified"
    };
    ErasureView { scope, tombstone_id: ramflux_protocol::encode_base64url(&delete.tombstone_id) }
}

/// Media keys never enter the read model: recipient key slots and the manifest read capability
/// stay with the object reader, which alone opens media for the local device.
fn strip_media_keys(message: &mut g::Message) {
    for media in &mut message.media {
        wipe_slots(&mut media.key_slots);
        if let Some(manifest) = media.large_manifest.as_mut() {
            wipe_slots(&mut manifest.key_slots);
            manifest.read_capability.fill(0);
            manifest.read_capability.clear();
        }
    }
}

fn wipe_slots(slots: &mut Vec<g::MediaKeySlot>) {
    for slot in slots.iter_mut() {
        slot.encrypted_key.fill(0);
        slot.grant_id.fill(0);
        slot.read_capability.fill(0);
    }
    slots.clear();
}

fn strip_content_media_keys(content: &mut g::Content) {
    match content.value.as_mut() {
        Some(g::content::Value::Message(message)) => strip_media_keys(message),
        Some(g::content::Value::SelfSync(sync)) => {
            if let Some(draft) = sync.draft.as_mut() {
                strip_media_keys(draft);
            }
        }
        Some(g::content::Value::Edit(edit)) => {
            if let Some(replacement) = edit.replacement.as_mut() {
                strip_media_keys(replacement);
            }
        }
        Some(g::content::Value::Call(call))
            if !matches!(call.payload, Some(g::call::Payload::Summary(_))) =>
        {
            call.payload = None;
        }
        _ => {}
    }
}

fn encoded_len<T: Serialize>(value: &T) -> Result<usize, SdkError> {
    Ok(serde_json::to_vec(value)?.len())
}

impl RamfluxClient {
    /// Newest-first bounded page of rendered messages, read from the durable store.
    /// # Errors
    /// Returns typed argument refusals, `payload_too_large`, or storage/codec errors.
    pub fn generated_message_view_page(
        &self,
        conversation: &str,
        before_order_key: Option<&g::EventIdentity>,
        limit: u32,
    ) -> Result<MessageViewPage, SdkError> {
        self.account_db()?.read_snapshot(|| {
            self.generated_message_view_page_in(conversation, before_order_key, limit)
        })
    }

    fn generated_message_view_page_in(
        &self,
        conversation: &str,
        before_order_key: Option<&g::EventIdentity>,
        limit: u32,
    ) -> Result<MessageViewPage, SdkError> {
        let page = self.generated_message_page(conversation, before_order_key, limit)?;
        let mut identities = Vec::with_capacity(page.messages.len());
        let mut messages = Vec::with_capacity(page.messages.len());
        for update in page.messages {
            let identity = update.identity.clone();
            if let Some(view) = self.message_view(conversation, update)? {
                messages.push(view);
                identities.push(identity);
            }
        }
        let reader = self.read_device_identity()?;
        let position =
            self.account_db()?.conversation_read_position(conversation, reader.as_ref())?;
        let mut views = MessageViewPage {
            schema: READ_MODEL_SCHEMA,
            conversation_id: conversation.to_owned(),
            messages,
            next_before: page.next_before,
            snapshot_sequence: page.snapshot_sequence,
            read_through_message_id: position.read_through_message_id,
            first_unread_message_id: position.first_unread_message_id,
        };
        // Views add reactions and receipts to the bounded updates; keep the same frame cap.
        while encoded_len(&views)? > MAX_RESPONSE_BYTES {
            views.messages.pop();
            identities.pop();
            let Some(last) = identities.last() else {
                return Err(SdkError::PayloadTooLarge);
            };
            views.next_before.clone_from(last);
        }
        Ok(views)
    }

    /// Durable changes of one conversation after `after_sequence`, oldest change first.
    ///
    /// Zero requests a full snapshot in change order. Every other cursor must lie inside the
    /// retained journal; a pruned or future cursor is refused with `resync_required`.
    /// # Errors
    /// Returns typed argument or resync refusals, `payload_too_large`, or storage/codec errors.
    pub fn generated_message_changes(
        &self,
        conversation: &str,
        after_sequence: u64,
        limit: u32,
    ) -> Result<MessageChanges, SdkError> {
        self.account_db()?.read_snapshot(|| {
            self.generated_message_changes_in(conversation, after_sequence, limit)
        })
    }

    fn generated_message_changes_in(
        &self,
        conversation: &str,
        after_sequence: u64,
        limit: u32,
    ) -> Result<MessageChanges, SdkError> {
        check_limit(limit)?;
        if after_sequence != 0
            && let Err(refusal) = self.generated_cursor_status(after_sequence)?
        {
            return Err(AdapterError::resync(refusal.cursor, refusal.floor, refusal.head).into());
        }
        let db = self.account_db()?;
        let (rows, head) = db.read_snapshot(|| {
            let mut rows = Vec::new();
            for (identity, sequence) in db.generated_message_identities(conversation)? {
                if after_sequence != 0 && sequence <= after_sequence {
                    continue;
                }
                g::identity::verify(&identity)
                    .map_err(|_| SdkError::InboundRejected("invalid stored identity".into()))?;
                let order = g::identity::order_key(&identity)
                    .map_err(|_| SdkError::InboundRejected("invalid stored order".into()))?;
                rows.push((sequence, order, identity));
            }
            rows.sort_unstable_by(|left, right| (left.0, &left.1).cmp(&(right.0, &right.1)));
            let total = rows.len();
            // Rows sharing one sequence travel together so the cursor never splits a commit.
            let mut cut = total.min(limit as usize);
            while cut > 0
                && rows.get(cut).zip(rows.get(cut - 1)).is_some_and(|(next, last)| next.0 == last.0)
            {
                cut += 1;
            }
            rows.truncate(cut);
            let mut updates = Vec::with_capacity(rows.len());
            for (sequence, _, identity) in rows {
                let id = ramflux_protocol::encode_base64url(&identity.id);
                let Some(message) = db.direct_message_by_id(&id)? else {
                    continue;
                };
                updates.push((
                    self.generated_message_update(&message, conversation, sequence)?,
                    message,
                ));
            }
            Ok::<_, SdkError>(((updates, total > cut), db.journal_bounds()?.head_seq))
        })?;
        let (updates, mut more) = rows;
        let mut changes = MessageChanges {
            schema: READ_MODEL_SCHEMA,
            conversation_id: conversation.to_owned(),
            changes: Vec::with_capacity(updates.len()),
            next_after: after_sequence,
            more,
            snapshot_sequence: head,
        };
        for (update, message) in updates {
            changes.changes.push(self.view_of(update, &message)?);
        }
        while encoded_len(&changes)? > MAX_RESPONSE_BYTES {
            let Some(dropped) = changes.changes.pop() else {
                return Err(SdkError::PayloadTooLarge);
            };
            while changes
                .changes
                .last()
                .is_some_and(|last| last.journal_sequence == dropped.journal_sequence)
            {
                changes.changes.pop();
            }
            if changes.changes.is_empty() {
                return Err(SdkError::PayloadTooLarge);
            }
            more = true;
        }
        changes.more = more;
        changes.next_after = if more {
            changes.changes.last().map_or(after_sequence, |last| last.journal_sequence)
        } else {
            head.max(after_sequence)
        };
        Ok(changes)
    }

    /// One message with revision, reactions, receipts and erasure state.
    /// # Errors
    /// Returns `invalid_argument`, `target_not_found`, or storage/codec errors.
    pub fn generated_message_detail(
        &self,
        conversation: &str,
        message_id: &str,
    ) -> Result<MessageDetail, SdkError> {
        self.account_db()?
            .read_snapshot(|| self.generated_message_detail_in(conversation, message_id))
    }

    fn generated_message_detail_in(
        &self,
        conversation: &str,
        message_id: &str,
    ) -> Result<MessageDetail, SdkError> {
        let wanted = ramflux_protocol::decode_base64url(message_id)
            .ok()
            .filter(|id| id.len() == 32)
            .ok_or_else(|| refused(GeneratedErrorCode::InvalidArgument, "invalid message id"))?;
        let db = self.account_db()?;
        let (update, message, head) = db.read_snapshot(|| {
            let sequence = db
                .generated_message_identities(conversation)?
                .into_iter()
                .find_map(|(identity, sequence)| (identity.id == wanted).then_some(sequence))
                .ok_or_else(|| refused(GeneratedErrorCode::TargetNotFound, "message not found"))?;
            let message = db
                .direct_message_by_id(message_id)?
                .ok_or_else(|| refused(GeneratedErrorCode::TargetNotFound, "message not found"))?;
            let update = self.generated_message_update(&message, conversation, sequence)?;
            Ok::<_, SdkError>((update, message, db.journal_bounds()?.head_seq))
        })?;
        Ok(MessageDetail {
            schema: READ_MODEL_SCHEMA,
            message: self.view_of(update, &message)?,
            snapshot_sequence: head,
        })
    }

    /// Reload the row behind an update read in an earlier snapshot. A row erased since then is
    /// omitted and a row deleted since then is rendered as its tombstone, never as old content.
    fn message_view(
        &self,
        conversation: &str,
        update: g::MessageUpdate,
    ) -> Result<Option<MessageView>, SdkError> {
        let Some(identity) = update.identity.as_ref() else {
            return Err(SdkError::InboundRejected("generated update identity missing".into()));
        };
        let id = ramflux_protocol::encode_base64url(&identity.id);
        let Some(message) = self.account_db()?.direct_message_by_id(&id)? else {
            return Ok(None);
        };
        let update = if message.deleted
            && !matches!(update.state, Some(g::message_update::State::Tombstone(_)))
        {
            self.generated_message_update(&message, conversation, update.journal_sequence)?
        } else {
            update
        };
        self.view_of(update, &message).map(Some)
    }

    fn view_of(
        &self,
        mut update: g::MessageUpdate,
        message: &ramflux_storage::DirectMessageRecord,
    ) -> Result<MessageView, SdkError> {
        g::private_revision::redact_update(&mut update);
        let identity = update
            .identity
            .ok_or_else(|| SdkError::InboundRejected("generated update identity missing".into()))?;
        let id = ramflux_protocol::encode_base64url(&identity.id);
        let client_message_id = if message.is_own && !message.deleted {
            self.account_db()?
                .load_actor_state::<String>(&format!("routed/client-message-id/{id}"))?
        } else {
            None
        };
        let mut view = MessageView {
            id: id.clone(),
            client_message_id,
            conversation_id: identity.conversation_id,
            author: identity.author.map(|author| self.verified_author_view(author)).transpose()?,
            mentions: Vec::new(),
            reply_author: None,
            device_sequence: PaddedSequence(identity.device_sequence),
            hlc_ms: identity.hlc >> 16,
            hlc_logical: identity.hlc & 0xffff,
            journal_sequence: update.journal_sequence,
            is_own: message.is_own,
            state: "tombstone",
            kind: "tombstone",
            text: None,
            content: None,
            unsupported: None,
            erasure: None,
            revision: 0,
            edited: false,
            reactions: Vec::new(),
            receipts: Vec::new(),
            voice_note: None,
            voice_played: None,
            voice_transcript: None,
            source_label: None,
            saved_from: None,
            source: None,
        };
        match update.state {
            Some(g::message_update::State::Tombstone(delete)) => {
                // Erased rows expose only the narrow tombstone; no revision, reaction or receipt.
                view.erasure = Some(erasure_view(&delete));
            }
            Some(g::message_update::State::Unsupported(unsupported)) => {
                view.state = "unsupported";
                view.kind = "unsupported";
                view.unsupported = Some(UnsupportedPlaceholder {
                    layer: unsupported.layer,
                    kind: unsupported.kind,
                    raw_length: unsupported.raw_length,
                    reason: unsupported.reason,
                });
            }
            Some(g::message_update::State::Content(mut content)) => {
                strip_content_media_keys(&mut content);
                view.state = "content";
                view.kind = content.value.as_ref().map_or("unspecified", kind_name);
                if let Some(g::content::Value::Message(body)) = content.value.as_ref() {
                    self.populate_message_body_view(&mut view, &id, body)?;
                }
                if let Some(direction) = crate::client::call::history::present(self, &mut content) {
                    view.text = Some(direction);
                }
                view.content = Some(content);
                view.revision = self
                    .account_db()?
                    .load_actor_state::<AppliedRevision>(&format!("routed/edit-revision/{id}"))?
                    .map_or(0, |applied| applied.revision);
                view.edited = view.revision > 0;
                view.reactions = reaction_views(self, &id)?;
                view.receipts.clone_from(&message.receipts);
            }
            None => {
                return Err(SdkError::InboundRejected("generated update state missing".into()));
            }
        }
        Ok(view)
    }

    fn populate_message_body_view(
        &self,
        view: &mut MessageView,
        id: &str,
        body: &g::Message,
    ) -> Result<(), SdkError> {
        view.text = Some(body.text.clone());
        let (mentions, reply_author) = person_markers(self, body)?;
        view.mentions = mentions;
        view.reply_author = reply_author;
        if let Some(forward) = body.forward.as_ref() {
            let (label, saved) = saved_source_view(self, forward);
            view.source_label = label;
            view.saved_from.clone_from(&saved);
            view.source = saved;
        }
        if let Some(voice) = body.media.iter().find(|media| media.voice_note == Some(true)) {
            let duration_ms = voice.duration_ms.unwrap_or(0);
            view.voice_note = Some(VoiceNoteView {
                object_id: voice.object_id.clone(),
                mime_type: voice.mime_type.clone(),
                size: voice.size,
                duration_ms,
                duration_text: g::media_metadata::format_voice_duration(duration_ms),
                waveform: voice.waveform.clone(),
            });
            view.voice_played = Some(crate::client::voice_played::is_dm_played(
                self.account_db()?,
                &view.conversation_id,
                id,
            )?);
        }
        if body.media.iter().any(|media| {
            media.voice_note == Some(true)
                || crate::voice_asr::audio::is_supported_audio_mime(&media.mime_type)
        }) {
            view.voice_transcript = crate::client::voice_transcript::load_dm_transcript_view(
                self.account_db()?,
                &view.conversation_id,
                id,
            )?;
        }
        Ok(())
    }
}

fn person_markers(
    client: &RamfluxClient,
    body: &g::Message,
) -> Result<(Vec<PersonMarker>, Option<PersonMarker>), SdkError> {
    let mut mentions = Vec::new();
    for entity in &body.entities {
        if entity.kind != g::EntityKind::EntityMention as i32 {
            continue;
        }
        let Some(anchor) = entity.value.as_deref().filter(|value| !value.is_empty()) else {
            continue;
        };
        mentions.push(marker(client, anchor)?);
    }
    let reply_author = match body.reply_to.as_ref() {
        Some(reply) if !reply.author_anchor.is_empty() => {
            Some(marker(client, &reply.author_anchor)?)
        }
        _ => None,
    };
    Ok((mentions, reply_author))
}

fn marker(client: &RamfluxClient, anchor: &str) -> Result<PersonMarker, SdkError> {
    Ok(PersonMarker {
        ai_flag: client.verified_classification_for_anchor(anchor)?.as_flag(),
        anchor: anchor.to_owned(),
    })
}

fn saved_source_view(
    client: &RamfluxClient,
    forward: &g::Forward,
) -> (Option<String>, Option<SavedSourceView>) {
    let label = forward.original_display_name.clone().filter(|s| !s.trim().is_empty());
    let Some(orig) = forward.original.as_ref() else {
        return (label, None);
    };
    let cid = orig.conversation_id.clone();
    let (kind, group_id, message_id) = if let Some(gid) = cid.strip_prefix("mls:") {
        let mid = match (orig.id.get(..16), orig.id.get(16..32)) {
            (Some(raw_post), Some(tag))
                if orig.id.len() == 32
                    && tag == crate::bus::dispatch::notepad::MLS_POST_FORWARD_TAG =>
            {
                ramflux_protocol::encode_base64url(raw_post)
            }
            _ => ramflux_protocol::encode_base64url(&orig.id),
        };
        ("group", Some(gid.to_owned()), mid)
    } else if g::dm_scope::is_notepad_id(&cid) {
        ("notepad", None, ramflux_protocol::encode_base64url(&orig.id))
    } else {
        let is_agent = client
            .verified_classification_for_anchor(&orig.author_anchor)
            .ok()
            .and_then(crate::VerifiedClassification::as_flag)
            == Some(true);
        (
            if is_agent { "agent" } else { "direct" },
            None,
            ramflux_protocol::encode_base64url(&orig.id),
        )
    };
    let author_anchor = (!orig.author_anchor.is_empty()).then(|| orig.author_anchor.clone());
    let author_principal_id = author_anchor.as_deref().and_then(|anchor| {
        crate::client::recipient_home::principal_for_commitment(client, anchor).ok().flatten()
    });
    let saved = SavedSourceView {
        kind,
        conversation_id: cid,
        message_id,
        author_anchor,
        author_principal_id,
        group_id,
        label: label.clone(),
        source_label: label.clone(),
    };
    (label, Some(saved))
}

fn reaction_views(client: &RamfluxClient, message_id: &str) -> Result<Vec<ReactionView>, SdkError> {
    let own_anchor = client.own_account_anchor().ok();
    let mut grouped = std::collections::BTreeMap::<String, (u32, bool, Vec<PersonMarker>)>::new();
    for row in client.generated_visible_reaction_rows(message_id)? {
        let is_mine = own_anchor.as_deref() == Some(row.anchor.as_str());
        let actor = marker(client, &row.anchor)?;
        let entry = grouped.entry(row.reaction.token).or_default();
        entry.0 = entry.0.saturating_add(1);
        entry.1 |= is_mine;
        entry.2.push(actor);
    }
    Ok(grouped
        .into_iter()
        .map(|(token, (count, mine, actors))| ReactionView { token, count, mine, actors })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_model_content_carries_no_media_key_or_read_capability() -> Result<(), SdkError> {
        let slot = g::MediaKeySlot {
            recipient: None,
            encrypted_key: b"slot-key-material".to_vec(),
            format: 1,
            grant_id: b"grant-id-must-stay-out".to_vec(),
            read_capability: b"slot-capability-must-stay-out".to_vec(),
        };
        let message = g::Message {
            text: "caption".into(),
            media: vec![g::MediaRef {
                object_id: "object".into(),
                key_slots: vec![slot.clone()],
                large_manifest: Some(g::MediaManifest {
                    key_slots: vec![slot],
                    read_capability: b"read-capability-secret".to_vec(),
                    relay_origin: "relay".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        for value in [
            g::content::Value::Message(message.clone()),
            g::content::Value::Edit(g::Edit {
                replacement: Some(message.clone()),
                ..Default::default()
            }),
            g::content::Value::SelfSync(g::SelfSync {
                draft: Some(message.clone()),
                ..Default::default()
            }),
        ] {
            let mut content = g::Content { value: Some(value) };
            strip_content_media_keys(&mut content);
            let stripped = match content.value {
                Some(g::content::Value::Message(message)) => message,
                Some(g::content::Value::Edit(edit)) => edit.replacement.unwrap_or_default(),
                Some(g::content::Value::SelfSync(sync)) => sync.draft.unwrap_or_default(),
                _ => g::Message::default(),
            };
            let media = stripped.media.first().ok_or(SdkError::PayloadTooLarge)?;
            assert_eq!((stripped.text.as_str(), media.object_id.as_str()), ("caption", "object"));
            assert_eq!(media.key_slots.len(), 0);
            let manifest = media.large_manifest.as_ref().ok_or(SdkError::PayloadTooLarge)?;
            assert_eq!(manifest.key_slots.len(), 0);
            assert_eq!(manifest.read_capability.len(), 0);
            assert_eq!(manifest.relay_origin, "relay");
            let rendered =
                serde_json::to_string(&stripped).map_err(|_| SdkError::PayloadTooLarge)?;
            assert!(!rendered.contains("slot-key-material"), "{rendered}");
            assert!(!rendered.contains("grant-id-must-stay-out"), "{rendered}");
            assert!(!rendered.contains("slot-capability-must-stay-out"), "{rendered}");
            assert!(!rendered.contains("read-capability-secret"), "{rendered}");
        }
        Ok(())
    }

    #[test]
    fn erasure_scope_names_are_closed() {
        for (scope, name) in [
            (g::DeleteScope::Local as i32, "local"),
            (g::DeleteScope::Everyone as i32, "everyone"),
            (9_999, "unspecified"),
        ] {
            let view =
                erasure_view(&g::Delete { scope, tombstone_id: vec![1; 32], ..Default::default() });
            assert_eq!(view.scope, name);
            assert_eq!(view.tombstone_id.len(), 43);
        }
    }
}
