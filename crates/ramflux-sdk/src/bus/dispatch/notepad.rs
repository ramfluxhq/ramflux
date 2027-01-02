// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Built-in personal E2EE Notepad dispatch: authored note projection, multi-device `SelfGroup`
//! MLS sync, anytime edit/delete/reaction mutations, and one-click `conversation.save_to_notepad`
//! from any 1:1 DM (human or agent) or MLS group.

use crate::attachment_send::{notepad_copy, send_journal, send_reconcile};
use crate::bindings::{AdapterError, GeneratedErrorCode as Code};
use crate::client::own_device_copy::{OwnMessageInput, OwnPayloadKind};
use crate::mls::group::store::Store as GroupStore;
use crate::prelude::*;
use ramflux_protocol::message as g;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroize;

const DEFERRED_NOTEPAD_MEDIA_PREFIX: &str = "own-device/deferred-notepad-media/";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeferredNotepadMedia {
    account_id: String,
    conversation_id: String,
    message_id: String,
    operation: String,
    created_at: i64,
    prepares: Vec<String>,
    #[serde(default)]
    uploaded: bool,
}

pub(crate) fn has_deferred_notepad_media(account: &LocalBusAccountState) -> bool {
    account.client.account_db().is_ok_and(|db| {
        db.actor_state_keys(DEFERRED_NOTEPAD_MEDIA_PREFIX).is_ok_and(|keys| !keys.is_empty())
    })
}

pub(crate) fn clear_deferred_notepad_media(
    db: &ramflux_storage::AccountDb,
    message_id: &str,
) -> Result<(), SdkError> {
    db.remove_actor_state(&format!("{DEFERRED_NOTEPAD_MEDIA_PREFIX}{message_id}"))?;
    Ok(())
}

pub(super) struct NotepadSendInput<'a> {
    pub conversation_id: &'a str,
    pub operation: &'a str,
    pub client_message_id: &'a str,
    pub principal: &'a str,
    pub sender: &'a str,
    pub account_id: &'a str,
    pub prepares: &'a [String],
    pub content: &'a g::Content,
    pub offline_deferred_media: bool,
}

struct SaveToNotepadIntent {
    source_conversation_id: Option<String>,
    source_message_id: Option<String>,
    group_id: Option<String>,
    post_id: Option<String>,
    source_label: Option<String>,
    include_source_label: Option<bool>,
    note_prefix: Option<String>,
}

fn parse_save_intent(body: &Value) -> Result<SaveToNotepadIntent, SdkError> {
    const ALLOWED: &[&str] = &[
        "account_id",
        "source_conversation_id",
        "source_message_id",
        "group_id",
        "post_id",
        "source_label",
        "include_source_label",
        "note_prefix",
    ];
    let Some(map) = body.as_object() else {
        return Err(refused(
            Code::InvalidArgument,
            "conversation.save_to_notepad requires an object body",
        ));
    };
    for key in map.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            return Err(refused(
                Code::InvalidArgument,
                "invalid conversation.save_to_notepad fields",
            ));
        }
    }
    let opt_string = |field: &str| -> Result<Option<String>, SdkError> {
        match map.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => {
                Err(refused(Code::InvalidArgument, "invalid conversation.save_to_notepad fields"))
            }
        }
    };
    let include_source_label = match map.get("include_source_label") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return Err(refused(
                Code::InvalidArgument,
                "invalid conversation.save_to_notepad fields",
            ));
        }
    };
    Ok(SaveToNotepadIntent {
        source_conversation_id: opt_string("source_conversation_id")?,
        source_message_id: opt_string("source_message_id")?,
        group_id: opt_string("group_id")?,
        post_id: opt_string("post_id")?,
        source_label: opt_string("source_label")?,
        include_source_label,
        note_prefix: opt_string("note_prefix")?,
    })
}

impl Drop for SaveToNotepadIntent {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.source_label {
            s.zeroize();
        }
        if let Some(ref mut s) = self.note_prefix {
            s.zeroize();
        }
    }
}

fn refused(code: Code, message: &str) -> SdkError {
    AdapterError::new(code, message).into()
}

/// Validates any `notepad:` conversation id against the local account anchor and materializes
/// the built-in `"conversation"` directory record on demand.
pub(super) fn ensure_thread_if_own_notepad(
    client: &RamfluxClient,
    conversation_id: &str,
) -> Result<bool, SdkError> {
    if !g::dm_scope::is_notepad_id(conversation_id) {
        return Ok(false);
    }
    let own = client.own_account_anchor()?;
    if g::dm_scope::validate_notepad(conversation_id, &own) != Ok(true) {
        return Err(refused(
            Code::InvalidArgument,
            "forged or foreign personal notepad conversation id",
        ));
    }
    let _ = client.ensure_notepad_conversation_record()?;
    Ok(true)
}

fn is_live_attachment_online(account: &LocalBusAccountState) -> bool {
    account.client.attachment_plane.is_some()
        || account.connection.as_ref().is_some_and(|conn| {
            conn.snapshot().state == crate::bus::connection_manager::NetworkingState::Live
        })
}

fn is_transient_offline_attachment_error(account: &LocalBusAccountState, error: &SdkError) -> bool {
    if matches!(
        error,
        SdkError::LocalBusRefused { code, .. }
            if code == crate::bus::account_runtime::attachment_sends::PARKED
    ) {
        return false;
    }
    match error {
        SdkError::NetworkingPending | SdkError::InboundPending(_) | SdkError::Transport(_) => true,
        SdkError::LocalBusRefused { code, .. }
            if code == crate::attachment_send::CODE_AUTHORITY_UNAVAILABLE
                && !is_live_attachment_online(account) =>
        {
            true
        }
        _ => false,
    }
}

pub(super) async fn prepare_notepad_content_online_or_offline(
    account: &mut LocalBusAccountState,
    prepare_send: super::attachment_prepare::PrepareSend<'_>,
    media: &[g::MediaRef],
) -> Result<(g::Content, bool), SdkError> {
    if prepare_send.prepares.is_empty() {
        return Ok((
            RamfluxClient::attachment_message_content(prepare_send.caption, media)?,
            false,
        ));
    }
    let account_id = prepare_send.account_id.to_owned();
    let conversation_id = prepare_send.conversation_id.to_owned();
    let caption = prepare_send.caption.to_owned();
    let message_id = prepare_send.message_id.to_owned();
    let operation = prepare_send.operation.to_owned();
    let prepares_vec = prepare_send.prepares.to_vec();

    if is_live_attachment_online(account) {
        super::conversation_send::record_phase(
            &account.client,
            &operation,
            send_journal::SendPhase::Preparing,
        )?;
        match super::attachment_prepare::publish_prepares(account, prepare_send).await {
            Ok(content) => return Ok((content, false)),
            Err(error) if is_transient_offline_attachment_error(account, &error) => {
                tracing::debug!(
                    %error,
                    "personal notepad attachment upload unavailable; committing sealed local note for deferred sync"
                );
            }
            Err(error) => {
                if account.attachment_send.upload.is_some() {
                    super::conversation_send::record_phase(
                        &account.client,
                        &operation,
                        send_journal::SendPhase::Uploading,
                    )?;
                }
                return Err(error);
            }
        }
    }

    let content = notepad_copy::seal_notepad_prepares_offline(
        account,
        &account_id,
        &conversation_id,
        &caption,
        &message_id,
        &prepares_vec,
    )?;
    Ok((content, true))
}

pub(super) async fn finish_notepad_send(
    account: &mut LocalBusAccountState,
    input: NotepadSendInput<'_>,
) -> Result<LocalBusDispatchResult, SdkError> {
    if !input.prepares.is_empty() && !input.offline_deferred_media {
        crate::attachment_send::bus::ensure_headless_authority(account).await?;
        let pin = crate::attachment_send::authority(&account.client)?;
        account.client.attachment_binding =
            Some(crate::attachment_send::Binding::of(account, &pin)?);
        super::conversation_send::record_phase(
            &account.client,
            input.operation,
            send_journal::SendPhase::Delivering,
        )?;
    }

    let result = project_and_stage_notepad_message(account, &input);
    account.client.attachment_binding = None;
    account.client.conversation_send = None;
    let body = result?;
    if !input.offline_deferred_media {
        wake_own_sync(account);
    }
    Ok(local_bus_ok(body))
}

#[allow(clippy::too_many_lines)]
fn project_and_stage_notepad_message(
    account: &mut LocalBusAccountState,
    input: &NotepadSendInput<'_>,
) -> Result<Value, SdkError> {
    let _send_guard =
        send_reconcile::enter(&mut account.client, input.operation, input.client_message_id);
    let own = account.client.own_account_anchor()?;
    let envelope_id = ramflux_crypto::blake3_256_base64url(
        "ramflux.notepad.envelope.v1",
        &ramflux_protocol::canonical_json_bytes(&(input.client_message_id, &own, input.sender))?,
    );
    let mut message = GatewayDirectMessage {
        conversation_id: input.conversation_id.to_owned(),
        message_id: input.client_message_id.to_owned(),
        envelope_id,
        source_principal_id: input.principal.to_owned(),
        sender_id: input.sender.to_owned(),
        recipient_device_id: Some(input.sender.to_owned()),
        recipient_principal_commitment: Some(own),
        target_delivery_id: account.target_delivery_id.clone(),
        encrypted_body: Vec::new(),
        created_at: now_unix_timestamp(),
        ttl: account.client.content_ttl()?,
    };
    let prepared = account.client.prepare_authored_content(&mut message, input.content)?;
    let actual_event_id = message.message_id.clone();

    account.client.account_db()?.write_transaction(|| {
        account.client.project_authored_message(&message, &prepared.exact, &[])?;
        crate::client::voice_played::promote_early_dm_if_voice_note(
            account.client.account_db()?,
            input.conversation_id,
            &actual_event_id,
        )?;
        let _ = account.client.account_db()?.unhide_conversation(input.conversation_id)?;
        super::conversation_send::complete_intent(&account.client, input.operation)?;
        if !input.prepares.is_empty() {
            if input.offline_deferred_media {
                crate::attachment_send::remember_sent(
                    &account.client,
                    &actual_event_id,
                    input.prepares,
                )?;
                for (idx, prepare) in input.prepares.iter().enumerate() {
                    if let Some(g::content::Value::Message(msg_body)) = input.content.value.as_ref()
                        && let Some(media_ref) = msg_body.media.get(idx)
                    {
                        account.client.account_db()?.persist_client_record(
                            "attachment-object",
                            &media_ref.object_id,
                            &json!({ "message_id": actual_event_id, "prepare_id": prepare }),
                        )?;
                    }
                }
                account.client.account_db()?.persist_actor_state(
                    &format!("{DEFERRED_NOTEPAD_MEDIA_PREFIX}{actual_event_id}"),
                    &DeferredNotepadMedia {
                        account_id: input.account_id.to_owned(),
                        conversation_id: input.conversation_id.to_owned(),
                        message_id: actual_event_id.clone(),
                        operation: input.operation.to_owned(),
                        created_at: prepared.created_at,
                        prepares: input.prepares.to_vec(),
                        uploaded: false,
                    },
                )?;
            } else {
                super::attachment_prepare::note_admitted(
                    &account.client,
                    input.account_id,
                    input.prepares,
                    &actual_event_id,
                )?;
            }
        }
        Ok::<_, SdkError>(())
    })?;

    if !input.offline_deferred_media {
        let _ = crate::bus::own_device_copy::stage(
            &account.client,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::RawInner,
                id: &actual_event_id,
                created_at: prepared.created_at,
                conversation: input.conversation_id,
                body: &prepared.exact,
            },
            Some(("message", &actual_event_id)),
        );
    }

    let mut body = json!({
        "message_id": actual_event_id,
        "client_message_id": input.client_message_id,
        "conversation_id": input.conversation_id,
        "delivery_state": "submitted",
        "deliveries": [],
        "submitted_recipients": 0,
    });
    if !input.prepares.is_empty() {
        body["progress"] = if input.offline_deferred_media {
            json!(["accepted", "reserved", "sealed", "sent"])
        } else {
            json!(["accepted", "reserved", "sealed", "uploaded", "granted", "sent"])
        };
    }
    send_reconcile::complete(&account.client, input.operation, &body)?;
    Ok(body)
}

/// Uploads and wraps any locally sealed offline Notepad attachments once a live gateway/relay
/// plane becomes available, then stages `OwnPayloadKind::RawInner` for sibling `SelfSync`.
pub(crate) async fn flush_deferred_notepad_media(
    account: &mut LocalBusAccountState,
) -> Result<usize, SdkError> {
    flush_deferred_notepad_media_bounded(account, usize::MAX).await
}

/// Bounded variant used by background `Courier` / `OwnCopy` ticks so deferred Notepad attachment
/// retries make steady progress without starving waiting foreground commands.
#[allow(clippy::too_many_lines)]
pub(crate) async fn flush_deferred_notepad_media_bounded(
    account: &mut LocalBusAccountState,
    max_items: usize,
) -> Result<usize, SdkError> {
    if max_items == 0 || !is_live_attachment_online(account) {
        return Ok(0);
    }
    let keys = account.client.account_db()?.actor_state_keys(DEFERRED_NOTEPAD_MEDIA_PREFIX)?;
    if keys.is_empty() {
        return Ok(0);
    }
    let prev_parking = account.attachment_send.parking;
    account.attachment_send.parking = false;
    let mut flushed = 0_usize;
    for key in keys.into_iter().take(max_items) {
        let Some(mut record) =
            account.client.account_db()?.load_actor_state::<DeferredNotepadMedia>(&key)?
        else {
            let _ = account.client.account_db()?.remove_actor_state(&key);
            continue;
        };
        if account.client.account_db()?.message_is_deleted(&record.message_id)?
            || account.client.direct_message_by_id(&record.message_id)?.is_none()
        {
            let _ = account.client.account_db()?.remove_actor_state(&key);
            continue;
        }
        let Some(existing_exact) =
            account.client.account_db()?.message_content(&record.message_id)?
        else {
            let _ = account.client.account_db()?.remove_actor_state(&key);
            continue;
        };

        let stage_exact = if record.uploaded {
            existing_exact
        } else {
            let (_, pre_content) = RamfluxClient::decode_generated_inner(&existing_exact)?;
            let Some(thread) = account
                .client
                .account_db()?
                .client_record("conversation", &record.conversation_id)?
            else {
                continue;
            };
            let principal = account.client.direct_local_principal()?;
            let caption = match pre_content.value.as_ref() {
                Some(g::content::Value::Message(m)) => m.text.clone(),
                Some(g::content::Value::Edit(e)) => {
                    e.replacement.as_ref().map_or_else(String::new, |m| m.text.clone())
                }
                _ => String::new(),
            };
            let published = super::attachment_prepare::publish_prepares(
                account,
                super::attachment_prepare::PrepareSend {
                    prepares: &record.prepares,
                    caption: &caption,
                    message_id: &record.message_id,
                    operation: &record.operation,
                    thread: &thread,
                    principal: &principal,
                    account_id: &record.account_id,
                    conversation_id: &record.conversation_id,
                },
            )
            .await;
            let Ok(published_content) = published else {
                break;
            };
            let Some(g::content::Value::Message(published_msg)) = published_content.value else {
                continue;
            };

            // Re-check liveness and reload fresh content inside the write transaction so concurrent
            // deletes are never resurrected and concurrent text edits are preserved.
            let committed_exact = account.client.account_db()?.write_transaction(|| {
                let db = account.client.account_db()?;
                if db.message_is_deleted(&record.message_id)?
                    || account.client.direct_message_by_id(&record.message_id)?.is_none()
                {
                    db.remove_actor_state(&key)?;
                    return Ok::<_, SdkError>(None);
                }
                let Some(fresh_exact) = db.message_content(&record.message_id)? else {
                    db.remove_actor_state(&key)?;
                    return Ok(None);
                };
                let (fresh_id, mut fresh_content) =
                    RamfluxClient::decode_generated_inner(&fresh_exact)?;
                match fresh_content.value.as_mut() {
                    Some(g::content::Value::Message(m)) => {
                        m.media = published_msg.media;
                    }
                    Some(g::content::Value::Edit(e)) => {
                        if let Some(rep) = e.replacement.as_mut() {
                            rep.media = published_msg.media;
                        }
                    }
                    _ => {
                        db.remove_actor_state(&key)?;
                        return Ok(None);
                    }
                }
                let updated_exact =
                    RamfluxClient::encode_generated_inner(fresh_id, &fresh_content)?;
                db.replace_surface_message_content(
                    &record.conversation_id,
                    &record.message_id,
                    &updated_exact,
                )?;
                super::attachment_prepare::note_admitted(
                    &account.client,
                    &record.account_id,
                    &record.prepares,
                    &record.message_id,
                )?;
                record.uploaded = true;
                db.persist_message_actor_state(&record.message_id, &key, &record)?;
                Ok(Some(updated_exact))
            })?;
            let Some(updated_exact) = committed_exact else {
                continue;
            };
            updated_exact
        };

        let stage_res = crate::bus::own_device_copy::stage(
            &account.client,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::RawInner,
                id: &record.message_id,
                created_at: record.created_at,
                conversation: &record.conversation_id,
                body: &stage_exact,
            },
            Some(("message", &record.message_id)),
        );
        match stage_res {
            Ok(()) => {
                let _ = account.client.account_db()?.remove_actor_state(&key);
                flushed = flushed.saturating_add(1);
            }
            Err(err)
                if crate::bus::own_device_copy::is_capacity_exceeded(&err)
                    || matches!(
                        err,
                        SdkError::FreshHeadRequired { .. }
                            | SdkError::InboundPending(_)
                            | SdkError::NetworkingPending
                    ) =>
            {
                // Keep `record.uploaded = true` so the next Courier/OwnCopy pass retries staging
                // without re-uploading media segments.
                break;
            }
            Err(_) => {
                let _ = account.client.account_db()?.remove_actor_state(&key);
            }
        }
    }
    account.attachment_send.parking = prev_parking;
    if flushed > 0 {
        wake_own_sync(account);
    }
    Ok(flushed)
}

pub(super) async fn deliver_mutation(
    account: &mut LocalBusAccountState,
    prepared: &super::conversation_mutation::Prepared,
) -> Result<LocalBusDispatchResult, SdkError> {
    let identity = &prepared.identity;
    let _ = ensure_thread_if_own_notepad(&account.client, &identity.conversation_id)?;
    let event = ramflux_protocol::encode_base64url(&identity.id);
    let (_, content) = RamfluxClient::decode_generated_inner(&prepared.exact)?;
    let own_device = account.client.owned_device_identity()?;

    let mut body = json!({
        "event_id": event,
        "message_id": event,
        "conversation_id": identity.conversation_id,
        "delivery_state": "submitted",
        "deliveries": [],
    });

    match content.value.as_ref() {
        Some(g::content::Value::Edit(edit)) => {
            apply_notepad_edit(account, prepared, &own_device, &event, edit)?;
        }
        Some(g::content::Value::Delete(delete)) => {
            let (erased, bytes) =
                apply_notepad_delete(account, prepared, &own_device, &event, delete)?;
            super::object_erasure::attach(&mut body, erased, bytes);
        }
        Some(g::content::Value::Reaction(reaction)) => {
            apply_notepad_reaction(account, prepared, &own_device, &event, reaction)?;
        }
        Some(g::content::Value::Message(_)) => {
            apply_notepad_reply(account, prepared, &own_device, &event)?;
        }
        _ => return Err(refused(Code::InvalidArgument, "unsupported notepad mutation")),
    }

    wake_own_sync(account);
    tokio::task::yield_now().await;
    Ok(local_bus_ok(body))
}

fn apply_notepad_edit(
    account: &LocalBusAccountState,
    prepared: &super::conversation_mutation::Prepared,
    own_device: &ramflux_crypto::RootQualifiedDeviceRef,
    event: &str,
    edit: &g::Edit,
) -> Result<(), SdkError> {
    let target_id = edit
        .target
        .as_ref()
        .map(|t| ramflux_protocol::encode_base64url(&t.id))
        .ok_or_else(|| refused(Code::InvalidArgument, "edit target missing"))?;
    let synthetic_entry = local_inbox_entry(account, event, prepared.created_at)?;
    account.client.account_db()?.write_transaction(|| {
        account.client.apply_generated_edit_authorized(
            crate::client::message_mutations::EditContext {
                entry: &synthetic_entry,
                source: own_device,
                imported: None,
                own_sent: false,
                author_submit: true,
            },
            &prepared.identity.conversation_id,
            &prepared.exact,
            None,
        )?;
        account.client.journal_generated_receive_updates(&prepared.exact)
    })?;
    let _ = crate::bus::own_device_copy::stage(
        &account.client,
        OwnMessageInput {
            payload_kind: OwnPayloadKind::RawInner,
            id: event,
            created_at: prepared.created_at,
            conversation: &prepared.identity.conversation_id,
            body: &prepared.exact,
        },
        Some(("message", &target_id)),
    );
    Ok(())
}

fn apply_notepad_delete(
    account: &LocalBusAccountState,
    prepared: &super::conversation_mutation::Prepared,
    own_device: &ramflux_crypto::RootQualifiedDeviceRef,
    event: &str,
    delete: &g::Delete,
) -> Result<(bool, u64), SdkError> {
    let target_id = delete
        .targets
        .first()
        .map(|t| ramflux_protocol::encode_base64url(&t.id))
        .ok_or_else(|| refused(Code::InvalidArgument, "delete target missing"))?;
    let counts = account.client.account_db()?.write_transaction(|| {
        let db = account.client.account_db()?;
        let preview = super::object_erasure::preview(db, &target_id)?;
        account.client.apply_generated_delete_authorized(
            own_device,
            &prepared.identity,
            &prepared.identity.conversation_id,
            delete,
        )?;
        let counts = super::object_erasure::confirm(db, &preview)?;
        account.client.journal_generated_receive_updates(&prepared.exact)?;
        Ok::<_, SdkError>(counts)
    })?;
    let _ = crate::bus::own_device_copy::stage(
        &account.client,
        OwnMessageInput {
            payload_kind: OwnPayloadKind::RawInner,
            id: event,
            created_at: prepared.created_at,
            conversation: &prepared.identity.conversation_id,
            body: &prepared.exact,
        },
        None,
    );
    Ok(counts)
}

fn apply_notepad_reaction(
    account: &LocalBusAccountState,
    prepared: &super::conversation_mutation::Prepared,
    own_device: &ramflux_crypto::RootQualifiedDeviceRef,
    event: &str,
    reaction: &g::Reaction,
) -> Result<(), SdkError> {
    let target_id = reaction
        .target
        .as_ref()
        .map(|t| ramflux_protocol::encode_base64url(&t.id))
        .ok_or_else(|| refused(Code::InvalidArgument, "reaction target missing"))?;
    account.client.account_db()?.write_transaction(|| {
        account.client.apply_generated_reaction_authorized(
            own_device,
            &prepared.identity,
            &prepared.identity.conversation_id,
            reaction,
        )?;
        account.client.journal_generated_receive_updates(&prepared.exact)
    })?;
    let _ = crate::bus::own_device_copy::stage(
        &account.client,
        OwnMessageInput {
            payload_kind: OwnPayloadKind::RawInner,
            id: event,
            created_at: prepared.created_at,
            conversation: &prepared.identity.conversation_id,
            body: &prepared.exact,
        },
        Some(("message", &target_id)),
    );
    Ok(())
}

fn apply_notepad_reply(
    account: &LocalBusAccountState,
    prepared: &super::conversation_mutation::Prepared,
    own_device: &ramflux_crypto::RootQualifiedDeviceRef,
    event: &str,
) -> Result<(), SdkError> {
    let own_anchor = own_device.root_commitment().to_owned();
    let principal = account.client.direct_local_principal()?;
    let message = GatewayDirectMessage {
        conversation_id: prepared.identity.conversation_id.clone(),
        message_id: event.to_owned(),
        envelope_id: ramflux_crypto::blake3_256_base64url(
            "ramflux.notepad.reply.envelope.v1",
            &ramflux_protocol::canonical_json_bytes(&(event, &own_anchor))?,
        ),
        source_principal_id: principal,
        sender_id: own_device.device_id().to_owned(),
        recipient_device_id: Some(own_device.device_id().to_owned()),
        recipient_principal_commitment: Some(own_anchor),
        target_delivery_id: account.target_delivery_id.clone(),
        encrypted_body: Vec::new(),
        created_at: prepared.created_at,
        ttl: account.client.content_ttl()?,
    };
    account.client.account_db()?.write_transaction(|| {
        account.client.project_authored_message(&message, &prepared.exact, &[])?;
        let _ =
            account.client.account_db()?.unhide_conversation(&prepared.identity.conversation_id)?;
        Ok::<_, SdkError>(())
    })?;
    let _ = crate::bus::own_device_copy::stage(
        &account.client,
        OwnMessageInput {
            payload_kind: OwnPayloadKind::RawInner,
            id: event,
            created_at: prepared.created_at,
            conversation: &prepared.identity.conversation_id,
            body: &prepared.exact,
        },
        Some(("message", event)),
    );
    Ok(())
}

pub(super) async fn delete_message_everyone(
    account: &mut LocalBusAccountState,
    conversation: &str,
    message_id: &str,
    operation_id: Option<&str>,
) -> Result<LocalBusDispatchResult, SdkError> {
    let _ = ensure_thread_if_own_notepad(&account.client, conversation)?;
    let draft = account.client.authored_delete_draft(conversation, message_id, operation_id)?;
    let own_device = account.client.owned_device_identity()?;
    let own_anchor = own_device.root_commitment().to_owned();
    let principal = account.client.direct_local_principal()?;
    let mut msg = GatewayDirectMessage {
        conversation_id: conversation.to_owned(),
        message_id: draft.operation.clone(),
        envelope_id: ramflux_crypto::blake3_256_base64url(
            "ramflux.notepad.delete.envelope.v1",
            &ramflux_protocol::canonical_json_bytes(&(&draft.operation, &own_anchor))?,
        ),
        source_principal_id: principal,
        sender_id: own_device.device_id().to_owned(),
        recipient_device_id: Some(own_device.device_id().to_owned()),
        recipient_principal_commitment: Some(own_anchor),
        target_delivery_id: account.target_delivery_id.clone(),
        encrypted_body: Vec::new(),
        created_at: now_unix_timestamp(),
        ttl: account.client.content_ttl()?,
    };
    let prepared = account.client.prepare_authored_content(&mut msg, &draft.content)?;
    let event = msg.message_id.clone();
    let (identity, decoded) = RamfluxClient::decode_generated_inner(&prepared.exact)?;
    let Some(g::content::Value::Delete(delete)) = decoded.value else {
        return Err(SdkError::ReplayMismatch);
    };
    let (erased, bytes) = account.client.account_db()?.write_transaction(|| {
        let db = account.client.account_db()?;
        let preview = super::object_erasure::preview(db, message_id)?;
        account.client.apply_generated_delete_authorized(
            &own_device,
            &identity,
            conversation,
            &delete,
        )?;
        let counts = super::object_erasure::confirm(db, &preview)?;
        account.client.journal_generated_receive_updates(&prepared.exact)?;
        Ok::<_, SdkError>(counts)
    })?;
    let _ = crate::bus::own_device_copy::stage(
        &account.client,
        OwnMessageInput {
            payload_kind: OwnPayloadKind::RawInner,
            id: &event,
            created_at: prepared.created_at,
            conversation,
            body: &prepared.exact,
        },
        None,
    );
    wake_own_sync(account);
    tokio::task::yield_now().await;
    let raw_id = ramflux_protocol::decode_base64url(&event)
        .map_err(|_| refused(Code::Internal, "delete event id invalid"))?;
    let tombstone = g::identity::delete_tombstone(&raw_id)
        .map_err(|_| refused(Code::Internal, "delete tombstone invalid"))?;
    let mut response = json!({
        "conversation_id": conversation,
        "message_id": message_id,
        "delete_scope": "everyone",
        "delete_event_id": event,
        "tombstone_id": ramflux_protocol::encode_base64url(tombstone),
        "submitted_recipients": 0,
    });
    super::object_erasure::attach(&mut response, erased, bytes);
    Ok(local_bus_ok(response))
}

pub(crate) const MLS_POST_FORWARD_TAG: &[u8; 16] = b"ramflux.mls.post";

struct ResolvedSaveSource {
    kind: &'static str,
    conversation_id: String,
    message_id: String,
    ref_id_32: [u8; 32],
    author_anchor: String,
    author_principal_id: Option<String>,
    default_display_label: Option<String>,
    group_id: Option<String>,
    text: String,
    prepares: Vec<String>,
}

pub(super) async fn save_to_notepad(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let operation = request
        .operation_id
        .as_deref()
        .filter(|key| !key.is_empty() && key.len() <= 256)
        .ok_or_else(|| {
            refused(Code::InvalidArgument, "conversation.save_to_notepad requires operation_id")
        })?;
    let intent = parse_save_intent(&request.body)?;
    validate_optional_text(intent.source_label.as_deref(), 256, "source_label")?;
    validate_optional_text(intent.note_prefix.as_deref(), 16_384, "note_prefix")?;

    let account = local_bus_account_mut(state, &account_id)?;
    super::conversation_send::replay_identity_refusal(
        account.client.account_db()?,
        operation,
        &request.body,
    )?;
    super::conversation_send::reserve_intent(&account.client, operation, &request.body)?;
    if let Some(replayed) = send_reconcile::replay(&account.client, operation)? {
        return Ok(local_bus_ok(replayed));
    }

    let notepad_id = account.client.ensure_notepad_conversation_record()?;
    let thread = account
        .client
        .account_db()?
        .client_record("conversation", &notepad_id)?
        .ok_or_else(|| refused(Code::Internal, "notepad conversation record missing"))?;
    let principal = account.client.direct_local_principal()?;
    let sender = account.client.owned_device_identity()?.device_id().to_owned();
    let client_message_id = send_reconcile::client_message_id(&account_id, operation)?;

    let resolved =
        resolve_save_source(account, &account_id, operation, &notepad_id, &intent).await?;
    let effective_source_label = resolve_effective_source_label(
        intent.source_label.as_deref(),
        intent.include_source_label,
        resolved.default_display_label.as_deref(),
        resolved.author_principal_id.as_deref(),
    );
    let formatted_text = format_saved_note_text(
        &resolved.text,
        intent.note_prefix.as_deref(),
        !resolved.prepares.is_empty(),
    )?;
    let (content, media_count, offline_deferred_media) = build_saved_notepad_content(
        account,
        super::attachment_prepare::PrepareSend {
            prepares: &resolved.prepares,
            caption: &formatted_text,
            message_id: &client_message_id,
            operation,
            thread: &thread,
            principal: &principal,
            account_id: &account_id,
            conversation_id: &notepad_id,
        },
        &resolved,
        effective_source_label.clone(),
    )
    .await?;

    let mut sent = finish_notepad_send(
        account,
        NotepadSendInput {
            conversation_id: &notepad_id,
            operation,
            client_message_id: &client_message_id,
            principal: &principal,
            sender: &sender,
            account_id: &account_id,
            prepares: &resolved.prepares,
            content: &content,
            offline_deferred_media,
        },
    )
    .await?;

    attach_saved_source_fields(
        &mut sent.response_body,
        &notepad_id,
        media_count,
        &resolved,
        effective_source_label.as_deref(),
    );
    send_reconcile::complete(&account.client, operation, &sent.response_body)?;
    Ok(sent)
}

async fn build_saved_notepad_content(
    account: &mut LocalBusAccountState,
    prepare_send: super::attachment_prepare::PrepareSend<'_>,
    resolved: &ResolvedSaveSource,
    effective_source_label: Option<String>,
) -> Result<(g::Content, usize, bool), SdkError> {
    let (mut content, offline_deferred_media) =
        prepare_notepad_content_online_or_offline(account, prepare_send, &[]).await?;
    if let Some(g::content::Value::Message(ref mut msg)) = content.value {
        msg.forward = Some(g::Forward {
            original: Some(g::MessageRef {
                id: resolved.ref_id_32.to_vec(),
                conversation_id: resolved.conversation_id.clone(),
                author_anchor: resolved.author_anchor.clone(),
            }),
            original_display_name: effective_source_label,
            origin_assertion: Vec::new(),
        });
    }
    let media_count = match content.value.as_ref() {
        Some(g::content::Value::Message(m)) => m.media.len(),
        _ => 0,
    };
    Ok((content, media_count, offline_deferred_media))
}

fn attach_saved_source_fields(
    response_body: &mut Value,
    notepad_id: &str,
    media_count: usize,
    resolved: &ResolvedSaveSource,
    effective_source_label: Option<&str>,
) {
    response_body["saved"] = json!(true);
    response_body["notepad_id"] = json!(notepad_id);
    response_body["kind"] = json!(if media_count > 0 { "attachment" } else { "text" });
    response_body["media_count"] = json!(media_count);
    response_body["source_kind"] = json!(resolved.kind);
    response_body["source_label"] = json!(effective_source_label);
    let source_obj = json!({
        "kind": resolved.kind,
        "conversation_id": resolved.conversation_id,
        "message_id": resolved.message_id,
        "author_anchor": resolved.author_anchor,
        "author_principal_id": resolved.author_principal_id,
        "group_id": resolved.group_id,
        "label": effective_source_label,
        "source_label": effective_source_label,
    });
    response_body["source"] = source_obj.clone();
    response_body["saved_from"] = source_obj;
}

fn validate_optional_text(
    value: Option<&str>,
    max_bytes: usize,
    field: &str,
) -> Result<(), SdkError> {
    if let Some(text) = value
        && (text.len() > max_bytes || text.chars().any(|c| c == '\0'))
    {
        return Err(refused(Code::InvalidArgument, &format!("{field} exceeds bounds")));
    }
    Ok(())
}

fn bound_256(text: &str) -> String {
    if text.len() <= 256 {
        return text.to_owned();
    }
    let mut end = 256;
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or("").to_owned()
}

fn resolve_effective_source_label(
    explicit_label: Option<&str>,
    include_source_label: Option<bool>,
    default_display: Option<&str>,
    author_principal: Option<&str>,
) -> Option<String> {
    if let Some(label) = explicit_label.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(bound_256(label));
    }
    if include_source_label == Some(false) {
        return None;
    }
    default_display
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| author_principal.map(str::trim).filter(|s| !s.is_empty()))
        .map(bound_256)
}

fn format_saved_note_text(
    original_text: &str,
    note_prefix: Option<&str>,
    has_media: bool,
) -> Result<String, SdkError> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(prefix) = note_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(prefix.to_owned());
    }
    if !original_text.is_empty() {
        parts.push(original_text.to_owned());
    }
    let joined = parts.join("\n");
    if joined.is_empty() && !has_media {
        return Err(refused(Code::InvalidArgument, "source message has no savable text or media"));
    }
    if joined.len() > 64 * 1024 {
        return Err(refused(Code::InvalidArgument, "saved note exceeds 64 KiB text limit"));
    }
    Ok(joined)
}

async fn resolve_save_source(
    account: &mut LocalBusAccountState,
    account_id: &str,
    operation_id: &str,
    notepad_id: &str,
    intent: &SaveToNotepadIntent,
) -> Result<ResolvedSaveSource, SdkError> {
    let group_id_raw = intent.group_id.as_deref().filter(|s| !s.is_empty()).or_else(|| {
        intent
            .source_conversation_id
            .as_deref()
            .and_then(|cid| cid.strip_prefix("mls:"))
            .filter(|s| !s.is_empty())
    });

    if let Some(gid_str) = group_id_raw {
        return resolve_group_save_source(
            account,
            account_id,
            operation_id,
            notepad_id,
            gid_str,
            intent,
        )
        .await;
    }
    resolve_direct_save_source(account, account_id, operation_id, notepad_id, intent).await
}

async fn resolve_group_save_source(
    account: &mut LocalBusAccountState,
    account_id: &str,
    operation_id: &str,
    notepad_id: &str,
    gid_str: &str,
    intent: &SaveToNotepadIntent,
) -> Result<ResolvedSaveSource, SdkError> {
    let post_str = intent
        .post_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| intent.source_message_id.as_deref().filter(|s| !s.is_empty()))
        .ok_or_else(|| refused(Code::InvalidArgument, "post_id or source_message_id required"))?;
    let raw_group = crate::mls::group::parse_id(gid_str)
        .map_err(|_| refused(Code::InvalidArgument, "invalid group_id"))?;
    let raw_post = crate::mls::group::parse_id16(post_str)
        .map_err(|_| refused(Code::InvalidArgument, "invalid post_id"))?;
    let group_b64 = crate::mls::group::b64_id(&raw_group);
    let post_b64 = crate::mls::group::b64_id(&raw_post);
    let (body, author_anchor, attachments, state, group_title) = {
        let db = account.client.account_db()?;
        let store = GroupStore::open(db.mls_kv());
        let group_title =
            store.group(&raw_group)?.map(|g| g.name).filter(|name| !name.trim().is_empty());
        let row = store
            .visible_history(&raw_group)?
            .into_iter()
            .find(|row| row.post_id == post_b64 || row.post_id == post_str)
            .ok_or_else(|| refused(Code::TargetNotFound, "group post not found"))?;
        (row.body, row.author_anchor, row.attachments, row.state, group_title)
    };
    if state == "deleted" {
        return Err(refused(Code::TargetDeleted, "group post was deleted"));
    }
    let effective_anchor = if author_anchor.is_empty() {
        account.client.own_account_anchor()?
    } else {
        author_anchor.clone()
    };
    let author_principal = crate::client::recipient_home::principal_for_commitment(
        &account.client,
        &effective_anchor,
    )?
    .or_else(|| (!author_anchor.is_empty()).then_some(author_anchor));
    let mut ref_id_32 = [0u8; 32];
    if let Some(prefix) = ref_id_32.get_mut(..16) {
        prefix.copy_from_slice(&raw_post);
    }
    if let Some(suffix) = ref_id_32.get_mut(16..32) {
        suffix.copy_from_slice(MLS_POST_FORWARD_TAG);
    }
    let prepares = notepad_copy::copy_group_media_to_notepad_prepares(
        account,
        notepad_copy::GroupMediaCopyInput {
            account_id,
            operation_id,
            notepad_id,
            group: &raw_group,
            post: &raw_post,
            files: &attachments,
        },
    )
    .await?;
    Ok(ResolvedSaveSource {
        kind: "group",
        conversation_id: format!("mls:{group_b64}"),
        message_id: post_b64,
        ref_id_32,
        author_anchor: effective_anchor,
        author_principal_id: author_principal,
        default_display_label: group_title,
        group_id: Some(group_b64),
        text: body,
        prepares,
    })
}

async fn resolve_direct_save_source(
    account: &mut LocalBusAccountState,
    account_id: &str,
    operation_id: &str,
    notepad_id: &str,
    intent: &SaveToNotepadIntent,
) -> Result<ResolvedSaveSource, SdkError> {
    let source_cid = intent
        .source_conversation_id
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or_else(|| refused(Code::InvalidArgument, "source_conversation_id required"))?;
    let raw_mid = intent
        .source_message_id
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or_else(|| refused(Code::InvalidArgument, "source_message_id required"))?;
    let resolved_mid = account.client.resolve_authored_message_id(source_cid, raw_mid)?;
    let (message_proto, author_anchor, author_principal, default_display, source_kind, ref_id_32) =
        load_direct_save_source_facts(&account.client, source_cid, raw_mid, &resolved_mid)?;
    let prepares = notepad_copy::copy_dm_media_to_notepad_prepares(
        account,
        account_id,
        operation_id,
        notepad_id,
        &resolved_mid,
        &message_proto.media,
    )
    .await?;
    Ok(ResolvedSaveSource {
        kind: source_kind,
        conversation_id: source_cid.to_owned(),
        message_id: resolved_mid,
        ref_id_32,
        author_anchor,
        author_principal_id: author_principal,
        default_display_label: default_display,
        group_id: None,
        text: message_proto.text,
        prepares,
    })
}

type DirectSaveFacts = (g::Message, String, Option<String>, Option<String>, &'static str, [u8; 32]);

fn load_direct_save_source_facts(
    client: &RamfluxClient,
    source_cid: &str,
    raw_mid: &str,
    resolved_mid: &str,
) -> Result<DirectSaveFacts, SdkError> {
    let db = client.account_db()?;
    if db.message_is_deleted(resolved_mid)? || db.message_is_deleted(raw_mid)? {
        return Err(refused(Code::TargetDeleted, "source message was deleted"));
    }
    let row = client
        .direct_message_by_id(resolved_mid)?
        .filter(|r| r.conversation_id == source_cid)
        .ok_or_else(|| refused(Code::TargetNotFound, "source message not found in conversation"))?;
    let exact = db
        .message_content(resolved_mid)?
        .ok_or_else(|| refused(Code::TargetNotFound, "source message content unavailable"))?;
    let (identity, decoded) = RamfluxClient::decode_generated_inner(&exact)?;
    let msg = match decoded.value {
        Some(g::content::Value::Message(m)) => m,
        Some(g::content::Value::Edit(e)) => e
            .replacement
            .ok_or_else(|| refused(Code::InvalidArgument, "edited message replacement missing"))?,
        _ => {
            return Err(refused(
                Code::InvalidArgument,
                "source item is not a savable chat or media message",
            ));
        }
    };
    let own_anchor = client.own_account_anchor()?;
    let author_anchor = identity
        .author
        .as_ref()
        .map(|a| a.account_anchor.clone())
        .filter(|a| !a.is_empty())
        .unwrap_or(own_anchor);
    let author_principal = if row.is_own {
        client.direct_local_principal().ok()
    } else {
        crate::client::recipient_home::principal_for_commitment(client, &author_anchor)?
            .or_else(|| Some(row.sender_id).filter(|s| !s.is_empty()))
    };
    let default_display = lookup_author_display(client, db, author_principal.as_deref());
    let ref_id_32: [u8; 32] = match <[u8; 32]>::try_from(identity.id.as_slice()) {
        Ok(arr) => arr,
        Err(_) => ramflux_crypto::blake3_256(
            "ramflux.notepad.source-ref.v1",
            &ramflux_protocol::canonical_json_bytes(&(source_cid, resolved_mid))?,
        ),
    };
    let kind = classify_direct_source_kind(client, source_cid, &author_anchor);
    Ok((msg, author_anchor, author_principal, default_display, kind, ref_id_32))
}

fn lookup_author_display(
    client: &RamfluxClient,
    db: &ramflux_storage::AccountDb,
    principal: Option<&str>,
) -> Option<String> {
    let p = principal?;
    db.client_record("contact", p)
        .ok()
        .flatten()
        .and_then(|rec| rec.get("display_name").and_then(Value::as_str).map(str::to_owned))
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            db.client_record("identity", p)
                .ok()
                .flatten()
                .and_then(|rec| rec.get("display_name").and_then(Value::as_str).map(str::to_owned))
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            client
                .read_profile_facts(p)
                .map(|facts| facts.profile.display_name.clone())
                .filter(|s| !s.trim().is_empty())
        })
}

fn classify_direct_source_kind(
    client: &RamfluxClient,
    conversation_id: &str,
    author_anchor: &str,
) -> &'static str {
    if g::dm_scope::is_notepad_id(conversation_id) {
        return "notepad";
    }
    if client
        .verified_classification_for_anchor(author_anchor)
        .ok()
        .and_then(crate::VerifiedClassification::as_flag)
        == Some(true)
    {
        return "agent";
    }
    if let Ok(conv) = crate::bus::read_model::row(client, "conversation", conversation_id)
        && conv.get("peer_kind").and_then(Value::as_str) == Some("agent")
    {
        return "agent";
    }
    if let Ok(db) = client.account_db()
        && let Ok(Some(rec)) = db.client_record("conversation", conversation_id)
        && rec.get("peer_kind").and_then(Value::as_str) == Some("agent")
    {
        return "agent";
    }
    "direct"
}

fn local_inbox_entry(
    account: &LocalBusAccountState,
    envelope_id: &str,
    created_at: i64,
) -> Result<GatewayInboxEntry, SdkError> {
    Ok(GatewayInboxEntry {
        inbox_seq: 0,
        target_delivery_id: account.target_delivery_id.clone(),
        forwarded: false,
        envelope: ramflux_protocol::Envelope {
            schema: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
            version: 2,
            domain: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
            ext: ramflux_protocol::Ext::default(),
            signed: ramflux_protocol::SignedFields {
                signing_key_id: "local-notepad".into(),
                signature_alg: ramflux_protocol::SignatureAlg::Ed25519,
                signature: "local-notepad".into(),
            },
            envelope_id: envelope_id.to_owned(),
            source_principal_id: account.gateway_config.principal_id.clone(),
            source_device_id: account.gateway_config.device_id.clone(),
            target_delivery_id: account.target_delivery_id.clone(),
            routing_set_id: None,
            delivery_class: ramflux_protocol::DeliveryClass::Message,
            priority: ramflux_protocol::Priority::Normal,
            ttl: account.client.content_ttl()?,
            created_at,
            encrypted_payload: String::new(),
            payload_hash: String::new(),
            delivery_mode: Some("durable".into()),
            collapse_tag: None,
            report_commitment: None,
        },
    })
}

fn wake_own_sync(account: &LocalBusAccountState) {
    if let Some(conn) = &account.connection {
        conn.wake_couriers();
    }
}
