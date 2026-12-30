// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! SDK-owned mutation intents, durable event identity and exact retry payloads.
use crate::bindings::{AdapterError, GeneratedErrorCode as Code};
use crate::client::message_mutations::{ConversationKind, StoredTarget};
use crate::prelude::*;
use ramflux_protocol::message as g;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    conversation_id: String,
    message_id: String,
    text: Option<String>,
    token: Option<String>,
    #[serde(default)]
    remove: bool,
    scope: Option<String>,
    /// Observed base revision. Required on `conversation.edit`. A mismatch, or a
    /// base another local edit has already reserved, is `edit_conflict`.
    #[serde(default)]
    expected_revision: Option<u64>,
}
#[derive(Deserialize, Serialize)]
struct EditReservation {
    base: u64,
    next: u64,
    owner: String,
    expires_at: i64,
}
impl Drop for Intent {
    fn drop(&mut self) {
        self.text.zeroize();
        self.token.zeroize();
    }
}
#[derive(Deserialize, Serialize)]
pub(crate) struct Prepared {
    fingerprint: String,
    pub(crate) journal_key: String,
    expires_at: i64,
    pub(crate) identity: g::EventIdentity,
    pub(crate) created_at: i64,
    pub(crate) ttl: u32,
    pub(crate) exact: Vec<u8>,
    pub(crate) wire: Vec<u8>,
}
impl Drop for Prepared {
    fn drop(&mut self) {
        self.exact.zeroize();
        self.wire.zeroize();
    }
}
fn refused(code: Code, reason: &str) -> SdkError {
    AdapterError::new(code, reason).into()
}

pub(super) async fn dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account = local_bus_account_mut(state, request_account_id(request)?)?;
    if request.method == "conversation.delete"
        && let Some(id) = request.body["conversation_id"].as_str()
        && let Some(row) = account.client.open_conversation(id)?
        && crate::reach_grants::permission(
            account.client.account_db()?,
            &account.principal_commitment,
            &row.peer_root,
        )?
        .is_some()
    {
        // Validate the mutation before changing the owner's reach row.
        prepare(&account.client, request)?;
        super::contact_requests::grant_change(account, &row.peer_root, None, id).await?;
    }
    Box::pin(execute(request, account))
        .await
        .map_err(|error| SdkError::from(AdapterError::from_sdk(&error)))
}

pub(crate) async fn execute(
    request: &LocalBusFrame,
    account: &mut LocalBusAccountState,
) -> Result<LocalBusDispatchResult, SdkError> {
    super::conversation_journal::prune(&account.client, now_unix_timestamp())?;
    let operation = request
        .operation_id
        .as_deref()
        .filter(|v| !v.is_empty() && v.len() <= 256)
        .ok_or_else(|| refused(Code::InvalidArgument, "operation_id required"))?;
    super::conversation_security::gate_mutation(account, request, operation)?;
    let journal_key = super::conversation_journal::key(operation);
    let canonical =
        Zeroizing::new(ramflux_protocol::canonical_json_bytes(&(&request.method, &request.body))?);
    let fingerprint =
        ramflux_crypto::blake3_256_base64url("ramflux.conversation.intent.v1", &canonical);
    if let Some(receipt) = super::conversation_journal::load(&account.client, &journal_key)? {
        if receipt.fingerprint != fingerprint {
            return Err(refused(Code::InvalidArgument, "operation_id reused"));
        }
        if let Some(terminal) = receipt.terminal {
            return Ok(local_bus_ok(terminal));
        }
        if !account.client.account_db()?.actor_state_exists(
            &journal_key.replace("conversation-operation/", "conversation-intent/"),
        )? {
            let response = serde_json::json!({"event_id":ramflux_protocol::encode_base64url(&receipt.identity.id),"conversation_id":receipt.identity.conversation_id,"delivery_state":"failed","retired":true,"reconcile_required":true,"effects":"unknown","accepted_targets":receipt.accepted});
            super::conversation_journal::terminal(&account.client, &journal_key, &response)?;
            return Ok(local_bus_ok(response));
        }
    }
    if let Some(early) = try_cancel_preseal_delete(account, request, &journal_key, &fingerprint)? {
        return Ok(early);
    }
    let prepared = prepare(&account.client, request)?;
    let event = ramflux_protocol::encode_base64url(&prepared.identity.id);
    let (_, content) = RamfluxClient::decode_generated_inner(&prepared.exact)?;
    if let Some(g::content::Value::Delete(delete)) = content.value
        && delete.scope == g::DeleteScope::Local as i32
    {
        let raw_message_id = request.body["message_id"]
            .as_str()
            .filter(|message_id| !message_id.is_empty())
            .ok_or_else(|| refused(Code::InvalidArgument, "message_id required"))?;
        let message_id = account
            .client
            .resolve_authored_message_id(&prepared.identity.conversation_id, raw_message_id)?;
        let preview = super::object_erasure::preview(account.client.account_db()?, &message_id)?;
        let response = account.client.account_db()?.write_transaction(|| {
            account.client.apply_generated_delete_authorized(
                &account.client.owned_device_identity()?,
                &prepared.identity,
                &prepared.identity.conversation_id,
                &delete,
            )?;
            let (erased, bytes) =
                super::object_erasure::confirm(account.client.account_db()?, &preview)?;
            let mut response = serde_json::json!({"event_id":event,"message_id":request.body["message_id"],"conversation_id":prepared.identity.conversation_id,"delivery_state":"local","deliveries":[]});
            super::object_erasure::attach(&mut response, erased, bytes);
            super::conversation_journal::terminal(
                &account.client,
                &prepared.journal_key,
                &response,
            )?;
            Ok::<_, SdkError>(response)
        })?;
        return Ok(local_bus_ok(response));
    }

    let mut response = Box::pin(super::conversation_delivery::send(account, &prepared))
        .await
        .map_err(|error| SdkError::from(AdapterError::from_sdk(&error)))?;
    if request.method == "conversation.reply" {
        let _ =
            account.client.account_db()?.unhide_conversation(&prepared.identity.conversation_id)?;
    }
    response.response_body["event_id"] = serde_json::json!(event);
    response.response_body["target_message_id"] = request.body["message_id"].clone();
    if response.response_body["delivery_state"] == "submitted" {
        super::conversation_journal::terminal(
            &account.client,
            &prepared.journal_key,
            &response.response_body,
        )?;
        account.client.account_db()?.remove_actor_state(
            &prepared.journal_key.replace("conversation-operation/", "conversation-intent/"),
        )?;
    }
    Ok(response)
}

pub(crate) fn prepare(
    client: &RamfluxClient,
    request: &LocalBusFrame,
) -> Result<Prepared, SdkError> {
    let intent: Intent = serde_json::from_value(request.body.clone())
        .map_err(|_| refused(Code::InvalidArgument, "invalid conversation mutation fields"))?;
    validate_intent(&request.method, &intent)?;
    let operation = request
        .operation_id
        .as_deref()
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .ok_or_else(|| refused(Code::InvalidArgument, "operation_id is required"))?;
    let key = format!(
        "conversation-intent/{}",
        ramflux_crypto::blake3_256_base64url(
            "ramflux.conversation.operation.v1",
            operation.as_bytes()
        )
    );
    let canonical =
        Zeroizing::new(ramflux_protocol::canonical_json_bytes(&(&request.method, &request.body))?);
    let fingerprint =
        ramflux_crypto::blake3_256_base64url("ramflux.conversation.intent.v1", &canonical);
    let journal_key = super::conversation_journal::key(operation);
    let db = client.account_db()?;
    db.write_transaction(|| {
        super::conversation_journal::prune(client, now_unix_timestamp())?;
        if let Some(receipt) = super::conversation_journal::load(client, &journal_key)? {
            if receipt.fingerprint != fingerprint {
                return Err(refused(Code::InvalidArgument, "operation_id reused"));
            }
            if !db.actor_state_exists(&key)? {
                return Err(refused(
                    Code::TargetDeleted,
                    "private pending payload retired; reconcile retained identity",
                ));
            }
        } else {
            super::conversation_journal::capacity(client, super::conversation_journal::PREFIX)?;
        }
        if let Some(prepared) = db.load_actor_state::<Prepared>(&key)? {
            if prepared.fingerprint != fingerprint {
                return Err(refused(
                    Code::InvalidArgument,
                    "operation_id was reused for a different intent",
                ));
            }
            return Ok(prepared);
        }
        let (identity, exact, wire) = encode_intent(client, request, &intent, &key)?;
        let expires_at = super::conversation_journal::expiry(client, now_unix_timestamp())?;
        let prepared = Prepared {
            fingerprint: fingerprint.clone(),
            journal_key: journal_key.clone(),
            expires_at,
            identity,
            created_at: now_unix_timestamp(),
            ttl: client.content_ttl()?,
            exact,
            wire,
        };
        let receipt = super::conversation_journal::Receipt {
            completed_at: None,
            fingerprint,
            identity: prepared.identity.clone(),
            accepted: BTreeSet::new(),
            terminal: None,
            expires_at: super::conversation_journal::expiry(client, now_unix_timestamp())?,
        };
        super::conversation_journal::save(client, &journal_key, &receipt)?;
        let resolved_id =
            client.resolve_authored_message_id(&intent.conversation_id, &intent.message_id)?;
        // Private replacement text follows its target's erasure ownership.
        db.persist_message_actor_state(&resolved_id, &key, &prepared)?;
        // Authorization has succeeded and the exact delete intent is durable with
        // retirement, even if routing fails or the process dies before submission.
        if request.method == "conversation.delete" && intent.scope.as_deref() == Some("everyone") {
            crate::attachment_send::request_delete(
                db,
                &resolved_id,
                crate::attachment_send::unix_now()?,
            )?;
        }
        Ok(prepared)
    })
}

fn encode_intent(
    client: &RamfluxClient,
    request: &LocalBusFrame,
    intent: &Intent,
    owner: &str,
) -> Result<(g::EventIdentity, Vec<u8>, Vec<u8>), SdkError> {
    let Target { reference: target, stored } = target(client, intent)?;
    // Reserve before allocating an event id, inside prepare's write transaction
    // and before `submit_envelope`. A second local edit of this base fails here.
    if request.method == "conversation.edit" {
        claim_edit_revision(client, intent, edit_revision(&stored)?, owner)?;
    }
    let mut content = content(client, &request.method, intent, &target, &stored)?;
    RamfluxClient::prepare_generated_revision(&mut content)?;
    g::validation::validate_content(&content)
        .map_err(|_| refused(Code::InvalidArgument, "invalid generated mutation content"))?;
    let identity = client.allocate_generated_identity(
        &intent.conversation_id,
        u64::try_from(now_unix_timestamp()).unwrap_or(0).saturating_mul(1000),
        false,
    )?;
    match content.value.as_mut() {
        Some(g::content::Value::Reaction(reaction)) => {
            reaction.operation_id.clone_from(&identity.id);
        }
        Some(g::content::Value::Delete(delete)) => {
            delete.tombstone_id = g::identity::delete_tombstone(&identity.id)
                .map_err(|_| refused(Code::InvalidArgument, "invalid tombstone identity"))?
                .to_vec();
        }
        _ => {}
    }
    g::validation::validate_content(&content)
        .map_err(|_| refused(Code::InvalidArgument, "invalid finalized mutation content"))?;
    let exact = RamfluxClient::encode_generated_inner(identity.clone(), &content)?;
    let wire = exact.clone();
    Ok((identity, exact, wire))
}

fn validate_intent(method: &str, intent: &Intent) -> Result<(), SdkError> {
    let text =
        intent.text.as_deref().is_some_and(|text| !text.is_empty() && text.len() <= 64 * 1024);
    let valid = match method {
        "conversation.edit" | "conversation.reply" => {
            text && intent.token.is_none() && intent.scope.is_none() && !intent.remove
        }
        "conversation.react" => {
            intent.text.is_none()
                && intent.scope.is_none()
                && intent
                    .token
                    .as_deref()
                    .is_some_and(|token| g::validation::validate_reaction_token(token).is_ok())
        }
        "conversation.delete" => {
            intent.text.is_none()
                && intent.token.is_none()
                && !intent.remove
                && matches!(intent.scope.as_deref(), Some("local" | "everyone"))
        }
        _ => false,
    };
    if method == "conversation.edit" && intent.expected_revision.is_none() {
        return Err(refused(Code::InvalidArgument, "expected_revision is required"));
    }
    if !valid
        || intent.conversation_id.is_empty()
        || intent.conversation_id.len() > 256
        || intent.message_id.is_empty()
        || intent.message_id.len() > 256
        || (method != "conversation.edit" && intent.expected_revision.is_some())
    {
        return Err(refused(Code::InvalidArgument, "invalid conversation mutation intent"));
    }
    Ok(())
}

fn try_cancel_preseal_delete(
    account: &LocalBusAccountState,
    request: &LocalBusFrame,
    journal_key: &str,
    fingerprint: &str,
) -> Result<Option<LocalBusDispatchResult>, SdkError> {
    if request.method != "conversation.delete" {
        return Ok(None);
    }
    let intent: Intent = serde_json::from_value(request.body.clone())
        .map_err(|_| refused(Code::InvalidArgument, "invalid conversation mutation intent"))?;
    validate_intent(&request.method, &intent)?;
    let resolved =
        account.client.resolve_authored_message_id(&intent.conversation_id, &intent.message_id)?;
    if account.client.direct_message_by_id(&resolved)?.is_some() {
        return Ok(None);
    }
    super::conversation_journal::capacity(&account.client, super::conversation_journal::PREFIX)?;
    let Some((_op, _prepares)) = super::conversation_flight::cancel_preseal_by_client_message_id(
        &account.client,
        &intent.conversation_id,
        &intent.message_id,
    )?
    else {
        return Ok(None);
    };
    let scope = intent.scope.as_deref().unwrap_or("everyone");
    let raw_id = ramflux_crypto::random_32()?;
    let event = ramflux_protocol::encode_base64url(raw_id);
    let response = serde_json::json!({
        "event_id": event,
        "message_id": intent.message_id,
        "conversation_id": intent.conversation_id,
        "delivery_state": if scope == "local" { "local" } else { "submitted" },
        "deliveries": [],
    });
    let now = now_unix_timestamp();
    let expires_at = super::conversation_journal::expiry(&account.client, now)?;
    let identity = g::EventIdentity {
        id: raw_id.to_vec(),
        conversation_id: intent.conversation_id.clone(),
        ..Default::default()
    };
    super::conversation_journal::save(
        &account.client,
        journal_key,
        &super::conversation_journal::Receipt {
            fingerprint: fingerprint.to_owned(),
            identity,
            accepted: BTreeSet::new(),
            terminal: Some(response.clone()),
            expires_at,
            completed_at: Some(now),
        },
    )?;
    Ok(Some(local_bus_ok(response)))
}

struct Target {
    reference: g::MessageRef,
    stored: Zeroizing<Vec<u8>>,
}

fn target(client: &RamfluxClient, intent: &Intent) -> Result<Target, SdkError> {
    let db = client.account_db()?;
    let resolved_id =
        client.resolve_authored_message_id(&intent.conversation_id, &intent.message_id)?;
    if db.message_is_deleted(&resolved_id)? || db.message_is_deleted(&intent.message_id)? {
        return Err(refused(Code::TargetDeleted, "target was deleted"));
    }
    let row = client
        .direct_message_by_id(&resolved_id)?
        .filter(|row| row.conversation_id == intent.conversation_id)
        .ok_or_else(|| refused(Code::TargetNotFound, "target is absent from conversation"))?;
    let original = db
        .load_actor_state::<g::EventIdentity>(&format!("routed/generated-identity/{resolved_id}"))?
        .ok_or_else(|| {
            refused(Code::TargetNotFound, "authenticated target identity is unavailable")
        })?;
    g::identity::verify(&original)
        .map_err(|_| refused(Code::NotAuthorized, "invalid stored target identity"))?;
    let author = original
        .author
        .as_ref()
        .ok_or_else(|| refused(Code::NotAuthorized, "target author unavailable"))?;
    if original.conversation_id != intent.conversation_id
        || ramflux_protocol::encode_base64url(&original.id) != resolved_id
        || (row.is_own && author.account_anchor != client.own_account_anchor()?)
    {
        return Err(refused(Code::NotAuthorized, "target identity mismatch"));
    }
    let stored = db
        .message_content(&resolved_id)?
        .ok_or_else(|| refused(Code::TargetNotFound, "target content unavailable"))?;
    Ok(Target {
        reference: g::MessageRef {
            id: original.id,
            conversation_id: intent.conversation_id.clone(),
            author_anchor: author.account_anchor.clone(),
        },
        stored: Zeroizing::new(stored),
    })
}

fn content(
    client: &RamfluxClient,
    method: &str,
    intent: &Intent,
    target: &g::MessageRef,
    stored: &[u8],
) -> Result<g::Content, SdkError> {
    let own = client.owned_device_identity()?;
    let revision = edit_revision(stored)?;
    let is_notepad =
        g::dm_scope::validate_notepad(&intent.conversation_id, own.root_commitment()) == Ok(true);
    let peer_root = if is_notepad {
        None
    } else {
        client.verified_direct_participant_roots(&intent.conversation_id)?.and_then(
            |(own_root, peer_root)| {
                if target.author_anchor == own_root {
                    Some(peer_root)
                } else if target.author_anchor == peer_root {
                    Some(own_root)
                } else {
                    None
                }
            },
        )
    };
    let state = StoredTarget {
        author_root: target.author_anchor.clone(),
        peer_root,
        revision,
        tombstoned: false,
        conversation: if is_notepad { ConversationKind::OwnCopy } else { ConversationKind::Direct },
    };
    let text =
        || g::Message { text: intent.text.clone().unwrap_or_default(), ..Default::default() };
    let value = match method {
        "conversation.edit" => {
            RamfluxClient::authorize_generated_edit(own.root_commitment(), &state)
                .map_err(|_| refused(Code::NotAuthorized, "edit requires original author"))?;
            refuse_stale_expected(intent, revision)?;
            let revision = revision
                .checked_add(1)
                .ok_or_else(|| refused(Code::InvalidArgument, "edit revision exhausted"))?;
            let digest = crate::client::message_mutations::previous_content_digest(target, stored)?;
            let mut replacement = text();
            if is_notepad
                && let Ok((_, existing_inner)) = RamfluxClient::decode_generated_inner(stored)
            {
                let prior_forward = match existing_inner.value {
                    Some(g::content::Value::Message(m)) => m.forward,
                    Some(g::content::Value::Edit(e)) => e.replacement.and_then(|m| m.forward),
                    _ => None,
                };
                if prior_forward.is_some() {
                    replacement.forward = prior_forward;
                }
            }
            g::content::Value::Edit(g::Edit {
                target: Some(target.clone()),
                revision,
                previous_content_digest: digest.to_vec(),
                replacement: Some(replacement),
            })
        }
        "conversation.reply" => {
            g::content::Value::Message(g::Message { reply_to: Some(target.clone()), ..text() })
        }
        "conversation.react" => {
            RamfluxClient::authorize_generated_reaction(&state)?;
            g::content::Value::Reaction(g::Reaction {
                target: Some(target.clone()),
                token: intent.token.clone().unwrap_or_default(),
                remove: intent.remove,
                operation_id: vec![1; 32],
            })
        }
        "conversation.delete" => {
            let scope = if intent.scope.as_deref() == Some("local") {
                g::DeleteScope::Local
            } else {
                g::DeleteScope::Everyone
            };
            RamfluxClient::authorize_generated_delete(own.root_commitment(), &state, scope)
                .map_err(|_| refused(Code::NotAuthorized, "delete scope is not authorized"))?;
            g::content::Value::Delete(g::Delete {
                targets: vec![target.clone()],
                scope: scope as i32,
                tombstone_id: vec![1; 32],
            })
        }
        _ => return Err(refused(Code::InvalidArgument, "unsupported conversation operation")),
    };
    Ok(g::Content { value: Some(value) })
}

fn edit_revision(stored: &[u8]) -> Result<u64, SdkError> {
    let (_, current) = RamfluxClient::decode_generated_inner(stored)?;
    Ok(match current.value {
        Some(g::content::Value::Edit(edit)) => edit.revision,
        _ => 0,
    })
}

/// `expected_revision` is the base the caller observed. The acceptable write is
/// one past the stored revision; anything else is a typed conflict and is not sent.
fn refuse_stale_expected(intent: &Intent, stored: u64) -> Result<(), SdkError> {
    let expected = intent
        .expected_revision
        .ok_or_else(|| refused(Code::InvalidArgument, "expected_revision is required"))?;
    if expected == stored {
        return Ok(());
    }
    let received = expected
        .checked_add(1)
        .ok_or_else(|| refused(Code::InvalidArgument, "edit revision exhausted"))?;
    Err(SdkError::EditConflict {
        target: intent.message_id.clone(),
        expected: stored.saturating_add(1),
        received,
    })
}

/// Claim `stored + 1` for `owner` before this edit is sealed or sent.
///
/// A live claim for the same base by another operation is `edit_conflict`.
/// The call sits in `prepare`'s write transaction, so the loser rolls back
/// with no event identity and nothing is submitted.
fn claim_edit_revision(
    client: &RamfluxClient,
    intent: &Intent,
    stored: u64,
    owner: &str,
) -> Result<(), SdkError> {
    refuse_stale_expected(intent, stored)?;
    let next = stored
        .checked_add(1)
        .ok_or_else(|| refused(Code::InvalidArgument, "edit revision exhausted"))?;
    let target_id =
        client.resolve_authored_message_id(&intent.conversation_id, &intent.message_id)?;
    let key = format!("conversation-edit-reservation/{target_id}");
    let db = client.account_db()?;
    if let Some(held) = db.load_actor_state::<EditReservation>(&key)? {
        let live = held.expires_at > now_unix_timestamp();
        if live && held.base == stored && held.owner != owner {
            return Err(SdkError::EditConflict {
                target: intent.message_id.clone(),
                expected: held.next.saturating_add(1),
                received: next,
            });
        }
    }
    db.persist_message_actor_state(
        &target_id,
        &key,
        &EditReservation {
            base: stored,
            next,
            owner: owner.to_owned(),
            expires_at: super::conversation_journal::expiry(client, now_unix_timestamp())?,
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
