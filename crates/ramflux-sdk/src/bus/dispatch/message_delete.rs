// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local erasure stays offline; EVERYONE uses one generated Delete across native recipients.
use super::daemon::local_bus_ok;
use crate::bus::daemon::LocalBusDispatchResult;
use crate::bus::protocol::{LocalBusFrame, LocalBusMessageDeleteRequest};
use crate::bus::state::LocalBusAccountState;
use crate::{GatewayDirectMessage, RamfluxClient, SdkError};
use ramflux_protocol::message as g;
use serde_json::json;

const MAX_RECIPIENTS: usize = 4096;

fn refused(reason: &str) -> SdkError {
    SdkError::GeneratedRefused {
        code: crate::GeneratedRefusalCode::Content,
        reason: format!("message.delete: {reason}"),
    }
}

pub(super) async fn dispatch(
    request: &LocalBusFrame,
    account: &mut LocalBusAccountState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let mut body: LocalBusMessageDeleteRequest = serde_json::from_value(request.body.clone())?;
    if body.tombstone_id.is_some() {
        return Err(refused(
            "caller-selected tombstones are retired; use operation_id for retries",
        ));
    }
    if body.operation_id.as_ref().is_some_and(|id| id.is_empty() || id.len() > 256) {
        return Err(refused("operation_id must be 1..256 bytes"));
    }
    if !matches!(body.delete_scope.as_str(), "local" | "everyone") {
        return Err(refused("scope must be local or everyone"));
    }
    let caller_message_id = body.message_id.clone();
    body.message_id =
        account.client.resolve_authored_message_id(&body.conversation_id, &body.message_id)?;
    if account.client.direct_message_by_id(&body.message_id)?.is_none()
        && let Some((_op, _prepares)) =
            super::conversation_flight::cancel_preseal_by_client_message_id(
                &account.client,
                &body.conversation_id,
                &caller_message_id,
            )?
    {
        let tombstone_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
        return Ok(local_bus_ok(json!({
            "conversation_id": body.conversation_id,
            "message_id": caller_message_id,
            "delete_scope": body.delete_scope,
            "tombstone_id": tombstone_id,
            "submitted_recipients": 0,
        })));
    }
    if body.delete_scope == "local" {
        let _ =
            super::notepad::ensure_thread_if_own_notepad(&account.client, &body.conversation_id)?;
        return local(account, &body);
    }
    if g::dm_scope::is_notepad_id(&body.conversation_id) {
        return super::notepad::delete_message_everyone(
            account,
            &body.conversation_id,
            &body.message_id,
            body.operation_id.as_deref(),
        )
        .await;
    }
    let draft = account.client.authored_delete_draft(
        &body.conversation_id,
        &body.message_id,
        body.operation_id.as_deref(),
    )?;
    let (event, count) =
        send_direct(account, &body.conversation_id, &draft.operation, &draft.content).await?;
    let identity = ramflux_protocol::decode_base64url(&event)
        .map_err(|_| refused("Delete event identifier invalid"))?;
    let tombstone = g::identity::delete_tombstone(&identity)
        .map_err(|_| refused("Delete event identifier invalid"))?;
    Ok(local_bus_ok(json!({
        "conversation_id":body.conversation_id, "message_id":body.message_id,
        "delete_scope":"everyone", "delete_event_id":event,
        "tombstone_id":ramflux_protocol::encode_base64url(tombstone),
        "submitted_recipients":count,
    })))
}

fn local(
    account: &LocalBusAccountState,
    body: &LocalBusMessageDeleteRequest,
) -> Result<LocalBusDispatchResult, SdkError> {
    let db = account.client.account_db()?;
    let (tombstone, erased, bytes) = db.write_transaction(|| {
        let preview = super::object_erasure::preview(db, &body.message_id)?;
        let tombstone = if db.message_is_deleted(&body.message_id)?
            && let Some(old) =
                db.message_tombstone_for_message(&body.conversation_id, &body.message_id)?
        {
            old
        } else {
            account.client.delete_direct_message(
                &body.conversation_id,
                &body.message_id,
                "local",
                &ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
            )?
        };
        crate::attachment_send::fence_deleted(
            db,
            &body.message_id,
            crate::attachment_send::unix_now()?,
        )?;
        let (erased, bytes) = super::object_erasure::confirm(db, &preview)?;
        Ok::<_, SdkError>((tombstone, erased, bytes))
    })?;
    let mut response = json!({
        "conversation_id":tombstone.conversation_id,
        "message_id":tombstone.message_id,
        "delete_scope":tombstone.delete_scope,
        "tombstone_id":tombstone.tombstone_id,
    });
    super::object_erasure::attach(&mut response, erased, bytes);
    Ok(local_bus_ok(response))
}

fn direct_peer(client: &RamfluxClient, conversation: &str) -> Result<String, SdkError> {
    let own = client.own_account_anchor()?;
    let context = client
        .account_db()?
        .client_record("conversation", conversation)?
        .ok_or_else(|| refused("qualified direct conversation missing"))?;
    let roots = context["participant_roots"]
        .as_array()
        .ok_or_else(|| refused("immutable direct roots missing"))?;
    let [first, second] = roots.as_slice() else {
        return Err(refused("direct roots are ambiguous"));
    };
    let (Some(first), Some(second)) = (first.as_str(), second.as_str()) else {
        return Err(refused("direct roots are invalid"));
    };
    let peer = if first == own && second != own {
        second
    } else if second == own && first != own {
        first
    } else {
        return Err(refused("direct roots do not name the local account and one peer"));
    };
    if g::dm_scope::derive(&own, peer).map_err(|_| refused("invalid direct roots"))? != conversation
    {
        return Err(refused("direct conversation differs from its immutable roots"));
    }
    Ok(peer.into())
}

async fn send_direct(
    account: &mut LocalBusAccountState,
    conversation: &str,
    operation: &str,
    content: &g::Content,
) -> Result<(String, usize), SdkError> {
    let peer = direct_peer(&account.client, conversation)?;
    let mut engine = account.session_client().await?;
    let result = async {
        let manifest = account
            .client
            .cache_verified_device_manifest(&engine.config, &peer, "generated-delete")
            .await?;
        if manifest.devices.is_empty() || manifest.devices.len() > MAX_RECIPIENTS {
            return Err(refused("verified recipient cohort is empty or exceeds budget"));
        }
        let count = manifest.devices.len();
        let mut event = None;
        for device in manifest.devices {
            let message = GatewayDirectMessage {
                conversation_id: conversation.into(),
                message_id: operation.into(),
                envelope_id: ramflux_protocol::hash_base64url(
                    "ramflux.message.delete-transport.v1",
                    &ramflux_protocol::canonical_json_bytes(&(
                        operation,
                        &peer,
                        &device.device_id,
                        &device.target_delivery_id,
                    ))?,
                ),
                source_principal_id: engine.config.principal_id.clone(),
                sender_id: engine.config.device_id.clone(),
                recipient_device_id: Some(device.device_id),
                recipient_principal_commitment: Some(peer.clone()),
                target_delivery_id: device.target_delivery_id,
                encrypted_body: Vec::new(),
                created_at: crate::time::now_unix_timestamp(),
                ttl: account.client.content_ttl()?,
            };
            let (id, _) = account
                .client
                .send_generated_content_via_gateway(&mut engine, message, content)
                .await?;
            if event.as_ref().is_some_and(|old| old != &id) {
                return Err(SdkError::ReplayMismatch);
            }
            event = Some(id);
        }
        Ok((event.ok_or_else(|| refused("Delete recipient missing"))?, count))
    }
    .await;
    account.apply_session_metadata(engine);
    result
}
