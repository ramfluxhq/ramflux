// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Resolve current SDK routes for the explicit generated conversation carrier.
use super::conversation_mutation::Prepared;
use crate::bindings::{AdapterError, GeneratedErrorCode as Code};
use crate::prelude::*;
use serde_json::json;

pub(super) async fn send(
    account: &mut LocalBusAccountState,
    prepared: &Prepared,
) -> Result<LocalBusDispatchResult, SdkError> {
    let identity = &prepared.identity;
    if ramflux_protocol::message::dm_scope::is_notepad_id(&identity.conversation_id) {
        return super::notepad::deliver_mutation(account, prepared).await;
    }
    let event = ramflux_protocol::encode_base64url(&identity.id);
    let routes = routes(account, prepared).await?;
    if routes.is_empty() {
        return Err(AdapterError::new(
            Code::NotConnected,
            "no verified recipient route is available",
        )
        .into());
    }
    let peer_root = routes
        .first()
        .and_then(|route| route.member_principal_commitment.clone())
        .ok_or(SdkError::IdentityRootMissing)?;
    let recipients = routes
        .iter()
        .map(|route| {
            let root = route
                .member_principal_commitment
                .as_deref()
                .ok_or(SdkError::IdentityRootMissing)?;
            Ok::<_, SdkError>(
                account
                    .client
                    .device_identity_for_root(root, &route.member_id)?
                    .storage_key()
                    .to_owned(),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut siblings = if carries_no_own_copy(prepared)? {
        sibling_messages(account, prepared, &event, &peer_root).await?
    } else {
        Vec::new()
    };
    if is_reaction_event(prepared)? {
        account.client.project_authored_reaction_locally(
            crate::client::routed::LocalReactionProjection {
                conversation_id: &identity.conversation_id,
                event_id: &event,
                peer_root: &peer_root,
                created_at: prepared.created_at,
                exact: &prepared.exact,
                recipients: &recipients,
            },
        )?;
    }
    let mut deliveries = Vec::new();
    for route in routes {
        let target = route.member_id.clone();
        let key = route_key(&route)?;
        let accepted = super::conversation_journal::load(&account.client, &prepared.journal_key)?
            .is_some_and(|receipt| receipt.accepted.contains(&key));
        let outcome = if accepted {
            Ok(())
        } else {
            submit(account, prepared, &event, &recipients, route, std::mem::take(&mut siblings))
                .await
        };
        let delivery = match outcome {
            Ok(()) => json!({"target":target,"state":"submitted"}),
            Err(error @ SdkError::EditConflict { .. }) => return Err(error),
            Err(error) => {
                json!({"target":target,"state":"failed","error":AdapterError::from_sdk(&error)})
            }
        };
        deliveries.push(delivery);
    }
    let submitted = deliveries.iter().all(|delivery| delivery["state"] == "submitted");
    Ok(local_bus_ok(
        json!({"event_id":event,"message_id":event,"conversation_id":identity.conversation_id,
        "delivery_state": if submitted {"submitted"} else {"failed"},"deliveries":deliveries}),
    ))
}

/// Delete and Reaction stage their own committed sibling copy with the local mutation
/// (`stage_authored_mutation_copy`); an Edit has none, so only it is handed off here.
fn carries_no_own_copy(prepared: &Prepared) -> Result<bool, SdkError> {
    let (_, content) = RamfluxClient::decode_generated_inner(&prepared.exact)?;
    Ok(matches!(content.value, Some(ramflux_protocol::message::content::Value::Edit(_))))
}

fn is_reaction_event(prepared: &Prepared) -> Result<bool, SdkError> {
    let (_, content) = RamfluxClient::decode_generated_inner(&prepared.exact)?;
    Ok(matches!(content.value, Some(ramflux_protocol::message::content::Value::Reaction(_))))
}

/// Messages addressing the sender's other active devices that are non-revoked members of this DM
/// group. They carry the identical sealed event bytes, handed over with the first peer target the
/// moment it accepted (see `submit_conversation_event_with_siblings`). A transport act of the one
/// authored event: delivery state stays decided by the peer targets, a failed sibling is only logged.
async fn sibling_messages(
    account: &mut LocalBusAccountState,
    prepared: &Prepared,
    event: &str,
    peer_root: &str,
) -> Result<Vec<GatewayDirectMessage>, SdkError> {
    let conversation = &prepared.identity.conversation_id;
    let own = account.client.own_account_anchor()?;
    let (sender, principal) = {
        let source = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        (source.device_id.clone(), source.principal_id.clone())
    };
    let siblings =
        super::conversation_send::own_sibling_targets(account, &sender, conversation, peer_root)
            .await?;
    siblings
        .into_iter()
        .map(|device| {
            Ok(GatewayDirectMessage {
                conversation_id: conversation.clone(),
                message_id: event.into(),
                envelope_id: ramflux_crypto::blake3_256_base64url(
                    "ramflux.conversation.mutation.envelope.v1",
                    &ramflux_protocol::canonical_json_bytes(&(event, &own, &device.device_id))?,
                ),
                source_principal_id: principal.clone(),
                sender_id: sender.clone(),
                recipient_device_id: Some(device.device_id),
                recipient_principal_commitment: Some(own.clone()),
                target_delivery_id: device.target_delivery_id,
                encrypted_body: Vec::new(),
                created_at: prepared.created_at,
                ttl: prepared.ttl,
            })
        })
        .collect()
}

async fn routes(
    account: &mut LocalBusAccountState,
    prepared: &Prepared,
) -> Result<Vec<LocalBusMemberRoute>, SdkError> {
    let identity = &prepared.identity;
    let thread = account
        .client
        .account_db()?
        .client_record("conversation", &identity.conversation_id)?
        .ok_or_else(|| AdapterError::new(Code::TargetNotFound, "conversation absent"))?;
    let principal = account.client.direct_local_principal()?;
    let (peer, root) = super::conversation_send::peer_root(account, &thread, &principal)?;
    let engine = account.session_client().await?;
    let manifest = account
        .client
        .cache_verified_device_manifest(engine.config(), &root, "conversation_peer")
        .await;
    account.apply_session_metadata(engine);
    let manifest = manifest?;
    if manifest.principal_id != peer || manifest.devices.is_empty() || manifest.devices.len() > 64 {
        return Err(
            AdapterError::new(Code::NotAuthorized, "conversation peer manifest mismatch").into()
        );
    }
    Ok(manifest
        .devices
        .into_iter()
        .map(|device| LocalBusMemberRoute {
            member_id: device.device_id,
            member_principal_commitment: Some(root.clone()),
            device_signing_public_key: None,
            target_delivery_id: Some(device.target_delivery_id),
            federation: None,
        })
        .collect())
}

async fn submit(
    account: &mut LocalBusAccountState,
    prepared: &Prepared,
    event: &str,
    recipients: &[String],
    route: LocalBusMemberRoute,
    siblings: Vec<GatewayDirectMessage>,
) -> Result<(), SdkError> {
    if route.federation.is_some() {
        return Err(AdapterError::new(
            Code::NotConnected,
            "the SDK generated carrier requires a local gateway route",
        )
        .into());
    }
    let target_key = route_key(&route)?;
    let source = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    let message = GatewayDirectMessage {
        conversation_id: prepared.identity.conversation_id.clone(),
        message_id: event.into(),
        envelope_id: ramflux_crypto::blake3_256_base64url(
            "ramflux.conversation.mutation.envelope.v1",
            &ramflux_protocol::canonical_json_bytes(&(event, &target_key))?,
        ),
        source_principal_id: source.principal_id.clone(),
        sender_id: source.device_id.clone(),
        recipient_device_id: Some(route.member_id),
        recipient_principal_commitment: route.member_principal_commitment,
        target_delivery_id: route.target_delivery_id.ok_or_else(|| {
            AdapterError::new(Code::NotConnected, "recipient delivery route absent")
        })?,
        encrypted_body: Vec::new(),
        created_at: prepared.created_at,
        ttl: prepared.ttl,
    };
    let mut engine = account.session_client().await?;
    let reconcile = || reconcile_accepted(&account.client, prepared, &target_key);
    let outcome = account
        .client
        .submit_conversation_event_with_siblings(
            &mut engine,
            crate::client::routed::ConversationEvent {
                message,
                exact: &prepared.exact,
                wire: &prepared.wire,
                recipients,
                reconcile: Some(&reconcile),
            },
            siblings,
        )
        .await;
    account.apply_session_metadata(engine);
    outcome.map(|_| ())
}

fn route_key(route: &LocalBusMemberRoute) -> Result<String, SdkError> {
    Ok(ramflux_crypto::blake3_256_base64url(
        "ramflux.conversation.delivery.v1",
        &ramflux_protocol::canonical_json_bytes(&(
            &route.member_principal_commitment,
            &route.member_id,
        ))?,
    ))
}

pub(crate) fn reconcile_accepted(
    client: &RamfluxClient,
    prepared: &Prepared,
    target_key: &str,
) -> Result<(), SdkError> {
    let mut receipt = super::conversation_journal::load(client, &prepared.journal_key)?
        .ok_or_else(|| AdapterError::new(Code::Internal, "missing receipt"))?;
    receipt.accepted.insert(target_key.to_owned());
    super::conversation_journal::save(client, &prepared.journal_key, &receipt)?;
    let private = prepared.journal_key.replace("conversation-operation/", "conversation-intent/");
    // Only the currently accepted event's payload is reattached after edit retirement.
    // A later edit/delete retires it normally; the content-free receipt survives.
    let (_, content) = RamfluxClient::decode_generated_inner(&prepared.exact)?;
    let target = match content.value.as_ref() {
        Some(ramflux_protocol::message::content::Value::Edit(v)) => v.target.as_ref(),
        Some(ramflux_protocol::message::content::Value::Delete(v)) => v.targets.first(),
        Some(ramflux_protocol::message::content::Value::Reaction(v)) => v.target.as_ref(),
        Some(ramflux_protocol::message::content::Value::Message(v)) => v.reply_to.as_ref(),
        _ => None,
    }
    .ok_or_else(|| AdapterError::new(Code::Internal, "missing mutation target"))?;
    let target = ramflux_protocol::encode_base64url(&target.id);
    if !client.account_db()?.message_is_deleted(&target)? {
        client.account_db()?.persist_message_actor_state(&target, &private, prepared)?;
    }
    Ok(())
}
