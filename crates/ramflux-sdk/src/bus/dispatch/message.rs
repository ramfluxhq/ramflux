// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use crate::prelude::*;

struct ResolvedMessageRecipient {
    principal_id: Option<String>,
    principal_commitment: String,
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn dispatch_message_bus_request(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    connection: &LocalBusConnectionState,
) -> Result<LocalBusDispatchResult, SdkError> {
    match request.method.as_str() {
        "conversation.edit"
        | "conversation.react"
        | "conversation.reply"
        | "conversation.delete" => {
            Box::pin(super::conversation_mutation::dispatch(request, state)).await
        }
        "conversation.send" => Box::pin(super::conversation_send::send(request, state)).await,
        "conversation.save_to_notepad" => {
            Box::pin(super::notepad::save_to_notepad(request, state)).await
        }
        "conversation.transcribe_voice" => {
            let account_id = request_account_id(request)?.to_owned();
            let response = crate::client::voice_transcript::execute_direct_on_daemon_state(
                state,
                &account_id,
                &request.body,
            )
            .await?;
            Ok(local_bus_ok(response))
        }
        "conversation.notepad.get" => {
            let account_id = request_account_id(request)?;
            let account = local_bus_account(state, account_id)?;
            Ok(local_bus_ok(account.client.conversation_notepad_get(&request.body)?))
        }
        "conversation.send.pending" => super::conversation_send_pending::pending(request, state),
        "conversation.send.status" => super::conversation_send_status::status(request, state),
        "message.submit" => Box::pin(dispatch_message_submit_request(request, state)).await,
        "message.receive" => dispatch_message_receive_request(request, state, connection).await,
        "message.ack" => dispatch_message_ack_request(request, state).await,
        "message.delete" => {
            let account_id = request_account_id(request)?;
            let account = local_bus_account_mut(state, account_id)?;
            Box::pin(super::message_delete::dispatch(request, account)).await
        }
        "message.receipt.delivered" => {
            let account_id = request_account_id(request)?;
            let account = local_bus_account_mut(state, account_id)?;
            dispatch_message_receipt_delivered(request, account).await
        }
        "message.receipt.read" => {
            let account_id = request_account_id(request)?;
            let account = local_bus_account_mut(state, account_id)?;
            dispatch_message_receipt_read(request, account).await
        }
        "message.voice_played" => {
            let account_id = request_account_id(request)?;
            let account = local_bus_account_mut(state, account_id)?;
            Ok(local_bus_ok(crate::client::voice_played::mark_dm_voice_played_json(
                &account.client,
                &request.body,
            )?))
        }
        "message.read" => {
            let account_id = request_account_id(request)?;

            let account = local_bus_account(state, account_id)?;
            Ok(local_bus_ok(super::super::readers::generated_page(&account.client, &request.body)?))
        }
        "message.franking_evidence" => {
            let account_id = request_account_id(request)?;
            let body: LocalBusMessageFrankingEvidenceRequest =
                serde_json::from_value(request.body.clone())?;
            let account = local_bus_account(state, account_id)?;
            let evidence = account.client.selected_franking_evidence_for_direct_message(
                &body.conversation_id,
                &body.message_id,
            )?;
            Ok(local_bus_ok(serde_json::to_value(evidence)?))
        }
        "conversation.list" => {
            let account_id = request_account_id(request)?;
            let account = local_bus_account(state, account_id)?;
            let conversations = account.client.conversation_list_rows()?;
            Ok(local_bus_ok(serde_json::json!({ "conversations": conversations })))
        }
        "conversation.disappearing.set" => {
            let account_id = request_account_id(request)?;
            let account = local_bus_account(state, account_id)?;
            dispatch_conversation_disappearing_set(request, account)
        }
        "conversation.disappearing.expire" => {
            let account_id = request_account_id(request)?;
            let account = local_bus_account(state, account_id)?;
            dispatch_conversation_disappearing_expire(request, account)
        }
        "conversation.mute" => {
            let account_id = request_account_id(request)?;
            let account = local_bus_account(state, account_id)?;
            dispatch_conversation_mute(request, account)
        }
        "conversation.archive"
        | "conversation.hide"
        | "conversation.pin"
        | "conversation.purge" => {
            Box::pin(super::conversation_controls::dispatch(request, state)).await
        }
        other => Err(SdkError::LocalBus(format!("unsupported local bus method: {other}"))),
    }
}

async fn dispatch_message_submit_request(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    let body: LocalBusMessageSubmitRequest = serde_json::from_value(request.body.clone())?;
    let account = local_bus_account_mut(state, account_id)?;
    submit_message(account, body).await
}

/// Submits one device copy with the resolving submit gate. Production conversation sends use
/// [`seal_verified_conversation_message`]; tests drive the gate itself through this.
#[cfg(test)]
pub(crate) async fn submit_conversation_message(
    account: &mut LocalBusAccountState,
    body: LocalBusMessageSubmitRequest,
) -> Result<LocalBusDispatchResult, SdkError> {
    submit_message(account, body).await
}

/// A recipient device the calling send took from the manifest it fetched and verified for
/// `principal_commitment` earlier in the same send.
pub(crate) struct VerifiedRecipient<'a> {
    pub(crate) principal_commitment: &'a str,
    pub(crate) device: &'a crate::prekey::SdkDeviceManifestEntry,
}

/// Seals one device copy of a direct send whose recipient manifest that send already verified.
/// The submit gate checks the device against that manifest; nothing is fetched or submitted, so
/// the caller can submit every sealed copy of the send together.
pub(crate) async fn seal_verified_conversation_message(
    account: &LocalBusAccountState,
    engine: &mut crate::bus::connection_manager::SessionClient,
    mut body: LocalBusMessageSubmitRequest,
    verified: VerifiedRecipient<'_>,
) -> Result<(String, crate::client::dm::SealedDirect), SdkError> {
    let content = message_content(&account.client, &mut body)?;
    if body.federation.is_some() {
        return Err(SdkError::LocalBus("a direct conversation copy is never federated".into()));
    }
    let recipient = verified_message_recipient(
        &verified,
        body.recipient_principal_commitment.as_deref(),
        body.recipient_device_id.as_deref(),
    )?;
    require_message_submit_friend_link_accepted(account, &recipient)?;
    Box::pin(account.client.seal_generated_content(
        engine,
        body.into_gateway_message_with_body(Vec::new()),
        &content,
    ))
    .await
}

pub(super) async fn submit_message(
    account: &mut LocalBusAccountState,
    mut body: LocalBusMessageSubmitRequest,
) -> Result<LocalBusDispatchResult, SdkError> {
    let content = message_content(&account.client, &mut body)?;
    if let Some(federation) = body.federation.clone() {
        return submit_federated(account, body, &[], Some(&content), &federation).await;
    }
    let root = body.recipient_principal_commitment.clone();
    let conversation_id = body.conversation_id.clone();
    let result = submit_content(account, body, &content).await;
    if result.is_ok() && !conversation_id.is_empty() && conversation_id.len() <= 256 {
        let _ = account.client.account_db()?.unhide_conversation(&conversation_id)?;
    }
    if let (Err(error), Some(root)) = (&result, root.as_deref()) {
        account.client.forget_device_manifest_on_refusal(root, error);
    }
    result
}

/// The typed content of a submit, after the recipient is normalized and the content checked.
fn message_content(
    client: &RamfluxClient,
    body: &mut LocalBusMessageSubmitRequest,
) -> Result<ramflux_protocol::message::Content, SdkError> {
    if !body.attachments.is_empty() {
        return Err(SdkError::GeneratedRefused {
            code: crate::GeneratedRefusalCode::Content,
            reason: "retired attachment input; use Content.Message.media with r4 large_manifest"
                .into(),
        });
    }
    body.ttl = client.content_ttl()?;
    normalize_message_recipient(client, body)?;
    let content = if let Some(content) = body.content.clone() {
        if body.plaintext_body_base64.is_some() || !body.encrypted_body_base64.is_empty() {
            return Err(SdkError::GeneratedRefused {
                code: crate::GeneratedRefusalCode::Content,
                reason: "typed content excludes opaque or parallel plaintext inputs".into(),
            });
        }
        content
    } else if let Some(plaintext) = body.plaintext_body()? {
        let text = String::from_utf8(plaintext).map_err(|_| SdkError::GeneratedRefused {
            code: crate::GeneratedRefusalCode::Content,
            reason: "Message text must be UTF-8".into(),
        })?;
        ramflux_protocol::message::Content {
            value: Some(ramflux_protocol::message::content::Value::Message(
                ramflux_protocol::message::Message { text, ..Default::default() },
            )),
        }
    } else {
        return Err(SdkError::GeneratedRefused {
            code: crate::GeneratedRefusalCode::Content,
            reason: "already encrypted submission is retired; use generated content".into(),
        });
    };
    client.validate_user_authored_content(&content, &body.conversation_id)?;
    Ok(content)
}

async fn submit_content(
    account: &mut LocalBusAccountState,
    body: LocalBusMessageSubmitRequest,
    content: &ramflux_protocol::message::Content,
) -> Result<LocalBusDispatchResult, SdkError> {
    let mut engine = account.session_client().await?;
    let result = async {
        let recipient = resolve_local_message_recipient_principal_commitment(
            account,
            &engine.config,
            body.recipient_principal_commitment.as_deref(),
            body.recipient_device_id.as_deref(),
        )
        .await?;
        require_message_submit_friend_link_accepted(account, &recipient)?;
        let (id, entry) = account
            .client
            .send_generated_content_via_gateway(
                &mut engine,
                body.into_gateway_message_with_body(Vec::new()),
                content,
            )
            .await?;
        let mut response = serde_json::to_value(entry)?;
        response["message_id"] = serde_json::json!(id);
        Ok(local_bus_ok(response))
    }
    .await;
    account.apply_session_metadata(engine);
    result
}

fn normalize_message_recipient(
    client: &RamfluxClient,
    body: &mut LocalBusMessageSubmitRequest,
) -> Result<(), SdkError> {
    if body.recipient_principal_commitment.as_ref().is_none_or(String::is_empty)
        && let Some(device) = body.recipient_device_id.as_deref()
    {
        body.recipient_principal_commitment =
            Some(match ramflux_protocol::parse_qualified_device_id(device)? {
                Some((root, _)) => root,
                None => client.recipient_root_for_conversation(&body.conversation_id, device)?,
            });
        body.recipient_device_id =
            Some(crate::client::identity_authority::device_namespace::wire_device_id(device)?);
    }
    Ok(())
}

/// The submit gate for a device the same send took from a manifest it already verified. The
/// submitted root and device must be exactly the verified ones; a mismatch is refused.
fn verified_message_recipient(
    verified: &VerifiedRecipient<'_>,
    principal_commitment: Option<&str>,
    recipient_device_id: Option<&str>,
) -> Result<ResolvedMessageRecipient, SdkError> {
    if principal_commitment != Some(verified.principal_commitment)
        || recipient_device_id != Some(verified.device.device_id.as_str())
    {
        return Err(SdkError::LocalBus(
            "message.submit recipient differs from the device verified for this send".to_owned(),
        ));
    }
    Ok(ResolvedMessageRecipient {
        principal_id: Some(verified.device.principal_id.clone()),
        principal_commitment: verified.principal_commitment.to_owned(),
    })
}

async fn resolve_local_message_recipient_principal_commitment(
    account: &LocalBusAccountState,
    gateway: &GatewaySessionConfig,
    explicit_principal_commitment: Option<&str>,
    recipient_device_id: Option<&str>,
) -> Result<ResolvedMessageRecipient, SdkError> {
    if let Some(device_id) = recipient_device_id {
        let principal_commitment = account
            .client
            .resolve_target_principal_commitment(gateway, explicit_principal_commitment, device_id)
            .await?;
        let raw = if explicit_principal_commitment.is_none() {
            crate::client::identity_authority::device_namespace::wire_device_id(device_id)?
        } else {
            device_id.to_owned()
        };
        let device = account
            .client
            .assert_manifest_active_device_cached(
                gateway,
                &principal_commitment,
                &raw,
                "message_submit_friend_gate",
            )
            .await?;
        return Ok(ResolvedMessageRecipient {
            principal_id: Some(device.principal_id),
            principal_commitment,
        });
    }
    explicit_principal_commitment
        .filter(|commitment| !commitment.is_empty())
        .map(|commitment| ResolvedMessageRecipient {
            principal_id: None,
            principal_commitment: commitment.to_owned(),
        })
        .ok_or_else(|| {
            SdkError::LocalBus(
                "message.submit requires recipient_device_id or recipient_principal_commitment to verify friend_link".to_owned(),
            )
        })
}

async fn submit_federated(
    account: &mut LocalBusAccountState,
    body: LocalBusMessageSubmitRequest,
    plaintext: &[u8],
    content: Option<&ramflux_protocol::message::Content>,
    federation: &LocalBusFederationRoute,
) -> Result<LocalBusDispatchResult, SdkError> {
    let recipient_principal_commitment = body.recipient_principal_commitment.clone();
    let message = body.into_gateway_message_with_body(Vec::new());
    let mut engine = account.session_client().await?;
    let recipient = resolve_federated_message_recipient_principal_commitment(
        &account.client,
        federation,
        recipient_principal_commitment.as_deref(),
        message.recipient_device_id.as_deref(),
        account.timeouts.http,
    )
    .await?;
    require_message_submit_friend_link_accepted(account, &recipient)?;
    let response = account
        .client
        .send_plaintext_federated_message_async(
            &mut engine,
            crate::client::federation::PlaintextForward {
                content,
                message,
                plaintext,
                federation,
                route: crate::client::routed::Route::direct(),
                franking: true,
                timeout: account.timeouts.http,
            },
        )
        .await;
    account.apply_session_metadata(engine);
    let response = response?;
    Ok(local_bus_ok(serde_json::to_value(response)?))
}

async fn resolve_federated_message_recipient_principal_commitment(
    client: &RamfluxClient,
    federation: &LocalBusFederationRoute,
    recipient_principal_commitment: Option<&str>,
    recipient_device_id: Option<&str>,
    timeout: Duration,
) -> Result<ResolvedMessageRecipient, SdkError> {
    if let Some(device_id) = recipient_device_id {
        return federated_manifest_gate(
            client,
            federation,
            recipient_principal_commitment,
            device_id,
            timeout,
        )
        .await;
    }
    recipient_principal_commitment
        .filter(|commitment| !commitment.is_empty())
        .map(|commitment| ResolvedMessageRecipient {
            principal_id: None,
            principal_commitment: commitment.to_owned(),
        })
        .ok_or_else(|| {
            SdkError::LocalBus(
                "federated direct messages require recipient_device_id or recipient_principal_commitment to verify friend_link".to_owned(),
            )
        })
}

fn require_message_submit_friend_link_accepted(
    account: &LocalBusAccountState,
    recipient: &ResolvedMessageRecipient,
) -> Result<(), SdkError> {
    account.client.require_accepted_friend_link_for_dm_send(
        &account.gateway_config.principal_id,
        &account.principal_commitment,
        recipient.principal_id.as_deref(),
        &recipient.principal_commitment,
    )
}

/// Cross-node manifest gate for federated direct messages (C2 §5).
///
/// The recipient directory is the pinned home's signed public prekey endpoint.
/// A caller URL is not an origin. The manifest is self-checked against the
/// expected commitment. The gate runs before send and fails closed.
async fn federated_manifest_gate(
    client: &RamfluxClient,
    federation: &LocalBusFederationRoute,
    recipient_principal_commitment: Option<&str>,
    device_id: &str,
    timeout: Duration,
) -> Result<ResolvedMessageRecipient, SdkError> {
    let base = crate::client::recipient_home::required_public_base(
        client,
        recipient_principal_commitment.unwrap_or(""),
        Some(federation.target_node_id.as_str()),
    )
    .await?;
    let remote = crate::client::contact::RemoteManifest { url: &base, timeout };
    let principal_commitment = client
        .resolve_federated_target_principal_commitment_async(
            remote,
            recipient_principal_commitment,
            device_id,
        )
        .await?;
    let device = client
        .assert_manifest_active_device_from_url_async(
            remote,
            &principal_commitment,
            device_id,
            "message_submit_friend_gate",
        )
        .await?;
    Ok(ResolvedMessageRecipient { principal_id: Some(device.principal_id), principal_commitment })
}

/// Selects the cached delivery used for an ACK request.
///
/// ID-only requests (`inbox_seq` absent) never infer a sequence from a unique
/// RAM-cache hit: local uniqueness cannot establish node uniqueness, and the
/// node still refuses incomplete-cache collisions. Two or more cached matches
/// reject before any session/ACK effect. Sequence retries must pass an explicit
/// `inbox_seq` that names one cached row.
fn pending_ack_entry<'a>(
    pending: &'a [GatewayInboxEntry],
    envelope_id: &str,
    inbox_seq: Option<u64>,
) -> Result<Option<&'a GatewayInboxEntry>, SdkError> {
    if let Some(seq) = inbox_seq {
        if seq == 0 {
            return Err(SdkError::InboundRejected(
                "ACK inbox sequence must be greater than zero".into(),
            ));
        }
        let mut matches = pending
            .iter()
            .filter(|entry| entry.envelope.envelope_id == envelope_id && entry.inbox_seq == seq);
        return match (matches.next(), matches.next()) {
            (None, _) => Err(SdkError::InboundRejected(format!(
                "no pending delivery for envelope {envelope_id} at inbox sequence {seq}"
            ))),
            (Some(entry), None) => Ok(Some(entry)),
            (Some(_), Some(_)) => Err(SdkError::InboundRejected(format!(
                "ambiguous envelope id {envelope_id}; multiple pending deliveries share inbox sequence {seq}"
            ))),
        };
    }
    let mut matches = pending.iter().filter(|entry| entry.envelope.envelope_id == envelope_id);
    match (matches.next(), matches.next()) {
        (None, _) | (Some(_), None) => Ok(None),
        (Some(_), Some(_)) => {
            let extra = matches.count();
            Err(SdkError::InboundRejected(format!(
                "ambiguous envelope id {envelope_id}; {} pending deliveries match (an inbox sequence is required)",
                extra.saturating_add(2)
            )))
        }
    }
}

async fn dispatch_message_ack_request(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    let body: LocalBusMessageAckRequest = serde_json::from_value(request.body.clone())?;
    let account = local_bus_account_mut(state, account_id)?;
    if account.client.account_db()?.receive_ledger_installed()? {
        return match crate::bus::push_receiver::managed_public_ack(&body) {
            Err(error) => Err(error),
            Ok(()) => Err(SdkError::InboundRejected(
                crate::bus::push_receiver::MANAGED_ACK_CODE.to_owned(),
            )),
        };
    }
    let receiver = account.client.owned_device_identity()?;
    if receiver.device_id() != body.receiver_device_id {
        return Err(SdkError::InboundRejected("ACK receiver differs from owned account".into()));
    }
    // ID-only ACK stays envelope-id-only so the node still refuses incomplete-cache
    // collisions. Sequence retries must carry an explicit inbox sequence. Multiple
    // cached rows for the same sender-chosen id still reject before any session/ACK.
    let pending =
        pending_ack_entry(&account.pending_deliveries, &body.envelope_id, body.inbox_seq)?.cloned();
    let mut engine = account.session_client().await?;
    let result = if let Some(entry) = pending.as_ref() {
        account.client.ack_gateway_entry(&mut engine, entry, body.received_at).await
    } else {
        account
            .client
            .ack_gateway_delivery(&mut engine, &body.envelope_id, &receiver, body.received_at)
            .await
    };
    account.apply_session_metadata(engine);
    let cursor = result?;
    account.mark_acked(&body.envelope_id)?;
    Ok(local_bus_ok(serde_json::to_value(cursor)?))
}

async fn dispatch_message_receipt_delivered(
    request: &LocalBusFrame,
    account: &mut LocalBusAccountState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: LocalBusMessageReceiptDeliveredRequest =
        serde_json::from_value(request.body.clone())?;
    if let Some(status) = account.client.delivery_receipt_status(
        &body.conversation_id,
        &body.message_id,
        &account.client.local_device_identity(&body.receiver_device_id)?,
    )? && matches!(status["state"].as_str(), Some("pending" | "sent"))
    {
        return Ok(local_bus_ok(
            serde_json::json!({"conversation_id":body.conversation_id,"receiver_device_id":body.receiver_device_id,"delivered_through_message_id":body.message_id,"delivered_at":status["delivered_at"],"ttl_seconds":300,"scope":if status["state"]=="sent" {"network_e2ee"} else {"daemon_queue"},"already_sent":status["state"]=="sent","delivery_receipt_state":status["state"]}),
        ));
    }
    if let Some(delivered_at) = account.client.restage_failed_delivery_receipt(
        &body.conversation_id,
        &body.message_id,
        &account.client.local_device_identity(&body.receiver_device_id)?,
    )? {
        return Ok(local_bus_ok(
            serde_json::json!({"conversation_id":body.conversation_id,"receiver_device_id":body.receiver_device_id,"delivered_through_message_id":body.message_id,"delivered_at":delivered_at,"ttl_seconds":300,"scope":"daemon_queue","already_sent":false,"delivery_receipt_state":"pending"}),
        ));
    }
    let delivered_at = body.delivered_at.unwrap_or_else(now_unix_timestamp);
    let ttl_seconds = body.ttl_seconds.unwrap_or(300);
    let actor = account.client.owned_account_device_identity(&body.receiver_device_id)?;
    if body.recipient_device_id.is_some()
        && body.target_delivery_id.is_some()
        && actor != account.client.owned_device_identity()?
    {
        return Err(SdkError::InboundRejected("receipt actor differs from signing device".into()));
    }
    let receipt = account.client.mark_delivered(
        &body.conversation_id,
        &actor,
        &body.message_id,
        delivered_at,
        ttl_seconds,
    )?;
    let mut response = serde_json::json!({
        "conversation_id": receipt.conversation_id,
        "receiver_device_id": receipt.receiver_device_id,
        "receiver_principal_commitment": receipt.receiver_principal_commitment,
        "delivered_through_message_id": receipt.delivered_through_message_id,
        "delivered_at": receipt.delivered_at,
        "ttl_seconds": receipt.ttl_seconds,
        "scope": "local_projection",
    });
    if let (Some(recipient_device_id), Some(target_delivery_id)) =
        (body.recipient_device_id, body.target_delivery_id)
    {
        let mut engine = account.session_client().await?;
        let receipt_id = format!(
            "receipt:delivered:{}:{}:{}",
            body.conversation_id, body.message_id, body.receiver_device_id
        );
        let event = SdkReceiptEventEnvelope {
            schema: "ramflux.sdk.receipt_event.v1".to_owned(),
            version: 1,
            receipt_id: receipt_id.clone(),
            event_seq: u64::try_from(delivered_at).unwrap_or(0),
            nonce: receipt_id.clone(),
            reader_device_id: actor.device_id().to_owned(),
            event: SdkReceiptEventBody::Delivered {
                conversation_id: body.conversation_id.clone(),
                message_id: body.message_id.clone(),
                delivered_at,
                receiver_device_id: actor.device_id().to_owned(),
                scope: "e2ee_private".to_owned(),
                ttl_seconds: u32::try_from(ttl_seconds).unwrap_or(u32::MAX),
            },
        };
        let message = receipt_gateway_message(
            account,
            &body.conversation_id,
            &receipt_visible_envelope_id(&receipt_id),
            &recipient_device_id,
            &target_delivery_id,
            delivered_at,
        )?;
        let entry =
            account.client.send_receipt_event_via_gateway(&mut engine, message, event).await;
        account.apply_session_metadata(engine);
        response["scope"] = serde_json::Value::String("network_e2ee".to_owned());
        response["entry"] = serde_json::to_value(entry?)?;
    }
    Ok(local_bus_ok(response))
}

pub(crate) async fn dispatch_message_receipt_read(
    request: &LocalBusFrame,
    account: &mut LocalBusAccountState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let mut body: LocalBusMessageReceiptReadRequest = serde_json::from_value(request.body.clone())?;
    fill_read_receipt_route(account, &mut body)?;
    let read_at = body.read_at.unwrap_or_else(now_unix_timestamp);
    let actor = account.client.owned_account_device_identity(&body.reader_id)?;
    let route = if let (Some(recipient), Some(target)) =
        (body.recipient_device_id.as_deref(), body.target_delivery_id.as_deref())
    {
        if actor != account.client.owned_device_identity()? {
            return Err(SdkError::InboundRejected(
                "receipt actor differs from signing device".into(),
            ));
        }
        let receipt_id =
            format!("receipt:read:{}:{}:{}", body.conversation_id, body.message_id, body.reader_id);
        let message = receipt_gateway_message(
            account,
            &body.conversation_id,
            &receipt_visible_envelope_id(&receipt_id),
            recipient,
            target,
            read_at,
        )?;
        Some((receipt_id, message))
    } else {
        None
    };
    let retained_at = match route.as_ref() {
        Some((_, message)) => account.client.retained_read_receipt_at(message, &body.message_id)?,
        None => None,
    };
    // Replaying an already captured receipt must not rewrite or rewind the local read cursor.
    // A cursor that moves also commits one same-root ReadThrough. A replay whose cursor
    // does not move publishes nothing.
    if retained_at.is_none() {
        account.client.mark_read(&body.conversation_id, &actor, &body.message_id)?;
        account.client.commit_read_through(&body.conversation_id, &body.message_id)?;
    }
    let mut response = serde_json::json!({
        "conversation_id": body.conversation_id,
        "reader_id": actor.device_id(),
        "reader_principal_commitment": actor.root_commitment(),
        "read_through_message_id": body.message_id,
        "scope": "local_projection",
    });
    if let Some((receipt_id, message)) = route {
        let read_at = body.read_at.or(retained_at).unwrap_or(read_at);
        if retained_at == Some(read_at)
            && !account.client.account_db()?.message_is_deleted(&body.message_id)?
            && let Some((cached_at, cached_entry)) = account.sent_read_receipts.get(&receipt_id)
            && *cached_at == read_at
        {
            response["scope"] = serde_json::Value::String("network_e2ee".to_owned());
            response["entry"] = serde_json::to_value(cached_entry)?;
            return Ok(local_bus_ok(response));
        }
        let mut engine = account
            .session_client()
            .await?
            .with_class(crate::bus::connection_manager::CallClass::Priority);
        let event = SdkReceiptEventEnvelope {
            schema: "ramflux.sdk.receipt_event.v1".to_owned(),
            version: 1,
            receipt_id: receipt_id.clone(),
            event_seq: u64::try_from(read_at).unwrap_or(0),
            nonce: receipt_id.clone(),
            reader_device_id: actor.device_id().to_owned(),
            event: SdkReceiptEventBody::ReadPrivate {
                conversation_id: body.conversation_id.clone(),
                message_id: body.message_id.clone(),
                reader_identity: actor.device_id().to_owned(),
                read_at,
                own_device_scope: "e2ee_private".to_owned(),
            },
        };
        let entry =
            account.client.send_receipt_event_via_gateway(&mut engine, message, event).await;
        account.apply_session_metadata(engine);
        let entry = entry?;
        if account.sent_read_receipts.len() >= 128
            && !account.sent_read_receipts.contains_key(&receipt_id)
            && let Some(oldest) = account.sent_read_receipts.keys().next().cloned()
        {
            account.sent_read_receipts.remove(&oldest);
        }
        account.sent_read_receipts.insert(receipt_id, (read_at, entry.clone()));
        response["scope"] = serde_json::Value::String("network_e2ee".to_owned());
        response["entry"] = serde_json::to_value(entry)?;
    }
    Ok(local_bus_ok(response))
}

fn fill_read_receipt_route(
    account: &LocalBusAccountState,
    body: &mut LocalBusMessageReceiptReadRequest,
) -> Result<(), SdkError> {
    if body.recipient_device_id.is_some() || body.target_delivery_id.is_some() {
        return Ok(());
    }
    let Some(origin) = account.client.message_origin(&body.conversation_id, &body.message_id)?
    else {
        return Ok(());
    };
    if origin.get("direction").and_then(serde_json::Value::as_str) == Some("outgoing") {
        return Ok(());
    }
    let Some(sender) = origin.get("sender_device_id").and_then(serde_json::Value::as_str) else {
        return Ok(());
    };
    let Some(root) = origin.get("sender_root_commitment").and_then(serde_json::Value::as_str)
    else {
        return Err(SdkError::InboundPending("read receipt sender root is missing".into()));
    };
    let source = account.client.device_identity_for_root(root, sender)?;
    let device = account
        .client
        .trusted_device(crate::client::identity_authority::HeadUse::NewAuthorization, &source)?;
    let target = device
        .get("target_delivery_id")
        .and_then(serde_json::Value::as_str)
        .filter(|target| !target.is_empty())
        .ok_or_else(|| SdkError::InboundPending("read receipt sender route is missing".into()))?;
    body.recipient_device_id = Some(source.device_id().to_owned());
    body.target_delivery_id = Some(target.to_owned());
    Ok(())
}

fn receipt_gateway_message(
    account: &LocalBusAccountState,
    conversation_id: &str,
    receipt_id: &str,
    recipient_device_id: &str,
    target_delivery_id: &str,
    created_at: i64,
) -> Result<GatewayDirectMessage, SdkError> {
    let reference = if ramflux_protocol::parse_qualified_device_id(recipient_device_id)?.is_some() {
        recipient_device_id.to_owned()
    } else {
        let thread = account
            .client
            .account_db()?
            .client_record("conversation", conversation_id)?
            .ok_or_else(|| {
            SdkError::InboundPending("receipt conversation root unavailable".into())
        })?;
        let local = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let root = thread
            .pointer("/direct_route/recipient_principal_commitment")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let own_conversation = thread["participants"]
            .as_array()
            .is_some_and(|ids| !ids.is_empty() && ids.iter().all(|id| id == &local.principal_id));
        let root = if own_conversation {
            ramflux_crypto::identity_root_commitment(
                &account
                    .client
                    .identity_root
                    .as_ref()
                    .ok_or(SdkError::IdentityRootMissing)?
                    .signing_key
                    .verifying_key(),
            )
        } else if let Some(root) = root {
            root
        } else {
            let participants = thread["participants"]
                .as_array()
                .ok_or_else(|| SdkError::InboundPending("receipt peer root unavailable".into()))?;
            let peers: Vec<_> = participants
                .iter()
                .filter_map(serde_json::Value::as_str)
                .filter(|id| *id != local.principal_id)
                .collect();
            if peers.len() != 1 {
                return Err(SdkError::InboundPending("receipt peer root is ambiguous".into()));
            }
            account
                .client
                .account_db()?
                .client_record("identity", peers[0])?
                .and_then(|identity| {
                    identity["contact_identity_commitment"].as_str().map(str::to_owned)
                })
                .ok_or_else(|| SdkError::InboundPending("receipt peer root unavailable".into()))?
        };
        ramflux_protocol::qualified_device_id(&root, recipient_device_id)?
    };
    let root = account.client.device_root(&reference)?;
    let raw = crate::client::identity_authority::device_namespace::wire_device_id(&reference)?;
    Ok(GatewayDirectMessage {
        conversation_id: conversation_id.to_owned(),
        message_id: receipt_id.to_owned(),
        envelope_id: receipt_id.to_owned(),
        source_principal_id: account.gateway_config.principal_id.clone(),
        sender_id: account.gateway_config.device_id.clone(),
        recipient_device_id: Some(raw),
        recipient_principal_commitment: Some(root),
        target_delivery_id: target_delivery_id.to_owned(),
        encrypted_body: Vec::new(),
        created_at,
        ttl: crate::offline_retention::DIRECT_RECEIPT_TTL_SECS,
    })
}

fn receipt_visible_envelope_id(receipt_id: &str) -> String {
    format!(
        "receipt_evt_{}",
        ramflux_crypto::blake3_256_base64url(
            "ramflux.receipt.visible_id.v1",
            receipt_id.as_bytes()
        )
    )
}

fn dispatch_conversation_disappearing_set(
    request: &LocalBusFrame,
    account: &LocalBusAccountState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: LocalBusConversationDisappearingSetRequest =
        serde_json::from_value(request.body.clone())?;
    let _ = super::notepad::ensure_thread_if_own_notepad(&account.client, &body.conversation_id)?;
    let policy = account.client.set_disappearing_policy(
        &body.conversation_id,
        body.ttl_secs,
        &body.countdown_mode,
        &body.scope,
        body.updated_at.unwrap_or_else(now_unix_timestamp),
    )?;
    Ok(local_bus_ok(serde_json::json!({
        "conversation_id": policy.conversation_id,
        "ttl_secs": policy.timer_seconds,
        "countdown_mode": policy.countdown_mode,
        "scope": policy.scope,
        "updated_at": policy.updated_at,
    })))
}

fn dispatch_conversation_disappearing_expire(
    request: &LocalBusFrame,
    account: &LocalBusAccountState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: LocalBusConversationDisappearingExpireRequest =
        serde_json::from_value(request.body.clone())?;
    let _ = super::notepad::ensure_thread_if_own_notepad(&account.client, &body.conversation_id)?;
    let tombstones = account.client.expire_disappearing_messages(
        &body.conversation_id,
        body.now.unwrap_or_else(now_unix_timestamp),
    )?;
    let tombstones = tombstones
        .into_iter()
        .map(|tombstone| {
            serde_json::json!({
                "tombstone_id": tombstone.tombstone_id,
                "conversation_id": tombstone.conversation_id,
                "message_id": tombstone.message_id,
                "delete_scope": tombstone.delete_scope,
            })
        })
        .collect::<Vec<_>>();
    Ok(local_bus_ok(serde_json::json!({ "tombstones": tombstones })))
}

fn dispatch_conversation_mute(
    request: &LocalBusFrame,
    account: &LocalBusAccountState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: LocalBusConversationMuteRequest = serde_json::from_value(request.body.clone())?;
    let _ = super::notepad::ensure_thread_if_own_notepad(&account.client, &body.conversation_id)?;
    if body.unmute {
        account.client.unmute_conversation(&body.conversation_id)?;
    } else {
        let mute_until = body.mute_until.unwrap_or(ramflux_storage::MUTE_UNTIL_TURNED_OFF);
        account.client.mute_conversation(&body.conversation_id, mute_until)?;
    }
    let state = account.client.conversation_list_state(&body.conversation_id)?;
    let (muted, mute_until) =
        account.client.account_db()?.conversation_mute_fields(state.mute_until);
    Ok(local_bus_ok(serde_json::json!({
        "conversation_id": state.conversation_id,
        "archived": state.archived,
        "pin_order": state.pin_order,
        "muted": muted,
        "mute_until": mute_until,
        "hidden_at": state.hidden_at,
        "cleared_at": state.cleared_at,
    })))
}

pub(crate) async fn dispatch_message_receive_request(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    _connection: &LocalBusConnectionState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    let body: LocalBusMessageReceiveRequest = serde_json::from_value(request.body.clone())?;
    let account = local_bus_account_mut(state, account_id)?;
    let before = account
        .pending_deliveries
        .iter()
        .map(|entry| entry.envelope.envelope_id.clone())
        .collect::<BTreeSet<_>>();
    if crate::bus::push_receiver::apply_w1::receive_executor_bound(account)? {
        super::super::sync_driver::wake_due_inbox_retries(account)?;
    } else {
        super::super::sync_driver::run(account).await?;
    }
    if body.auto_fetch_attachments {
        super::super::attachment_scheduler::fetch_for_page(
            account,
            body.conversation_id.as_deref(),
            body.limit,
        )
        .await?;
    }
    let fresh = account
        .pending_deliveries
        .iter()
        .filter(|entry| !before.contains(&entry.envelope.envelope_id))
        .cloned()
        .collect::<Vec<_>>();
    let event = (!fresh.is_empty()).then(|| {
        local_bus_event(
            request,
            account_id,
            "gateway",
            "gateway.deliver",
            serde_json::json!({"entries":fresh}),
        )
    });
    if let Some(acc) = state.accounts.get_mut(account_id) {
        super::task_approval::apply_pending_inbound_decisions(acc);
    }
    if super::agent_approval::has_pending_predecisions(state, account_id) {
        let live_or_inline = state
            .accounts
            .get(account_id)
            .is_some_and(|acc| acc.engine.is_some() || acc.live_session_client().is_ok());
        if live_or_inline {
            if let Err(error) = super::agent_approval::settle_preapproved(state, account_id).await {
                tracing::debug!(
                    account_id = %account_id,
                    %error,
                    "predecided bridge settlement deferred"
                );
            }
        } else if let Some(acc) = state.accounts.get(account_id) {
            acc.signal_task_courier();
        }
    }
    let response_body = serde_json::json!({
        "durable_reader": "message.read",
        "snapshot_sequence": local_bus_account(state, account_id)?.client.account_db()?.journal_bounds()?.head_seq,
    });
    Ok(LocalBusDispatchResult { response_body, event, owner_copy: None })
}

#[cfg(test)]
fn quarantine_projection_failure(
    client: &RamfluxClient,
    device: &str,
    entry: &GatewayInboxEntry,
    error: &SdkError,
) -> bool {
    let result = client.inbox_admission_key(entry).and_then(|key| {
        super::super::sync_driver::quarantine_failure(
            client,
            device,
            entry,
            &key,
            error,
            now_unix_timestamp(),
        )
    });
    match result {
        Ok(quarantined) => quarantined,
        Err(error) => {
            tracing::warn!(%error,"inbox quarantine deferred; continuing receive page");
            false
        }
    }
}

#[cfg(test)]
mod root_tests {
    use super::*;
    #[test]
    fn receipts_use_the_conversation_root_despite_equal_device_names() -> Result<(), SdkError> {
        let root = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "rf-receipt-root-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
        let mut client = RamfluxClient::new();
        client.create_identity_root("alice", [1; 32]);
        client.create_device_branch("alice", "phone", 1, [2; 32]);
        client.open_account_index(&root)?;
        client.create_account("alice", "alice")?;
        client.unlock_account("alice", b"receipt-fixture")?;
        let db = client.account_db()?;
        for (principal, commitment) in [("bob", "bob-root"), ("mallory", "mallory-root")] {
            db.persist_client_record("device", "shared", &serde_json::json!({"device_id":"shared", "principal_id":principal, "principal_commitment":commitment}))?;
            db.persist_client_record(
                "identity",
                principal,
                &serde_json::json!({"contact_identity_commitment":commitment}),
            )?;
        }
        db.persist_client_record(
            "conversation",
            "direct",
            &serde_json::json!({"participants":["alice", "bob"]}),
        )?;
        let config = GatewaySessionConfig::quic(GatewayQuicEndpointConfig {
            bind_addr: "127.0.0.1:0".parse().map_err(|e| SdkError::LocalBus(format!("{e}")))?,
            gateway_addr: "127.0.0.1:1".parse().map_err(|e| SdkError::LocalBus(format!("{e}")))?,
            server_name: "fixture".into(),
            ca_cert: root.join("ca.pem"),
            principal_id: "alice".into(),
            device_id: "phone".into(),
            target_delivery_id: "alice".into(),
            prekey_http_url: None,
        });
        let account = LocalBusAccountState::disconnected(client, config, "alice-root".into());
        let receipt =
            receipt_gateway_message(&account, "direct", "receipt", "shared", "target", 1)?;
        assert_eq!(receipt.recipient_principal_commitment.as_deref(), Some("bob-root"));
        assert_eq!(receipt.recipient_device_id.as_deref(), Some("shared"));
        account.client.account_db()?.persist_client_record(
            "conversation",
            "self",
            &serde_json::json!({"kind":"direct","participants":["alice","alice"]}),
        )?;
        let own_root = ramflux_crypto::identity_root_commitment(
            &account
                .client
                .identity_root
                .as_ref()
                .ok_or(SdkError::IdentityRootMissing)?
                .signing_key
                .verifying_key(),
        );
        let sibling =
            receipt_gateway_message(&account, "self", "own-receipt", "shared", "own-target", 1)?;
        assert_eq!(sibling.recipient_principal_commitment.as_deref(), Some(own_root.as_str()));
        assert_eq!(sibling.recipient_device_id.as_deref(), Some("shared"));
        assert!(
            receipt_gateway_message(&account, "unknown", "receipt", "shared", "target", 1).is_err()
        );
        drop(account);
        Ok(())
    }
}

#[cfg(test)]
mod pending_ack_entry_tests {
    use super::pending_ack_entry;
    use crate::GatewayInboxEntry;
    use crate::SdkError;

    fn entry(
        envelope_id: &str,
        inbox_seq: u64,
        target: &str,
    ) -> Result<GatewayInboxEntry, SdkError> {
        serde_json::from_value(serde_json::json!({
            "inbox_seq": inbox_seq,
            "target_delivery_id": target,
            "envelope": {
                "schema": "ramflux.envelope.v2",
                "version": 2,
                "domain": "ramflux.envelope.v2",
                "ext": {},
                "signing_key_id": "device",
                "signature_alg": "ed25519",
                "signature": "sig",
                "envelope_id": envelope_id,
                "source_principal_id": "peer",
                "source_device_id": "device",
                "target_delivery_id": target,
                "routing_set_id": null,
                "delivery_class": "opaque_event",
                "priority": "normal",
                "ttl": 600,
                "created_at": 1_760_000_000,
                "encrypted_payload": "opaque",
                "payload_hash": "hash"
            }
        }))
        .map_err(|error| SdkError::LocalBus(error.to_string()))
    }

    fn ambiguous(error: SdkError, envelope_id: &str) -> Result<(), SdkError> {
        match error {
            SdkError::InboundRejected(message)
                if message.contains(envelope_id) && message.contains("ambiguous envelope id") =>
            {
                Ok(())
            }
            other => {
                Err(SdkError::LocalBus(format!("expected ambiguous envelope refusal, got {other}")))
            }
        }
    }

    #[test]
    fn zero_matches_keep_the_legacy_id_only_path() -> Result<(), SdkError> {
        let pending = [entry("other", 1, "t1")?];
        assert!(pending_ack_entry(&pending, "wanted", None)?.is_none());
        Ok(())
    }

    #[test]
    fn unique_cache_match_stays_id_only() -> Result<(), SdkError> {
        let pending = [entry("wanted", 7, "t1")?, entry("other", 8, "t2")?];
        assert!(pending_ack_entry(&pending, "wanted", None)?.is_none());
        assert!(pending_ack_entry(&pending, "wanted", None)?.is_none());
        Ok(())
    }

    #[test]
    fn incomplete_cache_same_id_stays_id_only() -> Result<(), SdkError> {
        // Local cache has one candidate. Another sender can submit the same id
        // after this page was populated; manufacturing seq 7 would ACK that old
        // row and leave the node's new pending delivery untouched.
        let pending = [entry("wanted", 7, "t1")?];
        assert!(pending_ack_entry(&pending, "wanted", None)?.is_none());
        Ok(())
    }

    #[test]
    fn explicit_seq_selects_the_cached_row() -> Result<(), SdkError> {
        let pending = [entry("wanted", 7, "t1")?, entry("other", 8, "t2")?];
        let first = pending_ack_entry(&pending, "wanted", Some(7))?
            .ok_or(SdkError::LocalBus("explicit".into()))?;
        let again = pending_ack_entry(&pending, "wanted", Some(7))?
            .ok_or(SdkError::LocalBus("repeat".into()))?;
        assert_eq!(first.inbox_seq, 7);
        assert_eq!(first.target_delivery_id, "t1");
        assert_eq!(again.inbox_seq, first.inbox_seq);
        assert_eq!(again.target_delivery_id, first.target_delivery_id);
        Ok(())
    }

    #[test]
    fn colliding_sender_ids_reject_before_any_ack_effect() -> Result<(), SdkError> {
        let pending = [entry("wanted", 3, "alice")?, entry("wanted", 9, "mallory")?];
        match pending_ack_entry(&pending, "wanted", None) {
            Err(error) => ambiguous(error, "wanted"),
            Ok(_) => Err(SdkError::LocalBus("collision must reject before ACK".into())),
        }
    }

    #[test]
    fn colliding_ids_explicit_seq_selects_one_row() -> Result<(), SdkError> {
        let pending = [entry("wanted", 3, "alice")?, entry("wanted", 9, "mallory")?];
        let entry = pending_ack_entry(&pending, "wanted", Some(9))?
            .ok_or(SdkError::LocalBus("exact mallory".into()))?;
        assert_eq!(entry.inbox_seq, 9);
        assert_eq!(entry.target_delivery_id, "mallory");
        Ok(())
    }
}

#[cfg(test)]
mod projection_failure_tests {
    #[test]
    fn unavailable_quarantine_storage_is_best_effort() -> Result<(), Box<dyn std::error::Error>> {
        let client = crate::RamfluxClient::new();
        let entry: crate::GatewayInboxEntry = serde_json::from_value(serde_json::json!({
            "inbox_seq":1,"target_delivery_id":"target","envelope":{
                "schema":"ramflux.envelope.v2","version":2,"domain":"ramflux.envelope.v2","ext":{},
                "signing_key_id":"device","signature_alg":"ed25519","signature":"invalid",
                "envelope_id":"malformed","source_principal_id":"peer","source_device_id":"device",
                "target_delivery_id":"target","routing_set_id":null,"delivery_class":"opaque_event",
                "priority":"normal","ttl":600,"created_at":1_760_000_000,"encrypted_payload":"opaque","payload_hash":"hash"
            }
        }))?;
        assert!(!super::quarantine_projection_failure(
            &client,
            "local",
            &entry,
            &crate::SdkError::InboundRejected("bad entry".into())
        ));
        Ok(())
    }
}
