// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Persisted recipient ciphertext fanout and writer-owned sender-work completions.
use super::{Intent, LocalBusAccountState, SdkError, publish, w};
use crate::GatewaySessionAccess;
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeviceCopy {
    pub message: crate::GatewayDirectMessage,
    pub envelope: ramflux_protocol::Envelope,
    pub accepted: bool,
    pub material: Option<String>,
}
pub(in crate::bus) struct Flight {
    pub(super) key: String,
    pub(super) generation: String,
    pub(super) copy: usize,
    pub(super) prepared: bool,
    pub envelope: ramflux_protocol::Envelope,
    pub job: Option<crate::send_cost_job::OpenCostJob>,
}
pub(super) fn generation(account: &LocalBusAccountState) -> Result<String, SdkError> {
    let own = account.client.born_v3_account.as_ref().ok_or(SdkError::CustodyModeDowngrade)?;
    Ok(ramflux_protocol::custody::object_hash(own.record())?)
}
pub(in crate::bus) async fn prepare_next(
    account: &mut LocalBusAccountState,
    cursor: &mut String,
) -> Result<Option<Flight>, SdkError> {
    if let Some(flight) = super::prepared::prepare_next(account).await? {
        return Ok(Some(flight));
    }
    let keys =
        account.client.account_db()?.actor_state_key_page_after("reach/outbox/", cursor, 32)?;
    if keys.is_empty() {
        cursor.clear();
        return Ok(None);
    }
    for key in keys {
        cursor.clone_from(&key);
        let mut intent: Intent =
            account.client.account_db()?.load_actor_state(&key)?.ok_or(SdkError::ReplayMismatch)?;
        if intent.state != "pending" {
            continue;
        }
        if crate::prelude::now_unix_timestamp() >= intent.expires_at {
            intent.state = "expired".into();
            intent.completed = true;
            account.client.account_db()?.persist_actor_state(&key, &intent)?;
            publish(&account.client, &intent)?;
            continue;
        }
        let mut engine = account.session_client().await?;
        let prepared = prepare_selected(account, &key, &mut intent, &mut engine).await;
        account.apply_session_metadata(engine);
        if let Err(error) = &prepared {
            intent.last_error = Some(outcome_code(error));
            if matches!(error, SdkError::LocalBusRefused { code, .. } if code == "send_cost_parameters_invalid")
                || matches!(error, SdkError::GatewaySessionRejected(code) if code == "reach_closed")
                || matches!(
                    error,
                    SdkError::UsernameDirectoryRefused(w::DirectoryCode::ReachGrantFull)
                )
            {
                intent.state = "refused".into();
                intent.completed = true;
            }
            account.client.account_db()?.persist_actor_state(&key, &intent)?;
            publish(&account.client, &intent)?;
        }
        return prepared;
    }
    Ok(None)
}

pub(in crate::bus) async fn complete(
    account: &mut LocalBusAccountState,
    flight: Flight,
    cost: Option<ramflux_protocol::send_cost::SendCost>,
) -> Result<(), SdkError> {
    if generation(account)? != flight.generation {
        return Err(SdkError::NetworkingPending);
    }
    account.client.require_native_pair_device_not_revoked()?;
    if flight.prepared {
        return super::prepared::complete(account, flight, cost).await;
    }
    let db = account.client.account_db()?;
    let mut intent: Intent = db.load_actor_state(&flight.key)?.ok_or(SdkError::ReplayMismatch)?;
    if intent.state != "pending" || crate::prelude::now_unix_timestamp() >= intent.expires_at {
        return Ok(());
    }
    refresh_grants(account, intent.control.is_none()).await?;
    if !live(account, &intent)? {
        return Ok(());
    }
    let copy = intent.copies.get_mut(flight.copy).ok_or(SdkError::ReplayMismatch)?;
    if copy.envelope != flight.envelope || copy.accepted {
        return Ok(());
    }
    let mut engine = account.session_client().await?;
    let result = crate::client::recipient_home::submit_addressed(
        &account.client,
        &mut engine,
        flight.envelope,
        Some(&intent.peer_root),
        cost,
    )
    .await;
    account.apply_session_metadata(engine);
    match result {
        Ok(_) => {
            intent.last_error = None;
            copy.accepted = true;
            if let Some(control) = &intent.control {
                account.client.contact_control_submitted(
                    &control.source_key,
                    &intent.peer_root,
                    copy.message.recipient_device_id.as_deref().ok_or(SdkError::ReplayMismatch)?,
                    copy.material.as_deref().ok_or(SdkError::ReplayMismatch)?,
                )?;
            }
            if intent.copies.iter().all(|copy| copy.accepted) {
                intent.state = "submitted".into();
                intent.completed = true;
            }
        }
        Err(error) => {
            if is_cost_required(&error) && !intent.needs_work {
                intent.needs_work = true;
            }
            intent.last_error = Some(outcome_code(&error));
            if matches!(&error, SdkError::GatewaySessionRejected(code) if matches!(code.as_str(), "reach_closed" | "recipient_blocked"))
                || matches!(
                    error.custody_refusal(),
                    Some(
                        ramflux_protocol::custody::CustodyRefusal::ReachClosed
                            | ramflux_protocol::custody::CustodyRefusal::RecipientBlocked
                    )
                )
            {
                intent.state = "refused".into();
                intent.completed = true;
            }
            account.client.account_db()?.persist_actor_state(&flight.key, &intent)?;
            publish(&account.client, &intent)?;
            return Err(error);
        }
    }
    account.client.account_db()?.persist_actor_state(&flight.key, &intent)?;
    publish(&account.client, &intent)?;
    Ok(())
}

pub(super) async fn verified_job(
    account: &LocalBusAccountState,
    engine: &crate::bus::connection_manager::SessionClient,
    peer_root: &str,
    needs_work: bool,
    grant_reply: bool,
) -> Result<
    (crate::prekey::SdkDeviceManifestResponse, Option<crate::send_cost_job::OpenCostJob>),
    SdkError,
> {
    let manifest = account.client.peer_device_manifest(&engine.config, peer_root).await?;
    account.client.persist_fetched_identity_directory(&manifest)?;
    if let Some(reach) = &manifest.reach {
        crate::account_reach::observe(account.client.account_db()?, reach, peer_root)?;
    }
    if !needs_work {
        return Ok((manifest, None));
    }
    if grant_reply
        && account
            .client
            .account_db()?
            .load_actor_state::<ramflux_protocol::account_reach::ReachRecord>(&format!(
                "reach/floor/{peer_root}"
            ))?
            .is_none_or(|record| {
                record.policy.body.mode != ramflux_protocol::account_reach::ReachMode::Open
            })
    {
        return Err(SdkError::GatewaySessionRejected("reach_closed".into()));
    }
    let home = crate::client::recipient_home::pin_choice(&account.client, peer_root, None)?
        .or_else(|| engine.config.custody.as_ref().map(|own| own.node_id.clone()))
        .ok_or(w::DirectoryCode::DirectoryUnavailable)?;
    let fingerprint =
        crate::client::recipient_home::pinned_node_fingerprint(&account.client, peer_root)
            .or_else(|_| {
                engine
                    .config
                    .custody
                    .as_ref()
                    .filter(|own| own.node_id == home)
                    .ok_or(w::DirectoryCode::DirectoryUnavailable.into())
                    .and_then(|own| crate::contact_node_fingerprint(&own.node_public_key))
            })?;
    let node_public_key =
        if let Some(own) = engine.config.custody.as_ref().filter(|own| own.node_id == home) {
            own.node_public_key.clone()
        } else if let Some(cached) = account
            .client
            .account_db()?
            .load_actor_state::<String>(&format!("reach/node-key/{home}"))?
        {
            cached
        } else {
            let record = crate::node::fetch_client_record(&home).await?;
            if record.node_id != home {
                return Err(crate::ContactReason::NodeFingerprintMismatch.into());
            }
            record.node_public_key
        };
    if crate::contact_node_fingerprint(&node_public_key)? != fingerprint {
        return Err(crate::ContactReason::NodeFingerprintMismatch.into());
    }
    let params =
        manifest.send_cost.as_deref().cloned().ok_or(w::DirectoryCode::DirectoryUnavailable)?;
    crate::send_cost_job::verify_parameters(&params, &home, &node_public_key)?;
    let job = crate::send_cost_job::OpenCostJob {
        params,
        destination_node: home,
        node_public_key,
        sender_root: account.principal_commitment.clone(),
        recipient_root: peer_root.to_owned(),
    };
    Ok((manifest, Some(job)))
}

async fn seal_targets(
    account: &LocalBusAccountState,
    engine: &mut crate::bus::connection_manager::SessionClient,
    intent: &mut Intent,
    key: &str,
    manifest: crate::prekey::SdkDeviceManifestResponse,
) -> Result<(), SdkError> {
    if manifest.devices.len() > 64 {
        return Err(w::DirectoryCode::Capacity.into());
    }
    if intent.targets.is_none() {
        if manifest.devices.is_empty() {
            return Err(SdkError::NetworkingPending);
        }
        intent.targets = Some(manifest.devices.clone());
        account.client.account_db()?.persist_actor_state(key, intent)?;
    }
    if let Some(targets) = intent.targets.clone() {
        for device in &targets {
            if intent
                .copies
                .iter()
                .any(|copy| copy.message.target_delivery_id == device.target_delivery_id)
            {
                continue;
            }
            let message = crate::GatewayDirectMessage {
                conversation_id: intent.conversation_id.clone(),
                message_id: intent.message_id.clone(),
                envelope_id: ramflux_crypto::blake3_256_base64url(
                    "ramflux.conversation.envelope.v1",
                    &ramflux_protocol::canonical_json_bytes(&(
                        &intent.message_id,
                        &intent.peer_root,
                        &device.device_id,
                    ))?,
                ),
                source_principal_id: engine.config.principal_id.clone(),
                sender_id: engine.config.device_id.clone(),
                recipient_device_id: Some(device.device_id.clone()),
                recipient_principal_commitment: Some(intent.peer_root.clone()),
                target_delivery_id: device.target_delivery_id.clone(),
                encrypted_body: Vec::new(),
                created_at: crate::prelude::now_unix_timestamp(),
                ttl: account.client.content_ttl()?,
            };
            let material = intent
                .control
                .as_ref()
                .map(|_| {
                    account.client.contact_control_material(&intent.peer_root, &device.device_id)
                })
                .transpose()?;
            let (message, envelope) = if let Some(control) = &intent.control {
                let mut message = message;
                let (identity, _) = crate::RamfluxClient::decode_generated_inner(&control.body)?;
                message.message_id = ramflux_protocol::encode_base64url(&identity.id);
                let sealed = account
                    .client
                    .seal_routed_as(
                        engine,
                        &message,
                        &control.body,
                        crate::client::routed::Route::control(),
                    )
                    .await?;
                let envelope = crate::dm::gateway_generated_envelope_from_sealed(
                    &account.client,
                    &engine.sealing_config()?,
                    &mut message,
                    sealed,
                )?;
                (message, envelope)
            } else {
                account.client.seal_open_text_via_gateway(engine, message, &intent.text).await?
            };
            let db = account.client.account_db()?;
            let message_id = message.message_id.clone();
            intent.copies.push(DeviceCopy { message, envelope, accepted: false, material });
            if let Err(error) = db.write_transaction(|| {
                db.bind_message_container_reference(&message_id, key)?;
                db.persist_actor_state(key, intent)?;
                Ok::<_, SdkError>(())
            }) {
                intent.copies.pop();
                return Err(error);
            }
            publish(&account.client, intent)?;
        }
    }
    Ok(())
}

async fn prepare_selected(
    account: &LocalBusAccountState,
    key: &str,
    intent: &mut Intent,
    engine: &mut crate::bus::connection_manager::SessionClient,
) -> Result<Option<Flight>, SdkError> {
    refresh_grants(account, intent.control.is_none()).await?;
    if !live(account, intent)? {
        intent.state = "refused".into();
        intent.completed = true;
        intent.last_error = Some("reach_grant_withdrawn".into());
        account.client.account_db()?.persist_actor_state(key, intent)?;
        publish(&account.client, intent)?;
        return Ok(None);
    }
    let has_center = account
        .client
        .account_db()?
        .load_actor_state::<w::NativeDirectoryPin>("reach/center")?
        .is_some();
    if intent.permission.is_none()
        && (intent.control.is_none()
            || (has_center && intent.control.as_ref().is_some_and(|control| control.request)))
    {
        intent.permission = crate::reach_grants::change(
            &account.client,
            &engine.config,
            &intent.peer_root,
            Some(false),
            &intent.operation_id,
        )
        .await?;
        account.client.account_db()?.persist_actor_state(key, intent)?;
    }
    let (manifest, job) =
        verified_job(account, engine, &intent.peer_root, intent.needs_work, intent.grant_reply)
            .await?;
    seal_targets(account, engine, intent, key, manifest).await?;
    let Some((copy, pending)) = intent.copies.iter().enumerate().find(|(_, copy)| !copy.accepted)
    else {
        intent.state = "submitted".into();
        intent.completed = true;
        account.client.account_db()?.persist_actor_state(key, intent)?;
        publish(&account.client, intent)?;
        return Ok(None);
    };
    Ok(Some(Flight {
        key: key.to_owned(),
        generation: generation(account)?,
        copy,
        prepared: false,
        envelope: pending.envelope.clone(),
        job,
    }))
}

fn live(account: &LocalBusAccountState, intent: &Intent) -> Result<bool, SdkError> {
    if account.client.friend_rejection_reason(&intent.peer_root)?.is_some()
        || account
            .client
            .account_db()?
            .contact_request_fence(&intent.peer_root, crate::time::now_unix_timestamp())?
            .is_some_and(|(state, _)| state == "blocked")
    {
        return Ok(false);
    }
    if super::withdrawal(&account.client, &intent.conversation_id)? > intent.withdrawal_revision {
        return Ok(false);
    }
    if let Some(control) = &intent.control {
        return account.client.contact_control_live(&control.source_key);
    }
    Ok(true)
}
fn is_cost_required(error: &SdkError) -> bool {
    matches!(error, SdkError::GatewaySessionRejected(code) if code == "send_cost_required")
        || matches!(
            error.custody_refusal(),
            Some(ramflux_protocol::custody::CustodyRefusal::SendCostRequired)
        )
}

async fn refresh_grants(
    account: &LocalBusAccountState,
    require_center: bool,
) -> Result<(), SdkError> {
    let Some(pin) =
        account.client.account_db()?.load_actor_state::<w::NativeDirectoryPin>("reach/center")?
    else {
        return if require_center {
            Err(w::DirectoryCode::DirectoryUnavailable.into())
        } else {
            Ok(())
        };
    };
    crate::reach_grants::refresh(&account.client, &account.gateway_config, &pin).await
}

fn outcome_code(error: &SdkError) -> String {
    match error {
        SdkError::LocalBusRefused { code, .. } | SdkError::GatewaySessionRejected(code) => {
            code.clone()
        }
        SdkError::UsernameDirectoryRefused(code) => code.as_str().into(),
        _ => crate::prelude::local_bus_error_code(error).into(),
    }
}
