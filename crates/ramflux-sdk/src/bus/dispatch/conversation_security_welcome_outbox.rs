// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable MLS Welcome fan-out outbox and graceful-stop flush.

use super::{
    LocalBusAccountState, RamfluxClient, STRANGER_TTL, SdkError, Value, WELCOME_OUTBOX, inflight,
    later, now_u64, now_unix_timestamp, schedule_observed_devices, welcome_wait,
};
use crate::bus::connection_manager::CooperativeYield;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct WelcomeSend {
    pub(super) anchor: String,
    pub(super) frame: Vec<u8>,
    pub(super) created_at: i64,
    pub(super) expires_at: i64,
}

fn welcome_envelope(
    client: &RamfluxClient,
    target_delivery_id: &str,
    pending: &WelcomeSend,
) -> Result<ramflux_protocol::Envelope, SdkError> {
    let branch = client
        .device_branch
        .as_ref()
        .ok_or_else(|| SdkError::GatewaySessionRejected("sealing config incomplete".into()))?;
    let nested = crate::dm::SdkDmEncryptedEnvelope {
        source_principal_commitment: Some(client.own_account_anchor()?),
        schema: "ramflux.sdk.dm_x3dh_envelope.v2".to_owned(),
        version: 2,
        x3dh: None,
        ciphertext: ramflux_crypto::DmCiphertext {
            session_id: String::new(),
            counter: 0,
            nonce: [0; 12],
            ciphertext: pending.frame.clone(),
            ratchet_public_key: None,
            previous_chain_length: 0,
            sender_device_id_hash: [0; 32],
            recipient_device_id_hash: [0; 32],
            device_epoch: 0,
            message_event_id: String::new(),
            canonical_header_bytes: Vec::new(),
            header_hash: String::new(),
            key_commitment: String::new(),
            franking_commitment: String::new(),
            commitment: String::new(),
            ciphertext_hash: String::new(),
        },
        collapse_tag: None,
        report_commitment: None,
    };
    let encrypted_payload =
        ramflux_protocol::message::outer::wire_encrypted_payload(&serde_json::to_vec(&nested)?)
            .map_err(|error| SdkError::InboundRejected(error.to_string()))?;
    let payload_hash = ramflux_crypto::blake3_256_base64url(
        ramflux_protocol::domain::ENVELOPE,
        encrypted_payload.as_bytes(),
    );
    let envelope_id = ramflux_crypto::blake3_256_base64url(
        "ramflux.mls.welcome.v1",
        &ramflux_protocol::canonical_json_bytes(&(target_delivery_id, &pending.frame))?,
    );
    let mut envelope = ramflux_protocol::Envelope {
        schema: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
        version: 2,
        domain: ramflux_protocol::message::outer::CANDIDATE_ENVELOPE_SCHEMA.to_owned(),
        ext: ramflux_protocol::Ext::default(),
        signed: crate::gateway::helpers::sdk_device_signed_fields(&branch.device_id, ""),
        envelope_id,
        source_principal_id: branch.principal_id.clone(),
        source_device_id: branch.device_id.clone(),
        target_delivery_id: target_delivery_id.to_owned(),
        routing_set_id: None,
        delivery_class: ramflux_protocol::DeliveryClass::Message,
        priority: ramflux_protocol::Priority::Normal,
        ttl: client.content_ttl()?,
        created_at: pending.created_at,
        encrypted_payload,
        payload_hash,
        delivery_mode: Some("durable".into()),
        collapse_tag: None,
        report_commitment: None,
    };
    crate::dm::apply_candidate_named_fields_with(&mut envelope, None, None);
    envelope
        .ext
        .ext
        .insert("source_root_commitment".into(), Value::String(client.own_account_anchor()?));
    let frame = ramflux_crypto::parse_report_plaintext(&pending.frame)?;
    let a0 = ramflux_protocol::message::outer::encode_candidate_report_a0(
        &ramflux_protocol::message::outer::candidate_report_a0_from_envelope(&envelope)?,
    )?;
    envelope.report_commitment = Some(ramflux_protocol::encode_base64url(
        ramflux_crypto::report_commitment(frame.opening(), frame.inner(), &a0)?,
    ));
    envelope.signed.signature =
        ramflux_crypto::sign_protocol_object_with_device_branch(branch, &envelope)?;
    Ok(envelope)
}

pub(super) fn queue_welcome(
    client: &RamfluxClient,
    anchor: &str,
    welcome: &[u8],
) -> Result<String, SdkError> {
    let key = format!(
        "{WELCOME_OUTBOX}{}",
        ramflux_protocol::hash_base64url(
            "ramflux.mls.welcome-fanout.v1",
            &ramflux_protocol::canonical_json_bytes(&(anchor, welcome))?
        )
    );
    let db = client.account_db()?;
    if db.actor_state_exists(&key)? {
        return Ok(key);
    }
    let opening = zeroize::Zeroizing::new(ramflux_crypto::random_32()?);
    db.persist_actor_state(
        &key,
        &WelcomeSend {
            anchor: anchor.into(),
            frame: ramflux_crypto::frame_report_plaintext(welcome, &opening)?.as_bytes().to_vec(),
            created_at: now_unix_timestamp(),
            expires_at: later(now_u64(), STRANGER_TTL),
        },
    )?;
    Ok(key)
}

pub(super) async fn drain_welcomes(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
) -> Result<(), SdkError> {
    drain_welcomes_cooperative(client, engine, None).await
}

pub(super) async fn drain_welcomes_cooperative(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.expire_actor_states(WELCOME_OUTBOX, now_unix_timestamp())?;
    for key in db.actor_state_key_page(WELCOME_OUTBOX, 16)? {
        if yield_signal.is_some_and(CooperativeYield::requested) {
            break;
        }
        if let Some(row) = db.load_actor_state::<WelcomeSend>(&key)? {
            match submit_welcome(client, engine, &row).await {
                Ok(()) => db.remove_actor_state(&key)?,
                Err(error) if is_terminal_welcome_drop(&error) => {
                    db.remove_actor_state(&key)?;
                }
                Err(error) if is_unsendable_oversize_welcome(&row, &error) => {
                    db.remove_actor_state(&key)?;
                    if let Ok(own) = client.own_account_anchor()
                        && row.anchor == own
                        && let Ok(Some(authority)) =
                            client.current_custody_authority(&own, now_u64())
                    {
                        schedule_observed_devices(client, &authority, true)?;
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn is_terminal_welcome_drop(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::GatewaySessionRejected(code)
            if matches!(code.as_str(), "recipient_blocked" | "reach_closed")
    ) || matches!(
        error.custody_refusal(),
        Some(
            ramflux_protocol::custody::CustodyRefusal::RecipientBlocked
                | ramflux_protocol::custody::CustodyRefusal::ReachClosed
        )
    )
}

pub(super) fn is_unsendable_oversize_welcome(row: &WelcomeSend, error: &SdkError) -> bool {
    row.frame.len() > ramflux_protocol::message::outer::MAX_CIPHERTEXT_BYTES
        && (matches!(error, SdkError::PayloadTooLarge)
            || matches!(error, SdkError::GatewaySessionRejected(code) if code == "payload_too_large")
            || error.custody_refusal()
                == Some(ramflux_protocol::custody::CustodyRefusal::PayloadTooLarge))
}

/// Graceful-stop flush over the session that is still live: first commits whose answer was
/// dropped are finished (their Welcome queued), then the durable Welcome outbox is sent.
/// It never waits for a connection: a session that is not live, or a failed submission,
/// leaves the markers and outbox rows for the restart recovery. The caller bounds the flush.
///
/// # Errors
/// Returns the storage or submission error; the unsent rows stay in the outbox.
pub(crate) async fn flush_welcomes_on_stop(
    account: &mut LocalBusAccountState,
) -> Result<(), SdkError> {
    if account.client.account_db()?.actor_state_key_page(WELCOME_OUTBOX, 1)?.is_empty()
        && !inflight::any(&account.client)?
    {
        return Ok(());
    }
    let mut engine = account.live_session_client()?;
    let result = async {
        inflight::resume(&account.client, &mut engine).await?;
        drain_welcomes(&account.client, &mut engine).await
    }
    .await;
    account.apply_session_metadata(engine);
    result
}

pub(super) async fn fan_welcome(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    anchor: &str,
    welcome: &[u8],
) -> Result<(), SdkError> {
    if welcome.is_empty() {
        return Ok(());
    }
    let key = queue_welcome(client, anchor, welcome)?;
    let row = client
        .account_db()?
        .load_actor_state::<WelcomeSend>(&key)?
        .ok_or_else(|| SdkError::InboundRejected("queued MLS Welcome is absent".into()))?;
    submit_welcome(client, engine, &row).await?;
    client.account_db()?.remove_actor_state(&key)?;
    Ok(())
}

async fn submit_welcome(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    pending: &WelcomeSend,
) -> Result<(), SdkError> {
    let anchor = pending.anchor.as_str();
    let manifest =
        client.cache_verified_device_manifest(engine.config(), anchor, "mls_welcome").await?;
    let roster = client
        .custody_message_roster(anchor, &manifest.principal_id)?
        .ok_or(SdkError::NetworkingPending)?;
    let own = client.owned_device_identity()?;
    if anchor != own.root_commitment() && roster.devices.is_empty() {
        return Err(SdkError::NetworkingPending);
    }
    let now = crate::custody::network_now()?;
    tracing::debug!(
        directory_devices = manifest.devices.len(),
        message_devices = roster.devices.len(),
        "MLS Welcome recipient roster"
    );
    // An authority-only response proves the head but contains no prekey directory entries.
    // Welcome recipients need current message authorization, not another prekey lookup.
    let mut delivered = 0usize;
    let mut deferred_cost = false;
    for device in &roster.authority.envelope().body.devices {
        if !roster.devices.contains(&device.device_id) {
            continue;
        }
        if anchor == own.root_commitment() && device.device_id == own.device_id() {
            continue;
        }
        if !welcome_wait::message_device_live(
            &roster.authority,
            anchor,
            &device.device_id,
            device.device_epoch,
            now,
        ) {
            continue;
        }
        let target = ramflux_protocol::qualified_device_id(anchor, &device.device_id)?;
        let envelope = welcome_envelope(client, &target, pending)?;
        match crate::bus::username_directory::open_messages::submit_or_queue(
            client,
            engine,
            envelope,
            anchor,
            pending.expires_at,
        )
        .await
        {
            Ok(()) => {
                delivered = delivered.saturating_add(1);
            }
            Err(SdkError::NetworkingPending) => {
                deferred_cost = true;
            }
            Err(error) => return Err(error),
        }
    }
    finish_welcome_fanout(anchor == own.root_commitment(), delivered, deferred_cost)
}

fn finish_welcome_fanout(
    is_own_anchor: bool,
    delivered: usize,
    deferred_cost: bool,
) -> Result<(), SdkError> {
    if deferred_cost || (!is_own_anchor && delivered == 0) {
        return Err(SdkError::NetworkingPending);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_device_welcome_fanout_retains_outbox_whenever_any_device_defers_for_send_cost() {
        assert!(matches!(finish_welcome_fanout(false, 7, true), Err(SdkError::NetworkingPending)));
        assert!(matches!(finish_welcome_fanout(true, 0, true), Err(SdkError::NetworkingPending)));
        assert!(matches!(finish_welcome_fanout(false, 0, false), Err(SdkError::NetworkingPending)));
        assert!(finish_welcome_fanout(false, 8, false).is_ok());
        assert!(finish_welcome_fanout(true, 0, false).is_ok());
    }
}
