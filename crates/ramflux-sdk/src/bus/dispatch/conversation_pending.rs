// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Private, expiring conversation sends held by MLS establishment; resumed on the account writer.
use crate::attachment_send::send_journal;
use crate::bus::connection_manager::CooperativeYield;
use crate::prelude::*;
use serde::{Deserialize, Serialize};

const PREFIX: &str = "conversation-intent/send/";
const CURSOR: &str = "conversation-pending-cursor";
const MAX_BODY: usize = 1 << 20;
const BATCH: usize = 4;
/// A published device must not hold delivery to the person's current devices indefinitely.
pub(super) const DEVICE_ADD_HOLD_SECS: i64 = 10;
const DEVICE_ADD_PREFIX: &str = "conversation-intent/device-add/";

#[derive(Deserialize, Serialize)]
struct DeviceAddWait {
    until: i64,
    expires_at: i64,
}

#[derive(Deserialize, Serialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct Pending {
    account: String,
    operation: String,
    conversation: String,
    message: String,
    body: String,
    #[serde(default)]
    accept_seq: u64,
    expires_at: i64,
}
#[derive(Default, Deserialize, Serialize)]
struct Cursor {
    key: String,
    expires_at: i64,
}

fn key(operation: &str) -> String {
    send_journal::key(operation).replace("conversation-send/", PREFIX)
}

pub(super) fn device_add_key(operation: &str) -> String {
    send_journal::key(operation).replace("conversation-send/", DEVICE_ADD_PREFIX)
}

/// Queue the original intent and retain its first Add deadline across retries and restarts.
pub(super) fn wait_for_device_add(
    client: &RamfluxClient,
    request: &LocalBusFrame,
    message: &str,
    conversation: &str,
) -> Result<bool, SdkError> {
    queue(client, request, message, conversation)?;
    let operation = request.operation_id.as_deref().ok_or(SdkError::ReplayMismatch)?;
    let db = client.account_db()?;
    let now = now_unix_timestamp();
    db.write_transaction(|| {
        let key = device_add_key(operation);
        if let Some(wait) = db.load_actor_state::<DeviceAddWait>(&key)? {
            return Ok(now < wait.until);
        }
        super::conversation_journal::capacity(client, "conversation-intent/")?;
        let pending = db
            .load_actor_state::<Pending>(&self::key(operation))?
            .ok_or(SdkError::ReplayMismatch)?;
        let until = now.saturating_add(DEVICE_ADD_HOLD_SECS).min(pending.expires_at);
        db.persist_message_actor_state(
            message,
            &key,
            &DeviceAddWait { until, expires_at: pending.expires_at },
        )?;
        Ok(now < until)
    })
}

pub(super) fn queue(
    client: &RamfluxClient,
    request: &LocalBusFrame,
    message: &str,
    conversation: &str,
) -> Result<(), SdkError> {
    let operation = request.operation_id.as_deref().ok_or(SdkError::ReplayMismatch)?;
    let db = client.account_db()?;
    db.write_transaction(|| {
        let key = key(operation);
        if db.actor_state_exists(&key)? {
            return Ok(());
        }
        super::conversation_journal::capacity(client, "conversation-intent/")?;
        let receipt = db
            .load_actor_state::<send_journal::SendRecord>(&send_journal::key(operation))?
            .ok_or(SdkError::ReplayMismatch)?;
        let body = zeroize::Zeroizing::new(serde_json::to_string(&request.body)?);
        if body.len() > MAX_BODY {
            return Err(SdkError::LocalBus("pending conversation send exceeds frame bound".into()));
        }
        let seq_key = "conversation-intent-accept-seq";
        let accept_seq = db.load_actor_state::<u64>(seq_key)?.unwrap_or(0).saturating_add(1);
        db.persist_actor_state(seq_key, &accept_seq)?;
        db.persist_message_actor_state(
            message,
            &key,
            &Pending {
                account: request.account_id.clone().ok_or(SdkError::ReplayMismatch)?,
                operation: operation.into(),
                conversation: conversation.into(),
                message: message.into(),
                body: body.to_string(),
                accept_seq,
                expires_at: receipt.expires_at.min(now_unix_timestamp().saturating_add(
                    i64::try_from(super::conversation_security::STRANGER_TTL).unwrap_or(i64::MAX),
                )),
            },
        )?;
        Ok(())
    })
}

pub(super) fn bind_delivery(
    client: &RamfluxClient,
    operation: &str,
    conversation: &str,
    event: Option<&str>,
) -> Result<(), SdkError> {
    let Some(event) = event else { return Ok(()) };
    let db = client.account_db()?;
    let key = key(operation);
    db.write_transaction(|| {
        if db.message_is_deleted(event)? {
            complete(client, operation, conversation)?;
        } else if db.actor_state_exists(&key)? {
            // Either the pending UI identity or its allocated event may retire the payload.
            db.bind_message_container_reference(event, &key)?;
        }
        Ok(())
    })
}

pub(super) fn complete(
    client: &RamfluxClient,
    operation: &str,
    conversation: &str,
) -> Result<(), SdkError> {
    client.account_db()?.write_transaction(|| {
        client.account_db()?.remove_actor_state(&key(operation))?;
        client.account_db()?.remove_actor_state(&device_add_key(operation))?;
        super::conversation_security::complete_pending_send(client, conversation, operation)
    })
}

pub(super) async fn drain(
    account: &mut LocalBusAccountState,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<(), SdkError> {
    let now = now_unix_timestamp();
    let db = account.client.account_db()?;
    db.expire_actor_states(PREFIX, now)?;
    let keys = db.actor_state_key_page(PREFIX, super::conversation_journal::LIMIT)?;
    let mut ordered = Vec::with_capacity(keys.len());
    for key in keys {
        if let Some(pending) = db.load_actor_state::<Pending>(&key)? {
            ordered.push((pending.accept_seq, key));
        }
    }
    ordered.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    let ordered_keys: Vec<String> = ordered.into_iter().map(|(_, key)| key).collect();
    let cursor = db.load_actor_state::<Cursor>(CURSOR)?.unwrap_or_default();
    let start = ordered_keys
        .iter()
        .position(|key| *key == cursor.key)
        .map_or(0, |idx| (idx + 1) % ordered_keys.len().max(1));
    let selected: Vec<_> = ordered_keys
        .iter()
        .skip(start)
        .chain(ordered_keys.iter().take(start))
        .take(BATCH)
        .cloned()
        .collect();
    for key in selected {
        if yield_signal.is_some_and(CooperativeYield::requested) {
            break;
        }
        let db = account.client.account_db()?;
        db.persist_actor_state(
            CURSOR,
            &Cursor { key: key.clone(), expires_at: now.saturating_add(86_400) },
        )?;
        let Some(pending) = db.load_actor_state::<Pending>(&key)? else { continue };
        if db.message_is_deleted(&pending.message)?
            || db
                .load_actor_state::<send_journal::SendRecord>(&send_journal::key(
                    &pending.operation,
                ))?
                .is_some_and(|receipt| receipt.completed || receipt.cancelled)
        {
            complete(&account.client, &pending.operation, &pending.conversation)?;
            continue;
        }
        if pending.body.len() > MAX_BODY {
            return Err(SdkError::LocalBus("stored pending send exceeds frame bound".into()));
        }
        let body = serde_json::from_str(&pending.body)?;
        let mut request = LocalBusFrame::request(
            format!("pending-{}", ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)),
            Some(pending.account.clone()),
            "conversation",
            "conversation.send",
            body,
        );
        request.operation_id = Some(pending.operation.clone());
        let was_sealing = account.send_flight.sealing;
        account.send_flight.sealing = true;
        let result = Box::pin(super::conversation_send::send_account(&request, account)).await;
        account.send_flight.sealing = was_sealing;
        super::super::secrets::wipe(&mut request.body);
        match result {
            Ok(outcome) => {
                let staged =
                    account.send_flight.staged.iter().any(|row| row.operation == pending.operation);
                if !staged
                    && outcome
                        .response_body
                        .get("delivery_state")
                        .and_then(serde_json::Value::as_str)
                        != Some("pending")
                {
                    complete(&account.client, &pending.operation, &pending.conversation)?;
                }
            }
            Err(error) => {
                let code = crate::bus::io::local_bus_error_code(&error);
                if matches!(
                    code,
                    "TargetDeleted"
                        | "cancelled"
                        | "expired"
                        | "layout_invalid"
                        | "file_too_large"
                        | "manifest_too_large"
                ) {
                    complete(&account.client, &pending.operation, &pending.conversation)?;
                } else {
                    tracing::debug!(error_code = code, "pending conversation send deferred");
                }
            }
        }
    }
    Ok(())
}
