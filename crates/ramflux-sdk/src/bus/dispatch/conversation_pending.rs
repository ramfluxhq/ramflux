// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Private, expiring conversation sends held by MLS establishment; resumed on the account writer.
use crate::attachment_send::send_journal;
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
        db.persist_message_actor_state(
            message,
            &key,
            &Pending {
                account: request.account_id.clone().ok_or(SdkError::ReplayMismatch)?,
                operation: operation.into(),
                conversation: conversation.into(),
                message: message.into(),
                body: body.to_string(),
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
    command_waiting: Option<&std::sync::atomic::AtomicUsize>,
) -> Result<(), SdkError> {
    let now = now_unix_timestamp();
    let db = account.client.account_db()?;
    db.expire_actor_states(PREFIX, now)?;
    let keys = db.actor_state_key_page(PREFIX, super::conversation_journal::LIMIT)?;
    let cursor = db.load_actor_state::<Cursor>(CURSOR)?.unwrap_or_default();
    let start = keys.partition_point(|key| *key <= cursor.key);
    let selected: Vec<_> =
        keys.iter().skip(start).chain(keys.iter().take(start)).take(BATCH).cloned().collect();
    for key in selected {
        if command_waiting
            .is_some_and(|waiting| waiting.load(std::sync::atomic::Ordering::Acquire) > 0)
        {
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
                .is_some_and(|receipt| receipt.completed)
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
        let result = Box::pin(super::conversation_send::send_account(&request, account)).await;
        super::super::secrets::wipe(&mut request.body);
        if let Err(error) = result {
            tracing::debug!(
                error_code = crate::bus::io::local_bus_error_code(&error),
                "pending conversation send deferred"
            );
        }
    }
    Ok(())
}
