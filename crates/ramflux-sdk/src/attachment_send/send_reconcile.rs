// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Content-free reconciliation of an authored send, before and after network effects.

use crate::{GatewayDirectMessage, RamfluxClient, SdkError};
use ramflux_storage::AccountDb;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use super::send_journal::{self, SendDelivery, SendRecord};
use super::{CODE_CANCELLED, CODE_DUPLICATE, CODE_LAYOUT_INVALID, Refusal};

/// Upper bound on the recipient devices one send operation may freeze.
const MAX_PLANNED_TARGETS: usize = 1024;

pub(crate) const PREPARE_OPERATION: &str = "conversation-send-prepare/";

#[derive(Serialize, Deserialize)]
struct PrepareBinding {
    operation: String,
    expires_at: i64,
}

fn binding_key(prepare: &str) -> String {
    format!(
        "{PREPARE_OPERATION}{}",
        ramflux_crypto::blake3_256_base64url(
            "ramflux.conversation.send.prepare.v1",
            prepare.as_bytes(),
        )
    )
}

/// Installed only around the delivery of one conversation operation. Other authored events
/// (sender-key distribution, own copies, controls) must not acquire this operation's identity.
pub(crate) struct Context {
    pub operation: String,
    pub client_message_id: String,
    active: Arc<AtomicBool>,
}

pub(crate) struct Guard(Arc<AtomicBool>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(crate) fn enter(client: &mut RamfluxClient, operation: &str, token: &str) -> Guard {
    let active = Arc::new(AtomicBool::new(true));
    client.conversation_send = Some(Context {
        operation: operation.into(),
        client_message_id: token.into(),
        active: Arc::clone(&active),
    });
    Guard(active)
}

fn context(client: &RamfluxClient) -> Option<&Context> {
    client.conversation_send.as_ref().filter(|ctx| ctx.active.load(Ordering::Acquire))
}

pub(crate) fn current_client_message_id(client: &RamfluxClient) -> Option<&str> {
    context(client).map(|ctx| ctx.client_message_id.as_str())
}

pub(crate) fn client_message_id(account: &str, operation: &str) -> Result<String, SdkError> {
    Ok(ramflux_crypto::blake3_256_base64url(
        "ramflux.conversation.send.v1",
        &ramflux_protocol::canonical_json_bytes(&(account, operation))?,
    ))
}

pub(crate) fn initialize(
    client: &RamfluxClient,
    operation: &str,
    body: &Value,
    record: &mut SendRecord,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    record.client_message_id = client_message_id(&db.local_account_id, operation)?;
    record.conversation_id =
        body.get("conversation_id").and_then(Value::as_str).unwrap_or("").into();
    if let Some(prepares) = body.get("prepares").and_then(Value::as_array) {
        if prepares.len() > super::MAX_ATTACHMENTS {
            return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
        }
        for prepare in prepares {
            let id = prepare
                .get("prepare_id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty() && id.len() <= 256)
                .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
            if record.prepare_ids.iter().any(|old| old == id) {
                return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
            }
            let key = binding_key(id);
            if let Some(old) = db.load_actor_state::<PrepareBinding>(&key)?
                && old.operation != operation
            {
                return Err(Refusal::new(CODE_DUPLICATE).into());
            }
            db.persist_actor_state(
                &key,
                &PrepareBinding { operation: operation.into(), expires_at: record.expires_at },
            )?;
            record.prepare_ids.push(id.into());
        }
    }
    Ok(())
}

fn load(db: &AccountDb, operation: &str) -> Result<SendRecord, SdkError> {
    db.load_actor_state(&send_journal::key(operation))?.ok_or(SdkError::ReplayMismatch)
}

pub(crate) fn replay(client: &RamfluxClient, operation: &str) -> Result<Option<Value>, SdkError> {
    let record = load(client.account_db()?, operation)?;
    if record.response.is_some() {
        return Ok(record.response);
    }
    if record.cancelled {
        return Err(Refusal::new(CODE_CANCELLED).into());
    }
    Ok(None)
}

/// The immutable authored alias and this record are written in the same transaction.
pub(crate) fn bind_identity(
    client: &RamfluxClient,
    token: &str,
    message_id: &str,
    conversation_id: &str,
) -> Result<(), SdkError> {
    let Some(context) = context(client) else { return Ok(()) };
    if token != context.client_message_id {
        return Ok(());
    }
    let db = client.account_db()?;
    let mut record = load(db, &context.operation)?;
    if record.cancelled {
        return Err(Refusal::new(CODE_CANCELLED).into());
    }
    if record.message_id.as_deref().is_some_and(|old| old != message_id) {
        return Err(SdkError::ReplayMismatch);
    }
    record.message_id = Some(message_id.into());
    record.conversation_id = conversation_id.into();
    db.persist_actor_state(&send_journal::key(&context.operation), &record)?;
    Ok(())
}

fn same_target(row: &SendDelivery, root: Option<&str>, target: &str) -> bool {
    row.target == target && row.recipient_principal_commitment.as_deref() == root
}

/// Freeze the original recipient set. A replay may not add newly discovered devices.
pub(crate) fn plan(
    client: &RamfluxClient,
    targets: &[(Option<String>, String)],
) -> Result<(), SdkError> {
    let Some(context) = context(client) else { return Ok(()) };
    if targets.len() > MAX_PLANNED_TARGETS {
        return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
    }
    let db = client.account_db()?;
    db.write_transaction(|| {
        let mut record = load(db, &context.operation)?;
        if record.cancelled {
            return Err(Refusal::new(CODE_CANCELLED).into());
        }
        if !record.deliveries.is_empty() {
            if record.deliveries.len() != targets.len()
                || targets.iter().any(|(root, target)| {
                    !record.deliveries.iter().any(|row| same_target(row, root.as_deref(), target))
                })
            {
                return Err(Refusal::new(super::CODE_AUTHORITY_UNAVAILABLE).into());
            }
            return Ok(());
        }
        for (root, target) in targets {
            if record.deliveries.iter().any(|row| same_target(row, root.as_deref(), target)) {
                return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
            }
            record.deliveries.push(SendDelivery {
                target: target.clone(),
                recipient_principal_commitment: root.clone(),
                state: "planned".into(),
                error_code: None,
            });
        }
        db.persist_actor_state(&send_journal::key(&context.operation), &record)?;
        Ok(())
    })
}

pub(crate) fn submitted(
    client: &RamfluxClient,
    root: Option<&str>,
    target: &str,
) -> Result<Option<String>, SdkError> {
    let Some(context) = context(client) else { return Ok(None) };
    let record = load(client.account_db()?, &context.operation)?;
    Ok(record
        .deliveries
        .iter()
        .any(|row| same_target(row, root, target) && row.state == "submitted")
        .then_some(record.message_id)
        .flatten())
}

/// Persist possible effects before a network call, and acknowledgement after it returns.
pub(crate) fn delivery(
    client: &RamfluxClient,
    message: &GatewayDirectMessage,
    outcome: Option<Result<(), &SdkError>>,
) -> Result<(), SdkError> {
    let Some(context) = context(client) else { return Ok(()) };
    record_delivery(
        client,
        &context.operation,
        &message.message_id,
        message.recipient_principal_commitment.as_deref(),
        message.recipient_device_id.as_deref().unwrap_or(""),
        outcome,
    )
}

/// [`delivery`] for one target of `operation`, outside the send that sealed it: the account
/// writer records the outcome of a copy submitted off the actor.
pub(crate) fn record_delivery(
    client: &RamfluxClient,
    operation: &str,
    message_id: &str,
    root: Option<&str>,
    target: &str,
    outcome: Option<Result<(), &SdkError>>,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        let mut record = load(db, operation)?;
        if record.message_id.as_deref() != Some(message_id) {
            return Ok(());
        }
        if record.cancelled && outcome.is_none() {
            return Err(Refusal::new(CODE_CANCELLED).into());
        }
        let row = record
            .deliveries
            .iter_mut()
            .find(|row| same_target(row, root, target))
            .ok_or(SdkError::ReplayMismatch)?;
        if row.state == "submitted" {
            return Ok(());
        }
        let (state, error) = match outcome {
            None => ("submitting", None),
            Some(Ok(())) => ("submitted", None),
            Some(Err(error)) => {
                ("failed", Some(crate::bus::io::local_bus_error_code(error).into()))
            }
        };
        row.state = state.into();
        row.error_code = error;
        db.persist_actor_state(&send_journal::key(operation), &record)?;
        Ok(())
    })
}

/// The durable state of one target of `operation`, if the send planned it.
pub(crate) fn target_state(
    client: &RamfluxClient,
    operation: &str,
    root: Option<&str>,
    target: &str,
) -> Result<Option<String>, SdkError> {
    let Some(record) =
        client.account_db()?.load_actor_state::<SendRecord>(&send_journal::key(operation))?
    else {
        return Ok(None);
    };
    Ok(record
        .deliveries
        .into_iter()
        .find(|row| same_target(row, root, target))
        .map(|row| row.state))
}

/// A cancellation marker precedes local cleanup and survives missing authority or transport.
pub(crate) fn cancel_prepare(client: &RamfluxClient, prepare: &str) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        let Some(binding) = db.load_actor_state::<PrepareBinding>(&binding_key(prepare))? else {
            return Ok(());
        };
        let operation = &binding.operation;
        let Some(mut record) = db.load_actor_state::<SendRecord>(&send_journal::key(operation))?
        else {
            return Ok(());
        };
        record.cancelled = true;
        db.persist_actor_state(&send_journal::key(operation), &record)?;
        Ok(())
    })
}

pub(crate) fn message_for_prepare(
    client: &RamfluxClient,
    prepare: &str,
) -> Result<Option<String>, SdkError> {
    let db = client.account_db()?;
    let Some(binding) = db.load_actor_state::<PrepareBinding>(&binding_key(prepare))? else {
        return Ok(None);
    };
    Ok(db
        .load_actor_state::<SendRecord>(&send_journal::key(&binding.operation))?
        .and_then(|row| row.message_id))
}

pub(crate) fn forget_bindings(db: &AccountDb, record: &SendRecord) -> Result<(), SdkError> {
    for prepare in &record.prepare_ids {
        db.remove_actor_state(&binding_key(prepare))?;
    }
    Ok(())
}

pub(crate) fn owns_message(client: &RamfluxClient, message: &str) -> Result<bool, SdkError> {
    let Some(context) = context(client) else { return Ok(false) };
    Ok(load(client.account_db()?, &context.operation)?.message_id.as_deref() == Some(message))
}

pub(crate) fn complete(
    client: &RamfluxClient,
    operation: &str,
    response: &Value,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        let mut record = load(db, operation)?;
        record.response = Some(response.clone());
        db.persist_actor_state(&send_journal::key(operation), &record)?;
        Ok(())
    })
}
