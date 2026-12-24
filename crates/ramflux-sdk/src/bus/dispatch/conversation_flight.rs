// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Sealed conversation sends whose copies are submitted off the account actor.
//!
//! A send seals every copy on the actor, marks its targets `submitting` and stores the sealed
//! envelopes in one outbox row, all before the command returns. The account runtime submits
//! the rows one at a time in send order, and its writer step records each outcome, completes
//! the send and publishes `conversation.send.changed`. A row left behind by a stopped process
//! is submitted again with the same bytes after the next unlock: nothing is sealed twice, and
//! the node's replay guard on the envelope id keeps a copy that already arrived from arriving
//! again. A row expires with the send receipt (the content TTL): the send then completes
//! `failed` with `error_code` `expired` and its event, and is never sealed or submitted again.
//!
//! Every state a send reaches after its `pending`/`submitting` reply publishes one
//! `conversation.send.changed` event whose source key carries that state, so a send held for a
//! device Add and completed later publishes twice.

use crate::attachment_send::{send_journal, send_reconcile};
use crate::bus::connection_manager::SessionClient;
use crate::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const PREFIX: &str = "conversation-intent/outbox/";
/// Accepted sends not sealed yet, in arrival order.
const QUEUED: &str = "conversation-intent/queued/";
/// Bound of one stored send body.
const MAX_BODY: usize = 1 << 20;
/// Base bound of one copy's submit. Scaled with payload size up to [`MAX_SUBMIT_LIMIT`].
const SUBMIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);
/// Upper bound of one copy's submit on a slow uplink.
const MAX_SUBMIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);
/// Floor throughput assumed when extending a copy's submit deadline for large payloads.
const SUBMIT_FLOOR_BYTES_PER_SEC: usize = 4_096;
/// Pause before one bounded automatic retry of a timed-out direct submit.
const SUBMIT_TIMEOUT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(2);
/// Seconds a flight's landing may take after its last submit, on top of the submits.
const LANDING_MARGIN: u64 = 30;
/// Keys read per page by a resume pass; the pass reads every page.
const RESUME_PAGE: u32 = 64;
/// `error_code` of a send whose receipt expired before it was submitted.
const EXPIRED: &str = "expired";
/// `error_code` of a send whose outcome could not be recorded after its last allowed landing.
const LANDING_FAILED: &str = "landing_failed";
/// `error_code` of a send whose stored row no longer decodes.
const UNREADABLE: &str = "stored_send_unreadable";
/// Event published when the outcome of a send that returned `submitting` is known.
const CHANGED: &str = "conversation.send.changed";

/// One send whose sealed copies wait for their submit.
#[derive(Serialize, Deserialize)]
pub(crate) struct Outbox {
    pub(crate) operation: String,
    pub(crate) account_id: String,
    pub(crate) conversation_id: String,
    pub(crate) client_message_id: String,
    /// The send receipt's expiry; the store prunes the row with it.
    pub(crate) expires_at: i64,
    /// Wall clock of the seal, in microseconds: the order of a resumed batch.
    pub(crate) sealed_at: i64,
    /// The response the send returned; replayed while the copies are in flight.
    pub(crate) response: Value,
    /// Delivery rows as the send returned them; the copies below fill their slots.
    pub(crate) rows: Vec<Value>,
    pub(crate) copies: Vec<PeerCopy>,
    /// Copies for the sender's other devices, submitted only after every peer copy was.
    pub(crate) siblings: Vec<OwnCopy>,
    /// Wall clock of the first flight start, in seconds. The expiry is extended once, from it.
    #[serde(default)]
    pub(crate) first_submit_at: Option<i64>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct PeerCopy {
    pub(crate) index: usize,
    pub(crate) root: String,
    pub(crate) target: String,
    pub(crate) message_id: String,
    pub(crate) envelope: ramflux_protocol::Envelope,
    pub(crate) node: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct OwnCopy {
    pub(crate) target: String,
    pub(crate) envelope: ramflux_protocol::Envelope,
    pub(crate) node: Option<String>,
}

/// One accepted send whose seal is still owed: the request as the caller sent it.
#[derive(Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub(crate) struct Queued {
    pub(crate) account_id: String,
    pub(crate) operation: String,
    /// The send's conversation: sends of one conversation are sealed and submitted in order.
    pub(crate) conversation_id: String,
    /// The request body, as JSON text.
    pub(crate) body: String,
    /// Strictly monotonic per-account accept sequence: tie-breaker and NTP-skew-immune order.
    #[serde(default)]
    pub(crate) accept_seq: u64,
    /// Wall clock of the acceptance, in microseconds: the seal order.
    pub(crate) accepted_at: i64,
    /// The send receipt's expiry; the store prunes the row with it.
    pub(crate) expires_at: i64,
    /// The response the send returned, as JSON text; replayed until the seal.
    pub(crate) response: String,
}

/// Sends staged by the account's last command, taken by the account runtime.
#[derive(Default)]
pub(crate) struct Slot {
    /// Set by the account runtime that serves this account. A component call without that
    /// runtime submits inline.
    pub(crate) enabled: bool,
    /// Set while the account runtime seals a queued send, so that send is not queued again.
    pub(crate) sealing: bool,
    pub(crate) staged: Vec<Outbox>,
    pub(crate) queued: Vec<Queued>,
    /// The account runtime's queue to the subscription router, set with `enabled`. An accepted
    /// send journals the outbox rows of its accept in the accept's own transaction and hands
    /// their events over after its commit.
    pub(in crate::bus) journal: Option<mpsc::Sender<crate::bus::events::EventBatch>>,
    /// What accepted sends left to the account runtime.
    pub(in crate::bus) accepted: AfterAccept,
}

/// Work an accepted send leaves to the account runtime.
#[derive(Default)]
pub(in crate::bus) struct AfterAccept {
    /// The receipt expiry pass, which the runtime runs after the reply.
    pub(in crate::bus) sweep_due: bool,
    /// Set by an accept whose commit journaled every outbox row, acknowledged the decision and
    /// ran retention, and whose events are handed over: its reply waits for no publication.
    pub(in crate::bus) published: bool,
}

/// The outcome of one flight, applied by [`land`] on the account writer.
pub(crate) struct Landed {
    pub(crate) outbox: Outbox,
    pub(crate) peers: Vec<Result<(), SdkError>>,
    pub(crate) engines: Vec<SessionClient>,
}

pub(crate) enum LandOutcome {
    Completed,
    RetryNetworking,
}

fn next_accept_seq(db: &ramflux_storage::AccountDb) -> Result<u64, SdkError> {
    const SEQ_KEY: &str = "conversation-intent-accept-seq";
    let next = db.load_actor_state::<u64>(SEQ_KEY)?.unwrap_or(0).saturating_add(1);
    db.persist_actor_state(SEQ_KEY, &next)?;
    Ok(next)
}

fn is_outbox_deleted(db: &ramflux_storage::AccountDb, outbox: &Outbox) -> Result<bool, SdkError> {
    if db.message_is_deleted(&outbox.client_message_id)? {
        return Ok(true);
    }
    for copy in &outbox.copies {
        if db.message_is_deleted(&copy.message_id)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn key(operation: &str) -> String {
    send_journal::key(operation).replace("conversation-send/", PREFIX)
}

fn queued_key(operation: &str) -> String {
    send_journal::key(operation).replace("conversation-send/", QUEUED)
}

/// The response of a send that is queued or whose copies are still in flight. The account
/// runtime's own seal of a queued send sees only the outbox row.
pub(super) fn in_flight(
    account: &LocalBusAccountState,
    operation: &str,
) -> Result<Option<Value>, SdkError> {
    let db = account.client.account_db()?;
    if let Some(row) = db.load_actor_state::<Outbox>(&key(operation))? {
        return Ok(Some(row.response));
    }
    if account.send_flight.sealing {
        return Ok(None);
    }
    db.load_actor_state::<Queued>(&queued_key(operation))?
        .map(|row| serde_json::from_str(&row.response).map_err(SdkError::from))
        .transpose()
}

/// Whether a send can be accepted now and sealed by the account runtime afterwards.
pub(super) fn accepts(account: &LocalBusAccountState, prepares: bool) -> bool {
    account.send_flight.enabled && !account.send_flight.sealing && !prepares
}

/// Accepts a send with one durable row and returns its `pending`/`submitting` response; the
/// account runtime seals and submits it afterwards, in arrival order. `admit` runs first in the
/// same transaction (the send receipt); a response it returns (a replay) is returned instead and
/// nothing is queued. The caller hands the queued row to [`Slot::queued`].
///
/// # Errors
/// Storage errors, an absent send receipt and an oversized body are returned.
pub(super) fn accept(
    account: &LocalBusAccountState,
    (request, operation, client_message_id, conversation_id): (&LocalBusFrame, &str, &str, &str),
    admit: impl FnOnce() -> Result<Option<Value>, SdkError>,
) -> Result<(Value, Option<Queued>), SdkError> {
    let response = json!({"message_id":Value::Null,"client_message_id":client_message_id,
        "conversation_id":conversation_id,"delivery_state":"pending","reason":"submitting","deliveries":[]});
    let body = zeroize::Zeroizing::new(serde_json::to_string(&request.body)?);
    if body.len() > MAX_BODY {
        return Err(SdkError::LocalBus("conversation send exceeds frame bound".into()));
    }
    let account_id = request.account_id.clone().ok_or(SdkError::ReplayMismatch)?;
    let client = &account.client;
    let db = client.account_db()?;
    let accepted = db.write_transaction(|| {
        if db.message_is_deleted(client_message_id)? {
            return Err(crate::bindings::AdapterError::new(
                crate::bindings::GeneratedErrorCode::TargetDeleted,
                "pending conversation send was deleted",
            )
            .into());
        }
        if let Some(replayed) = admit()? {
            return Ok::<_, SdkError>(Err(replayed));
        }
        let receipt = db
            .load_actor_state::<send_journal::SendRecord>(&send_journal::key(operation))?
            .ok_or(SdkError::ReplayMismatch)?;
        let accept_seq = next_accept_seq(db)?;
        let row = Queued {
            account_id,
            operation: operation.to_owned(),
            conversation_id: conversation_id.to_owned(),
            body: body.to_string(),
            accept_seq,
            accepted_at: sealed_now(),
            expires_at: receipt.expires_at,
            response: response.to_string(),
        };
        super::conversation_journal::capacity(client, "conversation-intent/")?;
        db.bind_message_container_reference(client_message_id, &queued_key(operation))?;
        db.persist_actor_state(&queued_key(operation), &row)?;
        super::conversation_send::record_phase(
            client,
            operation,
            send_journal::SendPhase::Delivering,
        )?;
        Ok(Ok(row))
    })?;
    Ok(match accepted {
        Ok(row) => (response, Some(row)),
        Err(replayed) => (replayed, None),
    })
}

/// Completes a queued send that cannot be sealed as `failed` with `code` and publishes
/// `conversation.send.changed`; the caller sends again under a new operation. A receipt that
/// is already gone is not recreated.
///
/// # Errors
/// Storage errors pass through; the queued row then stays for the next start.
pub(crate) fn fail_queued(
    client: &RamfluxClient,
    queued: &Queued,
    code: &str,
) -> Result<(), SdkError> {
    let body = failed(serde_json::from_str(&queued.response)?, code);
    let db = client.account_db()?;
    db.write_transaction(|| {
        db.remove_actor_state(&queued_key(&queued.operation))?;
        complete_or_drop_corrupt_receipt(client, db, &queued.operation, &body)?;
        publish(db, &queued.operation, body)
    })
}

fn complete_or_drop_corrupt_receipt(
    client: &RamfluxClient,
    db: &ramflux_storage::AccountDb,
    operation: &str,
    body: &Value,
) -> Result<(), SdkError> {
    let receipt_key = send_journal::key(operation);
    if !db.actor_state_exists(&receipt_key)? {
        return Ok(());
    }
    match send_reconcile::complete(client, operation, body) {
        Ok(()) => Ok(()),
        Err(SdkError::Storage(ramflux_storage::StorageError::Serde(_))) => {
            tracing::warn!(
                key = %receipt_key,
                "stored send receipt does not decode; treating as gone during settle"
            );
            db.remove_actor_state(&receipt_key)?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// `body` turned into a failed completion with `code`.
fn failed(mut body: Value, code: &str) -> Value {
    if !body.is_object() {
        body = json!({});
    }
    if let Some(object) = body.as_object_mut() {
        object.remove("reason");
        object.insert("delivery_state".into(), json!("failed"));
        object.insert("error_code".into(), json!(code));
    }
    body
}

/// The fields of a queued or outbox row that its expiry needs; the sealed bytes and the
/// request body are not decoded.
#[derive(Deserialize)]
struct Expiring {
    operation: String,
    /// JSON text in a queued row, an object in an outbox row.
    #[serde(default)]
    response: Value,
}

/// Completes every queued and outbox row whose send receipt has expired as `failed` with
/// `expired`, publishes its event and removes it, before the store prunes the receipts. A row
/// whose fields do not decode is removed without an event.
///
/// # Errors
/// Storage errors pass through.
pub(crate) fn expire(client: &RamfluxClient, now: i64) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        for prefix in [QUEUED, PREFIX] {
            for key in
                db.expired_actor_state_keys(prefix, now, super::conversation_journal::LIMIT)?
            {
                tracing::debug!(step = "send_expired", "conversation send expired unsent");
                settle(client, &key, EXPIRED)?;
            }
        }
        Ok::<_, SdkError>(())
    })
}

/// Completes the send of the queued or outbox row `key` as `failed` with `code`, publishes its
/// event and removes the row. Only the operation and the response are read; a row whose
/// operation does not decode is removed without an event.
fn settle(client: &RamfluxClient, key: &str, code: &str) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        let loaded = match db.load_actor_state::<Expiring>(key) {
            Ok(row) => row,
            Err(ramflux_storage::StorageError::Serde(_)) => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(Expiring { operation, response }) = loaded {
            let response = match response {
                Value::String(text) => serde_json::from_str(&text).unwrap_or(Value::Null),
                other => other,
            };
            let body = failed(response, code);
            complete_or_drop_corrupt_receipt(client, db, &operation, &body)?;
            db.complete_operation(&operation, &body)?;
            publish(db, &operation, body)?;
        }
        db.remove_actor_state(key)?;
        Ok::<_, SdkError>(())
    })
}

/// Loads the stored row `key`. A row that does not decode is logged by key, completed
/// `failed` and removed, and `None` is returned, so one bad row never stops a resume.
///
/// # Errors
/// Storage errors other than decoding pass through.
fn load_or_settle<T: serde::de::DeserializeOwned>(
    client: &RamfluxClient,
    key: &str,
) -> Result<Option<T>, SdkError> {
    match client.account_db()?.load_actor_state::<T>(key) {
        Ok(row) => Ok(row),
        Err(ramflux_storage::StorageError::Serde(_)) => {
            tracing::warn!(key, "conversation send row does not decode; completed failed");
            settle(client, key, UNREADABLE)?;
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// Records `body` as the operation's response and publishes it as `conversation.send.changed`.
/// The event's source key carries the state, so each state of one send is published once.
fn publish(db: &ramflux_storage::AccountDb, operation: &str, body: Value) -> Result<(), SdkError> {
    // A send resumed from the held-intent queue has no receipt of its own to replace.
    if let Err(error) = db.complete_operation(operation, &body) {
        tracing::debug!(%error, "conversation send receipt not replaced");
    }
    let state = body.get("delivery_state").and_then(Value::as_str).unwrap_or("unknown");
    let detail = body
        .get("reason")
        .or_else(|| body.get("error_code"))
        .and_then(Value::as_str)
        .unwrap_or("none");
    let bound =
        if body.get("message_id").is_some_and(|id| !id.is_null()) { "sealed" } else { "queued" };
    let source = format!("conversation-send-changed/{}/{state}/{detail}/{bound}", key(operation));
    let mut event = body;
    if let Some(object) = event.as_object_mut() {
        object.insert("operation_id".into(), json!(operation));
    }
    db.append_journal(&source, CHANGED, &event, now_unix_timestamp(), None)?;
    Ok(())
}

/// Every key of `prefix`, page by page, bounded by the namespace capacity.
fn every_key(db: &ramflux_storage::AccountDb, prefix: &str) -> Result<Vec<String>, SdkError> {
    let page = usize::try_from(RESUME_PAGE).unwrap_or(usize::MAX);
    let bound = usize::try_from(super::conversation_journal::LIMIT).unwrap_or(usize::MAX);
    let mut keys: Vec<String> = Vec::new();
    loop {
        let next = match keys.last() {
            Some(last) => db.actor_state_key_page_after(prefix, last, RESUME_PAGE)?,
            None => db.actor_state_key_page(prefix, RESUME_PAGE)?,
        };
        let full = next.len() == page;
        keys.extend(next);
        if !full || keys.len() >= bound {
            return Ok(keys);
        }
    }
}

/// Every queued send of this account, oldest first, for the resume after a restart. Expired
/// rows are completed first; a row that does not decode is completed failed and skipped.
///
/// # Errors
/// Storage errors pass through.
pub(crate) fn stored_queued(client: &RamfluxClient) -> Result<Vec<Queued>, SdkError> {
    expire(client, now_unix_timestamp())?;
    let db = client.account_db()?;
    let mut rows = Vec::new();
    for key in every_key(db, QUEUED)? {
        if let Some(row) = load_or_settle::<Queued>(client, &key)? {
            rows.push(row);
        }
    }
    rows.sort_by_key(|row| (row.accept_seq, row.accepted_at));
    Ok(rows)
}

/// Cancels and tombstones an unsealed fast-accepted or MLS-held send matching
/// `(conversation_id, client_message_id)` so local/everyone delete before `seal` prevents
/// sealing and wire transmission.
pub(crate) fn cancel_preseal_by_client_message_id(
    client: &RamfluxClient,
    conversation_id: &str,
    client_message_id: &str,
) -> Result<Option<(String, Vec<String>)>, SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        let mut matched: Option<(String, Vec<String>, Option<Value>)> = None;
        for queued_k in every_key(db, QUEUED)? {
            let Some(row) = load_or_settle::<Queued>(client, &queued_k)? else { continue };
            if row.conversation_id == conversation_id
                && send_reconcile::client_message_id(&row.account_id, &row.operation)?
                    == client_message_id
            {
                let resp = match serde_json::from_str::<Value>(&row.response) {
                    Ok(value) => Some(value),
                    Err(error) => {
                        tracing::warn!(
                            operation = %row.operation,
                            %error,
                            "stored queued send response did not decode during preseal cancel"
                        );
                        None
                    }
                };
                matched = Some((row.operation.clone(), Vec::new(), resp));
                break;
            }
        }
        if matched.is_none() {
            for send_k in every_key(db, "conversation-send/")? {
                let Some(record) = db.load_actor_state::<send_journal::SendRecord>(&send_k)? else {
                    continue;
                };
                if record.conversation_id == conversation_id
                    && record.client_message_id == client_message_id
                    && !record.completed
                    && record.message_id.is_none()
                {
                    if let Some(op) = record.operation_id.clone() {
                        matched = Some((op, record.prepare_ids, record.response));
                        break;
                    }
                    for pending_k in every_key(db, "conversation-intent/send/")? {
                        if let Some(raw) = db.load_actor_state::<Value>(&pending_k)?
                            && raw.get("conversation").and_then(Value::as_str)
                                == Some(conversation_id)
                            && raw.get("message").and_then(Value::as_str) == Some(client_message_id)
                            && let Some(op) = raw.get("operation").and_then(Value::as_str)
                        {
                            matched = Some((op.to_owned(), record.prepare_ids, record.response));
                            break;
                        }
                    }
                    break;
                }
            }
        }
        let Some((operation, prepares, prior_response)) = matched else {
            return Ok(None);
        };
        db.mark_pending_message_deleted(client_message_id)?;
        crate::attachment_send::fence_deleted(
            db,
            client_message_id,
            crate::attachment_send::unix_now()?,
        )?;
        db.remove_actor_state(&queued_key(&operation))?;
        super::conversation_pending::complete(client, &operation, conversation_id)?;
        let base = prior_response.unwrap_or_else(|| {
            json!({
                "message_id": Value::Null,
                "client_message_id": client_message_id,
                "conversation_id": conversation_id,
                "delivery_state": "pending",
                "deliveries": []
            })
        });
        let body = failed(base, "TargetDeleted");
        let receipt_k = send_journal::key(&operation);
        if let Some(mut record) = db.load_actor_state::<send_journal::SendRecord>(&receipt_k)? {
            record.cancelled = true;
            record.completed = true;
            record.completed_at = Some(now_unix_timestamp());
            record.response = Some(body.clone());
            send_journal::wipe_intent(&mut record);
            db.persist_actor_state(&receipt_k, &record)?;
        }
        db.complete_operation(&operation, &body)?;
        publish(db, &operation, body)?;
        Ok(Some((operation, prepares)))
    })
}

/// What became of one queued send the account runtime sealed.
pub(crate) enum Sealed {
    /// Sealed: staged for its flight, or completed or held with its event published.
    Done,
    /// Its row is gone: expired with its event, or completed elsewhere. Nothing was sealed.
    Gone,
}

/// Seals one queued send on the account writer through the ordinary send path, which stages
/// its outbox and drops the queued row in one transaction. A send the path completes or holds
/// itself drops the row here and publishes its state. An expired send is completed `failed`
/// with `expired` and is never sealed: the receipt is never recreated for it.
///
/// # Errors
/// The send path's errors are returned; the row stays for the next attempt.
pub(crate) async fn seal_queued(
    account: &mut LocalBusAccountState,
    queued: &Queued,
) -> Result<Sealed, SdkError> {
    let now = now_unix_timestamp();
    if now >= queued.expires_at {
        expire(&account.client, now)?;
    }
    let db = account.client.account_db()?;
    if !db.actor_state_exists(&queued_key(&queued.operation))? {
        return Ok(Sealed::Gone);
    }
    if !db.actor_state_exists(&send_journal::key(&queued.operation))? {
        fail_queued(&account.client, queued, EXPIRED)?;
        return Ok(Sealed::Gone);
    }
    if queued.body.len() > MAX_BODY {
        return Err(SdkError::LocalBus("stored conversation send exceeds frame bound".into()));
    }
    let mut request = LocalBusFrame::request(
        format!("queued-{}", ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)),
        Some(queued.account_id.clone()),
        "conversation",
        "conversation.send",
        serde_json::from_str(&queued.body)?,
    );
    request.operation_id = Some(queued.operation.clone());
    account.send_flight.sealing = true;
    let sealed = Box::pin(super::conversation_send::send_account(&request, account)).await;
    account.send_flight.sealing = false;
    super::super::secrets::wipe(&mut request.body);
    let result = sealed?;
    let staged = account.send_flight.staged.iter().any(|row| row.operation == queued.operation);
    if !staged {
        let db = account.client.account_db()?;
        db.write_transaction(|| {
            db.remove_actor_state(&queued_key(&queued.operation))?;
            publish(db, &queued.operation, result.response_body.clone())?;
            Ok::<_, SdkError>(())
        })?;
    }
    Ok(Sealed::Done)
}

/// Completes an outbox row whose receipt has expired before its flight starts. Returns
/// whether the row may still be submitted.
///
/// A flight that starts before the expiry lands with its real outcome: at the first flight
/// start, when the expiry falls within the flight's span, the row and its send receipt are kept
/// until the flight can land, so the expiry never completes a send whose copies are being
/// submitted. That grace is given once per row: later flights of the row (a landing that could
/// not be recorded) keep the expiry, so a send that never lands still ends.
///
/// # Errors
/// Storage errors pass through.
pub(crate) fn submittable(client: &RamfluxClient, outbox: &mut Outbox) -> Result<bool, SdkError> {
    let now = now_unix_timestamp();
    if now >= outbox.expires_at {
        expire(client, now)?;
    }
    let db = client.account_db()?;
    if !db.actor_state_exists(&key(&outbox.operation))? {
        return Ok(false);
    }
    if is_outbox_deleted(db, outbox)? {
        db.remove_actor_state(&key(&outbox.operation))?;
        return Ok(false);
    }
    if outbox.first_submit_at.is_some() {
        return Ok(true);
    }
    outbox.first_submit_at = Some(now);
    let landing = now.saturating_add(flight_span(outbox));
    if landing > outbox.expires_at {
        let previous = std::mem::replace(&mut outbox.expires_at, landing);
        let row: &Outbox = outbox;
        let kept = db.write_transaction(|| {
            db.persist_actor_state(&key(&row.operation), row)?;
            let receipt = send_journal::key(&row.operation);
            match db.load_actor_state::<send_journal::SendRecord>(&receipt) {
                Ok(Some(mut record)) => {
                    record.expires_at = record.expires_at.max(landing);
                    db.persist_actor_state(&receipt, &record)?;
                }
                Ok(None) => {}
                Err(ramflux_storage::StorageError::Serde(_)) => {
                    tracing::warn!(
                        key = %receipt,
                        "stored send receipt does not decode; settling send failed"
                    );
                    db.remove_actor_state(&receipt)?;
                }
                Err(error) => return Err(error.into()),
            }
            Ok::<_, SdkError>(())
        });
        if let Err(error) = kept {
            outbox.expires_at = previous;
            outbox.first_submit_at = None;
            return Err(error);
        }
    }
    Ok(true)
}

/// Completes the send of `outbox`, whose outcome could not be recorded on its last allowed
/// landing, as `failed` with [`LANDING_FAILED`], publishes its event and removes its row.
///
/// # Errors
/// Storage errors pass through; the row then stays.
pub(crate) fn fail_landing(client: &RamfluxClient, outbox: &Outbox) -> Result<(), SdkError> {
    settle(client, &key(&outbox.operation), LANDING_FAILED)
}

fn submit_limit(envelope: &ramflux_protocol::Envelope) -> std::time::Duration {
    let extra =
        u64::try_from(envelope.encrypted_payload.len() / SUBMIT_FLOOR_BYTES_PER_SEC).unwrap_or(0);
    SUBMIT_LIMIT.saturating_add(std::time::Duration::from_secs(extra)).min(MAX_SUBMIT_LIMIT)
}

/// Seconds one flight of `outbox` may take until it lands: its peer copies at once, then each
/// own-device copy in turn, each bounded by [`submit_limit`], plus [`LANDING_MARGIN`].
fn flight_span(outbox: &Outbox) -> i64 {
    let peer_max =
        outbox.copies.iter().map(|copy| submit_limit(&copy.envelope).as_secs()).max().unwrap_or(0);
    let own_sum = outbox
        .siblings
        .iter()
        .map(|copy| submit_limit(&copy.envelope).as_secs())
        .fold(0u64, u64::saturating_add);
    let span = peer_max.saturating_add(own_sum).saturating_mul(2).saturating_add(LANDING_MARGIN);
    i64::try_from(span).unwrap_or(i64::MAX)
}

/// Microseconds since the epoch, for [`Outbox::sealed_at`].
pub(super) fn sealed_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX))
}

/// Stores `outbox` durably, with the expiry of its send receipt, and immediately publishes
/// its `client_message_id -> message_id` binding event; returns `false` if deleted mid-seal.
pub(super) fn stage(client: &RamfluxClient, outbox: &mut Outbox) -> Result<bool, SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        if is_outbox_deleted(db, outbox)? {
            db.remove_actor_state(&queued_key(&outbox.operation))?;
            return Ok(false);
        }
        let receipt = db
            .load_actor_state::<send_journal::SendRecord>(&send_journal::key(&outbox.operation))?
            .ok_or(SdkError::ReplayMismatch)?;
        outbox.expires_at = receipt.expires_at;
        super::conversation_journal::capacity(client, "conversation-intent/")?;
        db.bind_message_container_reference(&outbox.client_message_id, &key(&outbox.operation))?;
        for copy in &outbox.copies {
            db.bind_message_container_reference(&copy.message_id, &key(&outbox.operation))?;
        }
        db.persist_actor_state(&key(&outbox.operation), &*outbox)?;
        // The sealed copies replace the accepted request: a resume never seals it again.
        db.remove_actor_state(&queued_key(&outbox.operation))?;
        // `conversation.send.status` reports `delivering` until the copies land.
        super::conversation_send::record_phase(
            client,
            &outbox.operation,
            send_journal::SendPhase::Delivering,
        )?;
        publish(db, &outbox.operation, outbox.response.clone())?;
        Ok::<_, SdkError>(true)
    })
}

/// Every outbox row of this account, oldest send first, for the resume after a restart.
/// Expired rows are completed first; a row that does not decode is completed failed and
/// skipped.
///
/// # Errors
/// Storage errors pass through.
pub(crate) fn stored(client: &RamfluxClient) -> Result<Vec<Outbox>, SdkError> {
    expire(client, now_unix_timestamp())?;
    let db = client.account_db()?;
    let mut rows = Vec::new();
    for key in every_key(db, PREFIX)? {
        if let Some(row) = load_or_settle::<Outbox>(client, &key)? {
            rows.push(row);
        }
    }
    // Keys are hashes: a resumed batch keeps the order its copies were sealed in.
    rows.sort_by_key(|row| row.sealed_at);
    Ok(rows)
}

/// Copies of a resumed row that the journal already records as submitted are dropped from
/// the flight and their slot is filled.
///
/// # Errors
/// Storage errors pass through.
pub(crate) fn settle_resumed(client: &RamfluxClient, outbox: &mut Outbox) -> Result<(), SdkError> {
    let mut open = Vec::with_capacity(outbox.copies.len());
    for copy in std::mem::take(&mut outbox.copies) {
        let state = match send_reconcile::target_state(
            client,
            &outbox.operation,
            Some(&copy.root),
            &copy.target,
        ) {
            Ok(state) => state,
            Err(SdkError::Storage(ramflux_storage::StorageError::Serde(_))) => {
                tracing::warn!(
                    operation = %outbox.operation,
                    "resumed send receipt does not decode; settling send failed"
                );
                settle(client, &key(&outbox.operation), UNREADABLE)?;
                outbox.copies.clear();
                outbox.siblings.clear();
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if state.as_deref() == Some("submitted") {
            if let Some(row) = outbox.rows.get_mut(copy.index) {
                *row =
                    json!({"target":copy.target,"state":"submitted","message_id":copy.message_id});
            }
        } else {
            open.push(copy);
        }
    }
    outbox.copies = open;
    Ok(())
}

/// Submits the peer copies of one send together, completing the flight as soon as they finish,
/// while own-device sibling copies are handed off concurrently in the background. Runs off the
/// actor; nothing of the account is read or written here. `engines` holds one session per
/// peer copy followed by one per own copy.
pub(crate) async fn submit(outbox: Outbox, mut engines: Vec<SessionClient>) -> Landed {
    let expired = now_unix_timestamp() >= outbox.expires_at;
    let expires_at = outbox.expires_at;
    let own = engines.split_off(outbox.copies.len().min(engines.len()));
    let submits = outbox
        .copies
        .iter()
        .zip(engines)
        .map(|(copy, mut engine)| async move {
            let outcome = if expired {
                Err(SdkError::NetworkingPending)
            } else {
                submit_one(&mut engine, copy.envelope.clone(), copy.node.clone(), expires_at).await
            };
            (outcome, engine)
        })
        .collect::<Vec<_>>();
    let (peers, mut engines): (Vec<_>, Vec<_>) =
        super::conversation_send::join_in_order(submits).await.into_iter().unzip();
    let deliver_siblings = outbox.copies.is_empty() || peers.iter().any(Result::is_ok);
    if deliver_siblings && !expired && !outbox.siblings.is_empty() {
        let sibling_jobs: Vec<(OwnCopy, SessionClient)> =
            outbox.siblings.iter().cloned().zip(own).collect();
        if !sibling_jobs.is_empty() {
            tokio::spawn(submit_siblings(sibling_jobs, expires_at));
        }
    } else {
        engines.extend(own);
    }
    Landed { outbox, peers, engines }
}

async fn submit_siblings(jobs: Vec<(OwnCopy, SessionClient)>, expires_at: i64) {
    let submits = jobs
        .into_iter()
        .map(|(copy, mut engine)| async move {
            let outcome = submit_one(&mut engine, copy.envelope, copy.node, expires_at).await;
            (copy.target, outcome)
        })
        .collect::<Vec<_>>();
    for (target, outcome) in super::conversation_send::join_in_order(submits).await {
        match outcome {
            Ok(()) => tracing::debug!(target = %target, "DM handed to group sibling"),
            Err(error) => tracing::warn!(%error, target = %target, "DM sibling handoff deferred"),
        }
    }
}

async fn submit_one(
    engine: &mut SessionClient,
    envelope: ramflux_protocol::Envelope,
    node: Option<String>,
    expires_at: i64,
) -> Result<(), SdkError> {
    let limit = submit_limit(&envelope);
    for attempt in 0..2 {
        let (outcome, timed_out) = match tokio::time::timeout(
            limit,
            engine.submit_envelope_with_budget(envelope.clone(), node.clone(), limit),
        )
        .await
        {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(error)) => {
                let is_timeout = is_submit_timeout(&error);
                (Err(error), is_timeout)
            }
            Err(_) => (Err(SdkError::NetworkingPending), true),
        };
        if attempt == 0 && timed_out && now_unix_timestamp() < expires_at {
            tokio::time::sleep(SUBMIT_TIMEOUT_RETRY_DELAY).await;
            continue;
        }
        return outcome;
    }
    Err(SdkError::NetworkingPending)
}

fn is_submit_timeout(error: &SdkError) -> bool {
    match error {
        SdkError::Transport(ramflux_transport::TransportError::Io(io)) => {
            io.kind() == std::io::ErrorKind::TimedOut
        }
        SdkError::Transport(ramflux_transport::TransportError::Quic(reason)) => {
            reason.contains("deadline") || reason.contains("timed out")
        }
        SdkError::GatewaySessionRejected(reason) => {
            reason.contains("timed out") || reason.contains("deadline")
        }
        _ => false,
    }
}

/// The account writer step of one flight: records every copy's outcome, completes the send,
/// replaces the operation receipt, removes the outbox row and publishes the outcome.
///
/// # Errors
/// Storage errors pass through; the outbox row then stays, and the caller submits it again.
pub(crate) fn land(
    account: &mut LocalBusAccountState,
    outbox: &Outbox,
    peers: Vec<Result<(), SdkError>>,
    engines: Vec<SessionClient>,
) -> Result<LandOutcome, SdkError> {
    for engine in engines {
        account.apply_session_metadata(engine);
    }
    let client = &account.client;
    let db = client.account_db()?;
    // Outcomes, completion, receipt and event: one transaction per landed send.
    db.write_transaction(|| {
        if !db.actor_state_exists(&key(&outbox.operation))? {
            // Expired or erased while in flight: already settled.
            tracing::debug!(step = "send_landed_after_expiry", "conversation send outcome dropped");
            return Ok(LandOutcome::Completed);
        }
        if is_outbox_deleted(db, outbox)? {
            db.remove_actor_state(&key(&outbox.operation))?;
            return Ok(LandOutcome::Completed);
        }
        let all_transient_net = !outbox.copies.is_empty()
            && now_unix_timestamp() < outbox.expires_at
            && !outbox.rows.iter().any(|row| row.get("state") == Some(&json!("submitted")))
            && peers.iter().all(|outcome| {
                matches!(
                    outcome,
                    Err(error)
                        if crate::bus::io::local_bus_error_code(error) == "NetworkingPending"
                )
            });
        if all_transient_net {
            return Ok(LandOutcome::RetryNetworking);
        }
        let mut rows = outbox.rows.clone();
        for (copy, outcome) in outbox.copies.iter().zip(peers) {
            if let Err(error) = &outcome {
                client.forget_device_manifest_on_refusal(&copy.root, error);
            }
            send_reconcile::record_delivery(
                client,
                &outbox.operation,
                &copy.message_id,
                Some(&copy.root),
                &copy.target,
                Some(match &outcome {
                    Ok(()) => Ok(()),
                    Err(error) => Err(error),
                }),
            )?;
            if let Some(row) = rows.get_mut(copy.index) {
                *row = super::conversation_send::delivery(
                    &copy.target,
                    outcome.map(|()| copy.message_id.clone()),
                );
            }
        }
        let finish = super::conversation_send::Finish {
            conversation_id: &outbox.conversation_id,
            operation: &outbox.operation,
            client_message_id: &outbox.client_message_id,
            account_id: &outbox.account_id,
            prepares: &[],
        };
        let body = super::conversation_send::finish_body(client, &finish, &rows)?;
        db.remove_actor_state(&key(&outbox.operation))?;
        publish(db, &outbox.operation, body)?;
        Ok(LandOutcome::Completed)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::connection_manager::tests::{entry, fixture, send};
    use crate::{GatewayClientFrame, GatewayServerFrame};
    use std::time::Duration;

    fn test_outbox() -> Result<Outbox, Box<dyn std::error::Error>> {
        let peer_env = entry("peer-env", 1)?.envelope;
        let own_env = entry("own-env", 2)?.envelope;
        let now = now_unix_timestamp();
        Ok(Outbox {
            operation: "op-flight-1".to_owned(),
            account_id: "acct-flight-1".to_owned(),
            conversation_id: "conv-flight-1".to_owned(),
            client_message_id: "msg-flight-1".to_owned(),
            expires_at: now + 600,
            sealed_at: 1,
            response: json!({}),
            rows: vec![json!({"target": "peer-1", "state": "submitting"})],
            copies: vec![PeerCopy {
                index: 0,
                root: "peer-root".to_owned(),
                target: "peer-1".to_owned(),
                message_id: "msg-flight-1".to_owned(),
                envelope: peer_env,
                node: None,
            }],
            siblings: vec![OwnCopy {
                target: "own-sibling-1".to_owned(),
                envelope: own_env,
                node: None,
            }],
            first_submit_at: Some(now),
        })
    }

    #[tokio::test(start_paused = true)]
    async fn submit_completes_peer_flight_without_waiting_for_slow_sibling()
    -> Result<(), Box<dyn std::error::Error>> {
        let (peer_handle, mut peer_io) = fixture().await?;
        let (own_handle, mut own_io) = fixture().await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let peer_meta = peer_handle.metadata().ok_or("missing peer metadata")?;
        let own_meta = own_handle.metadata().ok_or("missing own metadata")?;
        let peer_client = SessionClient::new(peer_handle.clone(), peer_meta, deadline);
        let own_client = SessionClient::new(own_handle.clone(), own_meta, deadline);
        let outbox = test_outbox()?;

        let (peer_close_tx, peer_close_rx) = tokio::sync::oneshot::channel::<()>();
        let peer_task = tokio::spawn(async move {
            if let Some(GatewayClientFrame::Submit { .. }) = peer_io.output.recv().await {
                let _ = send(
                    &peer_io,
                    &GatewayServerFrame::Deliver {
                        entry: entry("peer-env", 1).expect("test: peer entry"),
                    },
                );
            }
            let _ = peer_close_rx.await;
        });

        let (own_done_tx, own_done_rx) = tokio::sync::oneshot::channel::<()>();
        let (own_close_tx, own_close_rx) = tokio::sync::oneshot::channel::<()>();
        let own_task = tokio::spawn(async move {
            if let Some(GatewayClientFrame::Submit { .. }) = own_io.output.recv().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _ = send(
                    &own_io,
                    &GatewayServerFrame::Deliver {
                        entry: entry("own-env", 2).expect("test: own entry"),
                    },
                );
                let _ = own_done_tx.send(());
            }
            let _ = own_close_rx.await;
        });

        let landed = tokio::time::timeout(
            Duration::from_millis(500),
            submit(outbox, vec![peer_client, own_client]),
        )
        .await
        .map_err(|_| "submit blocked on slow own-sibling session")?;

        assert_eq!(landed.peers.len(), 1, "peer outcome count must match peer copies");
        assert!(
            landed.peers.first().is_some_and(Result::is_ok),
            "peer copy must succeed without waiting for slow sibling"
        );
        assert_eq!(
            landed.engines.len(),
            1,
            "own-sibling session moves into detached background task"
        );

        tokio::time::timeout(Duration::from_secs(10), own_done_rx)
            .await
            .map_err(|_| "background sibling task timed out")??;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        let _ = peer_close_tx.send(());
        let _ = own_close_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), peer_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), own_task).await;
        peer_handle.stop().await;
        own_handle.stop().await;
        Ok(())
    }
}
