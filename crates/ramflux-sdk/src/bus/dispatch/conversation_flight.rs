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
//! again. A row expires with the send receipt (the content TTL).

use crate::attachment_send::{send_journal, send_reconcile};
use crate::bus::connection_manager::SessionClient;
use crate::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const PREFIX: &str = "conversation-intent/outbox/";
/// Bound of one copy's submit. A copy still open at this point is recorded failed.
const SUBMIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);
/// Outbox rows read back by one resume pass.
const RESUME_PAGE: u32 = 64;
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

#[derive(Serialize, Deserialize)]
pub(crate) struct OwnCopy {
    pub(crate) target: String,
    pub(crate) envelope: ramflux_protocol::Envelope,
    pub(crate) node: Option<String>,
}

/// Sends staged by the account's last command, taken by the account runtime.
#[derive(Default)]
pub(crate) struct Slot {
    /// Set by the account runtime that serves this account. A component call without that
    /// runtime submits inline.
    pub(crate) enabled: bool,
    pub(crate) staged: Vec<Outbox>,
}

/// The outcome of one flight, applied by [`land`] on the account writer.
pub(crate) struct Landed {
    pub(crate) outbox: Outbox,
    pub(crate) peers: Vec<Result<(), SdkError>>,
    pub(crate) engines: Vec<SessionClient>,
}

fn key(operation: &str) -> String {
    send_journal::key(operation).replace("conversation-send/", PREFIX)
}

/// The response of a send whose copies are still in flight, if it has an outbox row.
pub(super) fn in_flight(
    client: &RamfluxClient,
    operation: &str,
) -> Result<Option<Value>, SdkError> {
    Ok(client.account_db()?.load_actor_state::<Outbox>(&key(operation))?.map(|row| row.response))
}

/// Microseconds since the epoch, for [`Outbox::sealed_at`].
pub(super) fn sealed_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX))
}

/// Stores `outbox` durably, with the expiry of its send receipt, and stages it for the
/// account runtime.
pub(super) fn stage(
    account: &mut LocalBusAccountState,
    mut outbox: Outbox,
) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    let receipt = db
        .load_actor_state::<send_journal::SendRecord>(&send_journal::key(&outbox.operation))?
        .ok_or(SdkError::ReplayMismatch)?;
    outbox.expires_at = receipt.expires_at;
    db.write_transaction(|| {
        super::conversation_journal::capacity(&account.client, "conversation-intent/")?;
        db.persist_actor_state(&key(&outbox.operation), &outbox)?;
        // `conversation.send.status` reports `delivering` until the copies land.
        super::conversation_send::record_phase(
            &account.client,
            &outbox.operation,
            send_journal::SendPhase::Delivering,
        )?;
        Ok::<_, SdkError>(())
    })?;
    account.send_flight.staged.push(outbox);
    Ok(())
}

/// Outbox rows of this account, oldest send first, for the resume after a restart.
///
/// # Errors
/// Storage and decode errors pass through.
pub(crate) fn stored(client: &RamfluxClient) -> Result<Vec<Outbox>, SdkError> {
    let db = client.account_db()?;
    db.expire_actor_states(PREFIX, now_unix_timestamp())?;
    let mut rows = Vec::new();
    for key in db.actor_state_key_page(PREFIX, RESUME_PAGE)? {
        if let Some(row) = db.load_actor_state::<Outbox>(&key)? {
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
        let state = send_reconcile::target_state(
            client,
            &outbox.operation,
            Some(&copy.root),
            &copy.target,
        )?;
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

/// Submits the peer copies of one send together, then its own-device copies. Runs off the
/// actor; nothing of the account is read or written here. `engines` holds one session per
/// peer copy followed by one per own copy.
pub(crate) async fn submit(outbox: Outbox, mut engines: Vec<SessionClient>) -> Landed {
    let expired = now_unix_timestamp() >= outbox.expires_at;
    let own = engines.split_off(outbox.copies.len().min(engines.len()));
    let submits = outbox
        .copies
        .iter()
        .zip(engines)
        .map(|(copy, mut engine)| async move {
            let outcome = if expired {
                Err(SdkError::NetworkingPending)
            } else {
                submit_one(&mut engine, copy.envelope.clone(), copy.node.clone()).await
            };
            (outcome, engine)
        })
        .collect::<Vec<_>>();
    let (peers, mut engines): (Vec<_>, Vec<_>) =
        super::conversation_send::join_in_order(submits).await.into_iter().unzip();
    let every = peers.len() == outbox.copies.len() && peers.iter().all(Result::is_ok);
    for (copy, mut engine) in outbox.siblings.iter().zip(own) {
        if every && !expired {
            match submit_one(&mut engine, copy.envelope.clone(), copy.node.clone()).await {
                Ok(()) => tracing::debug!(target = %copy.target, "DM handed to group sibling"),
                Err(error) => {
                    tracing::warn!(%error, target = %copy.target, "DM sibling handoff deferred");
                }
            }
        }
        engines.push(engine);
    }
    Landed { outbox, peers, engines }
}

async fn submit_one(
    engine: &mut SessionClient,
    envelope: ramflux_protocol::Envelope,
    node: Option<String>,
) -> Result<(), SdkError> {
    match tokio::time::timeout(SUBMIT_LIMIT, engine.submit_envelope_with_cost(envelope, None, node))
        .await
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(SdkError::NetworkingPending),
    }
}

/// The account writer step of one flight: records every copy's outcome, completes the send,
/// replaces the operation receipt, removes the outbox row and publishes the outcome.
///
/// # Errors
/// Storage errors pass through; the outbox row then stays for the next resume.
pub(crate) fn land(account: &mut LocalBusAccountState, landed: Landed) -> Result<(), SdkError> {
    let Landed { outbox, peers, engines } = landed;
    for engine in engines {
        account.apply_session_metadata(engine);
    }
    let client = &account.client;
    let db = client.account_db()?;
    let body = db.write_transaction(|| {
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
        Ok::<_, SdkError>(body)
    })?;
    // A send resumed from the held-intent queue has no receipt of its own to replace.
    if let Err(error) = db.complete_operation(&outbox.operation, &body) {
        tracing::debug!(%error, "conversation send receipt not replaced");
    }
    let mut event = body;
    if let Some(object) = event.as_object_mut() {
        object.insert("operation_id".into(), json!(outbox.operation));
    }
    db.append_journal(
        &format!("conversation-send-landed/{}", key(&outbox.operation)),
        CHANGED,
        &event,
        now_unix_timestamp(),
        None,
    )?;
    Ok(())
}
