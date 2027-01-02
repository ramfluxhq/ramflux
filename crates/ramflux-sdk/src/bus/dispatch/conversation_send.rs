// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Conversation intent resolves authenticated routes before using the ordinary SDK send paths.
use crate::attachment_send::{send_journal, send_reconcile};
use crate::bus::connection_manager::SessionClient;
use crate::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    conversation_id: String,
    text: String,
    #[serde(default)]
    attachments: Vec<Value>,
    #[serde(default)]
    media: Vec<ramflux_protocol::message::MediaRef>,
    #[serde(default)]
    prepares: Vec<PrepareId>,
}
#[derive(Deserialize)]
struct PrepareId {
    prepare_id: String,
}
impl Drop for Intent {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}
fn invalid(message: &str, reason: &'static str) -> SdkError {
    let error = crate::bindings::AdapterError::new(
        crate::bindings::GeneratedErrorCode::InvalidArgument,
        message,
    );
    crate::bindings::AdapterError {
        details: crate::bindings::ErrorDetails::Reason { reason: reason.into() },
        ..error
    }
    .into()
}

pub(super) async fn send(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account = local_bus_account_mut(state, request_account_id(request)?)?;
    let result = Box::pin(send_account(request, account)).await?;
    if let Some(cid) = request.body.get("conversation_id").and_then(Value::as_str)
        && !cid.is_empty()
        && cid.len() <= 256
    {
        let _ = account.client.account_db()?.unhide_conversation(cid)?;
    }
    Ok(result)
}

/// The message content of a send. A send with prepared attachments admits them first; its
/// upload may be parked on the account actor, in which case the stage stays Uploading.
/// The identity of one send, as its attachments and delivery see it.
struct Sending<'a> {
    operation: &'a str,
    message_id: &'a str,
    thread: &'a Value,
    principal: &'a str,
    account_id: &'a str,
}

async fn send_content(
    account: &mut LocalBusAccountState,
    intent: &Intent,
    sending: &Sending<'_>,
) -> Result<ramflux_protocol::message::Content, SdkError> {
    let (operation, message_id, thread, principal, account_id) = (
        sending.operation,
        sending.message_id,
        sending.thread,
        sending.principal,
        sending.account_id,
    );
    if intent.prepares.is_empty() {
        return RamfluxClient::attachment_message_content(&intent.text, &intent.media);
    }
    let ids: Vec<String> = intent.prepares.iter().map(|item| item.prepare_id.clone()).collect();
    record_phase(&account.client, operation, send_journal::SendPhase::Preparing)?;
    // A lock or suspend hold is released on the next admission of this operation. A user pause
    // is not: the worker stays released until `attachment.transfer.resume`.
    let _ = take_paused(&account.client, operation)?;
    if user_pause_blocks(&account.client, account_id, &ids)? {
        return Err(super::super::account_runtime::attachment_sends::shutdown_draining());
    }
    let outcome = super::attachment_prepare::publish_prepares(
        account,
        super::attachment_prepare::PrepareSend {
            prepares: &ids,
            caption: &intent.text,
            message_id,
            operation,
            thread,
            principal,
            account_id,
            conversation_id: &intent.conversation_id,
        },
    )
    .await;
    match outcome {
        Ok(content) => Ok(content),
        Err(error) => {
            // The first admission handed its upload to the worker: the stage is Uploading.
            if account.attachment_send.upload.is_some() {
                record_phase(&account.client, operation, send_journal::SendPhase::Uploading)?;
            }
            Err(error)
        }
    }
}

fn held_delivery(message_id: &str, conversation_id: &str, reason: &str) -> LocalBusDispatchResult {
    local_bus_ok(json!({
        "message_id": Value::Null,
        "client_message_id": message_id,
        "conversation_id": conversation_id,
        "delivery_state": "pending",
        "reason": reason,
        "deliveries": []
    }))
}

/// A send checked as the send path checks it before anything is written.
struct Checked<'a> {
    intent: Intent,
    operation: &'a str,
    message_id: String,
    thread: Value,
    principal: String,
    sender: String,
}

fn check<'a>(
    request: &'a LocalBusFrame,
    account: &LocalBusAccountState,
) -> Result<Checked<'a>, SdkError> {
    let intent: Intent = serde_json::from_value(request.body.clone())?;
    admit_prepares(&intent)?;
    let account_id = request_account_id(request)?;
    let operation = send_operation(request)?;
    replay_identity_refusal(account.client.account_db()?, operation, &request.body)?;
    let message_id = send_reconcile::client_message_id(account_id, operation)?;
    let _ = super::notepad::ensure_thread_if_own_notepad(&account.client, &intent.conversation_id)?;
    let Some(thread) =
        account.client.account_db()?.client_record("conversation", &intent.conversation_id)?
    else {
        return Err(invalid("conversation absent", "conversation_absent"));
    };
    let principal = account.client.direct_local_principal()?;
    let sender = account.client.owned_device_identity()?.device_id().to_owned();
    refuse_deleted(&account.client, &message_id)?;
    Ok(Checked { intent, operation, message_id, thread, principal, sender })
}

/// A send that the account runtime seals later, checked and ready for its accept.
pub(in crate::bus) struct Acceptable<'a>(Checked<'a>);

/// The send `request` when the account runtime seals it later: it passes the send path's checks,
/// has no prepared attachments and is not the runtime's own seal. Validation and storage errors
/// fail closed immediately so invalid requests never reserve a dangling pending operation.
pub(in crate::bus) fn acceptable<'a>(
    request: &'a LocalBusFrame,
    account: &LocalBusAccountState,
) -> Result<Option<Acceptable<'a>>, SdkError> {
    let checked = check(request, account)?;
    if checked.thread.get("kind").and_then(Value::as_str) == Some("notepad") {
        return Ok(None);
    }
    Ok(super::conversation_flight::accepts(account, !checked.intent.prepares.is_empty())
        .then_some(Acceptable(checked)))
}

/// The writes of one accept: the send receipt and the queued row, in the caller's writer
/// transaction. A replayed operation returns its stored response and no row. The caller hands
/// the row to the account runtime ([`super::conversation_flight::Slot::queued`]) after its commit.
/// `sweep` places the receipt expiry pass.
///
/// # Errors
/// Storage errors, a changed intent under the same operation and an oversized body.
pub(in crate::bus) fn accept_writes(
    account: &LocalBusAccountState,
    request: &LocalBusFrame,
    send: &Acceptable<'_>,
    sweep: Sweep,
) -> Result<(Value, Option<super::conversation_flight::Queued>), SdkError> {
    let checked = &send.0;
    let operation = checked.operation;
    let queued =
        (request, operation, checked.message_id.as_str(), checked.intent.conversation_id.as_str());
    super::conversation_flight::accept(account, queued, || {
        reserve_receipt(&account.client, operation, &request.body, sweep)?;
        if let Some(response) = send_reconcile::replay(&account.client, operation)? {
            return Ok(Some(response));
        }
        super::conversation_flight::in_flight(account, operation)
    })
}

pub(in crate::bus) async fn send_account(
    request: &LocalBusFrame,
    account: &mut LocalBusAccountState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let mut clock = Clock::start();
    let checked = check(request, account)?;
    let account_id = request_account_id(request)?;
    clock.mark("checks");
    if checked.thread.get("kind").and_then(Value::as_str) != Some("notepad")
        && super::conversation_flight::accepts(account, !checked.intent.prepares.is_empty())
    {
        let send = Acceptable(checked);
        let (response, row) = accept_writes(account, request, &send, Sweep::Now)?;
        account.send_flight.queued.extend(row);
        clock.mark("accept");
        clock.log("send_accept");
        return Ok(local_bus_ok(response));
    }
    let Checked { intent, operation, message_id, thread, principal, sender } = checked;
    // A queued send's seal reuses the receipt its accept wrote and checked: an expired receipt
    // is never pruned and written again for it here.
    if !account.send_flight.sealing {
        reserve_intent(&account.client, operation, &request.body)?;
    }
    clock.mark("reserve");
    if let Some(response) = send_reconcile::replay(&account.client, operation)? {
        return Ok(local_bus_ok(response));
    }
    // Queued or sealed and handed to the account runtime: nothing is sealed again for it.
    if let Some(response) = super::conversation_flight::in_flight(account, operation)? {
        return Ok(local_bus_ok(response));
    }
    if thread.get("kind").and_then(Value::as_str) == Some("notepad") {
        let sending = Sending {
            operation,
            message_id: &message_id,
            thread: &thread,
            principal: &principal,
            account_id,
        };
        return send_notepad_account(account, &intent, &sending, &sender).await;
    }
    let held = (
        request,
        intent.conversation_id.as_str(),
        &thread,
        principal.as_str(),
        message_id.as_str(),
    );
    if let Some(held) = Box::pin(prepare_or_hold(account, held)).await? {
        return Ok(held);
    }
    let sending = Sending {
        operation,
        message_id: &message_id,
        thread: &thread,
        principal: &principal,
        account_id,
    };
    clock.mark("prepare_dm");
    let Some(targets) = prepared_targets(account, request, &intent, &sending).await? else {
        return Ok(held_delivery(&message_id, &intent.conversation_id, "awaiting_device_add"));
    };
    clock.mark("targets");
    let content = send_content(account, &intent, &sending).await?;
    clock.mark("content");
    if !intent.prepares.is_empty() {
        crate::attachment_send::bus::ensure_headless_authority(account).await?;
        let pin = crate::attachment_send::authority(&account.client)?;
        account.client.attachment_binding =
            Some(crate::attachment_send::Binding::of(account, &pin)?);
    }
    if !intent.prepares.is_empty() {
        record_phase(&account.client, operation, send_journal::SendPhase::Delivering)?;
    }
    let _send_guard = send_reconcile::enter(&mut account.client, operation, &message_id);
    let sent = Box::pin(send_direct(
        account,
        &intent,
        &DirectSend {
            message: &message_id,
            principal: &principal,
            sender: &sender,
            targets: &targets,
            content: &content,
        },
    ))
    .await;
    account.client.attachment_binding = None;
    account.client.conversation_send = None;
    let (deliveries, flight) = sent?;
    clock.mark("seal_and_hand_off");
    let result = finish_and_stage(account, &intent, &sending, &deliveries, flight)?;
    clock.mark("finish_and_stage");
    clock.log("send_seal");
    Ok(result)
}

async fn send_notepad_account(
    account: &mut LocalBusAccountState,
    intent: &Intent,
    sending: &Sending<'_>,
    sender: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let prepares: Vec<String> =
        intent.prepares.iter().map(|item| item.prepare_id.clone()).collect();
    if !prepares.is_empty() {
        let _ = take_paused(&account.client, sending.operation)?;
        if user_pause_blocks(&account.client, sending.account_id, &prepares)? {
            return Err(super::super::account_runtime::attachment_sends::shutdown_draining());
        }
    }
    let (content, offline_deferred_media) =
        super::notepad::prepare_notepad_content_online_or_offline(
            account,
            super::attachment_prepare::PrepareSend {
                prepares: &prepares,
                caption: &intent.text,
                message_id: sending.message_id,
                operation: sending.operation,
                thread: sending.thread,
                principal: sending.principal,
                account_id: sending.account_id,
                conversation_id: &intent.conversation_id,
            },
            &intent.media,
        )
        .await?;
    super::notepad::finish_notepad_send(
        account,
        super::notepad::NotepadSendInput {
            conversation_id: &intent.conversation_id,
            operation: sending.operation,
            client_message_id: sending.message_id,
            principal: sending.principal,
            sender,
            account_id: sending.account_id,
            prepares: &prepares,
            content: &content,
            offline_deferred_media,
        },
    )
    .await
}

/// Completes a sealed send and stores its outbox row in one transaction, then stages the row
/// for the account runtime.
fn finish_and_stage(
    account: &mut LocalBusAccountState,
    intent: &Intent,
    sending: &Sending<'_>,
    deliveries: &[Value],
    flight: Option<super::conversation_flight::Outbox>,
) -> Result<LocalBusDispatchResult, SdkError> {
    let client = &account.client;
    let (result, staged) = client.account_db()?.write_transaction(|| {
        let result = finish_delivery(client, intent, sending, deliveries)?;
        let staged = match flight {
            Some(mut outbox) => {
                sending.operation.clone_into(&mut outbox.operation);
                outbox.response = result.response_body.clone();
                if super::conversation_flight::stage(client, &mut outbox)? {
                    Some(outbox)
                } else {
                    None
                }
            }
            None => None,
        };
        Ok::<_, SdkError>((result, staged))
    })?;
    account.send_flight.staged.extend(staged);
    Ok(result)
}

fn send_operation(request: &LocalBusFrame) -> Result<&str, SdkError> {
    request
        .operation_id
        .as_deref()
        .filter(|key| !key.is_empty() && key.len() <= 256)
        .ok_or_else(|| invalid("conversation.send requires operation_id", "operation_id_required"))
}

fn refuse_deleted(client: &RamfluxClient, message_id: &str) -> Result<(), SdkError> {
    if client.account_db()?.message_is_deleted(message_id)? {
        return Err(crate::bindings::AdapterError::new(
            crate::bindings::GeneratedErrorCode::TargetDeleted,
            "pending conversation send was deleted",
        )
        .into());
    }
    Ok(())
}

/// Prepares the conversation's MLS state for this send, or holds the send until it can be.
async fn prepare_or_hold(
    account: &mut LocalBusAccountState,
    (request, conversation, thread, principal, message_id): (
        &LocalBusFrame,
        &str,
        &Value,
        &str,
        &str,
    ),
) -> Result<Option<LocalBusDispatchResult>, SdkError> {
    let operation = send_operation(request)?;
    match super::conversation_security::prepare_dm(
        account,
        conversation,
        thread,
        principal,
        operation,
    )
    .await?
    {
        super::conversation_security::PreparedSend::Ready => Ok(None),
        super::conversation_security::PreparedSend::Held { reason } => {
            super::conversation_pending::queue(&account.client, request, message_id, conversation)?;
            Ok(Some(held_delivery(message_id, conversation, reason)))
        }
    }
}

fn micros(elapsed: std::time::Duration) -> u64 {
    u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
}

/// Debug timing of the parts of one send, in microseconds.
pub(in crate::bus) struct Clock {
    last: std::time::Instant,
    parts: String,
}

impl Clock {
    pub(in crate::bus) fn start() -> Self {
        Self { last: std::time::Instant::now(), parts: String::new() }
    }

    pub(in crate::bus) fn mark(&mut self, part: &str) {
        let now = std::time::Instant::now();
        let elapsed = micros(now.saturating_duration_since(self.last));
        let _ = std::fmt::Write::write_fmt(&mut self.parts, format_args!(" {part}_us={elapsed}"));
        self.last = now;
    }

    pub(in crate::bus) fn log(&self, step: &str) {
        tracing::debug!(step, parts = %self.parts.trim_start(), "conversation send part");
    }
}

fn finish_delivery(
    client: &RamfluxClient,
    intent: &Intent,
    sending: &Sending<'_>,
    deliveries: &[Value],
) -> Result<LocalBusDispatchResult, SdkError> {
    let prepares: Vec<String> =
        intent.prepares.iter().map(|item| item.prepare_id.clone()).collect();
    let finish = Finish {
        conversation_id: &intent.conversation_id,
        operation: sending.operation,
        client_message_id: sending.message_id,
        account_id: sending.account_id,
        prepares: &prepares,
    };
    Ok(local_bus_ok(finish_body(client, &finish, deliveries)?))
}

/// The identity of one send as its completion sees it.
pub(super) struct Finish<'a> {
    pub(super) conversation_id: &'a str,
    pub(super) operation: &'a str,
    pub(super) client_message_id: &'a str,
    pub(super) account_id: &'a str,
    pub(super) prepares: &'a [String],
}

/// Completes the send journal for `deliveries` and returns the send response. A send with a
/// copy still `submitting` stays open: its response is `pending` with reason `submitting`
/// until the account writer lands the copies.
pub(super) fn finish_body(
    client: &RamfluxClient,
    finish: &Finish<'_>,
    deliveries: &[Value],
) -> Result<Value, SdkError> {
    let (operation, message_id, account_id) =
        (finish.operation, finish.client_message_id, finish.account_id);
    let state =
        |name: &str| deliveries.iter().any(|delivery| delivery.get("state") == Some(&json!(name)));
    let submitted =
        deliveries.iter().all(|delivery| delivery.get("state") == Some(&json!("submitted")));
    let pending = state("pending");
    let failed = state("failed");
    let in_flight = state("submitting");
    let event_id =
        deliveries.iter().find_map(|delivery| delivery.get("message_id").and_then(Value::as_str));
    if deliveries
        .iter()
        .filter_map(|delivery| delivery.get("message_id").and_then(Value::as_str))
        .any(|id| Some(id) != event_id)
    {
        return Err(SdkError::ReplayMismatch);
    }
    client.account_db()?.write_transaction(|| {
        if submitted {
            complete_intent(client, operation)?;
            super::conversation_pending::complete(client, operation, finish.conversation_id)?;
        } else {
            super::conversation_pending::bind_delivery(
                client,
                operation,
                finish.conversation_id,
                event_id,
            )?;
        }
        if submitted && !finish.prepares.is_empty() {
            // The allocated identity owns both imports and private retry material.
            let actual = event_id.ok_or(SdkError::ReplayMismatch)?;
            super::attachment_prepare::note_admitted(client, account_id, finish.prepares, actual)?;
        }
        Ok::<_, SdkError>(())
    })?;
    let delivery_state = if submitted {
        "submitted"
    } else if (pending || in_flight) && !failed {
        "pending"
    } else {
        "failed"
    };
    let mut body = json!({"message_id":event_id,"client_message_id":message_id,"conversation_id":finish.conversation_id,
        "delivery_state":delivery_state,"deliveries":deliveries});
    if pending || (in_flight && !failed) {
        body.as_object_mut().ok_or(SdkError::ReplayMismatch)?.insert(
            "reason".into(),
            json!(if pending { "awaiting_device_add" } else { "submitting" }),
        );
    }
    if !finish.prepares.is_empty() {
        let mut progress = vec!["accepted", "reserved", "sealed", "uploaded", "granted"];
        if submitted {
            progress.push("sent");
        }
        body["progress"] = json!(progress);
    }
    if !pending && !in_flight && (submitted || finish.prepares.is_empty()) {
        send_reconcile::complete(client, operation, &body)?;
    }
    Ok(body)
}

fn admit_prepares(intent: &Intent) -> Result<(), SdkError> {
    if !intent.attachments.is_empty() {
        return Err(SdkError::GeneratedRefused {
            code: crate::GeneratedRefusalCode::Content,
            reason: "retired conversation attachment input; use media with r4 large_manifest"
                .into(),
        });
    }
    if !intent.prepares.is_empty() && !intent.media.is_empty() {
        return Err(crate::attachment_send::Refusal::new(
            crate::attachment_send::CODE_LAYOUT_INVALID,
        )
        .into());
    }
    Ok(())
}

pub(in crate::bus) fn peer_root(
    account: &LocalBusAccountState,
    thread: &Value,
    principal: &str,
) -> Result<(String, String), SdkError> {
    let participants = thread
        .get("participants")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("direct participants absent", "direct_participants_absent"))?;
    if thread.get("kind").and_then(Value::as_str) != Some("direct")
        || participants.len() != 2
        || !participants.iter().any(|id| id.as_str() == Some(principal))
    {
        return Err(invalid(
            "direct conversation membership mismatch",
            "direct_membership_mismatch",
        ));
    }
    let peer = participants
        .iter()
        .filter_map(Value::as_str)
        .find(|id| *id != principal)
        .ok_or_else(|| invalid("direct peer absent", "direct_peer_absent"))?;
    Ok((peer.into(), peer_commitment(account, thread, peer)?))
}

fn peer_commitment(
    account: &LocalBusAccountState,
    thread: &Value,
    peer: &str,
) -> Result<String, SdkError> {
    if let Some(identity) = account.client.account_db()?.client_record("identity", peer)? {
        return identity
            .get("contact_identity_commitment")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                invalid("direct peer commitment absent", "direct_peer_commitment_absent")
            });
    }
    // History import records the author root before the contact identity row exists.
    let own = account.client.own_account_anchor()?;
    let mut foreign = thread
        .get("participant_roots")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|root| *root != own);
    let root = foreign
        .next()
        .ok_or_else(|| invalid("direct peer identity absent", "direct_peer_identity_absent"))?;
    if foreign.next().is_some() {
        return Err(invalid("direct peer identity absent", "direct_peer_identity_absent"));
    }
    Ok(root.to_owned())
}

struct DirectSend<'a> {
    message: &'a str,
    principal: &'a str,
    sender: &'a str,
    targets: &'a DirectTargets,
    content: &'a ramflux_protocol::message::Content,
}

struct DirectTargets {
    root: String,
    devices: Vec<crate::prekey::SdkDeviceManifestEntry>,
    missing: std::collections::BTreeSet<String>,
}

/// Keep the whole intent queued only until its durable short Add deadline.
async fn prepared_targets(
    account: &mut LocalBusAccountState,
    request: &LocalBusFrame,
    intent: &Intent,
    sending: &Sending<'_>,
) -> Result<Option<DirectTargets>, SdkError> {
    let targets =
        direct_targets(account, sending.thread, sending.principal, &intent.conversation_id).await?;
    if !targets.missing.is_empty()
        && super::conversation_pending::wait_for_device_add(
            &account.client,
            request,
            sending.message_id,
            &intent.conversation_id,
        )?
    {
        return Ok(None);
    }
    Ok(Some(targets))
}

async fn direct_targets(
    account: &mut LocalBusAccountState,
    thread: &Value,
    principal: &str,
    conversation: &str,
) -> Result<DirectTargets, SdkError> {
    let (peer, root) = peer_root(account, thread, principal)?;
    let mut engine = account.session_client().await?;
    let mut fetched =
        account.client.device_manifest_for_send(engine.config(), &root, "conversation_peer").await;
    let orderer_ahead = if fetched.is_ok() {
        dm_order_has_pending_commits(&account.client, &mut engine, &root).await
    } else {
        false
    };
    // A kept manifest that disagrees with the DM group roster (or when the DM orderer already
    // holds commits ahead of local state, such as a newly paired peer sibling) is checked once
    // more against a fresh fetch before catching up MLS so the new device credential verifies.
    let stale = match &fetched {
        Ok((manifest, true)) => {
            orderer_ahead
                || match dm_group_members(&account.client, conversation, &root) {
                    Ok(members) => {
                        let members = members.unwrap_or_default();
                        !missing_devices(manifest, &members, &root).is_empty()
                            || holds_unlisted_device(manifest, &members, &root)
                    }
                    Err(_) => true,
                }
        }
        _ => false,
    };
    if stale {
        tracing::debug!(
            step = "manifest_reuse",
            orderer_ahead,
            "kept manifest disagrees with the DM group or orderer head; refetched"
        );
        fetched = account
            .client
            .cache_verified_device_manifest(engine.config(), &root, "conversation_peer")
            .await
            .map(|manifest| (manifest, false));
    }
    if orderer_ahead && fetched.is_ok() {
        catch_up_dm_after_manifest(&account.client, &mut engine, &root).await?;
    }
    account.apply_session_metadata(engine);
    let (manifest, _) = fetched?;
    if manifest.principal_id != peer || manifest.devices.is_empty() || manifest.devices.len() > 64 {
        return Err(invalid(
            "direct peer manifest mismatch or capacity exceeded",
            "direct_peer_manifest_mismatch",
        ));
    }
    let members = dm_group_members(&account.client, conversation, &root)?.unwrap_or_default();
    let missing = missing_devices(&manifest, &members, &root);
    Ok(DirectTargets { root, devices: manifest.devices, missing })
}

async fn dm_order_has_pending_commits(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::MlsFrameAccess,
    peer_root: &str,
) -> bool {
    let Ok(own) = client.own_account_anchor() else { return false };
    let Ok(scope) = crate::mls::order::Scope::dm_homed(client, &own, peer_root) else {
        return false;
    };
    let Ok(db) = client.account_db() else { return false };
    let kv = crate::mls::SqlMlsKv::new(db.mls_kv());
    let Ok(Some(state)) = crate::mls::order::ConvStore::new(&kv).get(&scope.conversation_id) else {
        return false;
    };
    if state.removed {
        return false;
    }
    let op = crate::mls::order::DmOrderOp::Since(crate::mls::order::DmSince {
        group_id: state.group_id,
        log_seq: state.log_seq,
    });
    match engine.dm_order(op, scope.orderer_node).await {
        Ok(crate::mls::order::DmOrderReply::Commits { entries, .. }) => !entries.is_empty(),
        Ok(
            crate::mls::order::DmOrderReply::Replaced { .. }
            | crate::mls::order::DmOrderReply::Pruned,
        ) => true,
        _ => false,
    }
}

async fn catch_up_dm_after_manifest(
    client: &RamfluxClient,
    engine: &mut SessionClient,
    peer_root: &str,
) -> Result<(), SdkError> {
    let own = client.own_account_anchor()?;
    let scope = crate::mls::order::Scope::dm_homed(client, &own, peer_root)?;
    let runtime = crate::mls::MlsRuntime::open_for(client, &[peer_root])?;
    let store = crate::mls::order::ConvStore::new(runtime.mls().kv());
    if store.get(&scope.conversation_id)?.is_none_or(|state| state.removed) {
        return Ok(());
    }
    match crate::mls::order::catch_up(engine, runtime.mls(), &store, &scope).await {
        Ok(crate::mls::order::CatchUpOutcome::Replaced { .. }) => {
            let now = u64::try_from(crate::time::now_unix_timestamp()).unwrap_or(0);
            let _ = crate::mls::order::reconcile(engine, runtime.mls(), &store, &scope, now).await;
            let _ = crate::mls::order::catch_up(engine, runtime.mls(), &store, &scope).await;
            Ok(())
        }
        Ok(
            crate::mls::order::CatchUpOutcome::Pruned | crate::mls::order::CatchUpOutcome::Forked,
        ) => super::conversation_security::reestablish_known_scope(client, engine, &scope).await,
        Ok(_) => Ok(()),
        Err(error) => {
            tracing::debug!(%error, "DM orderer catch-up before target selection deferred");
            Ok(())
        }
    }
}

/// Manifest devices that are not active members of the DM group.
fn missing_devices(
    manifest: &crate::prekey::SdkDeviceManifestResponse,
    members: &[ramflux_mls::MemberSummary],
    root: &str,
) -> std::collections::BTreeSet<String> {
    manifest
        .devices
        .iter()
        .filter(|device| {
            !members.iter().any(|member| {
                !member.revoked
                    && member.root_commitment.as_deref() == Some(root)
                    && member.device_id.as_deref() == Some(device.device_id.as_str())
            })
        })
        .map(|device| device.device_id.clone())
        .collect()
}

/// True when the DM group holds an active device of `root` that the manifest does not list.
fn holds_unlisted_device(
    manifest: &crate::prekey::SdkDeviceManifestResponse,
    members: &[ramflux_mls::MemberSummary],
    root: &str,
) -> bool {
    members.iter().any(|member| {
        !member.revoked
            && member.root_commitment.as_deref() == Some(root)
            && member.device_id.as_deref().is_some_and(|device| {
                !manifest.devices.iter().any(|listed| listed.device_id == device)
            })
    })
}

/// Seals every copy of a direct send. Under the account runtime a send without prepares
/// returns its sealed copies as an outbox for the runtime to submit; otherwise the copies are
/// submitted here.
async fn send_direct(
    account: &mut LocalBusAccountState,
    intent: &Intent,
    send: &DirectSend<'_>,
) -> Result<(Vec<Value>, Option<super::conversation_flight::Outbox>), SdkError> {
    // Use exactly the roster checked before authoring; a later publication cannot introduce
    // an unchecked target into this fan-out.
    let root = &send.targets.root;
    let targets = send
        .targets
        .devices
        .iter()
        .map(|device| (Some(root.clone()), device.device_id.clone()))
        .collect::<Vec<_>>();
    send_reconcile::plan(&account.client, &targets)?;
    // Every copy is sealed first, one after another on this account; the sealed copies are then
    // submitted together, so the peer devices do not wait for each other's round trip.
    let mut deliveries = Vec::with_capacity(send.targets.devices.len());
    let mut sealed = Vec::new();
    for device in &send.targets.devices {
        if send.targets.missing.contains(&device.device_id) {
            deliveries.push(json!({"target":device.device_id,"state":"pending","error_code":"NetworkingPending"}));
            continue;
        }
        if let Some(id) = send_reconcile::submitted(&account.client, Some(root), &device.device_id)?
        {
            deliveries.push(json!({"target":device.device_id,"state":"submitted","message_id":id}));
            continue;
        }
        let envelope = ramflux_crypto::blake3_256_base64url(
            "ramflux.conversation.envelope.v1",
            &ramflux_protocol::canonical_json_bytes(&(send.message, root, &device.device_id))?,
        );
        let body: LocalBusMessageSubmitRequest = serde_json::from_value(json!({
            "conversation_id":intent.conversation_id,"message_id":send.message,"envelope_id":envelope,
            "source_principal_id":send.principal,"sender_id":send.sender,"recipient_device_id":device.device_id,
            "recipient_principal_commitment":root,"target_delivery_id":device.target_delivery_id,
            "content":send.content,
            "encrypted_body_base64":"","created_at":now_unix_timestamp(),
            "ttl":account.client.content_ttl()?}))?;
        // `direct_targets` verified this device's manifest in this send; the submit gate checks
        // against it instead of opening another gateway connection for it.
        let verified = super::message::VerifiedRecipient { principal_commitment: root, device };
        match seal_copy(account, body, verified).await {
            Ok((id, copy, engine)) => {
                sealed.push((deliveries.len(), device.device_id.clone(), id, copy, engine));
                deliveries.push(Value::Null);
            }
            Err(error) => {
                account.client.forget_device_manifest_on_refusal(root, &error);
                let retryable_pre_submit = sealed.is_empty()
                    && !deliveries.iter().any(|row| row.get("state") == Some(&json!("submitted")))
                    && (matches!(
                        error,
                        SdkError::WriterPause
                            | SdkError::FreshHeadRequired { .. }
                            | SdkError::SenderManifestRequired { .. }
                    ) || super::super::io::local_bus_error_code(&error) == "NetworkingPending");
                if retryable_pre_submit {
                    return Err(error);
                }
                deliveries.push(delivery(&device.device_id, Err(error)));
            }
        }
    }
    if account.send_flight.enabled && intent.prepares.is_empty() && !sealed.is_empty() {
        return Box::pin(hand_to_flight(account, intent, send, deliveries, sealed)).await;
    }
    let (slots, copies): (Vec<_>, Vec<_>) = sealed
        .into_iter()
        .map(|(index, target, id, copy, engine)| ((index, target, id), (copy, engine)))
        .unzip();
    let client = &account.client;
    let submits = copies
        .into_iter()
        .map(|(copy, mut engine)| async move {
            let outcome = client.submit_sealed_direct(&mut engine, copy, None).await;
            (outcome, engine)
        })
        .collect::<Vec<_>>();
    let outcomes = join_in_order(submits).await;
    for ((index, target, id), (outcome, engine)) in slots.into_iter().zip(outcomes) {
        account.apply_session_metadata(engine);
        if let Err(error) = &outcome {
            account.client.forget_device_manifest_on_refusal(root, error);
        }
        if let Some(row) = deliveries.get_mut(index) {
            *row = delivery(&target, outcome.map(|_| id));
        }
    }
    hand_off_to_group_siblings(account, intent, send, root, &deliveries).await?;
    Ok((deliveries, None))
}

type SealedCopy = (usize, String, String, crate::client::dm::SealedDirect, SessionClient);

/// Marks every sealed copy `submitting` and collects the copies, with the sender's own-device
/// copies, into one outbox. A copy whose submit target cannot be chosen fails here, as its
/// submit would have.
async fn hand_to_flight(
    account: &mut LocalBusAccountState,
    intent: &Intent,
    send: &DirectSend<'_>,
    mut deliveries: Vec<Value>,
    sealed: Vec<SealedCopy>,
) -> Result<(Vec<Value>, Option<super::conversation_flight::Outbox>), SdkError> {
    let root = &send.targets.root;
    let mut copies = Vec::with_capacity(sealed.len());
    let mut held = Vec::with_capacity(sealed.len());
    for (index, target, id, copy, engine) in sealed {
        account.apply_session_metadata(engine);
        held.push((index, target, id, copy));
    }
    let client = &account.client;
    // Every copy's `submitting` mark is one transaction for the whole send.
    client.account_db()?.write_transaction(|| {
        for (index, target, id, copy) in held {
            let node = copy
                .message
                .recipient_principal_commitment
                .as_deref()
                .map(|commitment| crate::client::recipient_home::foreign_target(client, commitment))
                .transpose()
                .map(Option::flatten)
                .and_then(|node| {
                    send_reconcile::delivery(client, &copy.message, None).map(|()| node)
                });
            let row = match node {
                Ok(node) => {
                    copies.push(super::conversation_flight::PeerCopy {
                        index,
                        root: root.clone(),
                        target: target.clone(),
                        message_id: id.clone(),
                        envelope: copy.envelope,
                        node,
                    });
                    json!({"target":target,"state":"submitting","message_id":id})
                }
                Err(error) => {
                    let _ = send_reconcile::delivery(client, &copy.message, Some(Err(&error)));
                    delivery(&target, Err(error))
                }
            };
            if let Some(slot) = deliveries.get_mut(index) {
                *slot = row;
            }
        }
        Ok::<_, SdkError>(())
    })?;
    if copies.is_empty() {
        return Ok((deliveries, None));
    }
    let open = deliveries.iter().all(|row| {
        matches!(row.get("state").and_then(Value::as_str), Some("submitting" | "submitted"))
    });
    let siblings = if open {
        match seal_group_siblings(account, intent, send, root).await {
            Ok(siblings) => siblings,
            Err(error) => {
                tracing::warn!(%error, "DM sibling handoff deferred");
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    let mut own = Vec::with_capacity(siblings.len());
    for (target, copy, engine) in siblings {
        account.apply_session_metadata(engine);
        own.push(super::conversation_flight::OwnCopy {
            target,
            envelope: copy.envelope,
            node: copy.target,
        });
    }
    let account_id = account.client.account_db()?.local_account_id.clone();
    let outbox = super::conversation_flight::Outbox {
        operation: String::new(),
        account_id,
        conversation_id: intent.conversation_id.clone(),
        client_message_id: send.message.to_owned(),
        expires_at: 0,
        sealed_at: super::conversation_flight::sealed_now(),
        response: Value::Null,
        rows: deliveries.clone(),
        copies,
        siblings: own,
        first_submit_at: None,
    };
    Ok((deliveries, Some(outbox)))
}

/// One peer copy sealed with the session it will be submitted on. A failed seal still hands its
/// session metadata back to the account.
async fn seal_copy(
    account: &mut LocalBusAccountState,
    body: LocalBusMessageSubmitRequest,
    verified: super::message::VerifiedRecipient<'_>,
) -> Result<(String, crate::client::dm::SealedDirect, SessionClient), SdkError> {
    let started = std::time::Instant::now();
    let mut engine = account.session_client().await?;
    let session = started.elapsed();
    let sealed = Box::pin(super::message::seal_verified_conversation_message(
        account,
        &mut engine,
        body,
        verified,
    ))
    .await;
    tracing::debug!(
        step = "seal_copy",
        session_us = micros(session),
        seal_us = micros(started.elapsed().saturating_sub(session)),
        "conversation send part"
    );
    match sealed {
        Ok((id, copy)) => Ok((id, copy, engine)),
        Err(error) => {
            account.apply_session_metadata(engine);
            Err(error)
        }
    }
}

/// Drives every future to completion on this task and returns the outputs in input order.
pub(super) async fn join_in_order<F: std::future::Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut futures = futures.into_iter().map(Box::pin).collect::<Vec<_>>();
    let mut outputs = futures.iter().map(|_| None).collect::<Vec<Option<F::Output>>>();
    std::future::poll_fn(|cx| {
        let mut waiting = false;
        for (future, output) in futures.iter_mut().zip(outputs.iter_mut()) {
            if output.is_some() {
                continue;
            }
            match future.as_mut().poll(cx) {
                std::task::Poll::Ready(value) => *output = Some(value),
                std::task::Poll::Pending => waiting = true,
            }
        }
        if waiting { std::task::Poll::Pending } else { std::task::Poll::Ready(()) }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

/// The identical sealed DM bytes also go to the sender's other devices that are active members
/// of this DM group. This is a transport act of the one authored operation: the delivery state
/// stays decided by the peer targets. The copies are sealed here and handed over after the send
/// returns; a failed sibling is only logged, as before.
async fn hand_off_to_group_siblings(
    account: &mut LocalBusAccountState,
    intent: &Intent,
    send: &DirectSend<'_>,
    peer_root: &str,
    deliveries: &[Value],
) -> Result<(), SdkError> {
    if !deliveries.iter().all(|row| row.get("state") == Some(&json!("submitted"))) {
        return Ok(());
    }
    let copies = seal_group_siblings(account, intent, send, peer_root).await?;
    if !copies.is_empty() {
        tokio::spawn(hand_over_sibling_copies(copies));
    }
    Ok(())
}

/// Seals the copies for the sender's other devices that are active members of this DM group.
/// A copy that cannot be sealed is only logged.
async fn seal_group_siblings(
    account: &mut LocalBusAccountState,
    intent: &Intent,
    send: &DirectSend<'_>,
    peer_root: &str,
) -> Result<Vec<(String, crate::client::dm::SiblingCopy, SessionClient)>, SdkError> {
    let own = account.client.own_account_anchor()?;
    let siblings =
        own_sibling_targets(account, send.sender, &intent.conversation_id, peer_root).await?;
    let mut copies = Vec::with_capacity(siblings.len());
    for device in siblings {
        let envelope = ramflux_crypto::blake3_256_base64url(
            "ramflux.conversation.envelope.v1",
            &ramflux_protocol::canonical_json_bytes(&(send.message, &own, &device.device_id))?,
        );
        let body: LocalBusMessageSubmitRequest = serde_json::from_value(json!({
            "conversation_id":intent.conversation_id,"message_id":send.message,"envelope_id":envelope,
            "source_principal_id":send.principal,"sender_id":send.sender,"recipient_device_id":device.device_id,
            "recipient_principal_commitment":own,"target_delivery_id":device.target_delivery_id,
            "content":send.content,
            "encrypted_body_base64":"","created_at":now_unix_timestamp(),
            "ttl":account.client.content_ttl()?}))?;
        let message = body.into_gateway_message_with_body(Vec::new());
        let engine = account.session_client().await?;
        match account.client.seal_for_group_sibling(&engine, message) {
            Ok(copy) => copies.push((device.device_id, copy, engine)),
            Err(error) => {
                account.apply_session_metadata(engine);
                tracing::warn!(%error, target = %device.device_id, "DM sibling handoff deferred");
            }
        }
    }
    Ok(copies)
}

/// Submits the sealed sibling copies after the send returned. A submit only reads the session;
/// nothing of the account is written here.
async fn hand_over_sibling_copies(
    copies: Vec<(String, crate::client::dm::SiblingCopy, SessionClient)>,
) {
    for (target, copy, mut engine) in copies {
        match engine.submit_envelope_with_cost(copy.envelope, None, copy.target).await {
            Ok(_) => tracing::debug!(%target, "DM handed to group sibling"),
            Err(error) => tracing::warn!(%error, %target, "DM sibling handoff deferred"),
        }
    }
}

/// The sender's other active devices that are non-revoked members of this DM's MLS group.
pub(super) async fn own_sibling_targets(
    account: &mut LocalBusAccountState,
    sender: &str,
    conversation: &str,
    peer_root: &str,
) -> Result<Vec<crate::prekey::SdkDeviceManifestEntry>, SdkError> {
    let own = account.client.own_account_anchor()?;
    let engine = account.session_client().await?;
    let manifest =
        account.client.send_device_manifest(engine.config(), &own, "conversation_own").await;
    account.apply_session_metadata(engine);
    let manifest = manifest?;
    let Some(members) = dm_group_members(&account.client, conversation, peer_root)? else {
        return Ok(Vec::new());
    };
    Ok(manifest
        .devices
        .into_iter()
        .filter(|device| device.device_id != sender)
        .filter(|device| {
            members.iter().any(|member| {
                !member.revoked
                    && member.root_commitment.as_deref() == Some(own.as_str())
                    && member.device_id.as_deref() == Some(device.device_id.as_str())
            })
        })
        .collect())
}

fn dm_group_members(
    client: &RamfluxClient,
    conversation: &str,
    peer_root: &str,
) -> Result<Option<Vec<ramflux_mls::MemberSummary>>, SdkError> {
    let runtime = crate::mls::MlsRuntime::open_for(client, &[peer_root])?;
    let Some(state) =
        crate::mls::order::ConvStore::new(runtime.mls().kv()).get(conversation.as_bytes())?
    else {
        return Ok(None);
    };
    if state.removed {
        return Ok(None);
    }
    Ok(Some(runtime.mls().status(&state.group_id)?.members))
}

/// Resolves a peer device manifest for surface sends, cross-checking any reused
/// manifest against the active MLS DM group roster so peer device additions or
/// removals committed over MLS trigger an immediate directory refetch.
pub(super) async fn surface_peer_manifest(
    client: &RamfluxClient,
    config: &GatewaySessionConfig,
    conversation: &str,
    root: &str,
    purpose: &'static str,
) -> Result<crate::prekey::SdkDeviceManifestResponse, SdkError> {
    let mut fetched = client.device_manifest_for_send(config, root, purpose).await;
    let stale = match &fetched {
        Ok((manifest, true)) => {
            surface_manifest_disagrees_with_dm_group(client, manifest, conversation, root)
                .unwrap_or(true)
        }
        _ => false,
    };
    if stale {
        tracing::debug!(
            step = "manifest_reuse",
            "kept surface manifest disagrees with the DM group; refetched"
        );
        fetched = client
            .cache_verified_device_manifest(config, root, purpose)
            .await
            .map(|manifest| (manifest, false));
    }
    fetched.map(|(manifest, _)| manifest)
}

fn surface_manifest_disagrees_with_dm_group(
    client: &RamfluxClient,
    manifest: &crate::prekey::SdkDeviceManifestResponse,
    conversation: &str,
    peer_root: &str,
) -> Result<bool, SdkError> {
    let kv = crate::mls::SqlMlsKv::new(client.account_db()?.mls_kv());
    let Some(state) = crate::mls::order::ConvStore::new(&kv).get(conversation.as_bytes())? else {
        return Ok(false);
    };
    if state.removed {
        return Ok(true);
    }
    let fingerprint = dm_group_state_fingerprint(&kv, &state.group_id, state.log_seq)?;
    if let Some(fp) = &fingerprint
        && client.manifest_agrees_with_dm_group(peer_root, conversation, fp)
    {
        return Ok(false);
    }
    let runtime = crate::mls::MlsRuntime::open_on(client, &[peer_root], kv)?;
    let members = runtime.mls().status(&state.group_id)?.members;
    let disagrees = !missing_devices(manifest, &members, peer_root).is_empty()
        || holds_unlisted_device(manifest, &members, peer_root);
    if !disagrees && let Some(fp) = fingerprint {
        client.note_manifest_agreed_dm_group(peer_root, conversation, fp);
    }
    Ok(disagrees)
}

fn dm_group_state_fingerprint(
    kv: &crate::mls::SqlMlsKv,
    group_id: &[u8],
    log_seq: u64,
) -> Result<Option<String>, SdkError> {
    let Ok(row_key) = ramflux_mls::storage::message_secrets_row_key(group_id) else {
        return Ok(None);
    };
    let Some(context) = ramflux_mls::MlsKv::get(kv, "GroupContext", &row_key)
        .map_err(ramflux_mls::MlsError::from)?
    else {
        return Ok(None);
    };
    let Some(group_state) =
        ramflux_mls::MlsKv::get(kv, "GroupState", &row_key).map_err(ramflux_mls::MlsError::from)?
    else {
        return Ok(None);
    };
    let mut preimage = Vec::with_capacity(24 + group_id.len() + context.len() + group_state.len());
    preimage.extend_from_slice(&(group_id.len() as u64).to_le_bytes());
    preimage.extend_from_slice(group_id);
    preimage.extend_from_slice(&log_seq.to_le_bytes());
    preimage.extend_from_slice(&(context.len() as u64).to_le_bytes());
    preimage.extend_from_slice(&context);
    preimage.extend_from_slice(&(group_state.len() as u64).to_le_bytes());
    preimage.extend_from_slice(&group_state);
    Ok(Some(ramflux_crypto::blake3_256_base64url(
        "ramflux.sdk.manifest_reuse.dm_group_state.v1",
        &preimage,
    )))
}

pub(super) fn delivery(target: &str, result: Result<String, SdkError>) -> Value {
    match result {
        Ok(message_id) => {
            json!({"target":target,"state":"submitted","message_id":message_id})
        }
        Err(error) => {
            let code = super::super::io::local_bus_error_code(&error);
            // Same level as the sibling handoff failure: the row only keeps the code.
            tracing::warn!(%error, error_code = %code, step = "direct_device_submit", "direct delivery failed");
            json!({"target":target,"state":"failed", "error_code":code})
        }
    }
}

fn prepares_present(body: &Value) -> bool {
    body.get("prepares").and_then(Value::as_array).is_some_and(|rows| !rows.is_empty())
}

pub(in crate::bus) fn complete_intent(
    client: &RamfluxClient,
    operation: &str,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        let key = send_journal::key(operation);
        let mut receipt = db
            .load_actor_state::<send_journal::SendRecord>(&key)?
            .ok_or_else(|| invalid("operation receipt absent", "operation_receipt_absent"))?;
        receipt.completed = true;
        receipt.phase = send_journal::SendPhase::Sent;
        receipt.completed_at = Some(now_unix_timestamp());
        send_journal::wipe_intent(&mut receipt);
        db.persist_actor_state(&key, &receipt)?;
        Ok(())
    })
}
/// Runs `change` on the durable record of `operation` in one transaction and stores the result.
/// A completed record is final and is left as it is.
fn update_record(
    client: &RamfluxClient,
    operation: &str,
    change: impl FnOnce(&mut send_journal::SendRecord) -> Option<bool>,
) -> Result<bool, SdkError> {
    let db = client.account_db()?;
    db.write_transaction(|| {
        let key = send_journal::key(operation);
        let mut record = db
            .load_actor_state::<send_journal::SendRecord>(&key)?
            .ok_or_else(|| invalid("operation receipt absent", "operation_receipt_absent"))?;
        if record.completed {
            return Ok(false);
        }
        let Some(previous) = change(&mut record) else { return Ok(false) };
        db.persist_actor_state(&key, &record)?;
        Ok(previous)
    })
}

/// Records a forward phase transition before the work of that phase starts.
pub(in crate::bus) fn record_phase(
    client: &RamfluxClient,
    operation: &str,
    phase: send_journal::SendPhase,
) -> Result<(), SdkError> {
    update_record(client, operation, |record| {
        send_journal::advance(record, phase);
        Some(true)
    })
    .map(|_| ())
}

/// True when the owner pause still holds. A resume mark clears the durable row first.
pub(in crate::bus) fn user_pause_blocks(
    client: &RamfluxClient,
    account_id: &str,
    prepares: &[String],
) -> Result<bool, SdkError> {
    for prepare in prepares {
        if crate::attachment_send::transfer::user_pause_held(account_id, prepare) {
            return Ok(true);
        }
        if crate::attachment_send::transfer::take_user_pause_resume(account_id, prepare) {
            set_user_pause(client, prepare, false)?;
        }
    }
    user_paused_prepare(client, prepares)
}

/// Writes the owner pause for prepares whose worker has already been released.
pub(in crate::bus) fn persist_user_pauses(
    client: &RamfluxClient,
    account_id: &str,
    prepares: &[String],
) -> Result<bool, SdkError> {
    let mut paused = false;
    for prepare in prepares {
        if crate::attachment_send::transfer::user_pause_held(account_id, prepare) {
            set_user_pause(client, prepare, true)?;
            paused = true;
        }
    }
    Ok(paused)
}

/// True when any prepare of this send was paused by the owner.
pub(in crate::bus) fn user_paused_prepare(
    client: &RamfluxClient,
    prepares: &[String],
) -> Result<bool, SdkError> {
    let db = client.account_db()?;
    for prepare in prepares {
        if db
            .load_actor_state::<send_journal::UserPause>(&send_journal::user_pause_key(prepare))?
            .is_some_and(|row| row.paused)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Records or clears the owner's pause for one prepare. Independent of a lock or suspend hold.
pub(in crate::bus) fn set_user_pause(
    client: &RamfluxClient,
    prepare: &str,
    paused: bool,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let key = send_journal::user_pause_key(prepare);
    if paused {
        db.persist_actor_state(&key, &send_journal::UserPause { paused: true })?;
    } else {
        db.remove_actor_state(&key)?;
    }
    Ok(())
}

/// Persists whether a lock or suspend drain stopped this operation's upload.
pub(in crate::bus) fn record_paused(
    client: &RamfluxClient,
    operation: &str,
    paused: bool,
) -> Result<(), SdkError> {
    update_record(client, operation, |record| {
        record.paused = paused;
        Some(true)
    })
    .map(|_| ())
}

/// Reads and clears a lock or suspend hold. The admission that follows runs the upload again
/// unless a user pause is still set.
fn take_paused(client: &RamfluxClient, operation: &str) -> Result<bool, SdkError> {
    update_record(client, operation, |record| {
        let was = record.paused;
        record.paused = false;
        Some(was)
    })
}

fn intent_fingerprint(body: &Value) -> Result<String, SdkError> {
    let canonical = zeroize::Zeroizing::new(ramflux_protocol::canonical_json_bytes(body)?);
    Ok(ramflux_crypto::blake3_256_base64url("ramflux.conversation.send.intent.v1", &canonical))
}

fn check_intent_fingerprint(saved: &str, incoming: &str, body: &Value) -> Result<(), SdkError> {
    if saved == incoming {
        return Ok(());
    }
    if prepares_present(body) {
        return Err(
            crate::attachment_send::Refusal::new(crate::attachment_send::CODE_DUPLICATE).into()
        );
    }
    Err(crate::bindings::AdapterError::new(
        crate::bindings::GeneratedErrorCode::InvalidArgument,
        "operation_id reused",
    )
    .into())
}

/// Replay a saved identity refusal, preserving the independent send-intent fingerprint.
/// Does not reserve, prune or refresh either journal.
pub(in crate::bus) fn replay_identity_refusal(
    db: &ramflux_storage::AccountDb,
    operation: &str,
    body: &Value,
) -> Result<(), SdkError> {
    let Some(contact) = crate::client::trust_pins::terminal_contact(db, operation)? else {
        return Ok(());
    };
    if let Some(saved) =
        db.load_actor_state::<send_journal::SendRecord>(&send_journal::key(operation))?
    {
        check_intent_fingerprint(&saved.fingerprint, &intent_fingerprint(body)?, body)?;
    }
    Err(crate::client::trust_pins::identity_pending(&contact))
}

pub(in crate::bus) fn reserve_intent(
    client: &RamfluxClient,
    operation: &str,
    body: &Value,
) -> Result<(), SdkError> {
    reserve_receipt(client, operation, body, Sweep::Now)
}

/// When the expiry pass over the send and operation receipts runs for a reserving send.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::bus) enum Sweep {
    /// Before the receipt is read, in its transaction.
    Now,
    /// After the reply, by the account runtime
    /// ([`super::conversation_flight::AfterAccept::sweep_due`]). The receipt check treats an
    /// expired receipt as absent, and a full namespace runs the pass first, so the outcome is
    /// the one the pass would give.
    AfterReply,
}

fn reserve_receipt(
    client: &RamfluxClient,
    operation: &str,
    body: &Value,
    sweep: Sweep,
) -> Result<(), SdkError> {
    let key = send_journal::key(operation);
    let canonical = zeroize::Zeroizing::new(ramflux_protocol::canonical_json_bytes(body)?);
    let fingerprint =
        ramflux_crypto::blake3_256_base64url("ramflux.conversation.send.intent.v1", &canonical);
    let db = client.account_db()?;
    let now = now_unix_timestamp();
    db.write_transaction(|| {
        if sweep == Sweep::Now {
            super::conversation_journal::prune(client, now)?;
        }
        let old = db.load_actor_state::<send_journal::SendRecord>(&key)?;
        if let Some(old) = old.filter(|old| sweep == Sweep::Now || old.expires_at > now) {
            check_intent_fingerprint(&old.fingerprint, &fingerprint, body)?;
            return Ok(());
        }
        super::conversation_journal::capacity(client, "conversation-send/")?;
        let expires_at = intent_expiry(client, now, prepares_present(body))?;
        let mut record = send_journal::SendRecord::admitted(fingerprint, expires_at);
        send_reconcile::initialize(client, operation, body, &mut record)?;
        if prepares_present(body) {
            record.operation_id = Some(operation.to_owned());
            record.intent = Some(send_journal::StoredIntent { body: intent_body(&canonical)? });
        }
        db.persist_actor_state(&key, &record)?;
        Ok(())
    })
}

/// The allocated id `conversation.send` returns as `client_message_id`.
pub(in crate::bus) fn client_message_id(
    account_id: &str,
    operation: &str,
) -> Result<String, SdkError> {
    Ok(ramflux_crypto::blake3_256_base64url(
        "ramflux.conversation.send.v1",
        &ramflux_protocol::canonical_json_bytes(&(account_id, operation))?,
    ))
}

const INTENT_LIMIT: usize = 512 * 1024;

fn intent_body(canonical: &[u8]) -> Result<String, SdkError> {
    if canonical.len() > INTENT_LIMIT {
        return Err(invalid("conversation.send intent is too large", "intent_too_large"));
    }
    std::str::from_utf8(canonical)
        .map(str::to_owned)
        .map_err(|_| invalid("conversation.send intent is not utf-8", "intent_encoding"))
}

/// A prepare send outlives a short content TTL. Its record is not deleted before the 24 h
/// prepare hard limit.
fn intent_expiry(client: &RamfluxClient, now: i64, prepares: bool) -> Result<i64, SdkError> {
    let ttl = super::conversation_journal::expiry(client, now)?;
    if !prepares {
        return Ok(ttl);
    }
    let hard = send_journal::prepare_hard_secs();
    Ok(ttl.max(now.saturating_add(hard)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn send_intent_fingerprint_survives_account_reopen()
    -> Result<(), Box<dyn std::error::Error>> {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let root = tempfile::tempdir()?;
            let make = || {
                crate::bus::runtime_tests::account(
                    root.path(),
                    "sender",
                    None,
                    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                )
            };
            let account = make()?;
            let body = json!({"conversation_id":"thread","text":"exact"});
            reserve_intent(&account.client, "operation", &body)?;
            drop(account);
            let account = make()?;
            reserve_intent(&account.client, "operation", &body)?;
            // The retry fence is account-owned metadata, independent of private message copies.
            let error = reserve_intent(
                &account.client,
                "operation",
                &json!({"conversation_id":"other","text":"changed"}),
            )
            .expect_err("test: durable retry fence");
            assert_eq!(
                crate::bindings::AdapterError::from_sdk(&error).code,
                crate::bindings::GeneratedErrorCode::InvalidArgument as i32,
                "reopened account must refuse changed intent"
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await?
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    #[test]
    fn send_fingerprint_ttl_and_capacity_are_bounded() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let account = crate::bus::runtime_tests::account(
            root.path(),
            "retention",
            None,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )?;
        let db = account.client.account_db()?;
        let now = now_unix_timestamp();
        db.persist_actor_state(
            "conversation-send/expired",
            &send_journal::SendRecord {
                fingerprint: "retired".into(),
                expires_at: now - 1,
                completed: false,
                completed_at: None,
                phase: send_journal::SendPhase::default(),
                client_message_id: send_reconcile::client_message_id(
                    &db.local_account_id,
                    "expired",
                )?,
                conversation_id: "retention-conversation".into(),
                ..send_journal::SendRecord::admitted(String::new(), 0)
            },
        )?;
        super::super::conversation_journal::prune(&account.client, now)?;
        assert!(
            !db.actor_state_exists("conversation-send/expired")?,
            "expired fingerprints must be pruned"
        );
        db.write_transaction(|| {
            for n in 0..super::super::conversation_journal::LIMIT {
                db.persist_actor_state(
                    &format!("conversation-send/{n:04}"),
                    &send_journal::SendRecord {
                        fingerprint: n.to_string(),
                        expires_at: now + 3600,
                        completed: false,
                        completed_at: None,
                        phase: send_journal::SendPhase::default(),
                        client_message_id: send_reconcile::client_message_id(
                            &db.local_account_id,
                            &format!("{n:04}"),
                        )?,
                        conversation_id: "retention-conversation".into(),
                        ..send_journal::SendRecord::admitted(String::new(), 0)
                    },
                )?;
            }
            Ok::<_, SdkError>(())
        })?;
        let body = json!({"conversation_id":"retention-conversation","text":"new"});
        let error = reserve_intent(&account.client, "new-operation", &body)
            .expect_err("test: full live retention window");
        assert_eq!(
            crate::bindings::AdapterError::from_sdk(&error).code,
            crate::bindings::GeneratedErrorCode::RateLimited as i32,
            "capacity cannot evict a live idempotency guarantee"
        );
        assert_eq!(
            db.actor_state_usage("conversation-send/")?.0,
            u64::from(super::super::conversation_journal::LIMIT),
            "the retained namespace is bounded"
        );
        for (key, completed_at) in
            [("conversation-send/0001", now - 2), ("conversation-send/0002", now - 1)]
        {
            db.persist_actor_state(
                key,
                &send_journal::SendRecord {
                    fingerprint: key.into(),
                    expires_at: now + 3600,
                    completed: true,
                    completed_at: Some(completed_at),
                    phase: send_journal::SendPhase::default(),
                    client_message_id: send_reconcile::client_message_id(
                        &db.local_account_id,
                        key,
                    )?,
                    conversation_id: "retention-conversation".into(),
                    ..send_journal::SendRecord::admitted(String::new(), 0)
                },
            )?;
        }
        reserve_intent(&account.client, "new-operation", &body)?;
        assert!(!db.actor_state_exists("conversation-send/0001")?, "oldest terminal evicted first");
        assert!(db.actor_state_exists("conversation-send/0002")?, "newer terminal retained");
        assert!(db.actor_state_exists("conversation-send/0000")?, "pending receipt retained");
        assert_eq!(db.actor_state_usage("conversation-send/")?.0, 1024);
        complete_intent(&account.client, "new-operation")?;
        let receipt = db
            .load_actor_state::<send_journal::SendRecord>(&send_journal::key("new-operation"))?
            .ok_or("test: completed receipt")?;
        assert!(
            receipt.completed && receipt.completed_at.is_some(),
            "successful send is evictable"
        );
        Ok(())
    }
}

#[cfg(test)]
#[path = "conversation_send_native_tests.rs"]
mod native_tests;
