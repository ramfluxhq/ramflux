// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-owned call RPCs and bounded pair-control delivery, without a parallel scheduler.
use crate::client::call::state::LiveCall;
use crate::prelude::*;
use ramflux_protocol::CallEndpoint;
use serde_json::{Value, json};
fn invalid(message: &str) -> SdkError {
    SdkError::LocalBus(format!("voice call: {message}"))
}
fn required<'a>(body: &'a Value, key: &str) -> Result<&'a str, SdkError> {
    body[key]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .ok_or_else(|| invalid("missing call argument"))
}
pub(crate) async fn dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    let account = local_bus_account_mut(state, account_id)?;
    if request.method.starts_with("call.settings.") {
        return call_settings::dispatch(account, request);
    }
    if request.method == "call.invite" {
        let operation = request.operation_id.as_deref().unwrap_or(request.request_id.as_str());
        crate::client::trust_pins::replay_terminal(account.client.account_db()?, operation)?;
    }
    recover(account)?;
    if request.method.starts_with("call.transport.") {
        return call_transport::dispatch(account, request).await;
    }
    if request.method.starts_with("call.media.") {
        return call_media::dispatch(account, request).await;
    }
    let now = now_unix_timestamp();
    if request.method == "call.list" {
        return Ok(local_bus_ok(list(&account.client)?));
    }
    if request.method == "call.invite" {
        return invite(account, request, now).await;
    }
    let id = required(&request.body, "call_id")?;
    let video_accept = if request.method == "call.answer" {
        let answer: LocalBusCallAnswerRequest = serde_json::from_value(request.body.clone())?;
        answer.video
    } else {
        let _: LocalBusCallHangupRequest = serde_json::from_value(request.body.clone())?;
        false
    };
    if request.method == "call.answer" {
        require_call_agent_operable(account).await?;
        let carrier = crate::bus::media::account_carrier(account);
        account.client.reserve_call_audio_with_carrier(id, carrier)?;
    }
    let mut next =
        account.client.voice_calls.get(id).cloned().ok_or_else(|| invalid("call not live"))?;
    match request.method.as_str() {
        "call.answer"
            if next.media_held
                && next.local == next.callee
                && next.row.state == "incoming_ringing"
                && !next.expired(now) =>
        {
            next.video.set_accept(video_accept);
            next.request_answer();
        }
        "call.answer" => {
            tracing::info!(target: "rf_diag", kind = "voice_startup", stage = "answer_requested", session_id = id);
            next.video.set_accept(video_accept);
            next.answer(now)?;
        }
        "call.reject" => next.end(true, now)?,
        "call.hangup" => next.end(false, now)?,
        _ => return Err(invalid("unknown call method")),
    }
    account.client.account_db()?.write_transaction(|| account.client.persist_live_call(&next))?;
    let row = next.row.clone();
    account.client.voice_calls.insert(id.into(), next);
    crate::bus::media::reconcile(account);
    if let Some(handle) = &account.connection {
        handle.wake_couriers();
    }
    #[cfg(test)]
    if drive(account).await.is_err() {
        tracing::warn!("call signaling queued for retry");
    }
    Ok(local_bus_ok(serde_json::to_value(row)?))
}
async fn require_call_agent_operable(account: &LocalBusAccountState) -> Result<(), SdkError> {
    crate::bus::couriers::primary::call_agent_fence(account).await
}

async fn invite(
    account: &mut LocalBusAccountState,
    request: &LocalBusFrame,
    now: i64,
) -> Result<LocalBusDispatchResult, SdkError> {
    require_call_agent_operable(account).await?;
    if account.client.voice_calls.values().any(|c| c.row.state != "ended") {
        return Err(invalid("account busy"));
    }
    let invite_request: LocalBusCallInviteRequest = serde_json::from_value(request.body.clone())?;
    if live_session_lacks_call_resolution(account) {
        return Err(SdkError::CapabilityDenied(
            "voice calls are unavailable: the home node did not negotiate call resolution".into(),
        ));
    }
    let conversation = required(&request.body, "conversation_id")?;
    let thread = account
        .client
        .account_db()?
        .client_record("conversation", conversation)?
        .ok_or_else(|| invalid("conversation missing"))?;
    let config = account.gateway_config.clone();
    let targets = super::task_transport::direct_targets(account, &config, &thread).await?;
    let peer = thread["participants"]
        .as_array()
        .and_then(|p| {
            p.iter().filter_map(Value::as_str).find(|p| *p != account.gateway_config.principal_id)
        })
        .ok_or_else(|| invalid("direct peer missing"))?;
    let target = targets.first().ok_or_else(|| invalid("call target absent"))?;
    let root = target.identity.root_commitment();
    let manifest = account
        .client
        .account_db()?
        .load_actor_state::<crate::prekey::SdkDeviceManifestResponse>(&format!(
            "identity/manifest-root/{root}"
        ))?
        .ok_or_else(|| invalid("peer root missing"))?;
    if targets.iter().any(|target| target.identity.root_commitment() != root)
        || manifest.principal_id != peer
    {
        return Err(invalid("call peer root mismatch"));
    }
    let invited = targets
        .iter()
        .map(|t| CallEndpoint {
            principal_id: peer.into(),
            root_public_key: manifest.root_public_key.clone(),
            device_id: t.device.clone(),
        })
        .collect();
    let id = new_call_id()?;
    let operation = request.operation_id.as_deref().unwrap_or(request.request_id.as_str());
    if crate::client::trust_pins::load_pin(&account.client, root)?
        .is_some_and(|pin| pin.pending_anchor.is_some())
    {
        crate::client::trust_pins::store_terminal(&account.client, operation, root, now)?;
        return Err(crate::client::trust_pins::identity_pending(root));
    }
    let carrier = crate::bus::media::account_carrier(account);
    account.client.reserve_call_audio_with_carrier(&id, carrier)?;
    let mut call = LiveCall::outgoing(
        id.clone(),
        conversation.into(),
        account.client.call_local_endpoint()?,
        invited,
        invite_request.video,
        now,
    )?;
    call.media_held = true;
    for target in call.invited.clone() {
        let key = manifest
            .devices
            .iter()
            .find(|d| d.device_id == target.device_id)
            .ok_or_else(|| invalid("callee device absent"))?
            .branch_public_key
            .clone();
        call.pin_peer(target, key)?;
    }
    account.client.account_db()?.write_transaction(|| account.client.persist_live_call(&call))?;
    let row = call.row.clone();
    account.client.voice_calls.insert(id, call);
    if let Some(handle) = &account.connection {
        handle.wake_couriers();
    }
    #[cfg(test)]
    if drive(account).await.is_err() {
        tracing::warn!("call signaling queued for retry");
    }
    Ok(local_bus_ok(serde_json::to_value(row)?))
}

/// A live session whose gateway granted no call-resolution generation cannot submit any call
/// control. Without a live current session the background signaling pass decides instead.
fn live_session_lacks_call_resolution(account: &LocalBusAccountState) -> bool {
    account.connection.as_ref().is_some_and(|handle| {
        let snapshot = handle.snapshot();
        handle.metadata().is_some_and(|metadata| {
            snapshot.state == crate::bus::connection_manager::NetworkingState::Live
                && metadata.generation == snapshot.generation
                && metadata.session.call_session_generation.is_none()
        })
    })
}

pub(crate) fn recover(account: &mut LocalBusAccountState) -> Result<(), SdkError> {
    // Media keys are never recovered from storage: restarting cannot reset an old key's nonce.
    let db = account.client.account_db()?;
    for row in db.voice_call_rows(true)? {
        if !account.client.voice_calls.contains_key(&row.call_id) {
            account.client.retire_call_without_keys(&row.call_id)?;
        }
    }
    Ok(())
}
#[path = "call_media.rs"]
mod call_media;
#[path = "call_settings.rs"]
mod call_settings;
#[path = "call_transport.rs"]
pub(crate) mod call_transport;
#[path = "call_driver.rs"]
mod driver;
pub(crate) use driver::background::pass as signaling_pass;
#[cfg(test)]
pub(crate) use driver::drive;
pub(crate) use driver::expire_due;

pub(crate) fn list(client: &RamfluxClient) -> Result<Value, SdkError> {
    let live = client.account_db()?.voice_call_rows(true)?;
    let mut calls = crate::client::call::history::listed(client, &live)?;
    calls.sort_by(|left, right| stamp(right).cmp(&stamp(left)));
    Ok(json!({"calls": calls}))
}

fn stamp(row: &Value) -> (i64, &str) {
    (
        row.get("created_at").and_then(Value::as_i64).unwrap_or(0),
        row.get("call_id").and_then(Value::as_str).unwrap_or(""),
    )
}

#[cfg(test)]
#[path = "call_tests.rs"]
pub(super) mod tests;

fn new_call_id() -> Result<String, SdkError> {
    loop {
        let id = ramflux_protocol::encode_base64url(&ramflux_crypto::random_32()?[..16]);
        if !id.starts_with('-') {
            return Ok(id);
        }
    }
}
