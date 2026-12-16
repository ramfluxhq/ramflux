// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Independent call signaling and lease exchanges with whole-call snapshot fences.

use super::{invalid, recover};
use crate::bus::dispatch::task_transport::{self, DirectTargetInput, Target};
use crate::bus::{
    connection_manager::SessionContext,
    couriers::{federation, writer::Writer},
};
use crate::client::{
    call::{self, state::LiveCall},
    identity_authority::NativeOperation,
    routed::{SendMaterial, SendMaterialRequest},
};
use crate::prelude::*;
use ramflux_protocol::VoiceCallFailureReason;

/// Typed refusal from `GatewaySessionEngine` when the established session carries no call
/// resolution generation (the node has no call authority configured).
const CALL_RESOLUTION_NOT_NEGOTIATED: &str = "call_resolution_not_negotiated";
/// Gateway NACK when the attached call intent does not verify. The envelope was not posted.
const CALL_INTENT_REJECTED: &str = "call intent rejected";

#[derive(Clone)]
struct Plan {
    original: LiveCall,
    thread: serde_json::Value,
    config: crate::SealingConfig,
}
struct Prepared {
    plan: Plan,
    input: Result<DirectTargetInput, SdkError>,
}

struct Control {
    plan: Plan,
    target: Target,
    message: GatewayDirectMessage,
    bytes: zeroize::Zeroizing<Vec<u8>>,
    request: SendMaterialRequest,
    extras: crate::gateway::engine::CallSubmitExtras,
    deadline: tokio::time::Instant,
}
struct SignedControl {
    id: String,
    extras: crate::gateway::engine::CallSubmitExtras,
    bytes: zeroize::Zeroizing<Vec<u8>>,
    intent_created_at: Option<i64>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ControlFailure {
    /// The session's gateway granted no call-resolution generation: no control can be submitted.
    NotNegotiated,
    AlreadyTerminal,
    ResolutionRefused,
    ResolutionTimedOut,
    FreshHeadRequired,
}

struct ControlOutcome {
    success: bool,
    failure: Option<ControlFailure>,
    sent: bool,
    acknowledged: Option<String>,
    resolutions: Vec<crate::gateway::call_resolution::CallSubmitOutcome>,
    #[cfg(feature = "test-support")]
    error: Option<String>,
}

const fn control_defer_tag(error: &SdkError) -> &'static str {
    match error {
        SdkError::FreshHeadRequired { .. } => "fresh_head_required",
        SdkError::SenderManifestRequired { .. } => "sender_manifest_required",
        SdkError::InboundPending(_) => "inbound_pending",
        SdkError::LocalBusRefused { .. } => "local_bus_refused",
        SdkError::GatewaySessionRejected(_) => "gateway_session_rejected",
        SdkError::NetworkingPending | SdkError::NetworkingPendingContext { .. } => {
            "networking_pending"
        }
        SdkError::NodeTimeout { .. } => "node_timeout",
        SdkError::Transport(_) => "transport",
        _ => "other",
    }
}

fn outcome_of_control_send(
    result: &Result<
        (bool, Option<String>, Vec<crate::gateway::call_resolution::CallSubmitOutcome>),
        SdkError,
    >,
) -> ControlOutcome {
    let failure = match result {
        Err(SdkError::GatewaySessionRejected(reason))
            if reason == CALL_RESOLUTION_NOT_NEGOTIATED =>
        {
            Some(ControlFailure::NotNegotiated)
        }
        Err(SdkError::GatewaySessionRejected(reason)) if reason == "call_already_terminal" => {
            Some(ControlFailure::AlreadyTerminal)
        }
        Err(SdkError::GatewaySessionRejected(reason))
            if matches!(
                reason.as_str(),
                "call resolution refused" | "call_resolution_conflict"
            ) =>
        {
            Some(ControlFailure::ResolutionRefused)
        }
        Err(SdkError::GatewaySessionRejected(reason)) if reason == "call_resolution_timeout" => {
            Some(ControlFailure::ResolutionTimedOut)
        }
        Err(SdkError::FreshHeadRequired { .. } | SdkError::SenderManifestRequired { .. }) => {
            Some(ControlFailure::FreshHeadRequired)
        }
        _ => None,
    };
    ControlOutcome {
        #[cfg(feature = "test-support")]
        error: result.as_ref().err().map(ToString::to_string),
        success: result.is_ok(),
        failure,
        sent: result.as_ref().is_ok_and(|(sent, _, _)| *sent),
        acknowledged: result.as_ref().ok().and_then(|(_, call_ref, _)| call_ref.clone()),
        resolutions: result.as_ref().map_or_default(|(_, _, resolutions)| resolutions.clone()),
    }
}

pub(crate) async fn pass(context: SessionContext, writer: Writer) -> Result<bool, SdkError> {
    let writer = writer.traced_call();
    let ids = writer
        .apply(|account| {
            recover(account)?;
            super::expire_due(account)?;
            Ok(account.client.voice_calls.keys().cloned().collect::<Vec<_>>())
        })
        .await?;
    let mut active = false;
    for id in ids {
        let promote_id = id.clone();
        writer.apply(move |account| promote_requested_answer(account, &promote_id)).await?;
        let owned_id = id.clone();
        let prepared = writer.apply(move |account| prepare(account, &owned_id)).await?;
        if prepared.is_none() {
            continue;
        }
        let voice_id = id.clone();
        let work = writer
            .apply(move |account| {
                crate::client::call::voice_link::apply_bumps(&mut account.client);
                crate::client::call::voice_link::prepare(account, &voice_id)
            })
            .await?;
        let config = match ice_config(&context, &writer, &work).await {
            Ok(config) => config,
            Err(error) => {
                tracing::debug!(%error, "voice ice deferred");
                let voice_id = id.clone();
                let _ = writer.apply(move |account| refuse_ice(account, &voice_id, &work)).await;
                continue;
            }
        };
        let hub = writer.apply(|account| Ok(std::sync::Arc::clone(&account.client.voice))).await?;
        match crate::client::call::voice_link::run(&hub, &id, work, &config).await {
            Ok(done) => {
                let voice_id = id.clone();
                let result = writer
                    .apply(move |account| {
                        crate::client::call::voice_link::commit(account, &voice_id, done)
                    })
                    .await;
                if let Err(error) = result {
                    tracing::debug!(call_id = %id, %error, "voice completion deferred");
                }
            }
            Err(error) => {
                tracing::debug!(%error, "voice transport deferred");
            }
        }
        // Completion of the delivery attempt, including failure, always precedes release.
        let sent = Box::pin(send_controls(&context, &writer, &id)).await;
        release(&context, &writer, &id);
        match sent {
            Ok(did_send) => active |= did_send,
            Err(error) => {
                if let SdkError::FreshHeadRequired { ref root }
                | SdkError::SenderManifestRequired { ref root } = error
                {
                    let root = root.clone();
                    let _ = writer
                        .apply(move |account| {
                            account.client.manifest_demand.request(&root);
                            Ok(())
                        })
                        .await;
                }
                tracing::warn!(
                    call_id = %id,
                    reason_tag = control_defer_tag(&error),
                    "call control delivery deferred"
                );
                tracing::debug!(call_id = %id, %error, "call control delivery deferred detail");
            }
        }
    }
    writer
        .apply(|account| {
            account.client.voice_calls.retain(|_, call| {
                call.row.state != "ended"
                    || !call.pending.is_empty()
                    || call.release_until > now_unix_timestamp().unsigned_abs()
            });
            Ok(())
        })
        .await?;
    Ok(active)
}
fn refuse_ice(
    account: &mut LocalBusAccountState,
    id: &str,
    work: &crate::client::call::voice_link::Work,
) -> Result<(), SdkError> {
    if let Err(error) = crate::client::call::voice_link::validate_work(&account.client, id, work) {
        tracing::debug!(%error, "voice ICE failure publication refused");
        return Ok(());
    }
    let Some(call) = account.client.voice_calls.get(id) else { return Ok(()) };
    let mut next = call.clone();
    next.relay_unavailable(VoiceCallFailureReason::RelayUnavailable, now_unix_timestamp())?;
    install(account, next)
}

async fn ice_config(
    context: &SessionContext,
    writer: &Writer,
    work: &crate::client::call::voice_link::Work,
) -> Result<ramflux_webrtc::TransportConfig, SdkError> {
    use crate::client::call::voice_link::{Work, config_of, direct_config, needs_ice};
    if !needs_ice(work) {
        return Ok(direct_config());
    }
    let restart = matches!(work, Work::Remote(_, _, _));
    let facts = writer.apply(|account| crate::client::call::ice::ice_account(account)).await?;
    let handle = writer.apply(|account| Ok(account.connection.clone())).await?;
    tracing::info!(target: "rf_diag", kind = "voice_startup", stage = "ice_config_start");
    let servers = crate::client::call::ice::ice_servers(context, &facts, restart).await;
    tracing::info!(target: "rf_diag", kind = "voice_startup", stage = "ice_config_done", relay_only = servers.as_ref().is_ok_and(|list| list.relay_only), relay_unavailable = servers.is_err());
    match servers {
        Ok(list) => {
            let mut config = config_of(&list);
            config.candidate_wake = handle.map(|handle| {
                std::sync::Arc::new(move || handle.wake_courier("call-signaling"))
                    as std::sync::Arc<dyn Fn() + Send + Sync>
            });
            Ok(config)
        }
        Err(crate::client::call::ice::IceServersError::RelayUnavailable) => {
            Err(SdkError::LocalBus("relay_unavailable".into()))
        }
    }
}

fn prepare(account: &LocalBusAccountState, id: &str) -> Result<Option<Prepared>, SdkError> {
    let Some(call) = account.client.voice_calls.get(id) else { return Ok(None) };
    let thread = account
        .client
        .account_db()?
        .client_record("conversation", &call.row.conversation_id)?
        .ok_or_else(|| invalid("call conversation absent"))?;
    let input = task_transport::direct_target_input(account, &thread);
    Ok(Some(Prepared {
        plan: Plan { original: call.clone(), thread, config: account.sealing_config()? },
        input,
    }))
}
fn current(account: &LocalBusAccountState, plan: &Plan) -> Result<bool, SdkError> {
    Ok(account
        .client
        .voice_calls
        .get(&plan.original.row.call_id)
        .is_some_and(|live| live.same_outbound_signaling(&plan.original))
        && account
            .client
            .account_db()?
            .client_record("conversation", &plan.original.row.conversation_id)?
            .as_ref()
            == Some(&plan.thread))
}
fn promote_requested_answer(account: &mut LocalBusAccountState, id: &str) -> Result<(), SdkError> {
    let Some(call) = account.client.voice_calls.get(id) else { return Ok(()) };
    if call.held_answer != call::state::HeldAnswer::Requested
        || call.media_held
        || call.row.state != "incoming_ringing"
    {
        return Ok(());
    }
    let mut next = call.clone();
    next.queue_requested_answer(now_unix_timestamp())?;
    if next.row.state == "incoming_ringing" {
        return Ok(());
    }
    install(account, next)
}
fn install(account: &mut LocalBusAccountState, mut next: LiveCall) -> Result<(), SdkError> {
    if next.row.state == "incoming_ringing"
        && account
            .client
            .voice_calls
            .get(&next.row.call_id)
            .is_some_and(|old| old.held_answer == call::state::HeldAnswer::Requested)
    {
        next.held_answer = call::state::HeldAnswer::Requested;
    }
    if account.client.voice_calls.get(&next.row.call_id).is_none_or(|old| old.row != next.row) {
        account
            .client
            .account_db()?
            .write_transaction(|| account.client.persist_live_call(&next))?;
    }
    account.client.voice_calls.insert(next.row.call_id.clone(), next);
    crate::bus::media::reconcile(account);
    Ok(())
}
async fn send_controls(
    context: &SessionContext,
    writer: &Writer,
    id: &str,
) -> Result<bool, SdkError> {
    let owned_id = id.to_owned();
    let Some(prepared) = writer.apply(move |account| prepare(account, &owned_id)).await? else {
        return Ok(false);
    };
    let plan = prepared.plan;
    if plan.original.retry_at > now_unix_timestamp() {
        return Ok(false);
    }
    let _timing = call::signal_trace::Wait::new("send_controls");
    let result = Box::pin(async {
        if plan.original.pending.is_empty() {
            return Ok((false, None, Vec::new()));
        }
        let input = prepared.input?;
        let manifest = federation::manifest_for_route(
            context,
            writer,
            &plan.config,
            &input.root,
            input.federation.as_ref(),
        )
        .await?;
        let captured = plan.clone();
        let controls =
            writer.apply(move |account| prepare_controls(account, &captured, manifest)).await?;
        let Some(controls) = controls else { return Ok((false, None, Vec::new())) };
        let mut acknowledged = None;
        let mut resolutions = Vec::new();
        for control in controls {
            let call_ref = control.extras.call_ref.clone();
            let delivered =
                match Box::pin(deliver_control(context, writer, &input.root, control)).await {
                    Ok(delivered) => delivered,
                    Err(error) => {
                        forget_manifest_on_refusal(writer, &input.root, &error).await;
                        return Err(error);
                    }
                };
            let Delivered::Posted(resolved) = delivered else {
                return Ok((false, None, Vec::new()));
            };
            if let Some(resolved) = resolved {
                resolutions.push(*resolved);
            }
            if acknowledged.is_none() {
                acknowledged = call_ref;
            }
        }
        Ok((true, acknowledged, resolutions))
    })
    .await;
    let outcome = outcome_of_control_send(&result);
    let already_terminal = outcome.failure == Some(ControlFailure::AlreadyTerminal);
    writer.apply(move |account| note_control_result(account, &plan, &outcome)).await?;
    if already_terminal {
        return Ok(false);
    }
    result.map(|(sent, _, _)| sent)
}

/// A refusal that names the peer's device drops the peer manifest kept for sends.
async fn forget_manifest_on_refusal(writer: &Writer, root: &str, error: &SdkError) {
    if !crate::client::manifest_reuse::refusal_names_device(error) {
        return;
    }
    let root = root.to_owned();
    let dropped = writer
        .apply(move |account| {
            account.client.forget_device_manifest(&root, "delivery_refused");
            Ok(())
        })
        .await;
    if let Err(error) = dropped {
        tracing::debug!(%error, step = "manifest_reuse", "kept manifest drop deferred");
    }
}

enum Delivered {
    Unsealed,
    Posted(Option<Box<crate::gateway::call_resolution::CallSubmitOutcome>>),
}

async fn deliver_control(
    context: &SessionContext,
    writer: &Writer,
    input_root: &str,
    mut control: Control,
) -> Result<Delivered, SdkError> {
    let _timing = call::signal_trace::Wait::new("deliver_control");
    call::signal_trace::envelope("material_start", &control.message.envelope_id);
    let request = std::mem::replace(
        &mut control.request,
        SendMaterialRequest { root: None, prekey: None, dm: None },
    );
    let material = federation::material_for_route(
        context,
        &control.plan.config,
        request,
        crate::bus::connection_manager::CallClass::Priority,
        federation::HomeLookup {
            writer,
            commitment: input_root,
            route: control.target.federation.as_ref(),
        },
    )
    .await?;
    call::signal_trace::envelope("material_done", &control.message.envelope_id);
    let route = control.target.federation.clone();
    let mut extras = std::mem::replace(
        &mut control.extras,
        crate::gateway::engine::CallSubmitExtras::from_intent(None),
    );
    let deadline = control.deadline;
    let envelope = writer.apply(move |account| seal_control(account, control, material)).await?;
    let Some(envelope) = envelope else {
        return Ok(Delivered::Unsealed);
    };
    tracing::debug!(
        remaining_ms = deadline.saturating_duration_since(tokio::time::Instant::now()).as_millis(),
        "call control prepared for submit"
    );
    if route.is_some() {
        let route = federation::pinned_submit_route(writer, input_root, route).await?;
        extras.target_node =
            route.and_then(|r| (!r.target_node_id.is_empty()).then_some(r.target_node_id));
    }
    submit_home_control(context, envelope, deadline, extras).await
}

/// One home submit. A rejected intent is retried once without it: that NACK is before post.
async fn submit_home_control(
    context: &SessionContext,
    envelope: ramflux_protocol::Envelope,
    deadline: tokio::time::Instant,
    extras: crate::gateway::engine::CallSubmitExtras,
) -> Result<Delivered, SdkError> {
    let bare = extras.call_intent.is_some().then(|| {
        let mut bare = extras.clone();
        bare.call_intent = None;
        bare
    });
    let retry = bare.as_ref().map(|_| envelope.clone());
    let until = context.call_deadline().min(deadline);
    match federation::submit_local_call(context, envelope, until, extras).await {
        Ok(resolved) => Ok(Delivered::Posted(Some(Box::new(resolved)))),
        Err(SdkError::GatewaySessionRejected(reason)) if reason == CALL_INTENT_REJECTED => {
            let (Some(bare), Some(envelope)) = (bare, retry) else {
                return Err(SdkError::GatewaySessionRejected(reason));
            };
            let resolved = federation::submit_local_call(context, envelope, until, bare).await?;
            Ok(Delivered::Posted(Some(Box::new(resolved))))
        }
        Err(error) => Err(error),
    }
}

fn note_control_result(
    account: &mut LocalBusAccountState,
    plan: &Plan,
    outcome: &ControlOutcome,
) -> Result<(), SdkError> {
    if !current_control_result(account, plan, outcome)? {
        return Ok(());
    }
    let now = now_unix_timestamp();
    let expected_actions = plan
        .original
        .pending
        .iter()
        .map(crate::gateway::call_resolution::CallOperationAction::from_control)
        .collect::<std::collections::BTreeSet<_>>();
    let mut next = account
        .client
        .voice_calls
        .get(&plan.original.row.call_id)
        .cloned()
        .ok_or_else(|| invalid("call completion lost its live owner"))?;
    #[cfg(feature = "test-support")]
    {
        next.last_control_error.clone_from(&outcome.error);
    }
    let now_u64 = u64::try_from(now).unwrap_or(0);
    let start_expired = !next.gateway_answered
        && next.call_start.as_ref().is_some_and(|start| start.body.expires_at <= now_u64);
    if outcome.success && outcome.sent {
        note_startup_delivery(account, plan);
        // Receiving Ringing or Answer may advance the caller while this submit
        // completes. Keep that state and any controls queued after this batch.
        next.pending.retain(|control| !plan.original.pending.contains(control));
        next.retry_attempts = 0;
        next.retry_at = 0;
        if outcome.acknowledged.is_some() {
            apply_sent_resolutions(account, &mut next, &expected_actions, outcome, now)?;
        }
    } else if outcome.success {
        // The control was not posted. Keep it pending so a hangup is retried.
    } else if outcome.failure == Some(ControlFailure::AlreadyTerminal) {
        next.pending.retain(|c| {
            !plan.original.pending.contains(c) || call::resolution_terminal(c).is_some()
        });
        if next.row.state != "ended" {
            if next.local == next.caller
                && next.row.answered_at.is_some()
                && !plan.original.pending.is_empty()
                && !plan.original.pending.iter().any(|c| c.callee == next.callee)
            {
                for control in &plan.original.pending {
                    next.hold_media_for(&control.callee);
                }
            } else {
                let reason = if next.row.answered_at.is_some() {
                    "completed"
                } else if next.local == next.caller {
                    "cancelled"
                } else {
                    "missed"
                };
                next.finish(reason, now)?;
            }
        }
    } else if matches!(
        outcome.failure,
        Some(ControlFailure::NotNegotiated | ControlFailure::ResolutionRefused)
    ) || (outcome.failure == Some(ControlFailure::ResolutionTimedOut) && start_expired)
    {
        if next.row.state != "ended" {
            // Retrying cannot help within a ring window; report the real cause, not a timeout.
            tracing::warn!(
                call_id = %next.row.call_id,
                not_negotiated = outcome.failure == Some(ControlFailure::NotNegotiated),
                refused = outcome.failure == Some(ControlFailure::ResolutionRefused),
                expired = start_expired,
                "call failed: terminal call resolution refusal"
            );
            next.fail(VoiceCallFailureReason::SignalingUnavailable, now)?;
        }
    } else if outcome.failure == Some(ControlFailure::FreshHeadRequired) {
        next.retry_at = 0;
        if next.row.state == "ended" && now.saturating_sub(next.row.ended_at.unwrap_or(now)) >= 60 {
            next.pending.clear();
        }
    } else {
        next.retry_attempts = next.retry_attempts.saturating_add(1);
        next.retry_at = now.saturating_add(1_i64 << next.retry_attempts.saturating_sub(1).min(4));
        if next.row.state == "ended" && now.saturating_sub(next.row.ended_at.unwrap_or(now)) >= 60 {
            next.pending.clear();
        }
    }
    next.queue_requested_answer(now)?;
    install(account, next)
}

fn note_startup_delivery(account: &LocalBusAccountState, plan: &Plan) {
    use ramflux_webrtc::StartupStage;
    let id = &plan.original.row.call_id;
    for control in &plan.original.pending {
        let stage = match &control.body {
            ramflux_protocol::CallAction::Ice { .. } => Some(StartupStage::CandidateSent),
            ramflux_protocol::CallAction::Sdp { .. } => Some(StartupStage::DescriptionSent),
            ramflux_protocol::CallAction::Answer { .. } => {
                tracing::info!(target: "rf_diag", kind = "voice_startup", stage = "answer_delivered", session_id = id.as_str());
                None
            }
            _ => None,
        };
        if let Some(stage) = stage
            && let Ok(transport) = account.client.voice.transport(id)
        {
            transport.note_startup(stage);
        }
    }
}

fn current_control_result(
    account: &LocalBusAccountState,
    plan: &Plan,
    outcome: &ControlOutcome,
) -> Result<bool, SdkError> {
    if current(account, plan)? {
        return Ok(true);
    }
    let Some(live) = account.client.voice_calls.get(&plan.original.row.call_id) else {
        return Ok(false);
    };
    // Only a delivered caller batch can merge across received peer controls.
    // A changed authority generation, terminal call, invitation roster, local
    // media loss, conversation or pending batch still invalidates completion.
    let applies = outcome.success
        && outcome.sent
        && plan.original.local == plan.original.caller
        && plan.original.row.state != "ended"
        && live.row.state != "ended"
        && live.local_generation == plan.original.local_generation
        && live.gateway_generation == plan.original.gateway_generation
        && live.invited == plan.original.invited
        && live.media_lost() == plan.original.media_lost()
        && plan.original.pending.iter().all(|control| live.pending.contains(control))
        && account
            .client
            .account_db()?
            .client_record("conversation", &plan.original.row.conversation_id)?
            .as_ref()
            == Some(&plan.thread);
    if applies {
        tracing::debug!("call completion retained received peer controls");
    }
    Ok(applies)
}

struct BoundStart {
    peer: ramflux_protocol::CallEndpoint,
    digest: String,
    start: ramflux_protocol::SignedCallIntentV1,
}

fn apply_sent_resolutions(
    account: &LocalBusAccountState,
    next: &mut LiveCall,
    expected_actions: &std::collections::BTreeSet<
        crate::gateway::call_resolution::CallOperationAction,
    >,
    outcome: &ControlOutcome,
    now: i64,
) -> Result<(), SdkError> {
    let peers =
        if next.local == next.caller { next.invited.clone() } else { vec![next.caller.clone()] };
    let mut bindings = Vec::new();
    for peer in peers {
        let Some(start) = call::intent::start_for_control(account, next, &peer.device_id)? else {
            continue;
        };
        let origin_identity = account.client.call_device_identity(&next.caller)?;
        let destination = if next.local == next.caller { &peer } else { &next.local };
        let target_identity = account.client.call_device_identity(destination)?;
        if start.body.sender_device == origin_identity.storage_key()
            && start.body.target_device == target_identity.storage_key()
        {
            bindings.push(BoundStart {
                peer,
                digest: ramflux_protocol::call_intent_digest(&start)?,
                start,
            });
        }
    }
    for resolved in &outcome.resolutions {
        apply_one_resolution(account, next, expected_actions, resolved, &bindings, now)?;
    }
    Ok(())
}

fn apply_one_resolution(
    account: &LocalBusAccountState,
    next: &mut LiveCall,
    expected_actions: &std::collections::BTreeSet<
        crate::gateway::call_resolution::CallOperationAction,
    >,
    resolved: &crate::gateway::call_resolution::CallSubmitOutcome,
    bindings: &[BoundStart],
    now: i64,
) -> Result<(), SdkError> {
    let Some(bound) = bindings.iter().find(|bound| {
        resolved.context.start_digest == bound.digest
            && resolved.context.call_ref == bound.start.body.call_ref
    }) else {
        return Ok(());
    };
    if !live_resolution(account, resolved)
        || !expected_actions.contains(&resolved.action)
        || next.expired(now)
        || next.row.state == "ended"
    {
        return Ok(());
    }
    if matches!(
        resolved.decision.state,
        ramflux_protocol::CallResolutionState::Ended
            | ramflux_protocol::CallResolutionState::Cancelled
    ) {
        // Each invited device has its own Start. Cancelling a losing sibling
        // after AnsweredElsewhere must not end the selected device's call.
        if next.local == next.caller && next.row.answered_at.is_some() && bound.peer != next.callee
        {
            next.hold_media_for(&bound.peer);
            tracing::debug!(call_id = %next.row.call_id, action = ?resolved.action,
                decision = ?resolved.decision.state,
                "voice terminal resolution retained selected peer");
            return Ok(());
        }
        let reason = if next.row.answered_at.is_some() {
            "completed"
        } else if next.local == next.caller {
            "cancelled"
        } else {
            "missed"
        };
        return next.finish(reason, now);
    }
    // New calls are created after the connection is installed. Bind only the
    // authenticated, current operation's generation before releasing media.
    next.bind_gateway_generation(Some(&resolved.context.session_generation))?;
    let allowed = resolved.permits_media();
    next.apply_media_for(
        bound.peer.clone(),
        &bound.start,
        allowed,
        allowed && resolved.decision.state == ramflux_protocol::CallResolutionState::Answered,
    )
}

fn live_resolution(
    account: &LocalBusAccountState,
    resolved: &crate::gateway::call_resolution::CallSubmitOutcome,
) -> bool {
    account.connection.as_ref().is_some_and(|handle| {
        let snapshot = handle.snapshot();
        handle.metadata().is_some_and(|metadata| {
            snapshot.state == crate::bus::connection_manager::NetworkingState::Live
                && metadata.generation == snapshot.generation
                && metadata.session.session_id == resolved.context.session_id
                && metadata.session.call_session_generation.as_ref()
                    == Some(&resolved.context.session_generation)
        })
    })
}

fn prepare_controls(
    account: &LocalBusAccountState,
    plan: &Plan,
    manifest: crate::SdkDeviceManifestResponse,
) -> Result<Option<Vec<Control>>, SdkError> {
    if !current(account, plan)? {
        return Ok(None);
    }
    account.client.require_native_operation(
        &account.client.owned_device_identity()?,
        NativeOperation::Call,
    )?;
    let device_epochs = manifest
        .devices
        .iter()
        .map(|device| (device.device_id.clone(), device.device_epoch))
        .collect::<Vec<_>>();
    let targets = addressable_targets(account, plan, manifest)?;
    let now = u64::try_from(now_unix_timestamp()).unwrap_or(0);
    let mut controls = Vec::new();
    for control in plan.original.pending.clone() {
        controls.push(bind_pending_control(account, plan, &targets, &device_epochs, control, now)?);
    }
    Ok(Some(controls))
}

fn addressable_targets(
    account: &LocalBusAccountState,
    plan: &Plan,
    manifest: crate::SdkDeviceManifestResponse,
) -> Result<Vec<Target>, SdkError> {
    account.client.persist_fetched_identity_directory(&manifest)?;
    match task_transport::direct_targets_from_manifest(account, &plan.thread, manifest) {
        Ok(targets) => Ok(targets),
        Err(SdkError::TaskRefused { message, .. }) if message == "task peer root changed" => {
            Ok(Vec::new())
        }
        Err(error) => Err(error),
    }
}

fn bind_pending_control(
    account: &LocalBusAccountState,
    plan: &Plan,
    targets: &[Target],
    device_epochs: &[(String, u64)],
    mut control: ramflux_protocol::CallControl,
    now: u64,
) -> Result<Control, SdkError> {
    let (target, pinned_epoch) = recipient_target(account, plan, targets, &control)?;
    let epoch = pinned_epoch.or_else(|| {
        device_epochs.iter().find(|(id, _)| id == &target.device).map(|(_, epoch)| *epoch)
    });
    let prepared = if let Some(epoch) = epoch {
        call::intent::bind_call_intent(
            account,
            &control,
            &call::intent::IntentTarget {
                device_id: target.device.clone(),
                qualified_device: target.identity.storage_key().to_owned(),
                epoch,
                delivery_id: target.delivery.clone(),
            },
            now,
        )?
    } else {
        None
    };
    if let Some(prepared) = prepared.as_ref() {
        control.call_ref = Some(prepared.signed.body.call_ref.clone());
        if matches!(control.body, ramflux_protocol::CallAction::Invite { .. }) {
            control.call_start = Some(prepared.signed.clone());
        }
    }
    let stored_start = call::intent::start_for_control(account, &plan.original, &target.device)?;
    let bound_start = control.call_start.as_ref().or(stored_start.as_ref());
    let start_digest = bound_start.map(ramflux_protocol::call_intent_digest).transpose()?;
    let mut deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    if !plan.original.gateway_answered
        && let Some(start) = bound_start
    {
        deadline = deadline.min(
            tokio::time::Instant::now()
                + std::time::Duration::from_secs(start.body.expires_at.saturating_sub(now)),
        );
    }
    // Fan-out controls bind their actual recipient, including a losing sibling.
    control.call_ref = bound_start.map(|start| start.body.call_ref.clone());
    let signed = sign_control(account, &mut control, prepared, start_digest)?;
    let message = GatewayDirectMessage {
        conversation_id: plan.original.row.conversation_id.clone(),
        message_id: signed.id.clone(),
        envelope_id: signed.id,
        source_principal_id: plan.config.config().principal_id.clone(),
        sender_id: plan.config.config().device_id.clone(),
        recipient_device_id: Some(target.device.clone()),
        recipient_principal_commitment: Some(target.identity.root_commitment().into()),
        target_delivery_id: target.delivery.clone(),
        encrypted_body: Vec::new(),
        created_at: signed.intent_created_at.unwrap_or_else(now_unix_timestamp),
        ttl: crate::offline_retention::CALL_SIGNAL_TTL_SECS,
    };
    call::signal_trace::control("writer_bound", &control, &message.envelope_id);
    let request = account.client.routed_send_material_request(&plan.config, &message)?;
    Ok(Control {
        plan: plan.clone(),
        target,
        message,
        bytes: signed.bytes,
        request,
        extras: signed.extras,
        deadline,
    })
}

fn recipient_target(
    account: &LocalBusAccountState,
    plan: &Plan,
    targets: &[Target],
    control: &ramflux_protocol::CallControl,
) -> Result<(Target, Option<u64>), SdkError> {
    let endpoint = if control.sender == control.caller { &control.callee } else { &control.caller };
    if let Some(target) = targets.iter().find(|target| target.device == endpoint.device_id) {
        return Ok((target.clone(), None));
    }
    let federation = task_transport::direct_target_input(account, &plan.thread)
        .ok()
        .and_then(|input| input.federation);
    pinned_device(account, endpoint, federation)?
        .ok_or_else(|| invalid("call target no longer active"))
}

fn pinned_device(
    account: &LocalBusAccountState,
    endpoint: &ramflux_protocol::CallEndpoint,
    federation: Option<crate::bus::protocol::LocalBusFederationRoute>,
) -> Result<Option<(Target, Option<u64>)>, SdkError> {
    let root = crate::identity_root_public_key_commitment(&endpoint.root_public_key)?;
    let stored =
        account.client.account_db()?.load_actor_state::<crate::SdkDeviceManifestResponse>(
            &format!("identity/manifest-root/{root}"),
        )?;
    let Some(stored) = stored else {
        return Ok(None);
    };
    let Some(device) =
        stored.devices.into_iter().find(|device| device.device_id == endpoint.device_id)
    else {
        return Ok(None);
    };
    let epoch = device.device_epoch;
    let identity =
        account.client.device_identity_for_root(&device.principal_commitment, &device.device_id)?;
    Ok(Some((
        Target {
            device: device.device_id,
            identity,
            delivery: device.target_delivery_id,
            federation,
            own: false,
        },
        Some(epoch),
    )))
}
fn sign_control(
    account: &LocalBusAccountState,
    control: &mut ramflux_protocol::CallControl,
    prepared: Option<call::intent::BoundCallIntent>,
    start_digest: Option<String>,
) -> Result<SignedControl, SdkError> {
    control.signature = ramflux_crypto::sign_canonical_bytes_with_device_branch(
        &call::signing_bytes(control)?,
        account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?,
    );
    let bytes = call::bytes(control)?;
    let intent_created_at =
        prepared.as_ref().and_then(|bound| i64::try_from(bound.signed.body.created_at).ok());
    let (id, call_intent) = match prepared {
        Some(prepared) => (prepared.envelope_id, Some(prepared.signed)),
        None => (crate::new_surface_message_id()?, None),
    };
    let extras = crate::gateway::engine::CallSubmitExtras {
        action: Some(crate::gateway::call_resolution::CallOperationAction::from_control(control)),
        start_digest,
        call_intent,
        wake_id: None,
        call_ref: control.call_ref.clone(),
        call_terminal: call::resolution_terminal(control),
        target_node: None,
        send_cost: None,
    };
    Ok(SignedControl { id, extras, bytes, intent_created_at })
}

fn seal_control(
    account: &LocalBusAccountState,
    mut control: Control,
    material: SendMaterial,
) -> Result<Option<ramflux_protocol::Envelope>, SdkError> {
    use prost::Message as _;
    use ramflux_protocol::message as g;
    if !current(account, &control.plan)? {
        return Ok(None);
    }
    account.client.require_native_operation(
        &account.client.owned_device_identity()?,
        NativeOperation::Call,
    )?;
    task_transport::direct_target_input(account, &control.plan.thread)?;

    let call =
        g::Call::decode(control.bytes.as_slice()).map_err(|_| invalid("invalid typed Call"))?;
    let prepared = account.client.prepare_authored_content(
        &mut control.message,
        &g::Content { value: Some(g::content::Value::Call(call)) },
    )?;
    let sealed = account.client.seal_routed_prepared(
        &control.plan.config,
        &control.message,
        &prepared.wire,
        crate::client::routed::Route::control(),
        material,
    )?;
    let envelope = crate::dm::gateway_generated_envelope_from_sealed(
        &account.client,
        &control.plan.config,
        &mut control.message,
        sealed,
    )?;
    call::signal_trace::envelope("sealed", &envelope.envelope_id);
    Ok(Some(envelope))
}
fn release(_context: &SessionContext, _writer: &Writer, _id: &str) {
    // Node relay allocation is removed in U3. This pass does not hold a lease.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transient_manifest_fetch_preserves_call_lease_and_contact_retry()
    -> Result<(), Box<dyn std::error::Error>> {
        let (root, mut state, id) =
            crate::bus::dispatch::call::tests::fixture("call-directory-retry").await?;
        let account = state.accounts.get_mut("alice").ok_or("account")?;
        account.client.account_db()?.persist_client_record(
            "conversation",
            "thread",
            &serde_json::json!({"id":"thread"}),
        )?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        drop(listener);
        let certified = rcgen::generate_simple_self_signed(vec!["retry.test".into()])?;
        let ca = root.join("retry-ca.pem");
        std::fs::write(&ca, certified.cert.pem())?;
        let mut config = account.sealing_config()?.config().clone();
        config.transport_kind = crate::GatewaySessionTransportKind::TcpTls;
        config.gateway_addr = address;
        config.tcp_gateway_addr = Some(address);
        config.server_name = "retry.test".into();
        config.ca_cert = ca;
        let (handle, _io) = crate::bus::connection_manager::tests::fixture().await?;
        let outcome =
            federation::manifest(&handle.test_context(), &config, "peer-root", None).await;
        let error = outcome.as_ref().err().ok_or("fetch must fail")?;
        assert!(
            crate::error_policy::approval_retryable(error),
            "shared manifest fetch must preserve transient classification: {error:?}"
        );
        let next = account.client.voice_calls.get(&id).ok_or("call")?;
        assert_eq!(next.row.state, "active", "directory outage must not end an active call");
        let contact = crate::client::contact::fetch_verified_device_manifest(&config, "own-root")
            .await
            .err()
            .ok_or("fetch must fail")?;
        assert!(matches!(
            crate::client::contact_resolution::manifest_failure(contact),
            SdkError::ContactUnavailable(_)
        ));
        handle.stop().await;
        drop(state);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    fn expired_start_intent(now: u64) -> ramflux_protocol::SignedCallIntentV1 {
        let body = ramflux_protocol::CallIntentV1 {
            version: 1,
            signing_key_id: ramflux_protocol::encode_base64url([5_u8; 32]),
            signature_alg: ramflux_protocol::WakeSignatureAlg::Ed25519,
            audience: ramflux_protocol::GATEWAY_CALL_INTENT_AUDIENCE.to_owned(),
            sender_device: "root-a:phone".to_owned(),
            sender_epoch: 1,
            target_device: "root-b:handset".to_owned(),
            target_epoch: 1,
            target_delivery_id: "root-b:handset".to_owned(),
            call_ref: ramflux_protocol::encode_base64url([8_u8; 16]),
            source_event_id: "env-1".to_owned(),
            kind: ramflux_protocol::CallIntentKind::OneToOne,
            action: ramflux_protocol::CallIntentAction::Start,
            seq: 0,
            created_at: now.saturating_sub(61),
            issued_at: now.saturating_sub(61),
            expires_at: now.saturating_sub(1),
            start_digest: None,
        };
        ramflux_protocol::SignedCallIntentV1 {
            body,
            signature: ramflux_protocol::encode_base64url([3_u8; 64]),
        }
    }

    #[tokio::test]
    async fn call_resolution_refusal_timeout_and_fresh_head_outcomes()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            control_defer_tag(&SdkError::FreshHeadRequired { root: "secret-root".into() }),
            "fresh_head_required"
        );
        assert_eq!(
            control_defer_tag(&SdkError::SenderManifestRequired { root: "secret-root".into() }),
            "sender_manifest_required"
        );
        assert_eq!(
            control_defer_tag(&SdkError::GatewaySessionRejected("call resolution refused".into())),
            "gateway_session_rejected"
        );
        assert_eq!(control_defer_tag(&SdkError::NetworkingPending), "networking_pending");
        assert_eq!(
            control_defer_tag(&SdkError::NodeTimeout { retry_after_ms: 100 }),
            "node_timeout"
        );

        let (root, mut state, id) =
            crate::bus::dispatch::call::tests::fixture("call-outcome-branches").await?;
        let account = state.accounts.get_mut("alice").ok_or("account")?;
        account.client.account_db()?.persist_client_record(
            "conversation",
            "thread",
            &serde_json::json!({"id":"thread"}),
        )?;
        let base = prepare(account, &id)?.ok_or("prepared")?.plan;

        // FreshHeadRequired keeps retry_at at 0 without inflating retry_attempts.
        let fresh_outcome =
            outcome_of_control_send(&Err(SdkError::FreshHeadRequired { root: "r".into() }));
        assert_eq!(fresh_outcome.failure, Some(ControlFailure::FreshHeadRequired));
        note_control_result(account, &base, &fresh_outcome)?;
        let after_fresh = account.client.voice_calls.get(&id).ok_or("call")?;
        assert_eq!(after_fresh.retry_at, 0);
        assert_eq!(after_fresh.retry_attempts, 0);
        assert_eq!(after_fresh.row.state, "active");

        // Unexpired timeout backs off without terminating the call.
        let timeout_outcome = outcome_of_control_send(&Err(SdkError::GatewaySessionRejected(
            "call_resolution_timeout".into(),
        )));
        assert_eq!(timeout_outcome.failure, Some(ControlFailure::ResolutionTimedOut));
        let plan_unexpired = prepare(account, &id)?.ok_or("prepared")?.plan;
        note_control_result(account, &plan_unexpired, &timeout_outcome)?;
        let after_timeout = account.client.voice_calls.get(&id).ok_or("call")?;
        assert_eq!(after_timeout.row.state, "active");
        assert_eq!(after_timeout.retry_attempts, 1);
        assert!(after_timeout.retry_at > 0);

        // Expired start + call_resolution_timeout before gateway answer fails terminally.
        let now_u64 = u64::try_from(now_unix_timestamp()).unwrap_or(0);
        if let Some(call) = account.client.voice_calls.get_mut(&id) {
            call.gateway_answered = false;
            call.retry_at = 0;
            call.call_start = Some(expired_start_intent(now_u64));
        }
        let plan_expired = prepare(account, &id)?.ok_or("prepared")?.plan;
        note_control_result(account, &plan_expired, &timeout_outcome)?;
        let failed_timeout = account.client.voice_calls.get(&id).ok_or("call")?;
        assert_eq!(failed_timeout.row.state, "ended");
        assert_eq!(failed_timeout.row.end_reason.as_deref(), Some("failed"));
        assert_eq!(
            failed_timeout.row.failure_reason,
            Some(VoiceCallFailureReason::SignalingUnavailable)
        );

        // Refusal ("call resolution refused" / "call_resolution_conflict") fails terminally.
        for reason in ["call resolution refused", "call_resolution_conflict"] {
            let (sub_root, mut sub_state, sub_id) =
                crate::bus::dispatch::call::tests::fixture("call-outcome-refused").await?;
            let sub_account = sub_state.accounts.get_mut("alice").ok_or("account")?;
            sub_account.client.account_db()?.persist_client_record(
                "conversation",
                "thread",
                &serde_json::json!({"id":"thread"}),
            )?;
            let plan = prepare(sub_account, &sub_id)?.ok_or("prepared")?.plan;
            let outcome =
                outcome_of_control_send(&Err(SdkError::GatewaySessionRejected(reason.into())));
            assert_eq!(outcome.failure, Some(ControlFailure::ResolutionRefused));
            note_control_result(sub_account, &plan, &outcome)?;
            let ended = sub_account.client.voice_calls.get(&sub_id).ok_or("call")?;
            assert_eq!(ended.row.state, "ended");
            assert_eq!(ended.row.end_reason.as_deref(), Some("failed"));
            assert_eq!(
                ended.row.failure_reason,
                Some(VoiceCallFailureReason::SignalingUnavailable)
            );
            drop(sub_state);
            std::fs::remove_dir_all(sub_root)?;
        }

        drop(state);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn bind_pending_control_binds_signed_call_intent_for_remote_federation_target()
    -> Result<(), Box<dyn std::error::Error>> {
        let (root, mut state, id) =
            crate::bus::dispatch::call::tests::fixture("call-remote-bind").await?;
        let account = state.accounts.get_mut("alice").ok_or("account")?;
        account.client.account_db()?.persist_client_record(
            "conversation",
            "thread",
            &serde_json::json!({"id": "thread"}),
        )?;

        let peer_endpoint = ramflux_protocol::CallEndpoint {
            principal_id: "bob".into(),
            device_id: "bob-device".into(),
            root_public_key: ramflux_crypto::public_key_base64url_from_seed(&[9; 32]),
        };
        let local = account.client.call_local_endpoint()?;
        let now = now_unix_timestamp();
        let outgoing_id = ramflux_protocol::encode_base64url([19; 16]);
        let outgoing = LiveCall::outgoing(
            outgoing_id.clone(),
            "thread".into(),
            local,
            vec![peer_endpoint.clone()],
            false,
            now,
        )?;
        let invite = outgoing.pending.first().cloned().ok_or("missing outgoing invite")?;
        account.client.voice_calls.insert(outgoing_id.clone(), outgoing);

        let plan = prepare(account, &outgoing_id)?.ok_or("prepared")?.plan;
        let peer_commitment =
            crate::identity_root_public_key_commitment(&peer_endpoint.root_public_key)?;
        let peer_identity =
            account.client.device_identity_for_root(&peer_commitment, &peer_endpoint.device_id)?;
        let remote_target = Target {
            device: peer_endpoint.device_id.clone(),
            identity: peer_identity,
            delivery: "bob-delivery-remote".into(),
            federation: Some(crate::bus::protocol::LocalBusFederationRoute {
                source_node_id: "node-a.example".into(),
                target_node_id: "node-b.example".into(),
                required_capability: "opaque_delivery".into(),
            }),
            own: false,
        };
        let now_u64 = u64::try_from(now).unwrap_or(0);
        let bound = bind_pending_control(
            account,
            &plan,
            &[remote_target],
            &[(peer_endpoint.device_id, 7)],
            invite,
            now_u64,
        )?;

        let intent = bound
            .extras
            .call_intent
            .as_ref()
            .ok_or("remote federation target must still bind SignedCallIntentV1")?;
        assert_eq!(intent.body.action, ramflux_protocol::CallIntentAction::Start);
        assert_eq!(intent.body.target_epoch, 7);
        assert_eq!(bound.extras.call_ref.as_deref(), Some(intent.body.call_ref.as_str()));
        assert!(bound.extras.start_digest.is_some(), "start_digest must be populated");

        let _ = id;
        drop(state);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn call_already_terminal_finishes_cleanly_without_signaling_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        let (root, mut state, id) =
            crate::bus::dispatch::call::tests::fixture("call-already-terminal").await?;
        let account = state.accounts.get_mut("alice").ok_or("account")?;
        account.client.account_db()?.persist_client_record(
            "conversation",
            "thread",
            &serde_json::json!({"id": "thread"}),
        )?;

        // Active call receiving "call_already_terminal" finishes as "completed" (never "failed").
        let plan = prepare(account, &id)?.ok_or("prepared")?.plan;
        let outcome = outcome_of_control_send(&Err(SdkError::GatewaySessionRejected(
            "call_already_terminal".into(),
        )));
        assert_eq!(outcome.failure, Some(ControlFailure::AlreadyTerminal));
        note_control_result(account, &plan, &outcome)?;
        let ended = account.client.voice_calls.get(&id).ok_or("call")?;
        assert_eq!(ended.row.state, "ended");
        assert_eq!(ended.row.end_reason.as_deref(), Some("completed"));
        assert_eq!(ended.row.failure_reason, None);

        // Losing-sibling batch on an answered caller holds sibling media without ending selected call.
        let (sib_root, mut sib_state, _sib_id) =
            crate::bus::dispatch::call::tests::fixture("call-already-terminal-sibling").await?;
        let sib_account = sib_state.accounts.get_mut("alice").ok_or("account")?;
        sib_account.client.account_db()?.persist_client_record(
            "conversation",
            "thread",
            &serde_json::json!({"id": "thread"}),
        )?;
        let local = sib_account.client.call_local_endpoint()?;
        let winner = ramflux_protocol::CallEndpoint {
            principal_id: "bob".into(),
            device_id: "bob-1".into(),
            root_public_key: ramflux_crypto::public_key_base64url_from_seed(&[9; 32]),
        };
        let loser = ramflux_protocol::CallEndpoint {
            principal_id: "bob".into(),
            device_id: "bob-2".into(),
            root_public_key: ramflux_crypto::public_key_base64url_from_seed(&[9; 32]),
        };
        let now = now_unix_timestamp();
        let multi_id = ramflux_protocol::encode_base64url([29; 16]);
        let mut multi = LiveCall::outgoing(
            multi_id.clone(),
            "thread".into(),
            local,
            vec![winner.clone(), loser.clone()],
            false,
            now,
        )?;
        multi.allow_media();
        multi.pending.clear();
        multi.row.state = "active".into();
        multi.row.answered_at = Some(now);
        multi.callee = winner;
        let mut sibling_ctrl =
            multi.control(ramflux_protocol::CallAction::AnsweredElsewhere, now)?;
        sibling_ctrl.callee = loser.clone();
        multi.pending.push(sibling_ctrl);
        sib_account.client.voice_calls.insert(multi_id.clone(), multi);
        let sib_plan = prepare(sib_account, &multi_id)?.ok_or("sib prepared")?.plan;
        note_control_result(sib_account, &sib_plan, &outcome)?;
        let kept = sib_account.client.voice_calls.get(&multi_id).ok_or("multi call")?;
        assert_eq!(
            kept.row.state, "active",
            "losing sibling AlreadyTerminal must not end the selected peer's active call"
        );
        assert!(kept.pending.is_empty(), "non-terminal sibling controls must be cleared");

        drop(sib_state);
        std::fs::remove_dir_all(sib_root)?;
        drop(state);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
