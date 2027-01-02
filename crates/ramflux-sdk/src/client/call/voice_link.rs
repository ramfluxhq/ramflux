// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Signed SDP, trickle ICE and the account-owned voice peer connection.
//!
//! Descriptions and candidates travel as device-signed call controls. The ICE
//! server list has one fill, [`super::ice::ice_servers`]. [`config_of`] copies
//! that list into the peer connection. Fetch, cache and `calls.always_relay`
//! stay in [`super::ice`].

mod hub;
mod recovery;
mod restart;
pub(crate) use hub::VoiceHub;
#[cfg(feature = "itest-mls-debug")]
pub(crate) use hub::key_state::read as debug_key_state;
use hub::{Established, Phase, Startup};
use std::collections::VecDeque;

use ramflux_mls::CallKeying;
use ramflux_webrtc::{CallMaterial, TransportConfig, VoiceTransport};
use zeroize::Zeroizing;

use crate::SdkError;
use crate::client::RamfluxClient;
use crate::client::call::ice::IceServers;
use crate::client::call::state::LiveCall;
use crate::mls::MlsRuntime;
use crate::mls::order::{ConvStore, Scope};
use crate::prelude::*;
use crate::time::now_unix_timestamp;

const SESSION_CAP: usize = 4;
const INBOX_CAP: usize = 32;
const CANDIDATE_CAP: usize = 32;
const USED_CAP: usize = 4096;

/// The canonical conversation scope and its current group; neither field contains a key.
#[derive(Clone, Eq, PartialEq)]
struct KeySource {
    scope_id: Vec<u8>,
    group_id: Vec<u8>,
    peer: ramflux_crypto::RootQualifiedDeviceRef,
}

/// Work the driver runs outside the account lock.
pub(crate) enum Work {
    /// Create the caller offer.
    Offer(Box<Startup>),
    /// Accept the offer and build the answer.
    Answer(Box<Startup>, String),
    /// Apply the remote answer.
    Complete(Box<Established>, String),
    /// Apply trickle candidates and a restart.
    Remote(Box<Established>, Vec<ramflux_protocol::CallAction>, bool),
    /// Nothing to do this pass.
    Idle,
}

/// What [`run`] produced for [`commit`].
pub(crate) struct Started {
    startup: Box<Startup>,
    transport: VoiceTransport,
    description: ramflux_webrtc::SessionDescription,
}

pub(crate) enum Done {
    /// A local transport and description awaiting account-writer admission.
    Description(Box<Started>),
    /// Established work awaiting its matching transport, source and round.
    Established(Box<Established>, Option<ramflux_webrtc::SessionDescription>),
    /// No description to send.
    Idle,
}

/// Whether [`run`] needs an ICE server list before it creates or restarts a peer connection.
#[must_use]
pub(crate) fn needs_ice(work: &Work) -> bool {
    match work {
        Work::Offer(_) | Work::Answer(_, _) => true,
        Work::Remote(_, actions, _) => actions
            .iter()
            .any(|action| matches!(action, ramflux_protocol::CallAction::Restart { .. })),
        Work::Complete(_, _) | Work::Idle => false,
    }
}

/// Copies the fetched ICE list. An empty list gathers direct candidates.
#[must_use]
pub(crate) fn config_of(list: &IceServers) -> TransportConfig {
    let mut config = TransportConfig::default();
    config.ice_servers.clone_from(&list.servers);
    config.relay_only = list.relay_only;
    config.tls_provider = Some(ramflux_transport::tls_crypto_provider());
    config
}

/// Direct candidates. Used when the relay fetch fails and `calls.always_relay` is off.
#[must_use]
pub(crate) fn direct_config() -> TransportConfig {
    TransportConfig::default()
}

/// Apply epoch generation bumps recorded by the merge hook.
pub(crate) fn apply_bumps(client: &mut RamfluxClient) {
    let database = client.account_db().ok().map(ramflux_storage::AccountDb::mls_kv);
    for (id, bumps) in client.voice.reconcile(&client.voice_calls, database.as_ref()) {
        if let Some(call) = client.voice_calls.get_mut(&id) {
            call.row.media_generation = call.row.media_generation.saturating_add(bumps);
        }
    }
}

/// Read what the live call needs. Does not await.
///
/// # Errors
/// The exporter refused a new send tuple.
pub(crate) fn prepare(account: &mut LocalBusAccountState, id: &str) -> Result<Work, SdkError> {
    let Some(call) = account.client.voice_calls.get(id) else { return Ok(Work::Idle) };
    if call.media_held || call.row.state != "active" {
        return Ok(Work::Idle);
    }
    let hub = &account.client.voice;
    let open = match hub.phase(id) {
        Phase::Starting | Phase::Failed => return Ok(Work::Idle),
        Phase::Replacing => return recovery::prepare(account, id),
        Phase::Active => true,
        Phase::Absent => false,
    };
    let caller = call.local == call.caller;
    let established = if open {
        let current = hub.established(id, call.signaling_generation)?;
        current.validate(&account.client, id)?;
        Some(current)
    } else {
        None
    };
    let mut inbox = hub.take_inbox(id);
    // Admission may have advanced since an earlier control entered this queue.
    inbox.retain(|action| {
        matches!(action,
        ramflux_protocol::CallAction::Sdp { generation, .. }
        | ramflux_protocol::CallAction::Ice { generation, .. }
        | ramflux_protocol::CallAction::Restart { generation }
            if *generation == call.signaling_generation)
    });
    if !open && caller {
        hub.put_inbox(id, inbox);
        return owned_work(&account.client, call, None);
    }
    if !open && !caller {
        if let Some(sdp) = take_sdp(&mut inbox, "offer") {
            hub.put_inbox(id, inbox);
            return owned_work(&account.client, call, Some(sdp));
        }
        hub.put_inbox(id, inbox);
        return Ok(Work::Idle);
    }
    if open
        && caller
        && let Some(sdp) = take_sdp(&mut inbox, "answer")
    {
        hub.put_inbox(id, inbox);
        let current = established.ok_or_else(|| invalid("active voice snapshot missing"))?;
        return Ok(Work::Complete(current, sdp));
    }
    let actions = inbox.drain(..).collect::<Vec<_>>();
    if actions.is_empty() {
        // Nothing from the peer this pass: check whether the local ICE link was lost.
        let Some(current) = established else { return Ok(Work::Idle) };
        return restart::prepare(account, id, &current, caller);
    }
    let current = established.ok_or_else(|| invalid("active voice snapshot missing"))?;
    Ok(Work::Remote(current, actions, caller))
}

/// Validate prepared work before publishing an asynchronous preparation failure.
///
/// # Errors
/// The call, account worker, source or signaling round no longer admits the work.
pub(crate) fn validate_work(client: &RamfluxClient, id: &str, work: &Work) -> Result<(), SdkError> {
    match work {
        Work::Offer(startup) | Work::Answer(startup, _) => startup.validate(client, id),
        Work::Complete(current, _) | Work::Remote(current, _, _) => current.validate(client, id),
        Work::Idle => Err(invalid("voice work has no pending ICE exchange")),
    }
}

/// Run the peer-connection step outside the account lock.
///
/// # Errors
/// The peer connection rejected the description or a candidate.
pub(crate) async fn run(
    hub: &VoiceHub,
    call_id: &str,
    work: Work,
    config: &TransportConfig,
) -> Result<Done, SdkError> {
    match work {
        Work::Offer(startup) => {
            startup.check(hub, call_id)?;
            offer(startup, config).await
        }
        Work::Answer(startup, sdp) => {
            startup.check(hub, call_id)?;
            answer(startup, &sdp, config).await
        }
        Work::Complete(current, sdp) => {
            current.check(hub, call_id)?;
            current.transport().complete(&sdp).await.map_err(map_error)?;
            Ok(Done::Established(current, None))
        }
        Work::Remote(current, actions, caller) => {
            current.check(hub, call_id)?;
            let description = apply_remote(current.transport(), &actions, caller, config).await?;
            Ok(Done::Established(current, description))
        }
        Work::Idle => Ok(Done::Idle),
    }
}

/// Queue the local description and any newly gathered candidates.
///
/// # Errors
/// The description failed the fingerprint check, or the call is no longer live.
pub(crate) fn commit(
    account: &mut LocalBusAccountState,
    id: &str,
    done: Done,
) -> Result<(), SdkError> {
    apply_bumps(&mut account.client);
    let startup = match done {
        Done::Description(started) => Some(activate(account, id, *started)?),
        Done::Established(current, description) => {
            current.validate(&account.client, id)?;
            if let Some(description) = description {
                queue_description(account, id, &description)?;
            }
            None
        }
        Done::Idle => None,
    };
    queue_local_candidates(account, id)?;
    crate::bus::media::attach(account, id);
    if let Some(startup) = startup {
        (*startup).publish();
    }
    Ok(())
}

fn activate(
    account: &mut LocalBusAccountState,
    id: &str,
    started: Started,
) -> Result<Box<Startup>, SdkError> {
    let Started { startup, transport, description } = started;
    startup.check(&account.client.voice, id)?;
    let call = account.client.voice_calls.get(id).ok_or_else(|| invalid("call not live"))?;
    if call.media_held || call.row.state != "active" {
        return Err(invalid("voice startup no longer admitted"));
    }
    let (source, keying) = load_keying(&account.client, call)?;
    let database = account.client.account_db()?.mls_kv();
    startup.activate(&database, &source, &keying, &transport, call.signaling_generation)?;
    apply_bumps(&mut account.client);
    queue_description(account, id, &description)?;
    Ok(startup)
}

async fn offer(mut startup: Box<Startup>, config: &TransportConfig) -> Result<Done, SdkError> {
    let config = startup_config(config, startup.video);
    let (transport, description) =
        VoiceTransport::offer(&startup.material, &config).await.map_err(map_error)?;
    startup.install_previous_receive(&transport)?;
    startup.erase_setup_key();
    Ok(Done::Description(Box::new(Started { startup, transport, description })))
}

async fn answer(
    mut startup: Box<Startup>,
    sdp: &str,
    config: &TransportConfig,
) -> Result<Done, SdkError> {
    let config = startup_config(config, startup.video && sdp_has_video(sdp));
    let (transport, description) =
        VoiceTransport::answer(&startup.material, &config, sdp).await.map_err(map_error)?;
    startup.install_previous_receive(&transport)?;
    startup.erase_setup_key();
    Ok(Done::Description(Box::new(Started { startup, transport, description })))
}

async fn apply_remote(
    transport: &VoiceTransport,
    actions: &[ramflux_protocol::CallAction],
    caller: bool,
    config: &TransportConfig,
) -> Result<Option<ramflux_webrtc::SessionDescription>, SdkError> {
    let mut restarted = None;
    for action in actions {
        match action {
            ramflux_protocol::CallAction::Ice { mid, mline_index, candidate, .. } => {
                transport
                    .add_remote_candidate(mid, *mline_index, candidate)
                    .await
                    .map_err(map_error)?;
            }
            ramflux_protocol::CallAction::Restart { .. } if caller => {
                let _ = config;
                restarted = Some(transport.restart().await.map_err(map_error)?);
            }
            ramflux_protocol::CallAction::Sdp { sdp_type, sdp, .. }
                if !caller && sdp_type == "offer" =>
            {
                restarted = Some(transport.accept_offer(sdp).await.map_err(map_error)?);
            }
            _ => {}
        }
    }
    transport.refresh_meters().await.map_err(map_error)?;
    Ok(restarted)
}

fn queue_description(
    account: &mut LocalBusAccountState,
    id: &str,
    description: &ramflux_webrtc::SessionDescription,
) -> Result<(), SdkError> {
    tracing::info!(target: "rf_diag", kind = "voice_startup", stage = "sdp_queued", session_id = id);
    let fingerprint = fingerprint_of(&description.sdp)?;
    let Some(call) = account.client.voice_calls.get_mut(id) else {
        return Err(invalid("call not live"));
    };
    let action = ramflux_protocol::CallAction::Sdp {
        generation: call.signaling_generation,
        sdp_type: description.sdp_type.clone(),
        sdp: description.sdp.clone(),
        fingerprint,
    };
    ramflux_protocol::check_media_control(&action).map_err(invalid)?;
    let control = call.control(action, now_unix_timestamp())?;
    call.queue_control(control);
    Ok(())
}

fn queue_local_candidates(account: &mut LocalBusAccountState, id: &str) -> Result<(), SdkError> {
    let Some(call) = account.client.voice_calls.get(id) else { return Ok(()) };
    if call.row.state != "active" || call.media_held {
        return Ok(());
    }
    let Ok(current) = account.client.voice.established(id, call.signaling_generation) else {
        return Ok(());
    };
    // Idle passes have no completion snapshot of their own. Validate before
    // draining any candidate or advancing the signed control sequence.
    current.validate(&account.client, id)?;
    let mut pending = call
        .pending
        .iter()
        .filter(|control| matches!(control.body, ramflux_protocol::CallAction::Ice { .. }))
        .count();
    let mut examined = 0_usize;
    while examined < CANDIDATE_CAP && pending < CANDIDATE_CAP {
        let Some(candidate) = current.transport().take_local_candidate().map_err(map_error)? else {
            break;
        };
        // Invalid candidates also consume this actor pass's bounded work.
        examined = examined.saturating_add(1);
        let Some(call) = account.client.voice_calls.get_mut(id) else { break };
        let action = ramflux_protocol::CallAction::Ice {
            generation: call.signaling_generation,
            mid: candidate.mid,
            mline_index: candidate.mline_index,
            candidate: candidate.candidate,
        };
        if ramflux_protocol::check_media_control(&action).is_err() {
            continue;
        }
        let control = call.control(action, now_unix_timestamp())?;
        call.queue_control(control);
        current.transport().note_startup(ramflux_webrtc::StartupStage::CandidateQueued);
        pending = pending.saturating_add(1);
    }
    Ok(())
}

fn owned_work(
    client: &RamfluxClient,
    call: &LiveCall,
    answer_sdp: Option<String>,
) -> Result<Work, SdkError> {
    let (source, keying) = load_keying(client, call)?;
    let database = client.account_db()?.mls_kv();
    let mut startup = client.voice.begin(
        &call.row.call_id,
        &database,
        source,
        &keying,
        call.signaling_generation,
    )?;
    startup.video = call.video.is_capable();
    Ok(match answer_sdp {
        Some(sdp) => Work::Answer(startup, sdp),
        None => Work::Offer(startup),
    })
}

fn load_keying(
    client: &RamfluxClient,
    call: &LiveCall,
) -> Result<(KeySource, CallKeying), SdkError> {
    client.current_call_media_authority(call)?;
    if client.account_db()?.in_transaction()? {
        return Err(SdkError::InboundPending("voice startup awaits durable MLS state".into()));
    }
    let peer = if call.local == call.caller { &call.callee } else { &call.caller };
    let own = client.own_account_anchor()?;
    let peer_anchor = crate::identity_root_public_key_commitment(&peer.root_public_key)?;
    let scope = if own == peer_anchor { Scope::own(&own) } else { Scope::dm(&own, &peer_anchor)? };
    let runtime = MlsRuntime::open_for(client, &[&peer_anchor])?;
    let state = ConvStore::new(runtime.mls().kv())
        .get(&scope.conversation_id)?
        .ok_or_else(|| invalid("conversation has no MLS group"))?;
    if state.removed {
        return Err(invalid("local device was removed from the call group"));
    }
    let keying = runtime.mls().call_keying(&state.group_id, &call.row.call_id)?;
    let peer = client.call_device_identity(peer)?;
    if !has_selected_peer(&keying, &peer) {
        return Err(SdkError::InboundPending("selected call peer awaits MLS membership".into()));
    }
    Ok((KeySource { scope_id: scope.conversation_id, group_id: state.group_id, peer }, keying))
}

fn has_selected_peer(keying: &CallKeying, peer: &ramflux_crypto::RootQualifiedDeviceRef) -> bool {
    keying.members.iter().any(|member| {
        member.root_commitment.as_deref() == Some(peer.root_commitment())
            && member.device_id.as_deref() == Some(peer.device_id())
    })
}

fn material_of(keying: &CallKeying) -> CallMaterial {
    let mut base_key = Zeroizing::new([0_u8; 32]);
    base_key.copy_from_slice(keying.base_key.as_ref());
    CallMaterial {
        epoch: keying.epoch,
        own_leaf: keying.own_leaf,
        base_key,
        member_leaves: keying.members.iter().map(|member| member.leaf).collect(),
    }
}

fn take_sdp(inbox: &mut VecDeque<ramflux_protocol::CallAction>, kind: &str) -> Option<String> {
    let index = inbox.iter().position(|action| {
        matches!(action, ramflux_protocol::CallAction::Sdp { sdp_type, .. } if sdp_type == kind)
    })?;
    let sdp = match inbox.get(index)? {
        ramflux_protocol::CallAction::Sdp { sdp, .. } => sdp.clone(),
        _ => return None,
    };
    let _ = inbox.remove(index);
    Some(sdp)
}

fn fingerprint_of(sdp: &str) -> Result<String, SdkError> {
    let mut found = None;
    for line in sdp.lines() {
        let Some(value) = line.trim().strip_prefix("a=fingerprint:") else { continue };
        if found.as_ref().is_some_and(|previous| previous != value.trim()) {
            return Err(invalid("sdp fingerprint"));
        }
        found = Some(value.trim().to_owned());
    }
    found.filter(|value| !value.is_empty()).ok_or_else(|| invalid("sdp fingerprint"))
}

fn sdp_has_video(sdp: &str) -> bool {
    sdp.lines().any(|line| line.trim().starts_with("m=video "))
}

fn startup_config(config: &TransportConfig, video: bool) -> TransportConfig {
    TransportConfig {
        video,
        ice_servers: config.ice_servers.clone(),
        relay_only: config.relay_only,
        candidate_wake: config.candidate_wake.clone(),
        tls_provider: config.tls_provider.clone(),
        bind: config.bind.clone(),
    }
}

fn invalid(message: &str) -> SdkError {
    SdkError::LocalBus(format!("voice call: {message}"))
}

fn refused(code: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: code.to_owned(),
        message: format!("voice call: {code}"),
        body: Box::new(serde_json::json!({ "reason_code": code, "details": {} })),
    }
}

pub(super) fn map_error(error: ramflux_webrtc::Error) -> SdkError {
    match error {
        ramflux_webrtc::Error::Rejected(reason) => invalid(reason),
        other => {
            let _ = other;
            invalid("voice transport failed")
        }
    }
}
