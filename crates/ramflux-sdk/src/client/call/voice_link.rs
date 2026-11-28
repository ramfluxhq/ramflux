// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Signed SDP, trickle ICE and the in-process voice peer connection.
//!
//! The operator-copied `call.transport` offer and answer are not this path.
//! Descriptions and candidates travel as device-signed call controls. The ICE
//! server list has one fill, [`ice_list`]. W-ICE
//! `client::call::ice_servers::ice_servers` owns fetch, cache, and
//! `calls.always_relay`. That function is not on this branch, so [`ice_list`]
//! passes an empty list and does not fetch, cache, or read the setting.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, OnceLock};

use ramflux_mls::CallKeying;
use ramflux_webrtc::{CallMaterial, RelayCredentials, TransportConfig, VoiceTransport};
use zeroize::Zeroizing;

use crate::SdkError;
use crate::client::RamfluxClient;
use crate::client::call::state::LiveCall;
use crate::mls::MlsRuntime;
use crate::mls::order::{ConvStore, Scope};
use crate::prelude::*;
use crate::time::now_unix_timestamp;

const SESSION_CAP: usize = 4;
const INBOX_CAP: usize = 32;
const CANDIDATE_CAP: usize = 32;
const USED_CAP: usize = 4096;
const MERGED_CAP: usize = 8;

#[derive(Clone, Eq, Hash, PartialEq)]
struct SessionKey {
    account: String,
    call_id: String,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct UsedSend {
    call_id: String,
    group_id: Vec<u8>,
    epoch: u64,
    leaf: u32,
    stream: u8,
}

struct Session {
    transport: VoiceTransport,
    group_id: Vec<u8>,
    epoch: u64,
}

struct Tables {
    sessions: HashMap<SessionKey, Session>,
    inbox: HashMap<String, VecDeque<ramflux_protocol::CallAction>>,
    used: BTreeSet<UsedSend>,
    merged: VecDeque<Vec<u8>>,
}

fn tables() -> MutexGuard<'static, Tables> {
    static TABLES: OnceLock<Mutex<Tables>> = OnceLock::new();
    TABLES
        .get_or_init(|| {
            Mutex::new(Tables {
                sessions: HashMap::new(),
                inbox: HashMap::new(),
                used: BTreeSet::new(),
                merged: VecDeque::new(),
            })
        })
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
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

/// Remember a validated media control until the driver applies it.
pub(crate) fn remember(call_id: &str, action: &ramflux_protocol::CallAction) {
    if !matches!(
        action,
        ramflux_protocol::CallAction::Sdp { .. }
            | ramflux_protocol::CallAction::Ice { .. }
            | ramflux_protocol::CallAction::Restart { .. }
    ) {
        return;
    }
    let mut guard = tables();
    let queue = guard.inbox.entry(call_id.to_owned()).or_default();
    if queue.len() >= INBOX_CAP {
        return;
    }
    queue.push_back(action.clone());
}

/// A merged DM group may have a new call exporter. The next driver pass installs it.
pub(crate) fn note_merged(group_id: &[u8]) {
    let mut guard = tables();
    if guard.merged.len() >= MERGED_CAP {
        let _ = guard.merged.pop_front();
    }
    guard.merged.push_back(group_id.to_vec());
}

/// Remove the open transport so the caller can close it.
pub(crate) fn take_transport(account: &str, call_id: &str) -> Result<VoiceTransport, SdkError> {
    let key = SessionKey { account: account.to_owned(), call_id: call_id.to_owned() };
    tables()
        .sessions
        .remove(&key)
        .map(|session| session.transport)
        .ok_or_else(|| invalid("voice transport is not open"))
}

/// The open transport for `(account, call)`, if the driver has negotiated one.
pub(crate) fn transport(account: &str, call_id: &str) -> Result<VoiceTransport, SdkError> {
    let key = SessionKey { account: account.to_owned(), call_id: call_id.to_owned() };
    tables()
        .sessions
        .get(&key)
        .map(|session| session.transport.clone())
        .ok_or_else(|| invalid("voice transport is not open"))
}

/// Work the driver runs outside the account lock.
pub(crate) enum Work {
    /// Create the caller offer.
    Offer(CallMaterial, Vec<u8>),
    /// Accept the offer and build the answer.
    Answer(CallMaterial, Vec<u8>, String),
    /// Apply the remote answer.
    Complete(String),
    /// Apply trickle candidates and a restart.
    Remote(Vec<ramflux_protocol::CallAction>, bool),
    /// Nothing to do this pass.
    Idle,
}

/// What [`run`] produced for [`commit`].
pub(crate) enum Done {
    /// A local description to sign and send.
    Description(ramflux_webrtc::SessionDescription),
    /// Remote controls were applied. A restart may have a fresh offer.
    Restarted(Option<ramflux_webrtc::SessionDescription>),
    /// No description to send.
    Idle,
}

/// Read what the live call needs. Does not await.
///
/// # Errors
/// The exporter refused a new send tuple.
pub(crate) fn prepare(
    account: &LocalBusAccountState,
    id: &str,
) -> Result<Work, SdkError> {
    let Some(call) = account.client.voice_calls.get(id) else { return Ok(Work::Idle) };
    if call.media_held || call.row.state != "active" {
        return Ok(Work::Idle);
    }
    let key = SessionKey {
        account: account.gateway_config.principal_id.clone(),
        call_id: id.to_owned(),
    };
    let open = tables().sessions.contains_key(&key);
    let caller = call.local == call.caller;
    let mut inbox = tables().inbox.remove(id).unwrap_or_default();
    if !open && caller {
        put_inbox(id, inbox);
        return Ok(owned_work(&account.client, call, None)?);
    }
    if !open && !caller {
        if let Some(sdp) = take_sdp(&mut inbox, "offer") {
            put_inbox(id, inbox);
            return match owned_work(&account.client, call, Some(sdp))? {
                Work::Answer(material, group_id, sdp) => Ok(Work::Answer(material, group_id, sdp)),
                other => Ok(other),
            };
        }
        put_inbox(id, inbox);
        return Ok(Work::Idle);
    }
    if open && caller && let Some(sdp) = take_sdp(&mut inbox, "answer") {
        put_inbox(id, inbox);
        return Ok(Work::Complete(sdp));
    }
    let actions = inbox.drain(..).collect::<Vec<_>>();
    if actions.is_empty() { Ok(Work::Idle) } else { Ok(Work::Remote(actions, caller)) }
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

fn put_inbox(id: &str, inbox: VecDeque<ramflux_protocol::CallAction>) {
    if !inbox.is_empty() {
        let _ = tables().inbox.insert(id.to_owned(), inbox);
    }
}

/// Run the peer-connection step outside the account lock.
///
/// # Errors
/// The peer connection rejected the description or a candidate.
pub(crate) async fn run(account: &str, call_id: &str, work: Work) -> Result<Done, SdkError> {
    match work {
        Work::Offer(material, group_id) => {
            let epoch = material.epoch;
            let (transport, description) =
                VoiceTransport::offer(&material, &ice_list()).await.map_err(map_error)?;
            insert(account, call_id, transport, group_id, epoch)?;
            Ok(Done::Description(description))
        }
        Work::Answer(material, group_id, sdp) => {
            let epoch = material.epoch;
            let (transport, description) =
                VoiceTransport::answer(&material, &ice_list(), &sdp).await.map_err(map_error)?;
            insert(account, call_id, transport, group_id, epoch)?;
            Ok(Done::Description(description))
        }
        Work::Complete(sdp) => {
            transport(account, call_id)?.complete(&sdp).await.map_err(map_error)?;
            Ok(Done::Idle)
        }
        Work::Remote(actions, caller) => {
            Ok(Done::Restarted(apply_remote(account, call_id, &actions, caller).await?))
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
    match done {
        Done::Description(description) | Done::Restarted(Some(description)) => {
            queue_description(account, id, &description)?;
        }
        Done::Restarted(None) | Done::Idle => {}
    }
    queue_local_candidates(account, id)?;
    let account_id = account.gateway_config.principal_id.clone();
    refresh_epoch(account, &account_id, id)
}

/// The only ICE-list fill for a voice peer connection.
///
/// W-ICE `client::call::ice_servers::ice_servers` is the one function that
/// fetches, caches, and applies `calls.always_relay`. It is not on this branch.
/// This returns direct candidates and does not fetch, cache, or read that setting.
fn ice_list() -> TransportConfig {
    TransportConfig {
        relay: RelayCredentials::none(),
        relay_only: false,
        ..TransportConfig::default()
    }
}

fn insert(
    account: &str,
    call_id: &str,
    transport: VoiceTransport,
    group_id: Vec<u8>,
    epoch: u64,
) -> Result<(), SdkError> {
    let mut guard = tables();
    let key = SessionKey { account: account.to_owned(), call_id: call_id.to_owned() };
    if guard.sessions.len() >= SESSION_CAP && !guard.sessions.contains_key(&key) {
        return Err(invalid("voice transport session cap"));
    }
    let _ = guard.sessions.insert(key, Session { transport, group_id, epoch });
    Ok(())
}

async fn apply_remote(
    account: &str,
    call_id: &str,
    actions: &[ramflux_protocol::CallAction],
    caller: bool,
) -> Result<Option<ramflux_webrtc::SessionDescription>, SdkError> {
    let transport = transport(account, call_id)?;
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
    let fingerprint = fingerprint_of(&description.sdp)?;
    let Some(call) = account.client.voice_calls.get_mut(id) else {
        return Err(invalid("call not live"));
    };
    let action = ramflux_protocol::CallAction::Sdp {
        generation: call.row.media_generation,
        sdp_type: description.sdp_type.clone(),
        sdp: description.sdp.clone(),
        fingerprint,
    };
    ramflux_protocol::check_media_control(&action).map_err(invalid)?;
    let control = call.control(action, now_unix_timestamp())?;
    call.pending.push(control);
    Ok(())
}

fn queue_local_candidates(
    account: &mut LocalBusAccountState,
    id: &str,
) -> Result<(), SdkError> {
    let account_id = account.gateway_config.principal_id.clone();
    let transport = match transport(&account_id, id) {
        Ok(transport) => transport,
        Err(_) => return Ok(()),
    };
    let mut queued = 0_usize;
    while queued < CANDIDATE_CAP {
        let Some(candidate) = transport.take_local_candidate().map_err(map_error)? else { break };
        let Some(call) = account.client.voice_calls.get_mut(id) else { break };
        let action = ramflux_protocol::CallAction::Ice {
            generation: call.row.media_generation,
            mid: candidate.mid,
            mline_index: candidate.mline_index,
            candidate: candidate.candidate,
        };
        if ramflux_protocol::check_media_control(&action).is_err() {
            continue;
        }
        let control = call.control(action, now_unix_timestamp())?;
        call.pending.push(control);
        queued = queued.saturating_add(1);
    }
    Ok(())
}

fn refresh_epoch(
    account: &LocalBusAccountState,
    account_id: &str,
    id: &str,
) -> Result<(), SdkError> {
    let key = SessionKey { account: account_id.to_owned(), call_id: id.to_owned() };
    let (group_id, epoch, transport) = {
        let guard = tables();
        let Some(session) = guard.sessions.get(&key) else { return Ok(()) };
        (session.group_id.clone(), session.epoch, session.transport.clone())
    };
    let merged = tables().merged.iter().any(|item| item == &group_id);
    if !merged {
        return Ok(());
    }
    let Some(call) = account.client.voice_calls.get(id) else { return Ok(()) };
    let (loaded_group, keying) = load_keying(&account.client, call)?;
    if loaded_group != group_id || keying.epoch == epoch {
        return Ok(());
    }
    consume_send(&call.row.call_id, &loaded_group, &keying)?;
    let material = material_of(&keying);
    transport.install_material(&material).map_err(map_error)?;
    if let Some(session) = tables().sessions.get_mut(&key) {
        session.epoch = material.epoch;
    }
    tables().merged.retain(|item| item != &group_id);
    Ok(())
}

fn owned_work(
    client: &RamfluxClient,
    call: &LiveCall,
    answer_sdp: Option<String>,
) -> Result<Work, SdkError> {
    let (group_id, keying) = load_keying(client, call)?;
    consume_send(&call.row.call_id, &group_id, &keying)?;
    let material = material_of(&keying);
    Ok(match answer_sdp {
        Some(sdp) => Work::Answer(material, group_id, sdp),
        None => Work::Offer(material, group_id),
    })
}

fn load_keying(client: &RamfluxClient, call: &LiveCall) -> Result<(Vec<u8>, CallKeying), SdkError> {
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
    Ok((state.group_id, keying))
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

fn consume_send(call_id: &str, group_id: &[u8], keying: &CallKeying) -> Result<(), SdkError> {
    let tuple = UsedSend {
        call_id: call_id.to_owned(),
        group_id: group_id.to_vec(),
        epoch: keying.epoch,
        leaf: keying.own_leaf,
        stream: 0,
    };
    let mut guard = tables();
    if guard.used.contains(&tuple) {
        return Err(refused("key_used"));
    }
    if guard.used.len() >= USED_CAP {
        return Err(refused("rate_limited"));
    }
    let _ = guard.used.insert(tuple);
    Ok(())
}

fn fingerprint_of(sdp: &str) -> Result<String, SdkError> {
    let mut found = None;
    for line in sdp.lines() {
        let Some(value) = line.trim().strip_prefix("a=fingerprint:") else { continue };
        if found.is_some() {
            return Err(invalid("sdp fingerprint"));
        }
        found = Some(value.trim().to_owned());
    }
    found.filter(|value| !value.is_empty()).ok_or_else(|| invalid("sdp fingerprint"))
}

fn map_error(error: ramflux_webrtc::Error) -> SdkError {
    match error {
        ramflux_webrtc::Error::Rejected(reason) => invalid(reason),
        _ => invalid("voice transport failed"),
    }
}
