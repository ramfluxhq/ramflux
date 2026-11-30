// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Signed SDP, trickle ICE and the account-owned voice peer connection.
//!
//! Descriptions and candidates travel as device-signed call controls. The ICE
//! server list has one fill, [`super::ice::ice_servers`]. [`config_of`] copies
//! that list into the peer connection. Fetch, cache and `calls.always_relay`
//! stay in [`super::ice`].

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use ramflux_mls::CallKeying;
use ramflux_webrtc::{CallMaterial, TransportConfig, VoiceTransport};
use zeroize::Zeroizing;

use crate::SdkError;
use crate::client::RamfluxClient;
use crate::client::call::ice::IceServers;
use crate::client::call::state::LiveCall;
use crate::mls::epoch_event::{self, EpochListener};
use crate::mls::order::{ConvStore, Scope};
use crate::mls::{MlsRuntime, SqlMlsKv};
use crate::prelude::*;
use crate::time::now_unix_timestamp;
use ramflux_mls::Mls;

const SESSION_CAP: usize = 4;
const INBOX_CAP: usize = 32;
const CANDIDATE_CAP: usize = 32;
const USED_CAP: usize = 4096;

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
    call_id: String,
    bump: bool,
    failed: bool,
}

struct Inner {
    sessions: HashMap<String, Session>,
    inbox: HashMap<String, VecDeque<ramflux_protocol::CallAction>>,
    used: BTreeSet<UsedSend>,
}

/// Voice transports for one account. Not a process-wide table.
pub(crate) struct VoiceHub {
    inner: Mutex<Inner>,
}

impl VoiceHub {
    pub(crate) fn new() -> Arc<Self> {
        let hub = Arc::new(Self {
            inner: Mutex::new(Inner {
                sessions: HashMap::new(),
                inbox: HashMap::new(),
                used: BTreeSet::new(),
            }),
        });
        let listener: Arc<dyn EpochListener> = hub.clone();
        epoch_event::register(&listener);
        hub
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Remember a validated media control until the driver applies it.
    pub(crate) fn remember(&self, call_id: &str, action: &ramflux_protocol::CallAction) {
        if !matches!(
            action,
            ramflux_protocol::CallAction::Sdp { .. }
                | ramflux_protocol::CallAction::Ice { .. }
                | ramflux_protocol::CallAction::Restart { .. }
        ) {
            return;
        }
        let mut guard = self.lock();
        let queue = guard.inbox.entry(call_id.to_owned()).or_default();
        if queue.len() >= INBOX_CAP {
            return;
        }
        queue.push_back(action.clone());
    }

    pub(crate) fn transport(&self, call_id: &str) -> Result<VoiceTransport, SdkError> {
        let guard = self.lock();
        let session =
            guard.sessions.get(call_id).ok_or_else(|| invalid("voice transport is not open"))?;
        if session.failed {
            return Err(invalid("voice epoch install failed; media requires a fresh call"));
        }
        Ok(session.transport.clone())
    }

    pub(crate) fn media_failed(&self, call_id: &str) -> bool {
        self.lock().sessions.get(call_id).is_some_and(|session| session.failed)
    }

    pub(crate) fn take_transport(&self, call_id: &str) -> Result<VoiceTransport, SdkError> {
        self.lock()
            .sessions
            .remove(call_id)
            .map(|session| session.transport)
            .ok_or_else(|| invalid("voice transport is not open"))
    }

    pub(crate) fn take_bumps(&self) -> Vec<String> {
        let mut guard = self.lock();
        let mut ids = Vec::new();
        for session in guard.sessions.values_mut() {
            if session.bump {
                session.bump = false;
                ids.push(session.call_id.clone());
            }
        }
        ids
    }

    fn calls_in(&self, group_id: &[u8]) -> Vec<String> {
        self.lock()
            .sessions
            .values()
            .filter(|session| !session.failed && session.group_id.as_slice() == group_id)
            .map(|session| session.call_id.clone())
            .collect()
    }

    fn insert(
        &self,
        call_id: &str,
        transport: VoiceTransport,
        group_id: Vec<u8>,
        epoch: u64,
    ) -> Result<(), SdkError> {
        let mut guard = self.lock();
        if guard.sessions.len() >= SESSION_CAP && !guard.sessions.contains_key(call_id) {
            return Err(invalid("voice transport session cap"));
        }
        let _ = guard.sessions.insert(
            call_id.to_owned(),
            Session {
                transport,
                group_id,
                epoch,
                call_id: call_id.to_owned(),
                bump: false,
                failed: false,
            },
        );
        Ok(())
    }

    fn install_key(&self, call_id: &str, group_id: &[u8], keying: &CallKeying) {
        let mut guard = self.lock();
        let Some(session) = guard.sessions.get(call_id) else { return };
        if session.failed || keying.epoch <= session.epoch {
            return;
        }
        let installed = Self::reserve_send(&mut guard, call_id, group_id, keying).and_then(|()| {
            let session = guard.sessions.get(call_id).ok_or_else(|| invalid("call not live"))?;
            session.transport.install_material(&material_of(keying)).map_err(map_error)
        });
        let Some(session) = guard.sessions.get_mut(call_id) else { return };
        if installed.is_err() {
            Self::fail_session(session);
            return;
        }
        session.epoch = keying.epoch;
        session.bump = true;
    }

    fn fail_key(&self, call_id: &str) {
        if let Some(session) = self.lock().sessions.get_mut(call_id) {
            Self::fail_session(session);
        }
    }

    fn fail_session(session: &mut Session) {
        session.failed = true;
        session.transport.retire_media();
    }
}

impl EpochListener for VoiceHub {
    fn on_epoch(&self, group_id: &[u8], mls: &Mls<SqlMlsKv>) {
        for call_id in self.calls_in(group_id) {
            match mls.call_keying(group_id, &call_id) {
                Ok(keying) => self.install_key(&call_id, group_id, &keying),
                Err(_) => self.fail_key(&call_id),
            }
        }
    }
}

impl VoiceHub {
    fn consume_send(
        &self,
        call_id: &str,
        group_id: &[u8],
        keying: &CallKeying,
    ) -> Result<(), SdkError> {
        Self::reserve_send(&mut self.lock(), call_id, group_id, keying)
    }

    fn reserve_send(
        guard: &mut Inner,
        call_id: &str,
        group_id: &[u8],
        keying: &CallKeying,
    ) -> Result<(), SdkError> {
        let tuple = UsedSend {
            call_id: call_id.to_owned(),
            group_id: group_id.to_vec(),
            epoch: keying.epoch,
            leaf: keying.own_leaf,
            stream: 0,
        };
        if guard.used.contains(&tuple) {
            return Err(refused("key_used"));
        }
        if guard.used.len() >= USED_CAP {
            return Err(refused("rate_limited"));
        }
        let _ = guard.used.insert(tuple);
        Ok(())
    }
}

/// Work the driver runs outside the account lock.
pub(crate) enum Work {
    /// Create the caller offer.
    Offer(CallMaterial, Vec<u8>),
    /// Accept the offer and build the answer.
    Answer(CallMaterial, Vec<u8>, String),
    /// Apply the remote answer.
    Complete(VoiceTransport, String),
    /// Apply trickle candidates and a restart.
    Remote(VoiceTransport, Vec<ramflux_protocol::CallAction>, bool),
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

/// Whether [`run`] needs an ICE server list before it creates or restarts a peer connection.
#[must_use]
pub(crate) fn needs_ice(work: &Work) -> bool {
    match work {
        Work::Offer(_, _) | Work::Answer(_, _, _) => true,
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
    config
}

/// Direct candidates. Used when the relay fetch fails and `calls.always_relay` is off.
#[must_use]
pub(crate) fn direct_config() -> TransportConfig {
    TransportConfig::default()
}

/// Apply epoch generation bumps recorded by the merge hook.
pub(crate) fn apply_bumps(client: &mut RamfluxClient) {
    for id in client.voice.take_bumps() {
        if let Some(call) = client.voice_calls.get_mut(&id) {
            call.row.media_generation = call.row.media_generation.saturating_add(1);
        }
    }
}

/// Read what the live call needs. Does not await.
///
/// # Errors
/// The exporter refused a new send tuple.
pub(crate) fn prepare(account: &LocalBusAccountState, id: &str) -> Result<Work, SdkError> {
    let Some(call) = account.client.voice_calls.get(id) else { return Ok(Work::Idle) };
    if call.media_held || call.row.state != "active" {
        return Ok(Work::Idle);
    }
    let hub = &account.client.voice;
    if hub.media_failed(id) {
        return Ok(Work::Idle);
    }
    let open = hub.lock().sessions.contains_key(id);
    let caller = call.local == call.caller;
    let mut inbox = hub.lock().inbox.remove(id).unwrap_or_default();
    if !open && caller {
        put_inbox(hub, id, inbox);
        return owned_work(&account.client, call, None);
    }
    if !open && !caller {
        if let Some(sdp) = take_sdp(&mut inbox, "offer") {
            put_inbox(hub, id, inbox);
            return owned_work(&account.client, call, Some(sdp));
        }
        put_inbox(hub, id, inbox);
        return Ok(Work::Idle);
    }
    if open
        && caller
        && let Some(sdp) = take_sdp(&mut inbox, "answer")
    {
        put_inbox(hub, id, inbox);
        let transport = hub.transport(id)?;
        return Ok(Work::Complete(transport, sdp));
    }
    let actions = inbox.drain(..).collect::<Vec<_>>();
    if actions.is_empty() {
        return Ok(Work::Idle);
    }
    Ok(Work::Remote(hub.transport(id)?, actions, caller))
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
        Work::Offer(material, group_id) => offer(hub, call_id, material, group_id, config).await,
        Work::Answer(material, group_id, sdp) => {
            answer(hub, call_id, material, group_id, &sdp, config).await
        }
        Work::Complete(transport, sdp) => {
            transport.complete(&sdp).await.map_err(map_error)?;
            Ok(Done::Idle)
        }
        Work::Remote(transport, actions, caller) => {
            Ok(Done::Restarted(apply_remote(&transport, &actions, caller, config).await?))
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
    match done {
        Done::Description(description) | Done::Restarted(Some(description)) => {
            queue_description(account, id, &description)?;
        }
        Done::Restarted(None) | Done::Idle => {}
    }
    queue_local_candidates(account, id)?;
    account.client.attach_voice_pump(id);
    Ok(())
}

async fn offer(
    hub: &VoiceHub,
    call_id: &str,
    material: CallMaterial,
    group_id: Vec<u8>,
    config: &TransportConfig,
) -> Result<Done, SdkError> {
    let epoch = material.epoch;
    let (transport, description) =
        VoiceTransport::offer(&material, config).await.map_err(map_error)?;
    hub.insert(call_id, transport, group_id, epoch)?;
    Ok(Done::Description(description))
}

async fn answer(
    hub: &VoiceHub,
    call_id: &str,
    material: CallMaterial,
    group_id: Vec<u8>,
    sdp: &str,
    config: &TransportConfig,
) -> Result<Done, SdkError> {
    let epoch = material.epoch;
    let (transport, description) =
        VoiceTransport::answer(&material, config, sdp).await.map_err(map_error)?;
    hub.insert(call_id, transport, group_id, epoch)?;
    Ok(Done::Description(description))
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

fn queue_local_candidates(account: &mut LocalBusAccountState, id: &str) -> Result<(), SdkError> {
    let Ok(transport) = account.client.voice.transport(id) else {
        return Ok(());
    };
    let mut queued = 0_usize;
    while queued < CANDIDATE_CAP {
        let Some(candidate) = transport.take_local_candidate().map_err(map_error)? else {
            break;
        };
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

fn owned_work(
    client: &RamfluxClient,
    call: &LiveCall,
    answer_sdp: Option<String>,
) -> Result<Work, SdkError> {
    let (group_id, keying) = load_keying(client, call)?;
    client.voice.consume_send(&call.row.call_id, &group_id, &keying)?;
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
    Ok((state.group_id.clone(), keying))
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

fn put_inbox(hub: &VoiceHub, id: &str, inbox: VecDeque<ramflux_protocol::CallAction>) {
    if !inbox.is_empty() {
        let _ = hub.lock().inbox.insert(id.to_owned(), inbox);
    }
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

fn map_error(error: ramflux_webrtc::Error) -> SdkError {
    match error {
        ramflux_webrtc::Error::Rejected(reason) => invalid(reason),
        other => {
            let _ = other;
            invalid("voice transport failed")
        }
    }
}
