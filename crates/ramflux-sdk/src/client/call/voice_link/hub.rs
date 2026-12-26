// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded voice startup slots, account-scoped epoch installs and send-tuple ownership.

mod completion;
#[cfg(feature = "itest-mls-debug")]
pub(super) mod key_state;
mod recovery;
mod restart;
pub(crate) use completion::Established;
pub(super) use restart::Decision;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use ramflux_mls::{CallKeying, Mls};
use ramflux_storage::{MlsKvIdentity, MlsKvStore};
use ramflux_webrtc::{CallMaterial, VoiceTransport};
use zeroize::Zeroize;

use super::{INBOX_CAP, KeySource, SESSION_CAP, USED_CAP, invalid, material_of, refused};
use crate::client::call::state::LiveCall;
use crate::mls::epoch_event::{self, EpochListener};
use crate::mls::order::ConvStore;
use crate::mls::{SqlMlsKv, process_crypto};
use crate::{RamfluxClient, SdkError};

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct UsedSend {
    call_id: String,
    group_id: Vec<u8>,
    epoch: u64,
    leaf: u32,
    stream: u8,
}

enum State {
    Starting { pending: Option<CallMaterial> },
    Active(VoiceTransport),
    Failed(Option<VoiceTransport>),
    AwaitingReplacement,
    Replacement(CallMaterial),
}

struct Session {
    state: State,
    database: MlsKvIdentity,
    source: KeySource,
    epoch: u64,
    call_id: String,
    ticket: u64,
    bumps: u64,
    round: u64,
    recovering: bool,
    members: Vec<(String, String, u32)>,
    previous_receive: Option<ramflux_webrtc::ReceiveGrace>,
    restarts: restart::Track,
    #[cfg(feature = "itest-mls-debug")]
    base_key_b3: [u8; 8],
}

struct Observation {
    call_id: String,
    source: KeySource,
    ticket: u64,
}

#[derive(Clone, Copy)]
struct Activation<'a> {
    database: &'a MlsKvStore,
    source: &'a KeySource,
    keying: &'a CallKeying,
    transport: &'a VoiceTransport,
    round: u64,
}

struct Inner {
    sessions: HashMap<String, Session>,
    inbox: HashMap<String, VecDeque<ramflux_protocol::CallAction>>,
    used: BTreeSet<UsedSend>,
    next_ticket: u64,
}

#[derive(Clone, Copy)]
pub(super) enum Phase {
    Absent,
    Starting,
    Active,
    Failed,
    Replacing,
}

/// A send reservation that fails its matching slot if async work is dropped before publication.
pub(crate) struct Startup {
    pub(super) video: bool,
    pub(super) material: CallMaterial,
    hub: Arc<VoiceHub>,
    call_id: String,
    ticket: u64,
    published: bool,
    round: u64,
    previous_receive: Option<ramflux_webrtc::ReceiveGrace>,
}

impl Startup {
    pub(super) fn install_previous_receive(
        &mut self,
        transport: &VoiceTransport,
    ) -> Result<(), SdkError> {
        if let Some(previous) = self.previous_receive.take() {
            transport.install_receive_grace(previous).map_err(super::map_error)?;
        }
        Ok(())
    }
    pub(super) fn erase_setup_key(&mut self) {
        self.material.base_key.zeroize();
    }

    pub(super) fn check(&self, hub: &VoiceHub, call_id: &str) -> Result<(), SdkError> {
        if !std::ptr::eq(self.hub.as_ref(), hub) || self.call_id != call_id {
            return Err(invalid("voice startup owner differs"));
        }
        if !hub.lock().sessions.get(call_id).is_some_and(|session| {
            session.ticket == self.ticket
                && session.round == self.round
                && matches!(&session.state, State::Starting { .. })
        }) {
            return Err(invalid("voice startup reservation retired"));
        }
        Ok(())
    }

    pub(super) fn validate(&self, client: &RamfluxClient, call_id: &str) -> Result<(), SdkError> {
        self.check(&client.voice, call_id)?;
        let call = client.voice_calls.get(call_id).ok_or_else(|| invalid("call not live"))?;
        if call.row.state != "active" || call.media_held || call.signaling_generation != self.round
        {
            return Err(invalid("voice startup call round changed"));
        }
        // Read authority and canonical SQL state before taking the hub mutex.
        let (source, _) = super::load_keying(client, call)?;
        let database = client.account_db()?.mls_kv();
        if !self.hub.lock().sessions.get(call_id).is_some_and(|session| {
            session.ticket == self.ticket
                && session.round == self.round
                && session.source == source
                && session.database.matches(&database)
                && matches!(&session.state, State::Starting { .. })
        }) {
            return Err(invalid("voice startup source or owner changed"));
        }
        Ok(())
    }

    pub(super) fn activate(
        &self,
        database: &MlsKvStore,
        source: &KeySource,
        keying: &CallKeying,
        transport: &VoiceTransport,
        round: u64,
    ) -> Result<(), SdkError> {
        let result =
            self.hub.activate(self, Activation { database, source, keying, transport, round });
        if result.is_err() {
            transport.retire_media();
        }
        result
    }

    pub(super) fn publish(mut self) {
        self.published = true;
    }
}

impl Drop for Startup {
    fn drop(&mut self) {
        if !self.published {
            self.hub.fail_key(&self.call_id, self.ticket);
        }
    }
}

/// Voice transports for one client, with each slot bound to its account database worker.
pub(crate) struct VoiceHub {
    inner: Mutex<Inner>,
    pub(crate) translations: crate::aura_host::CallTranslationRegistry,
}

impl VoiceHub {
    pub(crate) fn new() -> Arc<Self> {
        let hub = Arc::new(Self {
            inner: Mutex::new(Inner {
                sessions: HashMap::new(),
                inbox: HashMap::new(),
                used: BTreeSet::new(),
                next_ticket: 0,
            }),
            translations: crate::aura_host::CallTranslationRegistry::default(),
        });
        let listener: Arc<dyn EpochListener> = hub.clone();
        epoch_event::register(&listener);
        hub
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn remember(
        &self,
        call_id: &str,
        action: &ramflux_protocol::CallAction,
        kv: &SqlMlsKv,
    ) -> Result<(), SdkError> {
        if !matches!(
            action,
            ramflux_protocol::CallAction::Sdp { .. }
                | ramflux_protocol::CallAction::Ice { .. }
                | ramflux_protocol::CallAction::Restart { .. }
        ) {
            return Ok(());
        }
        let scope =
            self.lock().sessions.get(call_id).map(|session| session.source.scope_id.clone());
        let current_group = match scope {
            Some(scope) => ConvStore::new(kv)
                .get(&scope)?
                .filter(|state| !state.removed)
                .map(|state| state.group_id),
            None => None,
        };
        let mut guard = self.lock();
        if let ramflux_protocol::CallAction::Restart { generation } = action
            && let Some(session) = guard.sessions.get_mut(call_id)
            && !session.recovering
            && current_group.as_ref() == Some(&session.source.group_id)
        {
            session.round = *generation;
            // A peer restart is a recovery round too: defer this device's own attempt.
            session.restarts.peer_round();
        }
        let queue = guard.inbox.entry(call_id.to_owned()).or_default();
        if queue.len() < INBOX_CAP {
            queue.push_back(action.clone());
        }
        Ok(())
    }

    pub(super) fn phase(&self, call_id: &str) -> Phase {
        match self.lock().sessions.get(call_id).map(|session| &session.state) {
            None => Phase::Absent,
            Some(State::Starting { .. }) => Phase::Starting,
            Some(State::Active(_)) => Phase::Active,
            Some(State::Failed(_)) => Phase::Failed,
            Some(State::AwaitingReplacement | State::Replacement(_)) => Phase::Replacing,
        }
    }

    pub(crate) fn media_failed(&self, call_id: &str) -> bool {
        matches!(self.phase(call_id), Phase::Failed)
    }

    pub(crate) fn transport(&self, call_id: &str) -> Result<VoiceTransport, SdkError> {
        let guard = self.lock();
        match guard.sessions.get(call_id).map(|session| &session.state) {
            Some(State::Active(transport)) => Ok(transport.clone()),
            Some(State::Failed(_)) => {
                Err(invalid("voice epoch install failed; media requires a fresh call"))
            }
            _ => Err(invalid("voice transport is not open")),
        }
    }

    pub(crate) fn take_transport(&self, call_id: &str) -> Result<VoiceTransport, SdkError> {
        match self.lock().sessions.remove(call_id).map(|session| session.state) {
            Some(State::Active(transport) | State::Failed(Some(transport))) => Ok(transport),
            _ => Err(invalid("voice transport is not open")),
        }
    }

    /// Drop the call's session and close its peer connection, so a retired call keeps no
    /// relay allocation or relay stream. No-op for a call without a session.
    pub(crate) fn release(&self, call_id: &str) {
        let session = {
            let mut guard = self.lock();
            let _ = guard.inbox.remove(call_id);
            guard.sessions.remove(call_id)
        };
        let Some(mut session) = session else { return };
        Self::fail_session(&mut session);
        let State::Failed(Some(transport)) =
            std::mem::replace(&mut session.state, State::Failed(None))
        else {
            return;
        };
        // Without a runtime the last clone's drop closes the peer connection.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            drop(handle.spawn(async move {
                if let Err(error) = transport.close().await {
                    tracing::debug!(%error, "retired voice transport close failed");
                }
            }));
        }
    }

    /// Installs an open transport as the call's active session.
    #[cfg(test)]
    pub(crate) fn install_test_transport(
        &self,
        call_id: &str,
        database: &MlsKvStore,
        peer: ramflux_crypto::RootQualifiedDeviceRef,
        transport: VoiceTransport,
    ) {
        let session = Session {
            state: State::Active(transport),
            database: database.identity(),
            source: KeySource { scope_id: Vec::new(), group_id: Vec::new(), peer },
            epoch: 1,
            call_id: call_id.to_owned(),
            ticket: 0,
            bumps: 0,
            round: 0,
            recovering: false,
            members: Vec::new(),
            previous_receive: None,
            restarts: restart::Track::default(),
            #[cfg(feature = "itest-mls-debug")]
            base_key_b3: [0; 8],
        };
        let _ = self.lock().sessions.insert(call_id.to_owned(), session);
    }

    pub(super) fn take_inbox(&self, call_id: &str) -> VecDeque<ramflux_protocol::CallAction> {
        self.lock().inbox.remove(call_id).unwrap_or_default()
    }

    pub(super) fn put_inbox(&self, call_id: &str, inbox: VecDeque<ramflux_protocol::CallAction>) {
        if !inbox.is_empty() {
            let _ = self.lock().inbox.insert(call_id.to_owned(), inbox);
        }
    }

    pub(super) fn reconcile(
        &self,
        calls: &BTreeMap<String, LiveCall>,
        database: Option<&MlsKvStore>,
    ) -> Vec<(String, u64)> {
        let mut guard = self.lock();
        guard.sessions.retain(|id, session| {
            let keep = calls.get(id).is_some_and(|call| call.row.state != "ended");
            if !keep || database.is_none_or(|store| !session.database.matches(store)) {
                Self::fail_session(session);
            }
            keep
        });
        guard.inbox.retain(|id, _| calls.get(id).is_some_and(|call| call.row.state != "ended"));
        let mut updates = Vec::new();
        for session in guard.sessions.values_mut() {
            let bumps = std::mem::take(&mut session.bumps);
            if bumps != 0 {
                updates.push((session.call_id.clone(), bumps));
            }
        }
        updates
    }

    pub(super) fn begin(
        self: &Arc<Self>,
        call_id: &str,
        database: &MlsKvStore,
        source: KeySource,
        keying: &CallKeying,
        round: u64,
    ) -> Result<Box<Startup>, SdkError> {
        let mut guard = self.lock();
        if guard.sessions.contains_key(call_id) || guard.sessions.len() >= SESSION_CAP {
            return Err(invalid("voice startup slot unavailable"));
        }
        let ticket = guard.next_ticket.checked_add(1).ok_or_else(|| refused("rate_limited"))?;
        Self::reserve_send(&mut guard, call_id, &source.group_id, keying)?;
        guard.next_ticket = ticket;
        let _ = guard.sessions.insert(
            call_id.to_owned(),
            Session {
                state: State::Starting { pending: None },
                database: database.identity(),
                source,
                epoch: keying.epoch,
                call_id: call_id.to_owned(),
                ticket,
                bumps: 0,
                round,
                recovering: false,
                members: Self::member_ids(keying),
                previous_receive: None,
                restarts: restart::Track::default(),
                #[cfg(feature = "itest-mls-debug")]
                base_key_b3: key_state::digest(keying),
            },
        );
        Ok(Box::new(Startup {
            video: false,
            material: material_of(keying),
            hub: Arc::clone(self),
            call_id: call_id.to_owned(),
            ticket,
            published: false,
            round,
            previous_receive: None,
        }))
    }

    fn activate(&self, startup: &Startup, activation: Activation<'_>) -> Result<(), SdkError> {
        let Activation { database, source, keying, transport, round } = activation;
        let mut guard = self.lock();
        let session =
            guard.sessions.get(&startup.call_id).ok_or_else(|| invalid("voice startup retired"))?;
        if session.ticket != startup.ticket
            || session.round != round
            || startup.round != round
            || !session.database.matches(database)
            || session.source != *source
            || !matches!(&session.state, State::Starting { .. })
        {
            return Err(invalid("voice startup source changed"));
        }
        Self::observe_locked(&mut guard, &startup.call_id, startup.ticket, source, keying)?;
        let session = guard
            .sessions
            .get_mut(&startup.call_id)
            .ok_or_else(|| invalid("voice startup retired"))?;
        let State::Starting { pending } = &mut session.state else {
            return Err(invalid("voice startup no longer pending"));
        };
        if let Some(material) = pending.take() {
            // No video track was published with the initial setup material. Do not
            // carry its receive keys into a newer roster that arrived during startup.
            let video = transport.video_foundation();
            if video.retire_leaves(&startup.material.member_leaves).is_err() {
                video.close();
                tracing::warn!("video retirement failed; video keys erased");
            }
            transport.install_material(&material).map_err(super::map_error)?;
            session.bumps = session.bumps.saturating_add(1);
        } else if session.epoch != startup.material.epoch {
            return Err(invalid("voice startup epoch material missing"));
        }
        session.state = State::Active(transport.clone());
        if session.recovering {
            session.bumps = session.bumps.saturating_add(1);
            session.recovering = false;
        }
        Ok(())
    }

    fn reserve_send(
        guard: &mut Inner,
        call_id: &str,
        group_id: &[u8],
        keying: &CallKeying,
    ) -> Result<(), SdkError> {
        // Reserve both move-only senders atomically on the one shared H1 owner.
        let tuples =
            [ramflux_webrtc::Stream::Audio, ramflux_webrtc::Stream::Video].map(|stream| UsedSend {
                call_id: call_id.to_owned(),
                group_id: group_id.to_vec(),
                epoch: keying.epoch,
                leaf: keying.own_leaf,
                stream: stream as u8,
            });
        if tuples.iter().any(|tuple| guard.used.contains(tuple)) {
            return Err(refused("key_used"));
        }
        if guard.used.len().saturating_add(tuples.len()) > USED_CAP {
            return Err(refused("rate_limited"));
        }
        guard.used.extend(tuples);
        Ok(())
    }

    fn observe_locked(
        guard: &mut Inner,
        call_id: &str,
        ticket: u64,
        source: &KeySource,
        keying: &CallKeying,
    ) -> Result<(), SdkError> {
        let session =
            guard.sessions.get(call_id).ok_or_else(|| invalid("voice session retired"))?;
        if session.ticket != ticket
            || session.source.scope_id != source.scope_id
            || session.source.peer != source.peer
            || matches!(&session.state, State::Failed(_))
        {
            return Err(invalid("voice session source changed"));
        }
        if session.source.group_id != source.group_id {
            return Self::replace_source(guard, call_id, source, keying);
        }
        if matches!(&session.state, State::AwaitingReplacement) {
            return Ok(());
        }
        if keying.epoch <= session.epoch {
            return Ok(());
        }
        Self::reserve_send(guard, call_id, &source.group_id, keying)?;
        let session =
            guard.sessions.get_mut(call_id).ok_or_else(|| invalid("voice session retired"))?;
        let material = material_of(keying);
        let next_members = Self::member_ids(keying);
        let retired: Vec<_> = session
            .members
            .iter()
            .filter_map(|(root, device, leaf)| {
                (root.is_empty()
                    || device.is_empty()
                    || !next_members.iter().any(|(next_root, next_device, next_leaf)| {
                        root == next_root && device == next_device && leaf == next_leaf
                    }))
                .then_some(*leaf)
            })
            .collect();
        match &mut session.state {
            State::Starting { pending } => *pending = Some(material),
            State::Active(transport) => {
                let video = transport.video_foundation();
                if video.retire_leaves(&retired).is_err() {
                    video.close();
                    tracing::warn!("video retirement failed; video keys erased");
                }
                transport.install_material(&material).map_err(super::map_error)?;
                session.bumps = session.bumps.saturating_add(1);
            }
            State::Failed(_) => return Err(invalid("voice session failed")),
            State::Replacement(pending) => *pending = material,
            State::AwaitingReplacement => return Err(invalid("voice source is held")),
        }
        #[cfg(feature = "itest-mls-debug")]
        {
            session.base_key_b3 = key_state::digest(keying);
        }
        session.epoch = keying.epoch;
        session.members = next_members;
        Ok(())
    }

    fn fail_session(session: &mut Session) {
        session.previous_receive = None;
        let previous = std::mem::replace(&mut session.state, State::Failed(None));
        let transport = match previous {
            State::Active(transport) => Some(transport),
            State::Failed(transport) => transport,
            State::Starting { .. } | State::AwaitingReplacement | State::Replacement(_) => None,
        };
        if let Some(transport) = &transport {
            transport.retire_media();
        }
        session.state = State::Failed(transport);
    }

    fn fail_key(&self, call_id: &str, ticket: u64) {
        if let Some(session) = self.lock().sessions.get_mut(call_id)
            && session.ticket == ticket
        {
            Self::fail_session(session);
        }
    }

    fn calls_on(&self, kv: &SqlMlsKv) -> Vec<Observation> {
        self.lock()
            .sessions
            .values()
            .filter(|session| {
                !matches!(&session.state, State::Failed(_)) && kv.is_owned_by(&session.database)
            })
            .map(|session| Observation {
                call_id: session.call_id.clone(),
                source: session.source.clone(),
                ticket: session.ticket,
            })
            .collect()
    }

    fn observe_calls(&self, mls: &Mls<SqlMlsKv>, calls: Vec<Observation>) {
        for call in calls {
            let updated = Self::current_keying(mls, &call).and_then(|current| {
                let Some((source, keying)) = current else {
                    return Self::await_replacement(&mut self.lock(), &call.call_id, call.ticket);
                };
                Self::observe_locked(&mut self.lock(), &call.call_id, call.ticket, &source, &keying)
            });
            if updated.is_err() {
                self.fail_key(&call.call_id, call.ticket);
            }
        }
    }

    fn current_keying(
        mls: &Mls<SqlMlsKv>,
        call: &Observation,
    ) -> Result<Option<(KeySource, CallKeying)>, SdkError> {
        let Some(state) = ConvStore::new(mls.kv()).get(&call.source.scope_id)? else {
            return Ok(None);
        };
        if state.removed {
            return Ok(None);
        }
        let changed = state.group_id != call.source.group_id;
        let keying = match mls.call_keying(&state.group_id, &call.call_id) {
            Ok(keying) => keying,
            Err(ramflux_mls::MlsError::NotFound(_)) if changed => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !super::has_selected_peer(&keying, &call.source.peer) {
            return if changed {
                Ok(None)
            } else {
                Err(invalid("selected call peer left MLS group"))
            };
        }
        Ok(Some((KeySource { group_id: state.group_id, ..call.source.clone() }, keying)))
    }
}

impl EpochListener for VoiceHub {
    fn on_commit(&self, kv: &SqlMlsKv) {
        let calls = self.calls_on(kv);
        if calls.is_empty() {
            return;
        }
        match process_crypto() {
            Ok(crypto) => self.observe_calls(&Mls::new(kv.clone(), crypto), calls),
            Err(_) => {
                for call in calls {
                    self.fail_key(&call.call_id, call.ticket);
                }
            }
        }
    }

    fn on_unavailable(&self, kv: &SqlMlsKv) {
        for call in self.calls_on(kv) {
            self.fail_key(&call.call_id, call.ticket);
        }
    }
}
