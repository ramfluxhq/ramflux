// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded voice startup slots, account-scoped epoch installs and send-tuple ownership.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use ramflux_mls::{CallKeying, Mls};
use ramflux_storage::{MlsKvIdentity, MlsKvStore};
use ramflux_webrtc::{CallMaterial, VoiceTransport};
use zeroize::Zeroize;

use super::{INBOX_CAP, SESSION_CAP, USED_CAP, invalid, material_of, refused};
use crate::SdkError;
use crate::client::call::state::LiveCall;
use crate::mls::epoch_event::{self, EpochListener};
use crate::mls::{SqlMlsKv, process_crypto};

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
}

struct Session {
    state: State,
    database: MlsKvIdentity,
    group_id: Vec<u8>,
    epoch: u64,
    call_id: String,
    ticket: u64,
    bumps: u64,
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
}

/// A send reservation that fails its matching slot if async work is dropped before publication.
pub(crate) struct Startup {
    pub(super) material: CallMaterial,
    hub: Arc<VoiceHub>,
    call_id: String,
    ticket: u64,
    published: bool,
}

impl Startup {
    pub(super) fn erase_setup_key(&mut self) {
        self.material.base_key.zeroize();
    }

    pub(super) fn check(&self, hub: &VoiceHub, call_id: &str) -> Result<(), SdkError> {
        if !std::ptr::eq(self.hub.as_ref(), hub) || self.call_id != call_id {
            return Err(invalid("voice startup owner differs"));
        }
        Ok(())
    }

    pub(super) fn activate(
        &self,
        database: &MlsKvStore,
        group_id: &[u8],
        keying: &CallKeying,
        transport: &VoiceTransport,
    ) -> Result<(), SdkError> {
        let result = self.hub.activate(self, database, group_id, keying, transport);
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
        });
        let listener: Arc<dyn EpochListener> = hub.clone();
        epoch_event::register(&listener);
        hub
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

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
        if queue.len() < INBOX_CAP {
            queue.push_back(action.clone());
        }
    }

    pub(super) fn phase(&self, call_id: &str) -> Phase {
        match self.lock().sessions.get(call_id).map(|session| &session.state) {
            None => Phase::Absent,
            Some(State::Starting { .. }) => Phase::Starting,
            Some(State::Active(_)) => Phase::Active,
            Some(State::Failed(_)) => Phase::Failed,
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
        group_id: &[u8],
        keying: &CallKeying,
    ) -> Result<Box<Startup>, SdkError> {
        let mut guard = self.lock();
        if guard.sessions.contains_key(call_id) || guard.sessions.len() >= SESSION_CAP {
            return Err(invalid("voice startup slot unavailable"));
        }
        let ticket = guard.next_ticket.checked_add(1).ok_or_else(|| refused("rate_limited"))?;
        Self::reserve_send(&mut guard, call_id, group_id, keying)?;
        guard.next_ticket = ticket;
        let _ = guard.sessions.insert(
            call_id.to_owned(),
            Session {
                state: State::Starting { pending: None },
                database: database.identity(),
                group_id: group_id.to_vec(),
                epoch: keying.epoch,
                call_id: call_id.to_owned(),
                ticket,
                bumps: 0,
            },
        );
        Ok(Box::new(Startup {
            material: material_of(keying),
            hub: Arc::clone(self),
            call_id: call_id.to_owned(),
            ticket,
            published: false,
        }))
    }

    fn activate(
        &self,
        startup: &Startup,
        database: &MlsKvStore,
        group_id: &[u8],
        keying: &CallKeying,
        transport: &VoiceTransport,
    ) -> Result<(), SdkError> {
        let mut guard = self.lock();
        let session =
            guard.sessions.get(&startup.call_id).ok_or_else(|| invalid("voice startup retired"))?;
        if session.ticket != startup.ticket
            || !session.database.matches(database)
            || session.group_id.as_slice() != group_id
            || !matches!(&session.state, State::Starting { .. })
        {
            return Err(invalid("voice startup source changed"));
        }
        Self::observe_locked(&mut guard, &startup.call_id, startup.ticket, group_id, keying)?;
        let session = guard
            .sessions
            .get_mut(&startup.call_id)
            .ok_or_else(|| invalid("voice startup retired"))?;
        let State::Starting { pending } = &mut session.state else {
            return Err(invalid("voice startup no longer pending"));
        };
        if let Some(material) = pending.take() {
            transport.install_material(&material).map_err(super::map_error)?;
            session.bumps = session.bumps.saturating_add(1);
        } else if session.epoch != startup.material.epoch {
            return Err(invalid("voice startup epoch material missing"));
        }
        session.state = State::Active(transport.clone());
        Ok(())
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

    fn observe_locked(
        guard: &mut Inner,
        call_id: &str,
        ticket: u64,
        group_id: &[u8],
        keying: &CallKeying,
    ) -> Result<(), SdkError> {
        let session =
            guard.sessions.get(call_id).ok_or_else(|| invalid("voice session retired"))?;
        if session.ticket != ticket
            || session.group_id.as_slice() != group_id
            || matches!(&session.state, State::Failed(_))
        {
            return Err(invalid("voice session source changed"));
        }
        if keying.epoch <= session.epoch {
            return Ok(());
        }
        Self::reserve_send(guard, call_id, group_id, keying)?;
        let session =
            guard.sessions.get_mut(call_id).ok_or_else(|| invalid("voice session retired"))?;
        let material = material_of(keying);
        match &mut session.state {
            State::Starting { pending } => *pending = Some(material),
            State::Active(transport) => {
                transport.install_material(&material).map_err(super::map_error)?;
                session.bumps = session.bumps.saturating_add(1);
            }
            State::Failed(_) => return Err(invalid("voice session failed")),
        }
        session.epoch = keying.epoch;
        Ok(())
    }

    fn fail_session(session: &mut Session) {
        let previous = std::mem::replace(&mut session.state, State::Failed(None));
        let transport = match previous {
            State::Active(transport) => Some(transport),
            State::Failed(transport) => transport,
            State::Starting { .. } => None,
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

    fn calls_on(&self, kv: &SqlMlsKv) -> Vec<(String, Vec<u8>, u64)> {
        self.lock()
            .sessions
            .values()
            .filter(|session| {
                !matches!(&session.state, State::Failed(_)) && kv.is_owned_by(&session.database)
            })
            .map(|session| (session.call_id.clone(), session.group_id.clone(), session.ticket))
            .collect()
    }

    fn observe_calls(&self, mls: &Mls<SqlMlsKv>, calls: Vec<(String, Vec<u8>, u64)>) {
        for (call_id, group_id, ticket) in calls {
            let updated =
                mls.call_keying(&group_id, &call_id).map_err(SdkError::from).and_then(|keying| {
                    Self::observe_locked(&mut self.lock(), &call_id, ticket, &group_id, &keying)
                });
            if updated.is_err() {
                self.fail_key(&call_id, ticket);
            }
        }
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
                for (call_id, _, ticket) in calls {
                    self.fail_key(&call_id, ticket);
                }
            }
        }
    }

    fn on_unavailable(&self, kv: &SqlMlsKv) {
        for (call_id, _, ticket) in self.calls_on(kv) {
            self.fail_key(&call_id, ticket);
        }
    }
}
