// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Fresh transport reservations after an authenticated current-group replacement.
use super::{Inner, KeySource, Session, Startup, State, VoiceHub, invalid, material_of, refused};
use crate::SdkError;
use ramflux_mls::CallKeying;
use std::sync::Arc;

impl VoiceHub {
    pub(crate) fn recovering(&self, call_id: &str) -> bool {
        self.lock().sessions.get(call_id).is_some_and(|session| {
            session.recovering && !matches!(&session.state, State::Failed(_))
        })
    }

    pub(in super::super) fn replacement_round(
        &self,
        call_id: &str,
    ) -> Result<Option<u64>, SdkError> {
        let guard = self.lock();
        let Some(session) = guard.sessions.get(call_id) else { return Ok(None) };
        if !matches!(&session.state, State::Replacement(_)) {
            return Ok(None);
        }
        session
            .round
            .checked_add(1)
            .map(Some)
            .ok_or_else(|| invalid("signaling generation exhausted"))
    }

    pub(in super::super) fn claim_replacement(
        self: &Arc<Self>,
        call_id: &str,
        round: u64,
    ) -> Result<Box<Startup>, SdkError> {
        let mut guard = self.lock();
        let session =
            guard.sessions.get_mut(call_id).ok_or_else(|| invalid("replacement session absent"))?;
        if round <= session.round || !matches!(&session.state, State::Replacement(_)) {
            return Err(invalid("replacement signaling round differs"));
        }
        let previous = std::mem::replace(&mut session.state, State::Starting { pending: None });
        let State::Replacement(material) = previous else {
            Self::fail_session(session);
            return Err(invalid("replacement material missing"));
        };
        session.round = round;
        let startup = Box::new(Startup {
            video: false,
            material,
            hub: Arc::clone(self),
            call_id: call_id.to_owned(),
            ticket: session.ticket,
            published: false,
            round,
            previous_receive: session.previous_receive.take(),
        });
        if let Some(inbox) = guard.inbox.get_mut(call_id) {
            inbox.retain(|action| {
                matches!(action,
                ramflux_protocol::CallAction::Sdp { generation, .. }
                | ramflux_protocol::CallAction::Ice { generation, .. } if *generation == round)
            });
        }
        Ok(startup)
    }

    pub(super) fn await_replacement(
        guard: &mut Inner,
        call_id: &str,
        ticket: u64,
    ) -> Result<(), SdkError> {
        let session =
            guard.sessions.get(call_id).ok_or_else(|| invalid("voice session retired"))?;
        if session.ticket != ticket || matches!(&session.state, State::Failed(_)) {
            return Err(invalid("voice replacement owner changed"));
        }
        if matches!(&session.state, State::AwaitingReplacement) {
            return Ok(());
        }
        let next = guard.next_ticket.checked_add(1).ok_or_else(|| refused("rate_limited"))?;
        guard.next_ticket = next;
        let session =
            guard.sessions.get_mut(call_id).ok_or_else(|| invalid("voice session retired"))?;
        Self::capture_receive(session)?;
        let previous_receive = session.previous_receive.take();
        Self::fail_session(session);
        session.previous_receive = previous_receive;
        session.state = State::AwaitingReplacement;
        session.ticket = next;
        session.recovering = true;
        // Preserve already-admitted controls until the replacement claims its round.
        Ok(())
    }

    pub(super) fn replace_source(
        guard: &mut Inner,
        call_id: &str,
        source: &KeySource,
        keying: &CallKeying,
    ) -> Result<(), SdkError> {
        let next = guard.next_ticket.checked_add(1).ok_or_else(|| refused("rate_limited"))?;
        // Reserve before the hook can hand this material to any asynchronous RTC work.
        Self::reserve_send(guard, call_id, &source.group_id, keying)?;
        guard.next_ticket = next;
        let session =
            guard.sessions.get_mut(call_id).ok_or_else(|| invalid("voice session retired"))?;
        Self::capture_receive(session)?;
        let members = Self::member_ids(keying);
        let mapping: Vec<_> = session
            .members
            .iter()
            .filter_map(|(root, device, old)| {
                members
                    .iter()
                    .find(|(r, d, _)| !r.is_empty() && !d.is_empty() && r == root && d == device)
                    .map(|(_, _, new)| (*old, *new))
            })
            .collect();
        if let Some(previous) = session.previous_receive.as_mut() {
            previous.retain_members(&mapping).map_err(super::super::map_error)?;
        }
        let previous_receive = session.previous_receive.take();
        Self::fail_session(session);
        session.previous_receive = previous_receive;
        session.state = State::Replacement(material_of(keying));
        session.ticket = next;
        session.source = source.clone();
        session.epoch = keying.epoch;
        session.recovering = true;
        session.members = members;
        #[cfg(feature = "itest-mls-debug")]
        {
            session.base_key_b3 = super::key_state::digest(keying);
        }
        // Preserve already-admitted controls until the replacement claims its round.
        Ok(())
    }

    fn capture_receive(session: &mut Session) -> Result<(), SdkError> {
        if let State::Active(transport) = &session.state {
            transport.retire_media();
            session.previous_receive =
                Some(transport.take_receive_grace().map_err(super::super::map_error)?);
        }
        Ok(())
    }

    pub(super) fn member_ids(keying: &CallKeying) -> Vec<(String, String, u32)> {
        keying
            .members
            .iter()
            .map(|member| {
                (
                    member.root_commitment.clone().unwrap_or_default(),
                    member.device_id.clone().unwrap_or_default(),
                    member.leaf,
                )
            })
            .collect()
    }
}
