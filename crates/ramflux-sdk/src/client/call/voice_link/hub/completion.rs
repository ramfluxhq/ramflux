// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Read-only ownership snapshots for established asynchronous RTC work.
use std::sync::Arc;

use ramflux_storage::MlsKvStore;
use ramflux_webrtc::VoiceTransport;

use super::{KeySource, State, VoiceHub, invalid};
use crate::{RamfluxClient, SdkError};

/// An established transport operation cannot publish into a newer call slot or round.
/// Dropping stale work has no retirement side effects on the current owner.
pub(crate) struct Established {
    hub: Arc<VoiceHub>,
    call_id: String,
    ticket: u64,
    source: KeySource,
    round: u64,
    transport: VoiceTransport,
}

impl Established {
    pub(in super::super) fn transport(&self) -> &VoiceTransport {
        &self.transport
    }

    pub(in super::super) fn check(&self, hub: &VoiceHub, call_id: &str) -> Result<(), SdkError> {
        if !std::ptr::eq(self.hub.as_ref(), hub) || self.call_id != call_id {
            return Err(invalid("voice completion owner differs"));
        }
        self.check_session(None)
    }

    pub(in super::super) fn validate(
        &self,
        client: &RamfluxClient,
        call_id: &str,
    ) -> Result<(), SdkError> {
        self.check(&client.voice, call_id)?;
        let call = client.voice_calls.get(call_id).ok_or_else(|| invalid("call not live"))?;
        if call.row.state != "active" || call.media_held || call.signaling_generation != self.round
        {
            return Err(invalid("voice completion call round changed"));
        }
        // Check SQL and endpoint authority without holding the hub lock.
        let (source, _) = super::super::load_keying(client, call)?;
        if source != self.source {
            return Err(invalid("voice completion current source changed"));
        }
        self.check_session(Some(&client.account_db()?.mls_kv()))
    }

    fn check_session(&self, database: Option<&MlsKvStore>) -> Result<(), SdkError> {
        let guard = self.hub.lock();
        let session = guard
            .sessions
            .get(&self.call_id)
            .ok_or_else(|| invalid("voice completion slot retired"))?;
        let current = match &session.state {
            State::Active(transport) => transport.same_instance(&self.transport),
            _ => false,
        };
        if session.ticket != self.ticket
            || session.source != self.source
            || !current
            || session.recovering
            || database.is_some_and(|db| !session.database.matches(db))
        {
            return Err(invalid("voice completion transport changed"));
        }
        Ok(())
    }
}

impl VoiceHub {
    pub(in super::super) fn established(
        self: &Arc<Self>,
        call_id: &str,
        round: u64,
    ) -> Result<Box<Established>, SdkError> {
        let guard = self.lock();
        let session = guard.sessions.get(call_id).ok_or_else(|| invalid("voice session absent"))?;
        let State::Active(transport) = &session.state else {
            return Err(invalid("voice transport is not active"));
        };
        Ok(Box::new(Established {
            hub: Arc::clone(self),
            call_id: call_id.to_owned(),
            ticket: session.ticket,
            source: session.source.clone(),
            round,
            transport: transport.clone(),
        }))
    }
}
