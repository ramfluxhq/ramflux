// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded ICE restart attempts of one established voice transport.
use std::time::{Duration, Instant};

use ramflux_webrtc::{ICE_DISCONNECT_GRACE, IceHealth, IceLink, VoiceTransport};

use super::{State, VoiceHub, invalid};
use crate::SdkError;

/// Restart rounds this device starts for one outage before the call ends.
const ATTEMPTS: u32 = 3;
/// Wait after the first round before the next one; it doubles per round (6 s, 12 s, 24 s).
const FIRST_WAIT: Duration = Duration::from_secs(6);

/// Restart rounds of the current outage. Reset when the ICE link is connected again.
#[derive(Default)]
pub(super) struct Track {
    attempts: u32,
    last: Option<Instant>,
}

/// What the owner does with an established transport on this pass.
pub(in super::super) enum Decision {
    /// The link is up, never came up, or a round is still within its wait.
    Hold,
    /// Start a signed restart round.
    Restart,
    /// Every round failed: end the call.
    GiveUp,
}

impl Track {
    /// A restart round the peer started; this device waits before starting its own.
    pub(super) fn peer_round(&mut self) {
        self.last = Some(Instant::now());
    }

    fn local_round(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
        self.last = Some(Instant::now());
    }

    fn decide(&mut self, health: &IceHealth, now: Instant) -> Decision {
        // A link that never connected is a startup failure, not a lost network.
        if !health.connected_once {
            return Decision::Hold;
        }
        if health.link == IceLink::Connected {
            *self = Self::default();
            return Decision::Hold;
        }
        let Some(last) = self.last else {
            let lost = match health.link {
                IceLink::Failed => true,
                IceLink::Disconnected => {
                    now.saturating_duration_since(health.since) >= ICE_DISCONNECT_GRACE
                }
                IceLink::Connected | IceLink::Other => false,
            };
            return if lost { Decision::Restart } else { Decision::Hold };
        };
        if now.saturating_duration_since(last) < wait_after(self.attempts) {
            Decision::Hold
        } else if self.attempts >= ATTEMPTS {
            Decision::GiveUp
        } else {
            Decision::Restart
        }
    }
}

fn wait_after(attempts: u32) -> Duration {
    let doublings = attempts.saturating_sub(1).min(ATTEMPTS);
    FIRST_WAIT.saturating_mul(1_u32 << doublings)
}

impl VoiceHub {
    /// Whether the current transport of `call_id` needs a restart round now.
    ///
    /// # Errors
    /// The transport state lock is poisoned.
    pub(in super::super) fn restart_decision(
        &self,
        call_id: &str,
        transport: &VoiceTransport,
    ) -> Result<Decision, SdkError> {
        let health = transport.ice_health().map_err(super::super::map_error)?;
        let mut guard = self.lock();
        let Some(session) = guard.sessions.get_mut(call_id) else { return Ok(Decision::Hold) };
        let current = match &session.state {
            State::Active(active) => active.same_instance(transport),
            _ => false,
        };
        if !current || session.recovering {
            return Ok(Decision::Hold);
        }
        Ok(session.restarts.decide(&health, Instant::now()))
    }

    /// Record a restart round this device started for `generation`.
    ///
    /// # Errors
    /// The session is absent, not active, or replacing its group.
    pub(in super::super) fn note_local_restart(
        &self,
        call_id: &str,
        generation: u64,
    ) -> Result<(), SdkError> {
        let mut guard = self.lock();
        let session =
            guard.sessions.get_mut(call_id).ok_or_else(|| invalid("voice session absent"))?;
        if !matches!(&session.state, State::Active(_)) || session.recovering {
            return Err(invalid("voice restart needs an active transport"));
        }
        session.round = generation;
        session.restarts.local_round();
        Ok(())
    }
}
