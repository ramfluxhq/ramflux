// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded ICE restart attempts of one established voice transport.
use std::time::{Duration, Instant};

use ramflux_webrtc::{ICE_DISCONNECT_GRACE, IceHealth, IceLink, VoiceTransport};

use super::{State, VoiceHub, invalid};
use crate::SdkError;

/// Restart rounds this device starts for one outage before the call ends.
const ATTEMPTS: u32 = 3;
/// Wait after the first round before the next one; it doubles per round. Rounds run at t0,
/// t0 + 6 s and t0 + 18 s; the call gives up at t0 + 42 s.
const FIRST_WAIT: Duration = Duration::from_secs(6);

/// Restart rounds of the current outage. Reset when the ICE link is connected again.
#[derive(Clone, Default)]
pub(in super::super) struct Track {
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

    /// Snapshot of a session's restart state before a local restart was admitted, so a failed
    /// durable write can roll the hub back to its prior round and attempt count.
    pub(in super::super) fn note_local_restart(
        &self,
        call_id: &str,
        generation: u64,
    ) -> Result<(u64, Track), SdkError> {
        let mut guard = self.lock();
        let session =
            guard.sessions.get_mut(call_id).ok_or_else(|| invalid("voice session absent"))?;
        if !matches!(&session.state, State::Active(_)) || session.recovering {
            return Err(invalid("voice restart needs an active transport"));
        }
        let previous = (session.round, session.restarts.clone());
        session.round = generation;
        session.restarts.local_round();
        Ok(previous)
    }

    /// Restore a session's restart round and attempt tracker after a failed durable save.
    pub(in super::super) fn rollback_local_restart(
        &self,
        call_id: &str,
        expected_generation: u64,
        previous: (u64, Track),
    ) {
        let mut guard = self.lock();
        if let Some(session) = guard.sessions.get_mut(call_id)
            && session.round == expected_generation
        {
            session.round = previous.0;
            session.restarts = previous.1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn health(link: IceLink, since: Instant) -> IceHealth {
        IceHealth { link, since, connected_once: true }
    }

    fn at(track: &mut Track, link: &IceHealth, now: Instant) -> &'static str {
        match track.decide(link, now) {
            Decision::Hold => "hold",
            Decision::Restart => {
                // The owner records every round it starts, at the time it starts it.
                track.attempts = track.attempts.saturating_add(1);
                track.last = Some(now);
                "restart"
            }
            Decision::GiveUp => "give_up",
        }
    }

    #[test]
    fn rounds_run_at_t0_plus_6_plus_18_and_give_up_at_plus_42() {
        let base = Instant::now();
        let secs = |s: u64| base + Duration::from_secs(s);
        let lost = health(IceLink::Failed, base);
        let mut track = Track::default();
        let observed: Vec<(u64, &str)> = [0, 5, 6, 17, 18, 41, 42]
            .into_iter()
            .map(|s| (s, at(&mut track, &lost, secs(s))))
            .collect();
        assert_eq!(
            observed,
            vec![
                (0, "restart"),
                (5, "hold"),
                (6, "restart"),
                (17, "hold"),
                (18, "restart"),
                (41, "hold"),
                (42, "give_up"),
            ]
        );
    }

    #[test]
    fn a_disconnect_restarts_only_after_the_grace_and_a_reconnect_resets_the_count() {
        let base = Instant::now();
        let down = health(IceLink::Disconnected, base);
        let mut track = Track::default();
        assert_eq!(at(&mut track, &down, base + ICE_DISCONNECT_GRACE / 2), "hold");
        assert_eq!(at(&mut track, &down, base + ICE_DISCONNECT_GRACE), "restart");
        assert_eq!(at(&mut track, &down, base + Duration::from_secs(9)), "restart");
        let up = health(IceLink::Connected, base + Duration::from_secs(10));
        assert_eq!(at(&mut track, &up, base + Duration::from_secs(10)), "hold");
        assert_eq!(track.attempts, 0);
        // The next outage starts a fresh schedule of three rounds.
        let again = health(IceLink::Failed, base + Duration::from_secs(20));
        assert_eq!(at(&mut track, &again, base + Duration::from_secs(20)), "restart");
        assert_eq!(track.attempts, 1);
    }

    #[test]
    fn a_link_that_never_connected_is_not_restarted() {
        let base = Instant::now();
        let never = IceHealth { link: IceLink::Failed, since: base, connected_once: false };
        let mut track = Track::default();
        assert_eq!(at(&mut track, &never, base + Duration::from_secs(60)), "hold");
    }
}
