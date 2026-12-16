// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Ephemeral joiner QR rendezvous relay slots (`<= 180s`, single-delivery, single-consume).
use super::PairingRelayStore;
use super::limits::{
    PairingRelayError, claim_source_prefixes, constant_time_eq, token_hash, wire,
};
use super::store::{admit, parse_id};
use ramflux_crypto::random_32;
use ramflux_protocol::custody::pairing::PairingWire;
use ramflux_protocol::custody::pairing::relay::{
    RendezvousClose, RendezvousClosed, RendezvousDeliver, RendezvousDelivered, RendezvousOpen,
    RendezvousOpened, RendezvousPoll, RendezvousPolled,
};
use ramflux_protocol::encode_base64url;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use zeroize::Zeroizing;

pub const RENDEZVOUS_LIFETIME_SECS: u64 = 180;
pub const MAX_RENDEZVOUS_SLOTS: usize = 256;
pub const MAX_RENDEZVOUS_PER_PREFIX: usize = 8;
pub const MAX_RENDEZVOUS_POLLS_PER_SEC: usize = 4;

struct RendezvousSlot {
    poll_token_hash: [u8; 32],
    prefixes: Vec<String>,
    expires_at: u64,
    monotonic_deadline: u64,
    poll_times: VecDeque<u64>,
    delivered: Option<(String, Zeroizing<String>)>,
}

#[derive(Default)]
pub(super) struct RendezvousRelay {
    slots: HashMap<[u8; 32], RendezvousSlot>,
}

impl RendezvousRelay {
    fn prune(&mut self, wall: u64, mono: u64) {
        self.slots
            .retain(|_, slot| wall < slot.expires_at && mono < slot.monotonic_deadline);
    }

    fn prune_except(&mut self, wall: u64, mono: u64, keep: &[u8; 32]) {
        self.slots.retain(|id, slot| {
            id == keep || (wall < slot.expires_at && mono < slot.monotonic_deadline)
        });
    }
}

impl PairingRelayStore {
    /// Open an ephemeral joiner rendezvous slot, returning `rendezvous_id`, `poll_token`,
    /// `node_key`, and `expires_at`.
    /// # Errors
    /// Refuses invalid inputs, clock failure, or global/per-prefix slot exhaustion (`Busy`).
    pub fn rendezvous_open(
        &mut self,
        source: IpAddr,
        open: &RendezvousOpen,
    ) -> Result<RendezvousOpened, PairingRelayError> {
        let _guard = admit()?;
        open.validate().map_err(|error| wire(&error))?;
        let now = self.now()?;
        self.rendezvous.prune(now.wall, now.mono);
        if self.rendezvous.slots.len() >= MAX_RENDEZVOUS_SLOTS {
            return Err(PairingRelayError::busy(now.mono));
        }
        let prefixes = claim_source_prefixes(source);
        for prefix in &prefixes {
            let count = self
                .rendezvous
                .slots
                .values()
                .filter(|slot| slot.prefixes.iter().any(|held| held == prefix))
                .count();
            if count >= MAX_RENDEZVOUS_PER_PREFIX {
                return Err(PairingRelayError::busy(now.mono));
            }
        }
        let rid = random_32().map_err(|_| PairingRelayError::invalid("entropy"))?;
        if self.rendezvous.slots.contains_key(&rid) {
            return Err(PairingRelayError::busy(now.mono));
        }
        let poll_token =
            Zeroizing::new(random_32().map_err(|_| PairingRelayError::invalid("entropy"))?);
        let expires_at = now
            .wall
            .checked_add(RENDEZVOUS_LIFETIME_SECS)
            .ok_or(PairingRelayError::invalid("clock"))?;
        let monotonic_deadline = now.mono.saturating_add(RENDEZVOUS_LIFETIME_SECS * 1_000);
        self.rendezvous.slots.insert(
            rid,
            RendezvousSlot {
                poll_token_hash: token_hash(&poll_token),
                prefixes,
                expires_at,
                monotonic_deadline,
                poll_times: VecDeque::with_capacity(MAX_RENDEZVOUS_POLLS_PER_SEC),
                delivered: None,
            },
        );
        Ok(RendezvousOpened {
            schema: "ramflux.pairing.RendezvousOpened.v2".into(),
            version: 2,
            rendezvous_id: encode_base64url(rid),
            poll_token: encode_base64url(*poll_token),
            node_key: self.node_key.clone(),
            expires_at,
        })
    }

    /// Single-delivery CAS of a sealed `InviteToken` into an open rendezvous slot.
    /// # Errors
    /// Refuses unknown (`NotFound`), expired (`Expired`), mismatched expiry (`WrongContext`),
    /// or already-delivered (`Replay`) slots.
    pub fn rendezvous_deliver(
        &mut self,
        deliver: &RendezvousDeliver,
    ) -> Result<RendezvousDelivered, PairingRelayError> {
        let _guard = admit()?;
        deliver.validate().map_err(|error| wire(&error))?;
        let now = self.now()?;
        let rid = parse_id(&deliver.rendezvous_id, "rendezvous_id")?;
        self.rendezvous.prune_except(now.wall, now.mono, &rid);
        let Some(slot) = self.rendezvous.slots.get_mut(&rid) else {
            return Err(PairingRelayError::NotFound);
        };
        if now.wall >= slot.expires_at || now.mono >= slot.monotonic_deadline {
            self.rendezvous.slots.remove(&rid);
            return Err(PairingRelayError::Expired);
        }
        if deliver.expires_at != slot.expires_at {
            return Err(PairingRelayError::WrongContext);
        }
        if slot.delivered.is_some() {
            return Err(PairingRelayError::Replay);
        }
        slot.delivered =
            Some((deliver.node_origin.clone(), Zeroizing::new(deliver.sealed_invite.clone())));
        Ok(RendezvousDelivered {
            schema: "ramflux.pairing.RendezvousDelivered.v2".into(),
            version: 2,
            rendezvous_id: deliver.rendezvous_id.clone(),
        })
    }

    /// Poll an open rendezvous slot with bearer `poll_token`. Destructively consumes on delivery.
    /// # Errors
    /// Refuses unknown (`NotFound`), wrong token (`WrongContext`), expired (`Expired`),
    /// or over-rate polls (`Busy`).
    pub fn rendezvous_poll(
        &mut self,
        poll: &RendezvousPoll,
    ) -> Result<RendezvousPolled, PairingRelayError> {
        let _guard = admit()?;
        poll.validate().map_err(|error| wire(&error))?;
        let now = self.now()?;
        let rid = parse_id(&poll.rendezvous_id, "rendezvous_id")?;
        let token_bytes = Zeroizing::new(parse_id(&poll.poll_token, "poll_token")?);
        self.rendezvous.prune_except(now.wall, now.mono, &rid);
        let Some(slot) = self.rendezvous.slots.get_mut(&rid) else {
            return Err(PairingRelayError::NotFound);
        };
        if !constant_time_eq(&slot.poll_token_hash, &token_hash(&token_bytes)) {
            return Err(PairingRelayError::WrongContext);
        }
        if now.wall >= slot.expires_at || now.mono >= slot.monotonic_deadline {
            self.rendezvous.slots.remove(&rid);
            return Err(PairingRelayError::Expired);
        }
        while slot
            .poll_times
            .front()
            .is_some_and(|prior| now.mono.saturating_sub(*prior) >= 1_000)
        {
            slot.poll_times.pop_front();
        }
        if slot.poll_times.len() >= MAX_RENDEZVOUS_POLLS_PER_SEC {
            return Err(PairingRelayError::busy(now.mono));
        }
        slot.poll_times.push_back(now.mono);
        if slot.delivered.is_some() {
            let slot = self.rendezvous.slots.remove(&rid).ok_or(PairingRelayError::NotFound)?;
            let (node_origin, sealed_invite) = slot.delivered.ok_or(PairingRelayError::NotFound)?;
            return Ok(RendezvousPolled {
                schema: "ramflux.pairing.RendezvousPolled.v2".into(),
                version: 2,
                rendezvous_id: poll.rendezvous_id.clone(),
                state: "delivered".into(),
                expires_at: slot.expires_at,
                node_origin: Some(node_origin),
                sealed_invite: Some((*sealed_invite).clone()),
            });
        }
        Ok(RendezvousPolled {
            schema: "ramflux.pairing.RendezvousPolled.v2".into(),
            version: 2,
            rendezvous_id: poll.rendezvous_id.clone(),
            state: "waiting".into(),
            expires_at: slot.expires_at,
            node_origin: None,
            sealed_invite: None,
        })
    }

    /// Close a rendezvous slot with bearer `poll_token`. Idempotent when already absent.
    /// # Errors
    /// Refuses a mismatched `poll_token` (`WrongContext`) when the slot still exists.
    pub fn rendezvous_close(
        &mut self,
        close: &RendezvousClose,
    ) -> Result<RendezvousClosed, PairingRelayError> {
        let _guard = admit()?;
        close.validate().map_err(|error| wire(&error))?;
        let now = self.now()?;
        let rid = parse_id(&close.rendezvous_id, "rendezvous_id")?;
        let token_bytes = Zeroizing::new(parse_id(&close.poll_token, "poll_token")?);
        if let Some(slot) = self.rendezvous.slots.get(&rid) {
            if !constant_time_eq(&slot.poll_token_hash, &token_hash(&token_bytes)) {
                return Err(PairingRelayError::WrongContext);
            }
            self.rendezvous.slots.remove(&rid);
        }
        self.rendezvous.prune(now.wall, now.mono);
        Ok(RendezvousClosed {
            schema: "ramflux.pairing.RendezvousClosed.v2".into(),
            version: 2,
            rendezvous_id: close.rendezvous_id.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing_relay::{
        PAIRING_RENDEZVOUS_CLOSE_PATH, PAIRING_RENDEZVOUS_DELIVER_PATH,
        PAIRING_RENDEZVOUS_OPEN_PATH, PAIRING_RENDEZVOUS_POLL_PATH, PairingClock,
        PairingRelayConfig, TestPairingClock, handle_pairing_http,
    };
    use ramflux_protocol::custody::pairing::native::Failure;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const WALL: u64 = 1_700_000_000;

    fn make_store() -> TestResult<(Mutex<PairingRelayStore>, Arc<TestPairingClock>)> {
        let clock = TestPairingClock::new(WALL);
        let store = PairingRelayStore::new(PairingRelayConfig {
            clock: Arc::clone(&clock) as Arc<dyn PairingClock>,
            node_seed: [7_u8; 32],
            public_origin: "https://relay.example:8443".into(),
        })?;
        Ok((Mutex::new(store), clock))
    }

    fn post_http<T: PairingWire, R: PairingWire>(
        store: &Mutex<PairingRelayStore>,
        path: &str,
        req: &T,
    ) -> TestResult<Result<R, Failure>> {
        let body = req.to_wire_bytes()?;
        let resp = handle_pairing_http(store, IpAddr::V4(Ipv4Addr::LOCALHOST), "POST", path, &body);
        assert_eq!(resp.status, "200 OK", "test: unexpected http status {}", resp.status);
        if let Ok(ok) = R::from_wire_bytes(&resp.body) {
            Ok(Ok(ok))
        } else {
            Ok(Err(Failure::from_wire_bytes(&resp.body)?))
        }
    }

    #[test]
    fn rendezvous_http_single_delivery_single_consume_and_auth() -> TestResult {
        let (store, clock) = make_store()?;
        let open_req = RendezvousOpen {
            schema: "ramflux.pairing.RendezvousOpen.v2".into(),
            version: 2,
            joiner_ephemeral_pk: encode_base64url([1_u8; 32]),
        };
        let opened: RendezvousOpened =
            post_http(&store, PAIRING_RENDEZVOUS_OPEN_PATH, &open_req)?
                .map_err(|f| format!("open failed: {}", f.code))?;

        let bad_poll = RendezvousPoll {
            schema: "ramflux.pairing.RendezvousPoll.v2".into(),
            version: 2,
            rendezvous_id: opened.rendezvous_id.clone(),
            poll_token: encode_base64url([99_u8; 32]),
        };
        let wrong_ctx: Failure = post_http::<_, RendezvousPolled>(
            &store,
            PAIRING_RENDEZVOUS_POLL_PATH,
            &bad_poll,
        )?
        .err()
        .ok_or("test: wrong poll_token must fail")?;
        assert_eq!(wrong_ctx.code, "WrongContext");

        let poll_req = RendezvousPoll {
            schema: "ramflux.pairing.RendezvousPoll.v2".into(),
            version: 2,
            rendezvous_id: opened.rendezvous_id.clone(),
            poll_token: opened.poll_token.clone(),
        };
        let waiting: RendezvousPolled =
            post_http(&store, PAIRING_RENDEZVOUS_POLL_PATH, &poll_req)?
                .map_err(|f| format!("waiting poll failed: {}", f.code))?;
        assert_eq!(waiting.state, "waiting");

        let deliver_req = RendezvousDeliver {
            schema: "ramflux.pairing.RendezvousDeliver.v2".into(),
            version: 2,
            rendezvous_id: opened.rendezvous_id.clone(),
            expires_at: opened.expires_at,
            node_origin: "https://relay.example:8443".into(),
            sealed_invite: encode_base64url([5_u8; 64]),
        };
        let delivered: RendezvousDelivered =
            post_http(&store, PAIRING_RENDEZVOUS_DELIVER_PATH, &deliver_req)?
                .map_err(|f| format!("deliver failed: {}", f.code))?;
        assert_eq!(delivered.rendezvous_id, opened.rendezvous_id);

        let replay: Failure = post_http::<_, RendezvousDelivered>(
            &store,
            PAIRING_RENDEZVOUS_DELIVER_PATH,
            &deliver_req,
        )?
        .err()
        .ok_or("test: second deliver must fail with Replay")?;
        assert_eq!(replay.code, "Replay");

        let consumed: RendezvousPolled =
            post_http(&store, PAIRING_RENDEZVOUS_POLL_PATH, &poll_req)?
                .map_err(|f| format!("delivered poll failed: {}", f.code))?;
        assert_eq!(consumed.state, "delivered");
        assert_eq!(consumed.sealed_invite.as_deref(), Some(deliver_req.sealed_invite.as_str()));

        let second_poll: Failure = post_http::<_, RendezvousPolled>(
            &store,
            PAIRING_RENDEZVOUS_POLL_PATH,
            &poll_req,
        )?
        .err()
        .ok_or("test: second poll after consume must return NotFound")?;
        assert_eq!(second_poll.code, "NotFound");

        // Close is idempotent when already consumed.
        let close_req = RendezvousClose {
            schema: "ramflux.pairing.RendezvousClose.v2".into(),
            version: 2,
            rendezvous_id: opened.rendezvous_id.clone(),
            poll_token: opened.poll_token,
        };
        let closed: RendezvousClosed =
            post_http(&store, PAIRING_RENDEZVOUS_CLOSE_PATH, &close_req)?
                .map_err(|f| format!("idempotent close failed: {}", f.code))?;
        assert_eq!(closed.rendezvous_id, opened.rendezvous_id);

        clock.advance_secs(1);
        Ok(())
    }

    #[test]
    fn rendezvous_http_expiry_rate_limit_and_close() -> TestResult {
        let (store, clock) = make_store()?;
        let open_req = RendezvousOpen {
            schema: "ramflux.pairing.RendezvousOpen.v2".into(),
            version: 2,
            joiner_ephemeral_pk: encode_base64url([10_u8; 32]),
        };
        let s1: RendezvousOpened = post_http(&store, PAIRING_RENDEZVOUS_OPEN_PATH, &open_req)?
            .map_err(|f| format!("open1 failed: {}", f.code))?;
        let poll1 = RendezvousPoll {
            schema: "ramflux.pairing.RendezvousPoll.v2".into(),
            version: 2,
            rendezvous_id: s1.rendezvous_id.clone(),
            poll_token: s1.poll_token.clone(),
        };
        for _ in 0..MAX_RENDEZVOUS_POLLS_PER_SEC {
            let _: RendezvousPolled = post_http(&store, PAIRING_RENDEZVOUS_POLL_PATH, &poll1)?
                .map_err(|f| format!("poll failed: {}", f.code))?;
        }
        let busy: Failure =
            post_http::<_, RendezvousPolled>(&store, PAIRING_RENDEZVOUS_POLL_PATH, &poll1)?
                .err()
                .ok_or("test: 5th poll in 1s must return Busy")?;
        assert_eq!(busy.code, "Busy");

        clock.advance_secs(RENDEZVOUS_LIFETIME_SECS);
        let expired: Failure =
            post_http::<_, RendezvousPolled>(&store, PAIRING_RENDEZVOUS_POLL_PATH, &poll1)?
                .err()
                .ok_or("test: poll at >= 180s must return Expired")?;
        assert_eq!(expired.code, "Expired");

        let s2: RendezvousOpened = post_http(&store, PAIRING_RENDEZVOUS_OPEN_PATH, &open_req)?
            .map_err(|f| format!("open2 failed: {}", f.code))?;
        let close2 = RendezvousClose {
            schema: "ramflux.pairing.RendezvousClose.v2".into(),
            version: 2,
            rendezvous_id: s2.rendezvous_id.clone(),
            poll_token: s2.poll_token.clone(),
        };
        let closed: RendezvousClosed = post_http(&store, PAIRING_RENDEZVOUS_CLOSE_PATH, &close2)?
            .map_err(|f| format!("close2 failed: {}", f.code))?;
        assert_eq!(closed.rendezvous_id, s2.rendezvous_id);
        let _: RendezvousClosed = post_http(&store, PAIRING_RENDEZVOUS_CLOSE_PATH, &close2)?
            .map_err(|f| format!("idempotent close2 failed: {}", f.code))?;
        let poll2 = RendezvousPoll {
            schema: "ramflux.pairing.RendezvousPoll.v2".into(),
            version: 2,
            rendezvous_id: s2.rendezvous_id,
            poll_token: s2.poll_token,
        };
        let after_close: Failure =
            post_http::<_, RendezvousPolled>(&store, PAIRING_RENDEZVOUS_POLL_PATH, &poll2)?
                .err()
                .ok_or("test: poll after close must return NotFound")?;
        assert_eq!(after_close.code, "NotFound");
        Ok(())
    }
}
