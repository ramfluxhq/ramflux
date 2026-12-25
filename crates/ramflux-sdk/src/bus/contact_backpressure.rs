// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded per-root redrive of unacknowledged contact admissions, independent of the live inbox cursor.
use crate::prelude::*;
use serde::{Deserialize, Serialize};
const KEY: &str = "contact-admission/backpressure";
#[derive(Clone, Default, Deserialize, Serialize)]
pub(crate) struct Backpressure {
    floor: Option<u64>,
    next_at: i64,
    expires_at: i64,
    scan: Option<Scan>,
    #[serde(default)]
    roots: BTreeMap<String, Deferred>,
    // Bounded by the inbox pages in one drain; excluded from the existing stored format.
    #[serde(skip)]
    overflow: BTreeMap<String, u64>,
}
#[derive(Clone, Deserialize, Serialize)]
struct Deferred {
    sequence: u64,
    expires_at: i64,
}
#[derive(Clone, Deserialize, Serialize)]
struct Scan {
    cursor: u64,
    until: u64,
    pending: Option<u64>,
    future: Option<u64>,
}
fn earliest(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.into_iter().chain(b).min()
}
pub(super) fn deferred(entry: &GatewayInboxEntry, error: &SdkError) -> bool {
    matches!(error, SdkError::ContactRequestCapacity(_)) && requester(entry).is_some()
}
impl Backpressure {
    pub(crate) fn is_drained(&self) -> bool {
        self.roots.is_empty()
            && self.overflow.is_empty()
            && self.floor.is_none()
            && self.scan.is_none()
    }

    pub fn load(client: &RamfluxClient, now: i64) -> Result<Self, SdkError> {
        let mut state = client.account_db()?.load_actor_state::<Self>(KEY)?.unwrap_or_default();
        state.roots.retain(|_, entry| entry.expires_at > now);
        Ok(if state.expires_at <= now { Self::default() } else { state })
    }
    fn save(&self, client: &RamfluxClient) -> Result<(), SdkError> {
        if self.floor.is_some() || self.scan.is_some() {
            client.account_db()?.persist_actor_state(KEY, self)?;
        } else {
            client.account_db()?.remove_actor_state(KEY)?;
        }
        Ok(())
    }
    pub fn record(
        &mut self,
        client: &RamfluxClient,
        entry: &GatewayInboxEntry,
        now: i64,
    ) -> Result<bool, SdkError> {
        let Some(root) = requester(entry) else {
            return Ok(false);
        };
        if self.duplicate(entry) {
            return Ok(false);
        }
        let previous = self.clone();
        let key = client.inbox_admission_key(entry)?;
        let db = client.account_db()?;
        let result = db.write_transaction(|| {
            // Past 1024 durable roots, preserve the first envelope and deduplicate this drain in memory.
            if self.roots.contains_key(&root) || self.roots.len() < 1024 {
                self.roots.entry(root).or_insert(Deferred {
                    sequence: entry.inbox_seq,
                    expires_at: expiry(entry, now),
                });
            } else {
                self.overflow.entry(root).or_insert(entry.inbox_seq);
            }
            self.hold(entry, now);
            // Persist before the normal cursor advances. The gateway retains the original ciphertext.
            self.save(client)?;
            // Existing generic retry rows must not stay due every tick. The durable floor owns redrive.
            db.remove_inbox_retry(&key)?;
            Ok::<_, SdkError>(())
        });
        if let Err(error) = result {
            *self = previous;
            return Err(error);
        }
        Ok(true)
    }
    fn hold(&mut self, entry: &GatewayInboxEntry, now: i64) {
        if self.floor.is_none() {
            self.next_at = now.saturating_add(60);
        }
        self.floor = earliest(self.floor, Some(entry.inbox_seq));
        self.expires_at = self.expires_at.max(expiry(entry, now));
        if let Some(scan) = &mut self.scan {
            if entry.inbox_seq <= scan.until {
                scan.pending = earliest(scan.pending, Some(entry.inbox_seq));
            } else {
                scan.future = earliest(scan.future, Some(entry.inbox_seq));
            }
        }
    }
    /// A rescan under global or account pressure keeps a contact envelope held before any
    /// manifest fetch. It never creates a slot, because the requester is not authenticated here.
    pub fn saturated(
        &mut self,
        client: &RamfluxClient,
        entry: &GatewayInboxEntry,
        now: i64,
    ) -> Result<bool, SdkError> {
        if requester(entry).is_none()
            || self.duplicate(entry)
            || client.contact_admission_capacity(None, now)?
        {
            return Ok(false);
        }
        self.hold(entry, now);
        self.save(client)?;
        Ok(true)
    }
    pub fn duplicate(&self, entry: &GatewayInboxEntry) -> bool {
        requester(entry).is_some_and(|root| {
            self.roots
                .get(&root)
                .map(|held| held.sequence)
                .or_else(|| self.overflow.get(&root).copied())
                .is_some_and(|sequence| sequence != entry.inbox_seq)
        })
    }
    /// The durable floor still owns this sequence: the gateway must keep the ciphertext.
    pub fn holds(&self, entry: &GatewayInboxEntry) -> bool {
        requester(entry).is_some_and(|root| {
            self.roots
                .get(&root)
                .map(|held| held.sequence)
                .or_else(|| self.overflow.get(&root).copied())
                .is_some_and(|sequence| sequence == entry.inbox_seq)
        })
    }
    pub fn completed(
        &mut self,
        client: &RamfluxClient,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        if let Some(root) = requester(entry)
            && self.roots.get(&root).is_some_and(|held| held.sequence == entry.inbox_seq)
        {
            self.roots.remove(&root);
            self.save(client)?;
        }
        if let Some(root) = requester(entry)
            && self.overflow.get(&root) == Some(&entry.inbox_seq)
        {
            self.overflow.remove(&root);
        }
        Ok(())
    }
    /// While Inactive, a due contact floor behind the resume cursor is a high-water,
    /// not a cover. Clamp C to `floor-1` before first-activation so W1 can apply the range.
    pub fn clamp_inactive_resume_to_due_floor(
        &mut self,
        client: &RamfluxClient,
        target: &str,
        now: i64,
    ) -> Result<(), SdkError> {
        if client.account_db()?.receive_activation()?
            != ramflux_storage::ReceiveActivation::Inactive
        {
            return Ok(());
        }
        if self.scan.is_some() || now < self.next_at {
            return Ok(());
        }
        let Some(floor) = self.floor else {
            return Ok(());
        };
        let current = client.gateway_receive_cursor(target)?;
        let cap = floor.saturating_sub(1);
        if cap >= current {
            return Ok(());
        }
        let previous = self.clone();
        self.scan = Some(Scan { cursor: cap, until: current, pending: None, future: None });
        let checkpoint = crate::dm::gateway_receive_cursor_checkpoint_name(target);
        let cap_s = cap.to_string();
        let result = client.account_db()?.write_transaction(|| {
            self.save(client)?;
            client.set_projection_checkpoint(&checkpoint, &cap_s)?;
            Ok::<_, SdkError>(())
        });
        if let Err(error) = result {
            *self = previous;
            return Err(error);
        }
        Ok(())
    }

    /// Resume high-water remembered by [`Self::clamp_inactive_resume_to_due_floor`].
    #[must_use]
    pub fn resume_high_water(&self, cover: u64) -> u64 {
        self.scan.as_ref().filter(|scan| scan.cursor == cover).map_or(0, |scan| scan.until)
    }

    pub fn scan_cursor(
        &mut self,
        client: &RamfluxClient,
        walk: u64,
        now: i64,
    ) -> Result<Option<(u64, u64)>, SdkError> {
        if self.scan.is_none()
            && now >= self.next_at
            && let Some(floor) = self.floor
        {
            self.scan = Some(Scan {
                cursor: floor.saturating_sub(1),
                until: walk,
                pending: None,
                future: None,
            });
            self.save(client)?;
        }
        Ok(self.scan.as_ref().map(|scan| (scan.cursor, scan.until)))
    }
    /// Persist intermediate forward progress inside an active rescan page without clearing
    /// [`Self::scan`], so an interrupted large rescan resumes from `batch_last` on the next pass.
    pub fn advance_scan_cursor(
        &mut self,
        client: &RamfluxClient,
        batch_last: u64,
    ) -> Result<(), SdkError> {
        let mut changed = false;
        if let Some(scan) = &mut self.scan
            && batch_last > scan.cursor
        {
            scan.cursor = batch_last;
            changed = true;
        }
        if changed {
            self.save(client)?;
        }
        Ok(())
    }

    pub fn scanned(
        &mut self,
        client: &RamfluxClient,
        last: Option<u64>,
        count: usize,
        now: i64,
    ) -> Result<(), SdkError> {
        if let Some(scan) = &mut self.scan {
            if let Some(last) = last {
                scan.cursor = scan.cursor.max(last);
            }
            if last.is_none() || count < 64 || scan.cursor >= scan.until {
                self.floor = earliest(scan.pending, scan.future);
                self.scan = None;
                self.next_at = now.saturating_add(60);
            }
        }
        self.save(client)
    }

    #[cfg(test)]
    pub(crate) fn test_seed_due_floor(
        client: &RamfluxClient,
        floor: u64,
        expires_at: i64,
    ) -> Result<Self, SdkError> {
        let bp = Self {
            floor: Some(floor),
            next_at: 0,
            expires_at,
            scan: None,
            roots: BTreeMap::new(),
            overflow: BTreeMap::new(),
        };
        bp.save(client)?;
        Ok(bp)
    }

    #[cfg(test)]
    pub(crate) fn test_floor(&self) -> Option<u64> {
        self.floor
    }

    #[cfg(test)]
    pub(crate) fn test_note_pending_seq(
        &mut self,
        client: &RamfluxClient,
        seq: u64,
    ) -> Result<(), SdkError> {
        if let Some(scan) = &mut self.scan {
            scan.pending = earliest(scan.pending, Some(seq));
        }
        self.save(client)
    }
}

/// Sender-supplied lifetime, capped like the state expiry so a slot cannot outlive the gateway copy.
fn expiry(entry: &GatewayInboxEntry, now: i64) -> i64 {
    entry
        .envelope
        .created_at
        .saturating_add(i64::from(entry.envelope.ttl))
        .min(now.saturating_add(604_860))
}
fn requester(entry: &GatewayInboxEntry) -> Option<String> {
    let packet = crate::client::routed::decode(&entry.envelope).ok()?;
    packet.source_principal_commitment
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_high_water_only_when_scan_starts_at_cover() {
        let mut state = Backpressure::default();
        assert_eq!(state.resume_high_water(0), 0);
        state.scan = Some(Scan { cursor: 0, until: 100, pending: None, future: None });
        assert_eq!(state.resume_high_water(0), 100);
        assert_eq!(state.resume_high_water(50), 0);
    }
}
