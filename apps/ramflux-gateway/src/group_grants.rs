// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded, process-local continuations of anonymous member sessions. The lookup
//! is a digest of the existing bearer proof, never a member or source identity.
//!
//! A grant ends at the first of: six hours after creation, fifteen minutes after its last
//! transport detached, or the group's token epoch moving past the accepted token's epoch (with
//! the host's ten minute grace). Caps per source, per group and in total evict the oldest
//! detached grant; only when every grant of the scope is attached is a new one refused.
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::time::Instant;

use crate::group_direct::State;

/// A session must obtain another blind grant at least every six hours.
pub(crate) const GRANT_LIFETIME: Duration = Duration::from_hours(6);
/// A grant whose transport is gone is dropped after this idle time.
const DETACHED_IDLE: Duration = Duration::from_mins(15);
/// The host accepts a token one epoch behind for this long after the roll.
const TE_GRACE: Duration = Duration::from_mins(10);
const GRANTS_MAX: usize = 65_536;
const PER_SOURCE_MAX: usize = 256;
const PER_GROUP_MAX: usize = 4_096;
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

type Key = [u8; 32];

enum Entry {
    Pending(Weak<Grant>),
    Granted(Arc<Grant>),
}

impl Entry {
    fn grant(&self) -> Option<Arc<Grant>> {
        match self {
            Self::Pending(grant) => grant.upgrade(),
            Self::Granted(grant) => Some(Arc::clone(grant)),
        }
    }
}

/// What the group's current token epoch means for a grant.
pub(crate) enum TeVerdict {
    Valid,
    /// Valid until this time, then gone.
    Until(Instant),
    Gone,
}

pub(crate) struct Grant {
    key: Key,
    group: Key,
    source: String,
    token_te: u32,
    stale_since: Mutex<Option<Instant>>,
    pub(crate) state: AsyncMutex<Option<State>>,
    pub(crate) attached: watch::Sender<u64>,
    pub(crate) expires: Instant,
}

impl Grant {
    /// Fence the preceding transport before waiting for exclusive session state.
    pub(crate) fn attach(&self) -> Result<(u64, watch::Receiver<u64>), &'static str> {
        let mut generation = None;
        self.attached.send_modify(|current| {
            if let Some(next) = current.checked_add(1) {
                *current = next;
                generation = Some(next);
            }
        });
        generation.map(|value| (value, self.attached.subscribe())).ok_or("limit")
    }

    /// Judge the group's current epoch against the accepted token's. The first time the epoch
    /// is seen one ahead starts the grace, kept across detaches.
    pub(crate) fn te_verdict(&self, current: Option<u32>, now: Instant) -> TeVerdict {
        let Some(current) = current else {
            return TeVerdict::Valid;
        };
        if current <= self.token_te {
            return TeVerdict::Valid;
        }
        if current != self.token_te.saturating_add(1) {
            return TeVerdict::Gone;
        }
        let mut since = self.stale_since.lock().unwrap_or_else(PoisonError::into_inner);
        let deadline = *since.get_or_insert(now) + TE_GRACE;
        if now >= deadline { TeVerdict::Gone } else { TeVerdict::Until(deadline) }
    }
}

#[derive(Default)]
struct Inner {
    entries: HashMap<Key, Entry>,
    by_source: HashMap<String, Vec<Key>>,
    by_group: HashMap<Key, Vec<Key>>,
    /// Granted entries with no transport, oldest first.
    detached: BTreeMap<(Instant, u64), Key>,
    detached_at: HashMap<Key, (Instant, u64)>,
    serial: u64,
    granted: usize,
}

impl Inner {
    fn undetach(&mut self, key: &Key) {
        if let Some(at) = self.detached_at.remove(key) {
            self.detached.remove(&at);
        }
    }

    fn remove(&mut self, key: &Key) {
        self.undetach(key);
        let Some(entry) = self.entries.remove(key) else {
            return;
        };
        let Some(grant) = entry.grant() else {
            return;
        };
        if matches!(entry, Entry::Granted(_)) {
            self.granted = self.granted.saturating_sub(1);
            if let Some(keys) = self.by_source.get_mut(&grant.source) {
                keys.retain(|held| held != key);
                if keys.is_empty() {
                    self.by_source.remove(&grant.source);
                }
            }
            if let Some(keys) = self.by_group.get_mut(&grant.group) {
                keys.retain(|held| held != key);
                if keys.is_empty() {
                    self.by_group.remove(&grant.group);
                }
            }
        }
    }

    /// Oldest detached grant among `keys`.
    fn oldest_of(&self, keys: &[Key]) -> Option<Key> {
        keys.iter()
            .filter_map(|key| self.detached_at.get(key).map(|at| (*at, *key)))
            .min()
            .map(|(_, key)| key)
    }

    /// Make room for one more granted entry of this source and group.
    fn make_room(&mut self, source: &str, group: &Key) -> Result<(), &'static str> {
        if self.by_source.get(source).map_or(0, Vec::len) >= PER_SOURCE_MAX {
            let victim =
                self.by_source.get(source).and_then(|keys| self.oldest_of(keys)).ok_or("busy")?;
            self.remove(&victim);
        }
        if self.by_group.get(group).map_or(0, Vec::len) >= PER_GROUP_MAX {
            let victim =
                self.by_group.get(group).and_then(|keys| self.oldest_of(keys)).ok_or("busy")?;
            self.remove(&victim);
        }
        if self.granted >= GRANTS_MAX {
            let victim = self.detached.values().next().copied().ok_or("busy")?;
            self.remove(&victim);
        }
        Ok(())
    }

    fn sweep(&mut self, now: Instant) {
        loop {
            let first = self.detached.iter().next().map(|(at, key)| (*at, *key));
            let Some(((since, _), key)) = first else {
                break;
            };
            if now.saturating_duration_since(since) < DETACHED_IDLE {
                break;
            }
            self.remove(&key);
        }
        let expired: Vec<Key> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.grant().is_none_or(|grant| grant.expires <= now))
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.remove(&key);
        }
    }
}

#[derive(Default)]
pub(crate) struct Registry {
    inner: Arc<Mutex<Inner>>,
    sweeping: AtomicBool,
}

fn lock(inner: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    inner.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Registry {
    /// Find or begin the grant of a bearer proof. A found grant is marked attached.
    pub(crate) fn get(
        &self,
        source: &str,
        group: &[u8; 32],
        nonce: &[u8; 32],
        token: &[u8; 68],
    ) -> Result<Arc<Grant>, &'static str> {
        self.start_sweep();
        let mut hash = Sha256::new();
        hash.update(b"ramflux.group.grant");
        hash.update(group);
        hash.update(nonce);
        hash.update(token);
        let key: Key = hash.finalize().into();
        let now = Instant::now();
        let mut inner = lock(&self.inner);
        if let Some(grant) = inner.entries.get(&key).and_then(Entry::grant) {
            let idle = inner
                .detached_at
                .get(&key)
                .is_some_and(|(since, _)| now.saturating_duration_since(*since) >= DETACHED_IDLE);
            if grant.expires > now && !idle {
                inner.undetach(&key);
                return Ok(grant);
            }
            inner.remove(&key);
        }
        inner.make_room(source, group)?;
        let token_te = u32::from_be_bytes([token[0], token[1], token[2], token[3]]);
        let grant = Arc::new(Grant {
            key,
            group: *group,
            source: source.to_owned(),
            token_te,
            stale_since: Mutex::new(None),
            state: AsyncMutex::new(None),
            attached: watch::channel(0).0,
            expires: now + GRANT_LIFETIME,
        });
        inner.entries.insert(key, Entry::Pending(Arc::downgrade(&grant)));
        Ok(grant)
    }

    pub(crate) fn confirm(&self, grant: &Arc<Grant>) -> Result<(), &'static str> {
        let mut inner = lock(&self.inner);
        let same = inner
            .entries
            .get(&grant.key)
            .and_then(Entry::grant)
            .is_some_and(|held| Arc::ptr_eq(&held, grant));
        if !same {
            return Err("internal");
        }
        if matches!(inner.entries.get(&grant.key), Some(Entry::Granted(_))) {
            return Ok(());
        }
        inner.entries.insert(grant.key, Entry::Granted(Arc::clone(grant)));
        inner.granted += 1;
        inner.by_source.entry(grant.source.clone()).or_default().push(grant.key);
        inner.by_group.entry(grant.group).or_default().push(grant.key);
        Ok(())
    }

    /// The transport of this grant is gone; it keeps its session state for a short while.
    pub(crate) fn detach(&self, grant: &Arc<Grant>, generation: u64) {
        let mut inner = lock(&self.inner);
        let held = matches!(inner.entries.get(&grant.key), Some(Entry::Granted(held)) if Arc::ptr_eq(held, grant));
        if !held {
            inner.remove(&grant.key);
            return;
        }
        // Another transport may have attached meanwhile; only the newest one detaches.
        if *grant.attached.borrow() != generation {
            return;
        }
        inner.undetach(&grant.key);
        inner.serial = inner.serial.wrapping_add(1);
        let at = (Instant::now(), inner.serial);
        inner.detached.insert(at, grant.key);
        inner.detached_at.insert(grant.key, at);
    }

    /// End this grant for good (its epoch moved on).
    pub(crate) fn remove(&self, grant: &Arc<Grant>) {
        let mut inner = lock(&self.inner);
        let same = inner
            .entries
            .get(&grant.key)
            .and_then(Entry::grant)
            .is_some_and(|held| Arc::ptr_eq(&held, grant));
        if same {
            inner.remove(&grant.key);
        }
    }

    fn start_sweep(&self) {
        if self.sweeping.swap(true, Ordering::Relaxed) {
            return;
        }
        let inner = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(SWEEP_INTERVAL).await;
                let Some(inner) = inner.upgrade() else { break };
                lock(&inner).sweep(Instant::now());
            }
        });
    }
}
