// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded, process-local continuations of anonymous member sessions. The lookup
//! is a digest of the existing bearer proof, never a member or source identity.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, watch};

use crate::group_direct::State;

/// A session must obtain another blind grant at least every six hours.
pub(crate) const GRANT_LIFETIME: Duration = Duration::from_hours(6);
const GRANTS_MAX: usize = 65_536;
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
type Entries = Mutex<HashMap<[u8; 32], Entry>>;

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

pub(crate) struct Grant {
    key: [u8; 32],
    pub(crate) state: AsyncMutex<Option<State>>,
    pub(crate) attached: watch::Sender<u64>,
    pub(crate) expires: tokio::time::Instant,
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
}

#[derive(Default)]
pub(crate) struct Registry {
    entries: Arc<Entries>,
    sweeping: AtomicBool,
}

impl Registry {
    pub(crate) fn get(
        &self,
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
        let key: [u8; 32] = hash.finalize().into();
        let now = tokio::time::Instant::now();
        let mut entries = self.entries.lock().map_err(|_| "internal")?;
        if let Some(grant) = entries.get(&key).and_then(Entry::grant)
            && grant.expires > now
        {
            return Ok(grant);
        }
        entries.retain(|_, entry| entry.grant().is_some_and(|grant| grant.expires > now));
        if entries.len() >= GRANTS_MAX {
            return Err("busy");
        }
        let grant = Arc::new(Grant {
            key,
            state: AsyncMutex::new(None),
            attached: watch::channel(0).0,
            expires: now + GRANT_LIFETIME,
        });
        entries.insert(key, Entry::Pending(Arc::downgrade(&grant)));
        Ok(grant)
    }

    pub(crate) fn confirm(&self, grant: &Arc<Grant>) -> Result<(), &'static str> {
        let mut entries = self.entries.lock().map_err(|_| "internal")?;
        let same = entries
            .get(&grant.key)
            .and_then(Entry::grant)
            .is_some_and(|held| Arc::ptr_eq(&held, grant));
        if !same {
            return Err("internal");
        }
        entries.insert(grant.key, Entry::Granted(Arc::clone(grant)));
        Ok(())
    }

    fn start_sweep(&self) {
        if self.sweeping.swap(true, Ordering::Relaxed) {
            return;
        }
        let entries = Arc::downgrade(&self.entries);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(SWEEP_INTERVAL).await;
                let Some(entries) = entries.upgrade() else { break };
                let Ok(mut entries) = entries.lock() else { break };
                let now = tokio::time::Instant::now();
                entries.retain(|_, entry| entry.grant().is_some_and(|grant| grant.expires > now));
            }
        });
    }
}
