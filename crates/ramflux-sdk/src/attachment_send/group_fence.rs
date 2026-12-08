// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Cooperative stop signals for group publication, including sealing and paused uploads.

use super::codes::{CODE_DISK_FULL, CODE_SEAL_FAILED, Refusal};
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, Ordering},
};

type Key = (String, [u8; 32]);
struct Signal {
    stop: Weak<AtomicBool>,
    prepares: Vec<String>,
}
type Signals = BTreeMap<Key, Vec<Signal>>;
fn signals() -> &'static Mutex<Signals> {
    static SIGNALS: OnceLock<Mutex<Signals>> = OnceLock::new();
    SIGNALS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(super) fn register(account: &str, group: &[u8; 32]) -> Result<Arc<AtomicBool>, Refusal> {
    let mut signals = signals().lock().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    signals.retain(|_, values| {
        values.retain(|value| value.stop.strong_count() > 0);
        !values.is_empty()
    });
    let key = (account.to_owned(), *group);
    if signals.len() >= 4096 && !signals.contains_key(&key) {
        return Err(Refusal::new(CODE_DISK_FULL));
    }
    let values = signals.entry(key).or_default();
    if values.len() >= 64 {
        return Err(Refusal::new(CODE_DISK_FULL));
    }
    let signal = Arc::new(AtomicBool::new(false));
    values.push(Signal { stop: Arc::downgrade(&signal), prepares: Vec::new() });
    Ok(signal)
}

pub(super) fn fence(account: &str, group: &[u8; 32]) {
    if let Ok(mut signals) = signals().lock()
        && let Some(values) = signals.remove(&(account.to_owned(), *group))
    {
        for value in values.into_iter().filter_map(|value| value.stop.upgrade()) {
            value.store(true, Ordering::Release);
        }
    }
}

pub(super) fn fence_account(account: &str) -> Result<(), Refusal> {
    let mut table = signals().lock().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    table.retain(|(owner, _), values| {
        if owner != account {
            return true;
        }
        for signal in values.iter().filter_map(|value| value.stop.upgrade()) {
            signal.store(true, Ordering::Release);
        }
        false
    });
    Ok(())
}

pub(super) fn bind(
    account: &str,
    group: &[u8; 32],
    signal: &Arc<AtomicBool>,
    prepares: &[String],
) -> Result<(), Refusal> {
    if prepares.len() > super::meta::MAX_ATTACHMENTS {
        return Err(Refusal::new(CODE_DISK_FULL));
    }
    let mut table = signals().lock().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let values =
        table.get_mut(&(account.to_owned(), *group)).ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    let value = values
        .iter_mut()
        .find(|value| value.stop.ptr_eq(&Arc::downgrade(signal)))
        .ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    value.prepares = prepares.to_vec();
    Ok(())
}

pub(super) fn cancel(account: &str, group: &[u8; 32], prepare: &str) -> Result<(), Refusal> {
    let table = signals().lock().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    if let Some(values) = table.get(&(account.to_owned(), *group)) {
        for value in values.iter().filter(|value| value.prepares.iter().any(|id| id == prepare)) {
            if let Some(signal) = value.stop.upgrade() {
                signal.store(true, Ordering::Release);
            }
        }
    }
    Ok(())
}
