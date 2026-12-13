// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-scoped re-read signals. A notification is never evidence of install/publication.
use crate::SdkError;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
};
type Signals = Mutex<BTreeMap<(PathBuf, String), Weak<AtomicU64>>>;
static SIGNALS: OnceLock<Signals> = OnceLock::new();
pub(crate) fn signal(root: &Path, id: &str) -> Result<Arc<AtomicU64>, SdkError> {
    let key = (std::fs::canonicalize(root)?, id.to_owned());
    let mut signals = SIGNALS
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .map_err(|_| SdkError::PairingCode("Busy"))?;
    signals.retain(|_, signal| signal.strong_count() > 0);
    if let Some(signal) = signals.get(&key).and_then(Weak::upgrade) {
        return Ok(signal);
    }
    let signal = Arc::new(AtomicU64::new(0));
    signals.insert(key, Arc::downgrade(&signal));
    Ok(signal)
}
pub(crate) fn wake(root: &Path, id: &str) {
    let Some(signals) = SIGNALS.get() else { return };
    let Ok(root) = std::fs::canonicalize(root) else { return };
    if let Ok(signals) = signals.lock()
        && let Some(signal) = signals.get(&(root, id.to_owned())).and_then(Weak::upgrade)
    {
        let _ =
            signal.try_update(Ordering::Release, Ordering::Relaxed, |v| Some(v.saturating_add(1)));
    }
}
