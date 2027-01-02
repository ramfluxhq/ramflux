// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Per-source counters of the anonymous group sessions (MLS-SPEC r1.2 2.1, O3). The counters
//! live in this process's memory only: they are never written to a store, a row, a log line or a
//! trace, and no session ever sees another session's counter. (The device pre-auth gate is not
//! used for group sessions because its admission checkpoint persists buckets keyed by source.)
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;

use crate::group_gate_config::Config;
#[cfg(test)]
use crate::group_gate_config::{
    DEFAULT_LIVE_MAX as LIVE_MAX, DEFAULT_OPENS_PER_WINDOW as OPENS_PER_WINDOW,
    DEFAULT_OPS_PER_WINDOW as OPS_PER_WINDOW,
};

/// Length of one counting window.
const WINDOW_MS: u64 = 60_000;

/// Bound aggregate group-session buffers independently of the number of sources.
/// At most 1 GiB of partially read 1 MiB frames can be held by admitted sessions.
pub(crate) const TOTAL_LIVE_MAX: u32 = 4_096;
/// Sources counted at once; at the bound a new source is refused until an old one is idle.
const SOURCES_MAX: usize = 65_536;

#[derive(Default)]
struct Counter {
    window_start_ms: u64,
    opens: u32,
    ops: u32,
    live: u32,
}

impl Counter {
    fn roll(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.window_start_ms) >= WINDOW_MS {
            self.window_start_ms = now_ms;
            self.opens = 0;
            self.ops = 0;
        }
    }

    fn idle(&self, now_ms: u64) -> bool {
        self.live == 0 && now_ms.saturating_sub(self.window_start_ms) >= WINDOW_MS
    }
}

/// The counters of every source, keyed by the transport source key.
#[derive(Default)]
pub(crate) struct SourceGate {
    inner: Mutex<Inner>,
    config: Config,
}

#[derive(Default)]
struct Inner {
    sources: HashMap<String, Counter>,
    live: u32,
}

/// One live group session of a source; dropping it frees the live slot.
pub(crate) struct SourceGuard {
    gate: Arc<SourceGate>,
    source: String,
}

impl SourceGate {
    fn new(config: Config) -> Self {
        Self { inner: Mutex::default(), config }
    }

    /// Counts one new session; the refusal is the status token for the client.
    pub(crate) fn begin(
        self: &Arc<Self>,
        source: &str,
        now_ms: u64,
    ) -> Result<SourceGuard, &'static str> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.live >= TOTAL_LIVE_MAX {
            return Err("rate_limited");
        }
        let sources = &mut inner.sources;
        if sources.len() >= SOURCES_MAX && !sources.contains_key(source) {
            sources.retain(|_, counter| !counter.idle(now_ms));
            if sources.len() >= SOURCES_MAX {
                return Err("busy");
            }
        }
        let counter = sources.entry(source.to_owned()).or_default();
        counter.roll(now_ms);
        if counter.live >= self.config.live_max || counter.opens >= self.config.opens_per_window {
            return Err("rate_limited");
        }
        counter.live += 1;
        counter.opens += 1;
        inner.live += 1;
        Ok(SourceGuard { gate: Arc::clone(self), source: source.to_owned() })
    }

    fn release(&self, source: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(counter) = inner.sources.get_mut(source) {
            counter.live = counter.live.saturating_sub(1);
            inner.live = inner.live.saturating_sub(1);
        }
    }

    fn op(&self, source: &str, now_ms: u64) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(counter) = inner.sources.get_mut(source) else {
            return false;
        };
        counter.roll(now_ms);
        if counter.ops >= self.config.ops_per_window {
            return false;
        }
        counter.ops += 1;
        true
    }
}

impl SourceGuard {
    /// Counts one op of this session; `false` when the source is over its window.
    pub(crate) fn allow_op(&self, now_ms: u64) -> bool {
        self.gate.op(&self.source, now_ms)
    }
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        self.gate.release(&self.source);
    }
}

static GATE: OnceLock<Arc<SourceGate>> = OnceLock::new();

/// Install validated limits before listeners or worker tasks start.
pub(crate) fn configure(config: Config) -> Result<(), ramflux_node_core::NodeCoreError> {
    GATE.set(Arc::new(SourceGate::new(config))).map_err(|_| {
        ramflux_node_core::NodeCoreError::ItestHttp("group source gate already configured".into())
    })
}

/// The process-wide gate. Direct transport test fixtures use the shipped defaults.
pub(crate) fn gate() -> &'static Arc<SourceGate> {
    GATE.get_or_init(Arc::default)
}

/// Milliseconds on a process-local monotonic clock (never a wall-clock time of a session).
pub(crate) fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_values_are_enforced_by_the_limiter() {
        let config = Config::from_lookup(|key| {
            Some(std::ffi::OsString::from(if key.ends_with("OPENS_PER_SOURCE_PER_MINUTE") {
                "2"
            } else if key.ends_with("OPERATIONS_PER_SOURCE_PER_MINUTE") {
                "3"
            } else {
                "1"
            }))
        })
        .expect("test: operator settings parse");
        let gate = Arc::new(SourceGate::new(config));
        let first = gate.begin("a", 0).expect("test: configured live slot");
        assert_eq!(
            gate.begin("a", 0).err(),
            Some("rate_limited"),
            "configured live limit of one is enforced"
        );
        for _ in 0..3 {
            assert!(first.allow_op(0), "test: operation within configured budget");
        }
        assert!(!first.allow_op(0), "configured fourth operation is refused");
        assert!(gate.begin("b", 0).is_ok(), "operator limits remain per source");
        drop(first);
        drop(gate.begin("a", 0).expect("test: second configured open"));
        assert_eq!(
            gate.begin("a", 0).err(),
            Some("rate_limited"),
            "configured third open is refused"
        );
        assert!(gate.begin("a", WINDOW_MS).is_ok(), "configured open window rolls");
    }

    #[test]
    fn opens_ops_and_live_sessions_are_counted_per_source_in_memory() {
        let gate = Arc::new(SourceGate::default());
        let mut held = Vec::new();
        // Opens reset each window; live sessions do not. The live cap can sit
        // above the open cap, so fill it across as many windows as that takes.
        let mut now = 0_u64;
        let windows = LIVE_MAX.div_ceil(OPENS_PER_WINDOW);
        for window in 0..windows {
            now = u64::from(window).saturating_mul(WINDOW_MS);
            let already = u32::try_from(held.len()).expect("test: held count fits");
            let batch = LIVE_MAX.saturating_sub(already).min(OPENS_PER_WINDOW);
            for _ in 0..batch {
                held.push(gate.begin("a", now).expect("test: below the live bound"));
            }
        }
        assert_eq!(
            u32::try_from(held.len()).expect("test: held count fits"),
            LIVE_MAX,
            "test: the live bound is reachable across open windows"
        );
        assert_eq!(gate.begin("a", now).err(), Some("rate_limited"), "test: at the live bound");
        assert_eq!(gate.begin("b", now).err(), Some("rate_limited"), "global live bound");
        held.truncate(1);
        assert!(gate.begin("b", now).is_ok(), "dropping guards releases global slots");
        let first = held.pop().expect("test: one guard left");
        let in_window = now.saturating_add(1);
        for _ in 0..OPS_PER_WINDOW {
            assert!(first.allow_op(in_window), "test: below the ops bound");
        }
        assert!(!first.allow_op(now.saturating_add(2)), "ops over the window");
        assert!(
            first.allow_op(now.saturating_add(WINDOW_MS).saturating_add(1)),
            "the window rolled"
        );
    }

    #[test]
    fn a_dropped_session_frees_its_slot_and_idle_sources_are_forgotten() {
        let gate = Arc::new(SourceGate::default());
        let guard = gate.begin("a", 0).expect("test: first session");
        drop(guard);
        let lock = gate.inner.lock().expect("test: lock");
        assert_eq!(lock.sources.get("a").map(|counter| counter.live), Some(0));
        drop(lock);
        for index in 0..SOURCES_MAX {
            drop(gate.begin(&format!("s{index}"), 0));
        }
        assert_eq!(gate.begin("new", 1).err(), Some("busy"), "no idle source yet");
        assert!(gate.begin("new", WINDOW_MS + 1).is_ok(), "idle sources are purged");
    }

    #[test]
    fn opens_per_window_are_bounded_and_isolated() {
        let gate = Arc::new(SourceGate::default());
        for _ in 0..(OPENS_PER_WINDOW - 1) {
            drop(gate.begin("a", 5).expect("test: opens below cap accepted"));
        }
        drop(gate.begin("a", 5).expect("test: open at cap accepted"));
        assert_eq!(gate.begin("a", 6).err(), Some("rate_limited"), "open past cap refused");
        assert!(gate.begin("b", 6).is_ok(), "another source has its own open window");
        assert_eq!(
            gate.begin("a", WINDOW_MS - 1).err(),
            Some("rate_limited"),
            "window not rolled early"
        );
        assert!(gate.begin("a", WINDOW_MS).is_ok(), "opens reset at the window boundary");
    }

    #[test]
    fn global_live_bound_is_shared_and_releases_without_charging_a_refusal() {
        let gate = Arc::new(SourceGate::default());
        let mut held = Vec::new();
        for index in 0..TOTAL_LIVE_MAX {
            held.push(gate.begin(&format!("s{index}"), 0).expect("test: global slot available"));
        }
        assert_eq!(
            gate.begin("new", WINDOW_MS).err(),
            Some("rate_limited"),
            "rolling does not release live slots"
        );
        drop(held.pop());
        let guard = gate.begin("new", WINDOW_MS).expect("test: released global slot reused");
        for _ in 0..OPS_PER_WINDOW {
            assert!(guard.allow_op(WINDOW_MS), "test: operation within source window");
        }
        assert!(!guard.allow_op(WINDOW_MS), "operation 4801 refused");
        assert!(
            held.first().expect("test: another live source").allow_op(WINDOW_MS),
            "operation budgets are isolated"
        );
        assert!(guard.allow_op(2 * WINDOW_MS), "operation window rolls at its exact boundary");
        let inner = gate.inner.lock().expect("test: gate lock");
        assert_eq!(inner.live, TOTAL_LIVE_MAX, "refusals never consume global slots");
        assert_eq!(
            inner.sources.get("new").map(|counter| counter.opens),
            Some(0),
            "operation roll resets opens"
        );
    }
}
