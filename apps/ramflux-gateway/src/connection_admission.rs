// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Connection caps of one public listener (TCP-TLS or QUIC; each has its own). Admission runs
//! before the handshake; the returned permit holds the connection's slot until the connection
//! task drops it, on every exit path. Counters live in process memory only and are keyed by the
//! transport source key, never by a raw address.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ramflux_node_core::{GatewayQuicLimits, GatewayTcpTlsLimits};

/// Maximum concurrent unvalidated handshakes allowed from one source key (e.g. a shared NAT).
pub(crate) const MAX_UNVALIDATED_PER_SOURCE: u32 = 4;

/// Why a connection was not admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Total,
    Source,
    /// The source address is not validated yet and the listener is under pressure (its source
    /// already holds `MAX_UNVALIDATED_PER_SOURCE` unvalidated handshakes, or half the total is
    /// held): validate it first (QUIC Retry).
    Unvalidated,
}

#[derive(Clone, Copy)]
struct Limits {
    max_connections: u32,
    max_connections_per_source: u32,
}

/// Live connections of one listener, in total and per source.
pub(crate) struct ConnectionAdmission {
    limits: Limits,
    inner: Mutex<Inner>,
}

#[derive(Clone, Copy, Default)]
struct SourceSlots {
    held: u32,
    unvalidated: u32,
}

#[derive(Default)]
struct Inner {
    total: u32,
    // Bounded by `limits.max_connections`: an entry exists only while it holds a permit.
    sources: HashMap<String, SourceSlots>,
}

/// One admitted connection; dropping it frees the total and the source slot.
pub(crate) struct ConnectionPermit {
    admission: Arc<ConnectionAdmission>,
    source: String,
    validated: AtomicBool,
}

impl ConnectionPermit {
    /// Marks this connection's source address as validated once its handshake completes, freeing
    /// its unvalidated handshake slot while keeping its live connection slot until drop.
    pub(crate) fn mark_validated(&self) {
        if !self.validated.swap(true, Ordering::AcqRel) {
            let mut inner = self.admission.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(slots) = inner.sources.get_mut(&self.source) {
                slots.unvalidated = slots.unvalidated.saturating_sub(1);
            }
        }
    }
}

impl ConnectionAdmission {
    /// # Errors
    /// Returns an error when a cap is zero or the source cap exceeds the total cap.
    pub(crate) fn tcp_tls(limits: GatewayTcpTlsLimits) -> anyhow::Result<Arc<Self>> {
        Self::new(
            "gateway.tcp_tls",
            Limits {
                max_connections: limits.max_connections,
                max_connections_per_source: limits.max_connections_per_source,
            },
        )
    }

    /// # Errors
    /// Returns an error when a cap is zero or the source cap exceeds the total cap.
    pub(crate) fn quic(limits: GatewayQuicLimits) -> anyhow::Result<Arc<Self>> {
        Self::new(
            "gateway.quic",
            Limits {
                max_connections: limits.max_connections,
                max_connections_per_source: limits.max_connections_per_source,
            },
        )
    }

    fn new(section: &str, limits: Limits) -> anyhow::Result<Arc<Self>> {
        if limits.max_connections == 0
            || limits.max_connections_per_source == 0
            || limits.max_connections_per_source > limits.max_connections
        {
            anyhow::bail!("{section} requires 1 <= max_connections_per_source <= max_connections");
        }
        Ok(Arc::new(Self { limits, inner: Mutex::default() }))
    }

    /// Admits one connection from `peer`, or names the cap that refuses it. `validated` says
    /// whether the peer has proven it receives at its address (always true after a TCP accept).
    pub(crate) fn admit(
        self: &Arc<Self>,
        peer: IpAddr,
        validated: bool,
    ) -> Result<ConnectionPermit, Refusal> {
        self.admit_source(crate::pre_auth::source_key(peer), validated)
    }

    fn admit_source(
        self: &Arc<Self>,
        source: String,
        validated: bool,
    ) -> Result<ConnectionPermit, Refusal> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.total >= self.limits.max_connections {
            return Err(Refusal::Total);
        }
        let slots = inner.sources.get(&source).copied().unwrap_or_default();
        let unvalidated_cap =
            MAX_UNVALIDATED_PER_SOURCE.min(self.limits.max_connections_per_source);
        // A spoofed source never completes validation, so it can hold at most
        // `MAX_UNVALIDATED_PER_SOURCE` unvalidated slots per address and only while the listener
        // is less than half full.
        if !validated
            && (slots.unvalidated >= unvalidated_cap
                || inner.total.saturating_mul(2) >= self.limits.max_connections)
        {
            return Err(Refusal::Unvalidated);
        }
        if slots.held >= self.limits.max_connections_per_source {
            return Err(Refusal::Source);
        }
        inner.sources.insert(
            source.clone(),
            SourceSlots {
                held: slots.held.saturating_add(1),
                unvalidated: if validated {
                    slots.unvalidated
                } else {
                    slots.unvalidated.saturating_add(1)
                },
            },
        );
        inner.total = inner.total.saturating_add(1);
        Ok(ConnectionPermit {
            admission: Arc::clone(self),
            source,
            validated: AtomicBool::new(validated),
        })
    }

    fn release(&self, source: &str, was_validated: bool) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let remaining = match inner.sources.get_mut(source) {
            Some(slots) => {
                slots.held = slots.held.saturating_sub(1);
                if !was_validated {
                    slots.unvalidated = slots.unvalidated.saturating_sub(1);
                }
                slots.held
            }
            None => return,
        };
        if remaining == 0 {
            inner.sources.remove(source);
        }
        inner.total = inner.total.saturating_sub(1);
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let was_validated = self.validated.load(Ordering::Acquire);
        self.admission.release(&self.source, was_validated);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_refuse_new_connections_and_dropped_permits_free_their_slots() {
        let admission = ConnectionAdmission::tcp_tls(GatewayTcpTlsLimits {
            max_connections: 3,
            max_connections_per_source: 2,
        })
        .expect("test: valid limits");
        let a1 = admission.admit_source("a".to_owned(), true).expect("test: first from a");
        let a2 = admission.admit_source("a".to_owned(), true).expect("test: second from a");
        assert_eq!(
            admission.admit_source("a".to_owned(), true).err(),
            Some(Refusal::Source),
            "a third connection from one source must hit the source cap"
        );
        let b1 = admission
            .admit_source("b".to_owned(), true)
            .expect("test: other source still admitted");
        assert_eq!(
            admission.admit_source("c".to_owned(), true).err(),
            Some(Refusal::Total),
            "a new source must hit the total cap once it is full"
        );
        drop(a1);
        let a3 = admission
            .admit_source("a".to_owned(), true)
            .expect("test: dropped permit frees a slot");
        drop((a2, a3, b1));
        let x1 = admission.admit_source("x".to_owned(), false).expect("test: idle listener");
        let x2 = admission.admit_source("x".to_owned(), true).expect("test: validated source");
        assert_eq!(
            admission.admit_source("y".to_owned(), false).err(),
            Some(Refusal::Unvalidated),
            "a half-full listener must validate every new source first"
        );
        drop((x1, x2));
        let inner = admission.inner.lock().expect("test: lock");
        assert_eq!((inner.total, inner.sources.len()), (0, 0), "every slot must be released");
        for (total, source) in [(0, 0), (4, 0), (0, 4), (4, 5)] {
            assert!(
                ConnectionAdmission::tcp_tls(GatewayTcpTlsLimits {
                    max_connections: total,
                    max_connections_per_source: source,
                })
                .is_err(),
                "limits {total}/{source} must refuse startup"
            );
        }
    }

    #[test]
    fn unvalidated_per_source_cap_allows_nat_siblings_and_frees_slots_on_validation() {
        let admission = ConnectionAdmission::quic(GatewayQuicLimits {
            max_connections: 16,
            max_connections_per_source: 8,
        })
        .expect("test: valid quic limits");

        let mut nat_permits = Vec::new();
        for _ in 0..MAX_UNVALIDATED_PER_SOURCE {
            nat_permits.push(
                admission
                    .admit_source("nat".to_owned(), false)
                    .expect("test: nat sibling under unvalidated cap must be admitted"),
            );
        }
        assert_eq!(
            admission.admit_source("nat".to_owned(), false).err(),
            Some(Refusal::Unvalidated),
            "5th concurrent unvalidated handshake from the same source must hit unvalidated cap"
        );

        for permit in &nat_permits {
            permit.mark_validated();
        }

        for _ in MAX_UNVALIDATED_PER_SOURCE..8 {
            let extra = admission
                .admit_source("nat".to_owned(), false)
                .expect("test: post-validation sibling must be admitted");
            extra.mark_validated();
            nat_permits.push(extra);
        }
        assert_eq!(
            admission.admit_source("nat".to_owned(), true).err(),
            Some(Refusal::Source),
            "9th connection from same source must still hit max_connections_per_source"
        );

        assert_eq!(
            admission.admit_source("other".to_owned(), false).err(),
            Some(Refusal::Unvalidated),
            "once total * 2 >= max_connections, every unvalidated handshake must validate first"
        );

        drop(nat_permits);
        let inner = admission.inner.lock().expect("test: lock");
        assert_eq!((inner.total, inner.sources.len()), (0, 0), "every slot must be released");
    }
}
