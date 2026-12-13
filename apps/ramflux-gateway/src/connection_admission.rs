// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Connection caps of one public listener (TCP-TLS or QUIC; each has its own). Admission runs
//! before the handshake; the returned permit holds the connection's slot until the connection
//! task drops it, on every exit path. Counters live in process memory only and are keyed by the
//! transport source key, never by a raw address.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use ramflux_node_core::{GatewayQuicLimits, GatewayTcpTlsLimits};

/// Why a connection was not admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Total,
    Source,
    /// The source address is not validated yet and the listener is under pressure (its source
    /// already holds a connection, or half the total is held): validate it first (QUIC Retry).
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

#[derive(Default)]
struct Inner {
    total: u32,
    // Bounded by `limits.max_connections`: an entry exists only while it holds a permit.
    sources: HashMap<String, u32>,
}

/// One admitted connection; dropping it frees the total and the source slot.
pub(crate) struct ConnectionPermit {
    admission: Arc<ConnectionAdmission>,
    source: String,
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
        let held = inner.sources.get(&source).copied().unwrap_or(0);
        // A spoofed source never completes validation, so it can hold at most one slot per
        // address and only while the listener is less than half full.
        if !validated && (held > 0 || inner.total.saturating_mul(2) >= self.limits.max_connections)
        {
            return Err(Refusal::Unvalidated);
        }
        if held >= self.limits.max_connections_per_source {
            return Err(Refusal::Source);
        }
        inner.sources.insert(source.clone(), held.saturating_add(1));
        inner.total = inner.total.saturating_add(1);
        Ok(ConnectionPermit { admission: Arc::clone(self), source })
    }

    fn release(&self, source: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let remaining = match inner.sources.get_mut(source) {
            Some(held) => {
                *held = held.saturating_sub(1);
                *held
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
        self.admission.release(&self.source);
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
        assert_eq!(
            admission.admit_source("x".to_owned(), false).err(),
            Some(Refusal::Unvalidated),
            "an unvalidated source that already holds a slot must validate first"
        );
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
}
