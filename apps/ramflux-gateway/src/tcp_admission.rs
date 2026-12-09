// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Connection caps of the public TCP-TLS listener. Admission runs right after `accept`, before
//! the TLS handshake; the returned permit holds the connection's slot until the connection task
//! drops it, on every exit path. Counters live in process memory only and are keyed by the
//! transport source key, never by a raw address.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use ramflux_node_core::GatewayTcpTlsLimits;

/// Which cap refused a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Total,
    Source,
}

/// Live TCP-TLS connections, in total and per source.
pub(crate) struct TcpAdmission {
    limits: GatewayTcpTlsLimits,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    total: u32,
    // Bounded by `limits.max_connections`: an entry exists only while it holds a permit.
    sources: HashMap<String, u32>,
}

/// One admitted connection; dropping it frees the total and the source slot.
pub(crate) struct TcpPermit {
    admission: Arc<TcpAdmission>,
    source: String,
}

impl TcpAdmission {
    /// # Errors
    /// Returns an error when a cap is zero or the source cap exceeds the total cap.
    pub(crate) fn new(limits: GatewayTcpTlsLimits) -> anyhow::Result<Arc<Self>> {
        if limits.max_connections == 0
            || limits.max_connections_per_source == 0
            || limits.max_connections_per_source > limits.max_connections
        {
            anyhow::bail!(
                "gateway.tcp_tls requires 1 <= max_connections_per_source <= max_connections"
            );
        }
        Ok(Arc::new(Self { limits, inner: Mutex::default() }))
    }

    /// Admits one connection from `peer`, or names the cap that refuses it.
    pub(crate) fn admit(self: &Arc<Self>, peer: IpAddr) -> Result<TcpPermit, Refusal> {
        self.admit_source(crate::pre_auth::source_key(peer))
    }

    fn admit_source(self: &Arc<Self>, source: String) -> Result<TcpPermit, Refusal> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.total >= self.limits.max_connections {
            return Err(Refusal::Total);
        }
        let held = inner.sources.get(&source).copied().unwrap_or(0);
        if held >= self.limits.max_connections_per_source {
            return Err(Refusal::Source);
        }
        inner.sources.insert(source.clone(), held.saturating_add(1));
        inner.total = inner.total.saturating_add(1);
        Ok(TcpPermit { admission: Arc::clone(self), source })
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

impl Drop for TcpPermit {
    fn drop(&mut self) {
        self.admission.release(&self.source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_refuse_new_connections_and_dropped_permits_free_their_slots() {
        let admission = TcpAdmission::new(GatewayTcpTlsLimits {
            max_connections: 3,
            max_connections_per_source: 2,
        })
        .expect("test: valid limits");
        let a1 = admission.admit_source("a".to_owned()).expect("test: first from a");
        let a2 = admission.admit_source("a".to_owned()).expect("test: second from a");
        assert_eq!(
            admission.admit_source("a".to_owned()).err(),
            Some(Refusal::Source),
            "a third connection from one source must hit the source cap"
        );
        let b1 = admission.admit_source("b".to_owned()).expect("test: other source still admitted");
        assert_eq!(
            admission.admit_source("c".to_owned()).err(),
            Some(Refusal::Total),
            "a new source must hit the total cap once it is full"
        );
        drop(a1);
        let a3 = admission.admit_source("a".to_owned()).expect("test: dropped permit frees a slot");
        drop((a2, a3, b1));
        let inner = admission.inner.lock().expect("test: lock");
        assert_eq!((inner.total, inner.sources.len()), (0, 0), "every slot must be released");
        for (total, source) in [(0, 0), (4, 0), (0, 4), (4, 5)] {
            assert!(
                TcpAdmission::new(GatewayTcpTlsLimits {
                    max_connections: total,
                    max_connections_per_source: source,
                })
                .is_err(),
                "limits {total}/{source} must refuse startup"
            );
        }
    }
}
