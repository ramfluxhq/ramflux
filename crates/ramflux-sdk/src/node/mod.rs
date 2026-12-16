// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Daemon-level client node discovery and endpoint selection.
use crate::prelude::*;
use ramflux_protocol::{WellKnownClientRecord, verify_client_discovery_record};
use serde::{Deserialize, Serialize};
mod discovery;
pub(crate) mod probe;
pub use probe::{GatewayProbe, probe_gateway_pre_account};
mod profile;
mod store;
pub(crate) use discovery::{
    discovery_origin, fetch_builtin_key_rotation, fetch_client_record,
    fetch_client_record_with_ca, fetch_node_client_record, forget_node_client_record,
};
pub use profile::{NodeGateway, NodePinSource, NodeProfile, NodeRelay};
pub(crate) use store::{NodeStore, PendingNode};
pub(crate) const NODE_RETRY_AFTER_MS: u64 = 5_000;
pub(crate) async fn resolve_node_addr(addr: &str) -> Result<SocketAddr, SdkError> {
    let resolved = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(addr))
        .await
        .map_err(|_| SdkError::NodeUnreachable {
            retry_after_ms: NODE_RETRY_AFTER_MS,
            source: Box::new(node_error("node DNS lookup timed out")),
        })?
        .map_err(|error| SdkError::NodeUnreachable {
            retry_after_ms: NODE_RETRY_AFTER_MS,
            source: Box::new(error.into()),
        })?;
    resolved.into_iter().next().ok_or_else(|| SdkError::NodeUnreachable {
        retry_after_ms: NODE_RETRY_AFTER_MS,
        source: Box::new(node_error("node address has no resolved addresses")),
    })
}

pub(crate) fn node_error(message: &str) -> SdkError {
    SdkError::LocalBus(message.to_owned())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::DISCOVERY_CLIENT;
