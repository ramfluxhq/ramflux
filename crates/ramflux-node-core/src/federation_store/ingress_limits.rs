// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Operator record of the federation ingress limits, one row of the federation state table.
use super::{FEDERATION_STATE_TABLE, FederationRedbStore, NodeCoreError};
use serde::{Deserialize, Serialize};

const FEDERATION_INGRESS_LIMITS_KEY: &str = "ingress_limits";

/// Ingress limits an operator set for peer-node traffic. `None` means unlimited.
///
/// An absent row means the service defaults apply; a stored row replaces them whole.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FederationIngressLimits {
    /// Messages from one peer node to one local recipient per clock hour.
    #[serde(default)]
    pub peer_recipient_per_hour: Option<u64>,
    /// Envelope bytes from one peer node to one local recipient per clock hour.
    #[serde(default)]
    pub peer_recipient_bytes_per_hour: Option<u64>,
    /// Messages from all peer nodes to one local recipient per clock hour.
    #[serde(default)]
    pub recipient_per_hour: Option<u64>,
    /// Envelope bytes from all peer nodes to one local recipient per clock hour.
    #[serde(default)]
    pub recipient_bytes_per_hour: Option<u64>,
    /// Delivery attempts from one peer node per clock minute.
    #[serde(default)]
    pub peer_per_minute: Option<u64>,
    /// Envelope bytes from one peer node per clock hour.
    #[serde(default)]
    pub peer_bytes_per_hour: Option<u64>,
}

impl FederationRedbStore {
    /// Stores the operator ingress limit record, replacing any earlier one.
    ///
    /// # Errors
    /// Returns an error when the record cannot be serialized or committed.
    pub fn save_ingress_limits(
        &self,
        limits: &FederationIngressLimits,
    ) -> Result<(), NodeCoreError> {
        crate::save_snapshot(
            &self.db,
            FEDERATION_STATE_TABLE,
            FEDERATION_INGRESS_LIMITS_KEY,
            limits,
        )
    }

    /// Reads the operator ingress limit record; `None` when no operator has set one.
    ///
    /// # Errors
    /// Returns an error when the stored record cannot be read or decoded.
    pub fn load_ingress_limits(&self) -> Result<Option<FederationIngressLimits>, NodeCoreError> {
        crate::load_snapshot(&self.db, FEDERATION_STATE_TABLE, FEDERATION_INGRESS_LIMITS_KEY)
    }
}
