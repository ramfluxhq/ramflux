// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]

use crate::{
    FEDERATION_BAD_NODE_ADVISORY_KEY, FEDERATION_DISCOVERY_PIN_KEY,
    FEDERATION_HANDSHAKE_REPLAY_KEY, FEDERATION_INBOUND_FORWARD_SEEN_TABLE,
    FEDERATION_INVITATION_STATE_KEY, FEDERATION_LIFECYCLE_TOMBSTONE_KEY,
    FEDERATION_NEGOTIATED_CAPABILITIES_KEY, FEDERATION_NODE_SIGNING_SEED_KEY,
    FEDERATION_OUTBOUND_SPOOL_TABLE, FEDERATION_ROUTE_STATE_KEY, FEDERATION_STATE_TABLE,
    FederationTrustState, NodeCoreError, load_snapshot, open_redb_with_table, save_snapshot,
};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const INBOUND_FORWARD_ATTEMPT_LEASE_SECONDS: u64 = 20;

mod attachment_authority;
pub use attachment_authority::{AuthorityHistory, MAX_AUTHORITY_NODES};
#[cfg(test)]
pub(crate) type DurableIngressSnapshot = (u64, [u8; 32], u64, u64, u64, u64);

mod dead_letters;
mod ingress_limits;
mod retention;
pub use dead_letters::FederationOutboundDeadLetter;
pub use ingress_limits::FederationIngressLimits;

pub struct FederationRedbStore {
    db: redb::Database,
    foreign_authority_writes: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    path: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationOutboundSpoolEntry {
    pub peer_node_id: String,
    pub seq: u64,
    pub forward: crate::FederatedEnvelopeForwardRequest,
    pub enqueued_at: u64,
    pub attempt_count: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FederationInboundForwardSeenRecord {
    pub seen_key: String,
    pub source_node_id: String,
    pub target_node_id: String,
    pub source_device_id: String,
    pub envelope_id: String,
    pub target_delivery_id: String,
    pub seen_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub state: FederationInboundForwardSeenState,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FederationInboundForwardSeenState {
    Pending {
        attempt_id: String,
        lease_until: u64,
    },
    #[default]
    Committed,
}

enum InboundForwardAdmission {
    Acquired { attempt_id: String },
    Pending,
    Committed,
}

impl FederationRedbStore {
    /// Committed inbound forward seen rows (test-support observation only).
    ///
    /// # Errors
    /// Returns an error when the redb read transaction or table cannot be opened.
    #[cfg(any(test, feature = "test-support"))]
    pub fn inbound_forward_seen_count(&self) -> Result<u64, NodeCoreError> {
        use redb::ReadableTableMetadata;
        let txn = self.db.begin_read().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        txn.open_table(FEDERATION_INBOUND_FORWARD_SEEN_TABLE)
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?
            .len()
            .map_err(|error| NodeCoreError::Redb(error.to_string()))
    }

    #[cfg(test)]
    pub(crate) fn durable_ingress_snapshot(&self) -> Result<DurableIngressSnapshot, NodeCoreError> {
        use redb::ReadableTableMetadata;
        const FEDERATION_FOREIGN_FENCES: TableDefinition<&str, &[u8]> =
            TableDefinition::new("federation_foreign_set_fences_v1");
        const FEDERATION_FOREIGN_SETS: TableDefinition<&str, &[u8]> =
            TableDefinition::new("federation_foreign_full_sets_v1");
        const FEDERATION_NEW_ROOT_BUDGET: TableDefinition<&str, &[u8]> =
            TableDefinition::new("federation_new_root_budget_v1");
        let txn = self.db.begin_read().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let redb_contents =
            fs::read(&self.path).map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let redb_bytes = u64::try_from(redb_contents.len())
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let redb_digest =
            ramflux_crypto::blake3_256("ramflux.test.durable_ingress_snapshot.v1", &redb_contents);
        let spool = txn
            .open_table(FEDERATION_OUTBOUND_SPOOL_TABLE)
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?
            .len()
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let seen = txn
            .open_table(FEDERATION_INBOUND_FORWARD_SEEN_TABLE)
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?
            .len()
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let fences = txn
            .open_table(FEDERATION_FOREIGN_FENCES)
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let fence_count = fences.len().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        drop(fences);
        let sets = txn
            .open_table(FEDERATION_FOREIGN_SETS)
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let set_count = sets.len().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let budget_count = match txn.open_table(FEDERATION_NEW_ROOT_BUDGET) {
            Ok(budget) => budget.len().map_err(|error| NodeCoreError::Redb(error.to_string()))?,
            Err(redb::TableError::TableDoesNotExist(_)) => 0,
            Err(error) => return Err(NodeCoreError::Redb(error.to_string())),
        };
        Ok((
            redb_bytes,
            redb_digest,
            spool,
            seen,
            fence_count.saturating_add(set_count),
            budget_count.saturating_add(self.foreign_authority_write_count()),
        ))
    }

    /// Successful per-root authority transactions; unchanged forwards do not rewrite a head.
    #[must_use]
    pub fn foreign_authority_write_count(&self) -> u64 {
        self.foreign_authority_writes.load(std::sync::atomic::Ordering::Relaxed)
    }
    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, NodeCoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|source| NodeCoreError::StoreDirectory {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let db = crate::redb_open::create_bounded(
            &path,
            crate::redb_open::DEFAULT_SERVICE_REDB_CACHE_MIB,
        )
        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        crate::foreign_device_store::validate(&db)?;
        let write_txn =
            db.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        write_txn
            .open_table(FEDERATION_STATE_TABLE)
            .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        {
            let _table = write_txn
                .open_table(FEDERATION_OUTBOUND_SPOOL_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        }
        {
            let _table = write_txn
                .open_table(FEDERATION_INBOUND_FORWARD_SEEN_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        }
        write_txn.commit().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        crate::foreign_device_store::initialize(
            &db,
            crate::foreign_device_store::Namespace::Federation,
        )?;
        let store = Self {
            db,
            foreign_authority_writes: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            path,
        };
        store.initialize_dead_letters()?;
        store.initialize_attachment_authority()?;
        Ok(store)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn save_state(&self, state: &FederationTrustState) -> Result<(), NodeCoreError> {
        save_snapshot(
            &self.db,
            FEDERATION_STATE_TABLE,
            FEDERATION_ROUTE_STATE_KEY,
            &state.routes_by_node,
        )?;
        save_snapshot(
            &self.db,
            FEDERATION_STATE_TABLE,
            FEDERATION_BAD_NODE_ADVISORY_KEY,
            &state.advisories_by_id,
        )?;
        save_snapshot(
            &self.db,
            FEDERATION_STATE_TABLE,
            FEDERATION_LIFECYCLE_TOMBSTONE_KEY,
            &state.lifecycle_tombstones_by_target,
        )?;
        save_snapshot(
            &self.db,
            FEDERATION_STATE_TABLE,
            FEDERATION_INVITATION_STATE_KEY,
            &state.invitations_by_id,
        )?;
        save_snapshot(
            &self.db,
            FEDERATION_STATE_TABLE,
            FEDERATION_NEGOTIATED_CAPABILITIES_KEY,
            &state.negotiated_capabilities_by_node,
        )?;
        save_snapshot(
            &self.db,
            FEDERATION_STATE_TABLE,
            FEDERATION_HANDSHAKE_REPLAY_KEY,
            &state.seen_handshakes,
        )?;
        save_snapshot(
            &self.db,
            FEDERATION_STATE_TABLE,
            FEDERATION_DISCOVERY_PIN_KEY,
            &state.discovery_pins_by_node,
        )?;
        let txn = self.db.begin_write().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        txn.open_table(FEDERATION_STATE_TABLE)
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?
            .remove(FEDERATION_NODE_SIGNING_SEED_KEY)
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        txn.commit().map_err(|error| NodeCoreError::Redb(error.to_string()))
    }

    /// # Errors
    /// Compact retired secret pages during offline startup migration, before sharing the store.
    pub fn compact_migrated_secrets(&mut self) -> Result<(), NodeCoreError> {
        self.db.compact().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when the persisted federation state cannot be read.
    pub fn load_state(&self) -> Result<Option<FederationTrustState>, NodeCoreError> {
        let routes_by_node: Option<_> =
            load_snapshot(&self.db, FEDERATION_STATE_TABLE, FEDERATION_ROUTE_STATE_KEY)?;
        let node_signing_seed: Option<Option<[u8; 32]>> =
            load_snapshot(&self.db, FEDERATION_STATE_TABLE, FEDERATION_NODE_SIGNING_SEED_KEY)?;
        if routes_by_node.is_none() && node_signing_seed.is_none() {
            return Ok(None);
        }
        Ok(Some(FederationTrustState {
            routes_by_node: routes_by_node.unwrap_or_default(),
            advisories_by_id: load_snapshot(
                &self.db,
                FEDERATION_STATE_TABLE,
                FEDERATION_BAD_NODE_ADVISORY_KEY,
            )?
            .unwrap_or_default(),
            lifecycle_tombstones_by_target: load_snapshot(
                &self.db,
                FEDERATION_STATE_TABLE,
                FEDERATION_LIFECYCLE_TOMBSTONE_KEY,
            )?
            .unwrap_or_default(),
            invitations_by_id: load_snapshot(
                &self.db,
                FEDERATION_STATE_TABLE,
                FEDERATION_INVITATION_STATE_KEY,
            )?
            .unwrap_or_default(),
            negotiated_capabilities_by_node: load_snapshot(
                &self.db,
                FEDERATION_STATE_TABLE,
                FEDERATION_NEGOTIATED_CAPABILITIES_KEY,
            )?
            .unwrap_or_default(),
            seen_handshakes: load_snapshot(
                &self.db,
                FEDERATION_STATE_TABLE,
                FEDERATION_HANDSHAKE_REPLAY_KEY,
            )?
            .unwrap_or_default(),
            discovery_pins_by_node: load_snapshot(
                &self.db,
                FEDERATION_STATE_TABLE,
                FEDERATION_DISCOVERY_PIN_KEY,
            )?
            .unwrap_or_default(),
            node_signing_seed: node_signing_seed.unwrap_or_default(),
        }))
    }

    /// # Errors
    /// Returns an error when the outbound spool entry cannot be persisted.
    pub fn spool_outbound_forward(
        &self,
        peer_node_id: &str,
        forward: &crate::FederatedEnvelopeForwardRequest,
        enqueued_at: u64,
        ttl_seconds: u64,
    ) -> Result<FederationOutboundSpoolEntry, NodeCoreError> {
        ramflux_protocol::ephemeral::require_durable(&forward.envelope)?;
        let write_txn =
            self.db.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let entry = {
            let table = write_txn
                .open_table(FEDERATION_OUTBOUND_SPOOL_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let seq = next_spool_seq_in_table(&table, peer_node_id)?;
            FederationOutboundSpoolEntry {
                peer_node_id: peer_node_id.to_owned(),
                seq,
                forward: forward.clone(),
                enqueued_at,
                attempt_count: 0,
                expires_at: enqueued_at.saturating_add(ttl_seconds.min(604_800)).min(
                    u64::try_from(
                        forward
                            .envelope
                            .created_at
                            .saturating_add(i64::from(forward.envelope.ttl.min(604_800))),
                    )
                    .unwrap_or(0),
                ),
            }
        };
        let bytes = serialize_spool_entry(&entry)?;
        let key = outbound_spool_key(peer_node_id, entry.seq);
        {
            let mut table = write_txn
                .open_table(FEDERATION_OUTBOUND_SPOOL_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            table
                .insert(key.as_str(), bytes.as_slice())
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        }
        write_txn.commit().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        Ok(entry)
    }

    /// # Errors
    /// Returns an error when pending outbound spool entries cannot be read.
    pub fn list_pending_for_peer(
        &self,
        peer_node_id: &str,
        limit: usize,
    ) -> Result<Vec<FederationOutboundSpoolEntry>, NodeCoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let prefix = outbound_spool_key_prefix(peer_node_id);
        let read_txn =
            self.db.begin_read().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let table = read_txn
            .open_table(FEDERATION_OUTBOUND_SPOOL_TABLE)
            .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let mut entries = Vec::new();
        for entry in table.iter().map_err(|source| NodeCoreError::Redb(source.to_string()))? {
            let (key, value) = entry.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            if !key.value().starts_with(&prefix) {
                continue;
            }
            entries.push(deserialize_spool_entry(value.value())?);
            if entries.len() == limit {
                break;
            }
        }
        entries.sort_by_key(|entry| entry.seq);
        Ok(entries)
    }

    /// # Errors
    /// Returns an error when pending outbound spool entries cannot be read.
    pub fn list_pending_outbound(
        &self,
        limit: usize,
    ) -> Result<Vec<FederationOutboundSpoolEntry>, NodeCoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let read_txn =
            self.db.begin_read().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let table = read_txn
            .open_table(FEDERATION_OUTBOUND_SPOOL_TABLE)
            .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        collect_fair_outbound_batch(&table, limit)
    }

    /// # Errors
    /// Returns an error when the outbound spool entry cannot be deleted.
    pub fn mark_outbound_delivered(
        &self,
        peer_node_id: &str,
        seq: u64,
    ) -> Result<(), NodeCoreError> {
        let key = outbound_spool_key(peer_node_id, seq);
        let write_txn =
            self.db.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        {
            let mut table = write_txn
                .open_table(FEDERATION_OUTBOUND_SPOOL_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let _removed = table
                .remove(key.as_str())
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        }
        write_txn.commit().map_err(|source| NodeCoreError::Redb(source.to_string()))
    }

    /// # Errors
    /// Returns an error when the outbound spool attempt counter cannot be updated.
    pub fn record_outbound_attempt(
        &self,
        peer_node_id: &str,
        seq: u64,
    ) -> Result<(), NodeCoreError> {
        let key = outbound_spool_key(peer_node_id, seq);
        let write_txn =
            self.db.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        {
            let mut table = write_txn
                .open_table(FEDERATION_OUTBOUND_SPOOL_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let mut entry = {
                let Some(current) = table
                    .get(key.as_str())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?
                else {
                    return Ok(());
                };
                deserialize_spool_entry(current.value())?
            };
            entry.attempt_count = entry.attempt_count.saturating_add(1);
            let bytes = serialize_spool_entry(&entry)?;
            table
                .insert(key.as_str(), bytes.as_slice())
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        }
        write_txn.commit().map_err(|source| NodeCoreError::Redb(source.to_string()))
    }

    /// # Errors
    /// Returns an error when expired outbound spool entries cannot be removed.
    pub fn expire_outbound_spool(&self, now: u64) -> Result<usize, NodeCoreError> {
        let expired_keys = {
            let read_txn =
                self.db.begin_read().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let table = read_txn
                .open_table(FEDERATION_OUTBOUND_SPOOL_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let mut expired = Vec::new();
            for entry in table.iter().map_err(|source| NodeCoreError::Redb(source.to_string()))? {
                let (key, value) =
                    entry.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                let spool_entry = deserialize_spool_entry(value.value())?;
                if spool_entry.expires_at <= now {
                    expired.push(key.value().to_owned());
                }
            }
            expired
        };
        if expired_keys.is_empty() {
            return Ok(0);
        }
        let write_txn =
            self.db.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        {
            let mut table = write_txn
                .open_table(FEDERATION_OUTBOUND_SPOOL_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            for key in &expired_keys {
                table
                    .remove(key.as_str())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            }
        }
        write_txn.commit().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        Ok(expired_keys.len())
    }

    /// # Errors
    /// Returns an error when the inbound replay projection cannot be read or written.
    pub fn accept_inbound_forward_once(
        &self,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        request: &crate::FederatedEnvelopeForwardRequest,
        now: u64,
    ) -> Result<bool, NodeCoreError> {
        ramflux_protocol::ephemeral::require_durable(&request.envelope)?;
        let InboundForwardAdmission::Acquired { attempt_id } = self.begin_inbound_forward(
            source,
            request,
            now,
            INBOUND_FORWARD_ATTEMPT_LEASE_SECONDS,
        )?
        else {
            return Ok(false);
        };
        self.finish_inbound_forward_attempt(source, request, &attempt_id, true)?;
        Ok(true)
    }

    fn begin_inbound_forward(
        &self,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        request: &crate::FederatedEnvelopeForwardRequest,
        now: u64,
        attempt_lease_seconds: u64,
    ) -> Result<InboundForwardAdmission, NodeCoreError> {
        ramflux_protocol::ephemeral::require_durable(&request.envelope)?;
        let expires_at = inbound_forward_expires_at(request)?;
        if expires_at <= now {
            return Err(NodeCoreError::TtlExpired {
                envelope_id: request.envelope.envelope_id.clone(),
            });
        }
        let (authority, authenticated) =
            crate::DeviceAuthKeyResponse::forwarded_envelope_source(&request.envelope)?;
        if source != &authenticated {
            return Err(NodeCoreError::ReplayGuard("forwarded source context mismatch".into()));
        }
        let seen_key = federated_forward_replay_key(source, request);
        let expired_keys = self.expired_inbound_forward_keys(now)?;
        // Native authority is already signature-verified above; the router owns its
        // live custody floors. Legacy senders retain their signed-set floor check.
        if let Some(record) = authority.signed_device_set.as_ref() {
            let observation = crate::foreign_device_store::observe_for_peer(
                &self.db,
                record,
                &request.source_node_id,
                now,
            )?;
            if observation.changed() {
                self.foreign_authority_writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            observation.admitted()?;
        }
        let write_txn =
            self.db.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;

        let admission = {
            let mut table = write_txn
                .open_table(FEDERATION_INBOUND_FORWARD_SEEN_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            for key in &expired_keys {
                table
                    .remove(key.as_str())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            }
            let existing = table
                .get(seen_key.as_str())
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?
                .map(|value| deserialize_inbound_forward_seen_record(value.value()))
                .transpose()?;
            match existing.map(|record| record.state) {
                Some(FederationInboundForwardSeenState::Committed) => {
                    InboundForwardAdmission::Committed
                }
                Some(FederationInboundForwardSeenState::Pending { lease_until, .. })
                    if lease_until > now =>
                {
                    InboundForwardAdmission::Pending
                }
                None | Some(FederationInboundForwardSeenState::Pending { .. }) => {
                    let attempt_id = inbound_forward_attempt_id(now);
                    let lease_until = now.saturating_add(attempt_lease_seconds).min(expires_at);
                    let record = FederationInboundForwardSeenRecord {
                        seen_key: seen_key.clone(),
                        source_node_id: request.source_node_id.clone(),
                        target_node_id: request.target_node_id.clone(),
                        source_device_id: request.envelope.source_device_id.clone(),
                        envelope_id: request.envelope.envelope_id.clone(),
                        target_delivery_id: request.envelope.target_delivery_id.clone(),
                        seen_at: now,
                        expires_at,
                        state: FederationInboundForwardSeenState::Pending {
                            attempt_id: attempt_id.clone(),
                            lease_until,
                        },
                    };
                    let bytes = serialize_inbound_forward_seen_record(&record)?;
                    table
                        .insert(seen_key.as_str(), bytes.as_slice())
                        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                    InboundForwardAdmission::Acquired { attempt_id }
                }
            }
        };
        write_txn.commit().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        Ok(admission)
    }

    fn finish_inbound_forward_attempt(
        &self,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        request: &crate::FederatedEnvelopeForwardRequest,
        attempt_id: &str,
        committed: bool,
    ) -> Result<(), NodeCoreError> {
        let seen_key = federated_forward_replay_key(source, request);
        let write_txn =
            self.db.begin_write().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        {
            let mut table = write_txn
                .open_table(FEDERATION_INBOUND_FORWARD_SEEN_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let existing = table
                .get(seen_key.as_str())
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?
                .map(|value| deserialize_inbound_forward_seen_record(value.value()))
                .transpose()?;
            if let Some(mut record) = existing
                && matches!(
                    &record.state,
                    FederationInboundForwardSeenState::Pending {
                        attempt_id: current,
                        ..
                    } if current == attempt_id
                )
            {
                if committed {
                    record.state = FederationInboundForwardSeenState::Committed;
                    let bytes = serialize_inbound_forward_seen_record(&record)?;
                    table
                        .insert(seen_key.as_str(), bytes.as_slice())
                        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                } else {
                    table
                        .remove(seen_key.as_str())
                        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                }
            }
        }
        write_txn.commit().map_err(|source| NodeCoreError::Redb(source.to_string()))
    }

    /// Delivers an inbound forward once and retains its replay record only after router commit.
    ///
    /// `Ok(None)` means a previously committed forward was deduplicated.
    ///
    /// # Errors
    /// Returns an error when replay state or local router delivery fails.
    pub fn deliver_inbound_forward_once<F>(
        &self,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        request: &crate::FederatedEnvelopeForwardRequest,
        now: u64,
        deliver: F,
    ) -> Result<Option<crate::EnvelopeSubmitResponse>, NodeCoreError>
    where
        F: FnOnce() -> Result<crate::EnvelopeSubmitResponse, NodeCoreError>,
    {
        ramflux_protocol::ephemeral::require_durable(&request.envelope)?;
        self.deliver_inbound_forward_once_with_lease(
            source,
            request,
            now,
            INBOUND_FORWARD_ATTEMPT_LEASE_SECONDS,
            deliver,
        )
    }

    /// # Errors
    /// Returns an error when admission, delivery, or the durable outcome update fails.
    pub fn deliver_inbound_forward_once_with_lease<F>(
        &self,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        request: &crate::FederatedEnvelopeForwardRequest,
        now: u64,
        attempt_lease_seconds: u64,
        deliver: F,
    ) -> Result<Option<crate::EnvelopeSubmitResponse>, NodeCoreError>
    where
        F: FnOnce() -> Result<crate::EnvelopeSubmitResponse, NodeCoreError>,
    {
        ramflux_protocol::ephemeral::require_durable(&request.envelope)?;
        let attempt_id =
            match self.begin_inbound_forward(source, request, now, attempt_lease_seconds)? {
                InboundForwardAdmission::Committed => return Ok(None),
                InboundForwardAdmission::Pending => {
                    return Ok(Some(inbound_forward_in_progress_response(request)));
                }
                InboundForwardAdmission::Acquired { attempt_id } => attempt_id,
            };
        let delivery = match deliver() {
            Ok(delivery) => delivery,
            Err(error) => {
                self.finish_inbound_forward_attempt(source, request, &attempt_id, false)?;
                return Err(error);
            }
        };
        let committed = matches!(
            delivery.outcome.as_str(),
            "online" | "offline_queued" | "duplicate_federated_forward"
        );
        self.finish_inbound_forward_attempt(source, request, &attempt_id, committed)?;
        Ok(Some(delivery))
    }

    /// True when this tuple already has a committed receipt that is still inside its TTL.
    /// An expired row is not a receipt. An expired forward is an error, matching delivery.
    ///
    /// # Errors
    /// Returns [`NodeCoreError::TtlExpired`] when the forward itself has expired, and a
    /// storage error when the seen table cannot be read.
    pub fn inbound_forward_committed(
        &self,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        request: &crate::FederatedEnvelopeForwardRequest,
        now: u64,
    ) -> Result<bool, NodeCoreError> {
        ramflux_protocol::ephemeral::require_durable(&request.envelope)?;
        let expires_at = inbound_forward_expires_at(request)?;
        if expires_at <= now {
            return Err(NodeCoreError::TtlExpired {
                envelope_id: request.envelope.envelope_id.clone(),
            });
        }
        let seen_key = federated_forward_replay_key(source, request);
        let read_txn =
            self.db.begin_read().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let table = read_txn
            .open_table(FEDERATION_INBOUND_FORWARD_SEEN_TABLE)
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let record = table
            .get(seen_key.as_str())
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?
            .map(|value| deserialize_inbound_forward_seen_record(value.value()))
            .transpose()?;
        Ok(matches!(
            record,
            Some(record)
                if matches!(record.state, FederationInboundForwardSeenState::Committed)
                    && record.expires_at > now
        ))
    }

    /// Replay tuple shared by the delivery reservation and the durable seen row.
    #[must_use]
    pub fn inbound_replay_tuple(
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        request: &crate::FederatedEnvelopeForwardRequest,
    ) -> String {
        federated_forward_replay_key(source, request)
    }

    fn expired_inbound_forward_keys(&self, now: u64) -> Result<Vec<String>, NodeCoreError> {
        let read_txn =
            self.db.begin_read().map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let table = read_txn
            .open_table(FEDERATION_INBOUND_FORWARD_SEEN_TABLE)
            .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let mut expired = Vec::new();
        for entry in table.iter().map_err(|source| NodeCoreError::Redb(source.to_string()))? {
            let (key, value) = entry.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            let record = deserialize_inbound_forward_seen_record(value.value())?;
            if record.expires_at <= now {
                expired.push(key.value().to_owned());
            }
        }
        Ok(expired)
    }
}

fn inbound_forward_attempt_id(now: u64) -> String {
    static NEXT_ATTEMPT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let sequence = NEXT_ATTEMPT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos =
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_nanos());
    format!("{now:020}-{}-{nanos:032}-{sequence:020}", std::process::id())
}

fn inbound_forward_in_progress_response(
    request: &crate::FederatedEnvelopeForwardRequest,
) -> crate::EnvelopeSubmitResponse {
    crate::EnvelopeSubmitResponse {
        migration_refusal: None,
        outcome: "forward_in_progress".to_owned(),
        target_delivery_id: request.envelope.target_delivery_id.clone(),
        inbox_seq: None,
        cursor: None,
        nack: None,
    }
}

#[must_use]
pub fn federated_forward_replay_key(
    source: &ramflux_crypto::RootQualifiedDeviceRef,
    request: &crate::FederatedEnvelopeForwardRequest,
) -> String {
    let parts = [
        "v2".to_owned(),
        inbound_key_part(&request.source_node_id),
        inbound_key_part(&request.target_node_id),
        inbound_key_part(source.storage_key()),
        inbound_key_part(&request.envelope.envelope_id),
        inbound_key_part(&request.envelope.target_delivery_id),
    ];
    parts.join("|")
}

fn inbound_key_part(value: &str) -> String {
    format!("{:08}:{}", value.len(), value)
}

fn inbound_forward_expires_at(
    request: &crate::FederatedEnvelopeForwardRequest,
) -> Result<u64, NodeCoreError> {
    let created_at = u64::try_from(request.envelope.created_at).map_err(|_| {
        NodeCoreError::TtlExpired { envelope_id: request.envelope.envelope_id.clone() }
    })?;
    Ok(created_at.saturating_add(u64::from(request.envelope.ttl)))
}

fn next_spool_seq_in_table(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    peer_node_id: &str,
) -> Result<u64, NodeCoreError> {
    let prefix = outbound_spool_key_prefix(peer_node_id);
    let mut max_seq = 0_u64;
    for entry in table.iter().map_err(|source| NodeCoreError::Redb(source.to_string()))? {
        let (key, _value) = entry.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let key = key.value();
        if let Some(seq) = key.strip_prefix(&prefix).and_then(|suffix| suffix.parse().ok()) {
            max_seq = max_seq.max(seq);
        }
    }
    Ok(max_seq.saturating_add(1))
}

fn outbound_spool_key(peer_node_id: &str, seq: u64) -> String {
    format!("{}{:020}", outbound_spool_key_prefix(peer_node_id), seq)
}

struct PeerSpoolCursor {
    last_key: String,
    next_peer: String,
    entries: std::collections::VecDeque<FederationOutboundSpoolEntry>,
    done: bool,
}

fn collect_fair_outbound_batch(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    limit: usize,
) -> Result<Vec<FederationOutboundSpoolEntry>, NodeCoreError> {
    let mut peers = discover_outbound_peers(table, limit)?;
    let fetched = fill_outbound_peers(table, &mut peers, limit)?;
    Ok(interleave_outbound_peers(&mut peers, limit, fetched))
}

fn discover_outbound_peers(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    limit: usize,
) -> Result<Vec<PeerSpoolCursor>, NodeCoreError> {
    let mut peers: Vec<PeerSpoolCursor> = Vec::new();
    let mut cursor = String::new();
    while peers.len() < limit {
        let mut range = table
            .range::<&str>(cursor.as_str()..)
            .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let Some(first) = range.next() else {
            break;
        };
        let (key, value) = first.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
        let key_str = key.value().to_owned();
        let entry = deserialize_spool_entry(value.value())?;
        let next_peer = outbound_spool_key_next_peer(&entry.peer_node_id);
        let done = key_str >= next_peer;
        let mut queue = std::collections::VecDeque::new();
        queue.push_back(entry);
        peers.push(PeerSpoolCursor {
            last_key: key_str.clone(),
            next_peer: next_peer.clone(),
            entries: queue,
            done,
        });
        if key_str >= next_peer {
            break;
        }
        cursor = next_peer;
    }
    Ok(peers)
}

fn fill_outbound_peers(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    peers: &mut [PeerSpoolCursor],
    limit: usize,
) -> Result<usize, NodeCoreError> {
    let mut fetched = peers.len();
    while fetched < limit {
        let active_peers = peers.iter().filter(|peer| !peer.done).count();
        if active_peers == 0 {
            break;
        }
        let chunk = (limit - fetched).div_ceil(active_peers).max(1);
        let mut progressed = false;
        for peer in &mut *peers {
            if fetched >= limit {
                break;
            }
            if peer.done {
                continue;
            }
            let take_count = chunk.min(limit - fetched);
            let mut count = 0_usize;
            let range = table
                .range::<&str>((
                    std::ops::Bound::Excluded(peer.last_key.as_str()),
                    std::ops::Bound::Excluded(peer.next_peer.as_str()),
                ))
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            for row in range.take(take_count) {
                let (key, value) = row.map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                peer.last_key = key.value().to_owned();
                peer.entries.push_back(deserialize_spool_entry(value.value())?);
                fetched += 1;
                count += 1;
                progressed = true;
            }
            if count < take_count {
                peer.done = true;
            }
        }
        if !progressed {
            break;
        }
    }
    Ok(fetched)
}

fn interleave_outbound_peers(
    peers: &mut [PeerSpoolCursor],
    limit: usize,
    fetched: usize,
) -> Vec<FederationOutboundSpoolEntry> {
    let mut entries = Vec::with_capacity(fetched.min(limit));
    while entries.len() < limit {
        let mut progressed = false;
        for peer in &mut *peers {
            if entries.len() >= limit {
                break;
            }
            if let Some(entry) = peer.entries.pop_front() {
                entries.push(entry);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    entries
}

fn outbound_spool_key_prefix(peer_node_id: &str) -> String {
    format!("{:08}:{}:", peer_node_id.len(), peer_node_id)
}

fn outbound_spool_key_next_peer(peer_node_id: &str) -> String {
    format!("{:08}:{};", peer_node_id.len(), peer_node_id)
}

fn serialize_spool_entry(entry: &FederationOutboundSpoolEntry) -> Result<Vec<u8>, NodeCoreError> {
    serde_json::to_vec(entry)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))
}

fn deserialize_spool_entry(bytes: &[u8]) -> Result<FederationOutboundSpoolEntry, NodeCoreError> {
    serde_json::from_slice(bytes)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))
}

fn serialize_inbound_forward_seen_record(
    record: &FederationInboundForwardSeenRecord,
) -> Result<Vec<u8>, NodeCoreError> {
    serde_json::to_vec(record)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))
}

fn deserialize_inbound_forward_seen_record(
    bytes: &[u8],
) -> Result<FederationInboundForwardSeenRecord, NodeCoreError> {
    serde_json::from_slice(bytes)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))
}
