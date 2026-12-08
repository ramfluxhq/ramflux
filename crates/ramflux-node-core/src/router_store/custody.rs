// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Permanent node-key history, native prekeys and registration evidence, indexed individually in
//! redb.
use super::{
    BTreeMap, NodeCoreError, Read, ReadableDatabase, ReadableTable, RouterRedbStore,
    TableDefinition,
};
use ramflux_crypto::custody::{NodeKeyBinding, VerifiedNodeRecord, verify_node_identity_record};
use ramflux_protocol::custody::{Envelope, NodeIdentityRecord};
const HISTORY: TableDefinition<&str, &[u8]> = TableDefinition::new("custody_node_history_v1");
const HEADS: TableDefinition<&str, &str> = TableDefinition::new("custody_node_heads_v1");
const BINDINGS: TableDefinition<&str, &[u8]> = TableDefinition::new("custody_node_key_bindings_v1");
const PREKEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("custody_prekeys_v3");
/// Registration evidence of a device (`custody_registered_v1`): the delivery id and the time.
const REGISTERED: TableDefinition<&str, &[u8]> = TableDefinition::new("custody_registered_v1");
fn error(e: impl std::fmt::Display) -> NodeCoreError {
    NodeCoreError::Redb(e.to_string())
}
impl RouterRedbStore {
    /// Persist an authenticated node head and permanent history/key-id indexes atomically.
    /// # Errors
    /// Rejects rollback, rebindings, missing historical predecessors and database failures.
    pub fn observe_custody_node(
        &self,
        node: &VerifiedNodeRecord,
        now: u64,
    ) -> Result<(), NodeCoreError> {
        let tx = self.begin_write().map_err(error)?;
        {
            let mut heads = tx.open_table(HEADS).map_err(error)?;
            let mut history = tx.open_table(HISTORY).map_err(error)?;
            let mut keys = tx.open_table(BINDINGS).map_err(error)?;
            let body = &node.envelope().body;
            let old_hash =
                heads.get(body.node_id.as_str()).map_err(error)?.map(|v| v.value().to_string());
            let entries: Vec<_> = node.key_bindings().collect();
            let mut known = BTreeMap::new();
            let mut publics = BTreeMap::new();
            for (id, binding) in &entries {
                let public = &binding.public_key;
                let id_key = format!("{}/id/{id}", body.node_id);
                if let Some(v) = keys.get(id_key.as_str()).map_err(error)? {
                    let pair: NodeKeyBinding = serde_json::from_slice(v.value()).map_err(error)?;
                    known.insert((*id).to_owned(), pair);
                }
                let pub_key = format!("{}/pub/{public}", body.node_id);
                if let Some(v) = keys.get(pub_key.as_str()).map_err(error)? {
                    let value: String = serde_json::from_slice(v.value()).map_err(error)?;
                    publics.insert((*public).clone(), value);
                }
            }
            if let Some(old_hash) = old_hash {
                let bytes = history
                    .get(old_hash.as_str())
                    .map_err(error)?
                    .ok_or_else(|| error("node predecessor missing"))?
                    .value()
                    .to_vec();
                let old: Envelope<NodeIdentityRecord> =
                    ramflux_protocol::custody::decode(&bytes, 512 * 1024).map_err(error)?;
                let old = verify_node_identity_record(
                    &old,
                    &body.node_id,
                    &body.node_signing_public_key,
                    now,
                )
                .map_err(error)?;
                old.verify_successor(
                    node,
                    |id| known.get(id).cloned(),
                    |public| publics.get(public).cloned(),
                )
                .map_err(error)?;
            }
            for (id, binding) in entries {
                let public = &binding.public_key;
                let id_key = format!("{}/id/{id}", body.node_id);
                let pub_key = format!("{}/pub/{public}", body.node_id);
                let bytes = serde_json::to_vec(&binding).map_err(error)?;
                keys.insert(id_key.as_str(), bytes.as_slice()).map_err(error)?;
                let bytes = serde_json::to_vec(&id).map_err(error)?;
                keys.insert(pub_key.as_str(), bytes.as_slice()).map_err(error)?;
            }
            let bytes = ramflux_protocol::canonical_json_bytes(node.envelope()).map_err(error)?;
            history.insert(node.hash(), bytes.as_slice()).map_err(error)?;
            heads.insert(body.node_id.as_str(), node.hash()).map_err(error)?;
        }
        tx.commit().map_err(error)
    }
    /// # Errors
    /// Rejects database failures or malformed retained records.
    pub fn custody_node_history(
        &self,
        hash: &str,
    ) -> Result<Option<Envelope<NodeIdentityRecord>>, NodeCoreError> {
        let tx = self.db.begin_read().map_err(error)?;
        let Ok(table) = tx.open_table(HISTORY) else { return Ok(None) };
        table
            .get(hash)
            .map_err(error)?
            .map(|bytes| {
                ramflux_protocol::custody::decode(bytes.value(), 512 * 1024).map_err(error)
            })
            .transpose()
    }
    pub(crate) fn custody_prekey(
        &self,
        target: &str,
    ) -> Result<Option<serde_json::Value>, NodeCoreError> {
        let tx = self.db.begin_read().map_err(error)?;
        let Ok(table) = tx.open_table(PREKEYS) else { return Ok(None) };
        table
            .get(target)
            .map_err(error)?
            .map(|bytes| serde_json::from_slice(bytes.value()).map_err(error))
            .transpose()
    }
    pub(crate) fn record_custody_prekey(
        &self,
        target: &str,
        bundle: &serde_json::Value,
    ) -> Result<(), NodeCoreError> {
        let tx = self.begin_write().map_err(error)?;
        {
            let mut table = tx.open_table(PREKEYS).map_err(error)?;
            let bytes = ramflux_protocol::canonical_json_bytes(bundle).map_err(error)?;
            table.insert(target, bytes.as_slice()).map_err(error)?;
        }
        tx.commit().map_err(error)
    }
    /// Record that `delivery_id` registered: the evidence that replaces the prekey row.
    pub(crate) fn record_custody_registered(
        &self,
        delivery_id: &str,
        now: u64,
    ) -> Result<(), NodeCoreError> {
        let tx = self.begin_write().map_err(error)?;
        {
            let mut table = tx.open_table(REGISTERED).map_err(error)?;
            table.insert(delivery_id, now.to_be_bytes().as_slice()).map_err(error)?;
        }
        tx.commit().map_err(error)
    }
    /// Whether `delivery_id` registered.
    pub(crate) fn custody_registered(&self, delivery_id: &str) -> Result<bool, NodeCoreError> {
        let tx = self.db.begin_read().map_err(error)?;
        let Ok(table) = tx.open_table(REGISTERED) else { return Ok(false) };
        Ok(table.get(delivery_id).map_err(error)?.is_some())
    }
}
