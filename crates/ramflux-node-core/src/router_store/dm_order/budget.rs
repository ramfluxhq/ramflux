// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Retained ordering capacity, computed from the current tables before their writer commits.
use super::{DmHead, DmTx, GroupId, ID_STRING_MAX, Reader, corrupt, error};
use crate::NodeCoreError;
use redb::{ReadableTable, ReadableTableMetadata};
use std::collections::BTreeSet;

const OWNER_HEADS: usize = 4_096;
const PEER_ROWS: u64 = 8_192;
const NODE_GROUP_ROWS: u64 = 65_536;
const NODE_LOG_ROWS: u64 = 262_144;
const OWNER_LOG_BYTES: u64 = 64 << 20;
const PEER_LOG_BYTES: u64 = 256 << 20;
const NODE_LOG_BYTES: u64 = 1 << 30;

impl DmTx<'_> {
    /// Check the post-pruning candidate state, inside the same transaction as its mutation.
    /// Refusing aborts the whole transaction, including epochs, scope links and used ids.
    pub(crate) fn within_storage_limits(
        &self,
        owner: &str,
        peer: Option<&str>,
    ) -> Result<bool, NodeCoreError> {
        if self.ids.len().map_err(error)? > NODE_GROUP_ROWS
            || self.head.len().map_err(error)? > NODE_GROUP_ROWS
            || self.scope.len().map_err(error)? > NODE_GROUP_ROWS
            || self.log.len().map_err(error)? > NODE_LOG_ROWS
        {
            return Ok(false);
        }
        let Some(groups) = self.owned_groups(owner)? else { return Ok(false) };
        let mut node_bytes = 0_u64;
        let mut owner_bytes = 0_u64;
        let mut peer_bytes = 0_u64;
        let mut peer_rows = 0_u64;
        for row in self.log.iter().map_err(error)? {
            let (key, value) = row.map_err(error)?;
            let bytes = u64::try_from(value.value().len())
                .map_err(|_| corrupt())?
                .saturating_add(u64::try_from(key.value().len()).map_err(|_| corrupt())?);
            node_bytes = node_bytes.saturating_add(bytes);
            if key.value().len() != 40 {
                return Err(corrupt());
            }
            let group: &GroupId =
                key.value().get(..32).ok_or_else(corrupt)?.try_into().map_err(|_| corrupt())?;
            if groups.contains(group) {
                owner_bytes = owner_bytes.saturating_add(bytes);
            }
            let source = origin(value.value())?;
            if peer == Some(source) {
                peer_bytes = peer_bytes.saturating_add(bytes);
                peer_rows = peer_rows.saturating_add(1);
            }
            if node_bytes > NODE_LOG_BYTES
                || owner_bytes > OWNER_LOG_BYTES
                || peer_bytes > PEER_LOG_BYTES
                || peer_rows > PEER_ROWS
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn owned_groups(&self, owner: &str) -> Result<Option<BTreeSet<GroupId>>, NodeCoreError> {
        let mut groups = BTreeSet::new();
        for row in self.head.iter().map_err(error)? {
            let (key, value) = row.map_err(error)?;
            let head = DmHead::decode(value.value())?;
            let head_owner = head.anchors.iter().min().ok_or_else(corrupt)?;
            if head_owner == owner {
                let group = key.value().try_into().map_err(|_| corrupt())?;
                groups.insert(group);
                if groups.len() > OWNER_HEADS {
                    return Ok(None);
                }
            }
        }
        Ok(Some(groups))
    }
}

/// Borrow just the bounded origin prefix; never copy or interpret opaque commit bytes.
fn origin(bytes: &[u8]) -> Result<&str, NodeCoreError> {
    let mut reader = Reader { rest: bytes };
    reader.take(16)?;
    let count = usize::from(reader.u16()?);
    if count > ID_STRING_MAX {
        return Err(corrupt());
    }
    std::str::from_utf8(reader.take(count)?).map_err(|_| corrupt())
}
