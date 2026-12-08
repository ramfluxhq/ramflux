// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Owner-session reach grants, monotonic local acceptance, and bounded snapshot deletion floors.
use super::{HomeDirectory, META, open_account_projection};
use crate::{
    open_account::OpenAccountPush,
    username_directory::{CheckpointError, Result, canonical, fixed, require, storage},
};
use ramflux_protocol::{
    account_reach::{ReachGrants, ReplyPermission},
    username_directory::DirectoryCode,
};
use redb::{ReadableDatabase, ReadableTable};
const MAX_GRANTS: usize = super::relationship::MAX_RELATIONSHIP_ROOTS;
fn key(owner: &str, peer: &str, conversation: &str) -> Result<String> {
    Ok(format!(
        "reply-permission:{owner}:{}",
        super::super::transport::digest(&(peer, conversation))?
    ))
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    require(bytes.len() <= 512 * 1024, "reach_grant_bytes")?;
    Ok(serde_json::from_slice(bytes)?)
}
impl HomeDirectory {
    /// Commit reach back to the sender; acceptance grants no friendship.
    /// # Errors
    /// Refuses invalid scope, a full grant set, and unavailable storage.
    pub fn authorize_reply(
        &self,
        owner: &str,
        peer: &str,
        conversation: &str,
        operation: &str,
        accepted: bool,
    ) -> Result<ReplyPermission> {
        fixed(owner)?;
        fixed(peer)?;
        require(!operation.is_empty() && operation.len() <= 256, "reach_grant_operation")?;
        require(
            ramflux_protocol::message::dm_scope::derive(owner, peer).ok().as_deref()
                == Some(conversation),
            "reach_grant_scope",
        )?;
        let _guard = self.publication_guard()?;
        let tx = self.db.begin_write().map_err(storage)?;
        let mut table = tx.open_table(META).map_err(storage)?;
        let key = key(owner, peer, conversation)?;
        let old: Option<ReplyPermission> =
            table.get(key.as_str()).map_err(storage)?.map(|row| decode(row.value())).transpose()?;
        if let Some(old) = &old
            && (old.accepted || !accepted)
        {
            return Ok(old.clone());
        }
        if old.is_none() {
            let prefix = format!("reply-permission:{owner}:");
            let mut count = 0;
            for item in table.range(prefix.as_str()..).map_err(storage)?.take(MAX_GRANTS + 1) {
                let (key, _) = item.map_err(storage)?;
                if !key.value().starts_with(&prefix) {
                    break;
                }
                count += 1;
            }
            if count >= MAX_GRANTS {
                return Err(CheckpointError::Directory(DirectoryCode::ReachGrantFull));
            }
        }
        let projection: Option<OpenAccountPush> = table
            .get(format!("open-account-outbox:{owner}").as_str())
            .map_err(storage)?
            .map(|row| decode(row.value()))
            .transpose()?;
        let revision = projection
            .map_or(0, |row| row.policy.revision)
            .checked_add(1)
            .ok_or(CheckpointError::Directory(DirectoryCode::Capacity))?;
        let permission = ReplyPermission {
            accepted,
            owner_root: owner.into(),
            peer_root: peer.into(),
            conversation_id: conversation.into(),
            operation_id: old.map_or_else(|| operation.into(), |old| old.operation_id),
            revision,
        };
        table.insert(key.as_str(), canonical(&permission)?.as_slice()).map_err(storage)?;
        open_account_projection::queue(&mut table, owner)?;
        drop(table);
        tx.commit().map_err(storage)?;
        Ok(permission)
    }
    /// Revoke the owner's permission; a later live snapshot removes every cached copy.
    /// # Errors
    /// Refuses invalid roots or unavailable storage.
    pub fn delete_reach_grant(&self, owner: &str, peer: &str) -> Result<()> {
        fixed(owner)?;
        fixed(peer)?;
        let conversation = ramflux_protocol::message::dm_scope::derive(owner, peer)
            .map_err(|_| CheckpointError::Refused("reach_grant_scope"))?;
        let _guard = self.publication_guard()?;
        let tx = self.db.begin_write().map_err(storage)?;
        let mut table = tx.open_table(META).map_err(storage)?;
        table.remove(key(owner, peer, &conversation)?.as_str()).map_err(storage)?;
        open_account_projection::queue(&mut table, owner)?;
        drop(table);
        tx.commit().map_err(storage)?;
        Ok(())
    }
    /// Read grants and the projection floor in one read transaction.
    /// # Errors
    /// Refuses corrupt/oversized grant snapshots and database failures.
    pub fn reach_grants(&self, owner: &str) -> Result<ReachGrants> {
        fixed(owner)?;
        let tx = self.db.begin_read().map_err(storage)?;
        let table = tx.open_table(META).map_err(storage)?;
        let projection: Option<OpenAccountPush> = table
            .get(format!("open-account-outbox:{owner}").as_str())
            .map_err(storage)?
            .map(|row| decode(row.value()))
            .transpose()?;
        let mut snapshot = ReachGrants {
            revision: projection.map_or(0, |row| row.policy.revision),
            permissions: Vec::new(),
        };
        let prefix = format!("reply-permission:{owner}:");
        for item in table.range(prefix.as_str()..).map_err(storage)?.take(MAX_GRANTS + 1) {
            let (key, value) = item.map_err(storage)?;
            if !key.value().starts_with(&prefix) {
                break;
            }
            require(snapshot.permissions.len() < MAX_GRANTS, "reach_grant_count")?;
            let row: ReplyPermission = decode(value.value())?;
            require(
                row.owner_root == owner && row.revision <= snapshot.revision,
                "reach_grant_owner",
            )?;
            snapshot.permissions.push(row);
        }
        Ok(snapshot)
    }
}
