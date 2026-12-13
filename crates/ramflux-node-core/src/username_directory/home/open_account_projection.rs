// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Atomic home projection outbox: the mutation and its exact revision share a redb commit.
use super::{HomeDirectory, HomeRelationship, META, ReachCommit};
use crate::{
    open_account::{OpenAccountPolicy, OpenAccountPush},
    username_directory::{Result, canonical, require, storage},
};
use redb::{ReadableDatabase, ReadableTable, Table};
const PREFIX: &str = "open-account-outbox:";

pub(super) fn queue(table: &mut Table<&str, &[u8]>, owner: &str) -> Result<()> {
    let key = format!("{PREFIX}{owner}");
    let previous: Option<OpenAccountPush> =
        table.get(key.as_str()).map_err(storage)?.map(|row| decode(row.value())).transpose()?;
    let revision = previous
        .map_or(0, |row| row.policy.revision)
        .checked_add(1)
        .ok_or(super::CheckpointError::Refused("open_account_revision"))?;
    let reach: Option<ReachCommit> = table
        .get(format!("reach:{owner}").as_str())
        .map_err(storage)?
        .map(|row| decode(row.value()))
        .transpose()?;
    let relationship: Option<HomeRelationship> = table
        .get(format!("relationship:{owner}").as_str())
        .map_err(storage)?
        .map(|row| decode(row.value()))
        .transpose()?;
    let (accepted, blocked) =
        relationship.map_or((Vec::new(), Vec::new()), |row| (row.accepted, row.blocked));
    let prefix = format!("reply-permission:{owner}:");
    let mut reply = std::collections::BTreeSet::new();
    for item in table
        .range(prefix.as_str()..)
        .map_err(storage)?
        .take(super::relationship::MAX_RELATIONSHIP_ROOTS + 1)
    {
        let (key, row) = item.map_err(storage)?;
        if !key.value().starts_with(&prefix) {
            break;
        }
        require(
            reply.len() < super::relationship::MAX_RELATIONSHIP_ROOTS,
            "reply_projection_bound",
        )?;
        let permission: ramflux_protocol::account_reach::ReplyPermission = decode(row.value())?;
        let scope = ramflux_protocol::message::dm_scope::derive(owner, &permission.peer_root)
            .map_err(|_| super::CheckpointError::Refused("reply_projection_scope"))?;
        require(
            permission.owner_root == owner && permission.conversation_id == scope,
            "reply_projection_scope",
        )?;
        reply.insert(permission.peer_root);
    }
    let push = OpenAccountPush {
        owner: owner.to_owned(),
        policy: OpenAccountPolicy {
            revision,
            mode: Some(
                reach
                    .as_ref()
                    .map_or(ramflux_protocol::account_reach::ReachMode::ContactsOnly, |row| {
                        row.policy.body.mode
                    }),
            ),
            reach,
            accepted: accepted.into_iter().collect(),
            blocked: blocked.into_iter().collect(),
            reply,
        },
    };
    let bytes = canonical(&push)?;
    require(bytes.len() <= 512 * 1024, "open_account_projection_bound")?;
    table.insert(key.as_str(), bytes.as_slice()).map_err(storage)?;
    Ok(())
}
impl HomeDirectory {
    /// Exact committed snapshot; never independently sample fields across mutations.
    /// # Errors
    /// Refuses malformed retained bytes or database failures.
    pub fn open_account_projection(&self, owner: &str) -> Result<Option<OpenAccountPush>> {
        super::fixed(owner)?;
        let tx = self.db.begin_read().map_err(storage)?;
        let table = tx.open_table(META).map_err(storage)?;
        table
            .get(format!("{PREFIX}{owner}").as_str())
            .map_err(storage)?
            .map(|row| decode(row.value()))
            .transpose()
    }
    /// A bounded durable outbox page, including already delivered heads for router restart repair.
    /// # Errors
    /// Refuses invalid pagination or database failures.
    pub fn open_account_projection_roots(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>> {
        require(limit > 0 && limit <= 128, "projection_page")?;
        let tx = self.db.begin_read().map_err(storage)?;
        let table = tx.open_table(META).map_err(storage)?;
        let start = format!("{PREFIX}{}", after.unwrap_or_default());
        let mut roots = Vec::new();
        for item in table.range(start.as_str()..).map_err(storage)?.take(limit + 1) {
            let (key, _) = item.map_err(storage)?;
            let Some(owner) = key.value().strip_prefix(PREFIX) else {
                break;
            };
            if after == Some(owner) {
                continue;
            }
            roots.push(owner.to_owned());
            if roots.len() == limit {
                break;
            }
        }
        Ok(roots)
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    require(bytes.len() <= 512 * 1024, "open_account_projection_bound")?;
    Ok(serde_json::from_slice(bytes)?)
}
