// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Home projection of accepted peers and blocked peers. Block rows stay in the account's
//! BLOCK-PERSIST decision tables; this record is what the destination enforces.
use super::super::{CheckpointError, Result, canonical, require, storage};
use super::HomeDirectory;
use ramflux_protocol::account_reach::ReplyPermission;
use redb::{ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_RELATIONSHIP_ROOTS: usize = 4096;
const MAX_ROOT_LEN: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeRelationship {
    pub revision: u64,
    pub accepted: Vec<String>,
    pub blocked: Vec<String>,
    pub decisions: Vec<ramflux_protocol::account_reach::RelationshipDecision>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RelationshipCommit {
    Stored(HomeRelationship),
    Conflict(HomeRelationship),
}

impl HomeDirectory {
    /// # Errors
    /// Refuses an invalid owner, unavailable storage, or a corrupt row.
    pub fn relationship(&self, owner: &str) -> Result<Option<HomeRelationship>> {
        super::super::fixed(owner)?;
        let tx = self.db.begin_read().map_err(storage)?;
        let table = tx.open_table(super::META).map_err(storage)?;
        match table.get(storage_key(owner).as_str()).map_err(storage)? {
            Some(row) => Ok(Some(decode(row.value())?)),
            None => Ok(None),
        }
    }

    /// Commit the owner's current accepted and blocked peer ids.
    /// An identical retry of the committed revision returns that row.
    ///
    /// # Errors
    /// Refuses an invalid set, or unavailable storage. A stale revision is [`RelationshipCommit::Conflict`].
    pub fn commit_relationship(
        &self,
        owner: &str,
        expected_revision: u64,
        accepted: &[String],
        blocked: &[String],
        decisions: &[ramflux_protocol::account_reach::RelationshipDecision],
    ) -> Result<RelationshipCommit> {
        super::super::fixed(owner)?;
        let accepted = normalize(accepted)?;
        let blocked = normalize(blocked)?;
        require(
            decisions.len() <= MAX_RELATIONSHIP_ROOTS
                && decisions
                    .iter()
                    .all(ramflux_protocol::account_reach::RelationshipDecision::valid),
            "relationship_decisions",
        )?;
        require(accepted.iter().all(|peer| !blocked.contains(peer)), "relationship_overlap")?;
        let _guard = self.publication_guard()?;
        let tx = self.db.begin_write().map_err(storage)?;
        let mut table = tx.open_table(super::META).map_err(storage)?;
        let current = match table.get(storage_key(owner).as_str()).map_err(storage)? {
            Some(row) => Some(decode(row.value())?),
            None => None,
        };
        let revision = current.as_ref().map_or(0, |row| row.revision);
        if let Some(current) = current.as_ref()
            && current.revision == expected_revision.saturating_add(1)
            && current.accepted == accepted
            && current.blocked == blocked
            && current.decisions == decisions
        {
            return Ok(RelationshipCommit::Stored(current.clone()));
        }
        if revision != expected_revision {
            return Ok(RelationshipCommit::Conflict(current.unwrap_or(HomeRelationship {
                revision,
                accepted: Vec::new(),
                blocked: Vec::new(),
                decisions: Vec::new(),
            })));
        }
        let next_revision = expected_revision
            .checked_add(1)
            .ok_or(CheckpointError::Refused("relationship_revision"))?;
        let mut retained = current.map_or_else(Vec::new, |row| row.decisions);
        for decision in decisions {
            if let Some(old) = retained
                .iter_mut()
                .find(|old| old.kind == decision.kind && old.root == decision.root)
            {
                require(
                    old.peers == decision.peers || decision.peers.is_empty(),
                    "relationship_peer_rebinding",
                )?;
                if decision.order() > old.order() {
                    let peers = old.peers.clone();
                    *old = decision.clone();
                    if old.peers.is_empty() {
                        old.peers = peers;
                    }
                }
            } else {
                require(retained.len() < MAX_RELATIONSHIP_ROOTS, "relationship_decision_bound")?;
                retained.push(decision.clone());
            }
        }
        retained.sort_by(|a, b| (&a.kind, &a.root).cmp(&(&b.kind, &b.root)));
        let mut effective: BTreeSet<String> = BTreeSet::new();
        for decision in &retained {
            if decision.state == "blocked" {
                effective.extend(decision.peers.iter().cloned());
            }
        }
        let accepted = accepted.into_iter().filter(|peer| !effective.contains(peer)).collect();
        let next = HomeRelationship {
            revision: next_revision,
            accepted,
            blocked: effective.into_iter().collect(),
            decisions: retained,
        };
        table.insert(storage_key(owner).as_str(), canonical(&next)?.as_slice()).map_err(storage)?;
        super::open_account_projection::queue(&mut table, owner)?;
        drop(table);
        tx.commit().map_err(storage)?;
        Ok(RelationshipCommit::Stored(next))
    }

    /// Peer roots that hold a conversation reply permission.
    ///
    /// # Errors
    /// Refuses an invalid owner, a corrupt permission, or too many rows.
    pub fn reply_peers(&self, owner: &str) -> Result<Vec<String>> {
        super::super::fixed(owner)?;
        let prefix = format!("reply-permission:{owner}:");
        let tx = self.db.begin_read().map_err(storage)?;
        let table = tx.open_table(super::META).map_err(storage)?;
        let mut peers = BTreeSet::new();
        let range = table.range(prefix.as_str()..).map_err(storage)?;
        for item in range.take(MAX_RELATIONSHIP_ROOTS + 1) {
            let (key, value) = item.map_err(storage)?;
            if !key.value().starts_with(&prefix) {
                break;
            }
            require(peers.len() < MAX_RELATIONSHIP_ROOTS, "relationship_reply_bound")?;
            let permission: ReplyPermission = serde_json::from_slice(value.value())?;
            require(permission.owner_root == owner, "relationship_reply_owner")?;
            peers.insert(permission.peer_root);
        }
        Ok(peers.into_iter().collect())
    }
}

fn storage_key(owner: &str) -> String {
    format!("relationship:{owner}")
}

fn decode(bytes: &[u8]) -> Result<HomeRelationship> {
    require(bytes.len() <= 512 * 1024, "relationship_record_size")?;
    let row: HomeRelationship = serde_json::from_slice(bytes)?;
    let _ = normalize(&row.accepted)?;
    let _ = normalize(&row.blocked)?;
    require(
        row.decisions.len() <= MAX_RELATIONSHIP_ROOTS
            && row
                .decisions
                .iter()
                .all(ramflux_protocol::account_reach::RelationshipDecision::valid),
        "relationship_decisions",
    )?;
    Ok(row)
}

fn normalize(roots: &[String]) -> Result<Vec<String>> {
    require(roots.len() <= MAX_RELATIONSHIP_ROOTS, "relationship_count")?;
    let mut set = BTreeSet::new();
    for root in roots {
        require(valid_root(root), "relationship_root")?;
        require(set.insert(root.clone()), "relationship_duplicate")?;
    }
    Ok(set.into_iter().collect())
}

fn valid_root(root: &str) -> bool {
    !root.is_empty()
        && root.len() <= MAX_ROOT_LEN
        && root.chars().all(|ch| ch.is_ascii_graphic() && ch != ' ')
}
