// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Primary-authorized reach policy; contact consent and discovery remain independent.
use crate::custody::Envelope;
use serde::{Deserialize, Serialize};

pub const REACH_POLICY_DOMAIN: &str = "ramflux.account.reach.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachMode {
    ContactsOnly,
    Open,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReachPolicyBody {
    pub version: u8,
    pub account_anchor: String,
    pub home_head_hash: String,
    pub authority_head_hash: String,
    pub operation_id: String,
    pub expected_revision: u64,
    pub revision: u64,
    pub mode: ReachMode,
}

pub type ReachPolicy = Envelope<ReachPolicyBody>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReachChange {
    pub mode: ReachMode,
    pub expected_revision: u64,
    pub operation_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReachState {
    pub policy: Option<ReachPolicy>,
    pub history: Box<crate::home_migration::ResolveResult>,
    pub authority: Box<Envelope<crate::custody::DeviceSet>>,
    pub conflict: bool,
    pub grants: ReachGrants,
}

/// Historical signing authority accompanies the policy across transfers and restores.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReachRecord {
    pub policy: ReachPolicy,
    pub authority: Envelope<crate::custody::DeviceSet>,
}

/// A home-committed permission grants only this peer and conversation, never friendship.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyPermission {
    pub accepted: bool,
    pub owner_root: String,
    pub peer_root: String,
    pub conversation_id: String,
    pub operation_id: String,
    pub revision: u64,
}

/// An owner-authenticated BLOCK-PERSIST decision with its original Lamport order and tombstone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationshipDecision {
    pub kind: String,
    pub root: String,
    pub peers: Vec<String>,
    pub state: String,
    pub counter: i64,
    pub device_id: String,
    pub decided_at: i64,
}
impl RelationshipDecision {
    /// Order matches the existing BLOCK-PERSIST ledger; wall time never orders decisions.
    #[must_use]
    pub fn order(&self) -> (i64, &str, u8) {
        (self.counter, &self.device_id, if self.state == "blocked" { 2 } else { 0 })
    }
    /// Reject malformed or unbounded snapshots before committing any home state.
    #[must_use]
    pub fn valid(&self) -> bool {
        let valid_id = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value.bytes().all(|byte| byte.is_ascii_graphic())
        };
        matches!(self.kind.as_str(), "contact_request" | "friend_link")
            && matches!(self.state.as_str(), "blocked" | "lifted")
            && u64::try_from(self.counter)
                .is_ok_and(|counter| counter <= crate::MAX_SAFE_JSON_INTEGER)
            && valid_id(&self.root)
            && self.device_id.len() <= 128
            && self.peers.len() <= 2
            && self.peers.iter().all(|peer| valid_id(peer))
    }
}

/// One current authenticated owner-home snapshot; its revision also fences deleted grants.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReachGrants {
    pub revision: u64,
    pub permissions: Vec<ReplyPermission>,
}
