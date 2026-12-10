// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Build the home projection from the account's friend links and BLOCK-PERSIST decisions.
use ramflux_storage::{BlockDecisionRecord, KIND_CONTACT_REQUEST, KIND_FRIEND_LINK};
use std::collections::BTreeSet;

const MAX_ROOTS: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationshipProjection {
    pub accepted: Vec<String>,
    pub blocked: Vec<String>,
}

/// # Errors
/// Returns storage errors, or capacity when the projection exceeds the home bound.
pub fn projection(
    links: &[ramflux_storage::FriendLinkRecord],
    decisions: &[BlockDecisionRecord],
    self_ids: &[&str],
) -> Result<RelationshipProjection, &'static str> {
    let mut accepted = BTreeSet::new();
    let mut blocked = BTreeSet::new();
    for link in links {
        let peers = peers_of(link, self_ids);
        if link.blocked || link.state == "blocked" {
            insert_all(&mut blocked, &peers)?;
        } else if link.state == "accepted" {
            insert_all(&mut accepted, &peers)?;
        }
    }
    for decision in decisions {
        if decision.state != "blocked" {
            continue;
        }
        match decision.kind.as_str() {
            KIND_CONTACT_REQUEST => insert(&mut blocked, &decision.root)?,
            KIND_FRIEND_LINK => {
                if let Some(link) = links.iter().find(|link| link.link_id == decision.root) {
                    insert_all(&mut blocked, &peers_of(link, self_ids))?;
                }
            }
            _ => return Err("relationship_kind"),
        }
    }
    accepted.retain(|peer| !blocked.contains(peer));
    Ok(RelationshipProjection {
        accepted: accepted.into_iter().collect(),
        blocked: blocked.into_iter().collect(),
    })
}

fn peers_of(link: &ramflux_storage::FriendLinkRecord, self_ids: &[&str]) -> Vec<String> {
    [&link.requester_id, &link.target_id]
        .into_iter()
        .filter(|id| {
            let id = id.as_str();
            !id.is_empty() && !self_ids.contains(&id)
        })
        .map(ToOwned::to_owned)
        .collect()
}

fn insert_all(set: &mut BTreeSet<String>, peers: &[String]) -> Result<(), &'static str> {
    for peer in peers {
        insert(set, peer)?;
    }
    Ok(())
}

fn insert(set: &mut BTreeSet<String>, peer: &str) -> Result<(), &'static str> {
    if peer.is_empty()
        || peer.len() > 128
        || !peer.chars().all(|ch| ch.is_ascii_graphic() && ch != ' ')
    {
        return Err("relationship_root");
    }
    if set.contains(peer) {
        return Ok(());
    }
    if set.len() >= MAX_ROOTS {
        return Err("relationship_count");
    }
    set.insert(peer.to_owned());
    Ok(())
}
