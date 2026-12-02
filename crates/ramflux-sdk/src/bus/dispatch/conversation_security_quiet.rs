// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Scopes the primary device joined before consent (the Signal message-request model).
//!
//! Joining a stranger's DM Welcome is silent: it sends nothing. The scope is then marked
//! `unconsented` and stays quiet (no commit, no Update, no device Add, no recovery) until the
//! friend link is accepted; only receive-side reconcile and catch-up run. A decline, a block, an
//! expired request, or no request within 24 hours of the join deletes the group, the
//! conversation state, the scope row and the admission row locally, never with a leave commit.

use super::{
    ConvStore, SCOPE_PREFIX, STRANGER_PREFIX, ScopeRow, SdkError, StrangerWelcome, evict_forgotten,
    hex, order, peer_of, scope_of_row,
};
use crate::client::RamfluxClient;
use serde::{Deserialize, Serialize};

/// A stranger scope with no contact request is dropped this long after the join.
pub(super) const NO_REQUEST_GRACE_SECS: u64 = 24 * 3600;
/// Groups remembered per marker: a stranger cannot grow the row without bound.
const MAX_GROUPS: usize = 8;

/// Marker of a scope joined before consent.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Unconsented {
    /// Unix second of the first join.
    pub(super) joined_at: u64,
    /// Base64url ids of the groups joined by Welcome, deleted with the scope.
    pub(super) groups: Vec<String>,
}

impl Unconsented {
    /// The marker after joining `group_id`, keeping the first join time.
    pub(super) fn joined(previous: Option<Self>, now: u64, group_id: &[u8]) -> Self {
        let mut marker = previous.unwrap_or(Self { joined_at: now, groups: Vec::new() });
        let id = ramflux_protocol::encode_base64url(group_id);
        if !marker.groups.contains(&id) && marker.groups.len() < MAX_GROUPS {
            marker.groups.push(id);
        }
        marker
    }
}

fn peer_of_row(row: &ScopeRow) -> Option<&str> {
    row.anchors.get(1).map(String::as_str).filter(|peer| !peer.is_empty())
}

/// Whether the scope must stay quiet now: joined before consent and the friend link is not
/// accepted yet. Once the link is accepted the scope is normal again.
pub(super) fn is_quiet(client: &RamfluxClient, row: &ScopeRow) -> Result<bool, SdkError> {
    if row.unconsented.is_none() {
        return Ok(false);
    }
    let Some(peer) = peer_of_row(row) else { return Ok(false) };
    Ok(!client.friend_link_peer_is_accepted(peer)?)
}

/// [`is_quiet`] for a scope value: loads its stored row.
pub(super) fn is_quiet_scope(
    client: &RamfluxClient,
    scope: &order::Scope,
) -> Result<bool, SdkError> {
    let key = format!("{SCOPE_PREFIX}{}", hex(&scope.conversation_id));
    match client.account_db()?.load_actor_state::<ScopeRow>(&key)? {
        Some(row) => is_quiet(client, &row),
        None => Ok(false),
    }
}

/// Why a quiet scope has to go, if it does.
fn close_reason(
    client: &RamfluxClient,
    peer: &str,
    marker: &Unconsented,
    now: u64,
) -> Result<Option<&'static str>, SdkError> {
    let db = client.account_db()?;
    let at = i64::try_from(now).unwrap_or(i64::MAX);
    if db.contact_request_fence(peer, at)?.is_some() {
        return Ok(Some("declined_or_blocked"));
    }
    if client.contact_request_rejection_reason(peer)?.is_some() {
        return Ok(Some("rejected"));
    }
    let request = db.contact_request(peer, "inbound")?;
    let retired = if let Some(request) = &request {
        db.find_friend_link(&request.link_id)?.is_some_and(|link| {
            link.state == "removed" && !link.blocked && link.capability_revoked_at.is_some()
        })
    } else {
        false
    };
    match request.filter(|_| !retired) {
        Some(request) => Ok(match request.state.as_str() {
            "declined" | "blocked" | "expired" => Some("request_closed"),
            "pending" if request.expires_at <= at => Some("request_expired"),
            _ => None,
        }),
        None if now >= marker.joined_at.saturating_add(NO_REQUEST_GRACE_SECS) => {
            Ok(Some("no_request"))
        }
        None => Ok(None),
    }
}

/// Delete parked (not yet joined) stranger Welcomes of `peer`.
fn forget_parked(client: &RamfluxClient, peer: &str) -> Result<(), SdkError> {
    let own = client.own_account_anchor()?;
    let db = client.account_db()?;
    for key in db.actor_state_keys(STRANGER_PREFIX)? {
        if let Some(row) = db.load_actor_state::<StrangerWelcome>(&key)?
            && !row.from_own
            && peer_of(&own, &row.peers) == Some(peer)
        {
            db.remove_actor_state(&key)?;
        }
    }
    Ok(())
}

/// Silently delete one quiet scope: groups, conversation state, scope row, admission rows.
/// Nothing is sent: a leave or remove commit would tell the stranger the request was seen.
fn forget_scope(
    client: &RamfluxClient,
    key: &str,
    row: &ScopeRow,
    marker: &Unconsented,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let Some(scope) = scope_of_row(client, row) else {
        db.remove_actor_state(key)?;
        return Ok(());
    };
    db.write_transaction(|| {
        let peers: Vec<&str> = scope.anchors.iter().map(String::as_str).collect();
        let runtime = crate::mls::MlsRuntime::open_for(client, &peers)?;
        let store = ConvStore::new(runtime.mls().kv());
        let mut groups = store.remove_scope(runtime.mls(), &scope.conversation_id)?;
        for id in &marker.groups {
            if let Ok(group) = ramflux_protocol::decode_base64url(id)
                && !groups.contains(&group)
            {
                order::forget_group(runtime.mls(), &store, &group)?;
                groups.push(group);
            }
        }
        evict_forgotten(client, &groups)?;
        if let Some(peer) = peer_of_row(row) {
            forget_parked(client, peer)?;
        }
        client.account_db()?.remove_actor_state(key)?;
        Ok(())
    })
}

/// Clear the marker of accepted scopes and silently delete the ones whose request is over.
/// Runs at the start of every scope tick and when a request is declined or blocked.
pub(super) fn sweep(client: &RamfluxClient, now: u64) -> Result<(), SdkError> {
    let db = client.account_db()?;
    for key in db.actor_state_keys(SCOPE_PREFIX)? {
        let Some(mut row) = db.load_actor_state::<ScopeRow>(&key)? else { continue };
        let Some(marker) = row.unconsented.clone() else { continue };
        let Some(peer) = peer_of_row(&row).map(str::to_owned) else { continue };
        if client.friend_link_peer_is_accepted(&peer)? {
            row.unconsented = None;
            db.persist_actor_state(&key, &row)?;
            continue;
        }
        if let Some(reason) = close_reason(client, &peer, &marker, now)? {
            forget_scope(client, &key, &row, &marker)?;
            tracing::info!(reason, "stranger MLS scope deleted silently");
        }
    }
    Ok(())
}

/// A request of `peer` was declined or blocked: drop its parked Welcomes and quiet scope now.
pub(crate) fn on_contact_closed(client: &RamfluxClient, peer: &str) -> Result<(), SdkError> {
    forget_parked(client, peer)?;
    sweep(client, super::now_u64())
}
