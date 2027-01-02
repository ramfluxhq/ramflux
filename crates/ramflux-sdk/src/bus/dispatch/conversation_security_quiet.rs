// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Scopes the primary device joined before consent (the Signal message-request model).
//!
//! Joining a stranger's DM Welcome is silent: it sends nothing. The scope is then marked
//! `unconsented` and stays quiet (no commit, no Update, no device Add, no recovery) until the
//! friend link is accepted; only receive-side reconcile and catch-up run. A decline, a block, an
//! expired request, or no request within 24 hours of the join deletes the group, the
//! conversation state, the scope row and the admission row locally, never with a leave commit.
//! A declined scope is deleted only after the decline reply that travels in it has left the
//! queue. The deleted groups are remembered so that a later send of this account, once it has
//! consent again, replaces the orderer's group instead of waiting for a Welcome that cannot come.

use super::{
    ConvStore, SCOPE_PREFIX, STRANGER_PREFIX, STRANGER_TTL, ScopeRow, SdkError, StrangerWelcome,
    evict_forgotten, hex, later, now_u64, now_unix_timestamp, order, peer_of, scope_of_row,
};
use crate::client::RamfluxClient;
use serde::{Deserialize, Serialize};

/// A stranger scope with no contact request is dropped this long after the join.
pub(super) const NO_REQUEST_GRACE_SECS: u64 = 24 * 3600;
/// Groups remembered per marker: a stranger cannot grow the row without bound.
const MAX_GROUPS: usize = 8;
/// Rows naming the groups of a silently deleted scope, keyed by scope id.
const FORGOTTEN_PREFIX: &str = "mls-forgotten-scope/";
/// Groups remembered per deleted scope (current group first).
const MAX_FORGOTTEN_GROUPS: usize = 16;

/// The groups a silently deleted scope left at the orderer.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Forgotten {
    /// Base64url group ids, the scope's current group first.
    groups: Vec<String>,
    expires_at: i64,
}

fn forgotten_key(scope_id: &[u8]) -> String {
    format!("{FORGOTTEN_PREFIX}{}", hex(scope_id))
}

fn load_forgotten(
    client: &RamfluxClient,
    scope: &order::Scope,
) -> Result<Option<Forgotten>, SdkError> {
    let db = client.account_db()?;
    db.expire_actor_states(FORGOTTEN_PREFIX, now_unix_timestamp())?;
    Ok(db.load_actor_state::<Forgotten>(&forgotten_key(&scope.conversation_id))?)
}

/// Whether this device deleted the scope silently and has not replaced its group since.
pub(super) fn is_forgotten(client: &RamfluxClient, scope: &order::Scope) -> Result<bool, SdkError> {
    Ok(load_forgotten(client, scope)?.is_some())
}

/// Whether our outbound contact request to `peer` is unaccepted (and no reciprocal inbound
/// request from `peer` was accepted). `contact.add` pre-creates a local `friend_link` row on
/// the sender before the target decides, so `friend_link_peer_is_accepted` alone does not
/// imply the target still holds our DM MLS group.
fn outbound_request_unaccepted(client: &RamfluxClient, peer: &str) -> Result<bool, SdkError> {
    let db = client.account_db()?;
    if db.contact_request(peer, "inbound")?.is_some_and(|row| row.state == "accepted") {
        return Ok(false);
    }
    if let Some(row) = db.contact_request(peer, "outbound")? {
        return Ok(row.state != "accepted");
    }
    Ok(db
        .client_record("contact_request_status", peer)?
        .and_then(|row| row["state"].as_str().map(str::to_owned))
        .is_some_and(|state| state != "accepted"))
}

/// Whether our outbound contact request to `peer` closed without acceptance (declined or
/// expired) and has not been restarted yet. While true, background sends must not
/// auto-replace a forgotten stranger DM group until the user explicitly re-adds `peer`.
fn outbound_request_unaccepted_closed(
    client: &RamfluxClient,
    peer: &str,
) -> Result<bool, SdkError> {
    let db = client.account_db()?;
    if db.contact_request(peer, "inbound")?.is_some_and(|row| row.state == "accepted") {
        return Ok(false);
    }
    if let Some(row) = db.contact_request(peer, "outbound")? {
        return Ok(matches!(row.state.as_str(), "declined" | "expired")
            || (row.state == "pending" && row.expires_at <= now_unix_timestamp()));
    }
    Ok(db
        .client_record("contact_request_status", peer)?
        .and_then(|row| row["state"].as_str().map(str::to_owned))
        .is_some_and(|state| matches!(state.as_str(), "declined" | "expired")))
}

/// Whether the orderer's `group_id` is a group this device deleted silently (its Welcome can never
/// arrive here) and the account has consent to talk to `peer` again: an accepted link, or its own
/// live outbound request. Only then may a send replace the group with an ordered re-establish.
pub(crate) fn replaceable(
    client: &RamfluxClient,
    scope: &order::Scope,
    peer: &str,
    group_id: &[u8],
) -> Result<bool, SdkError> {
    let Some(row) = load_forgotten(client, scope)? else { return Ok(false) };
    if !row.groups.contains(&ramflux_protocol::encode_base64url(group_id)) {
        return Ok(false);
    }
    if outbound_request_unaccepted_closed(client, peer)? {
        return Ok(false);
    }
    if client.friend_link_peer_is_accepted(peer)? {
        return Ok(true);
    }
    Ok(client.account_db()?.contact_request(peer, "outbound")?.is_some_and(|row| {
        matches!(row.state.as_str(), "pending" | "accepted")
            && row.expires_at > now_unix_timestamp()
    }))
}

/// The scope's group was replaced: forget the deleted groups.
pub(super) fn clear_forgotten(
    client: &RamfluxClient,
    scope: &order::Scope,
) -> Result<(), SdkError> {
    client.account_db()?.remove_actor_state(&forgotten_key(&scope.conversation_id))?;
    Ok(())
}

/// Marker of a scope joined before consent.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Unconsented {
    /// Unix second of the first join.
    pub(super) joined_at: u64,
    /// Base64url ids of the groups joined by Welcome, deleted with the scope.
    pub(super) groups: Vec<String>,
    /// Inbound request id that was already `"declined"` or `"expired"` before this scope was
    /// joined, so `sweep` does not delete a fresh re-add Welcome because of a prior closed row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) prior_closed_request_id: Option<String>,
}

impl Unconsented {
    /// The marker after joining `group_id`, keeping the first join time and recording any already
    /// closed inbound request row so it cannot prematurely close the newly joined Welcome.
    pub(super) fn joined_for_scope(
        client: &RamfluxClient,
        scope: &order::Scope,
        previous: Option<Self>,
        now: u64,
        group_id: &[u8],
    ) -> Result<Self, SdkError> {
        let prior_closed_request_id = if previous.is_none() {
            let db = client.account_db()?;
            scope
                .anchors
                .get(1)
                .map(String::as_str)
                .filter(|peer| !peer.is_empty())
                .map(|peer| db.contact_request(peer, "inbound"))
                .transpose()?
                .flatten()
                .filter(|row| matches!(row.state.as_str(), "declined" | "expired"))
                .map(|row| row.request_id)
        } else {
            None
        };
        let mut marker = previous.unwrap_or(Self {
            joined_at: now,
            groups: Vec::new(),
            prior_closed_request_id,
        });
        let id = ramflux_protocol::encode_base64url(group_id);
        if !marker.groups.contains(&id) && marker.groups.len() < MAX_GROUPS {
            marker.groups.push(id);
        }
        Ok(marker)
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
            "blocked" => Some("request_closed"),
            "declined" | "expired" => {
                if marker.prior_closed_request_id.as_deref() != Some(request.request_id.as_str()) {
                    Some("request_closed")
                } else if now >= marker.joined_at.saturating_add(NO_REQUEST_GRACE_SECS) {
                    Some("no_request")
                } else {
                    None
                }
            }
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
        let db = client.account_db()?;
        db.remove_actor_state(key)?;
        if !groups.is_empty() {
            db.persist_actor_state(
                &forgotten_key(&scope.conversation_id),
                &Forgotten {
                    groups: groups
                        .iter()
                        .take(MAX_FORGOTTEN_GROUPS)
                        .map(ramflux_protocol::encode_base64url)
                        .collect(),
                    expires_at: later(now_u64(), STRANGER_TTL),
                },
            )?;
        }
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
            // The decline reply is sealed in this scope: keep it until the reply left the queue.
            if crate::client::contact_requests::decline_reply_queued(client, &peer)? {
                tracing::debug!(reason, "stranger MLS scope kept until the decline reply is sent");
                continue;
            }
            forget_scope(client, &key, &row, &marker)?;
            tracing::info!(reason, "stranger MLS scope deleted silently");
        }
    }
    Ok(())
}

/// A request of `peer` was declined or blocked: drop its parked Welcomes and quiet scope now.
pub(crate) fn on_contact_closed(client: &RamfluxClient, peer: &str) -> Result<(), SdkError> {
    forget_parked(client, peer)?;
    sweep(client, now_u64())
}

/// An unaccepted outbound contact request to `peer` closed (declined or restarted after
/// expiry/decline): drop our unaccepted DM MLS group and record its group IDs in
/// `mls-forgotten-scope/` so a subsequent `contact.add` replaces the orderer's group with a fresh
/// Welcome instead of sealing into a group the peer already deleted.
pub(crate) fn on_outbound_contact_closed(
    client: &RamfluxClient,
    peer: &str,
) -> Result<(), SdkError> {
    if client.friend_link_peer_is_accepted(peer)? && !outbound_request_unaccepted(client, peer)? {
        return Ok(());
    }
    let own = client.own_account_anchor()?;
    if peer.is_empty() || peer == own {
        return Ok(());
    }
    let scope = super::Scope::dm(&own, peer)?;
    let key = format!("{SCOPE_PREFIX}{}", hex(&scope.conversation_id));
    let wait_key = format!("mls-welcome-wait/{}", hex(&scope.conversation_id));
    let existing = load_forgotten(client, &scope)?.map_or_default(|row| row.groups);
    let db = client.account_db()?;
    db.write_transaction(|| {
        let runtime = crate::mls::MlsRuntime::open_for(client, &[])?;
        let store = ConvStore::new(runtime.mls().kv());
        let mut groups = store.remove_scope(runtime.mls(), &scope.conversation_id)?;
        let db = client.account_db()?;
        if let Some(row) = db.load_actor_state::<ScopeRow>(&key)?
            && let Some(marker) = row.unconsented
        {
            for id in marker.groups {
                if let Ok(group) = ramflux_protocol::decode_base64url(&id)
                    && !groups.contains(&group)
                {
                    order::forget_group(runtime.mls(), &store, &group)?;
                    groups.push(group);
                }
            }
        }
        if !groups.is_empty() {
            evict_forgotten(client, &groups)?;
        }
        forget_parked(client, peer)?;
        db.remove_actor_state(&key)?;
        db.remove_actor_state(&wait_key)?;
        let mut remembered: Vec<String> =
            groups.iter().map(ramflux_protocol::encode_base64url).collect();
        for id in existing {
            if !remembered.contains(&id) {
                remembered.push(id);
            }
        }
        remembered.truncate(MAX_FORGOTTEN_GROUPS);
        if !remembered.is_empty() {
            db.persist_actor_state(
                &forgotten_key(&scope.conversation_id),
                &Forgotten { groups: remembered, expires_at: later(now_u64(), STRANGER_TTL) },
            )?;
        }
        Ok(())
    })
}

#[cfg(test)]
pub(crate) fn mark_unconsented_for_test(
    client: &RamfluxClient,
    scope: &super::Scope,
    now: u64,
    group_id: &[u8],
) -> Result<(), SdkError> {
    super::remember_scope_joined(client, scope, now, Some(group_id))
}
