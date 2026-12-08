// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Parked stranger Welcomes: the typed waiting state, the cap-overflow counter and the
//! `conversation.welcome_state` event. The parked rows themselves live in the parent module.

use super::{
    STRANGER_CAP, STRANGER_PREFIX, STRANGER_TTL, StrangerWelcome, later, now_u64, store_event,
};
use crate::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(super) const WELCOME_DROPPED_KEY: &str = "mls-stranger-dropped";
/// Event kind behind the `conversation.welcome_state` topic.
const WELCOME_STATE_EVENT: &str = "welcome-state";
/// Typed state of a DM whose Welcome waits for the primary device's contact consent.
pub(crate) const AWAITING_PRIMARY_CONSENT: &str = "awaiting_primary_consent";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DroppedWelcomes {
    dropped: u64,
    expires_at: i64,
}

pub(super) fn peer_of<'a>(own: &str, peers: &'a [String]) -> Option<&'a str> {
    peers.iter().map(String::as_str).find(|peer| *peer != own)
}

/// The cap keeps its bound. A refused Welcome is counted, logged, and surfaced as an event
/// and in `account.status`, never dropped silently.
pub(super) fn note_stranger_overflow(
    client: &RamfluxClient,
    stored: usize,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let dropped = db
        .load_actor_state::<DroppedWelcomes>(WELCOME_DROPPED_KEY)?
        .map_or(0, |row| row.dropped)
        .saturating_add(1);
    db.persist_actor_state(
        WELCOME_DROPPED_KEY,
        &DroppedWelcomes { dropped, expires_at: later(now_u64(), STRANGER_TTL) },
    )?;
    tracing::warn!(stored, cap = STRANGER_CAP, dropped, "stranger welcome cap reached; not stored");
    store_event(
        client,
        WELCOME_STATE_EVENT,
        "overflow",
        json!({
            "state": "cap_reached",
            "parked": stored,
            "cap": STRANGER_CAP,
            "dropped": dropped,
        }),
    )
}

pub(super) fn emit_welcome_state(
    client: &RamfluxClient,
    state: &str,
    peer: &str,
    parked: usize,
) -> Result<(), SdkError> {
    let id = ramflux_crypto::blake3_256_base64url("ramflux.mls.welcome-state.v1", peer.as_bytes());
    tracing::debug!(state, parked, "conversation welcome_state event");
    store_event(
        client,
        WELCOME_STATE_EVENT,
        &id,
        json!({ "state": state, "peer": peer, "parked": parked, "cap": STRANGER_CAP }),
    )
}

/// Parked Welcomes from not-yet-accepted peers that are still live.
pub(super) fn parked_rows(client: &RamfluxClient) -> Result<Vec<StrangerWelcome>, SdkError> {
    let db = client.account_db()?;
    let now = now_unix_timestamp();
    let mut rows = Vec::new();
    for key in db.actor_state_keys(STRANGER_PREFIX)? {
        if let Some(row) = db.load_actor_state::<StrangerWelcome>(&key)?
            && row.expires_at > now
        {
            rows.push(row);
        }
    }
    Ok(rows)
}

/// `{parked, cap, dropped}` for `account.status`. `dropped` counts Welcomes refused at the cap.
pub(crate) fn parked_summary(client: &RamfluxClient) -> Result<Value, SdkError> {
    let dropped = client
        .account_db()?
        .load_actor_state::<DroppedWelcomes>(WELCOME_DROPPED_KEY)?
        .map_or(0, |row| row.dropped);
    Ok(json!({ "parked": parked_rows(client)?.len(), "cap": STRANGER_CAP, "dropped": dropped }))
}

pub(super) fn parked_for_peer(
    client: &RamfluxClient,
    own: &str,
    peer: &str,
) -> Result<bool, SdkError> {
    Ok(parked_rows(client)?
        .iter()
        .any(|row| !row.from_own && peer_of(own, &row.peers) == Some(peer)))
}
