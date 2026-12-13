// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Debug-only digest and a coherent view of the transport's installed keys.

use ramflux_mls::CallKeying;
use serde_json::{Value, json};

use super::{State, invalid};
use crate::SdkError;
use crate::client::RamfluxClient;

pub(super) fn digest(keying: &CallKeying) -> [u8; 8] {
    let hash = blake3::hash(keying.base_key.as_ref());
    let mut digest = [0_u8; 8];
    for (out, byte) in digest.iter_mut().zip(hash.as_bytes()) {
        *out = *byte;
    }
    digest
}

pub(crate) fn read(client: &RamfluxClient, call_id: &str) -> Result<Value, SdkError> {
    let call = client.voice_calls.get(call_id).ok_or_else(|| invalid("call not live"))?;
    if call.media_held || call.row.state != "active" {
        return Err(invalid("call is not active"));
    }
    let database = client.account_db()?.mls_kv();
    // Same lock order as installation: hub, then transport crypto. No MLS reads
    // and no await: pending material cannot masquerade as an installed snapshot.
    let guard = client.voice.lock();
    let session = guard.sessions.get(call_id).ok_or_else(|| invalid("voice transport not open"))?;
    if !session.database.matches(&database) {
        return Err(invalid("voice transport belongs to another account worker"));
    }
    let State::Active(transport) = &session.state else {
        return Err(invalid("voice transport is not active"));
    };
    let installed = transport.key_state().map_err(super::super::map_error)?;
    if installed.epoch != session.epoch {
        return Err(invalid("voice installed epoch differs from its reserved material"));
    }
    Ok(json!({
        "call_id": call_id,
        "epoch": installed.epoch,
        "kids_send": installed.kids_send,
        "kids_recv": installed.kids_recv,
        "base_key_b3": crate::client::contact::bytes_to_hex(&session.base_key_b3),
        "media_generation": call.row.media_generation.saturating_add(session.bumps),
        "signaling_generation": call.signaling_generation,
    }))
}
