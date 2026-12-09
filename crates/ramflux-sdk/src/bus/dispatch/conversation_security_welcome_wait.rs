// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local hold of a first send whose group the orderer names but whose Welcome has not arrived.
//!
//! Without it every send attempt asks the orderer for the scope's `status`, and a caller that
//! retries quickly spends the account's `status` quota; the orderer then answers `rate_limited`
//! for every later attempt, including the one after the Welcome arrived. While the hold lasts a
//! send waits without a network call, unless the named group has been joined meanwhile. A
//! `rate_limited` answer holds for the wait the orderer gave.

use super::{Scope, SdkError, hex, later, now_u64, now_unix_timestamp, order};
use crate::client::RamfluxClient;
use crate::mls::SqlMlsKv;
use serde::{Deserialize, Serialize};

const WAIT_PREFIX: &str = "mls-welcome-wait/";
/// Seconds between two `status` lookups while a Welcome is awaited.
const WELCOME_WAIT_SECS: u64 = 2;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WelcomeWait {
    /// Base64url id of the awaited group; `None` after a `rate_limited` answer.
    group_id: Option<String>,
    not_before: u64,
    expires_at: i64,
}

fn key(scope: &Scope) -> String {
    format!("{WAIT_PREFIX}{}", hex(&scope.conversation_id))
}

/// What a held send answers now; `None` when the send may ask the orderer.
///
/// # Errors
/// Storage failure.
pub(super) fn held(
    client: &RamfluxClient,
    mls: &ramflux_mls::Mls<SqlMlsKv>,
    scope: &Scope,
) -> Result<Option<SdkError>, SdkError> {
    let db = client.account_db()?;
    let Some(row) = db.load_actor_state::<WelcomeWait>(&key(scope))? else { return Ok(None) };
    let now = now_u64();
    if now >= row.not_before {
        db.remove_actor_state(&key(scope))?;
        return Ok(None);
    }
    let Some(group) = row.group_id else {
        return Ok(Some(order::status_rate_limited(row.not_before.saturating_sub(now))));
    };
    let joined = ramflux_protocol::decode_base64url(&group)
        .is_ok_and(|group_id| mls.status(&group_id).is_ok());
    if joined {
        db.remove_actor_state(&key(scope))?;
        return Ok(None);
    }
    Ok(Some(SdkError::NetworkingPending))
}

/// Hold the scope: for a Welcome of `group_id`, or after a `rate_limited` answer for `secs`.
///
/// # Errors
/// Storage failure.
pub(super) fn hold(
    client: &RamfluxClient,
    scope: &Scope,
    group_id: Option<&[u8]>,
    secs: Option<u64>,
) -> Result<(), SdkError> {
    let not_before = now_u64().saturating_add(secs.unwrap_or(WELCOME_WAIT_SECS));
    let db = client.account_db()?;
    db.expire_actor_states(WAIT_PREFIX, now_unix_timestamp())?;
    db.persist_actor_state(
        &key(scope),
        &WelcomeWait {
            group_id: group_id.map(ramflux_protocol::encode_base64url),
            not_before,
            expires_at: later(not_before, 0),
        },
    )?;
    Ok(())
}
