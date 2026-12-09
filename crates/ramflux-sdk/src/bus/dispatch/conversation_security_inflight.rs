// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! First commits that may be accepted at the orderer while this device never saw the answer.
//!
//! A marker is written before a first commit is submitted and removed once the submission
//! returned. A stop or crash that drops the submission after the orderer accepted it leaves the
//! marker and the staged first commit (`mls/establish/<scope>`, which holds the Welcome). The
//! peer then waits for a Welcome that only this device can send. [`resume`] finishes such
//! establishments: it re-submits the staged commit, adopts the group the orderer names, and queues
//! its Welcome in the durable outbox. It runs in the graceful-stop flush and on every unlock.

use super::{
    ConvStore, EstablishKind, EstablishOutcome, Scope, SdkError, establish_result, evict_forgotten,
    hex, later, now_u64, now_unix_timestamp, order,
};
use crate::client::RamfluxClient;
use serde::{Deserialize, Serialize};

const INFLIGHT_PREFIX: &str = "mls-establish-inflight/";
/// A staged first commit older than this is not resumed.
const INFLIGHT_TTL_SECS: u64 = 7 * 86_400;
/// Markers resumed per pass.
const RESUME_PAGE: u32 = 16;

/// One first commit whose submission has not returned.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Inflight {
    /// The peer anchor, or the own anchor for the own-device group.
    anchor: String,
    conversation: String,
    operation: String,
    re_establish: bool,
    expires_at: i64,
}

fn key(scope: &Scope) -> String {
    format!("{INFLIGHT_PREFIX}{}", hex(&scope.conversation_id))
}

/// Record that a first commit of `scope` is about to be submitted.
///
/// # Errors
/// Storage failure.
pub(super) fn mark(
    client: &RamfluxClient,
    scope: &Scope,
    anchor: &str,
    conversation: &str,
    operation: &str,
    kind: EstablishKind,
) -> Result<(), SdkError> {
    client.account_db()?.persist_actor_state(
        &key(scope),
        &Inflight {
            anchor: anchor.to_owned(),
            conversation: conversation.to_owned(),
            operation: operation.to_owned(),
            re_establish: kind == EstablishKind::ReEstablish,
            expires_at: later(now_u64(), INFLIGHT_TTL_SECS),
        },
    )?;
    Ok(())
}

/// The submission of `scope`'s first commit returned an answer.
///
/// # Errors
/// Storage failure.
pub(super) fn clear(client: &RamfluxClient, scope: &Scope) -> Result<(), SdkError> {
    client.account_db()?.remove_actor_state(&key(scope))?;
    Ok(())
}

/// Whether a marked first commit waits for [`resume`].
///
/// # Errors
/// Storage failure.
pub(super) fn any(client: &RamfluxClient) -> Result<bool, SdkError> {
    Ok(!client.account_db()?.actor_state_key_page(INFLIGHT_PREFIX, 1)?.is_empty())
}

/// Finish every marked first commit and queue the Welcome of each group the orderer holds.
/// Stops at the first answer that asks to wait; the remaining markers stay for the next pass.
///
/// # Errors
/// Storage, MLS and gateway failures; the markers stay.
pub(super) async fn resume(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    db.expire_actor_states(INFLIGHT_PREFIX, now_unix_timestamp())?;
    let own = client.own_account_anchor()?;
    for row_key in db.actor_state_key_page(INFLIGHT_PREFIX, RESUME_PAGE)? {
        let Some(row) = db.load_actor_state::<Inflight>(&row_key)? else { continue };
        let scope = if row.anchor == own {
            Scope::own(&own)
        } else {
            Scope::dm_homed(client, &own, &row.anchor)?
        };
        let outcome = {
            let peers: Vec<&str> = scope.anchors.iter().map(String::as_str).collect();
            let runtime = crate::mls::MlsRuntime::open_for(client, &peers)?;
            let store = ConvStore::new(runtime.mls().kv());
            order::resume_establish(engine, runtime.mls(), &store, &scope, now_u64()).await?
        };
        match outcome {
            Some(outcome @ EstablishOutcome::Established { .. }) => {
                tracing::info!("MLS first commit resumed; Welcome queued");
                let kind = if row.re_establish {
                    EstablishKind::ReEstablish
                } else {
                    EstablishKind::Create
                };
                let held = establish_result(
                    client,
                    &scope,
                    &row.conversation,
                    &row.operation,
                    kind,
                    outcome,
                )?;
                evict_forgotten(client, &held.forgotten)?;
                db.remove_actor_state(&row_key)?;
            }
            None | Some(EstablishOutcome::LostRace(_)) => db.remove_actor_state(&row_key)?,
            Some(EstablishOutcome::NotYetAvailable | EstablishOutcome::RateLimited { .. }) => {
                return Ok(());
            }
        }
    }
    Ok(())
}
