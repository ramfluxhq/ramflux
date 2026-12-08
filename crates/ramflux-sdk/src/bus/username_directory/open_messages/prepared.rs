// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Already sealed MLS prerequisites use the same cancellable, writer-external work flight.
use super::{SdkError, delivery};
use crate::{GatewaySessionAccess, RamfluxClient, prelude::LocalBusAccountState};
use serde::{Deserialize, Serialize};

const PREFIX: &str = "reach/prepared/";
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    peer_root: String,
    envelope: ramflux_protocol::Envelope,
    expires_at: i64,
    submitted: bool,
    refused: Option<String>,
}

/// Retain the exact refused bytes. The caller's existing outbox advances only after submission.
pub(crate) async fn submit_or_queue(
    client: &RamfluxClient,
    engine: &mut impl GatewaySessionAccess,
    envelope: ramflux_protocol::Envelope,
    peer_root: &str,
    expires_at: i64,
) -> Result<(), SdkError> {
    let key = format!("{PREFIX}{}", envelope.envelope_id);
    let db = client.account_db()?;
    if let Some(pending) = db.load_actor_state::<Pending>(&key)? {
        if pending.envelope != envelope || pending.peer_root != peer_root {
            return Err(SdkError::ReplayMismatch);
        }
        if pending.submitted {
            db.remove_actor_state(&key)?;
            return Ok(());
        }
        if let Some(code) = pending.refused {
            db.remove_actor_state(&key)?;
            return Err(SdkError::GatewaySessionRejected(code));
        }
        return Err(SdkError::NetworkingPending);
    }
    match crate::client::recipient_home::submit_addressed(
        client,
        engine,
        envelope.clone(),
        Some(peer_root),
        None,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(error) if cost_required(&error) => {
            db.expire_actor_states(PREFIX, crate::time::now_unix_timestamp())?;
            crate::bus::dispatch::conversation_journal::capacity(client, PREFIX)?;
            db.persist_actor_state(
                &key,
                &Pending {
                    peer_root: peer_root.into(),
                    envelope,
                    expires_at,
                    submitted: false,
                    refused: None,
                },
            )?;
            Err(SdkError::NetworkingPending)
        }
        Err(error) => Err(error),
    }
}

fn cost_required(error: &SdkError) -> bool {
    matches!(error, SdkError::GatewaySessionRejected(code) if code == "send_cost_required")
        || matches!(
            error.custody_refusal(),
            Some(ramflux_protocol::custody::CustodyRefusal::SendCostRequired)
        )
}

pub(super) async fn prepare_next(
    account: &mut LocalBusAccountState,
) -> Result<Option<delivery::Flight>, SdkError> {
    account.client.account_db()?.expire_actor_states(PREFIX, crate::time::now_unix_timestamp())?;
    let keys = account.client.account_db()?.actor_state_key_page(PREFIX, 32)?;
    for key in keys {
        let Some(pending) = account.client.account_db()?.load_actor_state::<Pending>(&key)? else {
            continue;
        };
        if pending.submitted || pending.refused.is_some() {
            continue;
        }
        if account.client.friend_rejection_reason(&pending.peer_root)?.is_some() {
            continue;
        }
        let engine = account.session_client().await?;
        let result =
            delivery::verified_job(account, &engine, &pending.peer_root, true, false).await;
        account.apply_session_metadata(engine);
        let (_, job) = result?;
        return Ok(Some(delivery::Flight {
            key,
            generation: delivery::generation(account)?,
            copy: 0,
            prepared: true,
            envelope: pending.envelope,
            job,
        }));
    }
    Ok(None)
}

pub(super) async fn complete(
    account: &mut LocalBusAccountState,
    flight: delivery::Flight,
    cost: Option<ramflux_protocol::send_cost::SendCost>,
) -> Result<(), SdkError> {
    let Some(mut pending) =
        account.client.account_db()?.load_actor_state::<Pending>(&flight.key)?
    else {
        return Ok(());
    };
    if pending.submitted
        || pending.refused.is_some()
        || pending.expires_at <= crate::time::now_unix_timestamp()
    {
        return Ok(());
    }
    if pending.envelope != flight.envelope {
        return Err(SdkError::ReplayMismatch);
    }
    if account.client.friend_rejection_reason(&pending.peer_root)?.is_some() {
        return Err(SdkError::LocalBusPermissionDenied);
    }
    let mut engine = account.session_client().await?;
    let result = crate::client::recipient_home::submit_addressed(
        &account.client,
        &mut engine,
        flight.envelope,
        Some(&pending.peer_root),
        cost,
    )
    .await;
    account.apply_session_metadata(engine);
    if let Err(error) = result {
        if let Some(code) = terminal_refusal_code(&error) {
            pending.refused = Some(code.to_owned());
            account.client.account_db()?.persist_actor_state(&flight.key, &pending)?;
        }
        return Err(error);
    }
    pending.submitted = true;
    account.client.account_db()?.persist_actor_state(&flight.key, &pending)?;
    Ok(())
}

fn terminal_refusal_code(error: &SdkError) -> Option<&'static str> {
    match error {
        SdkError::GatewaySessionRejected(code) if code == "recipient_blocked" => {
            Some("recipient_blocked")
        }
        SdkError::GatewaySessionRejected(code) if code == "reach_closed" => Some("reach_closed"),
        _ => match error.custody_refusal() {
            Some(ramflux_protocol::custody::CustodyRefusal::RecipientBlocked) => {
                Some("recipient_blocked")
            }
            Some(ramflux_protocol::custody::CustodyRefusal::ReachClosed) => Some("reach_closed"),
            _ => None,
        },
    }
}
