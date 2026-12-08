// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Autonomous delivery always observes fresh home/centre state before resending identical bytes.
use super::{Prepared, prepare, w};
use crate::username_directory::SignedUsernameChange;
use crate::{
    SdkError,
    prelude::{LocalBusDaemonState, LocalBusFrame, local_bus_account},
};

pub(in crate::bus) fn delivery_status(
    state: &LocalBusDaemonState,
    id: &str,
) -> Result<Option<Prepared>, SdkError> {
    if !w::enabled() {
        return Ok(None);
    }
    let account = local_bus_account(state, id)?;
    if let Some(policy) = account
        .client
        .account_db()?
        .load_actor_state::<ramflux_protocol::account_reach::ReachPolicy>(
        &format!("reach/change/{}", account.principal_commitment),
    )? {
        return Ok(Some(prepare(
            &LocalBusFrame::request(
                "reach-retry",
                Some(id.into()),
                "account",
                "account.reach.set",
                serde_json::json!({"mode":policy.body.mode,"expected_revision":policy.body.expected_revision,"operation_id":policy.body.operation_id}),
            ),
            state,
        )?));
    }
    if reach_sync_required(state, id)? {
        return Ok(Some(prepare(
            &LocalBusFrame::request(
                "reach-sync",
                Some(id.into()),
                "account",
                "account.reach.get",
                serde_json::json!({}),
            ),
            state,
        )?));
    }
    // An unacknowledged relationship generation is pending work and goes before the periodic
    // grants read: that read is due on every idle tick and would otherwise starve the report.
    if let Some(prepared) = super::relationship::prepare(state, id)? {
        return Ok(Some(prepared));
    }
    if grants_refresh_due(state, id)? {
        return Ok(Some(prepare(
            &LocalBusFrame::request(
                "reach-grants-refresh",
                Some(id.into()),
                "account",
                "account.reach.get",
                serde_json::json!({}),
            ),
            state,
        )?));
    }
    if account
        .client
        .account_db()?
        .load_actor_state::<SignedUsernameChange>(&format!(
            "username/intent/{}",
            account.principal_commitment
        ))?
        .is_none()
        && account
            .client
            .account_db()?
            .username_recovery_candidates(&account.principal_commitment)?
            .is_empty()
        && account.client.account_db()?.username_floor(&account.principal_commitment)?.is_none()
    {
        return Ok(None);
    }
    Ok(Some(prepare(
        &LocalBusFrame::request(
            "username-reconcile",
            Some(id.into()),
            "username",
            "username.status",
            serde_json::json!({}),
        ),
        state,
    )?))
}
pub(in crate::bus) fn delivery_retry(
    state: &LocalBusDaemonState,
    id: &str,
    body: &serde_json::Value,
) -> Result<Option<Prepared>, SdkError> {
    if body.get("relationship_revision").is_some() {
        return Ok(None);
    }
    if body.get("policy").is_some() && body.get("revision").is_some() {
        return Ok(None);
    }
    let status: w::NativeUsernameStatus = serde_json::from_value(body.clone())?;
    let account = local_bus_account(state, id)?;
    let Some(intent) = account.client.account_db()?.load_actor_state::<SignedUsernameChange>(
        &format!("username/intent/{}", account.principal_commitment),
    )?
    else {
        return Ok(None);
    };
    // A pending home owns delivery already. Never rebase, extend, or sign replacement work.
    if status.state == w::NativeUsernameState::Pending
        || crate::custody::network_now()? >= intent.operation.body.expires_at
        || status.receipt.as_ref().map_or(0, |receipt| receipt.body.epoch)
            != intent.operation.body.expected_epoch
    {
        return Ok(None);
    }
    Ok(Some(prepare(
        &LocalBusFrame::request(
            "username-retry",
            Some(id.into()),
            "username",
            "username.mutate",
            serde_json::json!({"phase":"submit", "signed":intent}),
        ),
        state,
    )?))
}

fn grants_refresh_due(state: &LocalBusDaemonState, id: &str) -> Result<bool, SdkError> {
    if state.config.username_directory.is_none() {
        return Ok(false);
    }
    let account = local_bus_account(state, id)?;
    let observed = account
        .client
        .account_db()?
        .load_actor_state::<i64>(&format!(
            "reach/grants-observed/{}",
            account.principal_commitment
        ))?
        .unwrap_or(0);
    Ok(crate::time::now_unix_timestamp().saturating_sub(observed) >= 5)
}

fn reach_sync_required(state: &LocalBusDaemonState, id: &str) -> Result<bool, SdkError> {
    if state.config.username_directory.is_none() {
        return Ok(false);
    }
    let account = local_bus_account(state, id)?;
    let db = account.client.account_db()?;
    Ok(crate::account_reach::sync_pending(db, &account.principal_commitment)?
        || db
            .load_actor_state::<ramflux_protocol::account_reach::ReachRecord>(&format!(
                "reach/floor/{}",
                account.principal_commitment
            ))?
            .is_none())
}
