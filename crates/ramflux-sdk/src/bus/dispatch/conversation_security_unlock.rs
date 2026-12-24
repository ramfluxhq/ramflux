// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Staged post-unlock MLS maintenance so queued actor commands run between Born-PQ mint/RPC steps.

use super::{
    daily_due, drain_welcomes_cooperative, ensure_self_group, inflight, key_packages, now_u64,
    now_unix_timestamp, order, recovery, replay_admitted_strangers, tick_scopes, welcome_wait,
};
use crate::bus::connection_manager::CooperativeYield;
use crate::prelude::{LocalBusAccountState, SdkError};

/// Unlock tick. `NotYetAvailable` does not fail the unlock. The caller logs anything else.
pub(crate) async fn on_unlock(account: &mut LocalBusAccountState) -> Result<(), SdkError> {
    if !prepare_step(account)? {
        return Ok(());
    }
    let daily = daily_due(&account.client, now_unix_timestamp()).unwrap_or(false);
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if is_transient_unlock_wait(&error) => return Ok(()),
        Err(error) => return Err(error),
    };
    let tick = async {
        let now = now_u64();
        let topped_up = key_packages::top_up_client(&account.client, &mut engine, now).await;
        match topped_up {
            Ok(_) => {}
            Err(error) if is_transient_unlock_wait(&error) => {}
            Err(error) => tracing::warn!(%error, "mls key package top-up"),
        }
        Box::pin(recovery::recover_marked(account, &mut engine, None)).await?;
        run_self_group(account, &mut engine, None).await;
        resume_inflight_and_welcomes(&account.client, &mut engine, None).await?;
        tick_scopes(account, &mut engine, daily, None).await
    }
    .await;
    account.apply_session_metadata(engine);
    ignore_not_yet_available(tick)?;
    Box::pin(super::super::conversation_pending::drain(account, None)).await
}

pub(crate) fn prepare_step(account: &LocalBusAccountState) -> Result<bool, SdkError> {
    // Unlock can install a native account before its writer attaches the connection channel.
    // The writer's MLS tick resumes this work after it can prepare native networking.
    if account.native_setup.is_some() && account.connection_work.is_none() {
        return Ok(false);
    }
    let _ = account.client.reconcile_accepted_custodian_agent_contacts();
    replay_admitted_strangers(&account.client)?;
    Ok(true)
}

pub(crate) fn is_daily_due(account: &LocalBusAccountState) -> bool {
    daily_due(&account.client, now_unix_timestamp()).unwrap_or(false)
}

pub(crate) async fn plan_top_up_step(
    account: &mut LocalBusAccountState,
) -> Result<Option<key_packages::TopUpPlan>, SdkError> {
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if is_transient_unlock_wait(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    let result = key_packages::plan_client_top_up(&account.client, &mut engine, now_u64()).await;
    account.apply_session_metadata(engine);
    match result {
        Ok(plan) => Ok(plan),
        Err(error) if is_transient_unlock_wait(&error) => Ok(None),
        Err(error) => {
            tracing::warn!(%error, "mls key package top-up");
            Ok(Some(key_packages::TopUpPlan { one_time: 0, last_resort: false }))
        }
    }
}

pub(crate) async fn publish_top_up_chunk_step(
    account: &mut LocalBusAccountState,
    plan: &mut key_packages::TopUpPlan,
) -> Result<Option<bool>, SdkError> {
    if plan.is_empty() {
        return Ok(Some(false));
    }
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if is_transient_unlock_wait(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    let result =
        key_packages::publish_client_top_up_chunk(&account.client, &mut engine, plan).await;
    account.apply_session_metadata(engine);
    match result {
        Ok(more) => Ok(Some(more)),
        Err(error) if is_transient_unlock_wait(&error) => Ok(Some(false)),
        Err(error) => {
            tracing::warn!(%error, "mls key package top-up");
            Ok(Some(false))
        }
    }
}

pub(crate) async fn recover_marked_step(
    account: &mut LocalBusAccountState,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<bool, SdkError> {
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if is_transient_unlock_wait(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let result = Box::pin(recovery::recover_marked(account, &mut engine, yield_signal)).await;
    account.apply_session_metadata(engine);
    map_step(result)
}

pub(crate) async fn self_group_step(
    account: &mut LocalBusAccountState,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<bool, SdkError> {
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if is_transient_unlock_wait(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    run_self_group(account, &mut engine, yield_signal).await;
    account.apply_session_metadata(engine);
    Ok(true)
}

pub(crate) async fn resume_and_drain_welcomes_step(
    account: &mut LocalBusAccountState,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<bool, SdkError> {
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if is_transient_unlock_wait(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let result = resume_inflight_and_welcomes(&account.client, &mut engine, yield_signal).await;
    account.apply_session_metadata(engine);
    map_step(result)
}

pub(crate) async fn tick_scopes_step(
    account: &mut LocalBusAccountState,
    daily: bool,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<bool, SdkError> {
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if is_transient_unlock_wait(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let result = tick_scopes(account, &mut engine, daily, yield_signal).await;
    account.apply_session_metadata(engine);
    map_step(result)
}

pub(crate) async fn drain_pending_step(
    account: &mut LocalBusAccountState,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<(), SdkError> {
    Box::pin(super::super::conversation_pending::drain(account, yield_signal)).await
}

async fn run_self_group(
    account: &mut LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    yield_signal: Option<CooperativeYield<'_>>,
) {
    if let Err(error) = ensure_self_group(account, engine).await
        && !welcome_wait::is_transient_self_group_wait(&error)
    {
        tracing::warn!(
            error_code = crate::bus::io::local_bus_error_code(&error),
            reason = error.diag_reason(),
            %error,
            "mls self group"
        );
    }
    if yield_signal.is_some_and(CooperativeYield::requested) {
        return;
    }
    let peers = account.client.reconcile_accepted_custodian_agent_contacts().unwrap_or_default();
    let Ok(own) = account.client.own_account_anchor() else { return };
    for peer in peers {
        if yield_signal.is_some_and(CooperativeYield::requested) {
            break;
        }
        if let Ok(scope) = super::Scope::dm_homed(&account.client, &own, &peer) {
            let _ = super::remember_scope_activity(
                &account.client,
                &scope,
                super::ScopeActivity::Maintenance,
            );
            let _ = super::ensure_dm_scope(
                &account.client,
                engine,
                &peer,
                "custodian-agent-dm",
                super::ScopeActivity::Maintenance,
            )
            .await;
        }
    }
}

async fn resume_inflight_and_welcomes(
    client: &crate::RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<(), SdkError> {
    if let Err(error) = inflight::resume(client, engine).await
        && !order::is_not_yet_available(&error)
    {
        tracing::warn!(%error, "mls first commit resume");
    }
    drain_welcomes_cooperative(client, engine, yield_signal).await
}

fn is_transient_unlock_wait(error: &SdkError) -> bool {
    order::is_not_yet_available(error)
        || matches!(error, SdkError::NetworkingPending | SdkError::NetworkingPendingContext { .. })
}

fn ignore_not_yet_available(result: Result<(), SdkError>) -> Result<(), SdkError> {
    match result {
        Err(error) if is_transient_unlock_wait(&error) => Ok(()),
        other => other,
    }
}

fn map_step(result: Result<(), SdkError>) -> Result<bool, SdkError> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if is_transient_unlock_wait(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{WelcomeSend, is_unsendable_oversize_welcome};
    use crate::SdkError;

    #[test]
    fn oversize_welcome_predicate_evicts_only_above_ciphertext_cap_on_payload_too_large() {
        let max_ct = ramflux_protocol::message::outer::MAX_CIPHERTEXT_BYTES;
        let seven_device_welcome = WelcomeSend {
            anchor: "anchor".into(),
            frame: vec![7_u8; 192 * 1024],
            created_at: 100,
            expires_at: 200,
        };
        let node_refusal = SdkError::GatewaySessionRejected("payload_too_large".into());
        assert!(
            !is_unsendable_oversize_welcome(&seven_device_welcome, &node_refusal),
            "valid <= MAX_CIPHERTEXT_BYTES welcome must remain queued for upgraded node retry"
        );
        let at_cap = WelcomeSend { frame: vec![7_u8; max_ct], ..seven_device_welcome.clone() };
        assert!(!is_unsendable_oversize_welcome(&at_cap, &SdkError::PayloadTooLarge));

        let unsendable = WelcomeSend { frame: vec![7_u8; max_ct + 1], ..seven_device_welcome };
        assert!(is_unsendable_oversize_welcome(&unsendable, &SdkError::PayloadTooLarge));
        assert!(is_unsendable_oversize_welcome(&unsendable, &node_refusal));
        assert!(
            !is_unsendable_oversize_welcome(&unsendable, &SdkError::NetworkingPending),
            "negative control: non-size transient errors never evict welcome outbox rows"
        );
    }
}
