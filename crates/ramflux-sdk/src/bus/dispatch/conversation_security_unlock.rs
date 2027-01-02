// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Staged post-unlock MLS maintenance so queued actor commands run between Born-PQ mint/RPC steps.

use super::{
    ConvStore, DEVICE_ADD_PREFIX, WELCOME_OUTBOX, custody_changed, daily_due,
    drain_welcomes_cooperative, ensure_self_group, inflight, key_packages, local_scope_lost,
    now_u64, now_unix_timestamp, open_kv, order, recovery, replay_admitted_strangers, tick_scopes,
    tick_scopes_needs_session, welcome_wait,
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
    let now = now_u64();
    if !custody_changed(&account.client)? && !account.mls_tick.top_up_due(now) {
        return Ok(Some(key_packages::TopUpPlan { one_time: 0, last_resort: false }));
    }
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if is_transient_unlock_wait(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    let result = key_packages::plan_client_top_up(&account.client, &mut engine, now).await;
    account.apply_session_metadata(engine);
    match result {
        Ok(Some(plan)) => {
            if plan.is_empty() {
                account.mls_tick.note_top_up_sufficient(now);
            } else {
                account.mls_tick.clear_top_up_sufficient();
            }
            Ok(Some(plan))
        }
        Ok(None) => {
            account.mls_tick.clear_top_up_sufficient();
            Ok(None)
        }
        Err(error) if is_transient_unlock_wait(&error) => {
            account.mls_tick.clear_top_up_sufficient();
            Ok(None)
        }
        Err(error) => {
            account.mls_tick.clear_top_up_sufficient();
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
    if !recovery::has_marked_recovery(account)? {
        return Ok(true);
    }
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
    let now = now_u64();
    if self_group_steady_ready(account, now)? {
        return Ok(true);
    }
    let mut engine = match account.session_client().await {
        Ok(engine) => engine,
        Err(error) if is_transient_unlock_wait(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let completed = run_self_group(account, &mut engine, yield_signal).await;
    account.apply_session_metadata(engine);
    if completed {
        record_self_group_settled(account, now);
    } else {
        account.mls_tick.clear_self_group_settled();
    }
    Ok(true)
}

pub(crate) async fn resume_and_drain_welcomes_step(
    account: &mut LocalBusAccountState,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<bool, SdkError> {
    if !inflight::any(&account.client)?
        && account.client.account_db()?.actor_state_key_page(WELCOME_OUTBOX, 1)?.is_empty()
    {
        return Ok(true);
    }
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
    if !tick_scopes_needs_session(account, daily)? {
        return Ok(true);
    }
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

type SelfGroupTargets = (Option<u64>, Vec<(super::Scope, Option<u64>)>);

fn self_group_targets(
    client: &crate::RamfluxClient,
    now: u64,
) -> Result<SelfGroupTargets, SdkError> {
    let own = client.own_account_anchor()?;
    let own_epoch = client.born_v3_account.as_ref().map(|born| born.record().body.device_set_epoch);
    let peers = client.reconcile_accepted_custodian_agent_contacts().unwrap_or_default();
    let mut targets = Vec::with_capacity(1 + peers.len());
    targets.push((super::Scope::own(&own), own_epoch));
    for peer in peers {
        if let Ok(scope) = super::Scope::dm_homed(client, &own, &peer) {
            let peer_epoch = client
                .current_custody_authority(&peer, now)
                .ok()
                .flatten()
                .map(|authority| authority.envelope().body.device_set_epoch);
            targets.push((scope, peer_epoch));
        }
    }
    Ok((own_epoch, targets))
}

fn self_group_steady_ready(account: &LocalBusAccountState, now: u64) -> Result<bool, SdkError> {
    let db = account.client.account_db()?;
    if custody_changed(&account.client)?
        || !db.actor_state_key_page(WELCOME_OUTBOX, 1)?.is_empty()
        || !db.actor_state_keys(DEVICE_ADD_PREFIX)?.is_empty()
    {
        return Ok(false);
    }
    let Ok((own_epoch, targets)) = self_group_targets(&account.client, now) else {
        return Ok(false);
    };
    let target_ids: Vec<(Vec<u8>, Option<u64>)> =
        targets.iter().map(|(scope, epoch)| (scope.conversation_id.clone(), *epoch)).collect();
    if !account.mls_tick.self_group_settled_for(own_epoch, &target_ids, now) {
        return Ok(false);
    }
    let kv = open_kv(&account.client)?;
    let store = ConvStore::new(&kv);
    for (scope, _) in &targets {
        let Some(state) = store.get(&scope.conversation_id)? else {
            return Ok(false);
        };
        if state.removed || local_scope_lost(&account.client, scope)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn record_self_group_settled(account: &mut LocalBusAccountState, now: u64) {
    let Ok((own_epoch, targets)) = self_group_targets(&account.client, now) else {
        account.mls_tick.clear_self_group_settled();
        return;
    };
    let Ok(kv) = open_kv(&account.client) else {
        account.mls_tick.clear_self_group_settled();
        return;
    };
    let store = ConvStore::new(&kv);
    for (scope, _) in &targets {
        let present =
            store.get(&scope.conversation_id).ok().flatten().is_some_and(|state| !state.removed)
                && !local_scope_lost(&account.client, scope).unwrap_or(true);
        if !present {
            account.mls_tick.clear_self_group_settled();
            return;
        }
    }
    let target_ids =
        targets.into_iter().map(|(scope, epoch)| (scope.conversation_id, epoch)).collect();
    account.mls_tick.note_self_group_settled(own_epoch, target_ids, now);
}

async fn run_self_group(
    account: &mut LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    yield_signal: Option<CooperativeYield<'_>>,
) -> bool {
    let mut all_clean = true;
    if let Err(error) = ensure_self_group(account, engine).await {
        all_clean = false;
        if !welcome_wait::is_transient_self_group_wait(&error) {
            tracing::warn!(
                error_code = crate::bus::io::local_bus_error_code(&error),
                reason = error.diag_reason(),
                %error,
                "mls self group"
            );
        }
    }
    if yield_signal.is_some_and(CooperativeYield::requested) {
        return false;
    }
    let peers = account.client.reconcile_accepted_custodian_agent_contacts().unwrap_or_default();
    let Ok(own) = account.client.own_account_anchor() else { return false };
    for peer in peers {
        if yield_signal.is_some_and(CooperativeYield::requested) {
            return false;
        }
        if let Ok(scope) = super::Scope::dm_homed(&account.client, &own, &peer) {
            let _ = super::remember_scope_activity(
                &account.client,
                &scope,
                super::ScopeActivity::Maintenance,
            );
            if super::ensure_dm_scope(
                &account.client,
                engine,
                &peer,
                "custodian-agent-dm",
                super::ScopeActivity::Maintenance,
            )
            .await
            .is_err()
            {
                all_clean = false;
            }
        }
    }
    all_clean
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

    struct CountingTransport {
        frames: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        last: Option<crate::GatewayClientFrame>,
    }

    impl ramflux_transport::GatewaySessionFrameSink for CountingTransport {
        fn send_frame<'a>(
            &'a mut self,
            frame: &'a [u8],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), ramflux_transport::TransportError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                self.frames.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let decoded: crate::GatewayClientFrame = serde_json::from_slice(frame)
                    .map_err(|err| ramflux_transport::TransportError::Quic(err.to_string()))?;
                self.last = Some(decoded);
                Ok(())
            })
        }

        fn finish(&mut self) -> Result<(), ramflux_transport::TransportError> {
            Ok(())
        }
    }

    impl ramflux_transport::GatewaySessionFrameSource for CountingTransport {
        fn recv_idle_frame(
            &mut self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<u8>, ramflux_transport::TransportError>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(std::future::pending())
        }

        fn recv_frame(
            &mut self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<u8>, ramflux_transport::TransportError>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async move {
                let response = match self.last.take() {
                    Some(crate::GatewayClientFrame::Heartbeat { now }) => {
                        crate::GatewayServerFrame::Heartbeat { now }
                    }
                    Some(_) => crate::GatewayServerFrame::Nack {
                        reason: "mls_dm_frames_unsupported".to_owned(),
                    },
                    None => return std::future::pending().await,
                };
                serde_json::to_vec(&response)
                    .map_err(|err| ramflux_transport::TransportError::Quic(err.to_string()))
            })
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn steady_state_unlock_steps_skip_session_and_row_stats_while_state_changes_immediately_rearm()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::client::native_test_support::{Fixture as NativeFixture, mls as test_mls};
        use ramflux_storage::{MlsKvWrite, StorageError};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let mut alice = NativeFixture::new("steady-unlock-alice").await?;
        let mut bob = NativeFixture::new("steady-unlock-bob").await?;
        let custody_now = crate::custody::network_now()?;
        let alice_id = alice.client.account_db()?.local_account_id.clone();
        let bob_id = bob.client.account_db()?.local_account_id.clone();
        crate::custody::tests::mark_live(&alice.root.0, &alice_id, custody_now)?;
        crate::custody::tests::mark_live(&bob.root.0, &bob_id, custody_now)?;
        alice.client.initialize_born_v3_branch("primary", alice.vault.clone()).await?;
        bob.client.initialize_born_v3_branch("primary", bob.vault.clone()).await?;
        alice.client.persist_observed_identity_directory_now(&bob.manifest)?;
        bob.client.persist_observed_identity_directory_now(&alice.manifest)?;
        alice.client.establish_friend_link(
            "steady-unlock-link",
            &alice.manifest.principal_commitment,
            &bob.manifest.principal_commitment,
        )?;
        bob.client.establish_friend_link(
            "steady-unlock-link",
            &alice.manifest.principal_commitment,
            &bob.manifest.principal_commitment,
        )?;

        let now = super::now_u64();
        let self_gid = test_mls::ensure_dm(&alice.client, &alice.client, now)?;
        let _dm_gid = test_mls::ensure_dm(&alice.client, &bob.client, now)?;
        let own_scope = super::super::Scope::own(&alice.manifest.principal_commitment);
        let dm_scope = super::super::Scope::dm_homed(
            &alice.client,
            &alice.manifest.principal_commitment,
            &bob.manifest.principal_commitment,
        )?;
        super::super::remember_scope(&alice.client, &own_scope, now)?;
        super::super::remember_scope(&alice.client, &dm_scope, now)?;

        // Seed 512 x 8 KiB (4 MiB) filler rows into SQLCipher mls_kv.
        let mut filler = Vec::with_capacity(512);
        for idx in 0..512_u32 {
            filler.push(MlsKvWrite::Put {
                label: "MessageSecrets".to_owned(),
                key: format!("idle-filler-{idx:04}").into_bytes(),
                value: zeroize::Zeroizing::new(vec![0x3C; 8192]),
            });
        }
        alice
            .client
            .account_db()?
            .mls_kv()
            .commit_batch(filler, false, |_| Ok::<_, StorageError>(()))
            .map_err(|err| format!("seed filler failed: {err:?}"))?;

        let frames = Arc::new(AtomicUsize::new(0));
        let engine = crate::GatewaySessionEngine::with_test_transport(
            alice.config.clone(),
            Box::new(CountingTransport { frames: Arc::clone(&frames), last: None }),
        );
        let mut account = crate::bus::state::LocalBusAccountState::new(
            alice.client,
            engine,
            alice.manifest.principal_commitment.clone(),
        );

        let settle_now = super::now_u64();
        super::record_self_group_settled(&mut account, settle_now);
        account.mls_tick.note_top_up_sufficient(settle_now);
        account.mls_tick.note_scope_sweep(settle_now);
        frames.store(0, Ordering::SeqCst);

        // Positive control: 12 consecutive idle ticks emit 0 wire frames and report healthy scopes.
        for _ in 0..12 {
            let plan = super::plan_top_up_step(&mut account).await?.ok_or("expected plan")?;
            assert!(plan.is_empty());
            assert!(super::recover_marked_step(&mut account, None).await?);
            assert!(super::self_group_step(&mut account, None).await?);
            assert!(super::resume_and_drain_welcomes_step(&mut account, None).await?);
            assert!(super::tick_scopes_step(&mut account, false, None).await?);
        }
        assert_eq!(
            frames.load(Ordering::SeqCst),
            0,
            "12 steady-state idle unlock passes must issue 0 gateway session frames"
        );
        assert!(!super::local_scope_lost(&account.client, &own_scope)?);
        assert!(!super::local_scope_lost(&account.client, &dm_scope)?);

        // Negative control 1: custody head change immediately breaks steady-state gating.
        super::super::mark_custody_head_changed(&account.client)?;
        assert!(!super::self_group_steady_ready(&account, super::now_u64())?);
        assert!(super::tick_scopes_needs_session(&mut account, false)?);
        let _ = super::plan_top_up_step(&mut account).await?;
        assert!(
            frames.load(Ordering::SeqCst) >= 1,
            "negative control: custody head change must immediately re-arm network top-up check"
        );
        super::super::clear_custody(&account.client)?;
        let re_now = super::now_u64();
        super::record_self_group_settled(&mut account, re_now);
        account.mls_tick.note_top_up_sufficient(re_now);
        account.mls_tick.note_scope_sweep(re_now);

        // Negative control 2: session reset on disconnect immediately re-arms top-up and self-group.
        account.mls_tick.reset_session();
        assert!(account.mls_tick.top_up_due(super::now_u64()));
        assert!(!super::self_group_steady_ready(&account, super::now_u64())?);
        super::record_self_group_settled(&mut account, super::now_u64());
        assert!(super::self_group_steady_ready(&account, super::now_u64())?);

        // Negative control 3: deleting the self-group GroupState row is detected in O(1) by
        // local_scope_lost and immediately re-arms both self_group_step and tick_scopes_step.
        let gid_key = ramflux_mls::storage::message_secrets_row_key(&self_gid)
            .map_err(|err| format!("serialize group key failed: {err:?}"))?;
        assert!(
            account
                .client
                .account_db()?
                .mls_kv()
                .exists("GroupState", &gid_key)
                .map_err(|err| format!("exists before delete failed: {err:?}"))?,
            "precondition: self-group GroupState row must exist under serialized GroupId key"
        );
        account
            .client
            .account_db()?
            .mls_kv()
            .commit_batch(
                vec![MlsKvWrite::Delete { label: "GroupState".to_owned(), key: gid_key.clone() }],
                false,
                |_| Ok::<_, StorageError>(()),
            )
            .map_err(|err| format!("delete GroupState failed: {err:?}"))?;
        assert!(
            !account
                .client
                .account_db()?
                .mls_kv()
                .exists("GroupState", &gid_key)
                .map_err(|err| format!("exists after delete failed: {err:?}"))?,
            "postcondition: self-group GroupState row must be removed"
        );
        assert!(
            super::local_scope_lost(&account.client, &own_scope)?,
            "negative control: missing GroupState row must immediately report local_scope_lost"
        );
        assert!(!super::self_group_steady_ready(&account, super::now_u64())?);
        assert!(super::tick_scopes_needs_session(&mut account, false)?);
        Ok(())
    }
}
