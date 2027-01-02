// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]
//! `lifecycle_fence` through the real account runtime. A real loopback gateway serves one
//! signed message. Generation 1 pulls the page and holds its `ApplyPage` (a held result).
//! The real `account.lock` command stops that connection (bound: under one second). The
//! held result is then released into the actor at generation 1 after a new connection owns
//! generation 2: it must write nothing, apply nothing and ACK nothing. After the reopen, the
//! Connected `PrepareReceive` recovers the staged copy from disk (the router no longer has
//! it) into the plan, and the activated `ApplyPage` applies exactly once with exactly one ACK.
//! A second Connected after that apply+ACK delivers 0 new messages and 0 new ACKs. Negatives:
//! dropping the actor generation check makes the stale release write the message; dropping
//! the recovery feed leaves the plan without the row.
use super::fixture::{Case, Fixture};
use super::receive_ack::command;
use crate::bus::connection_manager::AccountWork;
use crate::bus::events::EventBatch;
use crate::bus::runtime_limits::RuntimeTimeouts;
use crate::gateway::session_push::{IncarnationId, SessionMode};
use crate::prelude::*;
use ramflux_storage::{ReceiveExpectation, ReceiveMigrate, ReceiveStage};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch};

pub(super) const PUSH_E: &str = "0123456789abcdef0123456789abcdef";
/// Inner real-time watchdog budget. QA default-thread whole-module wall time
/// of `held()`+`ack_fence()` was 20.8-25.0 s over 5 runs (worst 24.976 s);
/// 45 s is ~1.8x that worst case and stays below the CI nextest kill point
/// (`.config/nextest.toml`: 30 s period x terminate-after 2 = 60 s).
const LIFECYCLE_FENCE_GUARD: Duration = Duration::from_secs(45);
/// Outer timeout margin so the inner watchdog's message is the one that reports a hang.
const LIFECYCLE_FENCE_OUTER: Duration = Duration::from_secs(47);

pub(super) fn limits() -> RuntimeTimeouts {
    RuntimeTimeouts::held_for_test()
}

/// Installs the scripted gateway config on a reopened account and binds its pairing admission
/// to that account's current database. The config was cloned from the account that opened the
/// fixture; its admission reader points at a database that is closed by now, and a closed
/// reader makes the custody connection refuse with `PublicationPending`.
pub(super) fn bind_config(
    account: &mut LocalBusAccountState,
    config: &GatewaySessionConfig,
) -> Result<(), SdkError> {
    account.gateway_config = config.clone();
    account.gateway_config.pairing_admission =
        Some(Arc::new(account.client.account_db()?.pairing_admission_reader()));
    account.target_delivery_id = account.gateway_config.target_delivery_id.clone();
    Ok(())
}

pub(super) fn open_account(
    root: &Path,
    config: &GatewaySessionConfig,
    commitment: &str,
) -> Result<LocalBusAccountState, SdkError> {
    let mut account = super::fixture::open_source(&root.join("source"), config)?;
    account.principal_commitment = commitment.to_owned();
    bind_config(&mut account, config)?;
    account.engine = None;
    crate::bus::dispatch::object::hydrate_local_object_state(&mut account)?;
    Ok(account)
}

pub(super) fn runtime_for(
    account: LocalBusAccountState,
    root: &Path,
) -> super::super::AccountRuntime {
    let (commands, receiver) = mpsc::channel(8);
    let (stop, shutdown) = watch::channel(false);
    let (events, mut batches) = mpsc::channel::<EventBatch>(64);
    tokio::spawn(async move {
        while let Some(batch) = batches.recv().await {
            let _ = batch.accepted.send(());
        }
    });
    let (connection_sender, connection_work) =
        crate::bus::connection_manager::WorkSender::channel_with_urgent(8);
    let (head_completion_sender, head_rx) = crate::bus::connection_manager::WorkSender::channel(1);
    let (lifecycle_sender, lifecycle) = mpsc::channel(4);
    let (preempt_sender, preempt) = watch::channel(0_u64);
    std::mem::forget((commands, stop, lifecycle_sender, preempt_sender));
    super::super::AccountRuntime {
        attachment_sends: crate::bus::account_runtime::attachment_sends::AttachmentSends::default(),
        send_flights: crate::bus::account_runtime::send_flights::Flights::default(),
        timeouts: limits(),
        id: "sender".into(),
        state: crate::bus::state::LocalBusDaemonState {
            account_index: None,
            config: LocalBusConfig::new(root.join("bus.sock"), root.join("source")),
            nodes: crate::node::NodeStore::default(),
            accounts: BTreeMap::from([("sender".into(), account)]),
            active_account_id: None,
            attended_accounts: BTreeSet::new(),
            subscribers: BTreeMap::new(),
        },
        receiver,
        lifecycle,
        preempt,
        journal_wake: watch::channel(0_u64).0,
        command_waiting: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        readers: Arc::new(std::sync::Mutex::new(None)),
        events,
        shutdown,
        courier: None,
        networking_expiry_pending: None,
        networking_expiry_warned: false,
        networking_observation_warned: false,
        transfers: super::super::uploads::Transfers::start(),
        connection_sender,
        connection_work,
        head_completion_sender,
        head_rx,
        deferred: std::collections::VecDeque::new(),
        ledger: None,
        publications: std::collections::VecDeque::new(),
        ready_commands: crate::bus::account_runtime::ready_commands::Queue::default(),
        resume_receive_until: None,
        groups: None,
        transient: crate::bus::account_runtime::TransientHost::default(),
        pairing: crate::bus::account_runtime::pairing_calls::Calls::default(),
        username: crate::bus::account_runtime::username_calls::Calls::default(),
        open_cost: crate::bus::account_runtime::open_cost_calls::Calls::default(),
        receive_gate_hook: None,
        courier_events: None,
    }
}

pub(super) fn account_of(
    runtime: &super::super::AccountRuntime,
) -> Result<&LocalBusAccountState, SdkError> {
    runtime.state.accounts.get("sender").ok_or(SdkError::LocalBus("account".into()))
}

fn messages(runtime: &super::super::AccountRuntime) -> Result<usize, SdkError> {
    Ok(account_of(runtime)?
        .client
        .direct_messages(&super::fixture::direct_conversation(&account_of(runtime)?.client)?)?
        .len())
}

pub(super) fn acked(
    gateway: &std::sync::Mutex<super::fixture::Gateway>,
) -> Result<usize, SdkError> {
    Ok(gateway.lock().map_err(|_| SdkError::LocalBus("gateway".into()))?.ack_sends)
}

fn no_pending_intents(runtime: &super::super::AccountRuntime) -> bool {
    let Ok(account) = account_of(runtime) else {
        return false;
    };
    let Ok(db) = account.client.account_db() else {
        return false;
    };
    db.receive_ledger_snap_for_test(&account.target_delivery_id)
        .is_ok_and(|snap| snap.intents.is_empty())
}

/// Dormant W0 staging: the router delivered this entry and its durable copy is on disk.
pub(super) fn stage(account: &LocalBusAccountState, entry: &GatewayInboxEntry) -> Case {
    let target = account.target_delivery_id.clone();
    let db = account.client.account_db()?;
    let _ = db.activate_receive_ledger(ReceiveMigrate { target: &target, incarnation: PUSH_E })?;
    let bytes = serde_json::to_vec(entry)?;
    let expected = ReceiveExpectation {
        target: &target,
        incarnation: PUSH_E,
        cursor: 0,
        generation: 1,
        erasure_generation: db.privacy_erasure_generation()?,
    };
    db.receive_transaction(expected, 1, |tx| {
        tx.stage(ReceiveStage {
            target: &target,
            incarnation: PUSH_E,
            sequence: entry.inbox_seq,
            entry_json: &bytes,
            admission_key: "authenticated-key",
            retain_until: now_unix_timestamp() + 300,
            first_seen: 1,
        })
    })?;
    Ok(())
}

/// The Push coordinates `actor_turn` reads. The handle owns the live engine, so a dormant
/// engine stands in as the coordinate carrier and is moved to the reopened account.
pub(super) fn push_engine(
    mut engine: GatewaySessionEngine,
) -> Result<GatewaySessionEngine, SdkError> {
    engine.mode = SessionMode::Push {
        incarnation: IncarnationId::try_from(PUSH_E.to_owned())
            .map_err(|error| SdkError::LocalBus(error.to_string()))?,
    };
    Ok(engine)
}

pub(super) fn generation_of(runtime: &super::super::AccountRuntime) -> Result<u64, SdkError> {
    Ok(account_of(runtime)?
        .connection
        .as_ref()
        .ok_or(SdkError::GatewaySessionNotEstablished)?
        .generation())
}

/// Drives the connection work the way `serve` does until `done` holds. Returns the first
/// `ApplyPage` instead of applying it when `hold` is set (a held page/result).
pub(super) async fn pump(
    runtime: &mut super::super::AccountRuntime,
    hold: bool,
    mut done: impl FnMut(&super::super::AccountRuntime) -> bool,
) -> Result<Option<AccountWork>, Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if done(runtime) {
                return Ok(None);
            }
            let Some(work) = runtime.recv_connection_work().await else {
                return Err("connection work channel closed".into());
            };
            if hold && matches!(work, AccountWork::ApplyPage { .. }) {
                return Ok(Some(work));
            }
            runtime.apply_connection_work(work).await?;
        }
    })
    .await
    .expect("lifecycle connection-work hang guard expired")
}

/// Drives connection work until no new work arrives for `quiet`.
pub(super) async fn pump_quiet(
    runtime: &mut super::super::AccountRuntime,
    quiet: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last = Instant::now();
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(20), runtime.recv_connection_work()).await
        {
            Ok(Some(work)) => {
                runtime.apply_connection_work(work).await?;
                last = Instant::now();
            }
            Ok(None) => return Err("connection work channel closed".into()),
            Err(_) => {
                if last.elapsed() >= quiet {
                    return Ok(());
                }
            }
        }
    }
    Err("pump quiet deadline".into())
}

#[tokio::test(flavor = "current_thread")]
async fn lifecycle_fence() -> Case {
    tokio::time::timeout(
        LIFECYCLE_FENCE_OUTER,
        LocalSet::new().run_until(Box::pin(crate::bus::connection_manager::tests::watchdog_for(
            LIFECYCLE_FENCE_GUARD,
            Box::pin(async {
                Box::pin(held()).await?;
                Box::pin(super::receive_ack::ack_fence()).await
            }),
        ))),
    )
    .await
    .expect("lifecycle_fence hang guard expired")
}

async fn held() -> Case {
    let mut fixture = Box::pin(Fixture::new("lifecycle-fence")).await?;
    fixture.inbound().await?;
    let Fixture { root, mut source, peer, sibling, gateway, .. } = fixture;
    let entry = {
        let mut served = gateway.lock().map_err(|_| "gateway")?;
        served.inbox.truncate(1);
        served.inbox.first().cloned().ok_or("signed message")?
    };
    let config = source.gateway_config.clone();
    let commitment = source.principal_commitment.clone();
    let carrier = push_engine(source.engine.take().ok_or("fixture engine")?)?;
    drop(source);

    // Generation 1: the staged copy exists, the router still serves it, the page is held.
    let account = open_account(&root, &config, &commitment)?;
    stage(&account, &entry)?;
    let mut runtime = runtime_for(account, &root);
    runtime.start_connection()?;
    runtime.state.accounts.get_mut("sender").ok_or("account")?.engine = Some(carrier);
    let Some(AccountWork::ApplyPage {
        generation: g1,
        entry: page,
        source,
        backpressure,
        reply,
        turn,
    }) = pump(&mut runtime, true, |_| false).await?
    else {
        return Err("generation 1 must hold an ApplyPage".into());
    };
    assert_eq!(g1, generation_of(&runtime)?, "the page is held at the live generation");
    assert_eq!(messages(&runtime)?, 0, "a held page has applied nothing");
    assert_eq!(acked(&gateway)?, 0, "a held page has acknowledged nothing");

    // The router row is gone: only the staged copy on disk can finish this message.
    gateway.lock().map_err(|_| "gateway")?.inbox.clear();
    let carrier = runtime
        .state
        .accounts
        .get_mut("sender")
        .and_then(|account| account.engine.take())
        .ok_or("carrier")?;

    // Real `account.lock` through the actor, bounded by one second on the lock itself.
    let (lock_reply, lock_response) = oneshot::channel();
    let mut lock = command("account.lock", serde_json::json!({}));
    lock.reply = Some(lock_reply);
    let locked = Instant::now();
    runtime.apply(lock).await?;
    assert!(locked.elapsed() < Duration::from_secs(1), "account lock must finish in under 1s");
    lock_response.await??;
    assert!(runtime.state.accounts.is_empty(), "lock closes the account");
    drop(reply);

    // Real `account.unlock` loads the account from disk; rebind the loopback Push engine.
    let (unlock_reply, unlock_response) = oneshot::channel();
    let mut unlock = command(
        "account.unlock",
        serde_json::json!({"passphrase":"native fixture data passphrase"}),
    );
    unlock.reply = Some(unlock_reply);
    runtime.apply(unlock).await?;
    unlock_response.await??;
    runtime.stop_connection().await;
    while runtime.try_recv_connection_work().is_ok() {}
    {
        let account = runtime.state.accounts.get_mut("sender").ok_or("account")?;
        bind_config(account, &config)?;
    }
    runtime.start_connection()?;
    runtime.state.accounts.get_mut("sender").ok_or("account")?.engine = Some(carrier);
    let g2 = generation_of(&runtime)?;
    assert_ne!(g1, g2, "unlock must issue a new connection generation");

    // Release the held result at the OLD generation: no DB write, no apply, no ACK.
    let (stale_reply, stale_response) = oneshot::channel();
    let probe = account_of(&runtime)?.client.account_db()?.observe_sql_work();
    let writes = probe.snapshot().write_statements;
    runtime
        .apply_connection_work(AccountWork::ApplyPage {
            generation: g1,
            entry: page,
            source,
            backpressure,
            reply: stale_reply,
            turn,
        })
        .await?;
    assert!(stale_response.await.is_err(), "a stale ApplyPage must be dropped without a reply");
    assert_eq!(probe.snapshot().write_statements, writes, "old generation writes nothing");
    assert_eq!(messages(&runtime)?, 0, "old generation applies nothing");
    assert_eq!(acked(&gateway)?, 0, "old generation must not ACK");

    // (a) Recovery from disk: the Connected PrepareReceive feeds the staged row into the plan.
    let plan = crate::bus::sync_driver::source::w0::prepare_receive_turn(
        account_of(&runtime)?,
        g2,
        g2,
        crate::bus::connection_manager::ReceiveTrigger::Connected,
    )?;
    assert!(
        plan.retries.iter().any(|prepared| prepared.entry.inbox_seq == entry.inbox_seq),
        "Connected recovery must put the staged sequence {} into the plan",
        entry.inbox_seq
    );

    // (b) Unlock-recovery applies the staged routed DM exactly once; the child then flushes WA.
    let Some(AccountWork::ApplyPage {
        generation: g_page,
        entry: page,
        source,
        backpressure,
        turn,
        reply,
    }) = pump(&mut runtime, true, |_| false).await?
    else {
        return Err("recovery must reach an ApplyPage at the new generation".into());
    };
    assert!(g_page >= g2, "the recovered page belongs to the new generation");
    runtime
        .apply_connection_work(AccountWork::ApplyPage {
            generation: g_page,
            entry: page,
            source,
            backpressure,
            reply,
            turn,
        })
        .await?;
    assert_eq!(messages(&runtime)?, 1, "unlock-recovery applies exactly once");
    pump(&mut runtime, false, |rt| acked(&gateway).is_ok_and(|n| n >= 1) && no_pending_intents(rt))
        .await?;
    pump_quiet(&mut runtime, Duration::from_millis(50)).await?;
    assert_eq!(acked(&gateway)?, 1, "exactly one ACK on the wire");

    // (c) second Connected after apply+ACK: 0 new messages, 0 new ACKs.
    let carrier = runtime
        .state
        .accounts
        .get_mut("sender")
        .and_then(|account| account.engine.take())
        .ok_or("carrier")?;
    runtime.stop_connection().await;
    runtime.start_connection()?;
    runtime.state.accounts.get_mut("sender").ok_or("account")?.engine = Some(carrier);
    let g3 = generation_of(&runtime)?;
    assert_ne!(g2, g3, "second Connected must issue a new connection generation");
    pump_quiet(&mut runtime, Duration::from_millis(200)).await?;
    assert_eq!(messages(&runtime)?, 1, "second Connected applies 0 new messages");
    assert_eq!(acked(&gateway)?, 1, "second Connected sends 0 new ACKs");
    runtime.stop_connection().await;
    drop(runtime);
    drop((peer, sibling));
    std::fs::remove_dir_all(root)?;
    Ok(())
}
