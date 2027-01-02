// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Resident account connection authority, bounded calls, observations, and session children.

mod model;
pub(crate) mod receive;
mod receive_observations;
pub(crate) use receive_observations::Observation as ReceiveObservation;
pub(crate) mod resync;
pub(crate) use receive::{ReceiveApplied, ReceiveEntry, ReceivePlan, ReceiveTrigger};
mod account_work;
mod background_children;
mod grant_renewal;
mod metadata_child;
#[cfg_attr(
    not(test),
    allow(unused_imports, reason = "W0 on main and bus tests import this path")
)]
pub(crate) use account_work::ReceiveTurn;
pub(crate) use account_work::{
    AccountWork, AckFlushReply, AckFlushResults, CompatAckPlan, CooperativeYield, WorkSender,
};
mod client;
pub(crate) use client::SessionClient;
pub(crate) mod session_host;
pub(crate) mod subscriptions;
#[cfg(test)]
pub(crate) mod test_work;
mod worker;

use super::runtime_limits::{CALL_QUEUE, RuntimeTimeouts};
use crate::gateway::frame_dispatch::FrameKind;
use crate::{GatewaySessionConfig, GatewaySessionEngine, GatewaySessionState, SdkError};
pub(crate) use model::{
    ConnectionEvent, ConnectionPhase, DisconnectReason, NetworkingSnapshot, NetworkingState,
    ReceiveStatus,
};
use std::{
    any::Any,
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};
pub(crate) use subscriptions::{SessionHub, SessionSubscription};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot, watch},
    time::{Instant, timeout_at},
};

pub(crate) type SessionFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, SdkError>> + Send + 'a>>;
type Erased = Box<dyn Any + Send>;
type Operation =
    Box<dyn for<'a> FnOnce(&'a mut GatewaySessionEngine) -> SessionFuture<'a, Erased> + Send>;
type ChildFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type ChildFactory = Arc<dyn Fn(SessionContext) -> ChildFuture + Send + Sync>;

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
fn new_generation() -> u64 {
    NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)
}

pub(crate) trait SessionConnector: Send + Sync {
    fn connect(
        &self,
        config: GatewaySessionConfig,
        deadline: Instant,
    ) -> SessionFuture<'_, GatewaySessionEngine>;
}

pub(crate) struct GatewayConnector {
    pub timeouts: RuntimeTimeouts,
}
impl SessionConnector for GatewayConnector {
    fn connect(
        &self,
        config: GatewaySessionConfig,
        deadline: Instant,
    ) -> SessionFuture<'_, GatewaySessionEngine> {
        Box::pin(GatewaySessionEngine::connect_with_opener(
            config,
            Some(deadline),
            self.timeouts.clone(),
            Arc::new(crate::gateway::transport_opener::ConfiguredTransport),
        ))
    }
}

#[derive(Clone)]
pub(crate) struct SessionMetadata {
    pub ephemeral_negotiated: bool,
    pub config: GatewaySessionConfig,
    pub session: GatewaySessionState,
    pub mode: crate::gateway::session_push::SessionMode,
    pub generation: u64,
    pub established_manifest: Option<Box<crate::prekey::SdkDeviceManifestResponse>>,
}

impl SessionMetadata {
    /// Seal with the config this session published. Does not refill from the account.
    ///
    /// # Errors
    /// The published config has no device branch or no source identity.
    pub(crate) fn sealing_config(&self) -> Result<crate::SealingConfig, SdkError> {
        crate::SealingConfig::from_session(self)
    }

    /// Holds `config` so [`Self::sealing_config`] can check it. Sealing reads that
    /// config only; the other fields are not a worker session.
    pub(crate) fn for_sealing(config: GatewaySessionConfig) -> Self {
        Self {
            ephemeral_negotiated: false,
            config,
            session: GatewaySessionState {
                call_session_generation: None,
                session_id: String::new(),
                gateway_id: String::new(),
                resume_token: String::new(),
                resume_window_seconds: 1,
                accepted_inbox_seq: 0,
            },
            mode: crate::gateway::session_push::SessionMode::Direct,
            generation: 0,
            established_manifest: None,
        }
    }

    /// Test stand-in for an installed session. Production sessions are published by the worker.
    ///
    /// # Errors
    /// `config` has no device branch or no source identity.
    #[cfg(test)]
    pub(crate) fn sealing_config_for(
        config: &GatewaySessionConfig,
    ) -> Result<crate::SealingConfig, SdkError> {
        Self::for_sealing(config.clone()).sealing_config()
    }
}

struct Shared {
    timeouts: RuntimeTimeouts,
    ephemeral_inbox: std::sync::Mutex<crate::ephemeral::session::SessionInbox>,
    session_push_advertise: bool,
    session_mode: std::sync::Mutex<crate::gateway::session_push::SessionMode>,
    compat_session: std::sync::Mutex<crate::bus::push_receiver::compat::CompatSession>,
    catch_ups_total: AtomicU64,
    initial_receive_generation: AtomicU64,
    receive_observations: receive_observations::Counters,
    last_catch_up_at_ms: std::sync::Mutex<Option<u64>>,
    fallback_clock_unverified: std::sync::atomic::AtomicBool,
    snapshot: RwLock<NetworkingSnapshot>,
    metadata: RwLock<Option<SessionMetadata>>,
    hub: RwLock<Arc<SessionHub>>,
    changed: watch::Sender<u64>,
    events: broadcast::Sender<ConnectionEvent>,
    resync_needed: Arc<resync::ResyncState>,
    receive_wake: Arc<Notify>,
    courier_wakes: std::collections::BTreeMap<&'static str, Arc<Notify>>,
    account_work: Option<crate::bus::connection_manager::WorkSender>,
    head_completion: Option<crate::bus::connection_manager::WorkSender>,
    call_changed: Arc<Notify>,
    receive_idle: Notify,
    stop_reason: std::sync::Mutex<Option<DisconnectReason>>,
    #[cfg(test)]
    removals: std::sync::Mutex<Vec<CallRemoval>>,
    #[cfg(test)]
    receive_trace: std::sync::Mutex<Vec<(ReceiveTrigger, bool)>>,
    #[cfg(test)]
    receive_last_error: std::sync::Mutex<Option<String>>,
    #[cfg(test)]
    receive_completed: Arc<Notify>,
    #[cfg(test)]
    best_effort_draining: Arc<Notify>,
    #[cfg(test)]
    receive_profile: std::sync::Mutex<resync::ReceiveProfile>,
    #[cfg(test)]
    buffer_stats: Arc<std::sync::Mutex<crate::gateway::host_frames::BufferStats>>,
    retirement: std::sync::Mutex<Option<(u64, DisconnectReason)>>,
    retirement_changed: Notify,
    read_clock: Arc<crate::gateway::host_frames::ReadClock>,
    reorder: std::sync::Mutex<crate::bus::push_receiver::reorder::ReorderBuffer>,
    active_receive_progress: std::sync::Mutex<Option<receive::Progress>>,
    committed_receive_cursor: std::sync::Mutex<Option<(u64, String, u64)>>,
    receive_pass_active: std::sync::atomic::AtomicUsize,
    receive_pass_idle: Notify,
    deferred_mls_unlock: std::sync::atomic::AtomicBool,
    receive_origin: Instant,
    #[cfg(test)]
    live_waiters: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    keepalive_running: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    catch_up_yields: std::sync::atomic::AtomicU32,
    #[cfg(test)]
    catch_up_yield_progress: std::sync::atomic::AtomicU32,
    #[cfg(test)]
    yield_witness_at: std::sync::atomic::AtomicU32,
    in_flight: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
thread_local! {
    static YIELD_WITNESS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

fn new_shared(
    config: &GatewaySessionConfig,
    timeouts: &RuntimeTimeouts,
    generation: u64,
    account_work: Option<crate::bus::connection_manager::WorkSender>,
    head_completion: Option<crate::bus::connection_manager::WorkSender>,
) -> Arc<Shared> {
    let (changed, _) = watch::channel(generation);
    let (events, _) = broadcast::channel(64);
    Arc::new(Shared {
        timeouts: timeouts.clone(),
        ephemeral_inbox: std::sync::Mutex::new(crate::ephemeral::session::SessionInbox::new()),
        session_push_advertise: config.session_push_advertise,
        session_mode: std::sync::Mutex::new(crate::gateway::session_push::SessionMode::Direct),
        compat_session: std::sync::Mutex::new(crate::bus::push_receiver::compat::start_session()),
        catch_ups_total: AtomicU64::new(0),
        initial_receive_generation: AtomicU64::new(0),
        receive_observations: receive_observations::Counters::default(),
        last_catch_up_at_ms: std::sync::Mutex::new(None),
        fallback_clock_unverified: std::sync::atomic::AtomicBool::new(false),
        snapshot: RwLock::new(NetworkingSnapshot::pending(generation)),
        metadata: RwLock::new(None),
        hub: RwLock::new(Arc::new(SessionHub::new(generation))),
        changed,
        events,
        resync_needed: Arc::new(resync::ResyncState::default()),
        receive_wake: Arc::new(Notify::new()),
        courier_wakes: [
            "delivery-receipts",
            "own-device-copy",
            "self-sync",
            "own-history",
            "authored-history",
            "contact-control",
            "surface-resync",
            "pair-reset",
            "call-signaling",
            "own-contact-backfill",
            "layer-publish",
        ]
        .into_iter()
        .map(|name| (name, Arc::new(Notify::new())))
        .collect(),
        account_work,
        head_completion,
        call_changed: Arc::new(Notify::new()),
        receive_idle: Notify::new(),
        #[cfg(test)]
        live_waiters: std::sync::atomic::AtomicUsize::new(0),
        #[cfg(test)]
        keepalive_running: std::sync::atomic::AtomicBool::new(false),
        #[cfg(test)]
        catch_up_yields: std::sync::atomic::AtomicU32::new(0),
        #[cfg(test)]
        catch_up_yield_progress: std::sync::atomic::AtomicU32::new(0),
        #[cfg(test)]
        yield_witness_at: std::sync::atomic::AtomicU32::new(0),
        in_flight: std::sync::atomic::AtomicUsize::new(0),
        stop_reason: std::sync::Mutex::new(None),
        #[cfg(test)]
        removals: std::sync::Mutex::new(Vec::new()),
        #[cfg(test)]
        receive_trace: std::sync::Mutex::new(Vec::new()),
        #[cfg(test)]
        receive_last_error: std::sync::Mutex::new(None),
        #[cfg(test)]
        receive_completed: Arc::default(),
        #[cfg(test)]
        best_effort_draining: Arc::default(),
        #[cfg(test)]
        receive_profile: std::sync::Mutex::new(resync::ReceiveProfile::default()),
        #[cfg(test)]
        buffer_stats: Arc::new(std::sync::Mutex::new(
            crate::gateway::host_frames::BufferStats::default(),
        )),
        retirement: std::sync::Mutex::new(None),
        retirement_changed: Notify::new(),
        read_clock: crate::gateway::host_frames::ReadClock::new(),
        reorder: std::sync::Mutex::new(crate::bus::push_receiver::reorder::ReorderBuffer::new(0)),
        active_receive_progress: std::sync::Mutex::new(None),
        committed_receive_cursor: std::sync::Mutex::new(None),
        receive_pass_active: std::sync::atomic::AtomicUsize::new(0),
        receive_pass_idle: Notify::new(),
        deferred_mls_unlock: std::sync::atomic::AtomicBool::new(false),
        receive_origin: Instant::now(),
    })
}

#[derive(Clone)]
pub(crate) struct ConnectionHandle {
    shared: Arc<Shared>,
    calls: mpsc::Sender<Call>,
    places: Arc<Semaphore>,
    priority_places: Arc<Semaphore>,
    children: mpsc::Sender<Child>,
    safety_refresh: mpsc::Sender<String>,
    task_delivery: crate::bus::task_courier_apply::background::Queue,
    stop: watch::Sender<bool>,
    finished: watch::Receiver<bool>,
}

impl ConnectionHandle {
    pub(crate) fn instance_id(&self) -> usize {
        Arc::as_ptr(&self.shared) as usize
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallClass {
    Priority,
    Bulk,
}

struct Call {
    class: CallClass,
    exchange_timeout: Option<std::time::Duration>,
    operation: Operation,
    deadline: Instant,
    generation: u64,
    reply: oneshot::Sender<Result<(Erased, u64), SdkError>>,
    cancelled: watch::Receiver<bool>,
    place: OwnedSemaphorePermit,
    _in_flight: InFlight,
}

struct InFlight(Arc<Shared>);

pub(crate) struct ActiveReceiveProgress(Arc<Shared>);

impl Drop for ActiveReceiveProgress {
    fn drop(&mut self) {
        *self.0.active_receive_progress.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            None;
    }
}

pub(crate) struct ActiveReceivePass(Arc<Shared>);

impl Drop for ActiveReceivePass {
    fn drop(&mut self) {
        if let Ok(prev) =
            self.0
                .receive_pass_active
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            && prev == 1
        {
            self.0.receive_pass_idle.notify_waiters();
        }
    }
}

impl InFlight {
    fn new(shared: &Arc<Shared>) -> Self {
        shared.in_flight.fetch_add(1, std::sync::atomic::Ordering::Release);
        Self(Arc::clone(shared))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, std::sync::atomic::Ordering::Release);
        self.0.call_changed.notify_one();
        // Receive scheduling must not compete with the resident host for one permit.
        self.0.receive_idle.notify_one();
    }
}

struct Child {
    name: &'static str,
    factory: ChildFactory,
}

#[derive(Clone)]
pub(crate) struct SessionContext {
    pub session_id: String,
    pub generation: u64,
    pub cancel: watch::Receiver<bool>,
    connection: ConnectionHandle,
    #[cfg(test)]
    test_account_work: Option<crate::bus::connection_manager::WorkSender>,
}

impl SessionContext {
    pub(crate) async fn ensure_dm(
        &self,
        anchor: String,
        operation: String,
        manifest: Option<crate::SdkDeviceManifestResponse>,
        class: CallClass,
    ) -> Result<(), SdkError> {
        self.mls_lifecycle(Some((anchor, operation)), manifest, class).await
    }

    /// `class` is the scheduling class of the caller that needs the group: the writer runs the
    /// lifecycle's network calls in that class, so a receipt is not queued behind bulk work.
    pub(crate) async fn mls_lifecycle(
        &self,
        anchor: Option<(String, String)>,
        manifest: Option<crate::SdkDeviceManifestResponse>,
        class: CallClass,
    ) -> Result<(), SdkError> {
        let sender = self.connection.shared.account_work.as_ref();
        #[cfg(test)]
        let sender = self.test_account_work.as_ref().or(sender);
        let sender = sender.ok_or(SdkError::NetworkingPending)?;
        let (reply, response) = oneshot::channel();
        sender
            .send(AccountWork::EnsureDm {
                generation: self.generation,
                anchor,
                manifest: manifest.map(Box::new),
                class,
                reply,
            })
            .await
            .map_err(|_| SdkError::NetworkingPending)?;
        tokio::time::timeout(self.network_wait(), response)
            .await
            .map_err(|_| SdkError::NetworkingPending)?
            .map_err(|_| SdkError::NetworkingPending)?
    }

    pub(crate) async fn courier_wake(&self, name: &'static str) {
        if let Some(wake) = self.connection.shared.courier_wakes.get(name) {
            wake.notified().await;
        } else {
            std::future::pending::<()>().await;
        }
    }

    pub(crate) fn stopping_receiver(&self) -> watch::Receiver<bool> {
        self.connection.stop.subscribe()
    }

    pub(crate) fn clear_deferred_mls_unlock(&self) {
        self.connection.shared.deferred_mls_unlock.store(false, Ordering::Release);
    }

    #[must_use]
    pub(crate) fn take_deferred_mls_unlock(&self) -> bool {
        self.connection.shared.deferred_mls_unlock.swap(false, Ordering::AcqRel)
    }

    #[must_use]
    pub(crate) fn is_stopping(&self) -> bool {
        *self.cancel.borrow()
            || *self.connection.stop.borrow()
            || self.connection.generation() != self.generation
    }

    pub(crate) fn call_deadline(&self) -> Instant {
        Instant::now() + self.connection.shared.timeouts.call
    }
    pub(crate) fn receipt_timeout(&self) -> std::time::Duration {
        self.connection.shared.timeouts.receipt
    }
    pub(crate) fn network_wait(&self) -> std::time::Duration {
        self.connection.shared.timeouts.network_wait
    }
    #[must_use]
    pub(crate) fn task_timeout(&self, approval: bool) -> std::time::Duration {
        if approval {
            self.connection.shared.timeouts.task_approval
        } else {
            self.connection.shared.timeouts.task_submit
        }
    }
    #[must_use]
    pub(crate) fn task_approval_target_timeout(&self) -> std::time::Duration {
        self.connection.shared.timeouts.task_approval
    }
    #[must_use]
    pub(crate) fn is_receive_pass_active(&self) -> bool {
        self.connection.is_receive_pass_active()
    }
    pub(crate) async fn wait_receive_pass_idle(&self) {
        let mut cancel = self.cancel.clone();
        let mut stop = self.connection.stop.subscribe();
        loop {
            let notified = self.connection.shared.receive_pass_idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_receive_pass_active() || self.is_stopping() {
                return;
            }
            tokio::select! {
                biased;
                _ = cancel.changed() => return,
                _ = stop.changed() => return,
                () = &mut notified => {}
            }
        }
    }
    pub(crate) fn subscribe(
        &self,
        kinds: impl IntoIterator<Item = FrameKind>,
    ) -> SessionSubscription {
        self.connection.subscribe(kinds)
    }
    pub(crate) async fn priority_call<T, F>(
        &self,
        operation: F,
        exchange_timeout: std::time::Duration,
    ) -> Result<T, SdkError>
    where
        T: Send + 'static,
        F: for<'a> FnOnce(&'a mut GatewaySessionEngine) -> SessionFuture<'a, T> + Send + 'static,
    {
        self.connection
            .call_class_generation(
                operation,
                self.call_deadline() + exchange_timeout,
                self.generation,
                CallClass::Priority,
                Some(exchange_timeout),
            )
            .await
    }
    pub(crate) async fn call<T, F>(&self, operation: F, deadline: Instant) -> Result<T, SdkError>
    where
        T: Send + 'static,
        F: for<'a> FnOnce(&'a mut GatewaySessionEngine) -> SessionFuture<'a, T> + Send + 'static,
    {
        self.connection.call_generation(operation, deadline, self.generation).await
    }

    #[must_use]
    pub(crate) fn last_read_at(&self) -> Instant {
        self.connection.last_read_at()
    }

    #[cfg(test)]
    pub(crate) fn set_keepalive_running(&self, running: bool) {
        self.connection.set_keepalive_running(running);
    }

    #[must_use]
    pub(crate) fn connection_generation(&self) -> u64 {
        self.connection.generation()
    }

    #[must_use]
    pub(crate) fn keepalive_idle(&self) -> std::time::Duration {
        self.connection.shared.timeouts.keepalive_idle
    }

    pub(crate) async fn keepalive_heartbeat(&self) -> Result<(), SdkError> {
        let timeout = self.connection.shared.timeouts.keepalive_call;
        let idle = self.keepalive_idle();
        let handle = self.connection.clone();
        self.connection
            .call_class_generation(
                move |engine| {
                    Box::pin(async move {
                        if Instant::now() < handle.last_read_at() + idle {
                            return Ok(());
                        }
                        engine.heartbeat().await
                    })
                },
                Instant::now() + timeout,
                self.generation,
                CallClass::Bulk,
                Some(timeout),
            )
            .await
    }
}

impl ConnectionHandle {
    pub(in crate::bus) fn enqueue_task_delivery(
        &self,
        item: crate::bus::task_courier::Item,
        preparation: crate::bus::task_courier::Preparation,
    ) {
        self.task_delivery.enqueue(item, preparation, self.generation());
    }

    #[cfg(test)]
    pub(crate) fn test_context(&self) -> SessionContext {
        SessionContext {
            session_id: self.metadata().map_or_else(String::new, |m| m.session.session_id),
            generation: self.generation(),
            cancel: self.stop.subscribe(),
            connection: self.clone(),
            test_account_work: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn test_context_with_work(
        &self,
        writer: impl Into<crate::bus::connection_manager::WorkSender>,
    ) -> SessionContext {
        let mut context = self.test_context();
        context.test_account_work = Some(writer.into());
        context
    }

    #[must_use]
    pub(crate) fn last_read_at(&self) -> Instant {
        self.shared.read_clock.last_read_at()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn test_read_count(&self) -> u64 {
        self.shared.read_clock.read_count()
    }

    #[cfg(test)]
    pub(crate) fn set_keepalive_running(&self, running: bool) {
        self.shared.keepalive_running.store(running, std::sync::atomic::Ordering::Release);
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn test_keepalive_running(&self) -> bool {
        self.shared.keepalive_running.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn start_with(
        config: GatewaySessionConfig,
        engine: Option<GatewaySessionEngine>,
        timeouts: RuntimeTimeouts,
        connector: Arc<dyn SessionConnector>,
        account_work: Option<crate::bus::connection_manager::WorkSender>,
        head_completion: Option<crate::bus::connection_manager::WorkSender>,
    ) -> Self {
        let generation = new_generation();
        let shared = new_shared(&config, &timeouts, generation, account_work, head_completion);
        let (calls, receive) = mpsc::channel(2 * CALL_QUEUE);
        let (children, registrations) = mpsc::channel(32);
        let (stop, stopping) = watch::channel(false);
        let (complete, finished) = watch::channel(false);
        let (safety_refresh, safety_requests) = mpsc::channel(32);
        let (task_delivery, task_requests) =
            crate::bus::task_courier_apply::background::Queue::new();
        let handle = Self {
            task_delivery,
            safety_refresh,
            shared,
            calls,
            places: Arc::new(Semaphore::new(CALL_QUEUE)),
            priority_places: Arc::new(Semaphore::new(CALL_QUEUE)),
            children,
            stop,
            finished,
        };
        // On the account's session thread when one is installed: account work then cannot delay
        // the host's timers, keepalive or receipts. Without one (direct use) spawn in place.
        let session = crate::bus::account_runtime::session_thread::installed();
        let _session = session.as_ref().map(tokio::runtime::Handle::enter);
        let auxiliary = background_children::start(
            &handle,
            &timeouts,
            safety_requests,
            task_requests,
            &stopping,
        );
        let task_handle = handle.clone();
        tokio::spawn(async move {
            Box::pin(worker::run(worker::Bootstrap {
                handle: task_handle,
                config,
                engine,
                connector,
                timeouts,
                calls: receive,
                registrations,
                stopping,
            }))
            .await;
            for task in &auxiliary {
                task.abort();
            }
            for task in auxiliary {
                let _ = task.await;
            }
            complete.send_replace(true);
        });
        handle
    }

    fn record_removal(&self, cause: &'static str, deadline: Instant) {
        tracing::trace!(
            cause,
            ?deadline,
            generation = self.generation(),
            "queued session call removed"
        );
        #[cfg(test)]
        self.shared
            .removals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(CallRemoval { cause, deadline });
    }
    #[cfg(test)]
    pub(crate) fn queued_calls(&self) -> usize {
        2 * CALL_QUEUE - self.places.available_permits() - self.priority_places.available_permits()
    }
    #[cfg(test)]
    pub(crate) fn removals(&self) -> Vec<CallRemoval> {
        self.shared.removals.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
    pub(crate) fn wake_courier(&self, name: &'static str) {
        if let Some(wake) = self.shared.courier_wakes.get(name) {
            wake.notify_one();
        }
    }
    pub(crate) fn wake_couriers(&self) {
        for wake in self.shared.courier_wakes.values() {
            wake.notify_one();
        }
    }
    pub(crate) fn refresh_contact_safety(&self, root: &str) {
        let _ = self.safety_refresh.try_send(root.to_owned());
    }
    pub(crate) fn snapshot(&self) -> NetworkingSnapshot {
        let mut snapshot =
            self.shared.snapshot.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let Some(receive) = &mut snapshot.receive {
            receive.catch_ups_total = self.catch_ups_total();
            receive.last_catch_up_at = self.last_catch_up_at_ms();
            receive.observations = self.receive_observations().snapshot();
            receive.observations.last_acked_seq =
                self.receive_observations().acked_for(receive.incarnation.as_deref());
        }
        snapshot
    }
    pub(crate) fn receive_observations(&self) -> &receive_observations::Counters {
        &self.shared.receive_observations
    }
    pub(crate) fn note_command_readiness(&self) {
        self.shared.changed.send_modify(|_| {});
    }

    pub(crate) fn snapshot_watch(&self) -> watch::Receiver<u64> {
        self.shared.changed.subscribe()
    }
    pub(crate) fn metadata(&self) -> Option<SessionMetadata> {
        self.shared.metadata.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
    pub(crate) fn events(&self) -> broadcast::Receiver<ConnectionEvent> {
        self.shared.events.subscribe()
    }
    pub(crate) fn generation(&self) -> u64 {
        self.snapshot().generation
    }
    pub(crate) fn note_catch_up_yield(&self) {
        #[cfg(not(test))]
        let _ = self;
        #[cfg(test)]
        {
            self.shared.yield_witness_at.store(
                YIELD_WITNESS.with(std::cell::Cell::get),
                std::sync::atomic::Ordering::Relaxed,
            );
            self.shared.catch_up_yields.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    pub(crate) fn note_catch_up_yield_resumed(&self) {
        #[cfg(not(test))]
        let _ = self;
        #[cfg(test)]
        {
            let before = self.shared.yield_witness_at.load(std::sync::atomic::Ordering::Relaxed);
            let after = YIELD_WITNESS.with(std::cell::Cell::get);
            self.shared
                .catch_up_yield_progress
                .store(after.saturating_sub(before), std::sync::atomic::Ordering::Relaxed);
        }
    }
    #[cfg(test)]
    #[must_use]
    pub(crate) fn test_catch_up_yields(&self) -> u32 {
        self.shared.catch_up_yields.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(test)]
    #[must_use]
    pub(crate) fn test_catch_up_yield_progress(&self) -> u32 {
        self.shared.catch_up_yield_progress.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[must_use]
    pub(crate) fn in_flight_calls(&self) -> usize {
        self.shared.in_flight.load(std::sync::atomic::Ordering::Acquire)
    }
    pub(crate) fn enter_receive_pass(&self) -> ActiveReceivePass {
        self.shared.receive_pass_active.fetch_add(1, Ordering::AcqRel);
        ActiveReceivePass(Arc::clone(&self.shared))
    }
    #[must_use]
    pub(crate) fn is_receive_pass_active(&self) -> bool {
        self.shared.receive_pass_active.load(Ordering::Acquire) > 0
    }
    #[must_use]
    pub(crate) fn is_receive_or_call_active(&self) -> bool {
        self.in_flight_calls() > 0 || self.is_receive_pass_active()
    }
    pub(crate) fn note_deferred_mls_unlock(&self) {
        self.shared.deferred_mls_unlock.store(true, Ordering::Release);
    }
    #[cfg(test)]
    pub(crate) fn bump_yield_witness() {
        YIELD_WITNESS.with(|cell| cell.set(cell.get().saturating_add(1)));
    }
    /// Wake the receive loop without requesting resync (tests drive the paused clock).
    #[cfg(test)]
    pub(crate) fn notify_receive_wake(&self) {
        self.wake_receive();
    }

    pub(crate) fn wake_receive(&self) {
        self.shared.receive_wake.notify_one();
    }

    pub(crate) fn stopping(&self) -> watch::Receiver<bool> {
        self.stop.subscribe()
    }

    pub(crate) fn call_timeout(&self) -> std::time::Duration {
        self.shared.timeouts.call
    }

    pub(crate) fn receive_origin(&self) -> Instant {
        self.shared.receive_origin
    }

    #[must_use]
    pub(crate) fn receive_now_ms(&self) -> u64 {
        u64::try_from(self.shared.receive_origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn reorder(
        &self,
    ) -> std::sync::MutexGuard<'_, crate::bus::push_receiver::reorder::ReorderBuffer> {
        self.shared.reorder.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn bind_receive_progress(
        &self,
        progress: receive::Progress,
    ) -> ActiveReceiveProgress {
        *self
            .shared
            .active_receive_progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(progress);
        ActiveReceiveProgress(Arc::clone(&self.shared))
    }

    pub(crate) fn clear_committed_receive_cursor(&self) {
        *self
            .shared
            .committed_receive_cursor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    pub(crate) fn note_committed_receive_cursor(
        &self,
        generation: u64,
        target: &str,
        before: u64,
        cursor: u64,
    ) {
        *self
            .shared
            .committed_receive_cursor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((generation, target.to_owned(), cursor));
        if let Some(progress) = self
            .shared
            .active_receive_progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .cloned()
        {
            progress.advanced(before, cursor);
        }
    }

    pub(crate) fn take_committed_receive_cursor(
        &self,
        generation: u64,
        target: &str,
        min_cursor: u64,
    ) -> Option<u64> {
        let mut slot = self
            .shared
            .committed_receive_cursor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match slot.as_ref() {
            Some((stamped_gen, stamped_target, cursor))
                if *stamped_gen == generation
                    && stamped_target == target
                    && *cursor >= min_cursor =>
            {
                let cursor = *cursor;
                *slot = None;
                Some(cursor)
            }
            _ => {
                *slot = None;
                None
            }
        }
    }

    #[must_use]
    pub(crate) fn session_mode(&self) -> crate::gateway::session_push::SessionMode {
        self.shared.session_mode.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    #[must_use]
    pub(crate) fn session_is_push(&self) -> bool {
        self.session_mode().is_push()
    }

    pub(crate) fn set_session_mode(&self, mode: crate::gateway::session_push::SessionMode) {
        *self.shared.session_mode.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = mode;
        *self.shared.compat_session.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            crate::bus::push_receiver::compat::start_session();
        self.shared.fallback_clock_unverified.store(false, Ordering::Relaxed);
    }

    #[must_use]
    pub(crate) fn compat_session(&self) -> crate::bus::push_receiver::compat::CompatSession {
        self.shared.compat_session.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    pub(crate) fn set_compat_session(
        &self,
        session: crate::bus::push_receiver::compat::CompatSession,
    ) {
        *self.shared.compat_session.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            session;
    }

    /// Conversation metadata restored by the first pass is not available at transport Live.
    pub(crate) fn initial_receive_pending(&self, generation: u64) -> bool {
        let snapshot = self.snapshot();
        snapshot.generation == generation
            && snapshot.state == NetworkingState::Live
            && self.session_is_push()
            && self.shared.initial_receive_generation.load(Ordering::Acquire) != generation
    }

    pub(crate) fn note_initial_receive_complete(&self, generation: u64) {
        if self.generation() == generation {
            self.shared.initial_receive_generation.fetch_max(generation, Ordering::Release);
            self.shared.changed.send_modify(|_| {});
        }
    }

    pub(crate) fn note_catch_up_finished(&self, at_ms: u64) {
        self.shared.catch_ups_total.fetch_add(1, Ordering::Relaxed);
        *self
            .shared
            .last_catch_up_at_ms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(at_ms);
    }

    pub(crate) fn set_receive_status(&self, receive: Option<ReceiveStatus>) {
        let mut snapshot =
            self.shared.snapshot.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        snapshot.receive = receive;
    }

    pub(crate) fn note_fallback_clock(&self, unverified: bool) {
        if unverified {
            self.shared.fallback_clock_unverified.store(true, Ordering::Relaxed);
        }
    }

    #[must_use]
    pub(crate) fn fallback_clock_unverified(&self) -> bool {
        self.shared.fallback_clock_unverified.load(Ordering::Relaxed)
    }

    #[must_use]
    pub(crate) fn catch_ups_total(&self) -> u64 {
        self.shared.catch_ups_total.load(Ordering::Relaxed)
    }

    #[must_use]
    pub(crate) fn last_catch_up_at_ms(&self) -> Option<u64> {
        *self.shared.last_catch_up_at_ms.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn publish_capable(&self, event: crate::gateway::session_push::CapableEvent) {
        self.shared
            .hub
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .publish_capable(event);
    }
    pub(crate) fn pending(&self) -> SdkError {
        let snapshot = self.snapshot();
        if snapshot.gateway_writer_busy {
            return SdkError::GatewayWriterBusy;
        }
        SdkError::NetworkingPendingContext {
            retry_after_ms: snapshot.retry_after_ms,
            networking: Box::new(serde_json::json!(snapshot)),
        }
    }
    pub(crate) async fn require_live(&self, wait: std::time::Duration) -> Result<(), SdkError> {
        self.require_live_since(Instant::now(), wait).await
    }
    pub(crate) async fn require_live_since(
        &self,
        admitted_at: Instant,
        wait: std::time::Duration,
    ) -> Result<(), SdkError> {
        let snapshot = self.snapshot();
        let origin = snapshot.attempt_started.map_or(admitted_at, |start| start.min(admitted_at));
        self.require_live_until(origin + wait).await
    }
    pub(crate) async fn require_live_until(&self, deadline: Instant) -> Result<(), SdkError> {
        #[cfg(test)]
        let _waiter = self.test_live_waiter();
        let mut changed = self.shared.changed.subscribe();
        loop {
            if self.snapshot().state == NetworkingState::Live {
                return Ok(());
            }
            if timeout_at(deadline, changed.changed()).await.is_err() {
                return Err(self.pending());
            }
            if changed.has_changed().is_err() || *self.stop.borrow() {
                return Err(self.pending());
            }
        }
    }
    pub(crate) async fn call<T, F>(&self, operation: F, deadline: Instant) -> Result<T, SdkError>
    where
        T: Send + 'static,
        F: for<'a> FnOnce(&'a mut GatewaySessionEngine) -> SessionFuture<'a, T> + Send + 'static,
    {
        self.call_generation(operation, deadline, self.generation()).await
    }
    pub(crate) async fn call_generation<T, F>(
        &self,
        operation: F,
        deadline: Instant,
        generation: u64,
    ) -> Result<T, SdkError>
    where
        T: Send + 'static,
        F: for<'a> FnOnce(&'a mut GatewaySessionEngine) -> SessionFuture<'a, T> + Send + 'static,
    {
        self.call_class_generation(operation, deadline, generation, CallClass::Bulk, None).await
    }
    async fn call_class_generation<T, F>(
        &self,
        operation: F,
        deadline: Instant,
        generation: u64,
        class: CallClass,
        exchange_timeout: Option<std::time::Duration>,
    ) -> Result<T, SdkError>
    where
        T: Send + 'static,
        F: for<'a> FnOnce(&'a mut GatewaySessionEngine) -> SessionFuture<'a, T> + Send + 'static,
    {
        if self.snapshot().state != NetworkingState::Live
            || generation != self.generation()
            || self.retirement_requested()
        {
            return Err(self.pending());
        }
        let places = match class {
            CallClass::Priority => &self.priority_places,
            CallClass::Bulk => &self.places,
        };
        let place = Arc::clone(places).try_acquire_owned().map_err(|_| full())?;
        let (reply, response) = oneshot::channel();
        let (cancel, cancelled) = watch::channel(false);
        let _cancel = CancelOnDrop { cancel, changed: Arc::clone(&self.shared.call_changed) };
        self.calls
            .try_send(Call {
                class,
                exchange_timeout,
                operation: Box::new(move |engine| {
                    Box::pin(async move {
                        operation(engine).await.map(|result| Box::new(result) as Erased)
                    })
                }),
                deadline,
                generation,
                reply,
                cancelled,
                place,
                _in_flight: InFlight::new(&self.shared),
            })
            .map_err(|_| full())?;
        let (result, stamped) = response.await.map_err(|_| self.pending())??;
        if stamped != generation || stamped != self.generation() {
            return Err(self.pending());
        }
        result.downcast::<T>().map(|value| *value).map_err(|_| {
            SdkError::GatewaySessionRejected("session call result type mismatch".into())
        })
    }
    pub(crate) fn subscribe(
        &self,
        kinds: impl IntoIterator<Item = FrameKind>,
    ) -> SessionSubscription {
        self.shared.hub.read().unwrap_or_else(std::sync::PoisonError::into_inner).subscribe(kinds)
    }
    pub(crate) fn spawn_session_child(
        &self,
        name: &'static str,
        factory: impl Fn(SessionContext) -> ChildFuture + Send + Sync + 'static,
    ) -> Result<(), SdkError> {
        self.children.try_send(Child { name, factory: Arc::new(factory) }).map_err(|_| full())
    }
    pub(crate) fn request_retirement(&self, generation: u64, reason: DisconnectReason) {
        if generation != self.generation() {
            return;
        }
        *self.shared.retirement.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((generation, reason));
        self.shared.retirement_changed.notify_one();
    }
    pub(crate) fn retirement_requested(&self) -> bool {
        self.shared
            .retirement
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|(generation, _)| generation == self.generation())
    }
    fn take_retirement(&self) -> Option<DisconnectReason> {
        self.shared
            .retirement
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .filter(|(generation, _)| *generation == self.generation())
            .map(|(_, reason)| reason)
    }
    pub(crate) fn redrive_receive(&self) {
        self.shared.resync_needed.request();
        self.shared.receive_wake.notify_one();
    }
    pub(crate) fn resync_needed(&self) -> bool {
        self.shared.resync_needed.needed()
    }
    pub(crate) fn resync_epoch(&self) -> u64 {
        self.shared.resync_needed.epoch()
    }
    pub(crate) fn resync_applied(&self, generation: u64, epoch: u64) {
        if self.generation() == generation {
            self.shared.resync_needed.applied(epoch);
            if self.resync_needed() {
                self.shared.receive_wake.notify_one();
            }
        }
    }
    pub(crate) async fn receive_wake(&self) {
        self.shared.receive_wake.notified().await;
    }
    #[cfg(test)]
    pub(crate) fn request_stop(&self, reason: DisconnectReason) {
        *self.shared.stop_reason.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(reason);
        self.stop.send_replace(true);
    }
    #[cfg(test)]
    pub(crate) fn test_best_effort_draining(&self) -> Arc<Notify> {
        Arc::clone(&self.shared.best_effort_draining)
    }
    pub(crate) async fn stop(&self) {
        self.stop_with_reason(DisconnectReason::Stop).await;
    }
    pub(crate) fn signal_stop(&self) {
        self.stop.send_replace(true);
    }
    pub(crate) async fn stop_with_reason(&self, reason: DisconnectReason) {
        *self.shared.stop_reason.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(reason);
        self.signal_stop();
        let mut finished = self.finished.clone();
        while !*finished.borrow_and_update() {
            if finished.changed().await.is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct CallRemoval {
    pub cause: &'static str,
    pub deadline: Instant,
}

struct CancelOnDrop {
    cancel: watch::Sender<bool>,
    changed: Arc<Notify>,
}
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
        self.changed.notify_one();
    }
}
fn full() -> SdkError {
    ramflux_transport::TransportError::BackpressureRejected {
        capacity: CALL_QUEUE as u64,
        in_flight: CALL_QUEUE as u64,
    }
    .into()
}
fn expired() -> SdkError {
    super::command_admission::unavailable("session call deadline expired")
}

fn expire_calls(handle: &ConnectionHandle, queue: &mut VecDeque<Call>) {
    let now = Instant::now();
    let mut survivors = VecDeque::with_capacity(queue.len());
    while let Some(call) = queue.pop_front() {
        if now >= call.deadline {
            handle.record_removal("QueuedCallExpired", call.deadline);
            tracing::trace!(generation = call.generation, "QueuedCallExpired");
            let _ = call.reply.send(Err(expired()));
        } else if *call.cancelled.borrow() || call.reply.is_closed() {
            handle.record_removal("CallerDropped", call.deadline);
        } else {
            survivors.push_back(call);
        }
    }
    *queue = survivors;
}
fn next_deadline(queue: &VecDeque<Call>) -> Option<Instant> {
    queue.iter().map(|call| call.deadline).min()
}
async fn sleep_until_optional(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
pub(crate) struct LiveWaiter(Arc<Shared>);
#[cfg(test)]
impl LiveWaiter {
    fn new(shared: Arc<Shared>) -> Self {
        shared.live_waiters.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self(shared)
    }
}
#[cfg(test)]
impl Drop for LiveWaiter {
    fn drop(&mut self) {
        self.0.live_waiters.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}
#[cfg(test)]
impl ConnectionHandle {
    pub(crate) fn test_live_waiter(&self) -> LiveWaiter {
        LiveWaiter::new(Arc::clone(&self.shared))
    }

    pub(crate) fn test_live_waiters(&self) -> usize {
        self.shared.live_waiters.load(std::sync::atomic::Ordering::Acquire)
    }
    pub(crate) fn test_finished(&self) -> bool {
        *self.finished.borrow()
    }

    pub(crate) fn test_live_detached_handle() -> Self {
        let cfg =
            GatewaySessionConfig::tcp_tls(crate::gateway::protocol::GatewayTcpTlsEndpointConfig {
                bind_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
                gateway_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
                server_name: "localhost".into(),
                ca_cert: std::path::PathBuf::new(),
                principal_id: "test".into(),
                device_id: "dev".into(),
                target_delivery_id: "target".into(),
                prekey_http_url: None,
            });
        let shared = new_shared(&cfg, &RuntimeTimeouts::default(), 1, None, None);
        {
            let mut snap = shared.snapshot.write().expect("test: snapshot lock");
            snap.state = NetworkingState::Live;
        }
        let (calls, _calls_rx) = mpsc::channel(1);
        let (children, _children_rx) = mpsc::channel(1);
        let (safety_refresh, _safety_rx) = mpsc::channel(1);
        let (stop, _stop_rx) = watch::channel(false);
        let (_finished_tx, finished) = watch::channel(false);
        let (task_delivery, _task_receivers) =
            crate::bus::task_courier_apply::background::Queue::new();
        Self {
            shared,
            calls,
            places: Arc::new(Semaphore::new(1)),
            priority_places: Arc::new(Semaphore::new(1)),
            children,
            safety_refresh,
            task_delivery,
            stop,
            finished,
        }
    }
}
