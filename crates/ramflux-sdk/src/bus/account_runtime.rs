// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account thread lifecycle, ordered command ownership and unconditional DB teardown.

use super::actor::{AccountCommand, AccountInitializer};
use super::events::EventBatch;
use super::readers::AccountReaders;
use crate::prelude::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as RoutingMutex};

mod background;
pub(crate) mod branch_lease;
mod command_phase;
mod commands;
mod initial_receive;
mod maintenance;
mod network_prepare;
use maintenance::Maintenance;
mod transient;
pub(super) use transient::TransientHost;
mod agent_calls;
mod agent_contacts;
pub(crate) mod attachment_sends;
mod connection;
mod open_cost_calls;
mod pairing_calls;
mod pairing_data;
pub(crate) mod pairing_own_sync;
mod send_flights;
mod username_calls;
#[cfg(test)]
pub(crate) use connection::apply_ack_flush;
#[cfg(test)]
pub(crate) use connection::settle_retained;
mod command_park;
mod directory;
pub(super) mod fetches;
mod head_demand;
pub(crate) mod head_refresh;
pub(crate) mod lifecycle_fence;
mod publication_complete;
mod readers;
pub(in crate::bus) mod ready_commands;
pub(crate) mod session_thread;
pub(super) mod uploads;
pub(super) mod writer_slice;

#[cfg(test)]
type ReceiveGateHook = (tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>);

type ReaderSlot = Arc<RoutingMutex<Option<AccountReaders>>>;

/// Depth of the account writer's connection-work queue.
const CONNECTION_WORK_QUEUE: usize = 2;

/// One demanded head Apply. The fetch pass awaits that Apply before the next root.
const HEAD_COMPLETION_QUEUE: usize = 1;

/// Welcome outbox flush on a graceful stop, including the wait for an exchange that was in flight
/// at the stop. The daemon stop gives all actors 1.5 s together; capping this flush at 0.5 s leaves
/// a full 1.0 s for parallel connection teardown and database checkpointing.
const STOP_WELCOME_FLUSH: std::time::Duration = std::time::Duration::from_millis(500);

// Two five-second directory attempts plus local backfill staging.

pub(super) struct Bootstrap {
    pub timeouts: super::runtime_limits::RuntimeTimeouts,
    pub account_id: String,
    pub config: LocalBusConfig,
    pub nodes: crate::node::NodeStore,
    pub index: AccountIndex,
    pub events: mpsc::Sender<EventBatch>,
    pub initial: Option<AccountInitializer>,
    pub receiver: mpsc::Receiver<AccountCommand>,
    pub lifecycle: mpsc::Receiver<AccountCommand>,
    pub preempt: watch::Receiver<u64>,
    pub journal_wake: watch::Sender<u64>,
    pub readers: ReaderSlot,
    pub command_waiting: Arc<AtomicUsize>,
    pub media_active: Arc<AtomicBool>,
    pub shutdown: watch::Receiver<bool>,
    pub ready: std::sync::mpsc::SyncSender<()>,
}

struct AccountRuntime {
    timeouts: super::runtime_limits::RuntimeTimeouts,
    id: String,
    state: LocalBusDaemonState,
    receiver: mpsc::Receiver<AccountCommand>,
    lifecycle: mpsc::Receiver<AccountCommand>,
    preempt: watch::Receiver<u64>,
    journal_wake: watch::Sender<u64>,
    readers: ReaderSlot,
    command_waiting: Arc<AtomicUsize>,
    events: mpsc::Sender<EventBatch>,
    shutdown: watch::Receiver<bool>,
    courier: Option<super::task_courier::TaskCourier>,
    groups: Option<crate::mls::group::Background>,
    networking_expiry_pending: Option<i64>,
    networking_expiry_warned: bool,
    networking_observation_warned: bool,
    transfers: uploads::Transfers,
    connection_sender: crate::bus::connection_manager::WorkSender,
    head_completion_sender: crate::bus::connection_manager::WorkSender,
    connection_work: mpsc::Receiver<super::connection_manager::AccountWork>,
    /// Demanded head-refresh Apply. The runtime retains the sender.
    head_rx: mpsc::Receiver<super::connection_manager::AccountWork>,
    /// Generic connection work skipped so a demanded head can be applied first.
    deferred: std::collections::VecDeque<super::connection_manager::AccountWork>,
    ledger: Option<super::push_receiver::executor::LedgerExecutor>,
    publications: std::collections::VecDeque<publication_complete::Completion>,
    ready_commands: ready_commands::Queue,
    /// After resume, redrive receive until this instant so a peer reply is not stuck behind
    /// the push safety sweep.
    resume_receive_until: Option<tokio::time::Instant>,
    transient: TransientHost,
    attachment_sends: attachment_sends::AttachmentSends,
    send_flights: send_flights::Flights,
    pairing: pairing_calls::Calls,
    username: username_calls::Calls,
    open_cost: open_cost_calls::Calls,
    #[cfg(test)]
    receive_gate_hook: Option<ReceiveGateHook>,
    #[cfg(test)]
    courier_events: Option<mpsc::UnboundedSender<tests::CourierEvent>>,
}

pub(super) fn run(bootstrap: Bootstrap) -> Result<(), SdkError> {
    #[cfg(test)]
    if let Some(budget) = bootstrap.config.test_retry_budget {
        crate::custody::retry::set_thread_budget(budget);
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    // The session host gets its own thread so database work here cannot freeze its timers.
    let session = session_thread::SessionThread::start()?;
    let result = session.install(|| LocalSet::new().block_on(&runtime, run_async(bootstrap)));
    // `run_async` stopped the connection and awaited its worker before returning.
    drop(session);
    result
}

pub(super) async fn run_async(bootstrap: Bootstrap) -> Result<(), SdkError> {
    let Bootstrap {
        timeouts,
        account_id,
        config,
        nodes,
        index,
        events,
        initial,
        receiver,
        lifecycle,
        preempt,
        journal_wake,
        readers,
        command_waiting,
        media_active,
        shutdown,
        ready,
    } = bootstrap;
    // Anonymous group sockets dial with this host's per-network path memory.
    config.network_monitor.install_for_anonymous_dials();
    #[cfg(test)]
    let timeouts = {
        let mut timeouts = timeouts;
        if let Some(budget) = config.test_retry_budget {
            timeouts.retry_budget = budget;
        }
        if config.test_suppress_receive_timers {
            timeouts.receive_min = Duration::from_secs(600);
            timeouts.receive_max = Duration::from_secs(600);
        }
        timeouts
    };
    let initial = initial.map(|initialize| initialize(index.clone())).transpose()?;
    let state = LocalBusDaemonState {
        account_index: Some(index),
        config,
        nodes,
        accounts: initial.map_or_default(|account| BTreeMap::from([(account_id.clone(), account)])),
        active_account_id: None,
        attended_accounts: BTreeSet::new(),
        subscribers: BTreeMap::new(),
    };
    let (connection_sender, connection_work) =
        crate::bus::connection_manager::WorkSender::channel_with_urgent(CONNECTION_WORK_QUEUE);
    let (head_completion_sender, head_rx) =
        crate::bus::connection_manager::WorkSender::channel(HEAD_COMPLETION_QUEUE);
    let mut account = AccountRuntime {
        timeouts,
        id: account_id,
        state,
        receiver,
        lifecycle,
        preempt,
        journal_wake,
        readers,
        command_waiting,
        events,
        shutdown,
        courier: None,
        groups: None,
        networking_expiry_pending: None,
        networking_expiry_warned: false,
        networking_observation_warned: false,
        transfers: uploads::Transfers::start(),
        connection_sender,
        head_completion_sender,
        connection_work,
        head_rx,
        deferred: std::collections::VecDeque::new(),
        ledger: None,
        publications: std::collections::VecDeque::new(),
        ready_commands: ready_commands::Queue::with_media_active(media_active),
        resume_receive_until: None,
        transient: TransientHost::default(),
        attachment_sends: attachment_sends::AttachmentSends::default(),
        send_flights: send_flights::Flights::default(),
        pairing: pairing_calls::Calls::default(),
        username: username_calls::Calls::default(),
        open_cost: open_cost_calls::Calls::default(),
        #[cfg(test)]
        receive_gate_hook: None,
        #[cfg(test)]
        courier_events: None,
    };
    let result = Box::pin(account.serve(ready)).await;
    result.and(account.close_actor().await)
}

#[cfg(not(test))]
type WriterBudget = ramflux_storage::writer_budget::Armed;
#[cfg(test)]
type WriterBudget = ();

impl AccountRuntime {
    async fn close_actor(&mut self) -> Result<(), SdkError> {
        crate::client::surface::card_session::drop_account(&self.id, "actor_stop");
        if let Some(state) = self.state.accounts.get(&self.id) {
            state
                .client
                .stop_in_process_media(crate::client::call::media_gate::GateReason::Terminal);
        }
        self.flush_welcomes_before_stop().await;
        if let Some(handle) =
            self.state.accounts.get(&self.id).and_then(|account| account.connection.as_ref())
        {
            handle.signal_stop();
        }
        self.username.stop().await;
        self.open_cost.stop().await;
        self.pairing.stop().await;
        self.ledger = None;
        self.transfers.stop().await;
        if let Some(state) = self.state.accounts.get(&self.id) {
            let _ = state.client.recover_received_attachment_fetches();
        }
        if let Some(groups) = self.groups.take() {
            groups.stop().await;
        }
        self.stop_courier().await;
        self.stop_connection().await;
        let request = LocalBusFrame::request(
            "shutdown",
            Some(self.id.clone()),
            "account",
            "account.flush",
            serde_json::json!({}),
        );
        let flushed = flush_if_open(self, &request).await;
        self.close_readers().await;
        let pairing =
            crate::custody::pairing::remove_actor_and_drain(&self.state.config.data_root, &self.id)
                .await;
        flushed.and(pairing)
    }

    /// A DM group committed at the orderer whose Welcome is still queued sends that Welcome
    /// before the session transport drains, so the peer does not wait for this device's next
    /// start. Bounded inside the daemon stop's actor budget; whatever is not sent stays queued.
    async fn flush_welcomes_before_stop(&mut self) {
        let Some(account) = self.state.accounts.get_mut(&self.id) else { return };
        let flush = crate::bus::dispatch::conversation_security::flush_welcomes_on_stop(account);
        let budget = STOP_WELCOME_FLUSH.saturating_sub(connection::take_stop_wait());
        match tokio::time::timeout(budget, flush).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::debug!(account_id = %self.id,
                error_code = local_bus_error_code(&error),
                "MLS Welcome stop flush deferred; outbox kept for restart"),
            Err(_) => tracing::debug!(account_id = %self.id,
                budget_ms = budget.as_millis(),
                "MLS Welcome stop flush timed out; outbox kept for restart"),
        }
    }

    fn networking_expiry_request(&self) -> LocalBusFrame {
        LocalBusFrame::request(
            "networking-expiry",
            Some(self.id.clone()),
            "runtime",
            "account.networking.expired",
            serde_json::json!({"cause":"runtime"}),
        )
    }

    async fn refresh_networking_expiry(&mut self) {
        let result = self.publish_networking_expiry().await;
        self.note_networking_expiry(result);
    }

    fn note_networking_expiry(&mut self, result: Result<bool, SdkError>) {
        match result {
            Ok(_) => self.networking_expiry_warned = false,
            Err(error) => {
                if !self.networking_expiry_warned {
                    tracing::warn!(account_id = %self.id,
                        error_code = local_bus_error_code(&error),
                        "networking expiry publication deferred; account remains open");
                    self.networking_expiry_warned = true;
                }
            }
        }
    }

    fn stage_networking_expiry(&mut self) -> Result<bool, SdkError> {
        if let Some(account) = self.state.accounts.get(&self.id)
            && super::networking_events::refresh_expired(account)?
        {
            self.networking_expiry_pending =
                account.client.account_db()?.pending_actor_state_sequence("account/networking")?;
        }
        Ok(self.networking_expiry_pending.is_some())
    }

    async fn publish_networking_expiry(&mut self) -> Result<bool, SdkError> {
        if !self.stage_networking_expiry()? {
            return Ok(false);
        }
        // Project expiry before another attempt can replace the actor-state snapshot.
        let request = LocalBusFrame::request(
            "sync",
            Some(self.id.clone()),
            "runtime",
            "sync.run",
            serde_json::json!({}),
        );
        // The maintenance caller races this confirmed handoff against commands
        // and its sync deadline. Command completions use the nonblocking slice.
        self.publish(&request).await?;
        self.networking_expiry_pending = None;
        Ok(true)
    }

    fn start_courier(&mut self) {
        if self.courier.is_none()
            && let Some(account) = self.state.accounts.get(&self.id)
            && super::task_courier_queue::networking_ready(account)
        {
            let courier =
                super::task_courier::TaskCourier::with_limits(self.timeouts.network_wait, 4);
            self.courier = Some(courier);
        }
        if let Some(courier) = &self.courier
            && let Some(account) = self.state.accounts.get_mut(&self.id)
        {
            account.task_courier_wake = Some(courier.wake_sender());
        }
    }

    async fn stop_courier(&mut self) {
        if let Some(courier) = self.courier.take() {
            if let Some(account) = self.state.accounts.get_mut(&self.id) {
                account.task_courier_wake = None;
            }
            courier.stop().await;
        }
    }

    fn apply_courier_outcome(
        &mut self,
        outcome: super::task_courier::Outcome,
    ) -> Result<(), SdkError> {
        #[cfg(test)]
        if let Some(events) = &self.courier_events {
            let _ = events.send(tests::CourierEvent::from_outcome(
                &outcome,
                self.state.accounts.get(&self.id),
            )?);
        }
        match outcome {
            super::task_courier::Outcome::Requested { job_id } => {
                tracing::trace!(job_id, "task courier pass requested");
                let requests = if let Some(account) = self
                    .state
                    .accounts
                    .get_mut(&self.id)
                    .filter(|account| super::task_courier_queue::networking_ready(account))
                {
                    super::dispatch::task_approval::prepare_queue(account);
                    match super::task_courier_queue::manifest_requests(account) {
                        Ok(requests) => requests,
                        Err(error) if super::task_courier_queue::stop_class(&error) => {
                            return Err(error);
                        }
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                };
                if let Some(courier) = &self.courier {
                    courier.prepare(requests);
                }
            }
            super::task_courier::Outcome::Item { item, preparation } => {
                if let Some(handle) = self
                    .state
                    .accounts
                    .get(&self.id)
                    .and_then(|account| account.connection.as_ref())
                {
                    handle.enqueue_task_delivery(item, preparation);
                }
            }
            super::task_courier::Outcome::Finished => {}
        }
        Ok(())
    }

    pub(super) fn has_waiting_foreground_command(&self) -> bool {
        self.command_waiting.load(Ordering::Acquire) > 0 || !self.ready_commands.is_empty()
    }

    fn queued_command(&mut self, checkpoints: &mut u8) -> Option<AccountCommand> {
        // A mailbox command is claimed before a parked publication wait. The
        // parked command is not in this mailbox, and it must not delay one that is.
        // A claimed entry must run without requiring another mailbox arrival.
        let waiting = self.has_waiting_foreground_command();
        if waiting && let Some(command) = self.try_mailbox() {
            return Some(command);
        }
        if head_demand::demand_active() && !self.head_rx.is_empty() {
            return None;
        }
        if let Some(command) = command_park::take_ready(&self.id) {
            let _ = command_park::take_skip_note();
            return Some(command);
        }
        // A waiting command skips the eight-checkpoint gate. Its residence
        // budget is five seconds; a page can wait.
        if !waiting {
            if *checkpoints < 8 {
                return None;
            }
            *checkpoints = 0;
        }
        self.try_mailbox()
    }

    fn try_mailbox(&mut self) -> Option<AccountCommand> {
        let command = self
            .lifecycle
            .try_recv()
            .inspect(|_| {
                self.preempt.borrow_and_update();
            })
            .ok()
            .or_else(|| self.ready_commands.take())
            .or_else(|| self.receiver.try_recv().ok());
        if command.is_some() {
            command_park::set_final(false);
            self.note_command_taken();
        }
        command
    }

    async fn initialize_actor(
        &mut self,
        ready: std::sync::mpsc::SyncSender<()>,
    ) -> Result<bool, SdkError> {
        if let Err(error) = self.stage_networking_expiry() {
            self.note_networking_expiry(Err(error));
        }
        self.initialize_readers()?;
        self.start_connection_or_defer();
        self.start_courier();
        let _ = ready.send(());
        let restore = LocalBusFrame::request(
            "restore",
            Some(self.id.clone()),
            "account",
            "account.unlock",
            serde_json::json!({}),
        );
        let mut shutdown = self.shutdown.clone();
        tokio::select! {
            _ = shutdown.changed() => return Ok(false),
            result = self.publish_queued_yielding(&restore) => result?,
        }
        Ok(true)
    }

    fn reap_transfer_jobs(&mut self) {
        self.reap_upload_jobs();
        self.reap_fetch_jobs();
    }

    async fn service_courier_outcome(
        &mut self,
        outcome: Option<super::task_courier::Outcome>,
    ) -> Result<(), SdkError> {
        if let Some(outcome) = outcome {
            self.apply_courier_outcome(outcome)?;
            if let Err(error) =
                super::dispatch::agent_approval::settle_preapproved(&mut self.state, &self.id).await
            {
                tracing::debug!(account_id = %self.id, %error, "preapproved bridge settlement deferred");
            }
        } else {
            tracing::warn!(account_id = %self.id, "task preparation courier stopped; restarting");
            self.stop_courier().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            self.start_connection_or_defer();
            self.start_courier();
        }
        Ok(())
    }

    fn maintain_expired_object_holds(&self) {
        if let Some(account) = self.state.accounts.get(&self.id)
            && let Err(error) = account
                .client
                .account_db()
                .and_then(|db| db.maintain_expired_object_holds().map_err(SdkError::from))
        {
            tracing::warn!(
                error_code = local_bus_error_code(&error),
                "expired object cleanup deferred; account remains open"
            );
        }
    }

    /// Unlock writes in `initialize_actor` finish before a queued command can pause the writer.
    #[cfg(not(test))]
    fn arm_writer_budget(waiting: &Arc<std::sync::atomic::AtomicUsize>) -> WriterBudget {
        ramflux_storage::writer_budget::Armed::arm(
            Arc::clone(waiting),
            super::runtime_limits::WRITER_SLICE,
        )
    }

    /// Unit-test runtimes keep the unbudgeted writer.
    #[cfg(test)]
    fn arm_writer_budget(_waiting: &Arc<std::sync::atomic::AtomicUsize>) -> WriterBudget {}

    /// Arms the writer budget (non-test builds) and starts the receive schedule after unlock.
    fn serve_setup(&self) -> (WriterBudget, super::sync_driver::Schedule, tokio::time::Instant) {
        let (schedule, next) = self.receive_schedule();
        (Self::arm_writer_budget(&self.command_waiting), schedule, next)
    }

    fn receive_schedule(&self) -> (super::sync_driver::Schedule, tokio::time::Instant) {
        let schedule = super::sync_driver::Schedule {
            min: self.timeouts.receive_min,
            max: self.timeouts.receive_max,
            interval: self.timeouts.receive_min,
        };
        let next = tokio::time::Instant::now() + schedule.min;
        (schedule, next)
    }

    async fn prepare_receive_turn(
        &mut self,
    ) -> Result<(Option<tokio::time::Instant>, Option<tokio::time::Instant>), SdkError> {
        let _work = crate::client::call::signal_trace::Work::start("prepare_receive_turn", None);
        if let Some(account) = self.state.accounts.get(&self.id) {
            let _work =
                crate::client::call::signal_trace::Work::start("prepare_media_reconcile", None);
            super::media::reconcile(account);
        }
        self.refresh_media_active();
        if !self.has_waiting_foreground_command() {
            let _work =
                crate::client::call::signal_trace::Work::start("prepare_transient_host", None);
            self.refresh_transient_host().await;
        }
        self.publish_transient_updates();
        self.publish_cleared_updates();
        let transient = self.transient_deadline();
        // Username delivery belongs to an open account. The node actor and a not yet unlocked
        // actor have none, so they keep no timer; the first open turn starts delivery.
        let username = if self.state.accounts.contains_key(&self.id) {
            self.wake_username_for_relationship();
            self.username.deadline()
        } else {
            None
        };
        {
            let _work =
                crate::client::call::signal_trace::Work::start("prepare_pairing_readers", None);
            Box::pin(self.refresh_pairing_reader_generation()).await?;
        }
        Ok((transient, username))
    }

    /// Preparation can replace readers and session ownership across awaits. Keep its
    /// future alive while claiming ordinary commands into a separate bounded queue.
    async fn prepare_until_command(&mut self) -> Result<Option<PrepareDeadlines>, SdkError> {
        if background::files_released() {
            return self.background_or_prepare().await;
        }
        let (_standin_sender, standin) = mpsc::channel(1);
        let mut mailbox = std::mem::replace(&mut self.receiver, standin);
        let ready = self.ready_commands.sender();
        let mut shutdown = self.shutdown.clone();
        let result = {
            let prepared = Box::pin(self.background_or_prepare());
            tokio::pin!(prepared);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break Ok(None),
                    command = ready_commands::receive(&ready, &mut mailbox) => match command {
                        Some((permit, command)) => ready_commands::retain(permit, command),
                        None => break Ok(None),
                    },
                    result = &mut prepared => break result,
                }
            }
        };
        self.receiver = mailbox;
        result
    }

    async fn serve(&mut self, ready: std::sync::mpsc::SyncSender<()>) -> Result<(), SdkError> {
        if !self.initialize_actor(ready).await? {
            return Ok(());
        }
        let (_writer_budget, mut schedule, mut next) = self.serve_setup();
        let mut checkpoints = 0_u8;
        loop {
            if !background::files_released()
                && self.lifecycle.is_empty()
                && !self.preempt.has_changed().unwrap_or(false)
                && self.has_waiting_foreground_command()
            {
                self.adopt_send_flights();
                if let Some(command) = self.queued_command(&mut checkpoints) {
                    if Box::pin(self.apply(command)).await? {
                        break;
                    }
                    continue;
                }
            }
            let prepared = Box::pin(self.prepare_until_command()).await?;
            let Some((transient_deadline, username_deadline)) = prepared else { break };
            self.adopt_send_flights();
            if let Some(command) = self.queued_command(&mut checkpoints) {
                if Box::pin(self.apply(command)).await? {
                    break;
                }
                continue;
            }
            if Box::pin(self.poll_turn(
                &mut schedule,
                &mut next,
                &mut checkpoints,
                transient_deadline,
                username_deadline,
            ))
            .await?
            {
                break;
            }
        }
        let account = self.state.accounts.get(&self.id);
        self.attachment_sends
            .drain(
                &self.id,
                account,
                attachment_sends::DrainScope::Join,
                attachment_sends::shutdown_draining,
            )
            .await?;
        self.attachment_sends.abandon(attachment_sends::shutdown_draining);
        command_park::cancel(&self.id, || SdkError::NetworkingPending)?;
        Ok(())
    }

    async fn prepare_poll(&mut self, next: &mut tokio::time::Instant) -> Result<bool, SdkError> {
        self.reap_transfer_jobs();
        if self.release_ready_holds().await? {
            return Ok(true);
        }
        self.bound_native_receive_deadline(next);
        Ok(false)
    }

    async fn poll_turn(
        &mut self,
        schedule: &mut super::sync_driver::Schedule,
        next: &mut tokio::time::Instant,
        checkpoints: &mut u8,
        transient_deadline: Option<tokio::time::Instant>,
        username_deadline: Option<tokio::time::Instant>,
    ) -> Result<bool, SdkError> {
        if self.prepare_poll(next).await? {
            return Ok(true);
        }
        let pairing = crate::custody::pairing::work_signal(&self.state.config.data_root, &self.id);
        let open_cost_deadline = self.open_cost.deadline();
        let intent_at = self.intent_wake().filter(|_| self.publications.is_empty());
        let command = tokio::select! {
            biased;
            _ = self.shutdown.changed() => return Ok(true),
            command = self.lifecycle.recv() => {self.preempt.borrow_and_update();command},
            command = self.receiver.recv() => command,
            event = self.attachment_sends.next(), if self.attachment_sends.active() => {
                return Box::pin(self.service_attachment_send(event)).await;
            },
            // Pairing and authority work go before send work, which never starves them.
            completion = self.pairing.receive() => {
                if let Some(completion) = completion
                    && self.finish_pairing_begin(completion)? { return Ok(true); }
                return Ok(false);
            },
            () = wait_pairing_signal(pairing) => {
                Box::pin(self.service_pairing_data()).await;
                return Ok(false);
            },
            landed = self.send_flights.next(), if self.send_flights.waiting() => { Box::pin(self.land_send_flight(landed)).await; return Ok(false); },
            () = std::future::ready(()), if head_demand::demand_active() && !self.head_rx.is_empty() => {
                if let Ok(work) = self.head_rx.try_recv() {
                    *checkpoints = checkpoints.saturating_add(1);
                    return Box::pin(self.drive_connection_work(work, checkpoints)).await;
                }
                return Ok(false);
            },
            () = command_park::until_ready(&self.id), if command_park::pending(&self.id) => {
                match command_park::take_ready(&self.id) {
                    Some(command) => Some(command),
                    None => return Ok(false),
                }
            },
            () = std::future::ready(()), if !self.publications.is_empty() => { self.advance_publications()?; tokio::task::yield_now().await; return Ok(false); },
            () = send_flights::wait_until(intent_at), if intent_at.is_some() => return Box::pin(self.seal_next_intent()).await,
            checkpoint=self.transfers.receive.recv()=>{*checkpoints = checkpoints.saturating_add(1);if let Some(checkpoint)=checkpoint {self.apply_transfer_checkpoint(checkpoint);}return Ok(false);},
            work = recv(&mut self.deferred, &mut self.head_rx, &mut self.connection_work, self.connection_sender.urgent_waiting()) => {
                *checkpoints = checkpoints.saturating_add(1);
                if let Some(work)=work {
                    return Box::pin(self.drive_connection_work(work, checkpoints)).await;
                }
                return Ok(false);
            },
            frame = self.transient.next(&self.state, &self.id) => {
                self.apply_transient_frame(frame);
                return Ok(false);
            },
            () = send_flights::wait_until(transient_deadline) => { self.publish_transient_updates(); return Ok(false); },
            completion = self.open_cost.receive() => {
                if let Some(completion) = completion { Box::pin(self.finish_open_cost(completion)).await; }
                return Ok(false);
            },
            () = send_flights::wait_until(open_cost_deadline) => { Box::pin(self.start_open_cost()).await; return Ok(false); },
            completion = self.username.receive() => {
                if let Some(completion) = completion && Box::pin(self.finish_username(completion)).await? { return Ok(true); }
                return Ok(false);
            },
            () = send_flights::wait_until(username_deadline) => { self.start_username_delivery(); return Ok(false); },
            outcome = async {
                match self.courier.as_mut() {
                    Some(courier) => courier.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                self.service_courier_outcome(outcome).await?;
                return Ok(false);
            },
            () = tokio::time::sleep_until(*next), if !self.state.accounts.is_empty() => {
                self.maintain_expired_object_holds();
                match self.maintenance_turn(schedule, next).await? {
                    MaintenancePoll::Stop => return Ok(true),
                    MaintenancePoll::Again => return Ok(false),
                    MaintenancePoll::Command(command) => Some(*command),
                }
            },
        };
        self.finish_polled_command(checkpoints, command).await
    }

    async fn maintenance_turn(
        &mut self,
        schedule: &mut super::sync_driver::Schedule,
        next: &mut tokio::time::Instant,
    ) -> Result<MaintenancePoll, SdkError> {
        match Box::pin(self.maintain_until_command()).await {
            Maintenance::Stopped => Ok(MaintenancePoll::Stop),
            Maintenance::Interrupted => Ok(MaintenancePoll::Again),
            Maintenance::Command(command) => Ok(MaintenancePoll::Command(command)),
            Maintenance::Username(completion) => {
                if Box::pin(self.finish_username(*completion)).await? {
                    Ok(MaintenancePoll::Stop)
                } else {
                    Ok(MaintenancePoll::Again)
                }
            }
            Maintenance::Completed(active) => {
                schedule.completed(active);
                *next = tokio::time::Instant::now() + schedule.interval;
                Ok(MaintenancePoll::Again)
            }
        }
    }

    async fn finish_polled_command(
        &mut self,
        checkpoints: &mut u8,
        command: Option<AccountCommand>,
    ) -> Result<bool, SdkError> {
        *checkpoints = 0;
        let Some(command) = command else {
            return Ok(true);
        };
        let resumed = command_park::take_skip_note();
        if !resumed {
            command_park::set_final(false);
            self.note_command_taken();
        }
        self.apply(command).await
    }

    async fn sync(&mut self) -> Result<bool, SdkError> {
        let prx_activity = {
            let _work =
                crate::client::call::signal_trace::Work::start("maintenance_prx_erase", None);
            match self.state.accounts.get(&self.id) {
                Some(account) => crate::prx_owner::resume_history_erases(
                    self.state.config.prx_client().as_deref(),
                    &account.client,
                    &self.state.config.data_root,
                )
                .await
                .unwrap_or(false),
                None => false,
            }
        };
        let lease_activity = {
            let _work =
                crate::client::call::signal_trace::Work::start("maintenance_branch_lease", None);
            Box::pin(self.maintain_branch_lease()).await?
        };
        let deadline = tokio::time::Instant::now() + self.timeouts.sync;
        tokio::time::timeout_at(deadline, self.sync_pass())
            .await
            .map_err(|_| SdkError::LocalBus("background sync deadline exceeded".into()))?
            .map(|active| active || lease_activity || prx_activity)
    }

    async fn sync_pass(&mut self) -> Result<bool, SdkError> {
        let _work = crate::client::call::signal_trace::Work::start("sync_pass", None);
        if self
            .state
            .accounts
            .get(&self.id)
            .is_some_and(|account| account.connection.is_some() || account.engine.is_some())
        {
            let _ = crate::bus::dispatch::contact_resolution::ensure_fresh_account_home(
                &mut self.state,
                &self.id,
            )
            .await;
        }
        self.refresh_networking_expiry().await;
        self.service_waiting_commands().await?;
        {
            let _work = crate::client::call::signal_trace::Work::start("maintenance_pairing", None);
            self.maintain_pairing_own_sync().await;
        }
        self.service_waiting_commands().await?;
        self.maintain_agent_record_broadcast();
        {
            let _work =
                crate::client::call::signal_trace::Work::start("maintenance_agent_contact", None);
            self.maintain_agent_owner_contact().await;
        }
        self.service_waiting_commands().await?;
        let _ =
            super::dispatch::agent_approval::settle_preapproved(&mut self.state, &self.id).await;
        let activity = {
            let _work = crate::client::call::signal_trace::Work::start("maintenance_local", None);
            self.record_local_maintenance().await?
        };
        if let Some(account) = self.state.accounts.get(&self.id)
            && let Ok(pin) = crate::attachment_send::authority(&account.client)
        {
            {
                let _work = crate::client::call::signal_trace::Work::start(
                    "maintenance_attachment_sweep",
                    None,
                );
                crate::attachment_send::hooks::sweep(account, &pin).await;
            }
        }
        // The local pass may have adopted the new primary. A rebind staged before that
        // adoption stays unqueued; this tick sends it, and later ticks retry until it is.
        self.maintain_pending_rebinds();
        // Native admission may have completed on this sync pass after a local-only unlock.
        self.start_courier();
        let request = LocalBusFrame::request(
            "sync",
            Some(self.id.clone()),
            "sync",
            "sync.run",
            serde_json::json!({}),
        );
        self.publish_yielding(&request).await?;
        // Publish message receipt before spending any transfer budget on its deferred objects.
        let fetched = self.start_next_fetch()?;
        self.publish_yielding(&request).await?;
        Ok(activity || fetched)
    }

    pub(in crate::bus::account_runtime) async fn record_local_maintenance(
        &mut self,
    ) -> Result<bool, SdkError> {
        loop {
            ramflux_storage::writer_budget::begin_attempt();
            let activity = {
                let _scope = ramflux_storage::writer_budget::PauseScope::enter();
                let Some(account) = self.state.accounts.get_mut(&self.id) else {
                    return Ok(false);
                };
                let result = super::sync_driver::maintain_local(account);
                let paused = matches!(&result, Err(error) if writer_slice::is_writer_pause(error));
                if paused {
                    None
                } else {
                    let reason = result.as_ref().err().map(local_bus_error_code);
                    let (state, activity) = match result {
                        Ok(count) => (if count == 0 { "idle" } else { "running" }, count > 0),
                        Err(error) => {
                            tracing::debug!(%error, "account local maintenance failed");
                            ("error", false)
                        }
                    };
                    match super::sync_status::record_with_reason(
                        account,
                        state,
                        now_unix_timestamp(),
                        reason,
                    ) {
                        Err(error) if writer_slice::is_writer_pause(&error) => None,
                        Err(error) => return Err(error),
                        Ok(()) => Some(activity),
                    }
                }
            };
            match activity {
                Some(activity) => return Ok(activity),
                None => self.service_waiting_commands().await?,
            }
        }
    }
}

enum MaintenancePoll {
    Stop,
    Again,
    Command(Box<AccountCommand>),
}

type PrepareDeadlines = (Option<tokio::time::Instant>, Option<tokio::time::Instant>);

async fn flush_if_open(account: &AccountRuntime, request: &LocalBusFrame) -> Result<(), SdkError> {
    if background::files_released() { Ok(()) } else { account.publish(request).await }
}

fn stopped() -> SdkError {
    SdkError::LocalBus("account runtime stopped".to_owned())
}

async fn recv(
    deferred: &mut std::collections::VecDeque<super::connection_manager::AccountWork>,
    completion: &mut mpsc::Receiver<super::connection_manager::AccountWork>,
    incoming: &mut mpsc::Receiver<super::connection_manager::AccountWork>,
    urgent_waiting: &AtomicUsize,
) -> Option<super::connection_manager::AccountWork> {
    head_demand::recv(deferred, completion, incoming, urgent_waiting).await
}

#[cfg(test)]
#[path = "tests/task_courier.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/networking_expiry.rs"]
mod expiry_tests;

#[cfg(feature = "test-support")]
pub mod testing;

#[cfg(feature = "test-support")]
pub mod testing_calls;

#[cfg(feature = "test-support")]
mod testing_authority;

#[cfg(feature = "test-support")]
pub mod testing_messages;
async fn wait_pairing_signal(signal: Option<std::sync::Arc<tokio::sync::Notify>>) {
    match signal {
        Some(signal) => signal.notified().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
#[path = "account_runtime/layer_publish_tests.rs"]
mod layer_publish_tests;
