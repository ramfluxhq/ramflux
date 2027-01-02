// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-writer preparation and conditional application of connection outcomes.

use super::AccountRuntime;
use crate::bus::connection_manager::{AccountWork, CooperativeYield, ReceiveTurn, SessionMetadata};
use crate::bus::state::LocalBusAccountState;
#[cfg(test)]
use crate::bus::{actor::AccountCommand, mutation_intent::MutationIntent};
use crate::prelude::SdkError;
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

/// Longest wait on a stop for the session exchange that is already on the wire.
const STOP_EXCHANGE_WAIT: Duration = Duration::from_millis(400);
/// How often that wait looks at the session.
const STOP_EXCHANGE_POLL: Duration = Duration::from_millis(2);

thread_local! {
    /// Time this actor spent in that wait. The Welcome flush that follows gets that much less.
    static STOP_WAIT: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
    static URGENT_SERVICE_DEPTH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

struct UrgentServiceGuard;

impl UrgentServiceGuard {
    fn enter() -> Option<Self> {
        if URGENT_SERVICE_DEPTH.with(std::cell::Cell::get) > 0 {
            return None;
        }
        URGENT_SERVICE_DEPTH.with(|cell| cell.set(1));
        Some(Self)
    }
}

impl Drop for UrgentServiceGuard {
    fn drop(&mut self) {
        URGENT_SERVICE_DEPTH.with(|cell| cell.set(0));
    }
}

enum LiveUnlock<'a> {
    Ready(&'a mut LocalBusAccountState),
    Deferred,
    Gone,
}

pub(super) fn take_stop_wait() -> Duration {
    STOP_WAIT.with(|spent| spent.replace(Duration::ZERO))
}

/// Waits up to [`STOP_EXCHANGE_WAIT`] for any in-flight exchange on `session` to finish and
/// deducts that time from the stop Welcome-flush budget.
pub(super) async fn wait_exchange_on_stop(
    session: &crate::bus::connection_manager::ConnectionHandle,
) {
    let spent = wait_exchange_end(session).await;
    STOP_WAIT.with(|wait| wait.set(wait.get().saturating_add(spent)));
}

enum WorkRace {
    Stop,
    Preempt,
    Done(Result<(), SdkError>),
}

impl AccountRuntime {
    pub(super) fn start_connection(&mut self) -> Result<(), SdkError> {
        if self.groups.is_none()
            && let Some(account) = self.state.accounts.get(&self.id)
            && let Ok(root) = crate::mls::group::data_root(&account.client)
        {
            self.groups = Some(crate::mls::group::Background::start(
                root,
                self.id.clone(),
                self.connection_sender.clone(),
            )?);
        }
        if let Some(account) = self.state.accounts.get_mut(&self.id) {
            self.transfers.restart();
            account.timeouts = self.timeouts.clone();
            account.transfer_slots = Some(self.transfers.slots.clone());
            account.connection_work = Some(self.connection_sender.clone());
            account.head_completion = Some(self.head_completion_sender.clone());
            #[cfg(test)]
            if self.state.config.test_session_connector.is_some() {
                account.test_connector.clone_from(&self.state.config.test_session_connector);
            }
            if self.ledger.is_none()
                && let Ok(db) = account.client.account_db()
            {
                let key = format!("{}:{}", db.path.display(), db.local_account_id);
                self.ledger =
                    Some(crate::bus::push_receiver::executor::LedgerExecutor::bind_actor(key)?);
            }
            if let Err(error) = account.start_connection() {
                tracing::warn!(%error, "account connection manager startup deferred; account remains open");
            }
        }
        if let Some(pool) = self.readers.lock().map_err(|_| super::stopped())?.as_ref() {
            let _ = pool.set_account_view_if_changed(&self.state, &self.id)?;
        }
        Ok(())
    }

    /// Keeps the account open when the connection cannot start. The next command retries.
    pub(super) fn start_connection_or_defer(&mut self) {
        if let Err(error) = self.start_connection() {
            tracing::warn!(
                %error,
                "account connection manager startup deferred; account remains open"
            );
        }
    }

    /// Background work must not drop the command mailbox. An unusable account still stops.
    pub(super) async fn finish_connection_work(
        &mut self,
        work: AccountWork,
    ) -> Result<(), SdkError> {
        #[cfg(test)]
        let outcome =
            matches!(work.peek(), AccountWork::Connected { .. } | AccountWork::Failed { .. });
        let result = self.apply_connection_work(work).await;
        #[cfg(test)]
        if outcome && let Some(gate) = &self.state.config.test_network_command_gate {
            gate.applied.notify_one();
            let _ = gate.release.acquire().await;
        }
        match result {
            Ok(()) => Ok(()),
            Err(error) if crate::bus::task_courier_queue::stop_class(&error) => Err(error),
            Err(error) => {
                tracing::warn!(%error, "account connection work deferred; account remains open");
                Ok(())
            }
        }
    }

    /// Claim arrivals without cancelling a started page or its publication. The page's
    /// existing writer checkpoints can service the claimed queue before continuing.
    pub(super) async fn drive_connection_work(
        &mut self,
        work: AccountWork,
        checkpoints: &mut u8,
    ) -> Result<bool, SdkError> {
        let (_standin_sender, standin) = tokio::sync::mpsc::channel(1);
        let mut mailbox = std::mem::replace(&mut self.receiver, standin);
        let ready = self.ready_commands.sender();
        let mut shutdown = self.shutdown.clone();
        let mut preempt = self.preempt.clone();
        let command_service = self.ready_commands.service_gate();
        let mut preempt_deferred = false;
        let session =
            self.state.accounts.get(&self.id).and_then(|account| account.connection.clone());
        let outcome = {
            let work_fut = Box::pin(self.finish_connection_work(work));
            tokio::pin!(work_fut);
            loop {
                if preempt_deferred && !command_service.is_active() {
                    break WorkRace::Preempt;
                }
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => {
                        // The work is held, not driven. Dropping it now would cancel the exchange
                        // it has on the wire, and that retires the session the Welcome flush
                        // needs. Driving it would let it start another exchange, contact or
                        // command after the stop, which the bound could then cut the same way.
                        // The session host answers without this future; an answer left unread is
                        // recovered by the flush, or by the next start.
                        if let Some(session) = &session {
                            wait_exchange_on_stop(session).await;
                        }
                        break WorkRace::Stop;
                    },
                    command = super::ready_commands::receive(&ready, &mut mailbox) => match command {
                        Some((permit, command)) => {
                            *checkpoints = 0;
                            super::ready_commands::retain(permit, command);
                        },
                        None => break WorkRace::Stop,
                    },
                    () = command_service.notified(), if preempt_deferred => {
                        if !command_service.is_active() {
                            break WorkRace::Preempt;
                        }
                    }
                    _ = preempt.changed(), if !preempt_deferred => {
                        if !command_service.is_active() {
                            break WorkRace::Preempt;
                        }
                        preempt_deferred = true;
                    }
                    result = &mut work_fut => break WorkRace::Done(result),
                }
            }
        };
        self.receiver = mailbox;
        match outcome {
            WorkRace::Stop => Ok(true),
            WorkRace::Preempt => Ok(false),
            WorkRace::Done(result) => result.map(|()| false),
        }
    }

    pub(super) async fn stop_connection(&mut self) {
        self.stop_connection_with_reason(super::super::connection_manager::DisconnectReason::Stop)
            .await;
    }

    pub(super) async fn stop_connection_with_reason(
        &mut self,
        reason: super::super::connection_manager::DisconnectReason,
    ) {
        self.clear_transient_host();
        self.transient = super::transient::TransientHost::default();
        let Some(handle) =
            self.state.accounts.get(&self.id).and_then(|account| account.connection.clone())
        else {
            return;
        };
        let generation = handle.generation();
        while let Some(work) = self.deferred.pop_front() {
            self.apply_stopping_work(generation, work);
        }
        let stopping = handle.stop_with_reason(reason);
        tokio::pin!(stopping);
        let mut work_open = true;
        loop {
            tokio::select! {
                biased;
                () = &mut stopping => break,
                item = self.connection_work.recv(), if work_open => {
                    if let Some(work) = item {
                        self.apply_stopping_work(generation, work);
                    } else {
                        work_open = false;
                    }
                }
            }
        }
        while let Ok(work) = self.connection_work.try_recv() {
            self.apply_stopping_work(generation, work);
        }
        if let Some(account) = self.state.accounts.get_mut(&self.id) {
            account.connection = None;
            account.sent_read_receipts.clear();
            account.mls_tick.reset_session();
        }
    }

    fn apply_stopping_work(&mut self, generation: u64, work: AccountWork) {
        let (work, _stamp) = work.take_stamp();
        if let AccountWork::OwnCopy(work) = work
            && matches!(&*work, super::super::own_device_copy::OwnCopyWork::Complete { .. })
            && work.generation() == generation
            && let Some(account) = self.state.accounts.get(&self.id)
        {
            super::super::own_device_copy::apply_background(account, *work);
        }
    }

    pub(super) async fn finish_remote_deleted(&mut self) -> Result<bool, SdkError> {
        self.stop_connection().await;
        self.notify_remote_deleted();
        Ok(false)
    }

    pub(super) fn notify_remote_deleted(&self) {
        let (accepted, _done) = tokio::sync::oneshot::channel();
        let batch = crate::bus::events::EventBatch {
            events: Vec::new(),
            access: None,
            accepted,
            remote_deleted: Some(self.id.clone()),
        };
        if let Err(tokio::sync::mpsc::error::TrySendError::Full(batch)) =
            self.events.try_send(batch)
        {
            let sender = self.events.clone();
            tokio::spawn(async move {
                let _ = sender.send(batch).await;
            });
        }
    }

    #[cfg(test)]
    pub(super) async fn prepare_command_network(
        &mut self,
        command: &AccountCommand,
    ) -> Result<(), SdkError> {
        let Some(account) = self.state.accounts.get(&self.id) else {
            return Ok(());
        };
        if !super::super::method_table::account_requires_network(&command.request, account) {
            return Ok(());
        }
        let intent = MutationIntent::new(&command.request)?;
        if intent.lookup(account.client.account_db()?)?.is_some() {
            return Ok(());
        }
        if intent.key.is_none()
            && command.request.method == "object.put.finish"
            && super::super::dispatch::object::lookup_finish_receipt(account, &command.request)?
                .is_some()
        {
            return Ok(());
        }
        // Fetch prepares its durable failure receipt before admission.
        if command.request.method == "object.fetch" {
            return Ok(());
        }
        let handle = account.connection.clone().ok_or(SdkError::NetworkingPending)?;
        let admitted_at =
            command.admission.as_ref().map_or_else(Instant::now, |admission| admission.admitted_at);
        #[cfg(test)]
        if let Some(gate) = &self.state.config.test_network_command_gate {
            gate.waiting.notify_one();
        }
        let deadline = command
            .admission
            .as_ref()
            .map_or(admitted_at + self.timeouts.command, |admission| admission.command_deadline);
        let network_wait = self.timeouts.network_wait;
        let ready = async {
            if command.request.method == "attachment.enable" {
                handle.require_live_until(deadline).await
            } else {
                handle.require_live_since(admitted_at, network_wait).await
            }
        };
        tokio::pin!(ready);
        loop {
            // A live session proceeds. A command already queued beats another page:
            // this send is claimed, and the page must not spend the queue-wait budget.
            self.service_waiting_commands().await?;
            tokio::select! {
                biased;
                ready=&mut ready=>{ready?;break;},
                command=self.receiver.recv()=>{
                    let Some(command)=command else { return Err(super::stopped()); };
                    self.note_command_taken();
                    super::command_park::set_final(false);
                    if Box::pin(self.apply(command)).await? { return Err(super::stopped()); }
                },
                work=self.head_rx.recv()=>{if let Some(work)=work {self.drive_or_apply_network_work(work).await?;}},
                work=self.connection_work.recv()=>{if let Some(work)=work {self.drive_or_apply_network_work(work).await?;}},
            }
        }
        self.prepare_command_heads(command, admitted_at).await
    }

    /// Connection work during a claimed send yields when another command is waiting.
    /// The network-gate tests keep the uninterrupted apply so their release barrier fires.
    #[cfg(test)]
    async fn drive_or_apply_network_work(&mut self, work: AccountWork) -> Result<(), SdkError> {
        #[cfg(test)]
        if self.state.config.test_network_command_gate.is_some() {
            let outcome =
                matches!(work.peek(), AccountWork::Connected { .. } | AccountWork::Failed { .. });
            self.apply_connection_work(work).await?;
            if outcome && let Some(gate) = &self.state.config.test_network_command_gate {
                gate.applied.notify_one();
                let _ = gate.release.acquire().await;
            }
            return Ok(());
        }
        let mut checkpoints = 0_u8;
        if Box::pin(self.drive_connection_work(work, &mut checkpoints)).await? {
            return Err(super::stopped());
        }
        Ok(())
    }

    pub(super) async fn apply_connection_work(
        &mut self,
        work: AccountWork,
    ) -> Result<(), SdkError> {
        let (work, stamp) = work.take_stamp();
        match &work {
            AccountWork::ApplyPage { entry, .. } => crate::client::call::signal_trace::envelope(
                "actor_receive_entry",
                &entry.entry.envelope.envelope_id,
            ),
            AccountWork::PrepareMlsReceive { entry, .. } => {
                crate::client::call::signal_trace::envelope(
                    "actor_prepare_mls_entry",
                    &entry.envelope.envelope_id,
                );
            }
            AccountWork::StageIntake { entry, .. } => crate::client::call::signal_trace::envelope(
                "actor_intake_entry",
                &entry.envelope.envelope_id,
            ),
            _ => {}
        }
        let _work_span = match stamp {
            Some(stamp) => crate::client::call::signal_trace::Work::from_queue(&stamp),
            None => crate::client::call::signal_trace::Work::start(work.kind(), None),
        };
        if self.state.accounts.get(&self.id).is_some_and(|account| {
            account
                .client
                .account_db()
                .is_ok_and(|db| db.authority_refresh_pending().unwrap_or(true))
        }) && !matches!(
            work,
            AccountWork::Failed { .. } | AccountWork::Fatal { .. } | AccountWork::RemoteDeleted
        ) {
            return Ok(());
        }
        // Ready courier checkpoints can starve the Send queue containing session I/O
        // and heartbeat tasks. Give that queue a turn before the next checkpoint.
        // Receive-turn arms retain their generation check without a new suspension:
        // starting a pending connection here could otherwise change the generation
        // before an already queued settle is validated.
        if matches!(&work, AccountWork::Courier(_)) {
            tokio::spawn(async {}).await.map_err(|_| SdkError::NetworkingPending)?;
        }
        let was_receive_settle =
            matches!(&work, AccountWork::ApplyPage { .. } | AccountWork::SettleRetained { .. });
        let should_settle_predecisions =
            was_receive_settle || matches!(&work, AccountWork::Courier(_));
        let result = self.apply_connection_work_inner(work).await;
        if let Some(account) = self.state.accounts.get(&self.id) {
            super::super::media::reconcile(account);
        }
        let publish_networking = result?;
        if was_receive_settle && let Some(account) = self.state.accounts.get_mut(&self.id) {
            super::super::dispatch::task_approval::apply_pending_inbound_decisions(account);
        }
        if should_settle_predecisions {
            self.settle_predecided_after_receive().await;
        }
        // A courier or send flight that refused with `FreshHeadRequired` waits for a wake; a head
        // that became current in this step (refresh, receive, another courier) is that wake.
        if let Some(account) = self.state.accounts.get(&self.id)
            && account.client.take_newly_fresh_head()
        {
            if let Some(connection) = &account.connection {
                connection.wake_couriers();
            }
            self.send_flights.wake_retries();
            self.start_send_flight();
        }
        if let Some(account) = self.state.accounts.get(&self.id)
            && account.client.take_inbox_prerequisite_ready()
        {
            super::super::sync_driver::wake_due_inbox_retries(account)?;
        }
        if let Some(pool) = self.readers.lock().map_err(|_| super::stopped())?.as_ref() {
            let _ = pool.set_account_view_if_changed(&self.state, &self.id)?;
        }
        if publish_networking {
            let request = crate::LocalBusFrame::request(
                "networking",
                Some(self.id.clone()),
                "account",
                "account.status",
                serde_json::json!({}),
            );
            self.publish_yielding(&request).await?;
        }
        Ok(())
    }

    async fn settle_predecided_after_receive(&mut self) {
        if !super::super::dispatch::agent_approval::has_pending_predecisions(&self.state, &self.id)
        {
            return;
        }
        if self
            .state
            .accounts
            .get(&self.id)
            .is_some_and(|account| account.live_session_client().is_ok())
        {
            if let Err(error) = super::super::dispatch::agent_approval::settle_preapproved(
                &mut self.state,
                &self.id,
            )
            .await
            {
                tracing::debug!(
                    account_id = %self.id,
                    %error,
                    "predecided bridge settlement after receive deferred"
                );
            }
        } else if let Some(account) = self.state.accounts.get(&self.id) {
            account.signal_task_courier();
        }
    }

    /// Test seam: forwards one `SettleRetained` input into the real receive-turn arm.
    #[cfg(test)]
    pub(crate) async fn settle_retained_for_test(
        &mut self,
        generation: u64,
        turn: crate::bus::connection_manager::ReceiveTurn,
        sequence: u64,
        reply: tokio::sync::oneshot::Sender<Result<(), SdkError>>,
    ) -> Result<(), SdkError> {
        self.apply_connection_work(AccountWork::SettleRetained {
            generation,
            turn: Box::new(turn),
            sequence,
            reply,
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn apply_connection_work_inner(&mut self, work: AccountWork) -> Result<bool, SdkError> {
        // A directory or post-unlock MLS attempt awaits queued commands between steps. That
        // yield cannot hold the account borrow the other arms use.
        let work = match work {
            AccountWork::GroupPoll { generation, notices, foreground, reply } => {
                return self.apply_group_poll(generation, notices, foreground, reply).await;
            }
            AccountWork::Directory(work) => {
                self.apply_directory_pausing(*work).await?;
                return Ok(false);
            }
            AccountWork::EnsureDm { generation, anchor: None, reply, .. } => {
                self.apply_mls_unlock_pausing(generation, reply).await?;
                return Ok(false);
            }
            AccountWork::RemoteDeleted => return self.finish_remote_deleted().await,
            other => other,
        };
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return Ok(false);
        };
        let Some(handle) = account.connection.clone() else {
            return Ok(false);
        };
        let mut publish_networking = false;
        match work {
            AccountWork::Stamped { .. } => return Err(super::stopped()),
            AccountWork::Fatal { generation, error } => {
                if generation == handle.generation() {
                    return Err(error);
                }
            }
            AccountWork::EnsureDm { generation, anchor, manifest, class, reply } => {
                if generation == handle.generation() && !reply.is_closed() {
                    let _ =
                        reply.send(Self::apply_mls_prepare(account, anchor, manifest, class).await);
                }
            }
            AccountWork::PrepareMlsReceive { generation, entry, reply } => {
                if generation == handle.generation() && !reply.is_closed() {
                    let _ = reply.send(Self::apply_mls_receive(account, &entry).await);
                }
            }
            AccountWork::Courier(work) => {
                if work.generation == handle.generation() {
                    work.apply(account);
                    if self.command_waiting.load(std::sync::atomic::Ordering::Acquire) == 0
                        && super::super::dispatch::notepad::has_deferred_notepad_media(account)
                    {
                        let _ =
                            super::super::dispatch::notepad::flush_deferred_notepad_media_bounded(
                                account, 1,
                            )
                            .await;
                    }
                }
            }
            AccountWork::Contacts(work) => {
                Self::apply_contact_drive(account, handle.generation(), *work).await;
            }
            AccountWork::OwnCopy(work) => {
                if work.generation() == handle.generation() {
                    super::super::own_device_copy::apply_background(account, *work);
                    if self.command_waiting.load(std::sync::atomic::Ordering::Acquire) == 0
                        && super::super::dispatch::notepad::has_deferred_notepad_media(account)
                    {
                        let _ =
                            super::super::dispatch::notepad::flush_deferred_notepad_media_bounded(
                                account, 1,
                            )
                            .await;
                    }
                }
            }
            AccountWork::Receipts(work) => {
                if work.generation() == handle.generation() {
                    super::super::delivery_receipts::apply_background(account, *work);
                }
            }
            AccountWork::Directory(_)
            | AccountWork::GroupPoll { .. }
            | AccountWork::RemoteDeleted => return Ok(false),
            AccountWork::PrepareReceiveEpoch { .. }
            | AccountWork::ResetReceiveEpoch { .. }
            | AccountWork::PrepareReceive { .. }
            | AccountWork::ApplyPage { .. }
            | AccountWork::SettleRetained { .. }
            | AccountWork::ReceiveObservation { .. }
            | AccountWork::StageIntake { .. } => {
                return self.apply_receive_turn(&handle, work).await;
            }
            AccountWork::AckPermit { .. }
            | AccountWork::AckResults { .. }
            | AccountWork::AckFlush { .. } => {
                return Ok(self.apply_ack_work(&handle, work));
            }
            AccountWork::Metadata { metadata } => apply_metadata(account, &handle, *metadata),
            AccountWork::Prepare { generation, deadline, reply } => {
                Self::apply_prepare_work(account, &handle, generation, deadline, reply).await;
            }
            AccountWork::Connected { metadata, reply } => {
                account.branch_lease.wake();
                if reply.is_closed() || metadata.generation != handle.generation() {
                    return Ok(false);
                }
                publish_networking = true;
                let result = self.install_connection(*metadata).await;
                let _ = reply.send(result);
            }
            AccountWork::Failed { generation, error } => {
                publish_networking =
                    self.apply_connection_failure(&handle, generation, &error).await?;
            }
        }
        Ok(publish_networking)
    }

    async fn apply_connection_failure(
        &mut self,
        handle: &crate::bus::connection_manager::ConnectionHandle,
        generation: u64,
        error: &SdkError,
    ) -> Result<bool, SdkError> {
        if error.custody_refusal()
            == Some(ramflux_protocol::custody::CustodyRefusal::AccountDeleted)
        {
            handle.signal_stop();
            return self.finish_remote_deleted().await;
        }
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return Ok(false);
        };
        if generation != handle.generation() || account.client.born_v3_account.is_none() {
            return Ok(false);
        }
        super::super::native_account::record_networking(account, Some(error))?;
        if super::super::host_branch::stop_if_revoked(account, error).await {
            handle.signal_stop();
        }
        Ok(true)
    }

    fn cooperative_yield_counters(
        &self,
    ) -> (
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        (
            std::sync::Arc::clone(&self.command_waiting),
            std::sync::Arc::clone(self.connection_sender.urgent_waiting()),
        )
    }

    async fn apply_group_poll(
        &mut self,
        generation: u64,
        notices: Vec<[u8; 32]>,
        foreground: bool,
        reply: tokio::sync::oneshot::Sender<()>,
    ) -> Result<bool, SdkError> {
        self.service_waiting_commands().await?;
        self.service_urgent_connection_work().await?;
        let current = self.groups.as_ref().is_some_and(|groups| groups.generation == generation)
            && !reply.is_closed();
        if current && !self.ready_commands.is_empty() {
            let _ = reply.send(());
            return Ok(true);
        }
        let (waiting, urgent) = self.cooperative_yield_counters();
        let yield_signal = CooperativeYield::new(&waiting, &urgent);
        if current
            && let Some(account) = self.state.accounts.get_mut(&self.id)
            && let Err(error) = Box::pin(crate::mls::group::poll_account(
                account,
                notices,
                foreground,
                Some(yield_signal),
            ))
            .await
        {
            tracing::debug!(%error, "group lifecycle deferred");
        }
        self.service_urgent_connection_work().await?;
        let _ = reply.send(());
        Ok(current)
    }

    async fn apply_prepare_work(
        account: &mut LocalBusAccountState,
        handle: &crate::bus::connection_manager::ConnectionHandle,
        generation: u64,
        deadline: Instant,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::gateway::protocol::GatewaySessionConfig, SdkError>,
        >,
    ) {
        if reply.is_closed() || generation != handle.generation() || Instant::now() >= deadline {
            return;
        }
        let result = prepare_account_connection(account, deadline).await;
        let _ = reply.send(result);
    }

    fn live_unlock_account(
        &mut self,
        generation: u64,
        closed: bool,
    ) -> Option<&mut LocalBusAccountState> {
        if closed {
            return None;
        }
        self.state.accounts.get_mut(&self.id).filter(|account| {
            account.connection.as_ref().is_some_and(|handle| handle.generation() == generation)
        })
    }

    fn live_unlock_session_account(&mut self, generation: u64, closed: bool) -> LiveUnlock<'_> {
        let Some(account) = self.live_unlock_account(generation, closed) else {
            return LiveUnlock::Gone;
        };
        if let Some(handle) = account.connection.as_ref()
            && handle.is_receive_or_call_active()
        {
            handle.note_deferred_mls_unlock();
            return LiveUnlock::Deferred;
        }
        LiveUnlock::Ready(account)
    }

    async fn yield_unlock_commands(&mut self) -> Result<(), SdkError> {
        tokio::task::yield_now().await;
        self.service_waiting_commands().await?;
        self.service_urgent_connection_work().await?;
        self.service_waiting_commands().await
    }

    pub(super) async fn service_urgent_connection_work(&mut self) -> Result<(), SdkError> {
        let Some(_guard) = UrgentServiceGuard::enter() else {
            return Ok(());
        };
        self.prefer_demanded_head().await?;
        let mut batch = take_urgent_connection_batch(&mut self.deferred, &mut self.connection_work);
        if batch.is_empty() && self.connection_sender.urgent_waiting_count() > 0 {
            // An urgent sender armed UrgentPermit in WorkSender::send while the 2-slot
            // channel held background items; give it one poll turn to push into the freed slot.
            tokio::task::yield_now().await;
            batch = take_urgent_connection_batch(&mut self.deferred, &mut self.connection_work);
        }
        while let Some(work) = batch.pop_front() {
            if let Err(error) = Box::pin(self.finish_connection_work(work)).await {
                while let Some(unrun) = batch.pop_back() {
                    self.deferred.push_front(unrun);
                }
                return Err(error);
            }
        }
        Ok(())
    }

    async fn apply_mls_unlock_pausing(
        &mut self,
        generation: u64,
        reply: tokio::sync::oneshot::Sender<Result<(), SdkError>>,
    ) -> Result<(), SdkError> {
        use crate::bus::dispatch::conversation_security::unlock;
        let Some(daily) = ({
            let account = match self.live_unlock_session_account(generation, reply.is_closed()) {
                LiveUnlock::Ready(account) => account,
                LiveUnlock::Deferred => {
                    let _ = reply.send(Ok(()));
                    return Ok(());
                }
                LiveUnlock::Gone => return Ok(()),
            };
            match unlock::prepare_step(account) {
                Ok(true) => Some(unlock::is_daily_due(account)),
                Ok(false) => {
                    let _ = reply.send(Ok(()));
                    return Ok(());
                }
                Err(error) => {
                    let _ = reply.send(Err(error));
                    return Ok(());
                }
            }
        }) else {
            return Ok(());
        };
        self.yield_unlock_commands().await?;
        let outcome = self.run_mls_unlock_steps(generation, daily, &reply).await?;
        if let Some(result) = outcome {
            let _ = reply.send(result);
        }
        Ok(())
    }

    async fn run_mls_unlock_steps(
        &mut self,
        generation: u64,
        daily: bool,
        reply: &tokio::sync::oneshot::Sender<Result<(), SdkError>>,
    ) -> Result<Option<Result<(), SdkError>>, SdkError> {
        use crate::bus::dispatch::conversation_security::unlock;
        let plan_step = match self.live_unlock_session_account(generation, reply.is_closed()) {
            LiveUnlock::Ready(account) => unlock::plan_top_up_step(account).await,
            LiveUnlock::Deferred => return Ok(Some(Ok(()))),
            LiveUnlock::Gone => return Ok(None),
        };
        let mut plan = match plan_step {
            Ok(Some(plan)) => plan,
            Ok(None) => return Ok(Some(Ok(()))),
            Err(error) => return Ok(Some(Err(error))),
        };
        self.yield_unlock_commands().await?;
        for _ in 0..=crate::mls::key_packages::TOP_UP_MAX_FRAMES {
            if plan.is_empty() {
                break;
            }
            let step = match self.live_unlock_session_account(generation, reply.is_closed()) {
                LiveUnlock::Ready(account) => {
                    unlock::publish_top_up_chunk_step(account, &mut plan).await
                }
                LiveUnlock::Deferred => return Ok(Some(Ok(()))),
                LiveUnlock::Gone => return Ok(None),
            };
            let more = match step {
                Ok(Some(more)) => more,
                Ok(None) => return Ok(Some(Ok(()))),
                Err(error) => return Ok(Some(Err(error))),
            };
            self.yield_unlock_commands().await?;
            if !more {
                break;
            }
        }
        let (waiting, urgent) = self.cooperative_yield_counters();
        let yield_signal = CooperativeYield::new(&waiting, &urgent);
        for stage in 0..4_u8 {
            let step = match self.live_unlock_session_account(generation, reply.is_closed()) {
                LiveUnlock::Ready(account) => match stage {
                    0 => unlock::recover_marked_step(account, Some(yield_signal)).await,
                    1 => unlock::self_group_step(account, Some(yield_signal)).await,
                    2 => unlock::resume_and_drain_welcomes_step(account, Some(yield_signal)).await,
                    _ => unlock::tick_scopes_step(account, daily, Some(yield_signal)).await,
                },
                LiveUnlock::Deferred => return Ok(Some(Ok(()))),
                LiveUnlock::Gone => return Ok(None),
            };
            match step {
                Ok(true) => {}
                Ok(false) => break,
                Err(error) => return Ok(Some(Err(error))),
            }
            self.yield_unlock_commands().await?;
        }
        let drained = match self.live_unlock_session_account(generation, reply.is_closed()) {
            LiveUnlock::Ready(account) => {
                unlock::drain_pending_step(account, Some(yield_signal)).await
            }
            LiveUnlock::Deferred => return Ok(Some(Ok(()))),
            LiveUnlock::Gone => return Ok(None),
        };
        self.yield_unlock_commands().await?;
        Ok(Some(drained))
    }

    async fn apply_mls_prepare(
        account: &mut LocalBusAccountState,
        anchor: Option<(String, String)>,
        manifest: Option<Box<crate::prekey::SdkDeviceManifestResponse>>,
        class: crate::bus::connection_manager::CallClass,
    ) -> Result<(), SdkError> {
        let Some((anchor, operation)) = anchor else {
            return crate::bus::dispatch::conversation_security::on_unlock(account).await;
        };
        if let Some(manifest) = manifest {
            account.client.accept_fetched_device_manifest(*manifest, &anchor, "mls-prepare")?;
        }
        let mut engine = account.session_client().await?.with_class(class);
        let result = crate::bus::dispatch::conversation_security::ensure_dm(
            &account.client,
            &mut engine,
            &anchor,
            &operation,
        )
        .await;
        account.apply_session_metadata(engine);
        result
    }

    async fn apply_mls_receive(
        account: &mut LocalBusAccountState,
        entry: &crate::GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        let mut engine = account.session_client().await?;
        let result = account.client.prepare_routed_mls_epoch(&mut engine, entry).await;
        account.apply_session_metadata(engine);
        result
    }

    /// The contact courier's production pass. Durable queue updates and the submit
    /// stay on this writer; `flush` is the same function the inline test callers use.
    async fn apply_contact_drive(
        account: &mut LocalBusAccountState,
        generation: u64,
        work: crate::client::contact_requests::ContactWork,
    ) {
        match work {
            crate::client::contact_requests::ContactWork::Drive { generation: stamped, reply } => {
                if reply.is_closed() {
                    return;
                }
                let active = if stamped == generation {
                    crate::client::contact_requests::flush(account).await.map(|count| count > 0)
                } else {
                    Ok(false)
                };
                let _ = reply.send(active);
            }
            other => {
                if other.generation() == generation {
                    crate::client::contact_requests::apply_background(account, other);
                }
            }
        }
    }

    fn apply_ack_work(
        &mut self,
        handle: &crate::bus::connection_manager::ConnectionHandle,
        work: AccountWork,
    ) -> bool {
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return false;
        };
        match work {
            AccountWork::AckPermit { generation, turn, sequence, reply } => {
                if generation != handle.generation() || reply.is_closed() {
                    return false;
                }
                let _ = reply.send(apply_ack_permit(account, handle.generation(), &turn, sequence));
            }
            AccountWork::AckResults {
                generation,
                turn,
                state,
                cursor,
                mut backpressure,
                reply,
            } => {
                if generation != handle.generation() || reply.is_closed() {
                    return false;
                }
                let result = apply_ack_results(
                    account,
                    handle.generation(),
                    turn.as_deref(),
                    &state,
                    *cursor,
                    &mut backpressure,
                );
                let _ = reply.send(result.map(|accepted| (accepted, backpressure)));
            }
            AccountWork::AckFlush { generation, force, now, results, lookups, reply } => {
                if generation != handle.generation() || reply.is_closed() {
                    return false;
                }
                let _ = reply.send(apply_ack_flush(
                    account,
                    handle.generation(),
                    force,
                    now,
                    results,
                    lookups,
                ));
            }
            _ => {}
        }
        false
    }

    async fn apply_receive_turn(
        &mut self,
        handle: &crate::bus::connection_manager::ConnectionHandle,
        work: AccountWork,
    ) -> Result<bool, SdkError> {
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return Ok(false);
        };
        match work {
            AccountWork::PrepareReceiveEpoch { generation, incarnation, reply } => {
                if generation != handle.generation() || reply.is_closed() {
                    return Ok(false);
                }
                let _ = reply.send(account.client.prepare_receive_epoch(
                    &account.target_delivery_id,
                    &incarnation,
                    generation,
                ));
            }
            AccountWork::ResetReceiveEpoch { generation, turn, incarnation, page, reply } => {
                if generation != handle.generation() || reply.is_closed() {
                    return Ok(false);
                }
                let _ = reply.send(account.client.reset_receive_epoch(
                    &turn,
                    &incarnation,
                    &page,
                    handle.generation(),
                ));
            }
            AccountWork::PrepareReceive { generation, trigger, reply } => {
                if generation != handle.generation() || reply.is_closed() {
                    return Ok(false);
                }
                tracing::trace!(?trigger, generation, "preparing stored receive cursor");
                let result = super::super::sync_driver::source::w0::prepare_receive_turn(
                    account,
                    generation,
                    handle.generation(),
                    trigger,
                );
                let _ = reply.send(result);
            }
            AccountWork::ApplyPage { generation, turn, entry, source, backpressure, reply } => {
                return self
                    .drive_apply_page(handle, generation, turn, *entry, source, backpressure, reply)
                    .await;
            }
            AccountWork::SettleRetained { generation, turn, sequence, reply } => {
                if generation != handle.generation() || reply.is_closed() {
                    return Ok(false);
                }
                let result = settle_retained(account, handle.generation(), &turn, sequence);
                let _ = reply.send(result);
            }
            AccountWork::ReceiveObservation { generation, event } => {
                // Every event updates the networking status from the CURRENT snapshot, whatever
                // generation it carries: the worker bumps the snapshot generation right after it
                // emits Disconnected/AttemptFailed, so a late event must still publish. Only disk
                // recovery is generation-gated (PrepareReceive drops a stale generation).
                tracing::trace!(generation, current = handle.generation(), "receive observation");
                return Ok(record_observation(
                    account,
                    handle,
                    event,
                    &mut self.networking_observation_warned,
                ));
            }
            work @ AccountWork::StageIntake { .. } => {
                reply_stage_intake(account, handle, work);
            }
            _ => return Ok(false),
        }
        Ok(false)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors AccountWork::ApplyPage fields onto the activated W1 driver"
    )]
    async fn drive_apply_page(
        &mut self,
        handle: &crate::bus::connection_manager::ConnectionHandle,
        generation: u64,
        turn: Option<Box<super::super::connection_manager::ReceiveTurn>>,
        entry: super::super::connection_manager::ReceiveEntry,
        source: super::super::sync_driver::source::PreparedSource,
        backpressure: Box<super::super::contact_backpressure::Backpressure>,
        reply: tokio::sync::oneshot::Sender<
            Result<super::super::connection_manager::ReceiveApplied, SdkError>,
        >,
    ) -> Result<bool, SdkError> {
        if generation != handle.generation() || reply.is_closed() {
            return Ok(false);
        }
        let target = entry.entry.target_delivery_id.clone();
        let turn = {
            let Some(account) = self.state.accounts.get_mut(&self.id) else {
                return Ok(false);
            };
            let active = match ledger_is_active(account, handle.generation(), &target) {
                Ok(active) => active,
                Err(error) => {
                    let _ = reply.send(Err(error));
                    return Ok(false);
                }
            };
            if active {
                match page_turn(account, generation, &target, turn) {
                    Ok(turn) => Some(turn),
                    Err(error) => {
                        let _ = reply.send(Err(error));
                        return Ok(false);
                    }
                }
            } else {
                None
            }
        };
        let Some(turn) = turn else {
            self.apply_receive_entry(generation, entry, source, backpressure, reply).await?;
            return Ok(false);
        };
        let current = handle.clone();
        #[cfg(test)]
        if let Some(connection) =
            self.state.accounts.get(&self.id).and_then(|account| account.connection.as_ref())
        {
            connection.test_record_receive("apply-start", std::time::Duration::ZERO);
        }
        let started = std::time::Instant::now();
        let Some((result, reply)) =
            self.apply_page_pausing(&turn, &current, (entry, source, backpressure), reply).await?
        else {
            return Ok(false);
        };
        self.publish_applied_page(handle, &turn, result, reply, started).await
    }

    async fn publish_applied_page(
        &mut self,
        handle: &crate::bus::connection_manager::ConnectionHandle,
        turn: &super::super::connection_manager::ReceiveTurn,
        result: Result<super::super::connection_manager::ReceiveApplied, SdkError>,
        reply: tokio::sync::oneshot::Sender<
            Result<super::super::connection_manager::ReceiveApplied, SdkError>,
        >,
        started: std::time::Instant,
    ) -> Result<bool, SdkError> {
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            let _ = reply.send(result);
            return Ok(false);
        };
        if result.is_ok() {
            note_committed_cursor(account, handle, turn.cursor, &turn.target);
        }
        let result = match result {
            Ok(applied) => {
                super::super::push_receiver::apply_w1::replay_projected(account).map(|()| applied)
            }
            Err(error) => Err(error),
        };
        #[cfg(test)]
        if result.is_ok()
            && let Some(connection) = &account.connection
        {
            connection.test_record_receive("apply", started.elapsed());
            connection.test_record_receive("projection", started.elapsed());
        }
        #[cfg(not(test))]
        let _ = started;
        if let Some(connection) = &account.connection {
            connection.wake_couriers();
        }
        self.send_flights.wake_retries();
        self.start_courier();
        let request = crate::LocalBusFrame::request(
            "receive",
            Some(self.id.clone()),
            "sync",
            "sync.run",
            serde_json::json!({}),
        );
        #[cfg(test)]
        let published = std::time::Instant::now();
        self.publish_yielding(&request).await?;
        #[cfg(test)]
        if let Some(connection) =
            self.state.accounts.get(&self.id).and_then(|account| account.connection.as_ref())
        {
            connection.test_record_receive("publish", published.elapsed());
        }
        let _ = reply.send(result);
        Ok(false)
    }

    async fn apply_page_pausing(
        &mut self,
        turn: &super::super::connection_manager::ReceiveTurn,
        current: &crate::bus::connection_manager::ConnectionHandle,
        first: (
            super::super::connection_manager::ReceiveEntry,
            super::super::sync_driver::source::PreparedSource,
            Box<super::super::contact_backpressure::Backpressure>,
        ),
        reply: tokio::sync::oneshot::Sender<
            Result<super::super::connection_manager::ReceiveApplied, SdkError>,
        >,
    ) -> Result<
        Option<(
            Result<super::super::connection_manager::ReceiveApplied, SdkError>,
            tokio::sync::oneshot::Sender<
                Result<super::super::connection_manager::ReceiveApplied, SdkError>,
            >,
        )>,
        SdkError,
    > {
        let mut resume = None;
        let mut first = Some(first);
        loop {
            ramflux_storage::writer_budget::begin_attempt();
            let yielded = {
                let _scope = ramflux_storage::writer_budget::PauseScope::enter();
                let Some(account) = self.state.accounts.get_mut(&self.id) else {
                    let _ = reply.send(Err(SdkError::AccountDbNotUnlocked));
                    return Ok(None);
                };
                let applied = if let Some(saved) = resume.take() {
                    Box::pin(super::super::push_receiver::apply_w1::resume_apply_page(
                        account,
                        saved,
                        &|| current.generation(),
                    ))
                    .await
                } else if let Some((entry, source, backpressure)) = first.take() {
                    Box::pin(super::super::push_receiver::apply_w1::apply_page(
                        account,
                        turn,
                        &|| current.generation(),
                        entry,
                        source,
                        backpressure,
                    ))
                    .await
                } else {
                    let _ = reply.send(Err(SdkError::WriterPause));
                    return Ok(None);
                };
                if let Err(SdkError::WriterPause) = &applied {
                    if let Some(saved) = super::writer_slice::take_apply() {
                        resume = Some(saved);
                        None
                    } else {
                        let _ = reply.send(Err(SdkError::WriterPause));
                        return Ok(None);
                    }
                } else {
                    Some(applied)
                }
            };
            match yielded {
                None => {
                    // The page stays on this attempt. A demanded head already
                    // queued is applied before the page continues.
                    self.prefer_demanded_head().await?;
                    self.service_waiting_commands().await?;
                }
                Some(finished) => return Ok(Some((finished, reply))),
            }
        }
    }

    async fn apply_receive_entry(
        &mut self,
        generation: u64,
        entry: super::super::connection_manager::ReceiveEntry,
        source: super::super::sync_driver::source::PreparedSource,
        backpressure: Box<super::super::contact_backpressure::Backpressure>,
        reply: tokio::sync::oneshot::Sender<
            Result<super::super::connection_manager::ReceiveApplied, SdkError>,
        >,
    ) -> Result<(), SdkError> {
        let account =
            self.state.accounts.get_mut(&self.id).ok_or(SdkError::AccountDbNotUnlocked)?;
        let turn = match super::super::sync_driver::source::w0::actor_turn(account, generation) {
            Ok(turn) => turn,
            Err(error) => {
                let _ = reply.send(Err(error));
                return Ok(());
            }
        };
        if let Err(error) =
            super::super::sync_driver::source::w0::refuse_legacy_receive_unless_ledger_turn(
                account,
                turn.as_ref(),
            )
        {
            let _ = reply.send(Err(error));
            return Ok(());
        }
        #[cfg(test)]
        let started = {
            if let Some(handle) = &account.connection {
                handle.test_record_receive("apply-start", std::time::Duration::ZERO);
            }
            std::time::Instant::now()
        };
        let result =
            super::super::sync_driver::apply_prepared_receive(account, entry, source, backpressure)
                .await;
        #[cfg(test)]
        if let Some(handle) = &account.connection {
            handle.test_record_receive("apply", started.elapsed());
        }
        if let Some(handle) = &account.connection {
            handle.wake_couriers();
        }
        let request = crate::LocalBusFrame::request(
            "receive",
            Some(self.id.clone()),
            "sync",
            "sync.run",
            serde_json::json!({}),
        );
        #[cfg(test)]
        let started = std::time::Instant::now();
        self.publish_yielding(&request).await?;
        #[cfg(test)]
        if let Some(handle) =
            self.state.accounts.get(&self.id).and_then(|account| account.connection.as_ref())
        {
            handle.test_record_receive("publish", started.elapsed());
        }
        let _ = reply.send(result);
        Ok(())
    }

    async fn install_connection(&mut self, metadata: SessionMetadata) -> Result<(), SdkError> {
        let result = self.install_connection_inner(metadata).await;
        if let Err(error) = &result
            && let Some(account) = self.state.accounts.get_mut(&self.id)
            && account.client.born_v3_account.is_some()
        {
            super::super::native_account::record_networking(account, Some(error))?;
        }
        result
    }

    async fn install_connection_inner(
        &mut self,
        metadata: SessionMetadata,
    ) -> Result<(), SdkError> {
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return Err(SdkError::NetworkingPending);
        };
        for call in account.client.voice_calls.values_mut() {
            call.bind_gateway_generation(metadata.session.call_session_generation.as_deref())?;
        }
        super::super::media::reconcile(account);
        let established_manifest = metadata.established_manifest;
        let verified = metadata.mode.push_incarnation().map(str::to_owned);
        account.gateway_config = metadata.config;
        account.target_delivery_id.clone_from(&account.gateway_config.target_delivery_id);
        account
            .client
            .first_activate_receive_ledger(&account.target_delivery_id, verified.as_deref())?;
        if account.client.born_v3_account.is_some() {
            short_step(
                account.timeouts.network_wait,
                Box::pin(super::super::native_account::finish_connection(
                    account,
                    established_manifest,
                )),
            )
            .await?;
            super::super::native_account::record_networking(account, None)?;
        }
        account.finish_restored_resume_checkpoint(true)?;
        account.client.complete_backup_activation()?;
        account.persist_push_route_seq();
        if let Err(error) =
            super::super::dispatch::notepad::flush_deferred_notepad_media(account).await
        {
            tracing::debug!(%error, "deferred notepad attachment upload will retry on next live pass");
        }
        self.start_courier();
        self.send_flights.wake_retries();
        self.start_send_flight();
        Ok(())
    }
}

/// Drains urgent connection items in strict FIFO order (`deferred` before `incoming`) while
/// keeping non-urgent background items parked in `deferred` up to `URGENT_DEFERRED_CAP`.
fn take_urgent_connection_batch(
    deferred: &mut std::collections::VecDeque<AccountWork>,
    incoming: &mut tokio::sync::mpsc::Receiver<AccountWork>,
) -> std::collections::VecDeque<AccountWork> {
    const MAX_URGENT_BATCH: usize = 8;
    let deferred_cap = super::head_demand::URGENT_DEFERRED_CAP;
    let mut urgent = std::collections::VecDeque::new();
    let mut kept = std::collections::VecDeque::with_capacity(deferred.len());
    while let Some(work) = deferred.pop_front() {
        if urgent.len() < MAX_URGENT_BATCH && work.is_urgent() {
            urgent.push_back(work);
        } else {
            kept.push_back(work);
        }
    }
    *deferred = kept;
    while urgent.len() < MAX_URGENT_BATCH && deferred.len() < deferred_cap {
        let Ok(work) = incoming.try_recv() else {
            break;
        };
        if work.is_urgent() {
            urgent.push_back(work);
        } else {
            deferred.push_back(work);
        }
    }
    urgent
}

/// Waits until `session` has no exchange in flight or is no longer live, at most
/// [`STOP_EXCHANGE_WAIT`]. Returns the time spent.
async fn wait_exchange_end(session: &crate::bus::connection_manager::ConnectionHandle) -> Duration {
    let started = Instant::now();
    while session.in_flight_calls() > 0
        && session.snapshot().state == crate::bus::connection_manager::NetworkingState::Live
        && started.elapsed() < STOP_EXCHANGE_WAIT
    {
        tokio::time::sleep(STOP_EXCHANGE_POLL).await;
    }
    started.elapsed()
}

fn ledger_is_active(
    account: &mut LocalBusAccountState,
    generation: u64,
    target: &str,
) -> Result<bool, SdkError> {
    match &account.receive_active_cache {
        Some((cached_gen, cached_target, active))
            if *cached_gen == generation && cached_target == target =>
        {
            return Ok(*active);
        }
        _ => {}
    }
    let active =
        super::super::push_receiver::apply_w1::is_active(account.client.account_db()?, target)?;
    account.receive_active_cache = Some((generation, target.to_owned(), active));
    Ok(active)
}

fn page_turn(
    account: &LocalBusAccountState,
    generation: u64,
    target: &str,
    turn: Option<Box<ReceiveTurn>>,
) -> Result<ReceiveTurn, SdkError> {
    let db = account.client.account_db()?;
    let mut turn = match turn {
        Some(turn) => *turn,
        None => super::super::push_receiver::apply_w1::capture_turn(db, generation, target)?,
    };
    super::super::push_receiver::apply_w1::refresh_cursor(db, &mut turn)?;
    Ok(turn)
}

/// Records the committed durable receive cursor on `handle` immediately after W1/W2 apply so
/// the stalled-pass watchdog renews before outbox publication and `stage_page_entry` avoids an
/// extra writer round-trip just to read the cursor back.
fn note_committed_cursor(
    account: &LocalBusAccountState,
    handle: &crate::bus::connection_manager::ConnectionHandle,
    before: u64,
    target: &str,
) {
    match account
        .client
        .account_db()
        .and_then(|db| super::super::push_receiver::apply_w1::read_cursor(db, target))
    {
        Ok(cursor) => {
            handle.note_committed_receive_cursor(handle.generation(), target, before, cursor);
            #[cfg(any(test, feature = "itest-memory-vault"))]
            handle.receive_observations().committed(before, cursor);
        }
        Err(error) => {
            handle.clear_committed_receive_cursor();
            tracing::warn!(%error, "receive cursor observation deferred");
        }
    }
}

async fn short_step<T>(
    limit: std::time::Duration,
    future: impl std::future::Future<Output = Result<T, SdkError>>,
) -> Result<T, SdkError> {
    tokio::time::timeout(limit, future).await.map_err(|_| attempt_timeout())?
}

pub(crate) fn apply_ack_flush(
    account: &LocalBusAccountState,
    generation: u64,
    force: bool,
    now: i64,
    results: Option<crate::bus::connection_manager::AckFlushResults>,
    lookups: Option<Vec<(u64, crate::bus::push_receiver::compat::OwnedLookup)>>,
) -> Result<crate::bus::connection_manager::AckFlushReply, SdkError> {
    use crate::bus::connection_manager::{AckFlushReply, CompatAckPlan};
    use crate::bus::push_receiver::ack_batch::SourceWa;
    use crate::bus::push_receiver::compat::{AckDecision, authorize_legacy_ack};
    use ramflux_storage::{ReceiveAckApply, ReceiveAckOutcome};
    let db = account.client.account_db()?;
    let target = account.target_delivery_id.as_str();
    if !super::super::push_receiver::apply_w1::is_active(db, target)? {
        return Ok(AckFlushReply::Inactive);
    }
    let turn = super::super::push_receiver::apply_w1::capture_turn(db, generation, target)?;
    if let Some(lookups) = lookups {
        let capable_e = match account.bound_session_mode() {
            Some(crate::gateway::session_push::SessionMode::Push { incarnation }) => {
                Some(incarnation.as_str().to_owned())
            }
            _ => None,
        };
        let mut plans = Vec::with_capacity(lookups.len());
        for (sequence, lookup) in lookups {
            let decision = authorize_legacy_ack(
                db,
                target,
                &turn.incarnation,
                sequence,
                capable_e.as_deref(),
                &lookup.as_reply(),
            )?;
            let plan = match decision {
                AckDecision::Authorize => CompatAckPlan {
                    sequence,
                    envelope_id: match lookup {
                        crate::bus::push_receiver::compat::OwnedLookup::Entry {
                            envelope_id,
                            ..
                        } => Some(envelope_id),
                        _ => None,
                    },
                    outcome: ReceiveAckOutcome::Acked,
                },
                AckDecision::SettleAbsent => CompatAckPlan {
                    sequence,
                    envelope_id: None,
                    outcome: ReceiveAckOutcome::AlreadySettled,
                },
                AckDecision::RetainBackoff => CompatAckPlan {
                    sequence,
                    envelope_id: None,
                    outcome: ReceiveAckOutcome::Transient,
                },
                AckDecision::Suspend | AckDecision::RefuseSequenceAlone => CompatAckPlan {
                    sequence,
                    envelope_id: None,
                    outcome: ReceiveAckOutcome::Uncertain,
                },
            };
            plans.push(plan);
        }
        return Ok(AckFlushReply::Authorized { plans });
    }
    match results {
        None => {
            let sequences =
                SourceWa { expected: turn.expected(), generation }.select(db, now, force)?;
            Ok(AckFlushReply::Selected { incarnation: turn.incarnation, sequences })
        }
        Some(rows) => {
            let applied = SourceWa { expected: turn.expected(), generation }.apply(
                db,
                ReceiveAckApply {
                    incarnation: &rows.incarnation,
                    sequences: &rows.sequences,
                    results: &rows.results,
                    now,
                },
            )?;
            Ok(AckFlushReply::Applied(applied))
        }
    }
}

fn apply_ack_permit(
    account: &crate::bus::state::LocalBusAccountState,
    generation: u64,
    turn: &crate::bus::connection_manager::ReceiveTurn,
    sequence: u64,
) -> Result<super::lifecycle_fence::AckRecord, SdkError> {
    account
        .client
        .account_db()
        .and_then(|db| super::lifecycle_fence::ack_permit(db, generation, turn, sequence))
}

fn apply_ack_results(
    account: &crate::bus::state::LocalBusAccountState,
    handle_generation: u64,
    turn: Option<&crate::bus::connection_manager::ReceiveTurn>,
    state: &crate::bus::sync_driver::AckState,
    cursor: Result<crate::GatewayCursor, SdkError>,
    backpressure: &mut crate::bus::contact_backpressure::Backpressure,
) -> Result<bool, SdkError> {
    #[cfg(test)]
    let _ack_work = account.client.account_db()?.observe_ack_work();
    let Some(turn) = turn else {
        return super::super::sync_driver::finish_prepared_ack(
            account,
            state,
            cursor,
            backpressure,
        );
    };
    let cursor_ok = cursor.is_ok();
    let record = super::lifecycle_fence::ack_results(
        account.client.account_db()?,
        handle_generation,
        turn,
        state.entry.inbox_seq,
        cursor_ok,
    )?;
    cursor?;
    Ok(matches!(record, super::lifecycle_fence::AckRecord::Recorded) && state.accepted)
}

fn attempt_timeout() -> SdkError {
    SdkError::NodeTimeout { retry_after_ms: crate::node::NODE_RETRY_AFTER_MS }
}

async fn prepare_account_connection(
    account: &mut crate::bus::state::LocalBusAccountState,
    deadline: Instant,
) -> Result<crate::GatewaySessionConfig, SdkError> {
    if account.client.born_v3_account.is_none() {
        return Err(SdkError::IdentityRootMissing);
    }
    timeout_at(deadline, async {
        account.prepare_native_branch().await?;
        account.connection_config()
    })
    .await
    .map_err(|_| attempt_timeout())
    .and_then(std::convert::identity)
}

fn observe_connection(event: crate::bus::connection_manager::ConnectionEvent) {
    use super::super::connection_manager::ConnectionEvent;
    match event {
        ConnectionEvent::Connected { session_id, resumed, generation } => {
            tracing::debug!(session_id, resumed, generation, "account session connected");
        }
        ConnectionEvent::Disconnected { reason, generation } => {
            tracing::debug!(?reason, generation, "account session disconnected");
        }
        ConnectionEvent::AttemptFailed { reason, retry_after_ms, generation } => {
            tracing::debug!(
                reason,
                retry_after_ms,
                generation,
                "account connection attempt deferred"
            );
        }
    }
}

fn record_observation(
    account: &crate::bus::state::LocalBusAccountState,
    handle: &crate::bus::connection_manager::ConnectionHandle,
    event: crate::bus::connection_manager::ConnectionEvent,
    warned: &mut bool,
) -> bool {
    observe_connection(event);
    if account.client.born_v3_account.is_none() {
        return false;
    }
    if let Err(error) = refresh_receive_status(account, handle)
        && !*warned
    {
        tracing::warn!(%error, "receive snapshot counters deferred; account remains open");
        *warned = true;
    }
    match super::super::networking_events::record_session(account, &handle.snapshot()) {
        Ok(changed) => {
            *warned = false;
            changed
        }
        Err(error) => {
            if !*warned {
                tracing::warn!(%error,
                    "networking observation persistence deferred; account remains open");
                *warned = true;
            }
            false
        }
    }
}

fn refresh_receive_status(
    account: &crate::bus::state::LocalBusAccountState,
    handle: &crate::bus::connection_manager::ConnectionHandle,
) -> Result<(), SdkError> {
    use crate::bus::connection_manager::ReceiveStatus;
    // A missing account DB is the observation-persist outage; skip counters so
    // `record_session` still reports "networking observation persistence deferred".
    let db = match account.client.account_db() {
        Err(SdkError::AccountDbNotUnlocked) => return Ok(()),
        other => other?,
    };
    let receive = match db.receive_activation()? {
        ramflux_storage::ReceiveActivation::Inactive => None,
        ramflux_storage::ReceiveActivation::Activated => {
            let counters = db.receive_status_counters(&account.target_delivery_id)?;
            let mode = handle.session_mode();
            Some(ReceiveStatus {
                observations: handle.receive_observations().snapshot(),
                mode: mode.receive_label().to_owned(),
                committed_cursor: super::super::push_receiver::apply_w1::read_cursor(
                    db,
                    &account.target_delivery_id,
                )?,
                last_catch_up_at: handle.last_catch_up_at_ms(),
                catch_ups_total: handle.catch_ups_total(),
                inbox_gaps_total: counters.inbox_gaps_total,
                legacy_unverified_total: counters.legacy_unverified_total,
                ack_intents_pending: counters.ack_intents_pending,
                held_entries: counters.held_entries,
                paused_reason: handle.compat_session().paused_reason.map(str::to_owned),
                incarnation: counters.incarnation,
                inbox_resets_total: counters.inbox_resets_total,
                held_evicted_total: counters.held_evicted_total,
                incarnation_unverified: counters.incarnation_unverified,
                fallback_clock_unverified: handle.fallback_clock_unverified()
                    || counters.incarnation_unverified_flag,
            })
        }
    };
    handle.set_receive_status(receive);
    Ok(())
}

fn apply_metadata(
    account: &mut crate::bus::state::LocalBusAccountState,
    handle: &crate::bus::connection_manager::ConnectionHandle,
    metadata: SessionMetadata,
) {
    if metadata.generation == handle.generation() && account.session_route_matches(&metadata.config)
    {
        account.apply_resume_metadata(metadata.config);
        account.persist_push_route_seq();
        account.forget_confirmed_push_clear();
    }
}

fn reply_stage_intake(
    account: &LocalBusAccountState,
    handle: &crate::bus::connection_manager::ConnectionHandle,
    work: AccountWork,
) {
    let AccountWork::StageIntake { generation, entry, incarnation, retain_until, reply } = work
    else {
        return;
    };
    if generation != handle.generation() || reply.is_closed() {
        return;
    }
    let _ = reply.send(crate::bus::push_receiver::intake::stage_on_actor(
        account,
        generation,
        &entry,
        &incarnation,
        retain_until,
    ));
}

/// WS settlement of a retained terminal entry inside the lifecycle fence (moved out of
/// `apply_receive_turn` unchanged to keep it under the line limit).
pub(crate) fn settle_retained(
    account: &mut LocalBusAccountState,
    generation: u64,
    turn: &super::super::connection_manager::ReceiveTurn,
    sequence: u64,
) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    let expected = turn.expected();
    super::lifecycle_fence::commit(db, generation, expected, |tx| {
        let key = tx.work_admission_key(sequence)?;
        match crate::bus::sync_driver::source::ws::SourceWs::settle_in(
            tx,
            ramflux_storage::ReceiveSettle {
                sequence,
                kind: ramflux_storage::ReceiveSettleKind::Terminal,
            },
        )? {
            ramflux_storage::ReceiveSettleResult::Settled => {
                if let Some(key) = key {
                    crate::client::reply_outbox::ReplyOutbox::prune_marker_in(tx, &key)?;
                }
                Ok(())
            }
            ramflux_storage::ReceiveSettleResult::Held => Ok(()),
            ramflux_storage::ReceiveSettleResult::Paused => {
                Err(ramflux_storage::StorageError::Integrity("settle retained paused"))
            }
        }
    })
    .map_err(SdkError::from)
}

#[cfg(test)]
#[path = "urgent_work_tests.rs"]
mod urgent_batch_tests;
