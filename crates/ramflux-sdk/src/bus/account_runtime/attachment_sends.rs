// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Attachment sends parked off the account actor.
//!
//! A `conversation.send` with prepares reaches its upload stage. The upload worker takes an
//! owned copy of what it needs, and the actor records the command here and returns to its
//! loop. The loop serves the worker's journal calls and every other command meanwhile. When
//! the worker finishes, the same command is applied again under the same operation: the
//! slices are already acknowledged, so the resume continues with wrap and delivery and
//! resolves the original waiter. A live twin of a parked operation is refused.

use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant};

use super::super::actor::{AccountCommand, ActorResponse};
use crate::SdkError;
use crate::attachment_send::transfer;
use crate::attachment_send::upload::JournalCall;
use crate::bus::dispatch::attachment_prepare::answer;
use crate::prelude::LocalBusAccountState;

/// Stop error for a drained send: the operation stays Pending and resumes on a same-operation send.
pub(crate) fn shutdown_draining() -> SdkError {
    ramflux_transport::TransportError::ShutdownDraining.into()
}

/// Refusal used only inside the admission path; it never reaches a client because the actor
/// intercepts the parked upload before it replies.
pub(crate) const PARKED: &str = "upload_parked";
/// Parked sends one account may hold. Each holds a worker thread and a journal queue.
pub(crate) const MAX_PARKED: usize = 64;
/// How long a drain waits for parked workers to stop after their uploads are paused.
const DRAIN_DEADLINE: Duration = Duration::from_secs(30);

type Reply = oneshot::Sender<Result<ActorResponse, SdkError>>;

/// Restarts one stopped import. `None` releases its handle without starting I/O.
#[cfg(feature = "c-abi")]
pub(crate) type ImportRestart =
    Box<dyn FnOnce(Option<&mut LocalBusAccountState>) -> Result<(), SdkError> + Send + Sync>;

/// Reopens an import through its original admission after its worker stopped.
#[cfg(feature = "c-abi")]
pub(crate) struct ImportResume {
    pub(crate) ready: Box<dyn Fn(&LocalBusAccountState) -> bool + Send + Sync>,
    /// None releases a stopped handle during lock or shutdown, without starting I/O.
    pub(crate) run: ImportRestart,
}

#[cfg(feature = "c-abi")]
struct ResumedSend {
    command: AccountCommand,
    reply: oneshot::Receiver<Result<ActorResponse, SdkError>>,
}

/// The upload worker of the send being admitted, handed from the send path to the actor.
pub(crate) struct ParkedUpload {
    pub(crate) calls: tokio::sync::mpsc::Receiver<JournalCall>,
    pub(crate) worker: JoinHandle<()>,
}

/// Per-account slot the send path writes through `LocalBusAccountState`.
#[derive(Default)]
pub(crate) struct Slot {
    /// True while the first admission of a prepared send may park its upload.
    pub(crate) parking: bool,
    /// Set by the send path when it parks; the actor takes it right after dispatch returns.
    pub(crate) upload: Option<ParkedUpload>,
    /// Operations whose upload worker is running. The actor refreshes this before each command.
    pub(crate) live: BTreeSet<String>,
    /// Set by a download admission; the actor parks it right after dispatch returns.
    pub(crate) import: Option<ParkedImport>,
}

/// A download worker running off the actor. It writes its journal through `calls`; `done`
/// closes when it stops. `stop` is set at shutdown: the journal stays Pending and a same-operation
/// begin resumes from the verified segments.
pub(crate) struct ParkedImport {
    pub(crate) import_id: String,
    pub(crate) calls: tokio::sync::mpsc::Receiver<JournalCall>,
    pub(crate) done: oneshot::Receiver<()>,
    pub(crate) stop: Arc<AtomicBool>,
    #[cfg(feature = "c-abi")]
    pub(crate) resume: ImportResume,
}

/// Drive the real account journal for component fixtures that call import handles directly.
#[cfg(test)]
pub(crate) async fn complete_fixture_import(account: &mut LocalBusAccountState) {
    let Some(mut import) = account.attachment_send.import.take() else {
        return;
    };
    loop {
        tokio::select! {
            biased;
            Some(call) = import.calls.recv() => answer(account, call),
            _ = &mut import.done => return,
        }
    }
}

struct Parked {
    command: AccountCommand,
    reply: Reply,
    upload: ParkedUpload,
}

/// A send whose worker has been joined for a lock. Resume or unlock runs the same operation.
struct Held {
    command: AccountCommand,
    reply: Reply,
}

/// What the loop must serve next.
pub(super) enum Event {
    Call(JournalCall),
    Finished(String),
    ImportDone(String),
}

#[derive(Default)]
pub(super) struct AttachmentSends {
    parked: BTreeMap<String, Parked>,
    resumed: BTreeSet<String>,
    imports: BTreeMap<String, ParkedImport>,
    /// Workers joined for a lock. Not running. Suspend keeps its own map.
    held: BTreeMap<String, Held>,
    /// Set by a lock drain. Unlock clears it. A suspend does not use this flag.
    lifecycle_hold: bool,
    #[cfg(feature = "c-abi")]
    suspending: bool,
    #[cfg(feature = "c-abi")]
    suspended: BTreeMap<String, AccountCommand>,
    #[cfg(feature = "c-abi")]
    suspended_imports: BTreeMap<String, ImportResume>,
    #[cfg(feature = "c-abi")]
    user_pauses: BTreeMap<String, BTreeSet<String>>,
    // Retain a waiter for resumed admitted work after the C ABI cancelled its caller.
    #[cfg(feature = "c-abi")]
    waiters: BTreeMap<String, ResumedSend>,
}

impl AttachmentSends {
    pub(super) fn contains(&self, operation: &str) -> bool {
        let found = self.parked.contains_key(operation) || self.held.contains_key(operation);
        #[cfg(feature = "c-abi")]
        let found = found || self.suspended.contains_key(operation);
        found
    }

    pub(super) fn clear_lifecycle_hold(&mut self) {
        self.lifecycle_hold = false;
    }

    pub(super) fn lifecycle_hold(&self) -> bool {
        self.lifecycle_hold
    }

    pub(super) fn held_operations(&self) -> Vec<String> {
        self.held.keys().cloned().collect()
    }

    /// Prepares named by a held send, in body order.
    pub(super) fn held_prepares(&self, operation: &str) -> Vec<String> {
        self.held
            .get(operation)
            .map(|held| prepares_of(&held.command).into_iter().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    pub(super) fn keep(&mut self, operation: String, command: AccountCommand, reply: Reply) {
        self.held.insert(operation, Held { command, reply });
    }

    pub(super) fn take_held(&mut self, operation: &str) -> Option<(AccountCommand, Reply)> {
        let held = self.held.remove(operation)?;
        let Held { mut command, reply } = held;
        command.reply = None;
        Some((command, reply))
    }

    /// Answers every held waiter. Sign-out and process shutdown use this.
    pub(super) fn abandon(&mut self, stopped: fn() -> SdkError) {
        self.lifecycle_hold = false;
        for operation in self.held_operations() {
            if let Some((_, reply)) = self.take_held(&operation) {
                let _ = reply.send(Err(stopped()));
            }
        }
    }

    pub(super) fn active(&self) -> bool {
        !self.parked.is_empty() || !self.imports.is_empty()
    }

    /// Whether an attachment send of `conversation` uploads now. Later sends of that
    /// conversation wait for it, so the conversation keeps its order.
    pub(super) fn uploading(&self, conversation: &str) -> bool {
        self.parked.values().any(|parked| {
            parked.command.request.body.get("conversation_id").and_then(serde_json::Value::as_str)
                == Some(conversation)
        })
    }

    /// Whether `operation` is being applied again after its upload.
    pub(super) fn resuming(&self, operation: &str) -> bool {
        self.resumed.contains(operation)
    }

    /// Operation ids whose upload workers are still running.
    pub(super) fn operation_ids(&self) -> BTreeSet<String> {
        self.parked.keys().cloned().collect()
    }

    /// Records a download worker. Its journal calls are served from the loop until it stops.
    pub(super) fn park_import(&mut self, import: ParkedImport) {
        self.imports.insert(import.import_id.clone(), import);
    }

    /// Forgets a download worker that has stopped.
    pub(super) fn finish_import(&mut self, import_id: &str) {
        #[cfg(feature = "c-abi")]
        if let Some(import) =
            self.imports.remove(import_id).filter(|import| import.stop.load(Ordering::Acquire))
        {
            let _ = (import.resume.run)(None);
        }
        #[cfg(not(feature = "c-abi"))]
        self.imports.remove(import_id);
    }

    /// Records a parked send. The caller has checked `contains` and the bound.
    pub(super) fn park(
        &mut self,
        operation: String,
        command: AccountCommand,
        reply: Reply,
        upload: ParkedUpload,
    ) {
        self.parked.insert(operation, Parked { command, reply, upload });
    }

    pub(super) fn full(&self, operation: &str) -> bool {
        #[cfg(feature = "c-abi")]
        let count = if self.waiters.contains_key(operation) {
            // This operation already owns admission; only its worker needs a free slot.
            self.parked.len()
        } else {
            let detached = self
                .waiters
                .keys()
                .filter(|operation| {
                    !self.parked.contains_key(*operation)
                        && !self.suspended.contains_key(*operation)
                })
                .count();
            self.parked.len().saturating_add(self.suspended.len()).saturating_add(detached)
        };
        #[cfg(not(feature = "c-abi"))]
        let count = {
            let _ = operation;
            self.parked.len()
        };
        count >= MAX_PARKED
    }

    /// Marks the operation so its next admission runs inline instead of parking again.
    pub(super) fn mark_resumed(&mut self, operation: &str) {
        self.resumed.insert(operation.to_owned());
    }

    pub(super) fn take_resumed(&mut self, operation: &str) -> bool {
        self.resumed.remove(operation)
    }

    /// Returns the parked command with its waiter restored, ready to apply again.
    pub(super) fn take(&mut self, operation: &str) -> Option<(AccountCommand, Reply)> {
        let parked = self.parked.remove(operation)?;
        let Parked { mut command, reply, .. } = parked;
        command.reply = None;
        Some((command, reply))
    }

    /// Resolves to the next journal call or finished worker. Pending while nothing is parked.
    pub(super) async fn next(&mut self) -> Event {
        let event = poll_fn(|cx| {
            for (operation, parked) in &mut self.parked {
                if let Poll::Ready(Some(call)) = parked.upload.calls.poll_recv(cx) {
                    return Poll::Ready(Event::Call(call));
                }
                if std::pin::Pin::new(&mut parked.upload.worker).poll(cx).is_ready() {
                    return Poll::Ready(Event::Finished(operation.clone()));
                }
            }
            self.poll_imports(cx)
        })
        .await;
        #[cfg(feature = "c-abi")]
        if self.suspending {
            self.retain_suspended(&event);
        }
        event
    }

    fn poll_imports(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Event> {
        for (import_id, import) in &mut self.imports {
            if let Poll::Ready(Some(call)) = import.calls.poll_recv(cx) {
                return Poll::Ready(Event::Call(call));
            }
            if std::pin::Pin::new(&mut import.done).poll(cx).is_ready() {
                return Poll::Ready(Event::ImportDone(import_id.clone()));
            }
        }
        Poll::Pending
    }

    /// Stops every download worker and serves their journal calls until each stops.
    ///
    /// # Errors
    /// Returns `transfer_stop_pending` when an import is still running at `deadline`. The import
    /// id stays, so the timeout has not released it.
    pub(super) async fn drain_imports(
        &mut self,
        account: Option<&LocalBusAccountState>,
        deadline: Instant,
    ) -> Result<(), SdkError> {
        for import in self.imports.values() {
            import.stop.store(true, Ordering::Release);
        }
        while !self.imports.is_empty() {
            match tokio::time::timeout_at(deadline, poll_fn(|cx| self.poll_imports(cx))).await {
                Ok(Event::Call(call)) => {
                    if let Some(account) = account {
                        answer(account, call);
                    }
                }
                Ok(Event::ImportDone(import_id)) => self.finish_import(&import_id),
                Ok(Event::Finished(_)) | Err(_) => break,
            }
        }
        if self.imports.is_empty() { Ok(()) } else { Err(still_running()) }
    }

    /// Stops parked uploads and serves their journal calls until each worker stops.
    ///
    /// # Errors
    /// Returns `transfer_stop_pending` when a worker is still running at the deadline. The parked
    /// entry stays, so the timeout has not released the prepare.
    pub(super) async fn drain(
        &mut self,
        account_id: &str,
        account: Option<&LocalBusAccountState>,
        scope: DrainScope<'_>,
        stopped: fn() -> SdkError,
    ) -> Result<(), SdkError> {
        self.drain_until(account_id, account, scope, stopped, Instant::now() + DRAIN_DEADLINE).await
    }

    async fn drain_until(
        &mut self,
        account_id: &str,
        account: Option<&LocalBusAccountState>,
        scope: DrainScope<'_>,
        stopped: fn() -> SdkError,
        deadline: Instant,
    ) -> Result<(), SdkError> {
        let hold = matches!(scope, DrainScope::Hold);
        let prepare = match scope {
            DrainScope::Cancel(prepare) => Some(prepare),
            DrainScope::Join | DrainScope::Hold => None,
        };
        #[cfg(feature = "c-abi")]
        self.discard_suspended(prepare);
        if hold {
            self.lifecycle_hold = true;
        }
        if prepare.is_none()
            && let Err(error) = self.drain_imports(account, deadline).await
        {
            if hold {
                self.lifecycle_hold = false;
            }
            return Err(error);
        }
        let targets = self.targets_of(prepare);
        if targets.is_empty() {
            return Ok(());
        }
        if let Err(error) = crate::attachment_send::stop_group_uploads(account, account_id, prepare)
        {
            tracing::warn!(%error, "group publication stop deferred");
        }
        // A lock records a lifecycle hold. It does not set the owner's pause.
        if hold && let Some(account) = account {
            for operation in &targets {
                let _ = super::super::dispatch::conversation_send::record_paused(
                    &account.client,
                    operation,
                    true,
                );
            }
        }
        self.signal_targets(account_id, &targets, prepare.is_some());
        while targets.iter().any(|operation| self.parked.contains_key(operation)) {
            if prepare.is_none() {
                self.signal_targets(account_id, &targets, false);
            }
            match tokio::time::timeout_at(deadline, self.next()).await {
                Ok(Event::Call(call)) => {
                    if let Some(account) = account {
                        answer(account, call);
                    }
                }
                Ok(Event::Finished(operation)) => {
                    if targets.contains(&operation)
                        && let Some(parked) = self.parked.remove(&operation)
                    {
                        self.finish_stopped(operation, parked, hold, stopped);
                    }
                }
                Ok(Event::ImportDone(import_id)) => self.finish_import(&import_id),
                Err(_) => break,
            }
        }
        // Cancel still drops a worker that missed the deadline. A lock must not: the entry still
        // owns the prepare, and a replacement must not register over it.
        if prepare.is_some() {
            for operation in targets {
                if let Some(parked) = self.parked.remove(&operation) {
                    let _ = parked.reply.send(Err(stopped()));
                }
            }
            return Ok(());
        }
        if targets.iter().any(|operation| self.parked.contains_key(operation)) {
            if hold {
                self.lifecycle_hold = false;
            }
            return Err(still_running());
        }
        Ok(())
    }

    fn targets_of(&self, prepare: Option<&str>) -> Vec<String> {
        self.parked
            .iter()
            .filter(|(operation, parked)| {
                prepare.is_none_or(|id| {
                    operation.as_str() == id || prepares_of(&parked.command).contains(&id)
                })
            })
            .map(|(operation, _)| operation.clone())
            .collect()
    }

    fn signal_targets(&self, account_id: &str, targets: &[String], cancel: bool) {
        for operation in targets {
            let Some(parked) = self.parked.get(operation) else { continue };
            for prepare in prepares_of(&parked.command) {
                if cancel {
                    transfer::forget(account_id, prepare);
                } else {
                    transfer::request_stop(account_id, prepare);
                }
            }
        }
    }

    fn finish_stopped(
        &mut self,
        operation: String,
        parked: Parked,
        hold: bool,
        stopped: fn() -> SdkError,
    ) {
        if hold {
            self.held.insert(operation, Held { command: parked.command, reply: parked.reply });
            return;
        }
        let _ = parked.reply.send(Err(stopped()));
    }
}

/// How a drain treats the waiters of the workers it stops.
pub(super) enum DrainScope<'a> {
    /// One prepare is cancelled. A timeout still drops that prepare.
    Cancel(&'a str),
    /// Every transfer stops and its waiter is answered. A timeout leaves it running.
    Join,
    /// Every transfer stops and the same command is kept for unlock.
    Hold,
}

fn still_running() -> SdkError {
    SdkError::LocalBus("transfer_stop_pending".into())
}

#[cfg(feature = "c-abi")]
impl AttachmentSends {
    /// Stops attachment I/O while retaining the original admitted requests for resume.
    /// A slice ACK that arrives after suspend starts is still journaled: the worker channel
    /// stays open and this drain serves it. The channel holds at most
    /// [`crate::attachment_send::upload::JOURNAL_QUEUE`] calls, so the suspend does not buffer
    /// without bound. The C ABI may return before this drain; the client stays `suspending`
    /// until the drain finishes.
    /// # Errors
    /// Returns a journal error before stopping work, or `SuspendFailed` on the drain deadline.
    /// A timed-out worker remains tracked and fenced until its completion is observed.
    pub(super) async fn suspend(
        &mut self,
        account_id: &str,
        account: Option<&LocalBusAccountState>,
    ) -> Result<(), SdkError> {
        let Some(account) = account else {
            return if self.active() {
                Err(SdkError::AccountNotOpen(account_id.to_owned()))
            } else {
                Ok(())
            };
        };
        self.prepare_suspend(account_id, account)?;
        let deadline = Instant::now().checked_add(DRAIN_DEADLINE).ok_or_else(drain_timed_out)?;
        while self.active() {
            match tokio::time::timeout_at(deadline, self.next()).await {
                Ok(Event::Call(call)) => answer(account, call),
                // next retained the request or restart callback before yielding completion.
                Ok(Event::Finished(_) | Event::ImportDone(_)) => {}
                Err(_) => return Err(drain_timed_out()),
            }
        }
        Ok(())
    }

    fn prepare_suspend(
        &mut self,
        account_id: &str,
        account: &LocalBusAccountState,
    ) -> Result<(), SdkError> {
        {
            let _service = ramflux_storage::writer_budget::ServiceGuard::enter();
            account.client.account_db()?.write_transaction(|| {
                for operation in self.parked.keys() {
                    super::super::dispatch::conversation_send::record_paused(
                        &account.client,
                        operation,
                        true,
                    )?;
                }
                Ok::<(), SdkError>(())
            })?;
        }
        self.suspending = true;
        for (operation, parked) in &mut self.parked {
            self.user_pauses.entry(operation.clone()).or_insert_with(|| {
                prepares_of(&parked.command)
                    .into_iter()
                    .filter(|prepare| transfer::is_paused(account_id, prepare))
                    .map(str::to_owned)
                    .collect()
            });
            // Leave the journal open. An in-flight PUT checkpoints its relay ACK through
            // this queue; closing it dropped that ACK and resume resent the slice.
            for prepare in prepares_of(&parked.command) {
                // Wake a worker parked at its pause gate; it exits without losing its ACKs.
                transfer::forget(account_id, prepare);
            }
        }
        for import in self.imports.values() {
            import.stop.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn retain_suspended(&mut self, event: &Event) {
        match event {
            Event::Finished(operation) => {
                if let Some(Parked { command, reply, .. }) = self.parked.remove(operation) {
                    let _ = reply.send(Err(super::background::suspend_refusal()));
                    self.suspended.insert(operation.clone(), command);
                }
            }
            Event::ImportDone(import_id) => {
                if let Some(import) = self.imports.remove(import_id) {
                    self.suspended_imports.insert(import_id.clone(), import.resume);
                }
            }
            Event::Call(_) => {}
        }
    }

    fn discard_suspended(&mut self, only: Option<&str>) {
        let targets: Vec<String> = self
            .suspended
            .iter()
            .filter(|(operation, command)| {
                only.is_none_or(|prepare| {
                    operation.as_str() == prepare || prepares_of(command).contains(&prepare)
                })
            })
            .map(|(operation, _)| operation.clone())
            .collect();
        for operation in targets {
            self.suspended.remove(&operation);
            self.user_pauses.remove(&operation);
        }
        if only.is_none() {
            for (_, resume) in std::mem::take(&mut self.suspended_imports) {
                let _ = (resume.run)(None);
            }
            self.user_pauses.clear();
            self.waiters.clear();
            self.suspending = false;
        }
    }

    fn reap_waiters(&mut self) {
        let finished: Vec<(String, bool)> = self
            .waiters
            .iter_mut()
            .filter_map(|(operation, waiter)| {
                let retry = match waiter.reply.try_recv() {
                    Ok(Ok(_)) => false,
                    Ok(Err(error)) => resume_retryable(&error),
                    Err(oneshot::error::TryRecvError::Closed) => true,
                    Err(oneshot::error::TryRecvError::Empty) => return None,
                };
                Some((operation.clone(), retry))
            })
            .collect();
        for (operation, retry) in finished {
            if let Some(waiter) = self.waiters.remove(&operation)
                && retry
            {
                // A concurrent suspend may already have retained this same operation.
                self.suspended.entry(operation).or_insert(waiter.command);
            }
        }
    }

    fn resume_imports(&mut self, account: &mut LocalBusAccountState) {
        for (import_id, resume) in std::mem::take(&mut self.suspended_imports) {
            if !(resume.ready)(account) {
                self.suspended_imports.insert(import_id, resume);
                continue;
            }
            let _service = ramflux_storage::writer_budget::ServiceGuard::enter();
            if let Err(error) = (resume.run)(Some(account)) {
                tracing::warn!(
                    reason_code = super::super::io::local_bus_error_code(&error),
                    "attachment import resume refused"
                );
            }
            if let Some(import) = account.attachment_send.import.take() {
                self.park_import(import);
            }
        }
    }

    fn resume_send(
        &mut self,
        account_id: &str,
        account: &LocalBusAccountState,
    ) -> Result<Option<AccountCommand>, SdkError> {
        use crate::attachment_send::send_journal;

        // Detached readiness attempts share the existing per-account admission bound.
        if self.waiters.len() >= MAX_PARKED {
            return Ok(None);
        }
        let _service = ramflux_storage::writer_budget::ServiceGuard::enter();
        while let Some((operation, _)) = self.suspended.first_key_value() {
            let receipt = account
                .client
                .account_db()?
                .load_actor_state::<send_journal::SendRecord>(&send_journal::key(operation))?;
            if receipt.is_none_or(|row| {
                row.completed || row.expires_at <= crate::time::now_unix_timestamp()
            }) {
                if let Some((operation, _)) = self.suspended.pop_first() {
                    self.user_pauses.remove(&operation);
                }
                continue;
            }
            super::super::dispatch::conversation_send::record_paused(
                &account.client,
                operation,
                false,
            )?;
            if let Some(pauses) = self.user_pauses.get(operation) {
                for prepare in pauses {
                    transfer::set_paused(account_id, prepare, true)?;
                }
            }
            let Some((operation, command)) = self.suspended.pop_first() else {
                return Ok(None);
            };
            self.user_pauses.remove(&operation);
            let (reply, waiter) = oneshot::channel();
            let attempt = resumed_attempt(&command, reply);
            self.waiters.insert(operation, ResumedSend { command, reply: waiter });
            return Ok(Some(attempt));
        }
        Ok(None)
    }
}

#[cfg(feature = "c-abi")]
fn resumed_attempt(command: &AccountCommand, reply: Reply) -> AccountCommand {
    // Reconnection has a fresh bounded readiness attempt; durable IDs and leases do not change.
    AccountCommand {
        admission: None,
        private: None,
        request: command.request.clone(),
        connection_id: command.connection_id,
        topics: command.topics.clone(),
        attended: command.attended,
        nodes: command.nodes.clone(),
        outbound: command.outbound.clone(),
        reply: Some(reply),
    }
}

#[cfg(feature = "c-abi")]
fn resume_retryable(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::NetworkingPending
            | SdkError::NetworkingPendingContext { .. }
            | SdkError::WriterPause
    ) || matches!(error, SdkError::LocalBusRefused { code, .. } if code == "ClientSuspended")
        || crate::error_policy::approval_retryable(error)
}

#[cfg(feature = "c-abi")]
fn drain_timed_out() -> SdkError {
    SdkError::LocalBusRefused {
        code: "SuspendFailed".into(),
        message: "attachment workers did not stop before the suspend deadline".into(),
        body: Box::new(serde_json::json!({"reason": "attachment_drain_timed_out"})),
    }
}

#[cfg(feature = "c-abi")]
impl super::AccountRuntime {
    /// Continue the same admitted work only after every account has reopened successfully.
    pub(super) async fn resume_attachment_work(&mut self) -> Result<(), SdkError> {
        self.attachment_sends.reap_waiters();
        if super::background::files_released()
            || self.state.config.background.load(Ordering::Acquire)
        {
            return Ok(());
        }
        if self.attachment_sends.suspending && self.attachment_sends.active() {
            return Ok(());
        }
        self.attachment_sends.suspending = false;
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            self.attachment_sends.discard_suspended(None);
            return Ok(());
        };
        self.attachment_sends.resume_imports(account);
        let command = match self.attachment_sends.resume_send(&self.id, account) {
            Ok(command) => command,
            Err(error) => {
                tracing::warn!(
                    reason_code = super::super::io::local_bus_error_code(&error),
                    "attachment send resume deferred"
                );
                return Ok(());
            }
        };
        if let Some(command) = command {
            Box::pin(self.apply(command)).await?;
        }
        Ok(())
    }
}

fn prepares_of(command: &AccountCommand) -> Vec<&str> {
    command
        .request
        .body
        .get("prepares")
        .and_then(serde_json::Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|row| row.get("prepare_id").and_then(serde_json::Value::as_str))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    fn command(prepare: &str) -> AccountCommand {
        let (outbound, _rx) = tokio::sync::mpsc::channel(1);
        AccountCommand {
            admission: None,
            private: None,
            request: crate::LocalBusFrame::request(
                "op-1",
                Some("acct".into()),
                "attachment",
                "conversation.send",
                serde_json::json!({"prepares":[{"prepare_id": prepare}]}),
            ),
            connection_id: 1,
            topics: BTreeSet::new(),
            attended: true,
            nodes: None,
            outbound: outbound.into(),
            reply: None,
        }
    }

    #[tokio::test]
    async fn stalled_upload_keeps_its_operation_until_the_worker_joins() {
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker = tokio::task::spawn_blocking(move || {
            let _ = release_rx.recv();
        });
        let (_calls_tx, calls) = tokio::sync::mpsc::channel(1);
        let (reply, _waiting) = oneshot::channel();
        let mut sends = AttachmentSends::default();
        sends.park("op-1".into(), command("prep-1"), reply, ParkedUpload { calls, worker });
        let due = Instant::now().checked_sub(Duration::from_millis(1)).unwrap_or_else(Instant::now);
        let stalled =
            sends.drain_until("acct", None, DrainScope::Hold, shutdown_draining, due).await;
        assert!(stalled.is_err(), "a drain that does not join reports the worker still running");
        assert!(sends.parked.contains_key("op-1"), "the stalled upload is not dropped");
        assert!(!sends.lifecycle_hold(), "a timed-out lock does not keep the hold");
        release_tx.send(()).expect("test: release the worker");
        sends
            .drain_until(
                "acct",
                None,
                DrainScope::Hold,
                shutdown_draining,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .expect("test: the worker joins");
        assert_eq!(sends.held_prepares("op-1"), vec!["prep-1".to_string()]);
        sends.clear_lifecycle_hold();
        let (resumed, _reply) = sends.take_held("op-1").expect("test: the same send is held");
        assert_eq!(prepares_of(&resumed), ["prep-1"]);
        assert!(!sends.lifecycle_hold());
    }

    #[tokio::test]
    async fn stalled_import_keeps_its_id_until_the_worker_joins() {
        let (done_tx, done) = oneshot::channel();
        let (_calls_tx, calls) = tokio::sync::mpsc::channel(1);
        let mut sends = AttachmentSends::default();
        sends.park_import(ParkedImport {
            import_id: "imp-1".into(),
            calls,
            done,
            stop: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "c-abi")]
            resume: ImportResume { ready: Box::new(|_| true), run: Box::new(|_| Ok(())) },
        });
        let stalled = sends.drain_imports(None, Instant::now() + Duration::from_millis(30)).await;
        assert!(stalled.is_err(), "suspend does not succeed while the import is running");
        assert!(sends.imports.contains_key("imp-1"), "the import id stays");
        drop(done_tx);
        sends
            .drain_imports(None, Instant::now() + Duration::from_secs(2))
            .await
            .expect("test: the import joins");
        assert!(!sends.imports.contains_key("imp-1"));
    }
}
