// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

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
}

struct Parked {
    command: AccountCommand,
    reply: Reply,
    upload: ParkedUpload,
}

/// A send whose worker has been joined. The command and its waiter stay so resume or unlock
/// runs the same operation again.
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
    /// Workers that have stopped for a pause or a lifecycle hold. Not running.
    held: BTreeMap<String, Held>,
    resumed: BTreeSet<String>,
    imports: BTreeMap<String, ParkedImport>,
    /// Set by a lock or suspend drain. Unlock and resume-from-suspend clear it.
    lifecycle_hold: bool,
}

impl AttachmentSends {
    pub(super) fn contains(&self, operation: &str) -> bool {
        self.parked.contains_key(operation) || self.held.contains_key(operation)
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

    pub(super) fn active(&self) -> bool {
        !self.parked.is_empty() || !self.imports.is_empty()
    }

    /// Records a download worker. Its journal calls are served from the loop until it stops.
    pub(super) fn park_import(&mut self, import: ParkedImport) {
        self.imports.insert(import.import_id.clone(), import);
    }

    /// Forgets a download worker that has stopped.
    pub(super) fn finish_import(&mut self, import_id: &str) {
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

    pub(super) fn full(&self) -> bool {
        self.parked.len() >= MAX_PARKED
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
        poll_fn(|cx| {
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
        .await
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

    /// Stops every download worker at shutdown and serves their journal calls until each stops,
    /// within the drain deadline. Imports left behind stay Pending in the journal.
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
    /// Returns `transfer_stop_pending` when a worker is still running at `deadline`. The parked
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
        if hold {
            self.lifecycle_hold = true;
        }
        if !matches!(scope, DrainScope::Cancel(_))
            && let Err(error) = self.drain_imports(account, deadline).await
        {
            if hold {
                self.lifecycle_hold = false;
            }
            return Err(error);
        }
        let prepare = match scope {
            DrainScope::Cancel(prepare) => Some(prepare),
            DrainScope::Join | DrainScope::Hold => None,
        };
        let targets = self.targets_of(prepare);
        if targets.is_empty() {
            return Ok(());
        }
        // A lock or suspend records a lifecycle hold. It does not set the owner's pause.
        if hold && let Some(account) = account {
            for operation in &targets {
                let _ = super::super::dispatch::conversation_send::record_paused(
                    &account.client,
                    operation,
                    true,
                );
            }
        }
        // A cancel removes the registry entry so `gate` returns at once. A lifecycle stop only
        // asks the worker to leave; the entry stays until that worker is joined.
        if matches!(scope, DrainScope::Cancel(_)) {
            for operation in &targets {
                if let Some(parked) = self.parked.get(operation) {
                    for prepare in prepares_of(&parked.command) {
                        transfer::forget(account_id, prepare);
                    }
                }
            }
        }
        while targets.iter().any(|operation| self.parked.contains_key(operation)) {
            if !matches!(scope, DrainScope::Cancel(_)) {
                for operation in &targets {
                    if let Some(parked) = self.parked.get(operation) {
                        for prepare in prepares_of(&parked.command) {
                            transfer::request_stop(account_id, prepare);
                        }
                    }
                }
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
        // Cancel still drops a worker that missed the deadline. Lock, suspend and shutdown must
        // not: the entry still owns the prepare, and a replacement must not register over it.
        if matches!(scope, DrainScope::Cancel(_)) {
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

    /// Answers every held waiter. Sign-out and process shutdown use this; the operation is no
    /// longer resumed by this account.
    pub(super) fn abandon(&mut self, stopped: fn() -> SdkError) {
        self.lifecycle_hold = false;
        for operation in self.held_operations() {
            if let Some((_, reply)) = self.take_held(&operation) {
                let _ = reply.send(Err(stopped()));
            }
        }
    }
}

/// How a drain treats the waiters of the workers it stops.
pub(super) enum DrainScope<'a> {
    /// One prepare is cancelled. A timeout still drops that prepare.
    Cancel(&'a str),
    /// Every transfer stops and its waiter is answered. A timeout leaves it running.
    Join,
    /// Every transfer stops and the same command is kept for unlock or resume-from-suspend.
    Hold,
}

fn still_running() -> SdkError {
    SdkError::LocalBus("transfer_stop_pending".into())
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
    use std::sync::atomic::{AtomicBool, Ordering};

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
        let release = Arc::new(AtomicBool::new(false));
        let gate = Arc::clone(&release);
        let worker = tokio::task::spawn_blocking(move || {
            while !gate.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let (_calls_tx, calls) = tokio::sync::mpsc::channel(1);
        let (reply, _waiting) = oneshot::channel();
        let mut sends = AttachmentSends::default();
        sends.park("op-1".into(), command("prep-1"), reply, ParkedUpload { calls, worker });
        let stalled = sends
            .drain_until(
                "acct",
                None,
                DrainScope::Hold,
                shutdown_draining,
                Instant::now() + Duration::from_millis(40),
            )
            .await;
        assert!(stalled.is_err(), "a drain that does not join reports the worker still running");
        assert!(sends.parked.contains_key("op-1"), "the stalled upload is not dropped");
        assert!(!sends.lifecycle_hold(), "a timed-out lock does not keep the hold");
        release.store(true, Ordering::Release);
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
