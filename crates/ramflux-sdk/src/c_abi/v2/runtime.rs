// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! A dedicated current-thread runtime hosts the shared supervisor; FFI never executes business logic.

use super::state::{MAX_OPERATIONS, Operation, Shared};
use super::{RamfluxV2Status, failure};
use crate::{LocalBusConfig, SdkError};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

pub(super) struct Command {
    pub id: u64,
    pub bytes: Zeroizing<Vec<u8>>,
    pub operation: Arc<Operation>,
    pub deadline_ms: Option<u64>,
    pub method: String,
    pub account_id: Option<String>,
}

impl Command {
    pub(super) fn carrier(
        id: u64,
        bytes: Zeroizing<Vec<u8>>,
        operation: Arc<Operation>,
        deadline_ms: Option<u64>,
    ) -> Self {
        Self { id, bytes, operation, deadline_ms, method: String::new(), account_id: None }
    }
}

pub(super) struct Client {
    pub diagnostics: Option<Arc<crate::diag::Session>>,
    pub username_directory: Option<ramflux_protocol::username_directory::NativeDirectoryPin>,
    pub commands: mpsc::Sender<Command>,
    pub shared: Arc<Shared>,
    lifecycle: mpsc::Sender<crate::bus::inprocess::LifecycleRequest>,
    shutdown: watch::Sender<bool>,
    done: Mutex<CloseCompletion>,
    close_wait: Duration,
    pub closing: AtomicBool,
    pub(super) lifecycle_gate: Mutex<()>,
    pub data_root: std::path::PathBuf,
    /// Same control the supervisor registered. Absent when media ownership is external.
    pub(super) media: Option<crate::bus::media::InProcessMediaControl>,
    /// Shared host network monitor cloned from the supervisor config.
    pub network_monitor: crate::NetworkMonitor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CloseResult {
    Done,
    TimedOut,
    Pending,
}

struct CloseCompletion {
    receiver: std::sync::mpsc::Receiver<Result<(), SdkError>>,
    terminal: Option<Result<(), Arc<SdkError>>>,
}

impl CloseCompletion {
    fn wait(&mut self, first: bool, deadline: Duration) -> Result<CloseResult, Arc<SdkError>> {
        if let Some(terminal) = &self.terminal {
            return terminal.as_ref().map(|()| CloseResult::Done).map_err(Arc::clone);
        }
        let received = if first {
            self.receiver.recv_timeout(deadline)
        } else {
            self.receiver.try_recv().map_err(|error| match error {
                std::sync::mpsc::TryRecvError::Empty => std::sync::mpsc::RecvTimeoutError::Timeout,
                std::sync::mpsc::TryRecvError::Disconnected => {
                    std::sync::mpsc::RecvTimeoutError::Disconnected
                }
            })
        };
        match received {
            Ok(result) => self.terminal = Some(result.map_err(Arc::new)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Ok(if first { CloseResult::TimedOut } else { CloseResult::Pending });
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                self.terminal = Some(Err(Arc::new(SdkError::LocalBus(
                    "supervisor exited without shutdown completion".into(),
                ))));
            }
        }
        self.terminal
            .as_ref()
            .ok_or_else(|| Arc::new(SdkError::LocalBus("shutdown completion missing".into())))?
            .as_ref()
            .map(|()| CloseResult::Done)
            .map_err(Arc::clone)
    }
}

#[cfg(test)]
pub(super) use crate::bus::inprocess::ShutdownGate;

struct Worker {
    config: LocalBusConfig,
    commands: mpsc::Receiver<Command>,
    lifecycle: mpsc::Receiver<crate::bus::inprocess::LifecycleRequest>,
    shutdown: watch::Receiver<bool>,
    stop: watch::Sender<bool>,
    ready: std::sync::mpsc::SyncSender<Result<(), SdkError>>,
    shared: Arc<Shared>,
    #[cfg(test)]
    gate: Option<ShutdownGate>,
}

impl Client {
    pub fn start_with_diagnostics(
        config: LocalBusConfig,
        diagnostics: Arc<crate::diag::Session>,
    ) -> Result<Arc<Self>, SdkError> {
        Self::start_inner(
            config,
            Some(diagnostics),
            Duration::from_secs(10),
            #[cfg(test)]
            None,
        )
    }

    #[cfg(test)]
    pub fn start(config: LocalBusConfig) -> Result<Arc<Self>, SdkError> {
        Self::start_inner(config, None, Duration::from_secs(10), None)
    }

    #[cfg(test)]
    pub fn start_delayed(
        config: LocalBusConfig,
        gate: ShutdownGate,
    ) -> Result<Arc<Self>, SdkError> {
        Self::start_inner(config, None, Duration::ZERO, Some(gate))
    }

    fn start_inner(
        config: LocalBusConfig,
        diagnostics: Option<Arc<crate::diag::Session>>,
        close_wait: Duration,
        #[cfg(test)] gate: Option<ShutdownGate>,
    ) -> Result<Arc<Self>, SdkError> {
        // MLS crypto provider: the daemon does this at start (`bus/daemon.rs`). A host that embeds the
        // SDK in-process never runs that path, and every MLS-backed send then fails with
        // "the MLS crypto provider is not initialised". Idempotent; a failed probe refuses the open.
        crate::mls::init_process_crypto()?;
        let data_root = config.data_root.clone();
        let username_directory = config.username_directory.clone();
        let media = config.media_control();
        let network_monitor = config.network_monitor.clone();
        let (commands, receiver) = mpsc::channel(MAX_OPERATIONS);
        let (lifecycle, lifecycle_rx) = mpsc::channel(4);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (ready, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (done_tx, done) = std::sync::mpsc::sync_channel(1);
        let shared = Arc::new(Shared::default());
        let worker_shared = Arc::clone(&shared);
        let worker_shutdown = shutdown.clone();
        std::thread::Builder::new().name("ramflux-c-abi-v2".into()).spawn(move || {
            let result = (|| {
                use tracing_subscriber::prelude::*;
                let subscriber = tracing_subscriber::registry().with(crate::diag::DiagnosticLayer);
                let _dispatch = tracing::subscriber::set_default(subscriber);
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                tokio::task::LocalSet::new().block_on(&runtime, async {
                    run(Worker {
                        config,
                        commands: receiver,
                        lifecycle: lifecycle_rx,
                        shutdown: shutdown_rx,
                        stop: worker_shutdown,
                        ready,
                        shared: Arc::clone(&worker_shared),
                        #[cfg(test)]
                        gate,
                    })
                    .await
                })
            })();
            worker_shared.close();
            let _ = done_tx.send(result);
        })?;
        if let Ok(result) = ready_rx.recv_timeout(std::time::Duration::from_secs(10)) {
            result?;
        } else {
            let _ = shutdown.send(true);
            return Err(SdkError::LocalBus("supervisor startup timed out".into()));
        }
        let data_root = match std::fs::canonicalize(data_root) {
            Ok(root) => root,
            Err(error) => {
                let _ = shutdown.send(true);
                return Err(error.into());
            }
        };
        let fences = crate::bus::app_lock_fence::Fences::for_root(&data_root)?;
        let observer: Arc<dyn crate::bus::app_lock_fence::Observer> = shared.clone();
        fences.observe(Arc::downgrade(&observer))?;
        let _ = shared.app_fences.set(fences);
        let _ = shared.commands.set(commands.downgrade());
        Ok(Arc::new(Self {
            diagnostics,
            lifecycle_gate: Mutex::new(()),
            username_directory,
            data_root,
            commands,
            shared,
            lifecycle,
            shutdown,
            done: Mutex::new(CloseCompletion { receiver: done, terminal: None }),
            close_wait,
            closing: AtomicBool::new(false),
            media,
            network_monitor,
        }))
    }

    pub fn close(&self) -> Result<CloseResult, Arc<SdkError>> {
        let first = !self.closing.swap(true, Ordering::AcqRel);
        let _ = self.shutdown.send(true);
        let mut done = if first {
            self.done
                .lock()
                .map_err(|_| Arc::new(SdkError::LocalBus("close lock poisoned".into())))?
        } else {
            match self.done.try_lock() {
                Ok(done) => done,
                Err(std::sync::TryLockError::WouldBlock) => return Ok(CloseResult::Pending),
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(Arc::new(SdkError::LocalBus("close lock poisoned".into())));
                }
            }
        };
        done.wait(first, self.close_wait)
    }

    #[cfg(test)]
    pub(super) fn test_holding_close_lock<T>(&self, action: impl FnOnce() -> T) -> T {
        let _guard = self.done.lock().expect("test: hold the real close mutex");
        action()
    }

    pub(super) fn drive_lifecycle(&self, resume: bool, wait: Duration) -> Result<(), DriveError> {
        let shared = Arc::clone(&self.shared);
        let complete = Box::new(move |background: bool, succeeded: bool| {
            publish_lifecycle(&shared, resume, background, succeeded);
        });
        self.send_lifecycle(resume, false, complete, wait)
    }

    /// Ask the account writers whether a call is live or pending. Changes nothing.
    pub(super) fn probe_live_calls(&self, wait: Duration) -> Result<(), DriveError> {
        self.send_lifecycle(false, true, Box::new(|_, _| {}), wait)
    }

    fn send_lifecycle(
        &self,
        resume: bool,
        probe: bool,
        complete: Box<dyn FnOnce(bool, bool) + Send>,
        wait: Duration,
    ) -> Result<(), DriveError> {
        let (reply, response) = std::sync::mpsc::sync_channel(1);
        let request = crate::bus::inprocess::LifecycleRequest { resume, probe, complete, reply };
        if self.lifecycle.blocking_send(request).is_err() {
            return Err(DriveError::Unavailable);
        }
        match response.recv_timeout(wait) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(DriveError::Failed(error)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(DriveError::TimedOut),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(DriveError::Unavailable),
        }
    }

    pub fn shutdown_confirmed(&self) -> Result<bool, SdkError> {
        match self.done.try_lock() {
            Ok(mut state) => {
                let _ = state.wait(false, Duration::ZERO);
                Ok(state.terminal.is_some())
            }
            Err(std::sync::TryLockError::WouldBlock) => Ok(false),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                Err(SdkError::LocalBus("close lock poisoned".into()))
            }
        }
    }
}

/// Publishes the lifecycle after the actor finishes, including when the caller timed out.
fn publish_lifecycle(
    shared: &super::state::Shared,
    resume: bool,
    background: bool,
    succeeded: bool,
) {
    if resume {
        publish_resume(shared, background, succeeded);
        return;
    }
    publish_suspend(shared, background, succeeded);
}

fn publish_resume(shared: &super::state::Shared, background: bool, succeeded: bool) {
    if succeeded || !background {
        shared.mark_active();
        if succeeded {
            crate::diag::events::account_event(
                "account.resume",
                serde_json::json!({"lifecycle": "active"}),
            );
        }
        return;
    }
    // The data root stayed held. Admission remains fenced.
    shared.mark_suspended();
}

fn publish_suspend(shared: &super::state::Shared, background: bool, succeeded: bool) {
    if succeeded {
        shared.finish_suspend();
        shared.mark_suspended();
    } else if background {
        // Rollback did not reopen the owners. Admission stays fenced.
        shared.mark_suspended();
    } else {
        shared.mark_active();
    }
    crate::diag::events::account_event(
        "account.suspend",
        serde_json::json!({"lifecycle": shared.lifecycle_label()}),
    );
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn run(worker: Worker) -> Result<(), SdkError> {
    let Worker {
        mut config,
        commands,
        lifecycle,
        shutdown,
        stop,
        ready,
        shared,
        #[cfg(test)]
        gate,
    } = worker;
    // Bounded byte carrier; framing, custody ceremonies and response ordering are shared.
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let (server_ready, initialized) = oneshot::channel();
    let server_shutdown = shutdown.clone();
    config.credential_callback = shared.credentials.callback_flag();
    let server = tokio::task::spawn_local(crate::bus::inprocess::serve(
        config,
        server_stream,
        (server_shutdown, stop.clone()),
        lifecycle,
        server_ready,
        #[cfg(test)]
        gate,
    ));
    let result = initialized.await.map_err(|_| SdkError::LocalBus("startup failed".into()))?;
    let started = result.is_ok();
    let _ = ready.send(result);
    if !started {
        return server.await.map_err(|e| SdkError::LocalBus(e.to_string()))?;
    }
    let (reader, writer) = tokio::io::split(client_stream);
    let write_shared = Arc::clone(&shared);
    let writer_shutdown = shutdown.clone();
    // One slot per admitted operation, so a reply can queue while the writer finishes a frame.
    let (replies_tx, replies_rx) = mpsc::channel(MAX_OPERATIONS);
    let write_task = tokio::task::spawn_local(async move {
        write_commands(commands, writer, writer_shutdown, replies_rx, &write_shared).await
    });
    let read_result = read_responses(reader, shutdown, replies_tx, &shared).await;
    let _ = stop.send(true);
    write_task.abort();
    let _ = write_task.await;
    let stopped = server.await.map_err(|e| SdkError::LocalBus(e.to_string()))?;
    stopped.and(read_result)
}

enum WriteAction {
    Skip,
    Cancel,
    Send,
}

pub(super) enum DriveError {
    Unavailable,
    TimedOut,
    Failed(SdkError),
}

async fn write_commands(
    mut commands: mpsc::Receiver<Command>,
    mut writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    mut shutdown: watch::Receiver<bool>,
    mut replies: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    shared: &Shared,
) -> Result<(), SdkError> {
    loop {
        let command = tokio::select! {
            biased;
            reply = replies.recv() => {
                let Some(reply) = reply else { break };
                super::credential::write_private(&mut writer, &reply).await?;
                continue;
            }
            _ = shutdown.changed() => break,
            command = commands.recv() => match command { Some(command) => command, None => break },
        };
        let action = {
            let mut state = command
                .operation
                .state
                .lock()
                .map_err(|_| SdkError::LocalBus("operation lock poisoned".into()))?;
            if state.result.is_some() || state.slot == super::state::ResultSlot::Frozen {
                WriteAction::Skip
            } else if shared.stops_admission() {
                let effects = if state.admitted { "unknown" } else { "none" };
                state.slot = super::state::ResultSlot::Frozen;
                state.result = Some(super::state::suspended_bytes(effects));
                WriteAction::Skip
            } else if state.cancelled {
                WriteAction::Cancel
            } else if command
                .deadline_ms
                .is_some_and(|deadline| u128::from(deadline) <= super::super::current_millis())
            {
                drop(state);
                shared.complete(command.id, expired_command_completion(&command));
                WriteAction::Skip
            } else {
                state.admitted = true;
                WriteAction::Send
            }
        };
        match action {
            WriteAction::Skip => continue,
            WriteAction::Cancel => {
                shared.complete(command.id, failure(RamfluxV2Status::Cancelled, "none"));
                continue;
            }
            WriteAction::Send => {}
        }
        note_parent(&command, shared)?;
        let sent = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            crate::bus::io::write_encoded_local_bus_frame(&mut writer, &command.bytes),
        )
        .await;
        match sent {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                shared.failed(command.id, &error);
                return Err(error);
            }
            Err(_) => return Err(SdkError::LocalBus("carrier write timed out".into())),
        }
    }
    Ok(())
}

fn expired_command_completion(command: &Command) -> serde_json::Value {
    if matches!(
        command.method.as_str(),
        "account.delete" | "account.delete_with_recovery" | "device.unlink_self"
    ) {
        serde_json::json!({
            "code": 10,
            "effects": "none",
            "response": {
                "bus_protocol": "ramflux.local_bus.v1",
                "kind": "error",
                "request_id": command.id.to_string(),
                "account_id": command.account_id,
                "method": command.method,
                "ok": false,
                "error": {
                    "code": "Timeout",
                    "message": "home node did not respond before deadline_ms; local account data was preserved",
                    "reason_code": "home_node_unreachable",
                    "details": { "retryable": true }
                },
                "body": null
            }
        })
    } else {
        serde_json::json!({"code":10,"effects":"none"})
    }
}

fn note_parent(command: &Command, shared: &Shared) -> Result<(), SdkError> {
    if command.method.is_empty() {
        return Ok(());
    }
    if let Err(error) =
        shared.credentials.note(command.id, &command.method, command.account_id.as_deref())
    {
        shared.failed(command.id, &error);
        return Err(error);
    }
    Ok(())
}

async fn read_responses(
    mut reader: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    mut shutdown: watch::Receiver<bool>,
    replies: mpsc::Sender<Zeroizing<Vec<u8>>>,
    shared: &Shared,
) -> Result<(), SdkError> {
    loop {
        let bytes = match super::credential::next_public_frame(
            &mut reader,
            &mut shutdown,
            &replies,
            &shared.credentials,
        )
        .await
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => break Ok(()),
            Err(_) if *shutdown.borrow() => break Ok(()),
            Err(error) => break Err(error),
        };
        let mut frame: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(frame) => frame,
            Err(error) => break Err(SdkError::from(error)),
        };
        if super::host_key::answer(&frame, shared, &replies).await? {
            crate::bus::inprocess::erase_value(&mut frame);
            continue;
        }
        crate::bus::inprocess::erase_value(&mut frame);
        if handle_public(shared, &bytes)? {
            break Ok(());
        }
    }
}

fn handle_public(shared: &Shared, bytes: &[u8]) -> Result<bool, SdkError> {
    // The authenticated in-process server emits both ordinary bus and compatibility
    // custody envelopes. Preserve either representation, including unknown business data.
    let mut frame: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(frame) => frame,
        Err(error) => return Err(SdkError::from(error)),
    };
    let legacy = frame.get("protocol").and_then(serde_json::Value::as_str)
        == Some("ramflux.local_bus.custody.v1");
    let kind = frame.get("kind").and_then(serde_json::Value::as_str);
    let generation = frame
        .get("subscription_generation")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse::<u64>().ok());
    let mut stop_requested = false;
    if legacy || matches!(kind, Some("response" | "error")) {
        if let Some(id) = frame
            .get("request_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|id| id.parse::<u64>().ok())
        {
            let error = if legacy {
                frame.get("result").and_then(|v| v.get("code"))
            } else {
                frame.get("error").and_then(|v| v.get("code"))
            };
            let failed = kind == Some("error")
                || (legacy
                    && frame
                        .get("result")
                        .and_then(|v| v.get("state"))
                        .and_then(serde_json::Value::as_str)
                        == Some("error"));
            let code = error
                .and_then(serde_json::Value::as_str)
                .map_or(if failed { 16 } else { 0 }, super::error_code);
            stop_requested = code == 0
                && frame.get("method").and_then(serde_json::Value::as_str) == Some("daemon.stop");
            if code == 0
                && matches!(
                    frame.get("method").and_then(serde_json::Value::as_str),
                    Some("subscription.open" | "bus.subscribe")
                )
            {
                let generation =
                    generation.filter(|generation| *generation != 0).ok_or_else(|| {
                        SdkError::LocalBus("subscription reply missing generation".into())
                    })?;
                let current = shared
                    .subscription
                    .lock()
                    .map_err(|_| SdkError::LocalBus("subscription lock poisoned".into()))?;
                // Keep admission and activation atomic with cancellation (subscription -> events).
                if *current == Some(id) {
                    shared.activate_generation(
                        generation,
                        frame
                            .get("account_id")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned),
                    );
                }
            }
            let completed = if let Some(generation) = generation {
                serde_json::json!({"code":code,"response":frame,"subscription_generation":generation.to_string()})
            } else {
                serde_json::json!({"code":code,"response":frame})
            };
            shared.complete(id, completed);
        }
    } else if !is_credential_request(&frame) {
        handle_event(shared, &mut frame, generation)?;
    }
    crate::bus::inprocess::erase_value(&mut frame);
    Ok(stop_requested)
}

fn handle_event(
    shared: &Shared,
    frame: &mut serde_json::Value,
    generation: Option<u64>,
) -> Result<(), SdkError> {
    let method = frame.get("method").and_then(serde_json::Value::as_str);
    if method == Some(crate::bus::session_event::METHOD) {
        super::native_error::frame(frame);
        shared.push_session(serde_json::to_vec(frame)?);
        return Ok(());
    }
    let app_lock = method == Some("account.app_lock.changed");
    let lagged = method == Some("stream.lagged");
    let terminal =
        lagged && frame["body"]["terminal"] == true && frame["body"]["reason"] == "app_locked";
    let generation = generation
        .ok_or_else(|| SdkError::LocalBus("event missing subscription generation".into()))?;
    super::native_error::frame(frame);
    let bytes = serde_json::to_vec(frame)?;
    if app_lock {
        shared.push_control(bytes)?;
    } else if terminal {
        // A lock has already deactivated native data events; this close still has to arrive.
        shared.push_subscription_close(bytes, generation)?;
    } else {
        shared.push_event(bytes, generation);
        if lagged {
            let mut sub = shared
                .subscription
                .lock()
                .map_err(|_| SdkError::LocalBus("subscription lock poisoned".into()))?;
            let events = shared
                .events
                .lock()
                .map_err(|_| SdkError::LocalBus("event queue lock poisoned".into()))?;
            let release = events.generation == generation && sub.take().is_some();
            drop(events);
            drop(sub);
            if release {
                shared.close_bus_subscription();
            }
        }
    }
    Ok(())
}

fn is_credential_request(frame: &serde_json::Value) -> bool {
    frame.get("method").and_then(serde_json::Value::as_str) == Some("device.credential.request")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_failure_is_cached_for_every_retry() {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        sender.send(Err(SdkError::DataRootInUse)).expect("test: terminal failure");
        let mut completion = CloseCompletion { receiver, terminal: None };
        let first = completion.wait(true, Duration::ZERO).expect_err("test: real failure expected");
        let retry =
            completion.wait(false, Duration::ZERO).expect_err("test: failure must remain failed");
        assert!(Arc::ptr_eq(&first, &retry), "retries must reuse the retained terminal error");
    }
}
