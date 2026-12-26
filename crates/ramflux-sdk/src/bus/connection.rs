// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Socket framing, request multiplexing and connection-scoped cancellation.

use super::supervisor::Supervisor;
use crate::platform::listener::{BusListener, BusStream};
use crate::prelude::*;
use std::sync::Arc;
use tokio::task::JoinSet;

// Teardown after the stop reply; each phase is bounded and named in the stop log.
/// Backstop only: the wait starts after the shutdown finished and ends when the reply is written.
const STOP_RESPONSE_MS: u64 = 2000;
const CONNECTIONS_MS: u64 = 250;
const BACKGROUND_TASKS_MS: u64 = 250;
/// Pause after a transient accept failure. The backlog still holds the failed peer, so an
/// immediate retry would spin; stop, shutdown and the lease poll stay live during the pause.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
/// At most one warning per kind of listener warning in this window.
const LISTENER_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// Accept failures that leave the listener usable: descriptor, buffer or memory exhaustion, and
/// a peer that went away before the accept completed. Windows named pipes keep ending the loop on
/// any accept error.
fn transient_accept_error(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        use rustix::io::Errno;
        matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted
        ) || error.raw_os_error().is_some_and(|code| {
            [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM]
                .iter()
                .any(|errno| errno.raw_os_error() == code)
        })
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

/// True when the previous warning is older than [`LISTENER_WARNING_INTERVAL`]; records `now`.
fn warning_due(last: &mut Option<std::time::Instant>) -> bool {
    let now = std::time::Instant::now();
    if last.is_none_or(|previous| now.duration_since(previous) >= LISTENER_WARNING_INTERVAL) {
        *last = Some(now);
        true
    } else {
        false
    }
}

pub(super) async fn serve(
    config: LocalBusConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<(), SdkError> {
    // Windows creates the root with an owner-only access list, refuses a roaming profile path
    // and a root another user owns.
    #[cfg(windows)]
    crate::platform::fs::ensure_data_root(&config.data_root)?;
    #[cfg(not(windows))]
    {
        std::fs::create_dir_all(&config.data_root)?;
        set_owner_only_dir_permissions(&config.data_root)?;
    }
    let root_lease = match config.session_lease {
        Some(lease) => super::session_lease::acquire(&config.data_root, lease).await?,
        None => super::data_root_lock::DataRootLock::acquire(&config.data_root)?,
    };
    crate::custody::reconcile_incomplete_markers(&config.data_root, &root_lease)?;
    let _ = std::fs::remove_dir_all(object_get_spool_dir(&config.data_root));
    #[cfg(unix)]
    super::socket_dir::prepare(&config.socket_path).await?;
    #[cfg(not(unix))]
    {
        if let Some(parent) = config.socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if config.socket_path.exists() {
            std::fs::remove_file(&config.socket_path)?;
        }
    }
    let listener = crate::platform::listener::bind(&config.socket_path)?;
    let owner = listener.owner()?;
    let supervisor = Supervisor::new(config)?;
    *supervisor.root_lease.borrow_mut() = Some(root_lease);
    let mut background = JoinSet::new();
    supervisor.hydrate(&mut background)?;
    tracing::info!(socket = %supervisor.config.socket_path.display(), "local bus daemon ready");
    let result = accept(listener, owner, Rc::clone(&supervisor), shutdown).await;
    supervisor
        .bounded_phase("background_tasks", BACKGROUND_TASKS_MS, async {
            background.abort_all();
            while background.join_next().await.is_some() {}
        })
        .await;
    result
}

pub(super) async fn accept<L: BusListener>(
    listener: L,
    owner: crate::platform::listener::PeerCred,
    supervisor: Rc<Supervisor>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), SdkError> {
    let socket = super::socket::SocketFile::new(&listener)?;
    let mut stopping = supervisor.stop_requested();
    let mut connections = JoinSet::new();
    let mut next = 1_u64;
    let mut last_peer_warning = None;
    let mut last_accept_warning = None;
    let mut accept_resume: Option<tokio::time::Instant> = None;
    let mut lease_error = None;
    let mut lease_poll = tokio::time::interval(super::session_lease::POLL);
    lease_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = lease_poll.tick(), if supervisor.config.session_lease.is_some() => {
                match super::session_lease::handoff_requested(&supervisor.config.data_root) {
                    Ok(false) => {},
                    Ok(true) => {
                        tracing::info!("session lease handoff requested; draining current holder");
                        break;
                    }
                    Err(error) => {
                        lease_error = Some(error);
                        break;
                    }
                }
            }
            () = supervisor.reap_lifecycle_tasks() => {},
            _ = stopping.changed() => break,
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    // An external stop (process signal) takes the `daemon.stop` path below.
                    supervisor.request_stop();
                    break;
                }
            }
            () = tokio::time::sleep_until(accept_resume.unwrap_or_else(tokio::time::Instant::now)), if accept_resume.is_some() => {
                accept_resume = None;
            }
            accepted = listener.accept(), if accept_resume.is_none() => {
                let stream = match accepted {
                    Ok(stream) => stream,
                    Err(error) if transient_accept_error(&error) => {
                        if warning_due(&mut last_accept_warning) {
                            tracing::warn!(%error, backoff_ms = ACCEPT_BACKOFF.as_millis(), "local bus accept failed; retrying after a pause");
                        }
                        accept_resume = Some(tokio::time::Instant::now() + ACCEPT_BACKOFF);
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                if let Err(error) = stream.matches_peer(owner) {
                    if warning_due(&mut last_peer_warning) {
                        tracing::warn!(%error, "local bus peer verification failed; connection rejected");
                    }
                    continue;
                }
                let supervisor = Rc::clone(&supervisor);
                let id = next;
                next = next.checked_add(1).ok_or_else(|| SdkError::LocalBus("connection id exhausted".to_owned()))?;
                connections.spawn_local(async move { handle(stream, supervisor, id).await });
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Ok(Err(error)) = result { tracing::warn!(%error, "local bus connection ended"); }
            }
        }
    }
    let explicit_stop = *stopping.borrow();
    supervisor.begin_connections_closing();
    // Let every open connection record `shutdown` before sockets close and peer_eof can win.
    tokio::task::yield_now().await;
    supervisor.close_lifecycle_admission();
    drop(listener);
    if let Some(socket) = &socket {
        socket.remove()?;
    }
    if explicit_stop {
        // The reply carries the shutdown outcome, so the shutdown (its own detached task, started
        // once by whichever caller came first) must finish before the reply wait begins; the
        // connections are torn down only after the reply was written and flushed.
        let _ = supervisor.shutdown().await;
        // A stop that came from a signal has no requester, hence no reply to wait for.
        if supervisor.has_stop_requester() {
            let mut response = supervisor.stop_response();
            supervisor
                .bounded_phase("stop_response", STOP_RESPONSE_MS, async {
                    while !*response.borrow() {
                        if response.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
        }
    }
    supervisor
        .bounded_phase("connections", CONNECTIONS_MS, async {
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        })
        .await;
    supervisor.shutdown().await?;
    lease_error.map_or(Ok(()), Err)
}

pub(super) async fn handle<S: crate::platform::listener::BusStream>(
    stream: S,
    supervisor: Rc<Supervisor>,
    id: u64,
) -> Result<(), SdkError> {
    let credential_prompts = stream.accepts_credential_prompt();
    let generations = stream.subscription_generations();
    let (reader, writer) = stream.into_halves();
    let (outbound, receiver) = super::outbound::LocalBusOutbound::channel(64, generations);
    let close = Rc::new(CloseState::default());
    let _close_log = CloseLog { id, state: Rc::clone(&close) };
    let outbound = outbound.with_fences(Arc::clone(&supervisor.app_fences));
    supervisor.controls.borrow_mut().insert(id, outbound.clone());
    let credential_input =
        super::credentials::connection(supervisor.config.data_root.clone(), id, outbound.clone());
    let reader_credentials = credential_input.channel();
    let host_credentials = Arc::clone(&reader_credentials);
    let RequestReader { task: reader_task, mut frames, mut disconnected } =
        spawn_request_reader(reader, reader_credentials, id);
    let (secrets, secret_receiver) = mpsc::channel::<SecretResponse>(1);
    let writer_task = tokio::task::spawn_local(write_responses(
        writer,
        receiver,
        secret_receiver,
        Rc::clone(&supervisor),
        id,
        Rc::clone(&close),
    ));
    let _cleanup =
        ConnectionTasks { reader: reader_task.abort_handle(), writer: writer_task.abort_handle() };
    let mut connection = LocalBusConnectionState::new(id, outbound.clone())
        .with_credentials(credential_input.channel(), credential_prompts);
    let mut requests = JoinSet::new();
    let mut inflight = BTreeSet::new();
    let mut closing = supervisor.connections_closing();
    let mut closing_noted = false;
    let mut ceremony: Option<crate::custody::CreationCeremony> = None;
    let mut recovery: Option<crate::custody::RecoveryCeremony> = None;
    let result = loop {
        tokio::select! {
            // Daemon-initiated close wins over a later peer_eof; the connection keeps serving
            // (the stop reply must still be written) until the daemon tears it down.
            _ = closing.changed(), if !closing_noted => {
                closing_noted = true;
                close.note("shutdown", outbound.queued());
            }
            _ = disconnected.changed() => break Ok(()),
            // The writer exited (write timeout, socket error): its half of the socket is gone, so
            // the peer already reads EOF. End the whole connection and release its subscriptions.
            () = outbound.closed() => {
                close.note("outbound_closed", 0);
                break Ok(());
            }
            () = tokio::time::sleep_until(ceremony_deadline(ceremony.as_ref())), if ceremony_pending(ceremony.as_ref()) => {
                if let Some(pending) = ceremony.as_mut() {
                    pending.expire();
                }
            },
            frame = frames.recv(), if requests.len() < 64 => {
                let step = admit_frame(
                    frame,
                    &mut AdmitState {
                        supervisor: &supervisor,
                        host_credentials: &host_credentials,
                        ceremony: &mut ceremony,
                        recovery: &mut recovery,
                        disconnected: &mut disconnected,
                        secrets: &secrets,
                        outbound: &outbound,
                        inflight: &mut inflight,
                        connection: &mut connection,
                        requests: &mut requests,
                    },
                )
                .await?;
                if let Admit::Done(done) = step {
                    break done;
                }
            }
            Some(finished) = requests.join_next(), if !requests.is_empty() => {
                if let Some(error) = task_error(finished, &mut inflight) {
                    break Err(error);
                }
            }
        }
    };
    match &result {
        Ok(()) => close.note("peer_eof", outbound.queued()),
        Err(_) => close.note("connection_error", outbound.queued()),
    }
    finish_connection(credential_input, requests, &supervisor, id, reader_task, writer_task).await;
    result
}

/// Per-frame socket write deadline for a peer that stops reading.
const WRITE_DEADLINE: Duration = Duration::from_secs(10);
/// Deadline once a subscription on the connection was lagged: the peer is known to be slow, so
/// the queued `stream.lagged` notice gets longer to drain. A fully blocked socket still closes
/// without a notice.
const LAGGED_WRITE_DEADLINE: Duration = Duration::from_secs(60);

/// First recorded reason a connection ended, and the frames still queued at that moment.
#[derive(Default)]
struct CloseState {
    first: std::cell::Cell<Option<(&'static str, usize)>>,
}

impl CloseState {
    fn note(&self, reason: &'static str, queued: usize) {
        if self.first.get().is_none() {
            self.first.set(Some((reason, queued)));
        }
    }
}

/// Logs exactly one structured line when a local-bus connection ends, including when the
/// connection task is aborted by daemon shutdown.
struct CloseLog {
    id: u64,
    state: Rc<CloseState>,
}

impl Drop for CloseLog {
    fn drop(&mut self) {
        let (reason, queued) = self.state.first.get().unwrap_or(("shutdown", 0));
        if matches!(reason, "peer_eof" | "shutdown") {
            tracing::info!(target: "ramflux_sdk::bus", connection_id = self.id, reason, queued, "local bus connection closed");
        } else {
            tracing::warn!(target: "ramflux_sdk::bus", connection_id = self.id, reason, queued, "local bus connection closed");
        }
    }
}

/// Socket write with a deadline that grows once the peer was lagged; records why it failed.
async fn bounded_write<F>(
    write: F,
    receiver: &super::outbound::Receiver,
    close: &CloseState,
) -> Result<(), SdkError>
where
    F: Future<Output = Result<(), SdkError>>,
{
    tokio::pin!(write);
    let outcome = match tokio::time::timeout(WRITE_DEADLINE, &mut write).await {
        Ok(done) => Some(done),
        Err(_) if receiver.lag_signaled() => {
            tokio::time::timeout(LAGGED_WRITE_DEADLINE.saturating_sub(WRITE_DEADLINE), &mut write)
                .await
                .ok()
        }
        Err(_) => None,
    };
    match outcome {
        Some(Ok(())) => Ok(()),
        Some(Err(error)) => {
            close.note("write_error", receiver.queued());
            Err(error)
        }
        None => {
            close.note("write_timeout", receiver.queued());
            Err(closed())
        }
    }
}

async fn finish_connection(
    credential_input: super::credentials::ConnectionInput,
    mut requests: JoinSet<(String, Result<(), SdkError>)>,
    supervisor: &Rc<Supervisor>,
    id: u64,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<Result<(), SdkError>>,
) {
    credential_input.close();
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    supervisor.disconnect(id);
    reader_task.abort();
    let _ = reader_task.await;
    writer_task.abort();
    let _ = writer_task.await;
}

enum Admit {
    Stay,
    Done(Result<(), SdkError>),
}

struct SecretResponse {
    bytes: zeroize::Zeroizing<Vec<u8>>,
    access: Option<super::app_lock_fence::Token>,
    refusal: LocalBusFrame,
}
struct AdmitState<'a> {
    supervisor: &'a Rc<Supervisor>,
    host_credentials:
        &'a Arc<crate::custody::pairing::private_credential::PrivateCredentialChannel>,
    ceremony: &'a mut Option<crate::custody::CreationCeremony>,
    recovery: &'a mut Option<crate::custody::RecoveryCeremony>,
    disconnected: &'a mut watch::Receiver<bool>,
    secrets: &'a mpsc::Sender<SecretResponse>,
    outbound: &'a super::outbound::LocalBusOutbound,
    inflight: &'a mut BTreeSet<String>,
    connection: &'a mut LocalBusConnectionState,
    requests: &'a mut JoinSet<(String, Result<(), SdkError>)>,
}

fn ceremony_pending(ceremony: Option<&crate::custody::CreationCeremony>) -> bool {
    ceremony.is_some_and(|pending| !pending.is_expired())
}

fn ceremony_deadline(ceremony: Option<&crate::custody::CreationCeremony>) -> tokio::time::Instant {
    ceremony.map_or_else(
        || tokio::time::Instant::now() + std::time::Duration::from_secs(3600),
        |pending| pending.deadline().into(),
    )
}

fn task_error(
    finished: Result<(String, Result<(), SdkError>), tokio::task::JoinError>,
    inflight: &mut BTreeSet<String>,
) -> Option<SdkError> {
    match finished {
        Ok((id, Ok(()))) => {
            inflight.remove(&id);
            None
        }
        Ok((id, Err(error))) => {
            inflight.remove(&id);
            Some(error)
        }
        Err(error) => Some(SdkError::LocalBus(format!("request task failed: {error}"))),
    }
}

async fn admit_frame(
    frame: Option<Result<super::custody_setup::Incoming, SdkError>>,
    state: &mut AdmitState<'_>,
) -> Result<Admit, SdkError> {
    let mut incoming = match frame {
        None => return Ok(Admit::Done(Ok(()))),
        Some(Ok(request)) => request,
        Some(Err(SdkError::Io(error)))
            if matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            return Ok(Admit::Done(Ok(())));
        }
        Some(Err(error)) => return Ok(Admit::Done(Err(error))),
    };
    let source = incoming.frame()?;
    let access = if state
        .supervisor
        .app_fences
        .open_for(&source.method, source.account_id.as_deref())?
    {
        None
    } else {
        Some(state.supervisor.app_fences.for_method(&source.method, source.account_id.as_deref())?)
    };
    let refusal = super::io::local_bus_error_unlogged(source, &super::app_lock_fence::locked());
    // The recovering connection receives `account.app_lock.changed` when recovery reopens the fence.
    let recovering =
        (source.method == "account.recover.begin").then(|| source.account_id.clone()).flatten();
    if let Some(bytes) = local_method(
        &mut incoming,
        state.supervisor,
        state.host_credentials,
        state.ceremony,
        state.recovery,
        state.disconnected,
    )
    .await?
    {
        if let Some(id) = &recovering {
            state.supervisor.attach_app_control(state.connection.connection_id, id);
        }
        tokio::time::timeout(
            Duration::from_secs(10),
            state.secrets.send(SecretResponse { bytes, access, refusal }),
        )
        .await
        .map_err(|_| closed())?
        .map_err(|_| closed())?;
        return Ok(Admit::Stay);
    }
    if super::agent_methods::handles(&incoming.frame()?.method) {
        return spawn_agent_method(incoming, state, access, refusal).await;
    }
    let mut request = incoming.take()?;
    if let Err(error) = super::requests::deadline(&request) {
        state.outbound.send(rejected_request(&mut request, &error)).await.map_err(|_| closed())?;
        return Ok(Admit::Stay);
    }
    if request.kind != LocalBusFrameKind::Request {
        let error = SdkError::LocalBus("expected request frame".to_owned());
        state.outbound.send(rejected_request(&mut request, &error)).await.map_err(|_| closed())?;
        return Ok(Admit::Stay);
    }
    if !state.inflight.insert(request.request_id.clone()) {
        let error = SdkError::LocalBus("duplicate in-flight request_id".to_owned());
        state.outbound.send(rejected_request(&mut request, &error)).await.map_err(|_| closed())?;
        return Ok(Admit::Stay);
    }
    if subscription_method(&request.method) {
        if let Err(error) =
            configure_subscription(state.supervisor, state.connection, &request).await
        {
            state
                .outbound
                .send(rejected_request(&mut request, &error))
                .await
                .map_err(|_| closed())?;
        }
        state.inflight.remove(&request.request_id);
        return Ok(Admit::Stay);
    }
    let mut context = state.connection.clone();
    context.pending_events.clear();
    context.outbound =
        context.outbound.for_account(request.account_id.as_deref()).for_request(&request)?;
    state.requests.spawn_local(super::requests::respond(
        request,
        Rc::clone(state.supervisor),
        context,
    ));
    Ok(Admit::Stay)
}

async fn spawn_agent_method(
    mut incoming: super::custody_setup::Incoming,
    state: &mut AdmitState<'_>,
    access: Option<super::app_lock_fence::Token>,
    refusal: LocalBusFrame,
) -> Result<Admit, SdkError> {
    let id = incoming.frame()?.request_id.clone();
    if !state.inflight.insert(id.clone()) {
        let mut request = incoming.take()?;
        let error = SdkError::LocalBus("duplicate in-flight request_id".to_owned());
        state.outbound.send(rejected_request(&mut request, &error)).await.map_err(|_| closed())?;
        return Ok(Admit::Stay);
    }
    let supervisor = Rc::clone(state.supervisor);
    let secrets = state.secrets.clone();
    state.requests.spawn_local(async move {
        let result = async {
            let bytes = super::agent_methods::respond(incoming.frame()?, &supervisor).await?;
            tokio::time::timeout(
                Duration::from_secs(10),
                secrets.send(SecretResponse { bytes, access, refusal }),
            )
            .await
            .map_err(|_| closed())?
            .map_err(|_| closed())
        }
        .await;
        (id, result)
    });
    Ok(Admit::Stay)
}

async fn local_method(
    incoming: &mut super::custody_setup::Incoming,
    supervisor: &Rc<Supervisor>,
    channel: &Arc<crate::custody::pairing::private_credential::PrivateCredentialChannel>,
    ceremony: &mut Option<crate::custody::CreationCeremony>,
    recovery: &mut Option<crate::custody::RecoveryCeremony>,
    disconnected: &mut watch::Receiver<bool>,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, SdkError> {
    if let Err(error) = supervisor.admit_app_access(incoming.frame()?) {
        let response = super::io::local_bus_error(incoming.frame()?, &error);
        return Ok(Some(zeroize::Zeroizing::new(super::io::encode_local_bus_frame(&response)?)));
    }
    let method = incoming.frame()?.method.clone();
    if method == "agent.host.manage" {
        return Ok(Some(
            super::host_manage::respond(incoming, Arc::clone(channel), supervisor).await?,
        ));
    }
    if method == "aura.host.manage" {
        return Ok(Some(super::aura_manage::respond(incoming).await?));
    }
    if super::custody_setup::handles(&method) {
        return Ok(Some(
            custody_response(incoming, supervisor, ceremony, recovery, disconnected).await?,
        ));
    }
    Ok(None)
}

struct RequestReader {
    task: tokio::task::JoinHandle<()>,
    frames: mpsc::Receiver<Result<super::custody_setup::Incoming, SdkError>>,
    disconnected: watch::Receiver<bool>,
}
fn spawn_request_reader<R: tokio::io::AsyncRead + Unpin + 'static>(
    reader: R,
    credentials: Arc<crate::custody::pairing::private_credential::PrivateCredentialChannel>,
    connection: u64,
) -> RequestReader {
    let (incoming, frames) = mpsc::channel(64);
    let (disconnect, disconnected) = watch::channel(false);
    let task = tokio::task::spawn_local(read_requests(
        reader,
        credentials,
        connection,
        incoming,
        disconnect,
    ));
    RequestReader { task, frames, disconnected }
}

async fn read_requests<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    reader_credentials: Arc<crate::custody::pairing::private_credential::PrivateCredentialChannel>,
    id: u64,
    incoming: mpsc::Sender<Result<super::custody_setup::Incoming, SdkError>>,
    disconnect: watch::Sender<bool>,
) {
    loop {
        let frame = match super::credentials::read_frame(&mut reader, &reader_credentials, id).await
        {
            Ok(None) => continue,
            Ok(Some(frame)) => Ok(super::custody_setup::Incoming::new(frame)),
            Err(error) => Err(error),
        };
        let failed = frame.is_err();
        if incoming.try_send(frame).is_err() || failed {
            break;
        }
    }
    reader_credentials.close();
    let _ = disconnect.send(true);
}

async fn custody_response(
    incoming: &mut super::custody_setup::Incoming,
    supervisor: &Supervisor,
    ceremony: &mut Option<crate::custody::CreationCeremony>,
    recovery: &mut Option<crate::custody::RecoveryCeremony>,
    disconnected: &mut watch::Receiver<bool>,
) -> Result<zeroize::Zeroizing<Vec<u8>>, SdkError> {
    let frame = incoming.frame()?;
    if frame.method.starts_with("account.recover.") {
        return super::recovery::respond(frame, supervisor, recovery, disconnected).await;
    }
    if frame.method == "account.create.confirm" {
        return super::creation_confirm::respond(frame, supervisor, ceremony, disconnected).await;
    }
    let lease = supervisor.root_lease.borrow().clone();
    super::custody_setup::respond(frame, &supervisor.config, ceremony, lease).await
}

fn subscription_method(method: &str) -> bool {
    matches!(method, "bus.subscribe" | "subscription.open")
        || (cfg!(feature = "c-abi") && method == "subscription.close")
}

/// A refused open must not leave the attended mark behind: the mark is set before the
/// account is validated, and a stale mark makes other accounts' app-lock calls unauthorized.
pub(super) async fn configure_subscription(
    supervisor: &Supervisor,
    connection: &mut LocalBusConnectionState,
    request: &LocalBusFrame,
) -> Result<(), SdkError> {
    let previous = connection.attended_account_id.clone();
    let previous_outbound = connection.outbound.clone();
    let was_daemon_attended =
        supervisor.daemon_attended.borrow().contains(&connection.connection_id);
    let result = open_subscription(supervisor, connection, request).await;
    if result.is_err() && request.method != "subscription.close" {
        if previous.is_none() {
            supervisor.forget_attended(connection.connection_id);
        }
        connection.attended_account_id = previous;
        connection.outbound = previous_outbound;
        if was_daemon_attended {
            supervisor.daemon_attended.borrow_mut().insert(connection.connection_id);
        } else {
            supervisor.daemon_attended.borrow_mut().remove(&connection.connection_id);
        }
    }
    result
}

async fn open_subscription(
    supervisor: &Supervisor,
    connection: &mut LocalBusConnectionState,
    request: &LocalBusFrame,
) -> Result<(), SdkError> {
    #[cfg(feature = "c-abi")]
    if request.method == "subscription.close" {
        supervisor.close_account_subscription(connection.connection_id);
        connection.topics.clear();
        connection.attended_account_id = None;
        connection
            .outbound
            .send(local_bus_response(request, serde_json::json!({"subscribed":false})))
            .await
            .map_err(|_| closed())?;
        return Ok(());
    }
    supervisor.admit_app_access(request)?;
    if let Some(id) = &request.account_id {
        supervisor.attach_app_control(connection.connection_id, id);
    }
    supervisor
        .stream_accounts
        .borrow_mut()
        .insert(connection.connection_id, request.account_id.clone());
    connection.outbound = connection.outbound.subscribe(request.account_id.clone())?;
    supervisor.controls.borrow_mut().insert(connection.connection_id, connection.outbound.clone());
    if request.body.get("attended_frontend").and_then(serde_json::Value::as_bool).unwrap_or(false) {
        connection.attended_account_id.clone_from(&request.account_id);
    } else {
        connection.attended_account_id = None;
    }
    // A previous daemon subscription cannot authorize an account/agent subscription.
    supervisor.daemon_attended.borrow_mut().remove(&connection.connection_id);
    if request.account_id.is_some() {
        supervisor.backup_subscription_access(request, connection)?;
    }
    if super::pairing::events::requested(request) {
        return supervisor.subscribe_pairing_stream(request.clone(), connection).await;
    }
    if request.account_id.is_none() {
        return supervisor.subscribe_backup_stream(request.clone(), connection).await;
    }
    if request.method == "bus.subscribe" {
        return supervisor.subscribe_stream(request.clone(), connection).await;
    }
    let body: LocalBusSubscriptionOpenRequest = serde_json::from_value(request.body.clone())?;
    // Every account stream follows group events in journal order. Transient topics
    // keep their separate live router so account start-up can publish.
    let journal = open_named_journal(supervisor, connection, request, &body.topics).await?;
    if matches!(journal, super::supervisor::OpenJournal::Resync) {
        supervisor.clear_stream(connection.connection_id);
        return Ok(());
    }
    connection.outbound = connection
        .outbound
        .clone()
        .with_group_journal(matches!(journal, super::supervisor::OpenJournal::Ready(_)));
    connection.topics.extend(body.topics);
    if let Some(account) = request.account_id.clone() {
        supervisor.subscribe(connection, account);
    }
    connection
        .outbound
        .send(local_bus_response(request, serde_json::json!({"subscribed": true})))
        .await
        .map_err(|_| closed())?;
    if let super::supervisor::OpenJournal::Ready(follow) = journal {
        supervisor
            .install_stream(connection.connection_id, super::subscription::spawn_tail(*follow));
    }
    supervisor.controls.borrow_mut().insert(connection.connection_id, connection.outbound.clone());
    Ok(())
}

/// Journal replay is `bus.subscribe`. Live event names stay on the ephemeral router.
async fn open_named_journal(
    supervisor: &Supervisor,
    connection: &LocalBusConnectionState,
    request: &LocalBusFrame,
    topics: &[String],
) -> Result<super::supervisor::OpenJournal, SdkError> {
    if request.account_id.is_none() && !asks_for_journal(topics) {
        return Ok(super::supervisor::OpenJournal::Unavailable);
    }
    let opened = supervisor.prepare_open_journal(request, connection).await?;
    if matches!(opened, super::supervisor::OpenJournal::Unavailable)
        && topics.iter().any(|topic| topic == crate::backup::BACKUP_JOB_TOPIC)
    {
        return Err(super::backup_jobs::refusal("account_locked"));
    }
    // A wildcard before the account reader exists would otherwise acknowledge and deliver nothing.
    if matches!(opened, super::supervisor::OpenJournal::Unavailable)
        && topics.iter().any(|topic| topic == "*")
    {
        return Err(SdkError::LocalBus("unsupported reader request".to_owned()));
    }
    Ok(opened)
}

fn asks_for_journal(topics: &[String]) -> bool {
    topics.iter().any(|topic| !topic.is_empty() && !ephemeral_subscription_topic(topic))
}

/// Topics the subscription router delivers without reading the account journal.
fn ephemeral_subscription_topic(topic: &str) -> bool {
    matches!(
        topic,
        "state.changed"
            | "account.restore.finished"
            | "device.notifications.cleared"
            | ramflux_protocol::message::TRANSIENT_TOPIC
    )
}

fn rejected_request(request: &mut LocalBusFrame, error: &SdkError) -> LocalBusFrame {
    let response = local_bus_error(request, error);
    super::secrets::wipe(&mut request.body);
    response
}

fn closed() -> SdkError {
    SdkError::LocalBus("local bus connection closed".to_owned())
}

struct ConnectionTasks {
    reader: tokio::task::AbortHandle,
    writer: tokio::task::AbortHandle,
}
impl Drop for ConnectionTasks {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

struct WriterStopped {
    supervisor: Rc<Supervisor>,
    connection: u64,
}
impl Drop for WriterStopped {
    fn drop(&mut self) {
        self.supervisor.finish_stop_connection(self.connection);
    }
}

async fn write_responses<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut receiver: super::outbound::Receiver,
    mut secret_receiver: mpsc::Receiver<SecretResponse>,
    supervisor: Rc<Supervisor>,
    id: u64,
    close: Rc<CloseState>,
) -> Result<(), SdkError> {
    let _lifetime = WriterStopped { supervisor: Rc::clone(&supervisor), connection: id };
    loop {
        let frame = tokio::select! {
            bytes = secret_receiver.recv() => {
                let Some(mut response) = bytes else { break; };
                let _delivery = Arc::clone(&supervisor.app_fences.delivery).read_owned().await;
                if response.access.as_ref().is_some_and(|access| access.check().is_err()) {
                    crate::diag::events::bus_failure(
                        &response.refusal.method,
                        response.refusal.trace_id.as_deref(),
                        &super::app_lock_fence::locked(),
                    );
                    response.bytes = zeroize::Zeroizing::new(super::io::encode_local_bus_frame(&response.refusal)?);
                }
                bounded_write(super::io::write_encoded_local_bus_frame(&mut writer, &response.bytes), &receiver, &close).await?;
                continue;
            }
            frame = receiver.recv() => frame,
        };
        let Some(mut frame) = frame else {
            close.note("outbound_closed", 0);
            break;
        };
        let _delivery = Arc::clone(&supervisor.app_fences.delivery).read_owned().await;
        if let Some(access) = &frame.access
            && access.check().is_err()
        {
            super::secrets::wipe(&mut frame.frame.body);
            frame.frame = if frame.frame.kind == LocalBusFrameKind::Event {
                super::subscription::access_revoked(&frame.frame)
            } else {
                super::io::local_bus_error(&frame.frame, &super::app_lock_fence::locked())
            };
            frame.access = None;
        }
        if frame.frame.method == "search.query" && frame.frame.ok == Some(true) {
            let encoded = (|| -> Result<zeroize::Zeroizing<Vec<u8>>, SdkError> {
                let completion = supervisor.resolve_search_completion(&frame.frame, id)?;
                frame.frame.body = serde_json::to_value(completion.take()?)?;
                let encoded = super::io::encode_local_bus_frame(&frame.frame);
                super::secrets::wipe(&mut frame.frame.body);
                let encoded = zeroize::Zeroizing::new(encoded?);
                completion.check_current()?;
                Ok(encoded)
            })();
            match encoded {
                Ok(bytes) => {
                    bounded_write(
                        super::io::write_encoded_local_bus_frame(&mut writer, &bytes),
                        &receiver,
                        &close,
                    )
                    .await?;
                }
                Err(error) => {
                    frame.frame = super::io::local_bus_error(&frame.frame, &error);
                    bounded_write(
                        write_local_bus_frame(&mut writer, &frame.frame),
                        &receiver,
                        &close,
                    )
                    .await?;
                }
            }
            continue;
        }
        if crate::search::capability::is_method(&frame.frame.method) {
            let encoded = super::io::encode_local_bus_frame(&frame.frame);
            super::secrets::wipe(&mut frame.frame.body);
            let encoded = zeroize::Zeroizing::new(encoded?);
            bounded_write(
                super::io::write_encoded_local_bus_frame(&mut writer, &encoded),
                &receiver,
                &close,
            )
            .await?;
            continue;
        }
        bounded_write(super::outbound::write(&mut writer, &frame), &receiver, &close).await?;
        if frame.frame.method == "daemon.stop" {
            supervisor.finish_stop_response(id, &frame.frame.request_id);
        }
    }
    Ok(())
}

#[cfg(test)]
mod non_unix_seam {
    use super::accept;
    use crate::platform::listener::{BusListener, StubListener};
    use crate::prelude::*;

    #[test]
    fn core_compiles_against_a_non_unix_listener() {
        fn core_accept<L: BusListener>(
            listener: L,
            owner: crate::platform::listener::PeerCred,
            supervisor: Rc<crate::bus::supervisor::Supervisor>,
            shutdown: watch::Receiver<bool>,
        ) -> impl Future<Output = Result<(), SdkError>> {
            accept(listener, owner, supervisor, shutdown)
        }
        fn core_socket<L: BusListener>(
            listener: &L,
        ) -> Result<Option<super::super::socket::SocketFile>, SdkError> {
            super::super::socket::SocketFile::new(listener)
        }
        let _ = core_accept::<StubListener>;
        let _ = core_socket::<StubListener>;
    }

    /// Fails every accept with `EMFILE`; the third failure also asks the daemon to stop.
    #[cfg(unix)]
    struct ExhaustedListener {
        supervisor: Rc<crate::bus::supervisor::Supervisor>,
        calls: Rc<std::cell::Cell<u32>>,
    }

    #[cfg(unix)]
    impl BusListener for ExhaustedListener {
        type Stream = crate::platform::listener::StubStream;

        fn bind(_path: &std::path::Path) -> Result<Self, SdkError> {
            Err(SdkError::LocalBus("test: ExhaustedListener is constructed directly".to_owned()))
        }

        fn owner(&self) -> Result<crate::platform::listener::PeerCred, SdkError> {
            StubListener.owner()
        }

        /// Counts polled accepts only: `select!` also builds the future of a disabled branch.
        /// The yield stands in for the socket wait of a real accept.
        async fn accept(&self) -> std::io::Result<Self::Stream> {
            let calls = self.calls.get() + 1;
            self.calls.set(calls);
            if calls == 3 {
                self.supervisor.request_stop();
            }
            tokio::task::yield_now().await;
            Err(std::io::Error::from_raw_os_error(rustix::io::Errno::MFILE.raw_os_error()))
        }

        fn endpoint(&self) -> Result<Option<crate::platform::listener::EndpointId>, SdkError> {
            Ok(None)
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn accept_loop_survives_descriptor_exhaustion_and_still_stops()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = crate::custody::tests::Root::new()?;
        let supervisor = crate::bus::supervisor::Supervisor::new(LocalBusConfig::new(
            root.0.join("bus.sock"),
            &root.0,
        ))?;
        let calls = Rc::new(std::cell::Cell::new(0));
        let listener =
            ExhaustedListener { supervisor: Rc::clone(&supervisor), calls: Rc::clone(&calls) };
        let owner = listener.owner()?;
        let (_shutdown, receiver) = watch::channel(false);
        let local = tokio::task::LocalSet::new();
        let looped = local.run_until(accept(listener, owner, supervisor, receiver));
        let result = tokio::time::timeout(Duration::from_secs(10), Box::pin(looped))
            .await
            .map_err(|_| "accept loop did not honour the stop request")?;
        assert!(result.is_ok(), "EMFILE must not end the accept loop with an error: {result:?}");
        assert_eq!(calls.get(), 3, "the loop retried accept until the stop request");
        Ok(())
    }
}
