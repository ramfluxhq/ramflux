// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Private Unix socket, independent reader/ack loop and stable inbound request retry.
use super::{
    diagnostics::Diagnostics,
    engine::attach,
    objects::Objects,
    outbox::Journal,
    peers::{self, Peers},
    reactions::{self, Reactions},
    wire::{self, Frame, Id},
};
use crate::{BridgeAuthorization, BridgeConfig, Error, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{UnixStream, unix::OwnedWriteHalf},
};

/// Required peer contract; host request capabilities describe a different direction.
pub(super) const REQUIRED_PEER_CAPABILITIES: [&str; 8] = [
    "bridge_v1",
    "bridge_multi_account_v1",
    "bridge_reply_attachment_v1",
    "bridge_attachment_verify_v1",
    "bridge_named_agent_v1",
    "bridge_object_ref_v1",
    "bridge_approval_outcome_v1",
    "bridge_agent_runtime_v1",
];
const HOST_CAPABILITIES: [&str; 8] = [
    "bridge_v1",
    "bridge_object_ref_v1",
    "turn_status_provider_waiting_v1",
    "bridge_unsolicited_turn_v1",
    "bridge_attachment_refused_v1",
    "bridge_group_roster_v1",
    "bridge_reply_mentions_v1",
    "bridge_reaction_v1",
];
pub(super) const OPTIONAL_PEER_CAPABILITIES: [&str; 5] = [
    "bridge_terminal_replay_v1",
    "bridge_admission_dedupe_v1",
    "bridge_client_ai_marker_v1",
    "bridge_durable_approvals_v1",
    "bridge_reply_replay_durable_v1",
];

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const PRE_RECOVERY_ORPHAN_GRACE: Duration = Duration::from_secs(10);
enum PendingKind {
    Hello,
    Barrier,
    Ping,
    Input(String),
    Decision(String),
    Cancel(String),
    Relay(String),
    Lifecycle { key: String, deletes: bool },
}
struct Pending {
    kind: PendingKind,
    began: Instant,
}

const fn rfd_transient(error: &Error) -> bool {
    matches!(
        error,
        Error::Bus | Error::Resync | Error::AccountRestorePending | Error::RateLimited { .. }
    )
}

pub(super) async fn run(
    config: BridgeConfig,
    account: String,
    journal: Arc<Journal>,
    objects: Arc<Objects>,
) {
    // A previous host may have just exited; PRX retains its connection slot for up to 1s.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut failures = 0_u32;
    let mut number = 0_u64;
    let mut diagnostics = Diagnostics::default();
    loop {
        diagnostics.tick(&journal);
        let began = Instant::now();
        let result =
            session(&config, &account, &journal, &objects, &mut number, &mut diagnostics).await;
        match result {
            Err(Error::Storage) => {
                journal.fail(0);
                return;
            }
            Err(Error::BridgeRefused { code }) => {
                journal.fail(code);
                return;
            }
            Err(Error::EngineRejected | Error::Limit) => {
                journal.fail(-32600);
                return;
            }
            _ => {}
        }
        if !matches!(result, Err(ref error) if rfd_transient(error))
            && journal.disconnected().is_err()
        {
            journal.fail(0);
            return;
        }
        if began.elapsed() >= Duration::from_secs(60) {
            failures = 0;
        }
        let delay = Duration::from_secs((1_u64 << failures.min(6)).min(60));
        failures = failures.saturating_add(1);
        eprintln!("agent bridge disconnected; retry in {}s", delay.as_secs());
        tokio::time::sleep(delay).await;
    }
}

async fn connect(path: &Path) -> Result<UnixStream> {
    let parent = path.parent().ok_or(Error::Config)?;
    let directory = std::fs::symlink_metadata(parent).map_err(|_| Error::EngineUnavailable)?;
    let socket = std::fs::symlink_metadata(path).map_err(|_| Error::EngineUnavailable)?;
    let uid = rustix::process::geteuid().as_raw();
    if !directory.is_dir()
        || directory.uid() != uid
        || directory.mode() & 0o777 != 0o700
        || !socket.file_type().is_socket()
        || socket.uid() != uid
        || socket.mode() & 0o777 != 0o600
    {
        return Err(Error::BridgeRefused { code: -32006 });
    }
    let stream = UnixStream::connect(path).await.map_err(|_| Error::EngineUnavailable)?;
    if stream.peer_cred().map_err(|_| Error::EngineUnavailable)?.uid() != uid {
        return Err(Error::BridgeRefused { code: -32006 });
    }
    let current = std::fs::symlink_metadata(path).map_err(|_| Error::EngineUnavailable)?;
    if current.ino() != socket.ino() || current.dev() != socket.dev() {
        return Err(Error::EngineUnavailable);
    }
    Ok(stream)
}

async fn write(writer: &mut OwnedWriteHalf, value: &Value) -> Result<()> {
    #[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
    super::tap::record("host_to_prx", value)?;
    let mut bytes = serde_json::to_vec(value).map_err(|_| Error::State)?;
    bytes.push(b'\n');
    tokio::time::timeout(Duration::from_secs(5), writer.write_all(&bytes))
        .await
        .map_err(|_| Error::EngineTimeout)?
        .map_err(|_| Error::EngineUnavailable)
}
async fn request(
    writer: &mut OwnedWriteHalf,
    number: &mut u64,
    pending: &mut BTreeMap<String, Pending>,
    method: &str,
    params: Value,
    kind: PendingKind,
) -> Result<()> {
    *number = number.checked_add(1).ok_or(Error::Limit)?;
    let id = format!("rf-{number}");
    write(writer, &wire::request(&Id::String(id.clone()), method, params)).await?;
    #[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
    if method == "inbound.message" {
        super::tap::crash("after_input_write");
    }
    pending.insert(id, Pending { kind, began: Instant::now() });
    Ok(())
}

async fn answer(writer: &mut OwnedWriteHalf, id: &Id, diagnostics: &mut Diagnostics) -> Result<()> {
    write(writer, &wire::answer(id, None)).await?;
    diagnostics.answered(id);
    Ok(())
}

async fn prepare_incoming(
    journal: &Arc<Journal>,
    frame: &Frame,
    writer: &mut OwnedWriteHalf,
    diagnostics: &mut Diagnostics,
    peers: &mut Peers,
    reactions: &mut Reactions,
) -> Result<bool> {
    let Some(method) = frame.method.as_deref() else {
        return Ok(true);
    };
    if method == peers::METHOD {
        if let Some(refused) = peers.start(journal, frame) {
            write(writer, &refused).await?;
            diagnostics.answered(&frame.id);
        }
        return Ok(false);
    }
    if reactions::handles(method) {
        if let Some(immediate) = reactions.start(journal, frame) {
            write(writer, &immediate).await?;
            diagnostics.answered(&frame.id);
        }
        return Ok(false);
    }
    let params = frame.params.as_ref().ok_or(Error::EngineRejected)?;
    if (super::unsolicited::handles(method)
        || matches!(method, "approval.request" | "approval.resolved"))
        && journal.snapshot()?.context_scope(params)?
    {
        // Even a peer frame racing the receipt cannot turn context into activity or output.
        write(writer, &wire::answer(&frame.id, Some(-32602))).await?;
        diagnostics.answered(&frame.id);
        return Ok(false);
    }
    let late = (method.starts_with("reply.")
        || matches!(method, "tool.event" | "attachment.refused"))
        && journal.snapshot()?.closed(params).unwrap_or(false);
    if late {
        super::unsolicited::log_frame(method, params, "duplicate", "other");
        let code = (method == "reply.attachment").then_some(-32602);
        write(writer, &wire::answer(&frame.id, code)).await?;
        diagnostics.answered(&frame.id);
        return Ok(false);
    }
    let admitted = super::unsolicited::admit(journal, method, params).await;
    match admitted.and_then(|()| super::mentions::check(journal, method, params)) {
        Ok(()) => Ok(true),
        Err(error) if rfd_transient(&error) => {
            write(writer, &wire::answer(&frame.id, Some(-32603))).await?;
            diagnostics.answered(&frame.id);
            Ok(false)
        }
        Err(Error::Unauthorized | Error::EngineRejected | Error::Limit) => {
            write(writer, &wire::answer(&frame.id, Some(-32602))).await?;
            diagnostics.answered(&frame.id);
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

async fn session(
    config: &BridgeConfig,
    account: &str,
    journal: &Arc<Journal>,
    objects: &Objects,
    number: &mut u64,
    diagnostics: &mut Diagnostics,
) -> Result<()> {
    objects.validate()?;
    journal.files.peer_waiting();
    journal.update(|state| {
        state.peer_features.clear();
        state.in_flight_reactions.clear();
        Ok(())
    })?;
    let object_dir = objects.path().to_str().ok_or(Error::Config)?;
    let stream = connect(&config.socket).await?;
    diagnostics.connected();
    let (read, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read);
    let mut partial = wire::Reader::default();
    let (file_tx, mut file_rx) = tokio::sync::mpsc::channel::<attach::Completion>(2);
    let mut peers = Peers::default();
    let mut reactions = Reactions::default();
    let mut pending = BTreeMap::new();
    let mut ready = false;
    let mut ready_at: Option<Instant> = None;
    let mut last_ping = Instant::now();
    let authorization = match config.authorization {
        BridgeAuthorization::Full => "full",
        BridgeAuthorization::Supervised => "supervised",
    };
    request(&mut writer, number, &mut pending, "bridge.hello", json!({"protocol_version":"1","agent_account_id":account,"capabilities":HOST_CAPABILITIES,"authorization":authorization,"object_dir":object_dir}), PendingKind::Hello).await?;
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            completion = file_rx.recv() => {
                let completion = completion.ok_or(Error::State)?;
                let result = match completion.result {
                    Ok(result) => json!({"jsonrpc":"2.0","id":completion.id,"result":result}),
                    Err(error) if attach::retryable(&error) || error.stops_host() => return Err(error),
                    Err(_) => wire::answer(&completion.id, Some(-32602)),
                };
                write(&mut writer, &result).await?;
                diagnostics.answered(&completion.id);
            }
            Some(done) = peers.next(), if !peers.is_empty() => {
                let (id, reply) = done?;
                write(&mut writer, &reply).await?;
                diagnostics.answered(&id);
            }
            Some(done) = reactions.next(), if !reactions.is_empty() => {
                let (id, reply) = done?;
                write(&mut writer, &reply).await?;
                diagnostics.answered(&id);
            }
            bytes = partial.read(&mut reader) => {
                let result = match bytes {
                    Ok(wire::ReadFrame::Normal(bytes)) => Frame::parse(&bytes),
                    Ok(wire::ReadFrame::Oversized(frame)) => {
                        handle_oversized_frame(journal, &frame, &mut writer, diagnostics, &mut pending).await?;
                        continue;
                    }
                    Err(error) => Err(error),
                };
                let mut frame = match result {
                    Ok(frame) => frame,
                    Err(error) => {
                        if let Error::BridgeRefused { code } = &error {
                            let _ = write(&mut writer, &wire::answer(&Id::Null, Some(*code))).await;
                        }
                        return Err(error);
                    }
                };
                #[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
                super::tap::record("prx_to_host", &frame.raw)?;
                if frame.method.is_some() { diagnostics.received(&frame.id, frame.params.as_ref().ok_or(Error::EngineRejected)?); }
                if !prepare_incoming(journal, &frame, &mut writer, diagnostics, &mut peers, &mut reactions).await? { continue; }
                if attach::dispatch(journal, &mut frame, &file_tx)? { continue; }
                if let Some(method) = frame.method.as_deref() {
                    incoming(&mut writer, journal, diagnostics, Call { id: &frame.id, method, params: frame.params.as_ref().ok_or(Error::EngineRejected)? }).await?;
                } else if response(frame, &mut writer, number, &mut pending, journal, config.authorization).await? {
                    ready = true;
                    ready_at = Some(Instant::now());
                }
            }
            _ = tick.tick() => {
                diagnostics.tick(journal);
                retire_expired_recovery_orphans(ready, ready_at, journal)?;
                if !partial.is_draining() && pending.values().any(|item| item.began.elapsed() >= REQUEST_TIMEOUT) { return Err(Error::EngineTimeout); }
                if ready && pending.len() < 16 {
                    send_approvals(&mut writer, number, &mut pending, journal).await?;
                    if pending.len() < 16 { send_input(&mut writer, number, &mut pending, journal, diagnostics).await?; }
                }
                if ready && pending.len() < 16 { send_lifecycle(&mut writer, number, &mut pending, journal).await?; }
                if ready && pending.len() < 16 { send_outbound(&mut writer, number, &mut pending, journal).await?; }
                if ready && last_ping.elapsed() >= Duration::from_secs(10) && pending.len() < 16 {
                    request(&mut writer, number, &mut pending, "bridge.ping", json!({}), PendingKind::Ping).await?;
                    last_ping = Instant::now();
                }
            }
        }
    }
}

async fn handle_oversized_frame(
    journal: &Arc<Journal>,
    frame: &super::wire_drain::OversizedRequest,
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    diagnostics: &mut Diagnostics,
    pending: &mut BTreeMap<String, Pending>,
) -> Result<()> {
    let params =
        json!({"conversation_id": frame.params.conversation_id, "turn_id": frame.params.turn_id});
    diagnostics.received(&frame.id, &params);
    if super::unsolicited::handles(&frame.method) {
        super::unsolicited::log_frame(&frame.method, &params, "refused", "other");
    }
    attach::refuse_oversized(journal, frame)?;
    let code = matches!(
        frame.method.as_str(),
        "reply.attachment" | peers::METHOD | "reply.react" | "reply.reaction"
    )
    .then_some(-32602);
    write(writer, &wire::answer(&frame.id, code)).await?;
    diagnostics.answered(&frame.id);
    // Host request watchdogs exclude time spent draining an oversized frame.
    for item in pending.values_mut() {
        item.began = Instant::now();
    }
    Ok(())
}

fn retire_expired_recovery_orphans(
    ready: bool,
    ready_at: Option<Instant>,
    journal: &Journal,
) -> Result<()> {
    if ready
        && ready_at.is_some_and(|at| at.elapsed() >= PRE_RECOVERY_ORPHAN_GRACE)
        && journal.has_pre_recovery_turns()?
    {
        let _ = journal.retire_silent_recovery_orphans()?;
    }
    Ok(())
}

async fn send_input(
    writer: &mut OwnedWriteHalf,
    number: &mut u64,
    pending: &mut BTreeMap<String, Pending>,
    journal: &Journal,
    diagnostics: &mut Diagnostics,
) -> Result<()> {
    let state = journal.snapshot()?;
    let retry = state.peer_features.contains("bridge_admission_dedupe_v1");
    let next = state
        .turns
        .iter()
        .filter(|(id, turn)| {
            !turn.accepted
                && !state.lifecycle.iter().any(|row| {
                    row.pending()
                        && row.deletes
                        && row.params["conversation_id"] == turn.conversation
                })
                && (!turn.forwarded || retry)
                && !turn.is_terminal()
                && !pending
                    .values()
                    .any(|item| matches!(&item.kind, PendingKind::Input(known) if known == *id))
        })
        .min_by_key(|(_, turn)| turn.ordinal);
    if let Some((id, turn)) = next {
        if !attach::input_ready(journal, id, &turn.request)? {
            return Ok(());
        }
        let claimed = journal.update(|state| {
            let Some(turn) = state.turns.get_mut(id) else { return Ok(false) };
            turn.forwarded = true;
            Ok(true)
        })?;
        if !claimed {
            // A tombstone or backlog eviction may retire the snapshot before this reservation.
            return Ok(());
        }
        request(
            writer,
            number,
            pending,
            "inbound.message",
            turn.request.clone(),
            PendingKind::Input(id.clone()),
        )
        .await?;
        diagnostics.forwarded(id.clone());
    }
    Ok(())
}
async fn send_lifecycle(
    writer: &mut OwnedWriteHalf,
    number: &mut u64,
    pending: &mut BTreeMap<String, Pending>,
    journal: &Journal,
) -> Result<()> {
    let next = journal.snapshot()?.lifecycle.into_iter().filter(|row| {
        row.pending()
            && !pending.values().any(|item| matches!(&item.kind, PendingKind::Lifecycle { key, .. } if key == &row.key))
    }).min_by_key(|row| row.ordinal);
    if let Some(row) = next {
        request(
            writer,
            number,
            pending,
            &row.method,
            row.params,
            PendingKind::Lifecycle { key: row.key, deletes: row.deletes },
        )
        .await?;
    }
    Ok(())
}
async fn send_outbound(
    writer: &mut OwnedWriteHalf,
    number: &mut u64,
    pending: &mut BTreeMap<String, Pending>,
    journal: &Journal,
) -> Result<()> {
    let Some((key, method, params)) = journal.next_outbound()? else { return Ok(()) };
    request(writer, number, pending, &method, params, PendingKind::Relay(key)).await
}
fn reject_input(journal: &Journal, id: &str) -> Result<()> {
    journal.update(|state| {
        if state.turns.get(id).is_some_and(super::outbox::Turn::context_input) {
            eprintln!("agent bridge context refused count=1");
            return state.retire_context(id);
        }
        if let Some(turn) = state.turns.get_mut(id) {
            turn.finish("invalid_input")?;
        }
        Ok(())
    })
}

struct Call<'a> {
    id: &'a Id,
    method: &'a str,
    params: &'a Value,
}
async fn incoming(
    writer: &mut OwnedWriteHalf,
    journal: &Journal,
    diagnostics: &mut Diagnostics,
    call: Call<'_>,
) -> Result<()> {
    let Call { id, method, params } = call;
    if !method.starts_with("reply.")
        && !matches!(
            method,
            "reply.text"
                | "reply.surface"
                | "reply.task_update"
                | "turn.status"
                | "reply.typing"
                | "tool.event"
                | "approval.request"
                | "approval.resolved"
                | "attachment.refused"
        )
    {
        super::unsolicited::log_unknown(journal, method, params);
        journal.refuse_reply(params)?;
        return answer(writer, id, diagnostics).await;
    }
    if method.starts_with("reply.")
        && !matches!(method, "reply.text" | "reply.surface" | "reply.typing" | "reply.task_update")
    {
        super::unsolicited::log_unknown(journal, method, params);
        journal.refuse_reply(params)?;
        return answer(writer, id, diagnostics).await;
    }
    match journal.receive_request(id, method, params) {
        Ok(()) => {
            #[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
            if method == "reply.text" && params.get("final") == Some(&Value::Bool(true)) {
                super::tap::crash("before_reply_ack");
            }
            answer(writer, id, diagnostics).await?;
        }
        Err(Error::Storage) => return Err(Error::Storage),
        Err(_) => {
            super::unsolicited::log_unknown(journal, method, params);
            if method != "approval.resolved" {
                journal.refuse_reply(params)?;
            }
            return answer(writer, id, diagnostics).await;
        }
    }

    // Persist first, acknowledge transport, then expose the card update to the runner.
    journal.release_approval_outcomes()?;
    Ok(())
}

fn validate_hello(body: &Value, authorization: BridgeAuthorization) -> Result<()> {
    if body.get("ok") != Some(&Value::Bool(true))
        || body.get("prx_version").and_then(Value::as_str).is_none()
        || !matches!(
            body.get("effective_autonomy").and_then(Value::as_str),
            Some("full" | "supervised")
        )
    {
        return Err(Error::EngineRejected);
    }
    if authorization == BridgeAuthorization::Supervised
        && body.get("authorization").and_then(Value::as_str) == Some("full")
    {
        return Err(Error::Unauthorized);
    }
    if body.get("capabilities").and_then(Value::as_array).is_none_or(|items| {
        !items.iter().all(Value::is_string)
            || !REQUIRED_PEER_CAPABILITIES
                .iter()
                .all(|name| items.iter().any(|value| value.as_str() == Some(*name)))
    }) {
        return Err(Error::EngineRejected);
    }
    Ok(())
}

fn error_response(journal: &Journal, kind: &PendingKind, error: wire::RpcError) -> Result<bool> {
    // Remote text is intentionally never emitted or persisted.
    drop(error.message);
    if matches!(kind, PendingKind::Hello) && matches!(error.code, -32601 | -32602) {
        return Err(Error::BridgeRefused { code: error.code });
    }
    if matches!(error.code, -32003 | -32004 | -32006) {
        return Err(Error::BridgeRefused { code: error.code });
    }
    if let PendingKind::Lifecycle { key, deletes } = kind
        && matches!(error.code, -32601 | -32602)
    {
        // A request-level permanent refusal must not restart unrelated dialogue.
        // Persist before logging; refused deletes remain unconfirmed erasure obligations.
        if journal.refuse_lifecycle(key, error.code)? {
            let (method, row_kind) = if *deletes {
                ("inbound.message_deleted", "delete")
            } else {
                ("inbound.control", "control")
            };
            eprintln!(
                "agent bridge lifecycle refused method={method} row_kind={row_kind} error_code={}",
                error.code
            );
        }
        return Ok(false);
    }
    if let PendingKind::Input(turn) = kind
        && error.code != -32001
    {
        reject_input(journal, turn)?;
    }
    if let PendingKind::Relay(key) = kind {
        journal.settle_outbound(key, None)?;
        return Ok(false);
    }
    Err(Error::EngineUnavailable)
}

async fn response(
    frame: Frame,
    writer: &mut OwnedWriteHalf,
    number: &mut u64,
    pending: &mut BTreeMap<String, Pending>,
    journal: &Journal,
    authorization: BridgeAuthorization,
) -> Result<bool> {
    if let Some(error) = &frame.error
        && matches!(error.code, -32003 | -32004 | -32006)
    {
        return Err(Error::BridgeRefused { code: error.code });
    }
    let Id::String(id) = frame.id else {
        return Err(Error::EngineRejected);
    };
    let Some(item) = pending.remove(&id) else {
        return Err(Error::EngineRejected);
    };
    if let Some(error) = frame.error {
        return error_response(journal, &item.kind, error);
    }
    let body = frame.result.ok_or(Error::EngineRejected)?;
    match item.kind {
        PendingKind::Hello => {
            validate_hello(&body, authorization)?;
            negotiate_peer(journal, &body)?;
            eprintln!("agent bridge connected (protocol 1)");
            journal.files.peer_hello(&body);
            journal.begin_recovery()?;
            request(writer, number, pending, "bridge.ping", json!({}), PendingKind::Barrier)
                .await?;
        }
        PendingKind::Barrier => {
            // P0 reports lost turns off the reader: a ping does not fence terminal statuses.
            return Ok(true);
        }
        PendingKind::Lifecycle { key, deletes } => {
            let done = if deletes {
                body.get("erased") == Some(&Value::Bool(true))
            } else {
                body.get("ok") == Some(&Value::Bool(true))
            };
            if !done {
                return Err(Error::EngineUnavailable);
            }
            journal.accept_lifecycle(&key)?;
        }
        PendingKind::Input(turn) => {
            // `{ok:true, duplicate:true}` is a stored receipt (PD-2): success, no second turn.
            if body.get("ok") != Some(&Value::Bool(true)) {
                return Err(Error::EngineRejected);
            }
            journal.update(|state| state.accept_input(&turn, &body))?;
        }
        PendingKind::Relay(key) => {
            let stopped = match body.get("ok") {
                Some(Value::Bool(value)) => Some(*value),
                Some(Value::String(text)) if text == "cancelled" => Some(true),
                _ => None,
            };
            journal.settle_outbound(&key, stopped)?;
        }
        PendingKind::Ping => {}
        PendingKind::Decision(id) => journal.approval_receipt(&id, &body)?,
        PendingKind::Cancel(key) => {
            if body.get("ok").and_then(Value::as_bool).is_none() {
                return Err(Error::EngineRejected);
            }
            // False means the targeted turn already stopped; the negative cleanup is complete.
            journal.update(|state| {
                state.approvals.cancelled(&key);
                Ok(())
            })?;
        }
    }
    Ok(false)
}

fn negotiate_peer(journal: &Journal, body: &Value) -> Result<()> {
    journal.update(|state| {
        let capabilities =
            body.get("capabilities").and_then(Value::as_array).ok_or(Error::EngineRejected)?;
        state.peer_features = REQUIRED_PEER_CAPABILITIES
            .iter()
            .chain(OPTIONAL_PEER_CAPABILITIES.iter())
            .chain(HOST_CAPABILITIES.iter())
            .filter(|name| capabilities.iter().any(|value| value.as_str() == Some(**name)))
            .map(|name| (*name).to_owned())
            .collect();
        for name in OPTIONAL_PEER_CAPABILITIES {
            if !state.peer_features.contains(name) {
                eprintln!("agent bridge feature off: {name}");
            }
        }
        Ok(())
    })
}

async fn send_approvals(
    writer: &mut OwnedWriteHalf,
    number: &mut u64,
    pending: &mut BTreeMap<String, Pending>,
    journal: &Journal,
) -> Result<()> {
    let state = journal.snapshot()?;
    for (key, scope) in state.approvals.cancellations() {
        if pending.len() >= 16 {
            return Ok(());
        }
        if !pending.values().any(|item| matches!(&item.kind, PendingKind::Cancel(id) if id == key))
        {
            request(writer, number, pending, "turn.cancel", json!({"conversation_id":scope.conversation,"turn_id":scope.turn,"reason":"approval_unavailable"}), PendingKind::Cancel(key.clone())).await?;
        }
    }
    for (ask, decision) in state.approvals.outgoing() {
        if pending.values().any(
            |item| matches!(&item.kind, PendingKind::Decision(id) if *id == decision.approval_id),
        ) {
            continue;
        }
        if state
            .turns
            .get(&super::outbox::State::key(&ask.conversation_id, &ask.turn_id))
            .is_none_or(|turn| turn.is_terminal() || turn.conversation != ask.conversation_id)
        {
            journal.reject_unsent_approval(&decision.approval_id)?;
            continue;
        }
        if pending.len() >= 16 {
            return Ok(());
        }
        let params = serde_json::to_value(decision).map_err(|_| Error::State)?;
        request(
            writer,
            number,
            pending,
            "approval.decision",
            params,
            PendingKind::Decision(decision.approval_id.clone()),
        )
        .await?;
    }
    Ok(())
}
