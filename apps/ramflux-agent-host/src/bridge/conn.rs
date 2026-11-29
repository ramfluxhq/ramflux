// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Private Unix socket, independent reader/ack loop and stable inbound request retry.
use super::{
    outbox::Journal,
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

const REQUEST_TIMEOUT: Duration = Duration::from_secs(9);
enum PendingKind {
    Hello,
    Barrier,
    Ping,
    Input(String),
    Decision(String),
    Cancel(String),
}
struct Pending {
    kind: PendingKind,
    began: Instant,
}

pub(super) async fn run(config: BridgeConfig, account: String, journal: Arc<Journal>) {
    let mut failures = 0_u32;
    let mut number = 0_u64;
    loop {
        let began = Instant::now();
        let result = session(&config, &account, &journal, &mut number).await;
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
        if journal.disconnected().is_err() {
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
        || directory.mode() & 0o077 != 0
        || !socket.file_type().is_socket()
        || socket.uid() != uid
        || socket.mode() & 0o077 != 0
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
#[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
fn record_incoming(bytes: &[u8]) -> Result<()> {
    let frame =
        ramflux_protocol::parse_i_json::<Value>(bytes).map_err(|_| Error::EngineRejected)?;
    super::tap::record("prx_to_host", &frame)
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
    pending.insert(id, Pending { kind, began: Instant::now() });
    Ok(())
}

async fn session(
    config: &BridgeConfig,
    account: &str,
    journal: &Journal,
    number: &mut u64,
) -> Result<()> {
    let stream = connect(&config.socket).await?;
    let (read, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read);
    let mut partial = wire::Reader::default();
    let mut pending = BTreeMap::new();
    let mut ready = false;
    let mut last_ping = Instant::now();
    let authorization = match config.authorization {
        BridgeAuthorization::Full => "full",
        BridgeAuthorization::Supervised => "supervised",
    };
    request(&mut writer, number, &mut pending, "bridge.hello", json!({"protocol_version":"1","agent_account_id":account,"capabilities":["bridge_v1"],"authorization":authorization}), PendingKind::Hello).await?;
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            bytes = partial.read(&mut reader) => {
                let bytes = match bytes? {
                    wire::ReadFrame::Normal(bytes) => bytes,
                    wire::ReadFrame::Oversized(frame) => {
                        journal.refuse_reply(&json!({"conversation_id":frame.params.conversation_id,"turn_id":frame.params.turn_id}))?;
                        write(&mut writer, &wire::answer(&frame.id, None)).await?;
                        continue;
                    }
                };
                let frame = Frame::parse(&bytes)?;
                #[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
                record_incoming(&bytes)?;
                if let Some(method) = frame.method.as_deref() {
                    incoming(&mut writer, journal, Call { id: &frame.id, method, params: frame.params.as_ref().ok_or(Error::EngineRejected)? }).await?;
                } else if response(frame, &mut writer, number, &mut pending, journal, config.authorization).await? {
                    ready = true;
                }
            }
            _ = tick.tick() => {
                if pending.values().any(|item| item.began.elapsed() >= REQUEST_TIMEOUT) { return Err(Error::EngineTimeout); }
                if ready && pending.len() < 16 {
                    send_approvals(&mut writer, number, &mut pending, journal).await?;
                    if pending.len() < 16 { send_input(&mut writer, number, &mut pending, journal).await?; }
                }
                if ready && last_ping.elapsed() >= Duration::from_secs(10) && pending.len() < 16 {
                    request(&mut writer, number, &mut pending, "bridge.ping", json!({}), PendingKind::Ping).await?;
                    last_ping = Instant::now();
                }
            }
        }
    }
}

async fn send_input(
    writer: &mut OwnedWriteHalf,
    number: &mut u64,
    pending: &mut BTreeMap<String, Pending>,
    journal: &Journal,
) -> Result<()> {
    let next = journal
        .snapshot()?
        .turns
        .into_iter()
        .filter(|(id, turn)| {
            !turn.accepted
                && !turn.terminal
                && !pending
                    .values()
                    .any(|item| matches!(&item.kind, PendingKind::Input(known) if known == id))
        })
        .min_by_key(|(_, turn)| turn.ordinal);
    if let Some((id, turn)) = next {
        request(writer, number, pending, "inbound.message", turn.request, PendingKind::Input(id))
            .await?;
    }
    Ok(())
}
fn reject_input(journal: &Journal, id: &str) -> Result<()> {
    journal.update(|state| {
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
async fn incoming(writer: &mut OwnedWriteHalf, journal: &Journal, call: Call<'_>) -> Result<()> {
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
        )
    {
        return write(writer, &wire::answer(id, Some(-32601))).await;
    }
    if method.starts_with("reply.")
        && !matches!(method, "reply.text" | "reply.surface" | "reply.typing" | "reply.task_update")
    {
        journal.refuse_reply(params)?;
        return write(writer, &wire::answer(id, None)).await;
    }
    match journal.receive(method, params) {
        Ok(()) => write(writer, &wire::answer(id, None)).await?,
        Err(Error::Storage) => return Err(Error::Storage),
        Err(_) => {
            if method.starts_with("reply.") {
                journal.refuse_reply(params)?;
                return write(writer, &wire::answer(id, None)).await;
            }
            return write(writer, &wire::answer(id, Some(-32602))).await;
        }
    }
    Ok(())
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
    let Id::String(id) = frame.id else { return Err(Error::EngineRejected) };
    let Some(item) = pending.remove(&id) else { return Err(Error::EngineRejected) };
    if let Some(error) = frame.error {
        // Remote text is intentionally never emitted or persisted.
        drop(error.message);
        if matches!(error.code, -32003 | -32004 | -32006) {
            return Err(Error::BridgeRefused { code: error.code });
        }
        if let PendingKind::Input(turn) = &item.kind
            && error.code != -32001
        {
            reject_input(journal, turn)?;
        }
        return Err(Error::EngineUnavailable);
    }
    let body = frame.result.ok_or(Error::EngineRejected)?;
    match item.kind {
        PendingKind::Hello => {
            if body.get("ok") != Some(&Value::Bool(true))
                || body.get("prx_version").and_then(Value::as_str).is_none()
                || authorization == BridgeAuthorization::Supervised
                    && body.get("effective_autonomy").and_then(Value::as_str) != Some("supervised")
                || !matches!(
                    body.get("effective_autonomy").and_then(Value::as_str),
                    Some("full" | "supervised")
                )
            {
                return Err(Error::EngineRejected);
            }
            request(writer, number, pending, "bridge.ping", json!({}), PendingKind::Barrier)
                .await?;
        }
        PendingKind::Barrier => {
            journal.replay_barrier()?;
            return Ok(true);
        }
        PendingKind::Input(turn) => {
            if body.get("ok") != Some(&Value::Bool(true)) {
                return Err(Error::EngineRejected);
            }
            journal.update(|state| {
                if let Some(input) = state.turns.get_mut(&turn) {
                    input.accepted = true;
                    if body.get("deleted") == Some(&Value::Bool(true)) {
                        input.terminal = true;
                        input.text.clear();
                    }
                }
                Ok(())
            })?;
        }
        PendingKind::Decision(id) => journal.approval_receipt(&id, &body)?,
        PendingKind::Cancel(turn) => {
            if body.get("ok").and_then(Value::as_bool) != Some(true) {
                return Err(Error::EngineRejected);
            }
            journal.update(|state| {
                state.approvals.cancelled(&turn);
                Ok(())
            })?;
        }
        PendingKind::Ping => {}
    }
    Ok(false)
}

async fn send_approvals(
    writer: &mut OwnedWriteHalf,
    number: &mut u64,
    pending: &mut BTreeMap<String, Pending>,
    journal: &Journal,
) -> Result<()> {
    let state = journal.snapshot()?;
    for (turn, conversation) in state.approvals.cancellations() {
        if pending.len() >= 16 {
            return Ok(());
        }
        if !pending.values().any(|item| matches!(&item.kind, PendingKind::Cancel(id) if id == turn))
        {
            request(writer, number, pending, "turn.cancel", json!({"conversation_id":conversation,"turn_id":turn,"reason":"approval_unavailable"}), PendingKind::Cancel(turn.clone())).await?;
        }
    }
    for (ask, decision) in state.approvals.outgoing() {
        if pending.values().any(
            |item| matches!(&item.kind, PendingKind::Decision(id) if *id == decision.approval_id),
        ) {
            continue;
        }
        if state.turns.get(&ask.turn_id).is_none_or(|turn| {
            turn.terminal || turn.lost || turn.conversation != ask.conversation_id
        }) {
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
