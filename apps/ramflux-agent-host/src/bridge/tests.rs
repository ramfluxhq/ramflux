// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded fake-peer unit fixtures for durable acknowledgement and reconnect ordering.
use super::{
    BridgeEngine,
    outbox::{Journal, State, Turn},
    wire::{self, Frame, Id},
};
use crate::{
    BridgeAuthorization, BridgeConfig, Checkpoint, CheckpointStore, ConversationInput, EngineEvent,
    EngineInput, EngineProvider, Error,
};
use serde_json::{Value, json};
use std::{os::unix::fs::PermissionsExt, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{
        UnixListener,
        unix::{OwnedReadHalf, OwnedWriteHalf},
    },
};

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;
const TEST_DEADLINE: Duration = Duration::from_secs(20);
const OVERSIZE_CHUNK: [u8; 8192] = [b'x'; 8192];

fn store()
-> std::result::Result<(tempfile::TempDir, Arc<CheckpointStore>), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let store = Arc::new(CheckpointStore::new(dir.path().join("state.json"))?);
    store.save(&Checkpoint { account_id: "agent".into(), ..Checkpoint::default() })?;
    Ok((dir, store))
}
fn policy() -> ramflux_protocol::message::AgentRecord {
    ramflux_protocol::message::AgentRecord {
        lifecycle: "U".into(),
        config: Some(ramflux_protocol::message::AgentConfigData {
            autonomy: "full".into(),
            enabled: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }
}
fn turn(request: Value) -> Turn {
    Turn {
        ordinal: 1,
        conversation: "dm".into(),
        message: "input".into(),
        request,
        accepted: true,
        started: false,
        lost: false,
        text: String::new(),
        outputs: std::collections::VecDeque::new(),
        next_output: 0,
        terminal: false,
        saw_final: false,
    }
}
fn reply(key: &str, text: &str, final_: bool) -> Value {
    json!({"conversation_id":"dm","turn_id":"m.input","text":text,"final":final_,"idempotency_key":key})
}
async fn read(reader: &mut BufReader<OwnedReadHalf>) -> crate::Result<Frame> {
    match wire::Reader::default().read(reader).await? {
        wire::ReadFrame::Normal(bytes) => Frame::parse(&bytes),
        wire::ReadFrame::Oversized(_) => Err(Error::Limit),
    }
}
async fn send(writer: &mut OwnedWriteHalf, value: Value) -> crate::Result<()> {
    let mut bytes = serde_json::to_vec(&value).map_err(|_| Error::State)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await.map_err(|_| Error::State)
}
async fn hello(
    reader: &mut BufReader<OwnedReadHalf>,
    writer: &mut OwnedWriteHalf,
) -> crate::Result<()> {
    let frame = read(reader).await?;
    assert_eq!(frame.method.as_deref(), Some("bridge.hello"), "first call must identify the agent");
    assert_eq!(
        frame.params.as_ref().and_then(|p| p.get("authorization")),
        Some(&json!("full")),
        "R1 must declare full as directed by the controller"
    );
    send(writer, json!({"jsonrpc":"2.0","id":frame.id,"result":{"ok":true,"prx_version":"fixture","effective_autonomy":"full"}})).await?;
    let ping = read(reader).await?;
    assert_eq!(
        ping.method.as_deref(),
        Some("bridge.ping"),
        "ping fences replay before new input publication"
    );
    send(writer, json!({"jsonrpc":"2.0","id":ping.id,"result":{"ok":true}})).await
}

#[test]
fn bridge_strict_frames_and_media_markers() -> TestResult {
    for bytes in [
        br#"{"jsonrpc":"2.0","id":null,"result":{}}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"x"}}"#,
        br#"{"jsonrpc":"2.0","id":1,"method":"x","params":{},"extra":true}"#,
    ] {
        assert!(Frame::parse(bytes).is_err(), "invalid JSON-RPC envelope must be refused");
    }
    let value = wire::neutralize(
        json!({"nested":[{"sender":"[IMAGE:private]","text":"[file:x] [AUDIO:x]"}]}),
    );
    let text = serde_json::to_string(&value)?;
    assert!(
        !text.contains("[IMAGE:") && !text.contains("[file:") && !text.contains("[AUDIO:"),
        "every nested string must neutralize media syntax"
    );
    assert!(
        text.contains('\u{200b}'),
        "neutralisation must preserve literal text with a zero-width separator"
    );
    Ok(())
}

#[test]
fn bridge_replay_conflict_and_snapshot_survive_restart() -> TestResult {
    let (_dir, store) = store()?;
    let mut state = State::new("agent");
    state.next_input = 1;
    state.turns.insert("m.input".into(), turn(json!({})));
    let journal = Journal::new(state, Arc::clone(&store))?;
    let first = reply("run:1", "first ", false);
    journal.receive("reply.text", &first)?;
    journal.receive("reply.text", &first)?;
    assert!(
        journal.receive("reply.text", &reply("run:1", "changed", false)).is_err(),
        "same key with different bytes must never be appended"
    );
    // A runner save with its old engine value cannot overwrite an acknowledged segment.
    store.save(&Checkpoint {
        account_id: "agent".into(),
        cursor: Some(8),
        ..Checkpoint::default()
    })?;
    let checkpoint = store.load()?;
    let restored = State::restore(checkpoint.engine.as_ref().ok_or("engine")?, "agent")?;
    let resumed = Journal::new(restored, Arc::clone(&store))?;
    resumed.receive("reply.text", &first)?;
    resumed.receive("reply.text", &reply("run:2", "last", true))?;
    let events = resumed.snapshot()?.events();
    let Some(EngineEvent::Intents { intents, .. }) = events.first() else {
        return Err("missing final reply".into());
    };
    assert!(
        intents.as_slice() == [crate::Intent::ReplyText("first last".into())],
        "restart and replay must produce one exact accumulated reply"
    );
    assert_eq!(
        store.load()?.cursor,
        Some(8),
        "background journal commits must preserve the runner cursor"
    );
    resumed.receive(
        "turn.status",
        &json!({"conversation_id":"dm","turn_id":"m.input","state":"done"}),
    )?;
    let mut output = store.load()?;
    output.pending = Some(crate::checkpoint::Pending {
        seq: 8,
        conversation_id: "dm".into(),
        method: "message.submit".into(),
        operation_id: "stable".into(),
        body: json!({"exact":"saved"}),
        remaining: Vec::new(),
        action: None,
        plan: None,
        needs_rederive: None,
    });
    resumed.handoff("dm", "input", &output)?;
    let saved = store.load()?;
    assert_eq!(
        saved.pending.as_ref().map(|p| p.operation_id.as_str()),
        Some("stable"),
        "output ownership must transfer in the same checkpoint transaction"
    );
    assert!(
        State::restore(saved.engine.as_ref().ok_or("engine")?, "agent")?.events().is_empty(),
        "restart must use exact Pending instead of re-deriving timestamped output"
    );
    resumed.receive("reply.text", &reply("run:2", "last", true))?;
    assert!(
        resumed.snapshot()?.events().is_empty(),
        "late final replay must be acknowledged without another RF output"
    );
    Ok(())
}

#[tokio::test]
async fn bridge_socket_round_trip_and_host_restart_replay() -> TestResult {
    tokio::time::timeout(TEST_DEADLINE, async {
        let (dir, store) = store()?;
        let path = dir.path().join("bridge.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let config = BridgeConfig { socket: path, authorization: BridgeAuthorization::Full };
        let (first_tx, first_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            hello(&mut reader, &mut writer).await?;
            let input = read(&mut reader).await?;
            assert_eq!(input.method.as_deref(), Some("inbound.message"), "authenticated DM must use the bridge dialogue route");
            let params = input.params.as_ref().ok_or(Error::State)?;
            assert_eq!(params.pointer("/sender/principal_id"), Some(&json!("human-root")), "sender must be the RF principal, not a synthetic placeholder");
            assert_eq!(params.get("text"), Some(&json!("[\u{200b}IMAGE:literal]")), "media syntax must remain inert");
            send(&mut writer, json!({"jsonrpc":"2.0","id":input.id,"result":{"ok":true}})).await?;
            send(&mut writer, wire::request(&Id::String("prx-1".into()), "reply.text", reply("run:1", "one ", false))).await?;
            assert!(read(&mut reader).await?.result.is_some(), "partial reply must be journaled before acknowledgement");
            first_tx.send(()).map_err(|()| Error::State)?;
            resume_rx.await.map_err(|_| Error::State)?;
            drop(writer); drop(reader);
            let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            let greeting = read(&mut reader).await?;
            send(&mut writer, json!({"jsonrpc":"2.0","id":greeting.id,"result":{"ok":true,"prx_version":"fixture","effective_autonomy":"full"}})).await?;
            // Replay comes before the ping response: no accepted input may be resubmitted.
            send(&mut writer, wire::request(&Id::String("prx-1".into()), "reply.text", reply("run:1", "one ", false))).await?;
            send(&mut writer, wire::request(&Id::String("prx-2".into()), "reply.text", reply("run:2", "two", true))).await?;
            let mut replies = 0;
            while replies < 2 {
                let frame = read(&mut reader).await?;
                if frame.method.as_deref() == Some("bridge.ping") {
                    send(&mut writer, json!({"jsonrpc":"2.0","id":frame.id,"result":{"ok":true}})).await?;
                } else {
                    assert!(frame.method.is_none() && frame.result.is_some(), "accepted input must not be sent again after host restart");
                    replies += 1;
                }
            }
            done_tx.send(()).map_err(|()| Error::State)?;
            stop_rx.await.map_err(|_| Error::State)?;
            Ok::<(), Error>(())
        });
        let mut engine = BridgeEngine::new(&config, "agent")?;
        engine.attach_checkpoint(Arc::clone(&store))?;
        engine.configure_authorization(&policy())?;
        engine.set_sender(json!({"principal_id":"human-root","device_id":"human-device","kind":"human","trust":"unverified","is_self":false,"timestamp_ms":1}))?;
        engine.submit(EngineInput { conversation: ConversationInput { conversation_id: "dm", message_id: "input", text: "[IMAGE:literal]" }, sender_display_name: "Human", chat_kind: "direct", mentioned: false }, 1).await?;
        first_rx.await?;
        // The socket reader has acknowledged without EngineProvider::poll or any RFD request.
        let saved = store.load()?.engine.ok_or("engine checkpoint")?;
        engine.shutdown().await;
        drop(engine);
        let mut restarted = BridgeEngine::new(&config, "agent")?;
        restarted.restore(Some(&saved))?;
        resume_tx.send(()).map_err(|()| "resume")?;
        restarted.attach_checkpoint(Arc::clone(&store))?;
        restarted.configure_authorization(&policy())?;
        done_rx.await?;
        let events = restarted.poll(2).await?;
        let Some(EngineEvent::Intents { intents, .. }) = events.first() else { return Err("missing reply".into()) };
        assert!(intents.as_slice() == [crate::Intent::ReplyText("one two".into())], "replayed partial plus final must produce one complete reply");
        restarted.shutdown().await;
        stop_tx.send(()).map_err(|()| "stop peer")?;
        peer.await??;
        Ok::<(), Box<dyn std::error::Error>>(())
    }).await??;
    Ok(())
}

#[tokio::test]
async fn bridge_framing_survives_cancelled_read_and_refuses_truncation() -> TestResult {
    tokio::time::timeout(TEST_DEADLINE, async {
        let (mut writer, reader) = tokio::io::duplex(256);
        let mut reader = BufReader::new(reader);
        let mut partial = wire::Reader::default();
        writer.write_all(b"{\"jsonrpc\":\"2.0\",").await?;
        tokio::select! {
            result = partial.read(&mut reader) => { result?; return Err("incomplete frame was accepted".into()); }
            () = tokio::task::yield_now() => {}
        }
        writer.write_all(b"\"id\":1,\"result\":{}}\n").await?;
        let wire::ReadFrame::Normal(bytes) = partial.read(&mut reader).await? else { return Err("unexpected overflow".into()) };
        assert!(Frame::parse(&bytes).is_ok(), "tick cancellation must preserve bytes already consumed from the socket");
        writer.write_all(b"{\"id\":2}").await?;
        drop(writer);
        assert!(partial.read(&mut reader).await.is_err(), "EOF without newline is truncated, never a complete frame");
        Ok::<(), Box<dyn std::error::Error>>(())
    }).await??;
    Ok(())
}

#[test]
fn bridge_configuration_excludes_dual_dialogue_engines() {
    let bridge = json!({"socket":"/private/run/bridge.sock","authorization":"full"});
    assert!(
        serde_json::from_value::<crate::EngineConfig>(json!({"bridge":bridge})).is_ok(),
        "the bridge configuration must be selectable"
    );
    assert!(
        serde_json::from_value::<crate::EngineConfig>(json!({"bridge":bridge,"prx":{}})).is_err(),
        "one account must never have two active dialogue paths"
    );
}

#[tokio::test]
async fn bridge_second_connection_is_a_fatal_typed_refusal() -> TestResult {
    tokio::time::timeout(TEST_DEADLINE, async {
        let (dir, store) = store()?;
        let path = dir.path().join("bridge.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let config = BridgeConfig { socket: path, authorization: BridgeAuthorization::Full };
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            read(&mut reader).await?;
            send(&mut writer, json!({"jsonrpc":"2.0","id":0,"error":{"code":-32004,"message":"second connection"}})).await?;
            assert!(read(&mut reader).await.is_err(), "host must close instead of attempting slot takeover");
            Ok::<(), Error>(())
        });
        let mut engine = BridgeEngine::new(&config, "agent")?;
        engine.attach_checkpoint(store)?;
        engine.configure_authorization(&policy())?;
        peer.await??;
        assert!(matches!(engine.poll(1).await, Err(Error::BridgeRefused { code: -32004 })), "transport refusal id zero must be recognised before correlation");
        engine.shutdown().await;
        Ok::<(), Box<dyn std::error::Error>>(())
    }).await??;
    Ok(())
}

#[test]
fn bridge_multiple_final_messages_close_only_on_terminal_status() -> TestResult {
    let (_dir, store) = store()?;
    let mut state = State::new("agent");
    state.next_input = 1;
    state.turns.insert("m.input".into(), turn(json!({})));
    let journal = Journal::new(state, Arc::clone(&store))?;
    journal.receive("reply.text", &reply("run:1", "notice", true))?;
    journal.receive("reply.surface", &json!({"conversation_id":"dm","turn_id":"m.input","idempotency_key":"run:2","surface_id":"final-m.input","content":{"text":"mirror"}}))?;
    journal.receive("reply.text", &reply("run:3", "answer", true))?;
    assert!(
        !journal.snapshot()?.turns.get("m.input").ok_or("turn")?.terminal,
        "final text is one message, not a terminal turn status"
    );
    let mut checkpoint = store.load()?;
    for (index, expected) in ["notice", "answer"].into_iter().enumerate() {
        let events = journal.snapshot()?.events();
        let Some(EngineEvent::Intents { intents, .. }) = events.first() else {
            return Err("output missing".into());
        };
        assert!(
            intents.as_slice() == [crate::Intent::ReplyText(expected.into())],
            "completed messages must preserve arrival order and suppress mirrored surfaces"
        );
        assert_eq!(
            journal.reply_index("dm", "input")?,
            index,
            "each final text needs its own stable RF operation id"
        );
        checkpoint.pending = None;
        journal.handoff("dm", "input", &checkpoint)?;
    }
    journal.receive("turn.status", &json!({"conversation_id":"dm","turn_id":"m.input","state":"failed","error":{"code":"bridge_lost"}}))?;
    let events = journal.snapshot()?.events();
    assert!(
        matches!(events.as_slice(), [EngineEvent::Intents { intents, .. }] if intents.is_empty()),
        "a completed text wins over late bridge_lost; no failure notice"
    );
    journal.complete("dm", "input")?;
    assert!(
        journal.snapshot()?.turns.is_empty(),
        "terminal status retires the turn after its outputs transfer"
    );
    journal.receive("reply.text", &reply("run:3", "answer", true))?;
    assert!(journal.snapshot()?.events().is_empty(), "dedupe receipts survive terminal retirement");
    Ok(())
}

#[tokio::test]
async fn bridge_oversized_reply_drains_without_losing_next_frame() -> TestResult {
    tokio::time::timeout(TEST_DEADLINE, async {
        let (mut writer, input) = tokio::io::duplex(4096);
        let mut reader = BufReader::new(input);
        let mut framing = wire::Reader::default();
        let peer = tokio::spawn(async move {
            writer.write_all(b"{\"jsonrpc\":\"2.0\",\"params\":{\"text\":\"").await?;
            for _ in 0..(wire::MAX_FRAME / OVERSIZE_CHUNK.len() + 2) { writer.write_all(&OVERSIZE_CHUNK).await?; }
            writer.write_all(b"\",\"conversation_id\":\"dm\",\"turn_id\":\"m.input\"},\"id\":\"large\",\"method\":\"reply.text\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n").await?;
            Ok::<(), std::io::Error>(())
        });
        let wire::ReadFrame::Oversized(frame) = framing.read(&mut reader).await? else { return Err("oversized frame admitted".into()) };
        assert_eq!(frame.id, Id::String("large".into()), "late correlation id must survive skipped payload");
        assert_eq!(frame.params.turn_id, "m.input", "oversize must retain scope for typed failure");
        let wire::ReadFrame::Normal(bytes) = framing.read(&mut reader).await? else { return Err("normal frame lost".into()) };
        assert!(Frame::parse(&bytes).is_ok(), "draining an oversize must preserve the following frame");
        peer.await??;
        Ok::<(), Box<dyn std::error::Error>>(())
    }).await??;
    Ok(())
}
