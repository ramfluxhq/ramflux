// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded fake-peer unit fixtures for durable acknowledgement and reconnect ordering.
use super::{
    BridgeEngine,
    objects::Objects,
    outbox::{Journal, State, Turn, TurnPhase},
    wire::{self, Frame, Id},
};
use crate::{
    BridgeAuthorization, BridgeConfig, Checkpoint, CheckpointStore, ConversationInput, EngineEvent,
    EngineInput, EngineProvider, Error,
};
use serde_json::{Value, json};
use std::{collections::VecDeque, os::unix::fs::PermissionsExt, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{
        UnixListener,
        unix::{OwnedReadHalf, OwnedWriteHalf},
    },
};

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;
const OVERSIZE_CHUNK: [u8; 8192] = [b'x'; 8192];
const TEST_DEADLINE: Duration = Duration::from_secs(20);
const OVERLONG_MESSAGE_ID_BYTES: usize = 127;
const MAX_HOST_REQUESTS: usize = 16;

fn store()
-> std::result::Result<(tempfile::TempDir, Arc<CheckpointStore>), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    std::fs::create_dir(dir.path().join("prx-workspace"))?;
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
fn turn() -> Turn {
    Turn {
        id: "m.input".into(),
        ordinal: 1,
        conversation: "dm".into(),
        message: "input".into(),
        group_post: None,
        request: json!({"conversation_id":"dm","message_id":"input","turn_id":"m.input"}),
        accepted: true,
        forwarded: true,
        text: String::new(),
        outputs: VecDeque::new(),
        next_output: 0,
        phase: TurnPhase::Queued,
        saw_final: false,
        mentions: Vec::new(),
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
    let object_dir = frame
        .params
        .as_ref()
        .and_then(|params| params.get("object_dir"))
        .and_then(Value::as_str)
        .ok_or(Error::State)?;
    let path = std::path::Path::new(object_dir);
    assert!(
        path.is_absolute(),
        "object references must use the host-created absolute account directory"
    );
    let metadata = std::fs::symlink_metadata(path).map_err(|_| Error::State)?;
    assert!(
        metadata.is_dir() && metadata.permissions().mode() & 0o777 == 0o700,
        "hello must advertise a real private directory, never a symlink"
    );
    send(writer, json!({"jsonrpc":"2.0","id":frame.id,"result":{"ok":true,"prx_version":"fixture","effective_autonomy":"full","capabilities":super::conn::REQUIRED_PEER_CAPABILITIES.into_iter().chain(super::conn::OPTIONAL_PEER_CAPABILITIES).collect::<Vec<_>>()}})).await?;
    let ping = read(reader).await?;
    assert_eq!(
        ping.method.as_deref(),
        Some("bridge.ping"),
        "readiness ping precedes new input publication without fencing terminal statuses"
    );
    send(writer, json!({"jsonrpc":"2.0","id":ping.id,"result":{"ok":true}})).await
}

#[test]
fn bridge_strict_frames_and_media_markers() -> TestResult {
    let identity = |message_id| {
        BridgeEngine::identity(&ConversationInput {
            conversation_id: "dm",
            message_id,
            text: "question",
        })
    };
    assert_eq!(
        identity("native_id-1")?,
        "m.native_id-1",
        "native IDs must preserve their direct v2 identity"
    );
    assert_eq!(
        identity("hello world")?,
        "m.b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
        "nonconforming IDs must use the independent SHA-256 hello-world vector"
    );
    assert_eq!(
        identity(&"A".repeat(OVERLONG_MESSAGE_ID_BYTES))?,
        "m.026134f6117e45a37c5c2dc2f330bdd274c6dc087526b91ecec4d6dac9bb7346",
        "IDs beyond the 126-byte direct suffix must hash without truncation"
    );
    assert!(
        matches!(Frame::parse(b"{"), Err(Error::BridgeRefused { code: -32700 })),
        "malformed JSON must use the v1 parse-error code"
    );
    assert!(
        matches!(
            Frame::parse(br#"{"jsonrpc":"2.0","id":null,"result":{}}"#),
            Err(Error::BridgeRefused { code: -32600 })
        ),
        "invalid envelopes must remain distinct from malformed JSON"
    );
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
    state.turns.insert(State::key("dm", "m.input"), turn());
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
        let config = BridgeConfig { sync: None, socket: path, workspace_dir: dir.path().join("prx-workspace"), authorization: BridgeAuthorization::Full };
        let (first_tx, first_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        let (recovered_tx, recovered_rx) = tokio::sync::oneshot::channel();
        let (final_tx, final_rx) = tokio::sync::oneshot::channel();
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
            send(&mut writer, json!({"jsonrpc":"2.0","id":greeting.id,"result":{"ok":true,"prx_version":"fixture","effective_autonomy":"full","capabilities":super::conn::REQUIRED_PEER_CAPABILITIES.into_iter().chain(super::conn::OPTIONAL_PEER_CAPABILITIES).collect::<Vec<_>>()}})).await?;
            // Replay comes before the ping response: no accepted input may be resubmitted.
            send(&mut writer, wire::request(&Id::String("prx-1".into()), "reply.text", reply("run:1", "one ", false))).await?;
            let mut replay_acked = false;
            let mut ping_acked = false;
            while !replay_acked || !ping_acked {
                let frame = read(&mut reader).await?;
                if frame.method.as_deref() == Some("bridge.ping") {
                    send(&mut writer, json!({"jsonrpc":"2.0","id":frame.id,"result":{"ok":true}})).await?;
                    ping_acked = true;
                } else {
                    assert!(frame.method.is_none() && frame.result.is_some(), "accepted input must not be sent again after host restart");
                    replay_acked = true;
                }
            }
            recovered_tx.send(()).map_err(|()| Error::State)?;
            final_rx.await.map_err(|_| Error::State)?;
            send(&mut writer, wire::request(&Id::String("prx-2".into()), "reply.text", reply("run:2", "two", true))).await?;
            send(&mut writer, wire::request(&Id::String("lost".into()), "turn.status", json!({"conversation_id":"dm","turn_id":"m.input","state":"failed","error":{"code":"bridge_lost"}}))).await?;
            for _ in 0..2 {
                assert!(read(&mut reader).await?.result.is_some(), "P0 final reply and asynchronous terminal status must both receive results");
            }
            done_tx.send(()).map_err(|()| Error::State)?;
            stop_rx.await.map_err(|_| Error::State)?;
            Ok::<(), Error>(())
        });
        let mut engine = BridgeEngine::new(&config, "agent")?;
        engine.attach_checkpoint(Arc::clone(&store), std::path::Path::new("/unused-rfd.sock"))?;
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
        restarted.attach_checkpoint(Arc::clone(&store), std::path::Path::new("/unused-rfd.sock"))?;
        restarted.configure_authorization(&policy())?;
        recovered_rx.await?;
        assert!(restarted.poll(2).await?.is_empty(), "a ping response must not invent a terminal failure before P0's asynchronous status arrives");
        final_tx.send(()).map_err(|()| "release final")?;
        done_rx.await?;
        let events = restarted.poll(2).await?;
        let Some(EngineEvent::Intents { intents, .. }) = events.first() else { return Err("missing reply".into()) };
        assert!(intents.as_slice() == [crate::Intent::ReplyText("one two".into())], "replayed partial plus final must produce one complete reply");
        for event in &events { restarted.acknowledge(event)?; }
        assert!(restarted.poll(3).await?.is_empty(), "a completed replayed final must suppress the later bridge_lost notice");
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
    let bridge = json!({"socket":"/private/run/bridge.sock","workspace_dir":"/private/prx-workspace","authorization":"full"});
    assert!(
        serde_json::from_value::<crate::EngineConfig>(json!({"bridge":bridge})).is_ok(),
        "the bridge configuration must be selectable"
    );
    let prx = json!({"base_url":"http://127.0.0.1","token_file":"/private/token","session_scope":"per_conversation","request_timeout_s":30,"max_in_flight_per_conversation":1});
    assert!(
        serde_json::from_value::<crate::EngineConfig>(json!({"prx":prx})).is_ok(),
        "the HTTP variant must also be valid alone"
    );
    assert!(
        serde_json::from_value::<crate::EngineConfig>(json!({"bridge":bridge,"prx":prx})).is_err(),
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
        let config = BridgeConfig { sync: None, socket: path, workspace_dir: dir.path().join("prx-workspace"), authorization: BridgeAuthorization::Full };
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
        engine.attach_checkpoint(store, std::path::Path::new("/unused-rfd.sock"))?;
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
    state.turns.insert(State::key("dm", "m.input"), turn());
    let journal = Journal::new(state, Arc::clone(&store))?;
    journal.receive("reply.text", &reply("run:1", "notice", true))?;
    journal.receive("reply.surface", &json!({"conversation_id":"dm","turn_id":"m.input","idempotency_key":"run:2","surface_id":"final-m.input","final":true,"content":{"text":"mirror"}}))?;
    journal.receive("reply.text", &reply("run:3", "answer", true))?;
    for (method, params) in [
        (
            "reply.typing",
            json!({"conversation_id":"dm","turn_id":"m.input","idempotency_key":"run:4","on":false}),
        ),
        (
            "reply.surface",
            json!({"conversation_id":"dm","turn_id":"m.input","idempotency_key":"run:5","surface_id":"final-m.input","final":true,"content":{"text":"answer"}}),
        ),
    ] {
        journal.receive(method, &params)?;
        assert!(
            !journal
                .snapshot()?
                .turns
                .get(&State::key("dm", "m.input"))
                .ok_or("turn")?
                .is_terminal(),
            "P7 final surfaces and typing-off must leave the turn open until terminal status"
        );
    }
    assert!(
        !journal.snapshot()?.turns.get(&State::key("dm", "m.input")).ok_or("turn")?.is_terminal(),
        "final text is one message, not a terminal turn status"
    );
    assert!(
        journal.pending_progress()?.is_empty(),
        "final surface/text flags and typing-off must not publish a premature turn-final activity"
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
    journal.receive(
        "turn.status",
        &json!({"conversation_id":"dm","turn_id":"m.input","state":"done"}),
    )?;
    assert!(journal.snapshot()?.events().is_empty(), "dedupe receipts survive terminal retirement");
    Ok(())
}

#[test]
fn bridge_p7_replay_keeps_final_reply_open_until_synthesized_done() -> TestResult {
    let (_dir, store) = store()?;
    let mut state = State::new("agent");
    state.next_input = 2;
    state.turns.insert(State::key("dm", "m.input"), turn());
    let mut later = turn();
    later.id = "m.later".into();
    later.message = "later".into();
    later.ordinal = 2;
    later.request = json!({"conversation_id":"dm","message_id":"later","turn_id":"m.later"});
    state.turns.insert(State::key("dm", "m.later"), later);
    let journal = Journal::new(state, store)?;
    journal.begin_recovery()?;

    journal.receive("reply.text", &reply("run:final", "complete answer", true))?;
    journal.receive(
        "turn.status",
        &json!({"conversation_id":"dm","turn_id":"m.later","state":"started"}),
    )?;
    let replayed = journal.snapshot()?;
    let first = replayed.turns.get(&State::key("dm", "m.input")).ok_or("first turn")?;
    assert!(
        !first.is_terminal(),
        "a replayed final must await P7 synthesized done even when a later turn's frame precedes it"
    );
    assert_eq!(
        first.outputs.len(),
        1,
        "recovery must not append a restart failure to a complete answer"
    );
    assert!(
        first.outputs.iter().all(|output| output.failure.is_none()),
        "final text must survive replay without a fabricated error"
    );

    journal.receive(
        "turn.status",
        &json!({"conversation_id":"dm","turn_id":"m.input","state":"done"}),
    )?;
    let interrupted = json!({"conversation_id":"dm","turn_id":"m.later","state":"failed","error":{"code":"prx_restarted"}});
    journal.receive("turn.status", &interrupted)?;
    journal.receive("turn.status", &interrupted)?;
    let recovered = journal.snapshot()?;
    assert!(
        recovered.turns.values().all(Turn::is_terminal),
        "authoritative P7 terminal statuses must close both turns"
    );
    let events = recovered.events();
    assert!(
        matches!(events.first(), Some(EngineEvent::Intents { intents, .. }) if intents.as_slice() == [crate::Intent::ReplyText("complete answer".into())]),
        "replay preserves the completed answer before the later turn's failure"
    );
    assert_eq!(events.len(), 2, "a replayed terminal failure must not duplicate its output");
    assert!(
        matches!(events.get(1), Some(EngineEvent::VisibleFailure { message_id, reason: crate::EngineFailure::PrxRestarted, .. }) if message_id == "later"),
        "an unfinished later turn must honor explicit prx_restarted"
    );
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
        assert_eq!(frame.params.turn_id.as_deref(), Some("m.input"), "oversize must retain scope for typed failure");
        let wire::ReadFrame::Normal(bytes) = framing.read(&mut reader).await? else { return Err("normal frame lost".into()) };
        assert!(Frame::parse(&bytes).is_ok(), "draining an oversize must preserve the following frame");
        peer.await??;
        Ok::<(), Box<dyn std::error::Error>>(())
    }).await??;
    Ok(())
}

#[tokio::test]
async fn bridge_unknown_input_ack_retries_exact_body_and_accepts_duplicate() -> TestResult {
    tokio::time::timeout(TEST_DEADLINE, async {
        let (dir, store) = store()?;
        let path = dir.path().join("bridge.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let config = BridgeConfig { sync: None, socket: path, workspace_dir: dir.path().join("prx-workspace"), authorization: BridgeAuthorization::Full };
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            hello(&mut reader, &mut writer).await?;
            let first = read(&mut reader).await?;
            assert_eq!(first.method.as_deref(), Some("inbound.message"), "fixture must lose an admission response, not a reply ACK");
            let original = first.params.ok_or(Error::State)?;
            assert_eq!(original.get("turn_id"), Some(&json!("m.input")), "native IDs must use the v2 turn namespace");
            assert_eq!(original.get("idempotency_key"), Some(&json!("rf:input")), "input replay key must follow the v2 contract");
            drop(reader); drop(writer); // Unknown ACK; causal socket EOF triggers reconnect backoff.
            let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            hello(&mut reader, &mut writer).await?;
            let retried = read(&mut reader).await?;
            assert_eq!(retried.params, Some(original), "unknown ACK must retry exact stored metadata, message, turn and idempotency identities");
            send(&mut writer, json!({"jsonrpc":"2.0","id":retried.id,"result":{"ok":true,"duplicate":true}})).await?;
            send(&mut writer, wire::request(&Id::String("status".into()), "turn.status", json!({"conversation_id":"dm","turn_id":"m.input","state":"done"}))).await?;
            assert!(read(&mut reader).await?.result.is_some(), "duplicate success must permit a normal terminal status ACK");
            send(&mut writer, wire::request(&Id::String("future".into()), "future.extension", json!({}))).await?;
            assert!(read(&mut reader).await?.result.is_some(), "P0 requires a result for every valid request, including unsupported extensions");
            done_tx.send(()).map_err(|()| Error::State)?;
            stop_rx.await.map_err(|_| Error::State)?;
            Ok::<(), Error>(())
        });
        let mut engine = BridgeEngine::new(&config, "agent")?;
        engine.attach_checkpoint(store, std::path::Path::new("/unused-rfd.sock"))?;
        engine.configure_authorization(&policy())?;
        engine.set_sender(json!({"principal_id":"human","device_id":"device","kind":"human","trust":"unverified","is_self":false}))?;
        engine.submit(EngineInput { conversation: ConversationInput { conversation_id: "dm", message_id: "input", text: "question" }, sender_display_name: "Human", chat_kind: "direct", mentioned: false }, 1).await?;
        done_rx.await?;
        let events = engine.poll(2).await?;
        assert!(matches!(events.as_slice(), [EngineEvent::Intents { intents, .. }] if intents.is_empty()), "duplicate:true must not create an already-accepted notice or a second model reply");
        engine.shutdown().await;
        stop_tx.send(()).map_err(|()| "stop peer")?;
        peer.await??;
        Ok::<(), Box<dyn std::error::Error>>(())
    }).await??;
    Ok(())
}

#[test]
fn bridge_same_message_id_in_two_dms_keeps_reply_scope_separate() -> TestResult {
    let (_dir, store) = store()?;
    let mut state = State::new("agent");
    state.next_input = 2;
    state.turns.insert(State::key("dm", "m.input"), turn());
    let mut second = turn();
    second.conversation = "other-dm".into();
    second.request["conversation_id"] = json!("other-dm");
    second.ordinal = 2;
    state.turns.insert(State::key("other-dm", "m.input"), second);
    let journal = Journal::new(state, Arc::clone(&store))?;
    journal.receive("reply.text", &reply("run:1", "first conversation", true))?;
    let mut other = reply("other-run:1", "second conversation", true);
    other["conversation_id"] = json!("other-dm");
    journal.receive("reply.text", &other)?;
    journal.receive("reply.text", &other)?;
    let events = journal.snapshot()?.events();
    assert_eq!(
        events.len(),
        2,
        "reusing a native message id across conversations must preserve both turns"
    );
    assert!(
        matches!(&events[0], EngineEvent::Intents { conversation_id, intents, .. } if conversation_id == "dm" && intents.as_slice() == [crate::Intent::ReplyText("first conversation".into())]),
        "first reply must remain in its authorized conversation"
    );
    assert!(
        matches!(&events[1], EngineEvent::Intents { conversation_id, intents, .. } if conversation_id == "other-dm" && intents.as_slice() == [crate::Intent::ReplyText("second conversation".into())]),
        "other reply and replay dedupe must use the full conversation scope"
    );
    let saved = store.load()?.engine.ok_or("checkpoint")?;
    assert_eq!(
        State::restore(&saved, "agent")?.turns.len(),
        2,
        "scoped keys must remain valid after restart"
    );
    Ok(())
}

#[tokio::test]
async fn bridge_pending_approval_closes_cancelled_without_claiming_a_human_decision() -> TestResult
{
    tokio::time::timeout(TEST_DEADLINE, async {
        let (dir, store) = store()?;
        let path = dir.path().join("bridge.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let config = BridgeConfig { sync: None, socket: path, workspace_dir: dir.path().join("prx-workspace"), authorization: BridgeAuthorization::Full };
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (asked_tx, asked_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            hello(&mut reader, &mut writer).await?;
            let input = read(&mut reader).await?;
            send(&mut writer, json!({"jsonrpc":"2.0","id":input.id,"result":{"ok":true}})).await?;
            send(&mut writer, wire::request(&Id::String("ask".into()), "approval.request", json!({"conversation_id":"dm","turn_id":"m.input","approval_id":"ask","tool_name":"tool","arguments_redacted":{},"args_hash":"0000000000000000000000000000000000000000000000000000000000000000","risk":"high","expires_at_ms":null}))).await?;
            assert!(read(&mut reader).await?.result.is_some(), "an approval ask needs a durable transport result");
            asked_tx.send(()).map_err(|()| Error::State)?;
            let cancel = read(&mut reader).await?;
            assert_eq!(cancel.method.as_deref(), Some("turn.cancel"), "cancellation must never manufacture an approval.decision");
            assert_eq!(cancel.params.as_ref().and_then(|value| value.get("turn_id")), Some(&json!("m.input")), "cancellation must target the initiating turn only");
            send(&mut writer, json!({"jsonrpc":"2.0","id":cancel.id,"result":{"ok":true}})).await?;
            send(&mut writer, wire::request(&Id::String("cancelled".into()), "turn.status", json!({"conversation_id":"dm","turn_id":"m.input","state":"failed","error":{"code":"cancelled"}}))).await?;
            assert!(read(&mut reader).await?.result.is_some(), "the cancellation status must not leave PRX waiting");
            done_tx.send(()).map_err(|()| Error::State)?;
            stop_rx.await.map_err(|_| Error::State)?;
            Ok::<(), Error>(())
        });
        let mut engine = BridgeEngine::new(&config, "agent")?;
        engine.attach_checkpoint(store, std::path::Path::new("/unused-rfd.sock"))?;
        engine.configure_authorization(&policy())?;
        engine.set_sender(json!({"principal_id":"human","device_id":"device","kind":"human","trust":"unverified","is_self":false}))?;
        engine.submit(EngineInput { conversation: ConversationInput { conversation_id: "dm", message_id: "input", text: "question" }, sender_display_name: "Human", chat_kind: "direct", mentioned: false }, 1).await?;
        asked_rx.await?;
        let asks = engine.poll(2).await?;
        assert!(matches!(asks.as_slice(), [EngineEvent::ApprovalRequired { decision_id, .. }] if decision_id == "ask"), "a valid request must await fresh human authority");
        for event in &asks { engine.acknowledge(event)?; }
        engine.cancel("dm").await?;
        done_rx.await?;
        let events = loop {
            let events = engine.poll(3).await?;
            if !events.is_empty() { break events; }
            tokio::task::yield_now().await;
        };
        assert!(matches!(events.as_slice(), [EngineEvent::ApprovalResolved { outcome: crate::EngineApprovalOutcome::Cancelled, reason, error_code, decided_at, decider, .. }] if reason == "cancelled" && error_code.as_deref() == Some("cancelled") && *decided_at > 0 && decider.is_none()), "terminal failure must close the pending card once with its exact error code, closure time and no fabricated human decider");
        for event in &events { engine.acknowledge(event)?; }
        assert!(engine.poll(4).await?.is_empty(), "late cancellation status must not produce a second notice");
        engine.shutdown().await;
        stop_tx.send(()).map_err(|()| "stop peer")?;
        peer.await??;
        Ok::<(), Box<dyn std::error::Error>>(())
    }).await??;
    Ok(())
}

async fn await_peer_result(
    reader: &mut BufReader<OwnedReadHalf>,
    writer: &mut OwnedWriteHalf,
    expected: &Id,
) -> crate::Result<()> {
    // At most sixteen host transport calls can precede a result on this connection.
    for _ in 0..=MAX_HOST_REQUESTS {
        let frame = read(reader).await?;
        if frame.method.is_none() {
            assert_eq!(&frame.id, expected, "result must acknowledge the exact PRX request");
            assert_eq!(
                frame.result,
                Some(json!({})),
                "each valid PRX request must receive an empty result, never an RPC error or no answer"
            );
            return Ok(());
        }
        match frame.method.as_deref() {
            Some("inbound.message") => {} // Keep these admission ACKs unknown in the fixture.
            Some("bridge.ping") => send(writer, wire::answer(&frame.id, None)).await?,
            _ => return Err(Error::State),
        }
    }
    Err(Error::Limit)
}

#[tokio::test]
async fn bridge_restart_closes_only_started_known_admissions_after_later_turn_frame() -> TestResult
{
    tokio::time::timeout(TEST_DEADLINE, async {
        let (dir, store) = store()?;
        let path = dir.path().join("bridge.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let mut state = State::new("agent");
        state.next_input = 5;
        for (ordinal, conversation, message, accepted, phase) in [
            (1, "dm", "z-old", true, TurnPhase::Running),
            (2, "dm", "queued", true, TurnPhase::Queued),
            (3, "dm", "unknown", false, TurnPhase::Running),
            (4, "other-dm", "other", true, TurnPhase::Running),
            (5, "dm", "a-later", true, TurnPhase::Queued),
        ] {
            let id = format!("m.{message}");
            let request = json!({"conversation_id":conversation,"message_id":message,"turn_id":id});
            state.turns.insert(State::key(conversation, &id), Turn {
                id, ordinal, conversation: conversation.into(), message: message.into(),
                request, accepted, phase, ..turn()
            });
        }
        let (first_tx, first_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            hello(&mut reader, &mut writer).await?;
            let id = Id::String("later-frame".into());
            send(&mut writer, wire::request(&id, "tool.event", json!({"conversation_id":"dm","turn_id":"m.a-later","state":"started"}))).await?;
            await_peer_result(&mut reader, &mut writer, &id).await?;
            first_tx.send(()).map_err(|()| Error::State)?;
            release_rx.await.map_err(|_| Error::State)?;
            let id = Id::String("authoritative-restart".into());
            send(&mut writer, wire::request(&id, "turn.status", json!({"conversation_id":"other-dm","turn_id":"m.other","state":"failed","error":{"code":"prx_restarted"}}))).await?;
            await_peer_result(&mut reader, &mut writer, &id).await?;
            done_tx.send(()).map_err(|()| Error::State)?;
            stop_rx.await.map_err(|_| Error::State)?;
            Ok::<(), Error>(())
        });
        let config = BridgeConfig { sync: None, socket: path, workspace_dir: dir.path().join("prx-workspace"), authorization: BridgeAuthorization::Full };
        let mut engine = BridgeEngine::new(&config, "agent")?;
        engine.restore(Some(&state.value()?))?;
        engine.attach_checkpoint(Arc::clone(&store), std::path::Path::new("/unused-rfd.sock"))?;
        engine.configure_authorization(&policy())?;
        first_rx.await?;
        let saved = State::restore(&store.load()?.engine.ok_or("journal")?, "agent")?;
        for (conversation, message, terminal) in [
            ("dm", "z-old", true), ("dm", "queued", false),
            ("dm", "unknown", false), ("other-dm", "other", false),
        ] {
            assert_eq!(saved.turns.get(&State::key(conversation, &format!("m.{message}"))).ok_or("turn")?.is_terminal(), terminal, "only a pre-hello observed running, accepted turn in the same conversation may close");
        }
        assert!(matches!(engine.poll(1).await?.as_slice(), [EngineEvent::VisibleFailure { message_id, reason: crate::EngineFailure::PrxRestarted, .. }] if message_id == "z-old"), "later input order, not lexical turn ID order, must produce one typed orphan failure");
        release_tx.send(()).map_err(|()| "release status")?;
        done_rx.await?;
        assert_eq!(engine.poll(2).await?.len(), 2, "an explicit PRX prx_restarted status must also produce its typed failure");
        engine.shutdown().await;
        stop_tx.send(()).map_err(|()| "stop peer")?;
        peer.await??;
        Ok::<(), Box<dyn std::error::Error>>(())
    }).await??;
    Ok(())
}

#[test]
fn bridge_orphan_eligibility_tracks_new_observation_and_resolved_admission() -> TestResult {
    let (_dir, store) = store()?;
    let mut state = State::new("agent");
    state.next_input = 3;
    for (ordinal, message, accepted) in
        [(1, "first", true), (2, "unknown", false), (3, "last", true)]
    {
        let id = format!("m.{message}");
        state.turns.insert(
            State::key("dm", &id),
            Turn {
                id: id.clone(),
                ordinal,
                message: message.into(),
                accepted,
                request: json!({"conversation_id":"dm","message_id":message,"turn_id":id}),
                ..turn()
            },
        );
    }
    let journal = Journal::new(state, store)?;
    journal.begin_recovery()?;
    for id in ["m.first", "m.unknown", "m.last"] {
        journal.receive("tool.event", &json!({"conversation_id":"dm","turn_id":id}))?;
    }
    let saved = journal.snapshot()?;
    assert!(
        saved.turns.get(&State::key("dm", "m.first")).ok_or("first")?.is_terminal(),
        "a turn first observed after hello still qualifies once a later frame proves it orphaned"
    );
    assert!(
        !saved.turns.get(&State::key("dm", "m.unknown")).ok_or("unknown")?.is_terminal(),
        "an unresolved admission must remain retryable despite later frames"
    );
    journal.update(|state| {
        state.turns.get_mut(&State::key("dm", "m.unknown")).ok_or(Error::State)?.accepted = true;
        Ok(())
    })?;
    journal.receive("tool.event", &json!({"conversation_id":"dm","turn_id":"m.last"}))?;
    assert!(
        journal
            .snapshot()?
            .turns
            .get(&State::key("dm", "m.unknown"))
            .ok_or("resolved")?
            .is_terminal(),
        "after duplicate admission confirms success, a subsequent later frame may close the observed orphan without another reconnect"
    );
    Ok(())
}

#[tokio::test]
async fn bridge_every_progress_request_gets_one_result_in_arrival_order() -> TestResult {
    tokio::time::timeout(TEST_DEADLINE, async {
        let (dir, store) = store()?;
        let path = dir.path().join("bridge.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            hello(&mut reader, &mut writer).await?;
            let input = read(&mut reader).await?;
            send(&mut writer, json!({"jsonrpc":"2.0","id":input.id,"result":{"ok":true}})).await?;
            let frames = [
                ("turn.status", json!({"state":"started"})),
                ("turn.status", json!({"state":"thinking"})),
                ("reply.typing", json!({"on":true,"idempotency_key":"ack-run:1"})),
                ("tool.event", json!({"state":"started","tool":"fixture"})),
                ("reply.surface", json!({"surface_id":"mirror","idempotency_key":"ack-run:2"})),
                ("reply.text", reply("ack-run:3", "one answer", true)),
                ("turn.status", json!({"state":"done"})),
                ("future.extension", json!({})),
            ];
            for (index, (method, mut params)) in frames.into_iter().enumerate() {
                params["conversation_id"] = json!("dm");
                params["turn_id"] = json!("m.input");
                let id = Id::String(format!("ack-frame-{index}"));
                send(&mut writer, wire::request(&id, method, params)).await?;
                // PRX waits for this result before it is allowed to produce the next frame.
                await_peer_result(&mut reader, &mut writer, &id).await?;
            }
            let replay_id = Id::String("ack-frame-6".into());
            for _ in 0..2 {
                send(&mut writer, wire::request(&replay_id, "turn.status", json!({"conversation_id":"dm","turn_id":"m.input","state":"done"}))).await?;
                await_peer_result(&mut reader, &mut writer, &replay_id).await?;
            }
            let barrier = Id::String("ack-replay-barrier".into());
            send(&mut writer, wire::request(&barrier, "future.extension", json!({"conversation_id":"dm","turn_id":"m.input"}))).await?;
            await_peer_result(&mut reader, &mut writer, &barrier).await?;
            done_tx.send(()).map_err(|()| Error::State)?;
            stop_rx.await.map_err(|_| Error::State)?;
            Ok::<(), Error>(())
        });
        let config = BridgeConfig { sync: None, socket: path, workspace_dir: dir.path().join("prx-workspace"), authorization: BridgeAuthorization::Full };
        let mut engine = BridgeEngine::new(&config, "agent")?;
        engine.attach_checkpoint(store, std::path::Path::new("/unused-rfd.sock"))?;
        engine.configure_authorization(&policy())?;
        engine.set_sender(json!({"principal_id":"human","device_id":"device","kind":"human","trust":"unverified","is_self":false}))?;
        engine.submit(EngineInput { conversation: ConversationInput { conversation_id: "dm", message_id: "input", text: "question" }, sender_display_name: "Human", chat_kind: "direct", mentioned: false }, 1).await?;
        done_rx.await?;
        let events = engine.poll(2).await?;
        assert!(matches!(events.as_slice(), [EngineEvent::Intents { intents, .. }] if intents.as_slice() == [crate::Intent::ReplyText("one answer".into())]), "ACK-only progress and mirror frames must never suppress or duplicate the final text");
        for event in &events { engine.acknowledge(event)?; }
        assert!(engine.poll(3).await?.is_empty(), "one result per frame must leave one retired user-visible answer");
        engine.shutdown().await;
        stop_tx.send(()).map_err(|()| "stop peer")?;
        peer.await??;
        Ok::<(), Box<dyn std::error::Error>>(())
    }).await??;
    Ok(())
}

#[test]
fn bridge_object_names_are_anchored_and_verified_during_copy() -> TestResult {
    const SAMPLE_BYTES: u64 = 11;
    const SAMPLE_SHA: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    let (dir, _store) = store()?;
    let objects = Objects::create(&dir.path().join("state.json"), "agent")?;
    let other = Objects::create(&dir.path().join("state.json"), "other-agent")?;
    assert_ne!(objects.path(), other.path(), "each account requires a distinct object namespace");
    assert_eq!(
        std::fs::metadata(objects.path())?.permissions().mode() & 0o777,
        0o700,
        "object directories must remain owner-only"
    );
    std::fs::write(objects.path().join("object"), b"hello world")?;
    std::os::unix::fs::symlink(objects.path().join("object"), objects.path().join("link"))?;
    std::fs::create_dir(objects.path().join("folder"))?;
    let mut copied = Vec::new();
    objects.copy_verified("object", SAMPLE_BYTES, SAMPLE_SHA, &mut copied)?;
    assert_eq!(
        copied, b"hello world",
        "hash verification must cover the exact bytes written into staging"
    );
    for name in [
        "",
        ".",
        "..",
        "../object",
        "dir/object",
        "/object",
        "bad\\object",
        "bad\0object",
        "link",
        "folder",
    ] {
        assert!(
            objects.copy_verified(name, SAMPLE_BYTES, SAMPLE_SHA, &mut std::io::sink()).is_err(),
            "a peer name must never escape its directory or open a symlink/non-file"
        );
    }
    assert!(
        objects
            .copy_verified(
                "object",
                SAMPLE_BYTES.saturating_add(1),
                SAMPLE_SHA,
                &mut std::io::sink()
            )
            .is_err(),
        "size mismatch must fail before a caller commits staging"
    );
    assert!(
        objects.copy_verified("object", SAMPLE_BYTES, "incorrect", &mut std::io::sink()).is_err(),
        "digest mismatch must fail even when the file length matches"
    );
    Ok(())
}

#[test]
fn bridge_object_directory_rejects_loose_permissions_and_symlink_roots() -> TestResult {
    let (dir, _store) = store()?;
    let path = dir.path().join("state.json");
    let objects = Objects::create(&path, "agent")?;
    assert_eq!(
        Objects::create(&path, "agent")?.path(),
        objects.path(),
        "object namespace must remain stable across reconnects/restarts"
    );
    std::fs::set_permissions(objects.path(), std::fs::Permissions::from_mode(0o755))?;
    assert!(
        Objects::create(&path, "agent").is_err(),
        "an existing loose object directory must be refused, not silently adopted"
    );
    std::fs::set_permissions(objects.path(), std::fs::Permissions::from_mode(0o700))?;
    let (fresh, _fresh_store) = store()?;
    std::os::unix::fs::symlink(dir.path(), fresh.path().join("bridge-objects"))?;
    assert!(
        Objects::create(&fresh.path().join("state.json"), "agent").is_err(),
        "the shared object parent must not follow a symlink"
    );
    Ok(())
}

#[test]
fn bridge_agent_update_cancellation_is_interruption_without_a_user_error() -> TestResult {
    for code in ["cancelled", "turn_aborted", "agent_updated"] {
        let (_dir, store) = store()?;
        let mut state = State::new("agent");
        state.next_input = 1;
        state.turns.insert(State::key("dm", "m.input"), turn());
        let journal = Journal::new(state, store)?;
        journal.receive("turn.status", &json!({"conversation_id":"dm","turn_id":"m.input","state":"failed","error":{"code":code}}))?;
        assert!(
            matches!(journal.snapshot()?.events().as_slice(), [EngineEvent::Intents { intents, .. }] if intents.is_empty()),
            "agent-record socket restarts must retire interrupted work without an error message"
        );
        journal.complete("dm", "input")?;
        assert!(
            journal.snapshot()?.turns.is_empty(),
            "an interrupted accepted turn must retire rather than become eligible for input resend"
        );
    }
    Ok(())
}

#[test]
fn bridge_p9_terminal_request_ids_survive_restart_and_refuse_conflicts() -> TestResult {
    let (_dir, store) = store()?;
    let mut state = State::new("agent");
    state.next_input = 1;
    state.turns.insert(State::key("dm", "m.input"), turn());
    let journal = Journal::new(state, Arc::clone(&store))?;
    let id = Id::String("prx-update-1".into());
    let params = json!({"conversation_id":"dm","turn_id":"m.input","state":"failed","error":{"code":"agent_updated"},"idempotency_key":"update:1"});
    journal.receive_request(&id, "turn.status", &params)?;
    let saved = journal.snapshot()?.value()?;
    let restarted = Journal::new(State::restore(&saved, "agent")?, store)?;
    restarted.receive_request(&id, "turn.status", &params)?;
    assert_eq!(
        restarted.snapshot()?.value()?,
        saved,
        "P9 replay of the same request id must preserve the exact durable terminal effect"
    );
    assert!(
        matches!(restarted.snapshot()?.events().as_slice(), [EngineEvent::Intents { intents, .. }] if intents.is_empty()),
        "agent_updated must retire softly without an extra chat error"
    );
    let notes = restarted.pending_progress()?;
    assert_eq!(
        notes.len(),
        1,
        "live and replayed terminal ids must produce one durable progress effect"
    );
    assert_eq!(
        notes.first().and_then(|note| note.get("state")),
        Some(&json!("interrupted")),
        "P9 uses the explicit interruption state"
    );
    assert_eq!(
        notes.first().and_then(|note| note.get("reason")),
        Some(&json!("agent_updated")),
        "P9 cause comes from its code without a timing/user-stop inference"
    );
    restarted.complete("dm", "input")?;
    restarted.receive_request(&id, "turn.status", &params)?;
    assert!(
        restarted.snapshot()?.events().is_empty(),
        "a replay after terminal retirement must remain answerable without another output"
    );
    let mut changed = params;
    changed["error"]["code"] = json!("prx_restarted");
    assert!(
        matches!(
            restarted.receive_request(&id, "turn.status", &changed),
            Err(Error::EngineRejected)
        ),
        "the same request id with a changed body is a conflict, not another terminal event"
    );
    assert!(
        restarted.snapshot()?.events().is_empty(),
        "a conflicting replay must not mutate the retired turn"
    );
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn bridge_socket_path_capacity_checks_full_encoded_path_before_startup() -> TestResult {
    const MACOS_SUN_PATH_BYTES: usize = 104;
    const LINUX_SUN_PATH_BYTES: usize = 108;
    let capacity =
        if cfg!(target_os = "macos") { MACOS_SUN_PATH_BYTES } else { LINUX_SUN_PATH_BYTES };
    let valid = BridgeConfig {
        workspace_dir: "/private/prx-workspace".into(),
        sync: None,
        socket: format!("/{}", "s".repeat(capacity.saturating_sub(2))).into(),
        authorization: BridgeAuthorization::Full,
    };
    assert!(
        BridgeEngine::new(&valid, "agent").is_ok(),
        "a full path leaving room for the terminator must fit the native socket address"
    );
    let invalid = BridgeConfig {
        sync: None,
        socket: format!("/{}", "s".repeat(capacity.saturating_sub(1))).into(),
        ..valid
    };
    let Err(error) = BridgeEngine::new(&invalid, "agent") else {
        return Err("overlong socket path accepted".into());
    };
    assert!(
        matches!(&error, Error::BridgeSocketPath { bytes } if *bytes == capacity),
        "constructor must report the complete path's byte count rather than wait for connect failure"
    );
    let diagnostic = error.to_string();
    assert!(
        diagnostic.contains("104")
            && diagnostic.contains("108")
            && diagnostic.contains("full path"),
        "startup error must explain both platform capacities and the full-path constraint"
    );
    let config = crate::Config {
        socket: "/private/rfd.sock".into(),
        state_file: "/private/state.json".into(),
        account_id: "agent".into(),
        rules: Vec::new(),
        engine: Some(crate::EngineConfig::Bridge { bridge: invalid }),
        poll_interval_ms: 250,
        max_pending_turns: 0,
    };
    assert!(
        matches!(config.validate(), Err(Error::BridgeSocketPath { .. })),
        "configuration must fail before credentials or RFD are touched"
    );
    for path in [format!("/{}", "é".repeat(capacity / 2)), "/private/bad\0socket".into()] {
        let config = BridgeConfig {
            workspace_dir: "/private/prx-workspace".into(),
            sync: None,
            socket: path.into(),
            authorization: BridgeAuthorization::Full,
        };
        assert!(
            matches!(BridgeEngine::new(&config, "agent"), Err(Error::BridgeSocketPath { .. })),
            "path validation must count encoded bytes and refuse embedded NUL"
        );
    }
    Ok(())
}

async fn permanently_refusing_peer(
    listener: UnixListener,
    refused: tokio::sync::oneshot::Sender<()>,
    done: tokio::sync::oneshot::Sender<()>,
    stop: tokio::sync::oneshot::Receiver<()>,
) -> crate::Result<()> {
    let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
    let (reader, mut writer) = socket.into_split();
    let mut reader = BufReader::new(reader);
    hello(&mut reader, &mut writer).await?;
    let deleted = read(&mut reader).await?;
    assert_eq!(
        deleted.method.as_deref(),
        Some("inbound.message_deleted"),
        "the fixture must refuse the queued erasure obligation"
    );
    send(
        &mut writer,
        json!({"jsonrpc":"2.0","id":deleted.id,
        "error":{"code":-32602,"message":"remote text must not be retained"}}),
    )
    .await?;
    refused.send(()).map_err(|()| Error::State)?;
    let (mut input, mut control) = (false, false);
    for _ in 0..MAX_HOST_REQUESTS {
        let frame = read(&mut reader).await?;
        match frame.method.as_deref() {
            Some("inbound.message") => {
                assert!(!input, "the following input must be delivered once");
                let params = frame.params.as_ref().ok_or(Error::State)?;
                assert_eq!(
                    params.get("message_id"),
                    Some(&json!("input")),
                    "the delete barrier must release the following input"
                );
                let sender = params.get("sender").and_then(Value::as_object).ok_or(Error::State)?;
                assert!(
                    !sender.contains_key("extra") && !sender.contains_key("timestamp_ms"),
                    "input Sender must not pass event metadata to a strict peer"
                );
                assert_eq!(
                    params.get("timestamp_ms"),
                    Some(&json!(42)),
                    "input event time must stay in the envelope"
                );
                input = true;
            }
            Some("inbound.control") => control = true,
            Some("bridge.ping") => {}
            _ => return Err(Error::State), // A repeated delete or a new hello fails this session.
        }
        send(&mut writer, json!({"jsonrpc":"2.0","id":frame.id,"result":{"ok":true}})).await?;
        if input && control {
            done.send(()).map_err(|()| Error::State)?;
            stop.await.map_err(|_| Error::State)?;
            return Ok(());
        }
    }
    Err(Error::Limit)
}

#[tokio::test]
async fn refused_delete_keeps_session_delivering_input_and_other_lifecycle_once() -> TestResult {
    tokio::time::timeout(TEST_DEADLINE, async {
        let (dir, store) = store()?;
        let path = dir.path().join("bridge.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let config = BridgeConfig {
            sync: None,
            socket: path,
            workspace_dir: dir.path().join("prx-workspace"),
            authorization: BridgeAuthorization::Full,
        };
        let (refused_tx, refused_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(permanently_refusing_peer(listener, refused_tx, done_tx, stop_rx));
        let mut engine = BridgeEngine::new(&config, "agent")?;
        engine.attach_checkpoint(Arc::clone(&store), std::path::Path::new("/unused-rfd.sock"))?;
        let sender = json!({"principal_id":"human", "device_id":"device", "kind":"human",
            "trust":"unverified", "is_self":false, "timestamp_ms":42, "extra":"event metadata"});
        engine.delete_message("dm", "deleted", &sender, 1).await?;
        engine.configure_authorization(&policy())?;
        refused_rx.await?;
        engine.bridge_control("dm", "agent_added", 2, 2).await?;
        engine.set_sender(sender)?;
        engine
            .submit(
                EngineInput {
                    conversation: ConversationInput {
                        conversation_id: "dm",
                        message_id: "input",
                        text: "following question",
                    },
                    sender_display_name: "Human",
                    chat_kind: "direct",
                    mentioned: true,
                },
                2,
            )
            .await?;
        done_rx.await?;
        let saved = State::restore(&store.load()?.engine.ok_or("journal")?, "agent")?;
        let row = saved.lifecycle.iter().find(|row| row.deletes).ok_or("delete row")?;
        assert_eq!(
            row.refused_code,
            Some(-32602),
            "permanent refusal must persist before continuing"
        );
        assert!(
            !row.accepted && !row.pending(),
            "unconfirmed erasure is terminal, never accepted or replayable"
        );
        engine.shutdown().await;
        stop_tx.send(()).map_err(|()| "stop peer")?;
        peer.await??;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await??;
    Ok(())
}

#[test]
fn refused_lifecycle_survives_restore_without_becoming_an_erasure_receipt() -> TestResult {
    let (_dir, store) = store()?;
    let journal = Journal::new(State::new("agent"), Arc::clone(&store))?;
    for (key, code) in [("method-refused", -32601), ("params-refused", -32602)] {
        journal.enqueue_lifecycle(
            "inbound.message_deleted",
            json!({"conversation_id":"dm"}),
            key.into(),
            true,
            "",
        )?;
        assert!(journal.refuse_lifecycle(key, code)?, "first refusal must produce one diagnostic");
        assert!(
            !journal.refuse_lifecycle(key, code)?,
            "same terminal refusal must not log or mutate twice"
        );
        assert!(!journal.lifecycle_accepted(key)?, "refusal is not confirmation of remote erasure");
    }
    let saved = store.load()?.engine.ok_or("saved journal")?;
    let restored = Journal::new(State::restore(&saved, "agent")?, store)?;
    restored.begin_recovery()?;
    for row in restored.snapshot()?.lifecycle {
        assert!(
            !row.pending() && !row.accepted,
            "restart must preserve terminal unconfirmed obligations"
        );
        assert!(
            row.refused_code.is_some(),
            "refusal code survives peer recovery without remote text"
        );
    }
    assert!(
        !saved.to_string().contains("remote text"),
        "only numeric refusal metadata may persist"
    );
    Ok(())
}

#[tokio::test]
async fn transient_lifecycle_refusal_reconnects_and_replays_before_acceptance() -> TestResult {
    tokio::time::timeout(TEST_DEADLINE, async {
        let (dir, store) = store()?;
        let path = dir.path().join("bridge.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let config = BridgeConfig { sync: None, socket: path,
            workspace_dir: dir.path().join("prx-workspace"), authorization: BridgeAuthorization::Full };
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            hello(&mut reader, &mut writer).await?;
            let first = read(&mut reader).await?;
            assert_eq!(first.method.as_deref(), Some("inbound.message_deleted"), "fixture must refuse a lifecycle request");
            send(&mut writer, json!({"jsonrpc":"2.0","id":first.id,"error":{"code":-32001,"message":"temporary"}})).await?;
            assert!(read(&mut reader).await.is_err(), "transient refusal must still disconnect");
            drop(reader); drop(writer);
            let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            hello(&mut reader, &mut writer).await?;
            let repeated = read(&mut reader).await?;
            assert_eq!(repeated.method.as_deref(), Some("inbound.message_deleted"), "transient lifecycle must be retried");
            assert_eq!(repeated.params, first.params, "transient retry must retain the exact request body");
            send(&mut writer, json!({"jsonrpc":"2.0","id":repeated.id,"result":{"erased":true}})).await?;
            // An explicit request/response barrier ensures the receipt was processed first.
            send(&mut writer, wire::request(&Id::String("barrier".into()), "future.extension", json!({}))).await?;
            assert!(read(&mut reader).await?.result.is_some(), "session must continue after the erasure receipt");
            done_tx.send(()).map_err(|()| Error::State)?;
            stop_rx.await.map_err(|_| Error::State)?;
            Ok::<(), Error>(())
        });
        let mut engine = BridgeEngine::new(&config, "agent")?;
        engine.attach_checkpoint(Arc::clone(&store), std::path::Path::new("/unused-rfd.sock"))?;
        let sender = json!({"principal_id":"human","device_id":"device","kind":"human"});
        engine.delete_message("dm", "deleted", &sender, 1).await?;
        engine.configure_authorization(&policy())?;
        done_rx.await?;
        let saved = State::restore(&store.load()?.engine.ok_or("journal")?, "agent")?;
        let row = saved.lifecycle.front().ok_or("delete row")?;
        assert!(row.accepted && row.refused_code.is_none(), "transient failure must permit a later confirmed erasure");
        engine.shutdown().await;
        stop_tx.send(()).map_err(|()| "stop peer")?;
        peer.await??;
        Ok::<(), Box<dyn std::error::Error>>(())
    }).await??;
    Ok(())
}

fn setup_group_approval_journal(
    store: Arc<CheckpointStore>,
    group_id: &str,
    decision_id: &str,
) -> crate::Result<Journal> {
    let args_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut initial = State::new("agent");
    initial.turns.insert(
        State::key(group_id, "m.post1"),
        Turn {
            id: "m.post1".into(),
            ordinal: 1,
            conversation: group_id.into(),
            message: "post1".into(),
            group_post: Some("post1".into()),
            request: json!({
                "conversation_id": group_id,
                "message_id": "post1",
                "turn_id": "m.post1",
                "sender": {
                    "principal_id": "group-member-anchor",
                    "device_id": "group-member-anchor",
                    "kind": "human"
                },
                "chat": {
                    "conversation_id": group_id,
                    "kind": "group",
                    "member_count": 3,
                    "mentioned": true
                }
            }),
            accepted: true,
            forwarded: true,
            text: String::new(),
            outputs: VecDeque::new(),
            next_output: 0,
            phase: TurnPhase::Running,
            saw_final: false,
            mentions: Vec::new(),
        },
    );
    let journal = Journal::new(initial, store)?;
    journal.update(|state| {
        state.approvals.receive(
            "agent",
            "post1",
            0,
            super::approval::Request::parse(&json!({
                "conversation_id": group_id,
                "turn_id": "m.post1",
                "approval_id": decision_id,
                "tool_name": "shell.exec",
                "arguments_redacted": {"cmd": "date"},
                "args_hash": args_hash,
                "risk": "high",
                "expires_at_ms": 200_000,
                "rationale": null
            }))?,
        )
    })?;
    Ok(journal)
}

fn denied_group_task(conv: &str, task_id: &str, arg_hash: &str, decider_principal: &str) -> Value {
    json!({
        "conversation_id": conv,
        "task_id": task_id,
        "assignee": "agent_principal",
        "actors": {
            "requester": {
                "principal_id": decider_principal,
                "actor_kind": "human",
                "actor_kind_verified": true
            }
        },
        "approval_decisions": [{
            "status": "denied",
            "delivery_state": "applied",
            "reason_code": null,
            "arguments_hash": arg_hash,
            "expires_at": 200,
            "grant_id": "grant_1",
            "decider": {
                "principal_id": decider_principal,
                "device_id": "owner_device_1"
            },
            "task_binding": {
                "conversation_id": conv,
                "task_id": task_id,
                "step_id": "approval",
                "requester": decider_principal,
                "assignee": "agent_principal"
            }
        }]
    })
}

#[test]
#[allow(clippy::too_many_lines)]
fn group_turn_approval_accepts_custodian_dm_decision_and_rejects_non_custodian_or_group_bound_task()
-> TestResult {
    let (_dir, store) = store()?;
    let group_id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let dm_id = "dm:agent-anchor:owner-anchor";
    let decision_id = "dec_group_1";
    let journal = setup_group_approval_journal(store, group_id, decision_id)?;

    // Negative control 1: without custodian configured, group ApprovalRequired is withheld.
    assert!(
        journal.snapshot()?.events_with_custodian(None).is_empty(),
        "group approval must not emit unroutable group-scoped ApprovalRequired without custodian"
    );

    let custodian = crate::CustodianApprovalScope {
        owner_principal_id: "owner_principal_1".into(),
        owner_anchor: "owner_anchor_1".into(),
        dm_conversation_id: dm_id.into(),
    };
    journal.set_custodian(custodian.clone())?;
    {
        let mut stripped = journal.snapshot()?;
        stripped.turns.clear();
        assert!(
            stripped.events_with_custodian(Some(&custodian)).is_empty(),
            "busy turn stripped from snapshot must not emit group-scoped ApprovalRequired"
        );
    }
    let emitted = journal.snapshot()?.events_with_custodian(Some(&custodian));
    let Some(EngineEvent::ApprovalRequired { conversation_id, approval, .. }) = emitted.first()
    else {
        return Err("expected ApprovalRequired event".into());
    };
    assert_eq!(conversation_id, group_id);
    assert_eq!(approval.arguments_summary["conversation_id"], json!(dm_id));

    let expected_task_id = format!(
        "prx-{}",
        ramflux_protocol::hash_base64url(
            "ramflux.agent.prx.task.v1",
            &ramflux_protocol::canonical_json_bytes(&(dm_id, decision_id))?,
        )
    );
    let arguments = crate::runner_approval::grant_arguments(decision_id, approval);
    let expected_arg_hash = ramflux_protocol::hash_base64url(
        ramflux_protocol::domain::MCP_GRANT,
        &ramflux_protocol::canonical_json_bytes(&arguments)?,
    );

    // Negative control 1b: empty approval_decisions (packet still in flight) returns ApprovalAuthorityPending,
    // while conflicting `"approved"` row when `approved=false` (or missing grant in grants list when `approved=true`)
    // separates transient pending from permanent Unauthorized.
    let pending_packet_task = json!({
        "conversation_id": dm_id,
        "task_id": expected_task_id,
        "assignee": "agent_principal",
        "approval_decisions": []
    });
    assert!(matches!(
        journal.choose_task(
            (group_id, "post1", decision_id),
            true,
            &pending_packet_task,
            &json!({"grants": []}),
            100_000
        ),
        Err(Error::ApprovalAuthorityPending)
    ));
    assert!(matches!(
        journal.choose_task(
            (group_id, "post1", decision_id),
            true,
            &denied_group_task(dm_id, &expected_task_id, &expected_arg_hash, "owner_principal_1"),
            &json!({"grants": []}),
            100_000
        ),
        Err(Error::Unauthorized)
    ));

    // Negative control 2: non-custodian principal is rejected.
    let intruder_task =
        denied_group_task(dm_id, &expected_task_id, &expected_arg_hash, "group_member_intruder");
    let intruder_res = journal.choose_task(
        (group_id, "post1", decision_id),
        false,
        &intruder_task,
        &Value::Null,
        100_000,
    );
    assert!(matches!(intruder_res, Err(Error::Unauthorized)));

    // Negative control 3: task bound to group_id instead of custodian dm_id is rejected.
    let wrong_conv_task =
        denied_group_task(group_id, &expected_task_id, &expected_arg_hash, "owner_principal_1");
    let wrong_conv_res = journal.choose_task(
        (group_id, "post1", decision_id),
        false,
        &wrong_conv_task,
        &Value::Null,
        100_000,
    );
    assert!(matches!(wrong_conv_res, Err(Error::Unauthorized)));

    // Positive control: verified human custodian denial receipt on custodian DM queues Ready decision.
    let valid_task =
        denied_group_task(dm_id, &expected_task_id, &expected_arg_hash, "owner_principal_1");
    let chosen_res = journal.choose_task(
        (group_id, "post1", decision_id),
        false,
        &valid_task,
        &Value::Null,
        100_000,
    );
    assert!(
        matches!(chosen_res, Err(Error::EngineUnavailable)),
        "Ready phase returns EngineUnavailable until socket receipt confirms Matched, got {chosen_res:?}"
    );
    Ok(())
}

struct StaleCardTestBus {
    publish_mode: crate::Result<Value>,
    publish_calls: Vec<Value>,
    submitted_replies: Vec<Value>,
}

impl crate::AgentBus for StaleCardTestBus {
    fn request(
        &mut self,
        method: &str,
        body: Value,
        _operation: Option<&str>,
    ) -> impl std::future::Future<Output = crate::Result<Value>> {
        let out = match method {
            "agent.approval.publish" => {
                self.publish_calls.push(body);
                match &self.publish_mode {
                    Ok(v) => Ok(v.clone()),
                    Err(Error::Bus) => Err(Error::Bus),
                    Err(Error::SurfaceRefused(code)) => Err(Error::SurfaceRefused(*code)),
                    Err(_) => Err(Error::State),
                }
            }
            "message.receive" => Ok(json!({})),
            "account.status" => Ok(json!({
                "principal_id": "agent-principal",
                "client_mode": "headless_ai",
                "local_device_authorized": true
            })),
            "device.list" => Ok(json!({
                "principal_id": "agent-principal",
                "local_device_id": "agent-device",
                "devices": [{"device_id": "agent-device"}]
            })),
            "identity.directory" => Ok(json!({
                "identities": [
                    {
                        "principal_id": "agent-principal",
                        "contact_identity_commitment": "agent-anchor",
                        "is_self": true,
                        "kind": "headless_ai"
                    },
                    {
                        "principal_id": "human-principal",
                        "contact_identity_commitment": "human-anchor",
                        "kind": "human",
                        "safety_state": "verified",
                        "devices": [{"device_id": "human-device", "target_delivery_id": "human-target"}]
                    }
                ],
                "next_cursor": null
            })),
            "conversation.directory" => Ok(json!({
                "conversations": [{
                    "id": "dm:agent-anchor:human-anchor",
                    "kind": "direct",
                    "group_id": null,
                    "participants": ["agent-principal", "human-principal"]
                }],
                "next_cursor": null
            })),
            "message.read" => Ok(json!({
                "schema": ramflux_sdk::typed_read_model::READ_MODEL_SCHEMA,
                "snapshot_sequence": 42,
                "message": {
                    "id": body["message_id"],
                    "conversation_id": body["conversation_id"],
                    "hlc_ms": 1_500_u64,
                    "revision": 1_u64,
                    "is_own": false,
                    "state": "content",
                    "kind": "message",
                    "text": "hello after self-heal",
                    "author": {
                        "account_anchor": "human-anchor",
                        "device_id": "human-device",
                        "device_epoch": 1
                    },
                    "content": {"message": {"text": "hello after self-heal"}}
                }
            })),
            "attachment.limits" => Ok(json!({
                "max_file_bytes": 1_048_576_u64,
                "max_files": 4_u64
            })),
            "message.submit" => {
                self.submitted_replies.push(body);
                Ok(json!({"accepted": true}))
            }
            _ => Err(Error::Unauthorized),
        };
        std::future::ready(out)
    }

    async fn next_event(&mut self) -> crate::Result<ramflux_sdk::LocalBusFrame> {
        std::future::pending().await
    }
}

fn seed_dirty_cancelled_bridge_state(
    state_path: &std::path::Path,
    group_id: &str,
    stale_id: &str,
) -> TestResult {
    let engine_json = json!({
        "schema": "ramflux.agent.bridge.v1",
        "account": "agent",
        "turns": {},
        "files": {},
        "next_input": 1,
        "approvals": {
            "pending": {},
            "next": 1,
            "cancellations": {},
            "cards": {
                stale_id: {
                    "conversation": group_id,
                    "turn": "m.old_post",
                    "message": "old_post",
                    "tool": "shell.exec",
                    "ordinal": 1,
                    "chosen": null,
                    "resolution": {
                        "outcome": "cancelled",
                        "reason": "cancelled",
                        "error_code": "cancelled",
                        "decided_at": 1_700_000_000_000_u64,
                        "ready": true
                    },
                    "announced": false
                }
            }
        },
        "lifecycle": [],
        "next_lifecycle": 0,
        "receipts": [],
        "terminal_requests": [],
        "progress": [],
        "outbound": [],
        "next_progress": 0,
        "task_version": {},
        "open_tools": {},
        "stop_notices": [],
        "retired": {}
    });
    let seed_store = CheckpointStore::new(state_path.to_path_buf())?;
    seed_store.save_combined(
        &Checkpoint {
            account_id: "agent".into(),
            principal_id: "agent-principal".into(),
            device_id: "agent-device".into(),
            cursor: Some(10),
            ..Checkpoint::default()
        },
        engine_json,
    )?;
    Ok(())
}

#[test]
fn cancelling_unannounced_approval_suppresses_spurious_resolved_event() -> TestResult {
    let (_dir, initial_store) = store()?;
    let group_id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let journal = setup_group_approval_journal(initial_store, group_id, "dec_prevent_1")?;
    journal.cancel_approval((group_id, "post1", "dec_prevent_1"), 1_000)?;
    journal.update(|state| {
        state.approvals.terminal(group_id, "m.post1", "cancelled")?;
        state.approvals.release_outcomes();
        Ok(())
    })?;
    assert!(
        journal.snapshot()?.events().is_empty(),
        "unannounced approval cancelled before pending publish must not emit ApprovalResolved"
    );
    Ok(())
}

#[tokio::test]
async fn persisted_unadmitted_cancelled_card_self_heals_on_startup_without_starving_turns()
-> TestResult {
    let (dir, initial_store) = store()?;
    drop(initial_store);
    let group_id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let stale_id = "21fd4c88-c161-4636-96b3-dc9aaafa14b2";

    // Persisted dirty bridge-state.json reproduction (announced: false + outcome: cancelled, ready: true).
    let state_path = dir.path().join("dirty-bridge-state.json");
    std::fs::create_dir(dir.path().join("prx-ws-2"))?;
    seed_dirty_cancelled_bridge_state(&state_path, group_id, stale_id)?;

    let bridge_sock = dir.path().join("bridge-heal.sock");
    let listener = UnixListener::bind(&bridge_sock)?;
    std::fs::set_permissions(&bridge_sock, std::fs::Permissions::from_mode(0o600))?;
    let bridge_cfg = BridgeConfig {
        sync: None,
        socket: bridge_sock.clone(),
        workspace_dir: dir.path().join("prx-ws-2"),
        authorization: BridgeAuthorization::Supervised,
    };
    let host_cfg = crate::Config {
        socket: dir.path().join("rfd.sock"),
        state_file: state_path.clone(),
        account_id: "agent".into(),
        rules: Vec::new(),
        engine: Some(crate::EngineConfig::Bridge { bridge: bridge_cfg.clone() }),
        poll_interval_ms: 250,
        max_pending_turns: 8,
    };
    let engine = BridgeEngine::new(&bridge_cfg, "agent")?;
    let mut host = crate::AgentHost::new(host_cfg, engine)?;
    host.engine.configure_authorization(&ramflux_protocol::message::AgentRecord {
        lifecycle: "U".into(),
        config: Some(ramflux_protocol::message::AgentConfigData {
            autonomy: "supervised".into(),
            enabled: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    })?;

    // Negative control: transient transport failure (Error::Bus) MUST propagate so real outcomes
    // are not silently dropped during a temporary local-bus socket disconnect.
    let mut transient_bus = StaleCardTestBus {
        publish_mode: Err(Error::Bus),
        publish_calls: Vec::new(),
        submitted_replies: Vec::new(),
    };
    let transient_err = host
        .poll(&mut transient_bus, 1_000)
        .await
        .err()
        .ok_or("transient bus error must not be swallowed")?;
    assert!(matches!(transient_err, Error::Bus));
    assert_eq!(transient_bus.publish_calls.len(), 1);

    // Positive control: rfd ValidationFailed ("bridge outcome has no admitted binding") surfaces
    // as Error::SurfaceRefused(NotPermitted); poll retires the stale card in one pass.
    let mut refusal_bus = StaleCardTestBus {
        publish_mode: Err(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotPermitted)),
        publish_calls: Vec::new(),
        submitted_replies: Vec::new(),
    };
    host.poll(&mut refusal_bus, 1_001).await?;
    assert_eq!(refusal_bus.publish_calls.len(), 1);
    assert_eq!(
        host.checkpoint().last_refusal.as_ref().map(|r| r.reason),
        Some(ramflux_sdk::SurfaceRefusalCode::NotPermitted)
    );

    // Second poll makes zero publish retries: the stale card is permanently retired.
    host.poll(&mut refusal_bus, 1_002).await?;
    assert_eq!(
        refusal_bus.publish_calls.len(),
        1,
        "retired unadmitted card must never retry agent.approval.publish"
    );

    // Subsequent @Agent message enters a PRX turn normally and is pruned from persisted cards.
    let mut event = ramflux_sdk::LocalBusFrame::request(
        "evt-11",
        Some("agent".into()),
        "stream",
        "message.received",
        json!({
            "message": {
                "conversation_id": "dm:agent-anchor:human-anchor",
                "message_id": "msg-after-heal",
                "sender_id": "human-principal"
            }
        }),
    );
    event.kind = ramflux_sdk::LocalBusFrameKind::Event;
    event.seq = Some(11);
    host.apply(&mut refusal_bus, event, 2_000).await?;
    let persisted = host.checkpoint().engine.as_ref().ok_or("missing persisted engine state")?;
    assert_eq!(
        persisted["approvals"]["cards"],
        json!({}),
        "stale retired card must be pruned from persisted bridge-state.json once a new turn updates journal"
    );
    assert_eq!(
        persisted["turns"].as_object().map(serde_json::Map::len),
        Some(1),
        "new turn must stage normally after stale card self-heal"
    );

    host.engine.shutdown().await;
    drop(listener);
    Ok(())
}

#[test]
fn silent_pre_recovery_orphan_turns_retire_without_killing_active_approval_turns() -> TestResult {
    let (_dir, store) = store()?;
    let mut state = State::new("agent");
    state.next_input = 3;
    let stale_ts = crate::bus::now_ms().saturating_sub(600_000);
    for (ordinal, message, accepted, phase, ts) in [
        (1, "silent-orphan", true, TurnPhase::Running, stale_ts),
        (2, "awaiting-approval", true, TurnPhase::Running, stale_ts),
        (3, "stale-unaccepted", false, TurnPhase::Queued, stale_ts),
    ] {
        let id = format!("m.{message}");
        state.turns.insert(
            State::key("dm", &id),
            Turn {
                id: id.clone(),
                ordinal,
                message: message.into(),
                accepted,
                phase,
                request: json!({
                    "conversation_id": "dm",
                    "message_id": message,
                    "turn_id": id,
                    "timestamp_ms": ts,
                }),
                ..turn()
            },
        );
    }
    state.approvals.receive(
        "agent",
        "awaiting-approval",
        0,
        super::approval::Request::parse(&json!({
            "approval_id": "dec-live-1",
            "conversation_id": "dm",
            "turn_id": "m.awaiting-approval",
            "tool_name": "shell",
            "arguments_redacted": {"cmd": "echo ok"},
            "args_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "risk": "high",
            "expires_at_ms": crate::bus::now_ms().saturating_add(300_000)
        }))?,
    )?;

    let journal = Journal::new(state, store)?;
    journal.begin_recovery()?;
    assert!(
        !journal.snapshot()?.turns.contains_key(&State::key("dm", "m.stale-unaccepted")),
        "unaccepted turn older than 180s must be retired immediately on begin_recovery"
    );
    let retired = journal.retire_silent_recovery_orphans()?;
    assert_eq!(retired, 1, "exactly the silent orphan turn without an open approval must retire");
    let snap = journal.snapshot()?;
    assert!(
        snap.turns.get(&State::key("dm", "m.silent-orphan")).ok_or("orphan")?.is_terminal(),
        "silent pre-recovery orphan turn must transition to terminal PrxRestarted without waiting 240s"
    );
    assert!(
        !snap
            .turns
            .get(&State::key("dm", "m.awaiting-approval"))
            .ok_or("approval turn")?
            .is_terminal(),
        "negative control: turn holding an active human approval must not be killed as a silent orphan"
    );
    Ok(())
}

#[test]
fn stale_pre_reconnect_backlog_predicate_skips_old_messages_and_admits_recent_or_live() -> TestResult
{
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let config = crate::Config {
        socket: dir.path().join("rfd.sock"),
        account_id: "agent".into(),
        state_file: dir.path().join("state.json"),
        rules: vec![crate::Rule { pattern: "ping".into(), reply: "pong".into(), surface: None }],
        engine: None,
        poll_interval_ms: 250,
        max_pending_turns: 8,
    };
    let engine = crate::RuleEngine::new(&config)?;
    let mut host = crate::AgentHost::new(config, engine)?;
    let t0 = 1_798_166_300_000_u64;
    host.catchup_head_seq = Some(185);
    host.session_started_ms = Some(t0);

    assert!(
        host.is_stale_catchup_message(184, Some(t0 - 600_000), t0),
        "10-minute-old pre-subscribe backlog message must be skipped"
    );
    assert!(
        host.is_stale_catchup_message(188, Some(t0 - 600_000), t0 + 1_500),
        "10-minute-old offline Gateway inbox message drained after subscribe (seq > head_seq) must also be skipped"
    );
    assert!(
        !host.is_stale_catchup_message(184, Some(t0 - 30_000), t0),
        "negative control: recent 30s-old offline message must NOT be skipped"
    );
    assert!(
        !host.is_stale_catchup_message(191, Some(t0 + 500), t0 + 200_000),
        "negative control: live message authored after session_started_ms must NEVER be skipped"
    );
    assert!(
        !host.is_stale_catchup_message(5, Some(90), 500_000),
        "negative control: synthetic non-epoch test timestamps must never be treated as stale"
    );
    Ok(())
}

async fn run_transient_rfd_test_peer(
    listener: UnixListener,
    asked_tx: tokio::sync::oneshot::Sender<()>,
    drop_peer_rx: tokio::sync::oneshot::Receiver<()>,
    closed_tx: tokio::sync::oneshot::Sender<()>,
) -> Result<(), Error> {
    let (socket, _) = listener.accept().await.map_err(|_| Error::State)?;
    let (reader, mut writer) = socket.into_split();
    let mut reader = BufReader::new(reader);
    hello(&mut reader, &mut writer).await?;
    let input = read(&mut reader).await?;
    send(&mut writer, json!({"jsonrpc":"2.0","id":input.id,"result":{"ok":true}})).await?;
    send(
        &mut writer,
        wire::request(
            &Id::String("ask-1".into()),
            "approval.request",
            json!({
                "conversation_id": "dm",
                "turn_id": "m.input",
                "approval_id": "ask-1",
                "tool_name": "shell.exec",
                "arguments_redacted": {"cmd": "ls"},
                "args_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                "risk": "high",
                "expires_at_ms": null
            }),
        ),
    )
    .await?;
    assert!(read(&mut reader).await?.result.is_some());
    send(
        &mut writer,
        wire::request(
            &Id::String("unsol-1".into()),
            "reply.text",
            json!({
                "conversation_id": "dm",
                "turn_id": "cron-unsolicited-1",
                "idempotency_key": "unsol:1",
                "text": "tick",
                "final": true
            }),
        ),
    )
    .await?;
    let unsol_reply = read(&mut reader).await?;
    assert_eq!(
        unsol_reply.error.as_ref().map(|err| err.code),
        Some(-32603),
        "transient rfd bus error during unsolicited admission must return -32603 without dropping openprx socket"
    );
    asked_tx.send(()).map_err(|()| Error::State)?;
    drop_peer_rx.await.map_err(|_| Error::State)?;
    drop(reader);
    drop(writer);
    let _ = closed_tx.send(());
    Ok(())
}

#[tokio::test]
async fn transient_rfd_bus_errors_preserve_pending_bridge_approval_while_peer_disconnect_retires_it()
-> TestResult {
    let (dir, store) = store()?;
    let path = dir.path().join("bridge.sock");
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let config = BridgeConfig {
        sync: None,
        socket: path,
        workspace_dir: dir.path().join("prx-workspace"),
        authorization: BridgeAuthorization::Supervised,
    };
    let (asked_tx, asked_rx) = tokio::sync::oneshot::channel();
    let (drop_peer_tx, drop_peer_rx) = tokio::sync::oneshot::channel();
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
    let peer =
        tokio::spawn(run_transient_rfd_test_peer(listener, asked_tx, drop_peer_rx, closed_tx));

    let mut engine = BridgeEngine::new(&config, "agent")?;
    engine.attach_checkpoint(Arc::clone(&store), std::path::Path::new("/unused-rfd.sock"))?;
    engine.configure_authorization(&policy())?;
    engine.set_sender(json!({
        "principal_id": "human-root",
        "device_id": "human-device",
        "kind": "human",
        "trust": "unverified",
        "is_self": false,
        "timestamp_ms": 1
    }))?;
    engine
        .submit(
            EngineInput {
                conversation: ConversationInput {
                    conversation_id: "dm",
                    message_id: "input",
                    text: "run ls",
                },
                sender_display_name: "Human",
                chat_kind: "direct",
                mentioned: false,
            },
            1,
        )
        .await?;
    asked_rx.await?;
    assert_eq!(
        engine.approval_result(("dm", "input", "ask-1"))?,
        None,
        "transient rfd Error::Bus must preserve unexpired Phase::Pending approval (None, not Some(false))"
    );

    // Trigger actual peer bridge socket disconnect -> `approval_result` must become `Some(false)` (`Unavailable`).
    drop_peer_tx.send(()).map_err(|()| "drop peer")?;
    closed_rx.await?;
    let mut retired = false;
    for _ in 0..50_000 {
        if engine.approval_result(("dm", "input", "ask-1"))? == Some(false) {
            retired = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(retired, "expected openprx peer socket disconnect to retire orphaned Pending approval");
    engine.shutdown().await;
    peer.await??;
    Ok(())
}

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)]
async fn bridge_hello_advertises_reaction_v1_and_routes_dm_and_group_reactions_with_negatives()
-> TestResult {
    let (dir, store) = store()?;
    let bridge_sock = dir.path().join("bridge.sock");
    let rfd_sock = dir.path().join("rfd.sock");
    let listener = UnixListener::bind(&bridge_sock)?;
    std::fs::set_permissions(&bridge_sock, std::fs::Permissions::from_mode(0o600))?;
    let rfd_listener = UnixListener::bind(&rfd_sock)?;
    std::fs::set_permissions(&rfd_sock, std::fs::Permissions::from_mode(0o600))?;

    let group_id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let recorded_reacts: Arc<std::sync::Mutex<Vec<(String, Value)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded_for_rfd = Arc::clone(&recorded_reacts);

    let bus_ok = |req: &ramflux_sdk::LocalBusFrame, body: Value| -> ramflux_sdk::LocalBusFrame {
        let mut out = req.clone();
        out.kind = ramflux_sdk::LocalBusFrameKind::Response;
        out.ok = Some(true);
        out.body = body;
        out.error = None;
        out
    };
    let bus_err = |req: &ramflux_sdk::LocalBusFrame,
                   code: &str,
                   message: &str|
     -> ramflux_sdk::LocalBusFrame {
        let mut out = req.clone();
        out.kind = ramflux_sdk::LocalBusFrameKind::Error;
        out.ok = Some(false);
        out.body = Value::Null;
        out.error = Some(ramflux_sdk::LocalBusErrorBody {
            details: None,
            reason_code: None,
            code: code.into(),
            message: message.into(),
            retry_after_ms: None,
            cause: None,
        });
        out
    };

    let rfd_task = tokio::spawn(async move {
        while let Ok((stream, _)) = rfd_listener.accept().await {
            let recorded = Arc::clone(&recorded_for_rfd);
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt as _;
                let (mut read_half, mut write_half) = stream.into_split();
                let mut len_bytes = [0_u8; 4];
                while read_half.read_exact(&mut len_bytes).await.is_ok() {
                    let len = u32::from_be_bytes(len_bytes) as usize;
                    let mut buf = vec![0_u8; len];
                    if read_half.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    let Ok(req) = serde_json::from_slice::<ramflux_sdk::LocalBusFrame>(&buf) else {
                        break;
                    };
                    let resp = match req.method.as_str() {
                        "account.status" => bus_ok(
                            &req,
                            json!({
                                "state": "unlocked",
                                "principal_id": "agent-principal",
                                "client_mode": "headless_ai",
                                "local_device_authorized": true
                            }),
                        ),
                        "device.list" => bus_ok(
                            &req,
                            json!({
                                "principal_id": "agent-principal",
                                "local_device_id": "agent-device",
                                "devices": [{"device_id": "agent-device"}]
                            }),
                        ),
                        "identity.directory" => bus_ok(
                            &req,
                            json!({
                                "identities": [{
                                    "principal_id": "agent-principal",
                                    "contact_identity_commitment": "agent-anchor",
                                    "is_self": true,
                                    "kind": "headless_ai"
                                }],
                                "next_cursor": null
                            }),
                        ),
                        "conversation.directory" => bus_ok(
                            &req,
                            json!({
                                "conversations": [{
                                    "id": "dm:agent-human",
                                    "kind": "direct",
                                    "group_id": null,
                                    "participants": ["agent-principal", "human-principal"]
                                }],
                                "next_cursor": null
                            }),
                        ),
                        "group.list" => bus_ok(
                            &req,
                            json!({
                                "groups": [{
                                    "group_id": group_id,
                                    "name": "Dev Group",
                                    "state": "active",
                                    "members": 3
                                }],
                                "cursor": null
                            }),
                        ),
                        "conversation.react" => {
                            if req.body["message_id"] == "tombstoned-msg" {
                                bus_err(&req, "target_deleted", "target was deleted")
                            } else {
                                if let Ok(mut guard) = recorded.lock() {
                                    guard.push((req.method.clone(), req.body.clone()));
                                }
                                bus_ok(&req, json!({"delivery_state": "submitted"}))
                            }
                        }
                        "group.message.react" => {
                            if let Ok(mut guard) = recorded.lock() {
                                guard.push((req.method.clone(), req.body.clone()));
                            }
                            bus_ok(&req, json!({"state": "sent", "log_seq": 55}))
                        }
                        _ => bus_ok(&req, json!({})),
                    };
                    if let Ok(encoded) = ramflux_protocol::canonical_json_bytes(&resp)
                        && let Ok(out_len) = u32::try_from(encoded.len())
                    {
                        let _ = write_half.write_all(&out_len.to_be_bytes()).await;
                        let _ = write_half.write_all(&encoded).await;
                    }
                }
            });
        }
    });

    let config = BridgeConfig {
        sync: None,
        socket: bridge_sock,
        workspace_dir: dir.path().join("prx-workspace"),
        authorization: BridgeAuthorization::Full,
    };

    let peer_task = tokio::spawn(async move {
        let (stream, _) = tokio::time::timeout(TEST_DEADLINE, listener.accept()).await??;
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        // 1. Verify `bridge.hello` advertises `"bridge_reaction_v1"`!
        let hello_frame = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
        assert_eq!(hello_frame.method.as_deref(), Some("bridge.hello"));
        let caps = hello_frame
            .params
            .as_ref()
            .and_then(|p| p.get("capabilities"))
            .and_then(Value::as_array)
            .ok_or(Error::State)?;
        assert!(
            caps.iter().any(|c| c.as_str() == Some("bridge_reaction_v1")),
            "bridge.hello MUST advertise bridge_reaction_v1, got {caps:?}"
        );
        send(
            &mut writer,
            json!({
                "jsonrpc": "2.0",
                "id": hello_frame.id,
                "result": {
                    "ok": true,
                    "prx_version": "fixture",
                    "effective_autonomy": "full",
                    "capabilities": super::conn::REQUIRED_PEER_CAPABILITIES
                        .into_iter()
                        .chain(super::conn::OPTIONAL_PEER_CAPABILITIES)
                        .collect::<Vec<_>>()
                }
            }),
        )
        .await?;
        let ping = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
        assert_eq!(ping.method.as_deref(), Some("bridge.ping"));
        send(&mut writer, json!({"jsonrpc": "2.0", "id": ping.id, "result": {"ok": true}})).await?;

        // 2. Receive DM `inbound.message` and complete a standalone reaction turn (no reply.text)!
        let dm_in = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
        assert_eq!(dm_in.method.as_deref(), Some("inbound.message"));
        assert_eq!(
            dm_in.params.as_ref().and_then(|p| p.get("message_id")),
            Some(&json!("dm-msg-42"))
        );
        let dm_turn_id = dm_in
            .params
            .as_ref()
            .and_then(|p| p.get("turn_id"))
            .and_then(Value::as_str)
            .ok_or(Error::State)?
            .to_owned();
        send(&mut writer, json!({"jsonrpc": "2.0", "id": dm_in.id, "result": {"ok": true}}))
            .await?;

        // Omit `message_id` and `token` -> defaults to triggering `dm-msg-42` and `"👍"`.
        send(
            &mut writer,
            json!({
                "jsonrpc": "2.0",
                "id": "prx-react-1",
                "method": "reply.react",
                "params": {
                    "conversation_id": "dm:agent-human",
                    "turn_id": dm_turn_id,
                    "idempotency_key": "idem-dm-1"
                }
            }),
        )
        .await?;
        let r1 = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
        assert_eq!(
            r1.result,
            Some(json!({
                "ok": true,
                "message_id": "dm-msg-42",
                "token": "👍",
                "removed": false
            }))
        );

        // Idempotent replay with same `idem-dm-1` returns exact cached result without 2nd rfd call.
        send(
            &mut writer,
            json!({
                "jsonrpc": "2.0",
                "id": "prx-react-1b",
                "method": "reply.react",
                "params": {
                    "conversation_id": "dm:agent-human",
                    "turn_id": dm_turn_id,
                    "idempotency_key": "idem-dm-1"
                }
            }),
        )
        .await?;
        let r1b = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
        assert_eq!(r1b.result, r1.result);

        // Negative control: reusing `idem-dm-1` with different token MUST fail `-32602`!
        send(
            &mut writer,
            json!({
                "jsonrpc": "2.0",
                "id": "prx-react-conflict",
                "method": "reply.react",
                "params": {
                    "conversation_id": "dm:agent-human",
                    "turn_id": dm_turn_id,
                    "token": "🔥",
                    "idempotency_key": "idem-dm-1"
                }
            }),
        )
        .await?;
        let r_conflict = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
        assert_eq!(r_conflict.error.map(|e| e.code), Some(-32602));

        // Finish standalone reaction turn cleanly (`turn.status` `done` with zero `reply.text`).
        send(
            &mut writer,
            json!({
                "jsonrpc": "2.0",
                "id": "prx-done-1",
                "method": "turn.status",
                "params": {
                    "conversation_id": "dm:agent-human",
                    "turn_id": dm_turn_id,
                    "state": "done"
                }
            }),
        )
        .await?;
        let done_ack = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
        assert_eq!(done_ack.result, Some(json!({})));

        // 3. MLS Group reaction + unreact via `reply.reaction` alias + `mls:<group_id>` + synthetic edit turn!
        let grp_in = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
        assert_eq!(grp_in.method.as_deref(), Some("inbound.message"));
        let grp_turn_id = grp_in
            .params
            .as_ref()
            .and_then(|p| p.get("turn_id"))
            .and_then(Value::as_str)
            .ok_or(Error::State)?
            .to_owned();
        send(&mut writer, json!({"jsonrpc": "2.0", "id": grp_in.id, "result": {"ok": true}}))
            .await?;

        send(
            &mut writer,
            json!({
                "jsonrpc": "2.0",
                "id": "prx-grp-react",
                "method": "reply.reaction",
                "params": {
                    "conversation_id": format!("mls:{group_id}"),
                    "turn_id": grp_turn_id,
                    "token": "👍",
                    "idempotency_key": "idem-grp-add"
                }
            }),
        )
        .await?;
        let r_grp_add = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
        assert_eq!(
            r_grp_add.result,
            Some(json!({
                "ok": true,
                "message_id": "canon_post_22_chars___",
                "token": "👍",
                "removed": false
            }))
        );

        // Unreact (`remove: true`)
        send(
            &mut writer,
            json!({
                "jsonrpc": "2.0",
                "id": "prx-grp-unreact",
                "method": "reply.react",
                "params": {
                    "conversation_id": format!("mls:{group_id}"),
                    "turn_id": grp_turn_id,
                    "token": "👍",
                    "remove": true,
                    "idempotency_key": "idem-grp-rm"
                }
            }),
        )
        .await?;
        let r_grp_rm = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
        assert_eq!(
            r_grp_rm.result,
            Some(json!({
                "ok": true,
                "message_id": "canon_post_22_chars___",
                "token": "👍",
                "removed": true
            }))
        );

        // 4. Negative controls: invalid multi-char token, non-member conversation, tombstoned target!
        for (req_id, bad_params) in [
            (
                "prx-bad-token",
                json!({
                    "conversation_id": "dm:agent-human",
                    "message_id": "dm-msg-42",
                    "token": "not-an-emoji-12345"
                }),
            ),
            (
                "prx-bad-conv",
                json!({
                    "conversation_id": "dm:foreign-nonmember",
                    "message_id": "dm-msg-42",
                    "token": "👍"
                }),
            ),
            (
                "prx-tombstoned",
                json!({
                    "conversation_id": "dm:agent-human",
                    "message_id": "tombstoned-msg",
                    "token": "👍"
                }),
            ),
        ] {
            send(
                &mut writer,
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "reply.react",
                    "params": bad_params
                }),
            )
            .await?;
            let bad_resp = tokio::time::timeout(TEST_DEADLINE, read(&mut reader)).await??;
            assert_eq!(
                bad_resp.error.map(|e| e.code),
                Some(-32602),
                "{req_id} must fail-closed with -32602"
            );
        }

        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });

    let mut engine = BridgeEngine::new(&config, "agent")?;
    engine.attach_checkpoint(Arc::clone(&store), &rfd_sock)?;
    engine.configure_authorization(&policy())?;

    // Submit DM turn
    engine.set_sender(json!({
        "principal_id": "human-root",
        "device_id": "human-device",
        "kind": "human",
        "trust": "verified",
        "is_self": false,
        "timestamp_ms": 1000
    }))?;
    engine
        .submit(
            EngineInput {
                conversation: ConversationInput {
                    conversation_id: "dm:agent-human",
                    message_id: "dm-msg-42",
                    text: "like my message please",
                },
                sender_display_name: "Human",
                chat_kind: "direct",
                mentioned: true,
            },
            1000,
        )
        .await?;

    // Submit Group edited-post turn (`message_id` is synthetic edit id, `group_post` is canonical `post_id`)
    engine.set_sender(json!({
        "principal_id": "human-root",
        "device_id": "human-device",
        "kind": "human",
        "trust": "verified",
        "is_self": false,
        "timestamp_ms": 2000
    }))?;
    engine.set_inbound_facts(
        json!({
            "conversation_id": group_id,
            "kind": "group",
            "title": "Dev Group",
            "member_count": 3,
            "mentioned": true
        }),
        None,
        Some(54),
        Some("canon_post_22_chars___".into()),
    )?;
    engine
        .submit(
            EngineInput {
                conversation: ConversationInput {
                    conversation_id: group_id,
                    message_id: "edit-synth-rev2",
                    text: "@agent react to edited group post",
                },
                sender_display_name: "Human",
                chat_kind: "group",
                mentioned: true,
            },
            2000,
        )
        .await?;

    peer_task.await?.map_err(|e| -> Box<dyn std::error::Error> { e })?;

    // Standalone DM reaction turn must emit empty Intents on `done` and retire cleanly!
    let drained = engine.poll(3000).await?;
    assert!(
        drained.iter().any(|ev| matches!(
            ev,
            EngineEvent::Intents { conversation_id, message_id, intents }
                if conversation_id == "dm:agent-human" && message_id == "dm-msg-42" && intents.is_empty()
        )),
        "standalone reaction turn must emit zero-text terminal completion, len={}",
        drained.len()
    );

    let calls = recorded_reacts.lock().map_err(|_| "lock")?.clone();
    assert_eq!(
        calls.len(),
        3,
        "expected exactly 1 DM react (idempotent replay deduplicated!) + 2 group reacts, got {calls:?}"
    );
    assert_eq!(calls[0].0, "conversation.react");
    assert_eq!(calls[0].1["message_id"], "dm-msg-42");
    assert_eq!(calls[0].1["token"], "👍");
    assert_eq!(calls[0].1["remove"], false);
    assert_eq!(calls[1].0, "group.message.react");
    assert_eq!(calls[1].1["group_id"], group_id);
    assert_eq!(calls[1].1["post_id"], "canon_post_22_chars___");
    assert_eq!(calls[1].1["remove"], false);
    assert_eq!(calls[2].0, "group.message.react");
    assert_eq!(calls[2].1["remove"], true);

    engine.shutdown().await;
    rfd_task.abort();
    Ok(())
}
