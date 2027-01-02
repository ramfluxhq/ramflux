// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Adversarial positive and negative-control tests for `ramflux-agent-host` real-time voice
//! call auto-answer, pre-answer fail-closed gates, 20 ms 48 kHz PCM pump, 1M shared DM session
//! `TranscriptCommitted -> BridgeEngine -> SpeakDelta`, `BargeInDetected -> turn.cancel`, and
//! simultaneous E2EE DM approval card + `SpeakPrompt` + post-approval spoken resumption.

#![allow(
    clippy::too_many_lines,
    clippy::unused_async,
    clippy::unused_async_trait_impl,
    clippy::unused_self
)]

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ramflux_agent_host::{
    AgentBus, AgentHost, BridgeAuthorization, BridgeConfig, Checkpoint, CheckpointStore, Config,
    EngineConfig, EngineProvider, Error, Result as HostResult,
};
use ramflux_protocol::{decode_base64url, encode_base64url, message as g};
use ramflux_sdk::aura_host::client::{read_voice_frame, write_voice_frame};
use ramflux_sdk::aura_host::{
    ClientControl, HostEvent, Lane, ProblemReport, SessionMode, VOICE_BASELINE_CONTEXT_TOKENS,
    VOICE_PCM_BYTES_PER_FRAME, VOICE_PCM_SAMPLE_RATE_HZ, VOICE_PCM_SAMPLES_PER_FRAME,
    VOICE_RPC_PROTOCOL_VERSION, VoiceFrame, VoiceFrameKind, VoiceHostErrorCode,
};
use ramflux_sdk::{LocalBusFrame, LocalBusFrameKind};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::mpsc;

type TestResult = std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>;

const AGENT_ACCOUNT: &str = "agent-acc";
const AGENT_PRINCIPAL: &str = "agent.example";
const AGENT_ANCHOR: &str = "ERERERERERERERERERERERERERERERERERERERERERE";
const AGENT_DEVICE: &str = "agent-dev-1";

const OWNER_ACCOUNT: &str = "owner-acc";
const OWNER_PRINCIPAL: &str = "owner.example";
const OWNER_ANCHOR: &str = "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI";
const OWNER_DEVICE: &str = "owner-dev-1";

const STRANGER_PRINCIPAL: &str = "stranger.example";
const STRANGER_ANCHOR: &str = "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM";
const STRANGER_DEVICE: &str = "stranger-dev-1";

struct MockVoiceBus {
    record: g::AgentRecord,
    far_pcm_queue: VecDeque<Vec<u8>>,
    pushed_near_pcm: Vec<Vec<u8>>,
    answered_calls: Vec<(String, bool)>,
    rejected_calls: Vec<String>,
    hangup_calls: Vec<String>,
    published_approvals: Vec<Value>,
    started_grant_args: Option<Value>,
    task: Value,
    grants: Vec<Value>,
    dm_conversation_id: String,
    stranger_conversation_id: String,
}

impl MockVoiceBus {
    fn new(voice_enabled: Option<bool>, dm_policy: &str) -> Self {
        let dm_conversation_id =
            ramflux_protocol::message::dm_scope::derive(OWNER_ANCHOR, AGENT_ANCHOR)
                .unwrap_or_else(|_| "dm-owner-agent".into());
        let stranger_conversation_id =
            ramflux_protocol::message::dm_scope::derive(STRANGER_ANCHOR, AGENT_ANCHOR)
                .unwrap_or_else(|_| "dm-stranger-agent".into());
        let record = g::AgentRecord {
            agent_anchor: AGENT_ANCHOR.into(),
            custodian_anchor: OWNER_ANCHOR.into(),
            persona: Some(g::AgentPersona {
                name: "Voice Assistant".into(),
                avatar: String::new(),
                responsibility: "Full-duplex voice engineering".into(),
            }),
            host: None,
            config: Some(g::AgentConfigData {
                provider: "openai".into(),
                model: "gpt".into(),
                prompt: None,
                autonomy: "supervised".into(),
                tools: vec!["*".into()],
                enabled: Some(true),
                limits: None,
                voice_enabled,
                voice_preset: Some("aura-warm".into()),
            }),
            revision: None,
            lifecycle: "U".into(),
            observation: String::new(),
            cleanup: String::new(),
            access: Some(g::AgentAccessPolicy {
                dm: dm_policy.into(),
                group_inviters: "owner".into(),
                allowed_humans: Vec::new(),
            }),
            role: "named".into(),
            base: None,
            parent: None,
            children: Vec::new(),
            voice_call_capable: Some(voice_enabled == Some(true)),
        };
        Self {
            record,
            far_pcm_queue: VecDeque::new(),
            pushed_near_pcm: Vec::new(),
            answered_calls: Vec::new(),
            rejected_calls: Vec::new(),
            hangup_calls: Vec::new(),
            published_approvals: Vec::new(),
            started_grant_args: None,
            task: Value::Null,
            grants: Vec::new(),
            dm_conversation_id,
            stranger_conversation_id,
        }
    }

    fn call_ringing_event(
        &self,
        seq: u64,
        call_id: &str,
        conv_id: &str,
        peer_id: &str,
    ) -> LocalBusFrame {
        let mut frame = LocalBusFrame::request(
            format!("ev-{seq}"),
            Some(AGENT_ACCOUNT.into()),
            "stream",
            "call.changed",
            json!({
                "call_id": call_id,
                "conversation_id": conv_id,
                "peer_id": peer_id,
                "direction": "incoming",
                "state": "incoming_ringing",
                "seq": seq,
                "created_at": 1_700_000_000,
                "media_generation": 1,
            }),
        );
        frame.kind = LocalBusFrameKind::Event;
        frame.seq = Some(seq);
        frame
    }

    fn task_changed_event(&self, seq: u64) -> LocalBusFrame {
        let mut frame = LocalBusFrame::request(
            format!("ev-{seq}"),
            Some(AGENT_ACCOUNT.into()),
            "stream",
            "task.changed",
            json!({"conversation_id": self.dm_conversation_id}),
        );
        frame.kind = LocalBusFrameKind::Event;
        frame.seq = Some(seq);
        frame
    }
}

impl AgentBus for MockVoiceBus {
    async fn request(
        &mut self,
        method: &str,
        body: Value,
        _operation: Option<&str>,
    ) -> HostResult<Value> {
        match method {
            "account.status" => Ok(json!({
                "state": "unlocked",
                "principal_id": AGENT_PRINCIPAL,
                "principal_commitment": AGENT_ANCHOR,
                "principal_kind": "headless_ai",
                "local_device_authorized": true,
                "authority_blocked": false,
                "networking": "live",
                "custodian_account_id": OWNER_ACCOUNT,
            })),
            "device.list" => Ok(json!({
                "principal_id": AGENT_PRINCIPAL,
                "local_device_id": AGENT_DEVICE,
                "devices": [{"device_id": AGENT_DEVICE}],
            })),
            "identity.directory" => Ok(json!({
                "identities": [
                    {
                        "id": AGENT_PRINCIPAL,
                        "principal_id": AGENT_PRINCIPAL,
                        "contact_identity_commitment": AGENT_ANCHOR,
                        "kind": "headless_ai",
                        "display_name": "Voice Assistant",
                        "is_self": true,
                        "devices": [{"device_id": AGENT_DEVICE}],
                    },
                    {
                        "id": OWNER_PRINCIPAL,
                        "principal_id": OWNER_PRINCIPAL,
                        "contact_identity_commitment": OWNER_ANCHOR,
                        "kind": "human",
                        "display_name": "Alice Owner",
                        "is_self": false,
                        "devices": [{"device_id": OWNER_DEVICE, "target_delivery_id": "deliv-owner"}],
                    },
                    {
                        "id": STRANGER_PRINCIPAL,
                        "principal_id": STRANGER_PRINCIPAL,
                        "contact_identity_commitment": STRANGER_ANCHOR,
                        "kind": "human",
                        "display_name": "Mallory Stranger",
                        "is_self": false,
                        "devices": [{"device_id": STRANGER_DEVICE, "target_delivery_id": "deliv-stranger"}],
                    }
                ],
                "next_cursor": null,
            })),
            "conversation.directory" => Ok(json!({
                "conversations": [
                    {
                        "id": self.dm_conversation_id,
                        "kind": "direct",
                        "group_id": null,
                        "participants": [AGENT_PRINCIPAL, OWNER_PRINCIPAL],
                        "peer_principal_id": OWNER_PRINCIPAL,
                        "removed": false,
                        "deleted": false,
                    },
                    {
                        "id": self.stranger_conversation_id,
                        "kind": "direct",
                        "group_id": null,
                        "participants": [AGENT_PRINCIPAL, STRANGER_PRINCIPAL],
                        "peer_principal_id": STRANGER_PRINCIPAL,
                        "removed": false,
                        "deleted": false,
                    }
                ],
                "next_cursor": null,
            })),
            "contact.list" => Ok(json!({
                "contacts": [
                    {
                        "principal_id": OWNER_PRINCIPAL,
                        "root_commitment": OWNER_ANCHOR,
                        "reachable": true,
                        "verified": true,
                        "request_state": "accepted",
                    }
                ],
                "next_cursor": null,
            })),
            "message.receive" => Ok(json!({"messages": []})),
            "call.answer" => {
                let id = body["call_id"].as_str().unwrap_or("").to_owned();
                let video = body["video"].as_bool().unwrap_or(false);
                self.answered_calls.push((id.clone(), video));
                Ok(json!({"call_id": id, "state": "active"}))
            }
            "call.reject" => {
                let id = body["call_id"].as_str().unwrap_or("").to_owned();
                self.rejected_calls.push(id.clone());
                Ok(json!({"call_id": id, "state": "ended"}))
            }
            "call.hangup" => {
                let id = body["call_id"].as_str().unwrap_or("").to_owned();
                self.hangup_calls.push(id.clone());
                Ok(json!({"call_id": id, "state": "ended"}))
            }
            "call.transport.take_pcm" => {
                let next = self.far_pcm_queue.pop_front().map(encode_base64url);
                Ok(json!({
                    "call_id": body["call_id"],
                    "pcm_b64": next,
                }))
            }
            "call.transport.push_pcm" => {
                if let Some(b64) = body["pcm_b64"].as_str()
                    && let Ok(bytes) = decode_base64url(b64)
                {
                    self.pushed_near_pcm.push(bytes);
                }
                Ok(json!({"call_id": body["call_id"]}))
            }
            "mcp.server.add" => Ok(json!({"server_id": body["server_id"]})),
            "mcp.tool.started" => {
                self.started_grant_args = body.get("arguments").cloned();
                Ok(json!({
                    "status": "approval_required",
                    "approval": {
                        "approval_id": "native-app-1",
                        "details": {
                            "requested_grant_id": "grant-voice-1",
                        }
                    }
                }))
            }
            "task.get" => {
                if !self.task.is_null() && self.task["task_id"] == body["task_id"] {
                    Ok(self.task.clone())
                } else {
                    Ok(Value::Null)
                }
            }
            "task.list" => {
                let tasks = if self.task.is_null() { json!([]) } else { json!([self.task]) };
                Ok(json!({"tasks": tasks, "next_cursor": null}))
            }
            "task.propose" => {
                self.task = json!({
                    "task_id": body["task_id"],
                    "conversation_id": body["conversation_id"],
                    "assignee": body["assignee"],
                    "actors": {
                        "requester": {
                            "principal_id": OWNER_PRINCIPAL,
                            "actor_kind": "human",
                            "actor_kind_verified": true,
                        }
                    },
                    "version": 1,
                    "state": "proposed",
                    "steps": body["steps"],
                    "approval_decisions": [],
                });
                Ok(json!({"accepted": true}))
            }
            "task.update" => {
                let assignee = self.task["assignee"].clone();
                let actors = self.task["actors"].clone();
                let decisions = self.task["approval_decisions"].clone();
                self.task["version"] = body["version"].clone();
                self.task["state"] = body["state"].clone();
                if let Some(steps) = body.get("steps") {
                    self.task["steps"] = steps.clone();
                }
                self.task["assignee"] = assignee;
                self.task["actors"] = actors;
                self.task["approval_decisions"] = decisions;
                Ok(json!({"accepted": true}))
            }
            "grant.list" => Ok(json!({"grants": self.grants})),
            "agent.approval.publish" => {
                self.published_approvals.push(body);
                Ok(json!({"ok": true}))
            }
            "agent.progress" => Ok(json!({"ok": true})),
            other => Err(Error::MalformedField(Box::leak(other.to_owned().into_boxed_str()))),
        }
    }

    async fn next_event(&mut self) -> HostResult<LocalBusFrame> {
        std::future::pending().await
    }

    async fn owner_agent_record<'a>(
        &'a mut self,
        _owner_account: Option<&'a str>,
        agent_anchor: &'a str,
        _rfd_socket: &'a Path,
    ) -> HostResult<g::AgentRecord> {
        if agent_anchor != self.record.agent_anchor {
            return Err(Error::Unauthorized);
        }
        Ok(self.record.clone())
    }
}

struct MockAuraCapture {
    _dir: tempfile::TempDir,
    socket_path: PathBuf,
    connections: Arc<AtomicUsize>,
    controls: Arc<Mutex<Vec<ClientControl>>>,
    far_pcm: Arc<Mutex<Vec<Vec<u8>>>>,
    inject_tx: mpsc::Sender<VoiceFrame>,
}

type OpenGate = (tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>);

fn spawn_mock_aura(
    ready: bool,
) -> std::result::Result<MockAuraCapture, Box<dyn std::error::Error + Send + Sync>> {
    spawn_mock_aura_gated(ready, None)
}

fn spawn_mock_aura_gated(
    ready: bool,
    open_gate: Option<OpenGate>,
) -> std::result::Result<MockAuraCapture, Box<dyn std::error::Error + Send + Sync>> {
    let dir = tempfile::Builder::new().prefix("ah-aura-").tempdir()?;
    let aura_root = dir.path().join("aura");
    let run_dir = aura_root.join("run");
    std::fs::create_dir_all(&run_dir)?;
    std::fs::set_permissions(&aura_root, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;
    let socket_path = run_dir.join("voice-host.sock");
    let listener = UnixListener::bind(&socket_path)?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

    let connections = Arc::new(AtomicUsize::new(0));
    let controls = Arc::new(Mutex::new(Vec::new()));
    let far_pcm = Arc::new(Mutex::new(Vec::new()));
    let (inject_tx, inject_rx) = mpsc::channel::<VoiceFrame>(64);
    let inject_slot = Arc::new(tokio::sync::Mutex::new(Some(inject_rx)));
    let open_gate_slot = Arc::new(tokio::sync::Mutex::new(open_gate));

    let conn_ctr = Arc::clone(&connections);
    let ctrl_sink = Arc::clone(&controls);
    let pcm_sink = Arc::clone(&far_pcm);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            conn_ctr.fetch_add(1, Ordering::SeqCst);
            let ctrl_sink = Arc::clone(&ctrl_sink);
            let pcm_sink = Arc::clone(&pcm_sink);
            let mut opt_rx = inject_slot.lock().await.take();
            let mut opt_gate = open_gate_slot.lock().await.take();
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let mut seq = 1_u32;
                loop {
                    tokio::select! {
                        incoming = read_voice_frame(&mut reader) => {
                            let Ok(Some(frame)) = incoming else { break };
                            match frame.header.kind {
                                VoiceFrameKind::ControlJson => {
                                    let Ok(ctrl) = frame.decode_json::<ClientControl>() else { break };
                                    ctrl_sink
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner)
                                        .push(ctrl.clone());
                                    if let ClientControl::SessionOpen(req) = ctrl {
                                        if let Some((seen_tx, release_rx)) = opt_gate.take() {
                                            let _ = seen_tx.send(());
                                            let _ = release_rx.await;
                                        }
                                        let ev = if ready {
                                            HostEvent::SessionOpened {
                                                session_id: req.session_id,
                                                protocol_version: VOICE_RPC_PROTOCOL_VERSION.to_owned(),
                                                baseline_context_tokens: req.baseline_context_tokens,
                                                mode: req.mode,
                                                sample_rate_hz: VOICE_PCM_SAMPLE_RATE_HZ,
                                                frame_ms: 20,
                                            }
                                        } else {
                                            HostEvent::SessionRejected {
                                                session_id: Some(req.session_id),
                                                error: VoiceHostErrorCode::ModelsNotReady,
                                                message: "voice models missing".into(),
                                                problems: vec![ProblemReport {
                                                    role: Some("asr".into()),
                                                    slot: "primary".into(),
                                                    kind: "model_not_installed".into(),
                                                    message: "missing ASR weights".into(),
                                                    model_id: None,
                                                    size_bytes: None,
                                                }],
                                            }
                                        };
                                        let Ok(reply) = VoiceFrame::control_json(seq, &ev) else { break };
                                        seq = seq.wrapping_add(1);
                                        if write_voice_frame(&mut writer, &reply).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                VoiceFrameKind::AudioPcm => {
                                    if frame.header.lane.to_media_lane() == Ok(Lane::Far) {
                                        pcm_sink
                                            .lock()
                                            .unwrap_or_else(PoisonError::into_inner)
                                            .push(frame.payload);
                                    }
                                }
                                VoiceFrameKind::Ping | VoiceFrameKind::Pong => {}
                            }
                        }
                        injected = async {
                            match opt_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            let Some(out_frame) = injected else {
                                opt_rx = None;
                                continue;
                            };
                            if write_voice_frame(&mut writer, &out_frame).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    Ok(MockAuraCapture { _dir: dir, socket_path, connections, controls, far_pcm, inject_tx })
}

fn build_host(
    work_dir: &Path,
    prx_socket: PathBuf,
    aura_socket: PathBuf,
    record: &g::AgentRecord,
) -> std::result::Result<
    AgentHost<ramflux_agent_host::BridgeEngine>,
    Box<dyn std::error::Error + Send + Sync>,
> {
    std::fs::create_dir_all(work_dir)?;
    std::fs::set_permissions(work_dir, std::fs::Permissions::from_mode(0o700))?;
    let workspace_dir = work_dir.join("prx-workspace");
    std::fs::create_dir_all(&workspace_dir)?;
    std::fs::set_permissions(&workspace_dir, std::fs::Permissions::from_mode(0o700))?;
    let state_file = work_dir.join("host-state.json");
    let store = CheckpointStore::new(state_file.clone())?;
    let mut ckpt = Checkpoint::default();
    ckpt.account_id = AGENT_ACCOUNT.into();
    ckpt.principal_id = AGENT_PRINCIPAL.into();
    ckpt.device_id = AGENT_DEVICE.into();
    ckpt.agent_anchor = AGENT_ANCHOR.into();
    store.save(&ckpt)?;
    drop(store);
    let bridge_cfg = BridgeConfig {
        socket: prx_socket,
        workspace_dir,
        authorization: BridgeAuthorization::Supervised,
        sync: None,
    };
    let cfg = Config {
        socket: work_dir.join("nonexistent-rfd.sock"),
        state_file,
        account_id: AGENT_ACCOUNT.into(),
        rules: Vec::new(),
        engine: Some(EngineConfig::Bridge { bridge: bridge_cfg.clone() }),
        poll_interval_ms: 50,
        max_pending_turns: 8,
    };
    let engine = ramflux_agent_host::BridgeEngine::new(&bridge_cfg, AGENT_ACCOUNT)?;
    let mut host = AgentHost::new(cfg, engine)?;
    host.set_aura_socket(Some(aura_socket));
    let dm_conv = ramflux_protocol::message::dm_scope::derive(OWNER_ANCHOR, AGENT_ANCHOR)?;
    host.engine_mut().configure_custodian_scope(ramflux_agent_host::CustodianApprovalScope {
        owner_principal_id: OWNER_PRINCIPAL.into(),
        owner_anchor: OWNER_ANCHOR.into(),
        dm_conversation_id: dm_conv,
    })?;
    host.engine_mut().configure_authorization(record)?;
    Ok(host)
}

#[tokio::test]
async fn voice_call_pre_answer_gates_reject_unauthorized_disabled_and_unready_with_zero_leakage()
-> TestResult {
    let dir = tempfile::Builder::new().prefix("ah-gates-").tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let prx_sock = dir.path().join("prx.sock");
    let prx_listener = UnixListener::bind(&prx_sock)?;
    std::fs::set_permissions(&prx_sock, std::fs::Permissions::from_mode(0o600))?;
    let prx_turns = Arc::new(AtomicUsize::new(0));
    let prx_turns_bg = Arc::clone(&prx_turns);
    tokio::spawn(async move {
        while let Ok((stream, _)) = prx_listener.accept().await {
            let prx_turns_bg = Arc::clone(&prx_turns_bg);
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let Ok(frame) = serde_json::from_str::<Value>(&line) else { break };
                    match frame.get("method").and_then(Value::as_str) {
                        Some("bridge.hello") => {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": frame["id"],
                                "result": {
                                    "ok": true,
                                    "prx_version": "test",
                                    "effective_autonomy": "supervised",
                                    "capabilities": [
                                        "bridge_v1",
                                        "bridge_multi_account_v1",
                                        "bridge_reply_attachment_v1",
                                        "bridge_attachment_verify_v1",
                                        "bridge_named_agent_v1",
                                        "bridge_object_ref_v1",
                                        "bridge_approval_outcome_v1",
                                        "bridge_agent_runtime_v1"
                                    ]
                                }
                            });
                            let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                        }
                        Some("bridge.ping") => {
                            let resp = json!({"jsonrpc": "2.0", "id": frame["id"], "result": {"ok": true}});
                            let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                        }
                        Some("inbound.message") => {
                            prx_turns_bg.fetch_add(1, Ordering::SeqCst);
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    // Negative control 1: Stranger calling an `access.dm = "owner"` agent is rejected immediately
    // BEFORE touching rfa-voice-host (0 connections, 0 frames) and with 0 PRX turns.
    let aura_ready = spawn_mock_aura(true)?;
    let mut bus_owner_only = MockVoiceBus::new(Some(true), "owner");
    let mut host1 = build_host(
        &dir.path().join("case1"),
        prx_sock.clone(),
        aura_ready.socket_path.clone(),
        &bus_owner_only.record,
    )?;
    let stranger_ring = bus_owner_only.call_ringing_event(
        1,
        "call-stranger",
        &bus_owner_only.stranger_conversation_id.clone(),
        STRANGER_PRINCIPAL,
    );
    host1.apply(&mut bus_owner_only, stranger_ring, 1_000).await?;
    assert_eq!(bus_owner_only.rejected_calls, vec!["call-stranger".to_owned()]);
    assert_eq!(
        bus_owner_only.answered_calls,
        Vec::<(String, bool)>::new(),
        "unauthorized caller must never be answered"
    );
    assert_eq!(
        aura_ready.connections.load(Ordering::SeqCst),
        0,
        "unauthorized caller must trigger zero rfa-voice-host connections/frames"
    );
    assert_eq!(
        prx_turns.load(Ordering::SeqCst),
        0,
        "unauthorized caller must submit zero PRX turns"
    );

    // Negative control 2: Authorized owner calling when `voice_enabled == Some(false)` is rejected
    // with zero rfa-voice-host connections and zero PRX turns.
    let mut bus_disabled = MockVoiceBus::new(Some(false), "owner");
    let mut host2 = build_host(
        &dir.path().join("case2"),
        prx_sock.clone(),
        aura_ready.socket_path.clone(),
        &bus_disabled.record,
    )?;
    let disabled_ring = bus_disabled.call_ringing_event(
        1,
        "call-disabled",
        &bus_disabled.dm_conversation_id.clone(),
        OWNER_PRINCIPAL,
    );
    host2.apply(&mut bus_disabled, disabled_ring, 2_000).await?;
    assert_eq!(bus_disabled.rejected_calls, vec!["call-disabled".to_owned()]);
    assert_eq!(bus_disabled.answered_calls, Vec::<(String, bool)>::new());
    assert_eq!(aura_ready.connections.load(Ordering::SeqCst), 0);
    assert_eq!(prx_turns.load(Ordering::SeqCst), 0);

    // Negative control 3: Authorized owner calling when rfa-voice-host returns ModelsNotReady
    // fails closed with `call.reject` in < 1s (zero silent answer, zero synthetic buzzer).
    let aura_unready = spawn_mock_aura(false)?;
    let mut bus_unready = MockVoiceBus::new(Some(true), "owner");
    let mut host3 = build_host(
        &dir.path().join("case3"),
        prx_sock,
        aura_unready.socket_path.clone(),
        &bus_unready.record,
    )?;
    let started = Instant::now();
    let unready_ring = bus_unready.call_ringing_event(
        1,
        "call-models-unready",
        &bus_unready.dm_conversation_id.clone(),
        OWNER_PRINCIPAL,
    );
    host3.apply(&mut bus_unready, unready_ring, 3_000).await?;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "ModelsNotReady pre-answer check must fail closed in < 1s (took {:?})",
        started.elapsed()
    );
    assert_eq!(bus_unready.rejected_calls, vec!["call-models-unready".to_owned()]);
    assert_eq!(
        bus_unready.answered_calls,
        Vec::<(String, bool)>::new(),
        "unready models must never answer call"
    );
    assert_eq!(prx_turns.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn voice_call_auto_answers_streams_pcm_and_prx_deltas_handles_barge_in_and_bridges_tool_approval()
-> TestResult {
    let dir = tempfile::Builder::new().prefix("ah-full-").tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let prx_sock = dir.path().join("prx.sock");
    let prx_listener = UnixListener::bind(&prx_sock)?;
    std::fs::set_permissions(&prx_sock, std::fs::Permissions::from_mode(0o600))?;

    let (cancel_seen_tx, cancel_seen_rx) = tokio::sync::oneshot::channel::<String>();
    let (approval_asked_tx, approval_asked_rx) = tokio::sync::oneshot::channel::<String>();
    let (approval_resolved_tx, approval_resolved_rx) = tokio::sync::oneshot::channel::<bool>();
    let observed_conversations = Arc::new(Mutex::new(Vec::<String>::new()));
    let observed_conv_bg = Arc::clone(&observed_conversations);

    tokio::spawn(async move {
        let Ok((stream, _)) = prx_listener.accept().await else { return };
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        let mut cancel_seen_tx = Some(cancel_seen_tx);
        let mut approval_asked_tx = Some(approval_asked_tx);
        let mut approval_resolved_tx = Some(approval_resolved_tx);
        let mut turn_count = 0_usize;
        let mut second_turn_key = String::new();
        let mut second_conv_key = String::new();

        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(frame) = serde_json::from_str::<Value>(&line) else { break };
            match frame.get("method").and_then(Value::as_str) {
                Some("bridge.hello") => {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": frame["id"],
                        "result": {
                            "ok": true,
                            "prx_version": "test",
                            "effective_autonomy": "supervised",
                            "capabilities": [
                                "bridge_v1",
                                "bridge_multi_account_v1",
                                "bridge_reply_attachment_v1",
                                "bridge_attachment_verify_v1",
                                "bridge_named_agent_v1",
                                "bridge_object_ref_v1",
                                "bridge_approval_outcome_v1",
                                "bridge_agent_runtime_v1"
                            ]
                        }
                    });
                    let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                }
                Some("bridge.ping") => {
                    let resp = json!({"jsonrpc": "2.0", "id": frame["id"], "result": {"ok": true}});
                    let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                }
                Some("inbound.message") => {
                    turn_count += 1;
                    let params = &frame["params"];
                    let conv_id = params["conversation_id"].as_str().unwrap_or("").to_owned();
                    let turn_id = params["turn_id"].as_str().unwrap_or("").to_owned();
                    observed_conv_bg
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(conv_id.clone());
                    let ack = json!({"jsonrpc": "2.0", "id": frame["id"], "result": {"ok": true}});
                    let _ = writer.write_all(format!("{ack}\n").as_bytes()).await;

                    if turn_count == 1 {
                        // Stream two non-final chunks; caller will barge-in before final!
                        for (idx, chunk) in ["Checking ", "cluster status..."].iter().enumerate() {
                            let req = json!({
                                "jsonrpc": "2.0",
                                "id": format!("t1-r{idx}"),
                                "method": "reply.text",
                                "params": {
                                    "conversation_id": conv_id,
                                    "turn_id": turn_id,
                                    "text": chunk,
                                    "final": false,
                                    "idempotency_key": format!("t1-k{idx}"),
                                }
                            });
                            let _ = writer.write_all(format!("{req}\n").as_bytes()).await;
                        }
                    } else if turn_count == 2 {
                        second_turn_key.clone_from(&turn_id);
                        second_conv_key.clone_from(&conv_id);
                        // High-risk tool requiring NeedsMe human approval!
                        let ask = json!({
                            "jsonrpc": "2.0",
                            "id": "t2-ask",
                            "method": "approval.request",
                            "params": {
                                "conversation_id": conv_id,
                                "turn_id": turn_id,
                                "approval_id": "dec-voice-shell-1",
                                "tool_name": "shell.exec",
                                "arguments_redacted": {"cmd": "systemctl restart worker"},
                                "args_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                                "risk": "high",
                                "expires_at_ms": 60_000_u64,
                                "rationale": null
                            }
                        });
                        let _ = writer.write_all(format!("{ask}\n").as_bytes()).await;
                        if let Some(tx) = approval_asked_tx.take() {
                            let _ = tx.send("dec-voice-shell-1".into());
                        }
                    }
                }
                Some("turn.cancel") => {
                    let cancelled_turn =
                        frame["params"]["turn_id"].as_str().unwrap_or("").to_owned();
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": frame["id"],
                        "result": {"ok": true, "stopped": true}
                    });
                    let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                    if let Some(tx) = cancel_seen_tx.take() {
                        let _ = tx.send(cancelled_turn);
                    }
                }
                Some("approval.decision") => {
                    let approved = frame["params"]["decision"].as_str() == Some("approved")
                        || frame["params"]["approved"].as_bool() == Some(true);
                    let resp = json!({"jsonrpc": "2.0", "id": frame["id"], "result": {"ok": true}});
                    let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                    if let Some(tx) = approval_resolved_tx.take() {
                        let _ = tx.send(approved);
                    }
                    if approved {
                        let resolved_note = json!({
                            "jsonrpc": "2.0",
                            "id": "t2-resolved",
                            "method": "approval.resolved",
                            "params": {
                                "conversation_id": second_conv_key,
                                "turn_id": second_turn_key,
                                "approval_id": "dec-voice-shell-1",
                                "outcome": "approved",
                                "reason": "host_decision"
                            }
                        });
                        let _ = writer.write_all(format!("{resolved_note}\n").as_bytes()).await;
                        let post_reply = json!({
                            "jsonrpc": "2.0",
                            "id": "t2-final",
                            "method": "reply.text",
                            "params": {
                                "conversation_id": second_conv_key,
                                "turn_id": second_turn_key,
                                "text": "Worker restarted cleanly.",
                                "final": true,
                                "idempotency_key": "t2-final-k1",
                            }
                        });
                        let _ = writer.write_all(format!("{post_reply}\n").as_bytes()).await;
                        let done_note = json!({
                            "jsonrpc": "2.0",
                            "id": "t2-done",
                            "method": "turn.status",
                            "params": {
                                "conversation_id": second_conv_key,
                                "turn_id": second_turn_key,
                                "state": "done"
                            }
                        });
                        let _ = writer.write_all(format!("{done_note}\n").as_bytes()).await;
                    }
                }
                _ => {}
            }
        }
    });

    let aura = spawn_mock_aura(true)?;
    let mut bus = MockVoiceBus::new(Some(true), "owner");
    let expected_dm_conv = bus.dm_conversation_id.clone();

    // Queue one 20 ms 48 kHz mono i16le Far PCM frame (1,920 bytes) from caller on rfd.
    let caller_pcm: Vec<u8> = (0..VOICE_PCM_SAMPLES_PER_FRAME)
        .flat_map(|i| i16::try_from((i % 300) + 17).unwrap_or(0).to_le_bytes())
        .collect();
    assert_eq!(caller_pcm.len(), VOICE_PCM_BYTES_PER_FRAME);
    bus.far_pcm_queue.push_back(caller_pcm.clone());

    let mut host =
        build_host(&dir.path().join("live"), prx_sock, aura.socket_path.clone(), &bus.record)?;

    // 1. Incoming ringing from authorized owner -> ~200 ms auto-answer (`video: false`).
    let ring_t0 = Instant::now();
    let ring_ev = bus.call_ringing_event(1, "call-live-owner", &expected_dm_conv, OWNER_PRINCIPAL);
    host.apply(&mut bus, ring_ev, 10_000).await?;
    let answer_elapsed = ring_t0.elapsed();
    assert!(
        answer_elapsed >= Duration::from_millis(180) && answer_elapsed < Duration::from_secs(2),
        "auto-answer must pace to ~200 ms (actual {answer_elapsed:?})"
    );
    assert_eq!(bus.answered_calls, vec![("call-live-owner".to_owned(), false)]);
    assert_eq!(bus.rejected_calls, Vec::<String>::new());

    // Verify SessionOpen used SessionMode::AgentWork, 1M baseline (1,048,576), and voice_preset.
    {
        let ctrls = aura.controls.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(
            ctrls.iter().any(|c| matches!(
                c,
                ClientControl::SessionOpen(req)
                    if req.mode == SessionMode::AgentWork
                        && req.baseline_context_tokens == VOICE_BASELINE_CONTEXT_TOKENS
                        && req.voice_id.as_deref() == Some("aura-warm")
            )),
            "SessionOpen must negotiate AgentWork + 1,048,576 baseline + aura-warm preset"
        );
    }

    // 2. Bidirectional 20 ms 48 kHz PCM pump (`take_pcm -> AudioIn(Far)` and `AudioOut(Near) -> push_pcm`).
    let agent_tts_pcm: Vec<u8> = (0..VOICE_PCM_SAMPLES_PER_FRAME)
        .flat_map(|i| i16::try_from((i % 400) + 99).unwrap_or(0).to_le_bytes())
        .collect();
    aura.inject_tx
        .send(VoiceFrame::audio_pcm(
            Lane::Near,
            2,
            VOICE_PCM_SAMPLE_RATE_HZ,
            0,
            agent_tts_pcm.clone(),
        )?)
        .await?;

    let mut poll = tokio::time::interval(Duration::from_millis(15));
    poll.tick().await;
    for step in 0..40_u64 {
        host.poll(&mut bus, 10_100 + step * 20).await?;
        let far_ok = !aura.far_pcm.lock().unwrap_or_else(PoisonError::into_inner).is_empty();
        let near_ok = !bus.pushed_near_pcm.is_empty();
        if far_ok && near_ok {
            break;
        }
        poll.tick().await;
    }
    assert_eq!(
        aura.far_pcm.lock().unwrap_or_else(PoisonError::into_inner)[0],
        caller_pcm,
        "rfd take_pcm must stream 1,920-byte Far PCM frame to rfa-voice-host"
    );
    assert_eq!(
        bus.pushed_near_pcm[0], agent_tts_pcm,
        "rfa-voice-host Near AudioOut must stream 1,920-byte PCM frame to rfd push_pcm"
    );

    // 3. `TranscriptCommitted` -> PRX turn sharing exact DM `conversation_id` -> streaming `SpeakDelta`.
    let session_id = "agent-call-live-owner".to_owned();
    let transcript_1 = HostEvent::TranscriptCommitted {
        session_id: session_id.clone(),
        lane: Lane::Far,
        turn_seq: 1,
        segment_id: 1,
        text: "Check deployment status".into(),
        lang: "en".into(),
    };
    aura.inject_tx.send(VoiceFrame::control_json(3, &transcript_1)?).await?;

    for step in 0..160_u64 {
        host.poll(&mut bus, 11_000 + step * 20).await?;
        let delta_count = aura
            .controls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|c| matches!(c, ClientControl::SpeakDelta { turn_seq: 1, .. }))
            .count();
        if delta_count >= 2 {
            break;
        }
        poll.tick().await;
    }
    assert_eq!(
        observed_conversations.lock().unwrap_or_else(PoisonError::into_inner).as_slice(),
        std::slice::from_ref(&expected_dm_conv),
        "voice turn must share the DM's exact 1M-context conversation_id session"
    );
    {
        let ctrls = aura.controls.lock().unwrap_or_else(PoisonError::into_inner);
        let deltas: Vec<&str> = ctrls
            .iter()
            .filter_map(|c| match c {
                ClientControl::SpeakDelta { turn_seq: 1, text_delta, .. } => {
                    Some(text_delta.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(deltas, vec!["Checking ", "cluster status..."]);
    }

    // 4. `BargeInDetected` -> immediate `BridgeEngine::stop_turn` (`turn.cancel`) + `CancelSpeak`.
    let barge_in = HostEvent::BargeInDetected {
        session_id: session_id.clone(),
        trigger_lane: Lane::Far,
        interrupted_lane: Lane::Near,
        turn_seq: 1,
        fade_ms: 5,
    };
    aura.inject_tx.send(VoiceFrame::control_json(4, &barge_in)?).await?;
    for step in 0..60_u64 {
        host.poll(&mut bus, 12_000 + step * 20).await?;
        let has_cancel = aura
            .controls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|c| matches!(c, ClientControl::CancelSpeak { turn_seq: Some(1), .. }));
        if has_cancel {
            break;
        }
        poll.tick().await;
    }
    let cancelled_turn_id = {
        let mut cancel_seen_rx = cancel_seen_rx;
        let mut ticks = 0_u32;
        loop {
            tokio::select! {
                res = &mut cancel_seen_rx => break res?,
                _ = poll.tick() => {
                    ticks += 1;
                    if ticks > 200 {
                        return Err("timed out awaiting turn.cancel on PRX bridge".into());
                    }
                }
            }
        }
    };
    assert_eq!(cancelled_turn_id, "m.voice:call-live-owner-1-1");

    // 5. High-risk tool approval (`NeedsMe`): simultaneous DM signed task/card + spoken `SpeakPrompt`
    //    + post-approval spoken result resumption!
    let transcript_2 = HostEvent::TranscriptCommitted {
        session_id: session_id.clone(),
        lane: Lane::Far,
        turn_seq: 2,
        segment_id: 2,
        text: "Restart worker service".into(),
        lang: "en".into(),
    };
    aura.inject_tx.send(VoiceFrame::control_json(5, &transcript_2)?).await?;
    for _ in 0..160 {
        host.poll(&mut bus, 13_000).await?;
        if !bus.published_approvals.is_empty() {
            break;
        }
        poll.tick().await;
    }
    let _decision_id = {
        let mut approval_asked_rx = approval_asked_rx;
        let mut ticks = 0_u32;
        loop {
            tokio::select! {
                res = &mut approval_asked_rx => break res?,
                _ = poll.tick() => {
                    ticks += 1;
                    if ticks > 200 {
                        return Err("timed out awaiting approval.ask".into());
                    }
                }
            }
        }
    };
    assert_eq!(bus.task["state"], json!("proposed"), "DM signed task must be proposed");
    assert_eq!(bus.published_approvals[0]["status"], json!("pending"));
    // Owner device accepts proposal -> v2 running -> host drives to v3 needs_me!
    bus.task["version"] = json!(2);
    bus.task["state"] = json!("running");
    host.poll(&mut bus, 13_100).await?;
    assert_eq!(bus.task["state"], json!("needs_me"), "DM signed task must enter needs_me");

    // Wait for `SpeakPrompt` verbal confirmation cue to arrive at rfa-voice-host.
    for _ in 0..60 {
        let has_prompt =
            aura.controls.lock().unwrap_or_else(PoisonError::into_inner).iter().any(|c| {
                matches!(
                    c,
                    ClientControl::SpeakPrompt { urgent: true, text, .. }
                        if text.contains("shell.exec")
                )
            });
        if has_prompt {
            break;
        }
        poll.tick().await;
    }
    assert!(
        aura.controls.lock().unwrap_or_else(PoisonError::into_inner).iter().any(|c| {
            matches!(
                c,
                ClientControl::SpeakPrompt { urgent: true, text, .. }
                    if text.contains("shell.exec")
            )
        }),
        "ApprovalRequired must inject urgent spoken confirmation prompt into rfa-voice-host"
    );

    // Simulate owner approving the signed DM card (`task.resolve(resume)` v4 + signed LocalMcpGrantRecord).
    let task_id = bus.task["task_id"].as_str().ok_or("missing task_id")?.to_owned();
    let grant_args = bus.started_grant_args.clone().ok_or("missing started grant args")?;
    let arg_hash = ramflux_protocol::hash_base64url(
        ramflux_protocol::domain::MCP_GRANT,
        &ramflux_protocol::canonical_json_bytes(&grant_args)?,
    );
    bus.grants = vec![json!({
        "grant_id": "grant-voice-1",
        "state": {
            "server_id": "ramflux-prx-bridge",
            "tool_name": "prx_pending_approval",
            "tool_scope": "prx_pending_approval",
            "registry_hash": "reg-hash-1",
            "tool_manifest_set_hash": "manifest-hash-1",
            "full_delegation": false,
            "allowed_capabilities": ["external_tool_invoke"],
            "revoked": false,
            "expires_at": 2_000_000_000_i64,
        },
        "signed_by_device_id": OWNER_DEVICE,
        "signer_public_key": encode_base64url([0x77_u8; 32]),
        "signature": encode_base64url([0x88_u8; 64]),
        "signing_body": {
            "task_binding": {
                "conversation_id": expected_dm_conv,
                "task_id": task_id,
                "step_id": "approval",
                "opening_revision": 3,
                "requester": OWNER_PRINCIPAL,
                "assignee": AGENT_PRINCIPAL,
                "executor_device_id": AGENT_DEVICE,
            },
            "approval_id": "native-app-1",
            "grant_id": "grant-voice-1",
            "server_id": "ramflux-prx-bridge",
            "tool_name": "prx_pending_approval",
            "tool_scope": "prx_pending_approval",
            "capability": "external_tool_invoke",
            "registry_hash": "reg-hash-1",
            "tool_manifest_set_hash": "manifest-hash-1",
            "full_delegation": false,
            "single_use": true,
            "arguments_hash": arg_hash,
            "expires_at": 2_000_000_000_i64,
        },
        "confirmation_mode": "interactive",
    })];
    bus.task["version"] = json!(4);
    bus.task["state"] = json!("running");
    bus.task["steps"] = json!([{"id": "approval", "title": "shell.exec", "state": "running"}]);
    bus.task["approval_decisions"] = json!([{
        "decision_id": "native-app-1",
        "grant_id": "grant-voice-1",
        "status": "approved",
        "delivery_state": "applied",
        "reason_code": null,
        "arguments_hash": arg_hash,
        "expires_at": 2_000_000_000_i64,
        "task_binding": {
            "conversation_id": expected_dm_conv,
            "task_id": task_id,
            "step_id": "approval",
            "opening_revision": 3,
            "requester": OWNER_PRINCIPAL,
            "assignee": AGENT_PRINCIPAL,
            "executor_device_id": AGENT_DEVICE,
        },
        "decider": {
            "principal_id": OWNER_PRINCIPAL,
            "device_id": OWNER_DEVICE,
        }
    }]);
    let task_ev = bus.task_changed_event(2);
    host.apply(&mut bus, task_ev, 14_000).await?;

    let approved = {
        let mut approval_resolved_rx = approval_resolved_rx;
        let mut ticks = 0_u32;
        loop {
            tokio::select! {
                res = &mut approval_resolved_rx => break res?,
                _ = poll.tick() => {
                    ticks += 1;
                    if ticks > 200 {
                        return Err("timed out awaiting approval.resolve".into());
                    }
                }
            }
        }
    };
    assert!(approved, "PRX must receive approved=true");

    for step in 0..160_u64 {
        host.poll(&mut bus, 14_100 + step * 20).await?;
        let spoke_final =
            aura.controls.lock().unwrap_or_else(PoisonError::into_inner).iter().any(|c| {
                matches!(
                    c,
                    ClientControl::SpeakDelta {
                        turn_seq: 2,
                        text_delta,
                        is_final: true,
                        ..
                    } if text_delta == "Worker restarted cleanly."
                )
            });
        if spoke_final && bus.task["state"] == json!("done") {
            break;
        }
        poll.tick().await;
    }
    assert!(
        aura.controls.lock().unwrap_or_else(PoisonError::into_inner).iter().any(|c| {
            matches!(
                c,
                ClientControl::SpeakDelta {
                    turn_seq: 2,
                    text_delta,
                    is_final: true,
                    ..
                } if text_delta == "Worker restarted cleanly."
            )
        }),
        "post-approval execution result must stream into SpeakDelta(turn_seq=2, is_final=true)"
    );
    assert_eq!(
        bus.task["state"],
        json!("done"),
        "DM task must complete to done after spoken result"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn voice_call_allows_cold_gguf_session_open_above_probe_timeout_while_offline_socket_fails_closed_under_one_second()
-> TestResult {
    let dir = tempfile::Builder::new().prefix("ah-cold-open-").tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let prx_sock = dir.path().join("prx.sock");
    let _prx_listener = UnixListener::bind(&prx_sock)?;
    std::fs::set_permissions(&prx_sock, std::fs::Permissions::from_mode(0o600))?;

    // Negative control: offline / missing voice-host.sock must still fail closed via `call.reject`
    // in < 1s (`FAST_PROBE_TIMEOUT = 750 ms`), never hanging for the 25s session-open budget.
    let missing_aura_sock = dir.path().join("missing-aura/run/voice-host.sock");
    let mut bus_offline = MockVoiceBus::new(Some(true), "owner");
    let mut host_offline = build_host(
        &dir.path().join("offline"),
        prx_sock.clone(),
        missing_aura_sock,
        &bus_offline.record,
    )?;
    let offline_t0 = Instant::now();
    let offline_ring = bus_offline.call_ringing_event(
        1,
        "call-offline-fast-reject",
        &bus_offline.dm_conversation_id.clone(),
        OWNER_PRINCIPAL,
    );
    host_offline.apply(&mut bus_offline, offline_ring, 1_000).await?;
    assert!(
        offline_t0.elapsed() < Duration::from_secs(1),
        "offline rfa-voice-host socket must fail closed in < 1s (actual {:?})",
        offline_t0.elapsed()
    );
    assert_eq!(bus_offline.rejected_calls, vec!["call-offline-fast-reject".to_owned()]);
    assert!(bus_offline.answered_calls.is_empty(), "offline rfa-voice-host must never auto-answer");

    // Positive control: online rfa-voice-host taking 1,200 ms (> 750 ms FAST_PROBE_TIMEOUT) to
    // load GGUF/Metal weights during `SessionOpen(AgentWork)` succeeds and auto-answers cleanly.
    let (open_seen_tx, open_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let (open_release_tx, open_release_rx) = tokio::sync::oneshot::channel::<()>();
    let aura_cold = spawn_mock_aura_gated(true, Some((open_seen_tx, open_release_rx)))?;
    let mut bus_cold = MockVoiceBus::new(Some(true), "owner");
    let mut host_cold = build_host(
        &dir.path().join("cold-load"),
        prx_sock,
        aura_cold.socket_path.clone(),
        &bus_cold.record,
    )?;
    let cold_t0 = tokio::time::Instant::now();
    let cold_ring = bus_cold.call_ringing_event(
        1,
        "call-cold-gguf-load",
        &bus_cold.dm_conversation_id.clone(),
        OWNER_PRINCIPAL,
    );
    let release_driver = async move {
        let _ = open_seen_rx.await;
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        let _ = open_release_tx.send(());
    };
    let (apply_res, ()) =
        tokio::join!(host_cold.apply(&mut bus_cold, cold_ring, 2_000), release_driver);
    apply_res?;
    assert!(
        cold_t0.elapsed() >= Duration::from_millis(1_200),
        "SessionOpen must wait across 1,200 ms (> 750 ms probe timeout) cold model load (actual {:?})",
        cold_t0.elapsed()
    );
    assert_eq!(
        bus_cold.answered_calls,
        vec![("call-cold-gguf-load".to_owned(), false)],
        "SessionOpen exceeding 750 ms probe budget must auto-answer under 25s VOICE_SESSION_OPEN_TIMEOUT"
    );
    assert!(
        bus_cold.rejected_calls.is_empty(),
        "cold model load within 25s budget must not trigger call.reject"
    );
    Ok(())
}
