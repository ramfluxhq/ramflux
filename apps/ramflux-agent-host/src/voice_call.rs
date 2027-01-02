// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Full-duplex real-time voice call auto-answer and `rfa-voice-host` (`aura-voice-rpc/v1`)
//! <-> `BridgeEngine` (`prx`) streaming bridge for `ramflux-agent-host`.
//!
//! Security and fail-closed guarantees on `incoming_ringing`:
//! 1. Operable agent identity fence + live owner `AgentRecord` (`lifecycle == "U"`, `enabled != Some(false)`).
//! 2. Caller verified against `AgentRecord.access.dm` (`owner` / `contacts` / `allowlist` / `open`):
//!    unauthorized callers are rejected immediately via `call.reject` with zero frames sent to
//!    `rfa-voice-host` and zero turns submitted to `prx`.
//! 3. `AgentRecord.config.voice_enabled == Some(true)` required before probing `rfa-voice-host`.
//! 4. Local `rfa-voice-host` online (`< 1s` / `750 ms` socket connect probe) and models ready
//!    (`SessionMode::AgentWork`, `baseline_context_tokens >= 1,048_576`, `25s` `SessionOpen`
//!    budget for cold/warm GGUF/Metal loading); any offline or unready state fails closed with
//!    `call.reject` (never silent answer or synthetic buzzer audio).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ramflux_protocol::{decode_base64url, encode_base64url};
use ramflux_sdk::aura_host::client::{
    FAST_PROBE_TIMEOUT, VOICE_SESSION_OPEN_TIMEOUT, VoiceHostClient, VoiceHostFrame,
    VoiceHostReader, VoiceHostWriter,
};
use ramflux_sdk::aura_host::{
    HostEvent, Lane, LocalMixPolicy, SessionMode, SessionOpenRequest,
    VOICE_BASELINE_CONTEXT_TOKENS, VOICE_PCM_BYTES_PER_FRAME, VOICE_RPC_PROTOCOL_VERSION,
};
use ramflux_sdk::{LocalBusClient, LocalBusFrame, LocalBusFrameKind};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::{
    AgentBus, AgentHost, ConversationInput, EngineInput, EngineProvider, Intent, Result,
    SpeechDelta, participant,
};

/// Prefix for synthetic voice-turn `message_id` values so chat output paths do not query SQLite
/// `message.read` or post duplicate DM text bubbles for spoken voice turns.
/// Uses `':'`, which is disjoint from wire base64url (`[A-Za-z0-9_-]`) while accepted by `BridgeEngine::identity`.
pub(crate) const VOICE_MESSAGE_PREFIX: &str = "voice:";

/// Maximum in-memory voice turn correlation entries retained per active call.
const MAX_TRACKED_TURNS: usize = 512;

/// Target auto-answer pacing delay (`~200 ms`) once all 4 pre-answer gates pass.
const AUTO_ANSWER_PACING: Duration = Duration::from_millis(200);

/// Bidirectional 20 ms 48 kHz PCM pump cadence against `rfd`.
const PCM_PUMP_INTERVAL: Duration = Duration::from_millis(15);

/// Maximum buffered outbound commands or PCM frames per active voice call.
const VOICE_CHANNEL_CAP: usize = 256;

/// Returns `true` when `message_id` belongs to a live voice-call turn rather than a wire DM row.
#[must_use]
pub(crate) fn is_voice_turn_message(message_id: &str) -> bool {
    message_id.starts_with(VOICE_MESSAGE_PREFIX)
}

#[derive(Debug)]
enum PumpCommand {
    FarPcm(Vec<u8>),
    SpeakDelta { turn_seq: u64, text_delta: String, is_final: bool },
    SpeakPrompt { prompt_id: String, text: String, urgent: bool },
    CancelSpeak { turn_seq: Option<u64> },
    Close,
}

#[derive(Debug)]
pub(crate) enum VoiceBridgeSignal {
    HostEvent { call_id: String, event: HostEvent },
    Disconnected { call_id: String },
}

struct ActiveVoiceCall {
    call_id: String,
    call_tag: String,
    conversation_id: String,
    caller_principal_id: String,
    caller_anchor: String,
    caller_device_id: String,
    caller_kind: String,
    caller_display_name: String,
    cmd_tx: mpsc::Sender<PumpCommand>,
    pump_task: Option<tokio::task::JoinHandle<()>>,
    uses_dedicated_rfd_pump: bool,
    near_pcm_fallback: Arc<Mutex<VecDeque<Vec<u8>>>>,
    turn_id_to_seq: BTreeMap<String, u64>,
    message_id_to_seq: BTreeMap<String, u64>,
    seq_to_turn_id: BTreeMap<u64, String>,
    turn_fifo: VecDeque<(u64, String, String)>,
    latest_turn_seq: Option<u64>,
    cancelled_seqs: BTreeSet<u64>,
    streamed_seqs: BTreeSet<u64>,
}

impl ActiveVoiceCall {
    fn record_turn(&mut self, turn_seq: u64, message_id: String, turn_id: String) {
        self.turn_id_to_seq.insert(turn_id.clone(), turn_seq);
        self.message_id_to_seq.insert(message_id.clone(), turn_seq);
        self.seq_to_turn_id.insert(turn_seq, turn_id.clone());
        self.latest_turn_seq = Some(turn_seq);
        self.turn_fifo.push_back((turn_seq, message_id, turn_id));
        while self.turn_fifo.len() > MAX_TRACKED_TURNS {
            let Some((old_seq, old_msg_id, old_turn_id)) = self.turn_fifo.pop_front() else {
                break;
            };
            self.turn_id_to_seq.remove(&old_turn_id);
            self.message_id_to_seq.remove(&old_msg_id);
            if self.seq_to_turn_id.get(&old_seq) == Some(&old_turn_id) {
                self.seq_to_turn_id.remove(&old_seq);
                self.cancelled_seqs.remove(&old_seq);
                self.streamed_seqs.remove(&old_seq);
            }
        }
        while self.cancelled_seqs.len() > MAX_TRACKED_TURNS {
            let _ = self.cancelled_seqs.pop_first();
        }
        while self.streamed_seqs.len() > MAX_TRACKED_TURNS {
            let _ = self.streamed_seqs.pop_first();
        }
    }
}

impl Drop for ActiveVoiceCall {
    fn drop(&mut self) {
        if let Some(task) = self.pump_task.take() {
            task.abort();
        }
    }
}

/// Manages at most one active real-time voice call session for this `AgentHost` instance.
pub(crate) struct VoiceCallManager {
    active: Option<Box<ActiveVoiceCall>>,
    signal_tx: mpsc::Sender<VoiceBridgeSignal>,
    signal_rx: mpsc::Receiver<VoiceBridgeSignal>,
}

impl Default for VoiceCallManager {
    fn default() -> Self {
        let (signal_tx, signal_rx) = mpsc::channel(VOICE_CHANNEL_CAP);
        Self { active: None, signal_tx, signal_rx }
    }
}

impl VoiceCallManager {
    #[must_use]
    pub(crate) fn has_active_call(&self) -> bool {
        self.active.is_some()
    }

    #[must_use]
    pub(crate) fn is_active_call(&self, call_id: &str) -> bool {
        self.active.as_ref().is_some_and(|call| call.call_id == call_id)
    }

    #[must_use]
    pub(crate) fn active_call_and_conversation(&self) -> Option<(String, String)> {
        self.active.as_ref().map(|call| (call.call_id.clone(), call.conversation_id.clone()))
    }

    pub(crate) async fn next_signal(&mut self) -> Option<VoiceBridgeSignal> {
        if self.active.is_none() {
            std::future::pending::<()>().await;
            return None;
        }
        self.signal_rx.recv().await
    }

    pub(crate) fn drain_ready_signals(&mut self) -> Vec<VoiceBridgeSignal> {
        let mut out = Vec::new();
        while out.len() < VOICE_CHANNEL_CAP {
            match self.signal_rx.try_recv() {
                Ok(sig) => out.push(sig),
                Err(_) => break,
            }
        }
        out
    }

    pub(crate) async fn close_if_matching(&mut self, call_id: &str) {
        let matches = self.active.as_ref().is_some_and(|call| call.call_id == call_id);
        if matches {
            self.close_active().await;
        }
    }

    pub(crate) async fn close_active(&mut self) {
        if let Some(mut active) = self.active.take() {
            let _ = active.cmd_tx.try_send(PumpCommand::Close);
            if let Some(mut task) = active.pump_task.take()
                && tokio::time::timeout(Duration::from_millis(100), &mut task).await.is_err()
            {
                task.abort();
            }
        }
    }

    pub(crate) fn forward_speech_deltas(&mut self, deltas: Vec<SpeechDelta>) {
        let Some(active) = self.active.as_mut() else {
            return;
        };
        for delta in deltas {
            if delta.conversation_id != active.conversation_id
                || !is_voice_turn_message(&delta.message_id)
            {
                continue;
            }
            let Some(&turn_seq) = active
                .turn_id_to_seq
                .get(&delta.turn_id)
                .or_else(|| active.message_id_to_seq.get(&delta.message_id))
            else {
                continue;
            };
            if active.cancelled_seqs.contains(&turn_seq) {
                continue;
            }
            active.streamed_seqs.insert(turn_seq);
            let _ = active.cmd_tx.try_send(PumpCommand::SpeakDelta {
                turn_seq,
                text_delta: delta.text_delta,
                is_final: delta.is_final,
            });
        }
    }

    /// Fallback for non-streaming providers (e.g. `RuleEngine` / HTTP `PrxEngine`) whose final
    /// reply arrives through `EngineEvent::Intents` without incremental `SpeechDelta` chunks.
    pub(crate) fn speak_unstreamed_reply(
        &mut self,
        conversation_id: &str,
        message_id: &str,
        text: &str,
    ) {
        let Some(active) = self.active.as_mut() else {
            return;
        };
        if active.conversation_id != conversation_id || text.is_empty() {
            return;
        }
        let Some(&turn_seq) = active.message_id_to_seq.get(message_id) else {
            return;
        };
        if active.cancelled_seqs.contains(&turn_seq) || active.streamed_seqs.contains(&turn_seq) {
            return;
        }
        active.streamed_seqs.insert(turn_seq);
        let _ = active.cmd_tx.try_send(PumpCommand::SpeakDelta {
            turn_seq,
            text_delta: text.to_owned(),
            is_final: true,
        });
    }

    pub(crate) fn speak_prompt(
        &self,
        conversation_id: &str,
        prompt_id: String,
        text: String,
        urgent: bool,
    ) {
        let Some(active) = self.active.as_ref() else {
            return;
        };
        if active.conversation_id != conversation_id || text.is_empty() {
            return;
        }
        let _ = active.cmd_tx.try_send(PumpCommand::SpeakPrompt { prompt_id, text, urgent });
    }

    /// In-memory `AgentBus` pump step used only when `config.socket` is not a live Unix socket.
    pub(crate) async fn pump_bus_fallback(&self, bus: &mut impl AgentBus) {
        let Some(active) = self.active.as_ref() else {
            return;
        };
        if active.uses_dedicated_rfd_pump {
            return;
        }
        for _ in 0..8 {
            let Ok(taken) = bus
                .request("call.transport.take_pcm", json!({"call_id": active.call_id}), None)
                .await
            else {
                break;
            };
            let Some(b64) = taken.get("pcm_b64").and_then(Value::as_str) else {
                break;
            };
            let Ok(pcm) = decode_base64url(b64) else {
                break;
            };
            if pcm.len() == VOICE_PCM_BYTES_PER_FRAME {
                let _ = active.cmd_tx.try_send(PumpCommand::FarPcm(pcm));
            }
        }
        let near_frames: Vec<Vec<u8>> = {
            let mut guard = active.near_pcm_fallback.lock().unwrap_or_else(PoisonError::into_inner);
            guard.drain(..).collect()
        };
        for frame in near_frames {
            let _ = bus
                .request(
                    "call.transport.push_pcm",
                    json!({
                        "call_id": active.call_id,
                        "pcm_b64": encode_base64url(&frame),
                    }),
                    None,
                )
                .await;
        }
    }
}

fn sanitize_identifier(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for byte in raw.bytes() {
        if out.len() >= max_len {
            break;
        }
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' {
            out.push(char::from(byte));
        } else {
            out.push('_');
        }
    }
    if out.is_empty() { "call".to_owned() } else { out }
}

async fn reject_call(bus: &mut impl AgentBus, call_id: &str) {
    let _ = bus.request("call.reject", json!({"call_id": call_id}), None).await;
}

async fn is_accepted_contact(bus: &mut impl AgentBus, peer_id: &str, caller_anchor: &str) -> bool {
    participant::directory_find(bus, "contact.list", "contacts", |row| {
        (row.get("principal_id").and_then(Value::as_str) == Some(peer_id)
            || row.get("root_commitment").and_then(Value::as_str) == Some(caller_anchor))
            && (row.get("reachable").and_then(Value::as_bool) == Some(true)
                || row.get("verified").and_then(Value::as_bool) == Some(true)
                || row.get("request_state").and_then(Value::as_str) == Some("accepted"))
    })
    .await
    .ok()
    .flatten()
    .is_some()
}

async fn caller_satisfies_dm_policy(
    bus: &mut impl AgentBus,
    record: &ramflux_protocol::message::AgentRecord,
    peer_id: &str,
    caller_anchor: &str,
) -> bool {
    if caller_anchor.is_empty() {
        return false;
    }
    let Some(access) = record.access.as_ref() else {
        return false;
    };
    let is_owner = !record.custodian_anchor.is_empty() && caller_anchor == record.custodian_anchor;
    match access.dm.as_str() {
        "owner" => is_owner,
        "allowlist" => is_owner || access.allowed_humans.iter().any(|item| item == caller_anchor),
        "contacts" => is_owner || is_accepted_contact(bus, peer_id, caller_anchor).await,
        "open" => true,
        _ => false,
    }
}

struct DedicatedRfdPump {
    client: LocalBusClient,
    account_id: String,
    call_id: String,
    next_req_id: u64,
    opened_at: Instant,
    ever_active: bool,
    consecutive_inactive_ticks: u32,
}

impl DedicatedRfdPump {
    async fn connect(socket: &Path, account_id: String, call_id: String) -> Option<Self> {
        let client = LocalBusClient::connect(socket).await.ok()?;
        Some(Self {
            client,
            account_id,
            call_id,
            next_req_id: 0,
            opened_at: Instant::now(),
            ever_active: false,
            consecutive_inactive_ticks: 0,
        })
    }

    fn classify_error(&mut self, body: &Value) -> bool {
        let text = body.to_string();
        if text.contains("AccountLocked")
            || text.contains("AccountNotOpen")
            || text.contains("AccountClosed")
            || text.contains("PermissionDenied")
            || text.contains("call not live")
        {
            return false;
        }
        self.consecutive_inactive_ticks = self.consecutive_inactive_ticks.saturating_add(1);
        if self.ever_active {
            self.consecutive_inactive_ticks <= 200
        } else {
            self.opened_at.elapsed() <= Duration::from_secs(15)
        }
    }

    async fn push_near_pcm(&mut self, pcm: &[u8]) -> bool {
        if pcm.len() != VOICE_PCM_BYTES_PER_FRAME {
            return true;
        }
        self.next_req_id = self.next_req_id.saturating_add(1);
        let mut frame = LocalBusFrame::request(
            format!("voice-push-{}", self.next_req_id),
            Some(self.account_id.clone()),
            "call",
            "call.transport.push_pcm",
            json!({
                "call_id": self.call_id,
                "pcm_b64": encode_base64url(pcm),
            }),
        );
        frame.deadline_ms = Some(crate::bus::now_ms().saturating_add(2_000));
        let Ok(resp) = self.client.request_frame_response(frame).await else {
            return false;
        };
        if resp.kind == LocalBusFrameKind::Error {
            return self.classify_error(&resp.body);
        }
        self.ever_active = true;
        self.consecutive_inactive_ticks = 0;
        true
    }

    async fn take_far_pcm_batch(&mut self) -> Option<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for _ in 0..8 {
            self.next_req_id = self.next_req_id.saturating_add(1);
            let mut frame = LocalBusFrame::request(
                format!("voice-take-{}", self.next_req_id),
                Some(self.account_id.clone()),
                "call",
                "call.transport.take_pcm",
                json!({"call_id": self.call_id}),
            );
            frame.deadline_ms = Some(crate::bus::now_ms().saturating_add(2_000));
            let resp = self.client.request_frame_response(frame).await.ok()?;
            if resp.kind == LocalBusFrameKind::Error {
                if !self.classify_error(&resp.body) {
                    return None;
                }
                break;
            }
            self.ever_active = true;
            self.consecutive_inactive_ticks = 0;
            let Some(b64) = resp.body.get("pcm_b64").and_then(Value::as_str) else {
                break;
            };
            if let Ok(pcm) = decode_base64url(b64)
                && pcm.len() == VOICE_PCM_BYTES_PER_FRAME
            {
                out.push(pcm);
            }
        }
        Some(out)
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn spawn_pump_task(
    session_id: String,
    call_id: String,
    mut writer: VoiceHostWriter,
    mut reader: VoiceHostReader,
    mut cmd_rx: mpsc::Receiver<PumpCommand>,
    signal_tx: mpsc::Sender<VoiceBridgeSignal>,
    mut rfd_pump: Option<DedicatedRfdPump>,
    near_pcm_fallback: Arc<Mutex<VecDeque<Vec<u8>>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PCM_PUMP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(PumpCommand::FarPcm(pcm)) => {
                            if writer.send_audio_pcm(Lane::Far, pcm).await.is_err() {
                                let _ = signal_tx.send(VoiceBridgeSignal::Disconnected { call_id }).await;
                                break;
                            }
                        }
                        Some(PumpCommand::SpeakDelta { turn_seq, text_delta, is_final }) => {
                            if writer
                                .speak_delta(&session_id, Lane::Near, turn_seq, text_delta, is_final)
                                .await
                                .is_err()
                            {
                                let _ = signal_tx.send(VoiceBridgeSignal::Disconnected { call_id }).await;
                                break;
                            }
                        }
                        Some(PumpCommand::SpeakPrompt { prompt_id, text, urgent }) => {
                            if writer
                                .speak_prompt(&session_id, Lane::Near, prompt_id, text, urgent)
                                .await
                                .is_err()
                            {
                                let _ = signal_tx.send(VoiceBridgeSignal::Disconnected { call_id }).await;
                                break;
                            }
                        }
                        Some(PumpCommand::CancelSpeak { turn_seq }) => {
                            if writer
                                .cancel_speak(&session_id, Lane::Near, turn_seq)
                                .await
                                .is_err()
                            {
                                let _ = signal_tx.send(VoiceBridgeSignal::Disconnected { call_id }).await;
                                break;
                            }
                        }
                        Some(PumpCommand::Close) | None => {
                            let _ = writer.close_session(&session_id).await;
                            break;
                        }
                    }
                }
                incoming = reader.recv_frame() => {
                    match incoming {
                        Ok(Some(VoiceHostFrame::Event(event))) => {
                            let closed = matches!(event, HostEvent::SessionClosed { .. });
                            let _ = signal_tx
                                .send(VoiceBridgeSignal::HostEvent {
                                    call_id: call_id.clone(),
                                    event,
                                })
                                .await;
                            if closed {
                                break;
                            }
                        }
                        Ok(Some(VoiceHostFrame::Audio { lane: Lane::Near, pcm_i16le, .. })) => {
                            if let Some(pump) = rfd_pump.as_mut() {
                                if !pump.push_near_pcm(&pcm_i16le).await {
                                    let _ = signal_tx
                                        .send(VoiceBridgeSignal::Disconnected { call_id })
                                        .await;
                                    break;
                                }
                            } else if pcm_i16le.len() == VOICE_PCM_BYTES_PER_FRAME {
                                let mut guard = near_pcm_fallback
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                while guard.len() >= VOICE_CHANNEL_CAP {
                                    let _ = guard.pop_front();
                                }
                                guard.push_back(pcm_i16le);
                            }
                        }
                        Ok(Some(
                            VoiceHostFrame::Audio { lane: Lane::Far, .. }
                            | VoiceHostFrame::Ping(_)
                            | VoiceHostFrame::Pong(_),
                        )) => {}
                        Ok(None) | Err(_) => {
                            let _ = signal_tx.send(VoiceBridgeSignal::Disconnected { call_id }).await;
                            break;
                        }
                    }
                }
                _ = interval.tick(), if rfd_pump.is_some() => {
                    if let Some(pump) = rfd_pump.as_mut() {
                        let Some(batch) = pump.take_far_pcm_batch().await else {
                            let _ = signal_tx
                                .send(VoiceBridgeSignal::Disconnected { call_id })
                                .await;
                            break;
                        };
                        for pcm in batch {
                            if writer.send_audio_pcm(Lane::Far, pcm).await.is_err() {
                                let _ = signal_tx
                                    .send(VoiceBridgeSignal::Disconnected { call_id })
                                    .await;
                                return;
                            }
                        }
                    }
                }
            }
        }
    })
}

impl<E: EngineProvider> AgentHost<E> {
    /// Override the Aura voice-host Unix Domain Socket path (primarily for isolated testing).
    pub fn set_aura_socket(&mut self, socket: Option<PathBuf>) {
        self.aura_socket = socket;
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn handle_call_changed(
        &mut self,
        bus: &mut impl AgentBus,
        event: &LocalBusFrame,
    ) -> Result<()> {
        let Some(call_id) =
            event.body.get("call_id").and_then(Value::as_str).filter(|s| !s.is_empty())
        else {
            return Ok(());
        };
        let state = event.body.get("state").and_then(Value::as_str).unwrap_or("");
        if state == "ended"
            || (self.voice.is_active_call(call_id)
                && !matches!(state, "active" | "incoming_ringing" | "answering" | "connecting"))
        {
            self.voice.close_if_matching(call_id).await;
            return Ok(());
        }
        let direction = event.body.get("direction").and_then(Value::as_str).unwrap_or("");
        if direction != "incoming" || state != "incoming_ringing" {
            return Ok(());
        }
        if self.voice.is_active_call(call_id) {
            return Ok(());
        }
        if self.voice.has_active_call() {
            reject_call(bus, call_id).await;
            return Ok(());
        }
        let ring_started = Instant::now();
        let conversation_id =
            event.body.get("conversation_id").and_then(Value::as_str).unwrap_or("").to_owned();
        let peer_id = event.body.get("peer_id").and_then(Value::as_str).unwrap_or("").to_owned();
        if conversation_id.is_empty() || peer_id.is_empty() {
            reject_call(bus, call_id).await;
            return Ok(());
        }

        // Gate 1: Revalidate operable headless agent identity and live owner AgentRecord.
        if participant::identity(bus, &mut self.state, &self.config.account_id).await.is_err()
            || self.state.agent_anchor.is_empty()
        {
            reject_call(bus, call_id).await;
            return Ok(());
        }
        let Ok(record) = bus
            .owner_agent_record(
                self.owner_account.as_deref(),
                &self.state.agent_anchor,
                &self.config.socket,
            )
            .await
        else {
            reject_call(bus, call_id).await;
            return Ok(());
        };
        if record.agent_anchor != self.state.agent_anchor
            || record.lifecycle != "U"
            || record.config.as_ref().is_none_or(|cfg| cfg.enabled == Some(false))
        {
            reject_call(bus, call_id).await;
            return Ok(());
        }

        // Gate 2: Verify 2-party direct conversation and AgentRecord.access.dm BEFORE touching aura or prx.
        let Some(conversation) =
            participant::conversation(bus, &self.state, &conversation_id).await?
        else {
            reject_call(bus, call_id).await;
            return Ok(());
        };
        let valid_direct = conversation["group_id"].is_null()
            && conversation["kind"] == "direct"
            && conversation["participants"].as_array().is_some_and(|members| {
                members.len() == 2
                    && participant::array_has(
                        &conversation["participants"],
                        &self.state.principal_id,
                    )
                    && participant::array_has(&conversation["participants"], &peer_id)
            });
        if !valid_direct {
            reject_call(bus, call_id).await;
            return Ok(());
        }
        let Some(peer_row) =
            participant::directory_find(bus, "identity.directory", "identities", |row| {
                row.get("principal_id").and_then(Value::as_str) == Some(peer_id.as_str())
                    && row.get("is_self").and_then(Value::as_bool) != Some(true)
            })
            .await?
        else {
            reject_call(bus, call_id).await;
            return Ok(());
        };
        let caller_anchor = peer_row
            .get("contact_identity_commitment")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if !caller_satisfies_dm_policy(bus, &record, &peer_id, &caller_anchor).await {
            reject_call(bus, call_id).await;
            return Ok(());
        }

        // Gate 3: Agent must explicitly enable real-time voice calls (`voice_enabled == Some(true)`).
        let Some(agent_cfg) = record.config.as_ref().filter(|cfg| cfg.voice_enabled == Some(true))
        else {
            reject_call(bus, call_id).await;
            return Ok(());
        };

        // Gate 4: Fail-closed `< 1s` (`750 ms`) `rfa-voice-host` connection and 1M `AgentWork` readiness check.
        let aura_socket = if let Some(path) = &self.aura_socket {
            path.clone()
        } else if let Ok(path) = ramflux_sdk::aura_host::default_socket_path(None) {
            path
        } else {
            reject_call(bus, call_id).await;
            return Ok(());
        };
        let call_tag = sanitize_identifier(call_id, 64);
        let session_id = format!("agent-{call_tag}");
        let open_req = SessionOpenRequest {
            session_id: session_id.clone(),
            protocol_version: VOICE_RPC_PROTOCOL_VERSION.to_owned(),
            baseline_context_tokens: VOICE_BASELINE_CONTEXT_TOKENS,
            mode: SessionMode::AgentWork,
            near_lang: "zh".to_owned(),
            far_lang: "en".to_owned(),
            active_lanes: vec![Lane::Far, Lane::Near],
            near_mix_policy: LocalMixPolicy::TranslationOnly,
            far_mix_policy: LocalMixPolicy::TranslationOnly,
            voice_id: agent_cfg.voice_preset.clone(),
            peer_voice_cloning: false,
        };
        let Ok(mut voice_client) =
            VoiceHostClient::connect_timeout(&aura_socket, FAST_PROBE_TIMEOUT).await
        else {
            reject_call(bus, call_id).await;
            return Ok(());
        };
        if voice_client.open_session(open_req, VOICE_SESSION_OPEN_TIMEOUT).await.is_err() {
            reject_call(bus, call_id).await;
            return Ok(());
        }

        // All 4 fail-closed gates passed: pace auto-answer to ~200 ms and answer audio-only (`video: false`).
        if let Some(wait) = AUTO_ANSWER_PACING.checked_sub(ring_started.elapsed())
            && !wait.is_zero()
        {
            tokio::time::sleep(wait).await;
        }
        let (mut writer, reader) = voice_client.into_split();
        if bus
            .request("call.answer", json!({"call_id": call_id, "video": false}), None)
            .await
            .is_err()
        {
            let _ = writer.close_session(&session_id).await;
            reject_call(bus, call_id).await;
            return Ok(());
        }

        let caller_kind = match peer_row.get("kind").and_then(Value::as_str) {
            Some("headless_ai") => "headless_ai".to_owned(),
            _ => "human".to_owned(),
        };
        let caller_display_name = peer_row
            .get("display_name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(peer_id.as_str())
            .to_owned();
        let caller_device_id = peer_row
            .get("devices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|dev| dev.get("device_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("peer-device")
            .to_owned();

        let rfd_pump = if self.config.socket.exists() {
            DedicatedRfdPump::connect(
                &self.config.socket,
                self.config.account_id.clone(),
                call_id.to_owned(),
            )
            .await
        } else {
            None
        };
        let uses_dedicated_rfd_pump = rfd_pump.is_some();
        let near_pcm_fallback = Arc::new(Mutex::new(VecDeque::new()));
        let (cmd_tx, cmd_rx) = mpsc::channel(VOICE_CHANNEL_CAP);
        let pump_task = spawn_pump_task(
            session_id.clone(),
            call_id.to_owned(),
            writer,
            reader,
            cmd_rx,
            self.voice.signal_tx.clone(),
            rfd_pump,
            Arc::clone(&near_pcm_fallback),
        );

        self.voice.active = Some(Box::new(ActiveVoiceCall {
            call_id: call_id.to_owned(),
            call_tag,
            conversation_id,
            caller_principal_id: peer_id,
            caller_anchor,
            caller_device_id,
            caller_kind,
            caller_display_name,
            cmd_tx,
            pump_task: Some(pump_task),
            uses_dedicated_rfd_pump,
            near_pcm_fallback,
            turn_id_to_seq: BTreeMap::new(),
            message_id_to_seq: BTreeMap::new(),
            seq_to_turn_id: BTreeMap::new(),
            turn_fifo: VecDeque::new(),
            latest_turn_seq: None,
            cancelled_seqs: BTreeSet::new(),
            streamed_seqs: BTreeSet::new(),
        }));
        Ok(())
    }

    pub(crate) async fn process_voice_signal(
        &mut self,
        bus: &mut impl AgentBus,
        signal: VoiceBridgeSignal,
        now_ms: u64,
    ) -> Result<()> {
        match signal {
            VoiceBridgeSignal::Disconnected { call_id } => {
                if self.voice.is_active_call(&call_id) {
                    self.voice.close_active().await;
                    let _ = bus.request("call.hangup", json!({"call_id": call_id}), None).await;
                }
            }
            VoiceBridgeSignal::HostEvent { call_id, event } => {
                if !self.voice.is_active_call(&call_id) {
                    return Ok(());
                }
                match event {
                    HostEvent::TranscriptCommitted {
                        lane: Lane::Far,
                        turn_seq,
                        segment_id,
                        text,
                        ..
                    } => {
                        let trimmed = text.trim();
                        if trimmed.is_empty() {
                            return Ok(());
                        }
                        self.submit_voice_transcript(bus, turn_seq, segment_id, trimmed, now_ms)
                            .await?;
                    }
                    HostEvent::BargeInDetected { turn_seq, .. } => {
                        self.handle_voice_barge_in(turn_seq).await?;
                    }
                    HostEvent::SessionClosed { .. } | HostEvent::SessionFault { .. } => {
                        self.voice.close_active().await;
                        let _ = bus.request("call.hangup", json!({"call_id": call_id}), None).await;
                    }
                    _ => {}
                }
            }
        }
        self.flush_voice_speech_deltas()?;
        Ok(())
    }

    pub(crate) fn flush_voice_speech_deltas(&mut self) -> Result<()> {
        let deltas = self.engine.take_speech_deltas()?;
        if !deltas.is_empty() {
            self.voice.forward_speech_deltas(deltas);
        }
        Ok(())
    }

    async fn submit_voice_transcript(
        &mut self,
        bus: &mut impl AgentBus,
        turn_seq: u64,
        segment_id: u64,
        text: &str,
        now_ms: u64,
    ) -> Result<()> {
        let (
            conversation_id,
            message_id,
            turn_id,
            caller_principal_id,
            caller_anchor,
            caller_device_id,
            caller_kind,
            caller_display_name,
        ) = {
            let Some(active) = self.voice.active.as_mut() else {
                return Ok(());
            };
            let message_id =
                format!("{VOICE_MESSAGE_PREFIX}{}-{turn_seq}-{segment_id}", active.call_tag);
            let turn_id = format!("m.{message_id}");
            active.record_turn(turn_seq, message_id.clone(), turn_id.clone());
            (
                active.conversation_id.clone(),
                message_id,
                turn_id,
                active.caller_principal_id.clone(),
                active.caller_anchor.clone(),
                active.caller_device_id.clone(),
                active.caller_kind.clone(),
                active.caller_display_name.clone(),
            )
        };
        let _ = turn_id;
        if self.engine.is_bridge() {
            self.engine.set_sender(json!({
                "principal_id": caller_principal_id,
                "principal_commitment": caller_anchor,
                "device_id": caller_device_id,
                "kind": caller_kind,
                "timestamp_ms": now_ms,
            }))?;
        }
        if self.engine.bridge_lifecycle() {
            let chat = crate::bridge::map_in::chat_body("dm", &conversation_id, None, 2, false)?;
            self.engine.set_inbound_facts(chat, None, None, None)?;
        }
        let events = self
            .engine
            .submit(
                EngineInput {
                    conversation: ConversationInput {
                        conversation_id: &conversation_id,
                        message_id: &message_id,
                        text,
                    },
                    sender_display_name: &caller_display_name,
                    chat_kind: "direct",
                    mentioned: false,
                },
                now_ms,
            )
            .await?;
        self.save_engine_state_if_changed()?;
        let seq = self.state.cursor.unwrap_or(0);
        if !events.is_empty() {
            self.handle_engine_events(bus, events, seq, now_ms).await?;
        }
        self.flush_voice_speech_deltas()
    }

    async fn handle_voice_barge_in(&mut self, turn_seq: u64) -> Result<()> {
        let (conversation_id, target_turn_id) = {
            let Some(active) = self.voice.active.as_mut() else {
                return Ok(());
            };
            active.cancelled_seqs.insert(turn_seq);
            let turn_id = active.seq_to_turn_id.get(&turn_seq).cloned().or_else(|| {
                active.latest_turn_seq.and_then(|s| active.seq_to_turn_id.get(&s).cloned())
            });
            let _ = active.cmd_tx.try_send(PumpCommand::CancelSpeak { turn_seq: Some(turn_seq) });
            (active.conversation_id.clone(), turn_id)
        };
        let _ = self.engine.stop_turn(&conversation_id, target_turn_id.as_deref()).await?;
        self.save_engine_state_if_changed()
    }

    pub(crate) fn notify_voice_approval_required(
        &self,
        conversation_id: &str,
        decision_id: &str,
        tool: &str,
    ) {
        self.voice.speak_prompt(
            conversation_id,
            format!("approval-{}", sanitize_identifier(decision_id, 64)),
            format!(
                "Approval needed for {tool}. Please confirm the request on your device to continue."
            ),
            true,
        );
    }

    pub(crate) fn handle_voice_turn_intents(
        &mut self,
        conversation_id: &str,
        message_id: &str,
        intents: &[Intent],
    ) {
        if let [Intent::ReplyText(text)] = intents {
            self.voice.speak_unstreamed_reply(conversation_id, message_id, text);
        }
    }

    pub(crate) fn handle_voice_turn_failure(
        &self,
        conversation_id: &str,
        message_id: &str,
        text: &str,
    ) {
        self.voice.speak_prompt(
            conversation_id,
            format!("failure-{}", sanitize_identifier(message_id, 64)),
            text.to_owned(),
            false,
        );
    }
}
