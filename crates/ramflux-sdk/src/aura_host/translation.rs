// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Full-duplex `SessionMode::CallTranslation` bridge between a live 1:1 WebRTC [`VoiceTransport`]
//! and `rfa-voice-host` (`aura-voice-rpc/v1`), plus bilingual `call.translation` subtitle emission.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ramflux_webrtc::{FRAME_BYTES, VoiceTransport, pcm_from_bytes, pcm_to_bytes};
use serde::Serialize;
use tokio::sync::{mpsc, watch};

use super::client::{
    FAST_PROBE_TIMEOUT, VOICE_SESSION_OPEN_TIMEOUT, VoiceClientError, VoiceHostClient,
    VoiceHostFrame,
};
use super::protocol::{
    ClientControl, HostEvent, Lane, LocalMixPolicy, SessionMode, SessionOpenRequest,
    VOICE_BASELINE_CONTEXT_TOKENS, VOICE_PCM_BYTES_PER_FRAME, VOICE_PCM_SAMPLES_PER_FRAME,
    VOICE_RPC_PROTOCOL_VERSION,
};
use super::refused;
use crate::SdkError;

/// Maximum buffered 20 ms translated Near playout frames (~1s) before evicting the oldest frame.
const MAX_NEAR_RENDER_FRAMES: usize = 50;

/// Configuration for attaching `SessionMode::CallTranslation` to an active 1:1 call.
#[derive(Clone, Debug)]
pub struct CallTranslationConfig {
    /// Active call identifier.
    pub call_id: String,
    /// Unix socket path for `rfa-voice-host`.
    pub socket_path: PathBuf,
    /// Near-end (local speaker) BCP-47 language tag (e.g. `"zh"`, `"en"`).
    pub near_lang: String,
    /// Far-end (remote peer) BCP-47 language tag (e.g. `"en"`, `"zh"`).
    pub far_lang: String,
    /// Audio mixing policy for [`Lane::Near`] output.
    pub near_mix_policy: LocalMixPolicy,
    /// Audio mixing policy for [`Lane::Far`] output.
    pub far_mix_policy: LocalMixPolicy,
    /// Optional preset/cloned voice identifier.
    pub voice_id: Option<String>,
    /// Whether remote voice cloning is requested.
    pub peer_voice_cloning: bool,
}

/// Bilingual caption payload emitted onto the `"call.translation"` `LocalBus` / account journal stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CallTranslationSubtitle {
    /// Associated 1:1 call identifier.
    pub call_id: String,
    /// `rfa-voice-host` session identifier.
    pub session_id: String,
    /// Source speaker lane (`"near"` or `"far"`).
    pub source_lane: Lane,
    /// Target listener lane (`"far"` or `"near"`).
    pub target_lane: Lane,
    /// Configured local language tag.
    pub near_lang: String,
    /// Configured remote language tag.
    pub far_lang: String,
    /// Monotonic utterance segment identifier.
    pub segment_id: u64,
    /// Zero-based clause index within the segment.
    pub clause_index: u16,
    /// Original source text.
    pub src_text: String,
    /// Translated target text.
    pub dst_text: String,
    /// `true` while interim/provisional, `false` once finalized.
    pub provisional: bool,
}

/// Callback invoked whenever `rfa-voice-host` produces a bilingual [`CallTranslationSubtitle`].
pub type SubtitleSink = Arc<dyn Fn(CallTranslationSubtitle) + Send + Sync>;

enum WriterCommand {
    NearPcm(Vec<u8>),
    FarPcm(Vec<u8>),
    Close,
}

/// Live full-duplex call-translation tap attached to a single `(account, call_id)` session.
#[derive(Clone)]
pub struct CallTranslationTap {
    inner: Arc<TapInner>,
}

struct TapInner {
    call_id: String,
    session_id: String,
    near_lang: String,
    far_lang: String,
    writer_tx: mpsc::Sender<WriterCommand>,
    near_render: Arc<Mutex<VecDeque<[i16; VOICE_PCM_SAMPLES_PER_FRAME]>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for TapInner {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.writer_tx.try_send(WriterCommand::Close);
    }
}

impl CallTranslationTap {
    /// Open a fail-closed `SessionMode::CallTranslation` session on `rfa-voice-host` and splice
    /// bidirectional 48 kHz 20 ms `i16le` PCM between the desktop bus and `transport`.
    ///
    /// # Errors
    /// Fails closed without modifying the call if `rfa-voice-host` is offline, untrusted, or
    /// returns `ModelsNotReady`.
    pub async fn attach(
        cfg: CallTranslationConfig,
        transport: VoiceTransport,
        sink: SubtitleSink,
    ) -> Result<Self, SdkError> {
        let session_id = sanitize_session_id(&cfg.call_id);
        let mut client = VoiceHostClient::connect_timeout(&cfg.socket_path, FAST_PROBE_TIMEOUT)
            .await
            .map_err(map_connect_error)?;
        let open_req = SessionOpenRequest {
            session_id: session_id.clone(),
            protocol_version: VOICE_RPC_PROTOCOL_VERSION.to_owned(),
            baseline_context_tokens: VOICE_BASELINE_CONTEXT_TOKENS,
            mode: SessionMode::CallTranslation,
            near_lang: cfg.near_lang.clone(),
            far_lang: cfg.far_lang.clone(),
            active_lanes: vec![Lane::Near, Lane::Far],
            near_mix_policy: cfg.near_mix_policy,
            far_mix_policy: cfg.far_mix_policy,
            voice_id: cfg.voice_id.clone(),
            peer_voice_cloning: cfg.peer_voice_cloning,
        };
        client
            .open_session(open_req, VOICE_SESSION_OPEN_TIMEOUT)
            .await
            .map_err(map_connect_error)?;

        let (writer, reader) = client.into_split();
        let (writer_tx, writer_rx) = mpsc::channel::<WriterCommand>(128);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let near_render = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_NEAR_RENDER_FRAMES)));

        spawn_writer_task(writer, writer_rx, session_id.clone(), shutdown_rx.clone());
        spawn_far_in_task(transport.clone(), writer_tx.clone(), shutdown_rx.clone());
        spawn_reader_task(
            reader,
            transport,
            Arc::clone(&near_render),
            sink,
            cfg.call_id.clone(),
            cfg.near_lang.clone(),
            cfg.far_lang.clone(),
            shutdown_rx,
        );

        Ok(Self {
            inner: Arc::new(TapInner {
                call_id: cfg.call_id,
                session_id,
                near_lang: cfg.near_lang,
                far_lang: cfg.far_lang,
                writer_tx,
                near_render,
                shutdown_tx,
            }),
        })
    }

    /// Call ID bound to this translation tap.
    #[must_use]
    pub fn call_id(&self) -> &str {
        &self.inner.call_id
    }

    /// `rfa-voice-host` session ID bound to this translation tap.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.inner.session_id
    }

    /// Configured `(near_lang, far_lang)` pair.
    #[must_use]
    pub fn languages(&self) -> (&str, &str) {
        (&self.inner.near_lang, &self.inner.far_lang)
    }

    /// Feed one 48 kHz 20 ms `1,920`-byte Near-end (local microphone) PCM frame into `rfa-voice-host`.
    ///
    /// # Errors
    /// Returns an error if the translation session has closed.
    pub async fn push_near_pcm(&self, pcm_i16le: Vec<u8>) -> Result<(), SdkError> {
        self.inner
            .writer_tx
            .send(WriterCommand::NearPcm(pcm_i16le))
            .await
            .map_err(|_| refused("aura_session_closed", "call translation session closed"))
    }

    /// Pop the next translated 48 kHz 20 ms Near-end speaker frame, if ready.
    #[must_use]
    pub fn take_near_pcm(&self) -> Option<[i16; VOICE_PCM_SAMPLES_PER_FRAME]> {
        self.inner.near_render.lock().unwrap_or_else(PoisonError::into_inner).pop_front()
    }

    /// Stop the translation session and close the underlying `rfa-voice-host` session.
    pub fn stop(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        let _ = self.inner.writer_tx.try_send(WriterCommand::Close);
    }
}

fn spawn_writer_task(
    mut writer: super::client::VoiceHostWriter,
    mut writer_rx: mpsc::Receiver<WriterCommand>,
    session_id: String,
    mut stop_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                cmd = writer_rx.recv() => {
                    match cmd {
                        Some(WriterCommand::NearPcm(bytes)) => {
                            if writer.send_audio_pcm(Lane::Near, bytes).await.is_err() {
                                break;
                            }
                        }
                        Some(WriterCommand::FarPcm(bytes)) => {
                            if writer.send_audio_pcm(Lane::Far, bytes).await.is_err() {
                                break;
                            }
                        }
                        Some(WriterCommand::Close) | None => {
                            let _ = writer.close_session(&session_id).await;
                            break;
                        }
                    }
                }
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        let _ = writer.close_session(&session_id).await;
                        break;
                    }
                }
            }
        }
    });
}

fn spawn_far_in_task(
    transport: VoiceTransport,
    writer_tx: mpsc::Sender<WriterCommand>,
    mut stop_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {
                    while let Ok(Some(frame)) = transport.take_pcm() {
                        let bytes = pcm_to_bytes(&frame);
                        if writer_tx.send(WriterCommand::FarPcm(bytes)).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_reader_task(
    mut reader: super::client::VoiceHostReader,
    far_out_transport: VoiceTransport,
    render_ring: Arc<Mutex<VecDeque<[i16; VOICE_PCM_SAMPLES_PER_FRAME]>>>,
    sink: SubtitleSink,
    call_id: String,
    near_lang: String,
    far_lang: String,
    mut stop_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = reader.recv_frame() => match res {
                    Ok(Some(f)) => f,
                    Ok(None) | Err(_) => break,
                }
            };
            match frame {
                VoiceHostFrame::Audio { lane: Lane::Far, pcm_i16le, .. } => {
                    for chunk in pcm_i16le.as_chunks::<FRAME_BYTES>().0 {
                        if let Ok(samples) = pcm_from_bytes(chunk)
                            && far_out_transport.push_pcm(&samples).await.is_err()
                        {
                            return;
                        }
                    }
                }
                VoiceHostFrame::Audio { lane: Lane::Near, pcm_i16le, .. } => {
                    for chunk in pcm_i16le.as_chunks::<VOICE_PCM_BYTES_PER_FRAME>().0 {
                        if let Ok(samples) = pcm_from_bytes(chunk) {
                            let mut ring =
                                render_ring.lock().unwrap_or_else(PoisonError::into_inner);
                            while ring.len() >= MAX_NEAR_RENDER_FRAMES {
                                let _ = ring.pop_front();
                            }
                            ring.push_back(samples);
                        }
                    }
                }
                VoiceHostFrame::Event(HostEvent::TranslationEvent {
                    session_id,
                    source_lane,
                    target_lane,
                    segment_id,
                    clause_index,
                    src_text,
                    dst_text,
                    provisional,
                }) => {
                    sink(CallTranslationSubtitle {
                        call_id: call_id.clone(),
                        session_id,
                        source_lane,
                        target_lane,
                        near_lang: near_lang.clone(),
                        far_lang: far_lang.clone(),
                        segment_id,
                        clause_index,
                        src_text,
                        dst_text,
                        provisional,
                    });
                }
                VoiceHostFrame::Event(HostEvent::SessionClosed { .. }) => break,
                VoiceHostFrame::Event(_) | VoiceHostFrame::Ping(_) | VoiceHostFrame::Pong(_) => {}
            }
        }
        let _ = ClientControl::HostStatus;
    });
}

fn sanitize_session_id(call_id: &str) -> String {
    let mut out = String::from("call_tr_");
    for byte in call_id.bytes() {
        if out.len() >= 120 {
            break;
        }
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' {
            out.push(char::from(byte));
        } else {
            out.push('_');
        }
    }
    out
}

fn map_connect_error(error: VoiceClientError) -> SdkError {
    match error {
        VoiceClientError::UntrustedSocket(msg) => refused("socket_untrusted", msg),
        VoiceClientError::Timeout => refused("aura_timeout", "rfa-voice-host timed out"),
        VoiceClientError::Rejected { code, message, .. } => refused(code.as_str(), message),
        VoiceClientError::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            refused("aura_offline", "rfa-voice-host is not running")
        }
        other => refused("aura_unavailable", other.to_string()),
    }
}
