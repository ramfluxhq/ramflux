// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Async Unix Domain Socket client for `aura-voice-rpc/v1` (`rfa-voice-host`).
//!
//! Enforces strict filesystem and OS peer-credential security before exchanging a single byte:
//! - Socket parent directory must be a directory owned by `geteuid()` with mode `0700`.
//! - Socket inode must be a Unix socket owned by `geteuid()` with mode `0600` (no symlinks).
//! - Connected stream must satisfy `peer_cred().uid() == geteuid()` and match the pre-checked inode.

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use super::protocol::{
    ClientControl, HostEvent, Lane, LocalMixPolicy, ProblemReport, SessionMode, SessionOpenRequest,
    VOICE_PCM_SAMPLE_RATE_HZ, VOICE_RPC_HEADER_LEN, VoiceFrame, VoiceFrameError, VoiceFrameHeader,
    VoiceFrameKind, VoiceHostErrorCode, WireLane, validate_session_open,
};

/// Bounded connect and synchronous control-RPC timeout for fail-closed probing (`< 1s` for fast probe).
pub const FAST_PROBE_TIMEOUT: Duration = Duration::from_millis(750);

/// Bounded deadline for `SessionOpen` after socket connection succeeds, accommodating cold/warm
/// native Metal/GGUF model loading (`qwen3-tts-1.7b` + `qwen3-asr-0.6b` + `silero-vad-6.2`) while
/// keeping offline socket connection probes strictly at [`FAST_PROBE_TIMEOUT`] (`< 1s`).
pub const VOICE_SESSION_OPEN_TIMEOUT: Duration = Duration::from_secs(25);

/// Errors produced by [`VoiceHostClient`] and framed Unix socket I/O.
#[derive(Debug, thiserror::Error)]
pub enum VoiceClientError {
    /// Underlying socket or filesystem I/O error.
    #[error("voice-host socket I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Socket path, mode (`0700`/`0600`), ownership, or peer credential check failed.
    #[error("voice-host socket security check failed: {0}")]
    UntrustedSocket(String),
    /// Wire framing or JSON validation failure.
    #[error("voice-host protocol error: {0}")]
    Frame(#[from] VoiceFrameError),
    /// Control handshake or probe exceeded its bounded deadline.
    #[error("voice-host control deadline exceeded")]
    Timeout,
    /// Unexpected end of stream before completing a frame or handshake.
    #[error("voice-host connection closed unexpectedly")]
    UnexpectedEof,
    /// Host explicitly rejected a session or control request.
    #[error("voice-host rejected request ({}): {message}", code.as_str())]
    Rejected {
        /// Typed error code from the host.
        code: VoiceHostErrorCode,
        /// Human-readable reason.
        message: String,
        /// Structured model/runtime problems (when `code == ModelsNotReady`).
        problems: Vec<ProblemReport>,
    },
    /// Host returned an unexpected event type in response to a synchronous RPC.
    #[error("unexpected voice-host reply: {0}")]
    UnexpectedReply(String),
}

/// Decoded inbound frame received from `rfa-voice-host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceHostFrame {
    /// Structured control/transcript/caption/barge-in event.
    Event(HostEvent),
    /// Raw mono `i16le` PCM audio frame on [`Lane::Near`] or [`Lane::Far`].
    Audio {
        /// Output lane.
        lane: Lane,
        /// Header sequence number.
        seq: u32,
        /// Sample rate in Hz (default `48_000`).
        sample_rate_hz: u32,
        /// Header flags (`FLAG_*`).
        flags: u8,
        /// Raw `i16le` PCM payload bytes (`1,920` bytes for 20 ms @ 48 kHz).
        pcm_i16le: Vec<u8>,
    },
    /// Liveness ping.
    Ping(Vec<u8>),
    /// Liveness pong.
    Pong(Vec<u8>),
}

/// Read one strictly validated [`VoiceFrame`] from any async byte reader.
///
/// # Errors
/// Returns [`VoiceClientError`] on socket I/O errors or header validation refusals.
pub async fn read_voice_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<VoiceFrame>, VoiceClientError> {
    let mut hdr_bytes = [0_u8; VOICE_RPC_HEADER_LEN];
    match reader.read_exact(&mut hdr_bytes).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(VoiceClientError::Io(e)),
    }
    let header = VoiceFrameHeader::decode(&hdr_bytes)?;
    let len = usize::try_from(header.payload_len).unwrap_or(0);
    let mut payload = vec![0_u8; len];
    if !payload.is_empty() {
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some(VoiceFrame { header, payload }))
}

/// Write one [`VoiceFrame`] atomically and flush.
///
/// # Errors
/// Returns [`VoiceClientError::Io`] when writing or flushing fails.
pub async fn write_voice_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &VoiceFrame,
) -> Result<(), VoiceClientError> {
    let raw = frame.encode();
    writer.write_all(&raw).await?;
    writer.flush().await?;
    Ok(())
}

/// Convert a wire [`VoiceFrame`] received from the host into [`VoiceHostFrame`].
///
/// # Errors
/// Returns [`VoiceClientError`] when JSON decoding or lane validation fails.
pub fn decode_host_frame(frame: VoiceFrame) -> Result<VoiceHostFrame, VoiceClientError> {
    match frame.header.kind {
        VoiceFrameKind::ControlJson => Ok(VoiceHostFrame::Event(frame.decode_json()?)),
        VoiceFrameKind::AudioPcm => {
            let lane = frame.header.lane.to_media_lane()?;
            Ok(VoiceHostFrame::Audio {
                lane,
                seq: frame.header.seq,
                sample_rate_hz: frame.header.sample_rate,
                flags: frame.header.flags,
                pcm_i16le: frame.payload,
            })
        }
        VoiceFrameKind::Ping => Ok(VoiceHostFrame::Ping(frame.payload)),
        VoiceFrameKind::Pong => Ok(VoiceHostFrame::Pong(frame.payload)),
    }
}

/// Verify `0700` parent directory, `0600` socket file, no symlinks, and `peer_cred().uid() == geteuid()`.
fn verify_and_connect_metadata(path: &Path) -> Result<(u32, u64, u64), VoiceClientError> {
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty()).ok_or_else(|| {
        VoiceClientError::UntrustedSocket("missing socket parent directory".into())
    })?;
    let dir_meta = std::fs::symlink_metadata(parent)?;
    let sock_meta = std::fs::symlink_metadata(path)?;
    let euid = rustix::process::geteuid().as_raw();
    if dir_meta.file_type().is_symlink()
        || !dir_meta.is_dir()
        || dir_meta.uid() != euid
        || dir_meta.mode() & 0o777 != 0o700
    {
        return Err(VoiceClientError::UntrustedSocket(format!(
            "socket directory `{}` must be owned by uid {euid} with mode 0700 (got {:04o})",
            parent.display(),
            dir_meta.mode() & 0o7777
        )));
    }
    if sock_meta.file_type().is_symlink()
        || !sock_meta.file_type().is_socket()
        || sock_meta.uid() != euid
        || sock_meta.mode() & 0o777 != 0o600
    {
        return Err(VoiceClientError::UntrustedSocket(format!(
            "socket `{}` must be a Unix socket owned by uid {euid} with mode 0600 (got {:04o})",
            path.display(),
            sock_meta.mode() & 0o7777
        )));
    }
    Ok((euid, sock_meta.dev(), sock_meta.ino()))
}

/// Full-duplex client connected to `rfa-voice-host` over a local Unix Domain Socket.
pub struct VoiceHostClient {
    writer: VoiceHostWriter,
    reader: VoiceHostReader,
}

/// Write half of a split [`VoiceHostClient`] for concurrent full-duplex streaming.
pub struct VoiceHostWriter {
    stream: OwnedWriteHalf,
    seq: AtomicU32,
}

/// Read half of a split [`VoiceHostClient`] for concurrent full-duplex streaming.
pub struct VoiceHostReader {
    stream: OwnedReadHalf,
}

impl VoiceHostClient {
    /// Connect to `rfa-voice-host` at `socket_path` after verifying `0700`/`0600` permissions
    /// and matching effective UID peer credentials.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] if the socket is missing, permissions/ownership are invalid,
    /// or `peer_cred().uid()` mismatches `geteuid()`.
    pub async fn connect(socket_path: impl AsRef<Path>) -> Result<Self, VoiceClientError> {
        let path = socket_path.as_ref();
        let (expected_uid, dev, ino) = verify_and_connect_metadata(path)?;
        let stream = UnixStream::connect(path).await?;
        let cred = stream.peer_cred()?;
        if cred.uid() != expected_uid {
            return Err(VoiceClientError::UntrustedSocket(format!(
                "peer uid {} does not match expected uid {expected_uid}",
                cred.uid()
            )));
        }
        let after = std::fs::symlink_metadata(path)?;
        if after.dev() != dev || after.ino() != ino {
            return Err(VoiceClientError::UntrustedSocket(
                "socket inode replaced during connect".into(),
            ));
        }
        let (read_half, write_half) = stream.into_split();
        Ok(Self {
            writer: VoiceHostWriter { stream: write_half, seq: AtomicU32::new(0) },
            reader: VoiceHostReader { stream: read_half },
        })
    }

    /// Connect with a bounded deadline (e.g. `< 1s` pre-answer readiness check).
    ///
    /// # Errors
    /// Returns [`VoiceClientError::Timeout`] if connecting exceeds `timeout`.
    pub async fn connect_timeout(
        socket_path: impl AsRef<Path>,
        timeout: Duration,
    ) -> Result<Self, VoiceClientError> {
        tokio::time::timeout(timeout, Self::connect(socket_path))
            .await
            .map_err(|_| VoiceClientError::Timeout)?
    }

    /// Split into independent concurrent write and read halves for full-duplex audio I/O.
    #[must_use]
    pub fn into_split(self) -> (VoiceHostWriter, VoiceHostReader) {
        (self.writer, self.reader)
    }

    /// Borrow the write half.
    pub fn writer(&mut self) -> &mut VoiceHostWriter {
        &mut self.writer
    }

    /// Borrow the read half.
    pub fn reader(&mut self) -> &mut VoiceHostReader {
        &mut self.reader
    }

    /// Query host health, shared engine counts, and any fail-closed model problems.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] on socket failure, timeout, or host rejection.
    pub async fn host_status(&mut self, timeout: Duration) -> Result<HostEvent, VoiceClientError> {
        tokio::time::timeout(timeout, async {
            self.writer.send_control(&ClientControl::HostStatus).await?;
            match self.reader.recv_control_event().await? {
                ev @ HostEvent::HostStatusReply { .. } => Ok(ev),
                HostEvent::SessionRejected { error, message, problems, .. } => {
                    Err(VoiceClientError::Rejected { code: error, message, problems })
                }
                other => Err(VoiceClientError::UnexpectedReply(format!("{other:?}"))),
            }
        })
        .await
        .map_err(|_| VoiceClientError::Timeout)?
    }

    /// Pre-flight check model readiness for a given mode and language pair.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] on socket failure, timeout, or host rejection.
    pub async fn ensure_models(
        &mut self,
        mode: SessionMode,
        near_lang: impl Into<String>,
        far_lang: impl Into<String>,
        voice_id: Option<String>,
        timeout: Duration,
    ) -> Result<HostEvent, VoiceClientError> {
        let ctrl = ClientControl::EnsureModels {
            mode,
            near_lang: near_lang.into(),
            far_lang: far_lang.into(),
            voice_id,
        };
        tokio::time::timeout(timeout, async {
            self.writer.send_control(&ctrl).await?;
            match self.reader.recv_control_event().await? {
                ev @ HostEvent::EnsureModelsReply { .. } => Ok(ev),
                HostEvent::SessionRejected { error, message, problems, .. } => {
                    Err(VoiceClientError::Rejected { code: error, message, problems })
                }
                other => Err(VoiceClientError::UnexpectedReply(format!("{other:?}"))),
            }
        })
        .await
        .map_err(|_| VoiceClientError::Timeout)?
    }

    /// Open a bidirectional session (enforcing 1M baseline and fail-closed model readiness).
    ///
    /// # Errors
    /// Rejects invalid local requests before sending, or returns [`VoiceClientError`] on rejection.
    pub async fn open_session(
        &mut self,
        req: SessionOpenRequest,
        timeout: Duration,
    ) -> Result<HostEvent, VoiceClientError> {
        if let Err((code, message)) = validate_session_open(&req) {
            return Err(VoiceClientError::Rejected { code, message, problems: Vec::new() });
        }
        tokio::time::timeout(timeout, async {
            self.writer.send_control(&ClientControl::SessionOpen(req)).await?;
            match self.reader.recv_control_event().await? {
                ev @ HostEvent::SessionOpened { .. } => Ok(ev),
                HostEvent::SessionRejected { error, message, problems, .. } => {
                    Err(VoiceClientError::Rejected { code: error, message, problems })
                }
                other => Err(VoiceClientError::UnexpectedReply(format!("{other:?}"))),
            }
        })
        .await
        .map_err(|_| VoiceClientError::Timeout)?
    }
}

impl VoiceHostWriter {
    fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    /// Send a structured [`ClientControl`] JSON control frame.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] on serialization or write failure.
    pub async fn send_control(&mut self, msg: &ClientControl) -> Result<(), VoiceClientError> {
        let frame = VoiceFrame::control_json(self.next_seq(), msg)?;
        write_voice_frame(&mut self.stream, &frame).await
    }

    /// Send raw 48 kHz mono `i16le` PCM bytes on `lane` (zero Base64).
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] if payload shape is invalid or socket write fails.
    pub async fn send_audio_pcm(
        &mut self,
        lane: Lane,
        pcm_i16le: Vec<u8>,
    ) -> Result<(), VoiceClientError> {
        let frame =
            VoiceFrame::audio_pcm(lane, self.next_seq(), VOICE_PCM_SAMPLE_RATE_HZ, 0, pcm_i16le)?;
        write_voice_frame(&mut self.stream, &frame).await
    }

    /// Send a `SpeakDelta` control message.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] if socket write fails.
    pub async fn speak_delta(
        &mut self,
        session_id: impl Into<String>,
        lane: Lane,
        turn_seq: u64,
        text_delta: impl Into<String>,
        is_final: bool,
    ) -> Result<(), VoiceClientError> {
        self.send_control(&ClientControl::SpeakDelta {
            session_id: session_id.into(),
            lane,
            turn_seq,
            text_delta: text_delta.into(),
            is_final,
        })
        .await
    }

    /// Send a `SpeakPrompt` control message (e.g. high-risk tool-approval verbal confirmation).
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] if socket write fails.
    pub async fn speak_prompt(
        &mut self,
        session_id: impl Into<String>,
        lane: Lane,
        prompt_id: impl Into<String>,
        text: impl Into<String>,
        urgent: bool,
    ) -> Result<(), VoiceClientError> {
        self.send_control(&ClientControl::SpeakPrompt {
            session_id: session_id.into(),
            lane,
            prompt_id: prompt_id.into(),
            text: text.into(),
            urgent,
        })
        .await
    }

    /// Send a `CancelSpeak` control message.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] if socket write fails.
    pub async fn cancel_speak(
        &mut self,
        session_id: impl Into<String>,
        lane: Lane,
        turn_seq: Option<u64>,
    ) -> Result<(), VoiceClientError> {
        self.send_control(&ClientControl::CancelSpeak {
            session_id: session_id.into(),
            lane,
            turn_seq,
        })
        .await
    }

    /// Send a `SetMixPolicy` control message.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] if socket write fails.
    pub async fn set_mix_policy(
        &mut self,
        session_id: impl Into<String>,
        lane: Lane,
        policy: LocalMixPolicy,
    ) -> Result<(), VoiceClientError> {
        self.send_control(&ClientControl::SetMixPolicy {
            session_id: session_id.into(),
            lane,
            policy,
        })
        .await
    }

    /// Send a `SessionClose` control message.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] if socket write fails.
    pub async fn close_session(
        &mut self,
        session_id: impl Into<String>,
    ) -> Result<(), VoiceClientError> {
        self.send_control(&ClientControl::SessionClose { session_id: session_id.into() }).await
    }

    /// Send a Ping liveness frame.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] if payload exceeds `1 KiB` or socket write fails.
    pub async fn ping(&mut self, payload: Vec<u8>) -> Result<(), VoiceClientError> {
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| VoiceFrameError::PayloadTooLarge {
                actual: payload.len(),
                max: super::protocol::MAX_PING_FRAME_BYTES,
            })?;
        let frame = VoiceFrame {
            header: VoiceFrameHeader {
                kind: VoiceFrameKind::Ping,
                lane: WireLane::Control,
                flags: 0,
                seq: self.next_seq(),
                sample_rate: 0,
                payload_len,
            },
            payload,
        };
        write_voice_frame(&mut self.stream, &frame).await
    }
}

impl VoiceHostReader {
    /// Receive the next decoded frame (`Event`, `Audio`, `Ping`, `Pong`), or `None` on EOF.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] on malformed frames or socket I/O errors.
    pub async fn recv_frame(&mut self) -> Result<Option<VoiceHostFrame>, VoiceClientError> {
        match read_voice_frame(&mut self.stream).await? {
            Some(frame) => Ok(Some(decode_host_frame(frame)?)),
            None => Ok(None),
        }
    }

    /// Receive the next [`HostEvent`], skipping liveness frames.
    ///
    /// # Errors
    /// Returns [`VoiceClientError`] if EOF or an unexpected audio frame arrives first.
    pub async fn recv_control_event(&mut self) -> Result<HostEvent, VoiceClientError> {
        loop {
            match self.recv_frame().await? {
                Some(VoiceHostFrame::Event(ev)) => return Ok(ev),
                Some(VoiceHostFrame::Ping(_) | VoiceHostFrame::Pong(_)) => {}
                Some(VoiceHostFrame::Audio { lane, .. }) => {
                    return Err(VoiceClientError::UnexpectedReply(format!(
                        "unexpected Audio frame on {lane:?} while awaiting control reply"
                    )));
                }
                None => return Err(VoiceClientError::UnexpectedEof),
            }
        }
    }
}
