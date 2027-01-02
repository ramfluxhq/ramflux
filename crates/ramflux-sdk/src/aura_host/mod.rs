// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Desktop management of the local `rfa-voice-host` (`aura-voice-rpc/v1`) daemon and
//! bidirectional `SessionMode::CallTranslation` bridge. Phones never host.

pub mod protocol;

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
pub mod client;
#[cfg(all(test, unix, not(any(target_os = "android", target_os = "ios"))))]
mod tests;
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
pub mod translation;
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
mod unix;

use std::path::{Path, PathBuf};

use serde::Serialize;

pub use protocol::{
    AURA_DATA_DIR_ENV, ClientControl, DEFAULT_VOICE_HOST_SOCKET_NAME, FLAG_AGENT_SIDECAR,
    FLAG_END_OF_TURN, FLAG_URGENT, HostEvent, Lane, LiveEngineCounts, LocalMixPolicy,
    MAX_AUDIO_FRAME_BYTES, MAX_CONTROL_FRAME_BYTES, MAX_PING_FRAME_BYTES, ProblemReport,
    SessionMode, SessionOpenRequest, VOICE_BASELINE_CONTEXT_TOKENS, VOICE_PCM_BYTES_PER_FRAME,
    VOICE_PCM_FRAME_MS, VOICE_PCM_SAMPLE_RATE_HZ, VOICE_PCM_SAMPLES_PER_FRAME,
    VOICE_RPC_HEADER_LEN, VOICE_RPC_MAGIC, VOICE_RPC_PROTOCOL_VERSION, VOICE_RPC_WIRE_VERSION,
    VoiceFrame, VoiceFrameError, VoiceFrameHeader, VoiceFrameKind, VoiceHostErrorCode, WireLane,
    validate_session_open,
};

use crate::SdkError;

/// Closed actions supported by `aura.host.manage`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Query `rfa-voice-host` status, protocol version, readiness, and live engine counts.
    Status,
    /// Start `rfa-voice-host` if not already running and wait for socket readiness.
    Start,
    /// Stop the managed `rfa-voice-host` daemon.
    Stop,
    /// Run fail-closed `EnsureModels` readiness check for a target mode and language pair.
    Models,
}

/// Request structure for [`manage`].
#[derive(Clone, Debug)]
pub struct Request {
    /// Host operation to execute.
    pub action: Action,
    /// Required confirmation flag for mutating actions (`Start`, `Stop`).
    pub confirmed: bool,
    /// Target session mode for `Action::Models`.
    pub mode: SessionMode,
    /// Near-end language tag (defaults to `"zh"`).
    pub near_lang: String,
    /// Far-end language tag (defaults to `"en"`).
    pub far_lang: String,
    /// Optional voice preset or cloned voice identifier.
    pub voice_id: Option<String>,
    /// Path to `rfa-voice-host` binary (defaults to `"rfa-voice-host"` on `PATH`).
    pub binary: PathBuf,
    /// Optional `<aura_data_dir>` override.
    pub data_dir: Option<PathBuf>,
    /// Optional explicit Unix socket path override.
    pub socket_path: Option<PathBuf>,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            action: Action::Status,
            confirmed: false,
            mode: SessionMode::AgentWork,
            near_lang: "zh".to_owned(),
            far_lang: "en".to_owned(),
            voice_id: None,
            binary: PathBuf::from("rfa-voice-host"),
            data_dir: None,
            socket_path: None,
        }
    }
}

/// Non-secret status view of `rfa-voice-host`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Status {
    /// `"running"`, `"unready"`, `"starting"`, `"stopped"`, or `"absent"`.
    pub state: String,
    /// Reported protocol version (`"aura-voice-rpc/v1"` when responsive).
    pub protocol_version: String,
    /// Enforced baseline context window (`1_048_576` when responsive).
    pub baseline_context_tokens: u32,
    /// `true` iff `rfa-voice-host` is online and all default models are ready.
    pub ready: bool,
    /// Resolved Unix Domain Socket path (`<aura_data_dir>/run/voice-host.sock`).
    pub socket_path: String,
    /// Managed PID (`0` when unmanaged or stopped).
    pub pid: u32,
    /// Number of currently open sessions on the host.
    pub active_sessions: usize,
    /// Shared single-instance engine counts.
    pub live_engines: LiveEngineCounts,
    /// Fail-closed model/runtime problems.
    pub problems: Vec<ProblemReport>,
}

/// Fail-closed model readiness report returned by `Action::Models`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ModelsReport {
    /// `true` iff every required model and runtime for `(mode, near_lang, far_lang, voice_id)` is ready.
    pub ready: bool,
    /// Evaluated session mode.
    pub mode: SessionMode,
    /// Evaluated near-end language tag.
    pub near_lang: String,
    /// Evaluated far-end language tag.
    pub far_lang: String,
    /// Evaluated optional voice identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voice_id: Option<String>,
    /// Structured problems preventing readiness.
    pub problems: Vec<ProblemReport>,
}

/// Outcome returned by [`manage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ManageOutcome {
    /// Returned for `Status`, `Start`, and `Stop`.
    Status(Status),
    /// Returned for `Models`.
    Models(ModelsReport),
}

/// Typed host refusal carrying an alphanumeric `reason_code` and zero secrets.
#[must_use]
pub fn refused(code: &str, message: impl Into<String>) -> SdkError {
    SdkError::LocalBusRefused {
        code: code.to_owned(),
        message: message.into(),
        body: Box::new(serde_json::json!({ "reason_code": code })),
    }
}

/// Validate a BCP-47 short language tag (`[A-Za-z0-9_-]{2,16}`).
#[must_use]
pub fn lang_tag_ok(tag: &str) -> bool {
    let len = tag.len();
    (2..=16).contains(&len)
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validate a bounded voice preset / cloned voice identifier (`[A-Za-z0-9_.-]{1,128}`).
#[must_use]
pub fn voice_id_ok(id: &str) -> bool {
    let len = id.len();
    (1..=128).contains(&len)
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Desktop Unix platforms can host `rfa-voice-host`; mobile and non-Unix targets cannot.
#[must_use]
pub const fn hosts_here() -> bool {
    cfg!(all(unix, not(any(target_os = "android", target_os = "ios"))))
}

/// Resolve the default `<aura_data_dir>` matching `ramflux-aura` (`org.ramflux.aura` / `RFA_DATA_DIR`).
///
/// # Errors
/// Returns a typed refusal on unsupported platforms or when `HOME` is missing.
pub fn default_data_dir(override_dir: Option<&Path>) -> Result<PathBuf, SdkError> {
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    {
        unix::resolve_data_dir(override_dir)
    }
    #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
    {
        let _ = override_dir;
        Err(platform_refusal())
    }
}

/// Resolve `<aura_data_dir>/run/voice-host.sock`.
///
/// # Errors
/// Returns a typed refusal on unsupported platforms or when `HOME` is missing.
pub fn default_socket_path(data_dir: Option<&Path>) -> Result<PathBuf, SdkError> {
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    {
        unix::resolve_socket_path(data_dir)
    }
    #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
    {
        let _ = data_dir;
        Err(platform_refusal())
    }
}

/// Validate a [`Request`] before executing any filesystem or process side effects.
///
/// # Errors
/// Returns a typed refusal for missing confirmation or invalid language/voice tags.
pub fn check(request: &Request) -> Result<(), SdkError> {
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    {
        unix::validate(request)
    }
    #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
    {
        let _ = request;
        Ok(())
    }
}

/// Execute one `aura.host.manage` action (`status` / `start` / `stop` / `models`).
///
/// # Errors
/// Returns a typed [`SdkError::LocalBusRefused`] on unsupported platforms, untrusted sockets,
/// missing binaries, or fail-closed model readiness failures.
pub async fn manage(request: Request) -> Result<ManageOutcome, SdkError> {
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    {
        unix::manage(request).await
    }
    #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
    {
        let _ = request;
        Err(platform_refusal())
    }
}

#[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
fn platform_refusal() -> SdkError {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        refused("desktop_required", "phones never host")
    } else {
        refused("unsupported_platform", "aura voice host")
    }
}

/// Parameters for attaching `SessionMode::CallTranslation` to an active 1:1 call.
#[derive(Clone, Debug)]
pub struct TranslationAttachSpec {
    /// Active call identifier.
    pub call_id: String,
    /// Near-end language tag.
    pub near_lang: String,
    /// Far-end language tag.
    pub far_lang: String,
    /// Output mixing policy on `Lane::Near`.
    pub near_mix_policy: LocalMixPolicy,
    /// Output mixing policy on `Lane::Far`.
    pub far_mix_policy: LocalMixPolicy,
    /// Optional voice identifier.
    pub voice_id: Option<String>,
    /// Optional remote voice cloning flag.
    pub peer_voice_cloning: bool,
    /// Optional socket path override (defaults to `<aura_data_dir>/run/voice-host.sock`).
    pub socket_path: Option<PathBuf>,
}

/// Per-account registry of active 1:1 call translation sessions and queued bilingual subtitles.
#[derive(Clone, Default)]
pub struct CallTranslationRegistry {
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    inner: std::sync::Arc<std::sync::Mutex<RegistryState>>,
}

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
#[derive(Default)]
struct RegistryState {
    taps: std::collections::BTreeMap<String, translation::CallTranslationTap>,
    subtitles: std::collections::VecDeque<(u64, serde_json::Value)>,
    next_seq: u64,
}

impl CallTranslationRegistry {
    /// Attach or replace a `SessionMode::CallTranslation` tap on `transport`.
    ///
    /// # Errors
    /// Fails closed on non-desktop platforms or when `rfa-voice-host` is unready/offline.
    #[cfg_attr(
        not(all(unix, not(any(target_os = "android", target_os = "ios")))),
        allow(clippy::unused_async)
    )]
    pub async fn attach(
        &self,
        spec: TranslationAttachSpec,
        transport: ramflux_webrtc::VoiceTransport,
    ) -> Result<serde_json::Value, SdkError> {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            use std::sync::PoisonError;
            if !lang_tag_ok(&spec.near_lang) {
                return Err(refused("field_invalid", "near_lang"));
            }
            if !lang_tag_ok(&spec.far_lang) {
                return Err(refused("field_invalid", "far_lang"));
            }
            if spec.voice_id.as_deref().is_some_and(|id| !voice_id_ok(id)) {
                return Err(refused("field_invalid", "voice_id"));
            }
            let socket_path = match spec.socket_path {
                Some(path) => path,
                None => default_socket_path(None)?,
            };
            let shared = std::sync::Arc::clone(&self.inner);
            let sink: translation::SubtitleSink = std::sync::Arc::new(move |subtitle| {
                if let Ok(val) = serde_json::to_value(&subtitle) {
                    let mut guard = shared.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.next_seq = guard.next_seq.saturating_add(1);
                    let seq = guard.next_seq;
                    while guard.subtitles.len() >= 256 {
                        let _ = guard.subtitles.pop_front();
                    }
                    guard.subtitles.push_back((seq, val));
                }
            });
            let tap = translation::CallTranslationTap::attach(
                translation::CallTranslationConfig {
                    call_id: spec.call_id.clone(),
                    socket_path,
                    near_lang: spec.near_lang.clone(),
                    far_lang: spec.far_lang.clone(),
                    near_mix_policy: spec.near_mix_policy,
                    far_mix_policy: spec.far_mix_policy,
                    voice_id: spec.voice_id,
                    peer_voice_cloning: spec.peer_voice_cloning,
                },
                transport,
                sink,
            )
            .await?;
            let session_id = tap.session_id().to_owned();
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(old) = guard.taps.insert(spec.call_id.clone(), tap) {
                old.stop();
            }
            Ok(serde_json::json!({
                "call_id": spec.call_id,
                "enabled": true,
                "session_id": session_id,
                "near_lang": spec.near_lang,
                "far_lang": spec.far_lang,
            }))
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            let _ = (spec, transport);
            Err(platform_refusal())
        }
    }

    /// Detach and stop any active translation session for `call_id`.
    pub fn detach(&self, call_id: &str) -> bool {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            let mut guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(old) = guard.taps.remove(call_id) {
                old.stop();
                true
            } else {
                false
            }
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            let _ = call_id;
            false
        }
    }

    /// Whether `call_id` currently has an active `CallTranslation` tap.
    #[must_use]
    pub fn is_active(&self, call_id: &str) -> bool {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .taps
                .contains_key(call_id)
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            let _ = call_id;
            false
        }
    }

    /// Whether any tap is active or subtitles await journal flush.
    #[must_use]
    pub fn has_work(&self) -> bool {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            let guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            !guard.taps.is_empty() || !guard.subtitles.is_empty()
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            false
        }
    }

    /// Stop translation taps whose calls are no longer active.
    pub fn retain_active<F: FnMut(&str) -> bool>(&self, mut keep: F) {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            let mut guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut ended = Vec::new();
            for call_id in guard.taps.keys() {
                if !keep(call_id) {
                    ended.push(call_id.clone());
                }
            }
            for call_id in ended {
                if let Some(tap) = guard.taps.remove(&call_id) {
                    tap.stop();
                }
            }
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            let _ = &mut keep;
        }
    }

    /// Drain pending bilingual subtitles for account journal persistence (`"call.translation"`).
    #[must_use]
    pub fn drain_subtitles(&self) -> Vec<(u64, serde_json::Value)> {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            let mut guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.subtitles.drain(..).collect()
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            Vec::new()
        }
    }

    /// Route local microphone PCM into `AudioIn(Lane::Near)` when translation is active on `call_id`.
    ///
    /// # Errors
    /// Returns an error if the attached translation session closed unexpectedly.
    #[cfg_attr(
        not(all(unix, not(any(target_os = "android", target_os = "ios")))),
        allow(clippy::unused_async)
    )]
    pub async fn try_push_near_pcm(
        &self,
        call_id: &str,
        pcm_bytes: &[u8],
    ) -> Option<Result<(), SdkError>> {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            let tap = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .taps
                .get(call_id)
                .cloned()?;
            Some(tap.push_near_pcm(pcm_bytes.to_vec()).await)
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            let _ = (call_id, pcm_bytes);
            None
        }
    }

    /// Pop translated speaker PCM from `AudioOut(Lane::Near)` when translation is active on `call_id`.
    #[must_use]
    pub fn try_take_near_pcm(
        &self,
        call_id: &str,
    ) -> Option<Option<[i16; VOICE_PCM_SAMPLES_PER_FRAME]>> {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            let tap = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .taps
                .get(call_id)
                .cloned()?;
            Some(tap.take_near_pcm())
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            let _ = call_id;
            None
        }
    }
}
