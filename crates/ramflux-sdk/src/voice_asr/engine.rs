// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded background `TinyASR` inference pipeline: audio decode -> Silero VAD silence
//! short-circuit -> `tinylid` 78-language auto-detection -> INT4 Zipformer/Zapformer `beam=4`
//! full-context transcription + `tinypar` punctuation/paragraph formatting.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::{Semaphore, watch};
use zeroize::Zeroize;

use crate::attachment_send::voice_read::VoiceAudioSource;

use super::VoiceAsrError;
use super::audio::decode_voice_audio_16k;
use super::cache::{
    ensure_base_bundle, ensure_language_pack, installed_pack_ids, is_asset_installed,
    is_base_bundle_installed, load_cached_lid_and_vad, load_cached_recognizer, resolve_base_url,
};
use super::manifest::{
    ALL_LID_CANDIDATE_CODES, resolve_pack_for_language, select_model_language_code,
};

/// Maximum concurrent active `TinyASR` inference jobs across the SDK process.
const MAX_CONCURRENT_JOBS: usize = 2;

/// Progress phase emitted via `"voice.transcript.updated"` metadata notifications.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TranscribePhase {
    FetchingAudio,
    DownloadingModel,
    Transcribing,
}

impl TranscribePhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FetchingAudio => "fetching_audio",
            Self::DownloadingModel => "downloading_model",
            Self::Transcribing => "transcribing",
        }
    }

    #[must_use]
    pub const fn default_progress_pct(self) -> u8 {
        match self {
            Self::FetchingAudio => 10,
            Self::DownloadingModel => 35,
            Self::Transcribing => 70,
        }
    }
}

/// Final inference outcome returned by [`run_transcribe_job`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct EngineTranscript {
    pub status: &'static str,
    pub text: String,
    pub language: Option<String>,
    pub model_pack: Option<String>,
    pub duration_ms: u64,
}

impl EngineTranscript {
    #[must_use]
    pub const fn no_speech(duration_ms: u64) -> Self {
        Self {
            status: "no_speech",
            text: String::new(),
            language: None,
            model_pack: None,
            duration_ms,
        }
    }
}

impl Drop for EngineTranscript {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

/// Parameters for one background transcription run.
pub(crate) struct EngineJobInput {
    pub data_root: PathBuf,
    pub dedup_key: (PathBuf, String),
    pub audio_source: VoiceAudioSource,
    pub mime_type: String,
    pub hint_duration_ms: Option<u64>,
    pub language_hint: String,
    pub ui_locale: Option<String>,
    pub model_base_url: Option<String>,
}

type InflightResult = Result<EngineTranscript, VoiceAsrError>;
type InflightMap = Mutex<BTreeMap<(PathBuf, String), watch::Receiver<Option<InflightResult>>>>;

fn worker_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_JOBS)))
}

fn inflight_jobs() -> &'static InflightMap {
    static JOBS: OnceLock<InflightMap> = OnceLock::new();
    JOBS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

struct InflightGuard {
    key: (PathBuf, String),
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        let mut map = inflight_jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(&self.key);
    }
}

/// Runs or joins an in-flight deduplicated `TinyASR` transcription job off the `AccountActor`.
pub(crate) async fn run_or_join_transcribe_job<F>(
    input: EngineJobInput,
    on_phase: F,
) -> Result<EngineTranscript, VoiceAsrError>
where
    F: Fn(TranscribePhase) + Send + Sync + 'static,
{
    let existing_rx = {
        let mut map = inflight_jobs().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rx) = map.get(&input.dedup_key) {
            Err(rx.clone())
        } else {
            let (tx, rx) = watch::channel(None);
            map.insert(input.dedup_key.clone(), rx);
            Ok(tx)
        }
    };

    let tx = match existing_rx {
        Err(mut rx) => loop {
            if let Some(done) = rx.borrow().clone() {
                return done;
            }
            if rx.changed().await.is_err() {
                if let Some(done) = rx.borrow().clone() {
                    return done;
                }
                return Err(VoiceAsrError::WorkerCancelled);
            }
        },
        Ok(tx) => tx,
    };

    let _cleanup = InflightGuard { key: input.dedup_key.clone() };
    let permit = Arc::clone(worker_semaphore())
        .acquire_owned()
        .await
        .map_err(|_| VoiceAsrError::WorkerCancelled)?;

    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("rf-tinyasr-worker".to_owned())
        .spawn(move || {
            let _held = permit;
            let result = execute_blocking_pipeline(input, &on_phase);
            let _ = done_tx.send(result);
        })
        .map_err(|_| VoiceAsrError::WorkerCancelled)?;
    let outcome = done_rx.await.map_err(|_| VoiceAsrError::WorkerCancelled)?;

    let _ = tx.send(Some(outcome.clone()));
    outcome
}

fn execute_blocking_pipeline(
    input: EngineJobInput,
    on_phase: &(dyn Fn(TranscribePhase) + Send + Sync),
) -> Result<EngineTranscript, VoiceAsrError> {
    let base_url = resolve_base_url(input.model_base_url.as_deref())?;
    let audio_bytes = input.audio_source.materialize()?;
    let decoded = decode_voice_audio_16k(&audio_bytes, &input.mime_type)?;
    drop(audio_bytes);
    let duration_ms = input.hint_duration_ms.filter(|ms| *ms > 0).unwrap_or(decoded.duration_ms);

    if !is_base_bundle_installed(&input.data_root) {
        on_phase(TranscribePhase::DownloadingModel);
    }
    let bundle = ensure_base_bundle(&input.data_root, &base_url)?;
    let lid_and_vad = load_cached_lid_and_vad(&input.data_root, &bundle)?;
    let (vad_bytes, lid_model) = lid_and_vad.as_ref();

    // 1. Silero VAD speech presence check BEFORE downloading any 35 MB .tzf.gz pack!
    if !has_voiced_speech(vad_bytes, &decoded.samples_16k)? {
        return Ok(EngineTranscript::no_speech(duration_ms));
    }

    // 2. Language resolution: explicit language_hint or auto spoken LID via tinylid.
    let cached_packs = installed_pack_ids(&input.data_root);
    let hint = input.language_hint.trim();
    let (pack, resolved_lang) = if !hint.is_empty() && !hint.eq_ignore_ascii_case("auto") {
        resolve_pack_for_language(hint, &cached_packs).ok_or(VoiceAsrError::UnsupportedLanguage)?
    } else {
        let detected = lid_model
            .detect(&decoded.samples_16k, ALL_LID_CANDIDATE_CODES)
            .map(|(code, _prob)| code);
        if let Some(code) = detected
            && let Some(found) = resolve_pack_for_language(&code, &cached_packs)
        {
            found
        } else if let Some(locale) = input.ui_locale.as_deref()
            && let Some(found) = resolve_pack_for_language(locale, &cached_packs)
        {
            found
        } else {
            resolve_pack_for_language("en", &cached_packs)
                .ok_or(VoiceAsrError::UnsupportedLanguage)?
        }
    };

    // 3. Ensure canonical .tzf.gz language pack is verified and cached.
    let dir = super::cache::cache_dir(&input.data_root);
    if !is_asset_installed(&dir, &pack.asset) {
        on_phase(TranscribePhase::DownloadingModel);
    }
    let tzf_path = ensure_language_pack(&input.data_root, pack, &base_url)?;

    // 4. Full-context INT4 Zipformer/Zapformer beam=4 transcription + tinypar formatting.
    on_phase(TranscribePhase::Transcribing);
    let models = load_cached_recognizer(&input.data_root, pack.pack_id, &tzf_path, &bundle)?;
    let model_langs = models.langs();
    let model_lang = select_model_language_code(&model_langs, &resolved_lang)
        .ok_or(VoiceAsrError::UnsupportedLanguage)?;
    let mut transcription =
        tinyasr::Transcription::new(&models, &model_lang, tinyasr::DEFAULT_BEAM)
            .map_err(|_| VoiceAsrError::UnsupportedLanguage)?;
    transcription.push(&decoded.samples_16k);
    transcription.finish();

    let mut formatted = String::new();
    for piece in transcription {
        for word in piece {
            if word.text.is_empty() {
                continue;
            }
            if !formatted.is_empty()
                && !word.join
                && !formatted.ends_with('\n')
                && !word.text.starts_with('\n')
            {
                formatted.push(' ');
            }
            formatted.push_str(&word.text);
        }
    }
    let trimmed = formatted.trim().to_owned();
    formatted.zeroize();
    if trimmed.is_empty() {
        return Ok(EngineTranscript {
            status: "no_speech",
            text: String::new(),
            language: Some(resolved_lang),
            model_pack: Some(pack.pack_id.to_owned()),
            duration_ms,
        });
    }
    Ok(EngineTranscript {
        status: "ready",
        text: trimmed,
        language: Some(resolved_lang),
        model_pack: Some(pack.pack_id.to_owned()),
        duration_ms,
    })
}

/// Runs Silero VAD (`512`-sample / `32 ms` chunks, `VAD_ON = 0.5`, `VAD_OFF = 0.35`) and returns
/// `true` iff at least `250 ms` (`8` chunks) of speech is detected.
pub fn has_voiced_speech(vad_onnx: &[u8], pcm_16k: &[f32]) -> Result<bool, VoiceAsrError> {
    const VAD_CHUNK_SAMPLES: usize = 512;
    const VAD_ON: f32 = 0.5;
    const VAD_OFF: f32 = 0.35;
    const VAD_MIN_SPEECH_CHUNKS: usize = 8; // 8 * 32 ms = 256 ms
    const VAD_MIN_SILENCE_CHUNKS: usize = 3; // 3 * 32 ms = 96 ms

    let vad = tinyasr::Vad::from_onnx(vad_onnx)
        .map_err(|_| VoiceAsrError::ModelLoadFailed("silero_vad.onnx load failed"))?;
    let mut state = tinyasr::VadState::new();
    let mut in_speech = false;
    let mut run_chunks = 0_usize;
    let mut quiet_chunks = 0_usize;

    let mut pos = 0_usize;
    let mut tail = [0.0_f32; VAD_CHUNK_SAMPLES];
    while pos < pcm_16k.len() {
        let end = (pos + VAD_CHUNK_SAMPLES).min(pcm_16k.len());
        let Some(slice) = pcm_16k.get(pos..end) else {
            break;
        };
        let prob = if slice.len() == VAD_CHUNK_SAMPLES {
            vad.chunk(&mut state, slice)
        } else {
            tail.fill(0.0);
            if let Some(dst) = tail.get_mut(..slice.len()) {
                dst.copy_from_slice(slice);
            }
            vad.chunk(&mut state, &tail)
        };
        pos = end;

        if in_speech {
            run_chunks = run_chunks.saturating_add(1);
            if run_chunks >= VAD_MIN_SPEECH_CHUNKS {
                return Ok(true);
            }
            if prob <= VAD_OFF {
                quiet_chunks = quiet_chunks.saturating_add(1);
                if quiet_chunks >= VAD_MIN_SILENCE_CHUNKS {
                    in_speech = false;
                    run_chunks = 0;
                    quiet_chunks = 0;
                }
            } else {
                quiet_chunks = 0;
            }
        } else if prob > VAD_ON {
            in_speech = true;
            run_chunks = 1;
            quiet_chunks = 0;
        }
    }
    Ok(in_speech && run_chunks >= VAD_MIN_SPEECH_CHUNKS)
}
