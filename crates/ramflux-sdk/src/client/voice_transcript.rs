// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Encrypted per-account Voice Note speech-to-text storage, read-model hydration, atomic deletion
//! scrub, and non-blocking `conversation.transcribe_voice` prepare/worker/commit orchestration.
//!
//! Security & privacy invariants:
//! - Transcripts live strictly inside each account's encrypted `SQLCipher` `AccountDb` (or `mls_kv`
//!   `GroupStore` on the same encrypted connection) under domain-separated BLAKE3 keys; raw
//!   conversation/message IDs never appear in storage keys.
//! - Durable journal notifications on `"voice.transcript.updated"` carry metadata only (`status`,
//!   `phase`, `progress_pct`, `language`, `model_pack`, `duration_ms`, `transcribed_at_ms`,
//!   `error_code`) and NEVER embed transcript plaintext or log user speech.
//! - Message/post deletion, bilateral delete, conversation/group purge, Notepad clear, and group
//!   leave scrub stored transcripts in the same database transaction, and Phase 3 commit re-checks
//!   liveness so an in-flight transcription of a deleted voice note never writes stale residue.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ramflux_protocol::message as g;
use ramflux_storage::AccountDb;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroize;

use crate::bindings::{AdapterError, GeneratedErrorCode};
use crate::bus::state::{LocalBusAccountState, LocalBusDaemonState};
use crate::mls::group::store::Store as GroupStore;
use crate::mls::group::{b64_id, parse_id, parse_id16};
use crate::voice_asr::VoiceAsrError;
use crate::voice_asr::audio::is_supported_audio_mime;
use crate::voice_asr::engine::{
    EngineJobInput, EngineTranscript, TranscribePhase, run_or_join_transcribe_job,
};
use crate::{RamfluxClient, SdkError};

/// `GroupStore` (`mls_kv`) label storing encrypted MLS group voice-note transcripts.
pub(crate) const MLS_VOICE_TRANSCRIPT_LABEL: &str = "rf/lg/voice-transcript";
/// `LocalBus` / C-ABI stream topic emitted on transcription progress and completion.
pub(crate) const VOICE_TRANSCRIPT_TOPIC: &str = "voice.transcript.updated";

const DM_TRANSCRIPT_PREFIX: &str = "voice-transcript/dm/";

static EVENT_NONCE: AtomicU64 = AtomicU64::new(1);

fn next_event_seq() -> u64 {
    EVENT_NONCE.fetch_add(1, Ordering::Relaxed)
}

/// Durable encrypted transcript record stored inside `AccountDb` / `GroupStore`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct StoredVoiceTranscript {
    pub status: String,
    pub text: String,
    pub language: Option<String>,
    pub model_pack: Option<String>,
    pub duration_ms: u64,
    pub transcribed_at_ms: i64,
}

impl Drop for StoredVoiceTranscript {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

/// Hydrated read-model projection attached to `MessageView` and MLS `group.history` rows.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VoiceTranscriptView {
    pub status: String,
    pub text: String,
    pub language: Option<String>,
    pub model_pack: Option<String>,
    pub transcribed_at_ms: i64,
}

impl Drop for VoiceTranscriptView {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl From<StoredVoiceTranscript> for VoiceTranscriptView {
    fn from(mut stored: StoredVoiceTranscript) -> Self {
        let text = std::mem::take(&mut stored.text);
        Self {
            status: stored.status.clone(),
            text,
            language: stored.language.clone(),
            model_pack: stored.model_pack.clone(),
            transcribed_at_ms: stored.transcribed_at_ms,
        }
    }
}

impl VoiceTranscriptView {
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        json!({
            "status": self.status,
            "text": self.text,
            "language": self.language,
            "model_pack": self.model_pack,
            "transcribed_at_ms": self.transcribed_at_ms,
        })
    }
}

/// Canonical target scope of a voice-note transcription job.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TranscriptScope {
    Direct {
        conversation_id: String,
        message_id: String,
    },
    Group {
        conversation_id: String,
        group_id_b64: String,
        raw_group_id: [u8; 32],
        post_id_b64: String,
        raw_post_id: [u8; 16],
    },
}

impl TranscriptScope {
    pub(crate) fn conversation_id(&self) -> &str {
        match self {
            Self::Direct { conversation_id, .. } | Self::Group { conversation_id, .. } => {
                conversation_id.as_str()
            }
        }
    }

    pub(crate) fn group_id_b64(&self) -> Option<&str> {
        match self {
            Self::Direct { .. } => None,
            Self::Group { group_id_b64, .. } => Some(group_id_b64.as_str()),
        }
    }

    pub(crate) fn message_id(&self) -> &str {
        match self {
            Self::Direct { message_id, .. } => message_id.as_str(),
            Self::Group { post_id_b64, .. } => post_id_b64.as_str(),
        }
    }

    pub(crate) fn dedup_id(&self) -> String {
        match self {
            Self::Direct { conversation_id, message_id } => {
                format!("dm:{}/{}", conv_digest_b64(conversation_id), msg_digest_b64(message_id))
            }
            Self::Group { group_id_b64, post_id_b64, .. } => {
                format!("mls:{group_id_b64}:{post_id_b64}")
            }
        }
    }
}

/// Outcome of Phase 1 (`prepare_transcribe_voice`) on the `AccountActor`.
pub(crate) enum TranscribePrepareOutcome {
    Cached(Value),
    NeedInference(Box<PreparedVoiceTranscribe>),
}

/// Self-contained off-Actor transcription job prepared during Phase 1.
pub(crate) struct PreparedVoiceTranscribe {
    pub scope: TranscriptScope,
    pub job: EngineJobInput,
    pub captured_cache: Option<
        std::sync::Arc<
            std::sync::Mutex<Option<crate::attachment_send::voice_read::CapturedVoiceCache>>,
        >,
    >,
}

/// Metadata progress payload delivered back to `AccountActor` during Phase 2.
pub(crate) struct TranscribeProgressInput {
    pub scope: TranscriptScope,
    pub phase: TranscribePhase,
}

/// Final Phase 3 commit payload delivered back to `AccountActor`.
pub(crate) struct TranscribeCommitInput {
    pub scope: TranscriptScope,
    pub result: Result<EngineTranscript, VoiceAsrError>,
    pub captured_cache: Option<
        std::sync::Arc<
            std::sync::Mutex<Option<crate::attachment_send::voice_read::CapturedVoiceCache>>,
        >,
    >,
}

fn refused(code: GeneratedErrorCode, message: &'static str) -> SdkError {
    AdapterError::new(code, message).into()
}

fn now_ms_i64() -> i64 {
    crate::push_keyset::unix_millis_now()
        .and_then(|ms| i64::try_from(ms).ok())
        .filter(|ms| *ms > 0)
        .unwrap_or_else(|| crate::time::now_unix_timestamp().saturating_mul(1000).max(1))
}

fn conv_digest_b64(conversation_id: &str) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("ramflux.sdk.voice-transcript.conv.v1");
    hasher.update(&(conversation_id.len() as u64).to_be_bytes());
    hasher.update(conversation_id.as_bytes());
    ramflux_protocol::encode_base64url(hasher.finalize().as_bytes())
}

fn msg_digest_b64(message_id: &str) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("ramflux.sdk.voice-transcript.msg.v1");
    hasher.update(&(message_id.len() as u64).to_be_bytes());
    hasher.update(message_id.as_bytes());
    ramflux_protocol::encode_base64url(hasher.finalize().as_bytes())
}

pub(crate) fn dm_transcript_key(conversation_id: &str, message_id: &str) -> String {
    format!(
        "{DM_TRANSCRIPT_PREFIX}{}/{}",
        conv_digest_b64(conversation_id),
        msg_digest_b64(message_id)
    )
}

pub(crate) fn load_dm_transcript_record(
    db: &AccountDb,
    conversation_id: &str,
    message_id: &str,
) -> Result<Option<StoredVoiceTranscript>, SdkError> {
    Ok(db.load_actor_state::<StoredVoiceTranscript>(&dm_transcript_key(
        conversation_id,
        message_id,
    ))?)
}

pub(crate) fn load_dm_transcript_view(
    db: &AccountDb,
    conversation_id: &str,
    message_id: &str,
) -> Result<Option<VoiceTranscriptView>, SdkError> {
    Ok(load_dm_transcript_record(db, conversation_id, message_id)?.map(VoiceTranscriptView::from))
}

pub(crate) fn clear_dm_transcript(
    db: &AccountDb,
    conversation_id: &str,
    message_id: &str,
) -> Result<(), SdkError> {
    db.remove_actor_state(&dm_transcript_key(conversation_id, message_id))?;
    Ok(())
}

pub(crate) fn clear_conversation_transcripts(
    db: &AccountDb,
    conversation_id: &str,
) -> Result<(), SdkError> {
    let prefix = format!("{DM_TRANSCRIPT_PREFIX}{}/", conv_digest_b64(conversation_id));
    for key in db.actor_state_keys(&prefix)? {
        db.remove_actor_state(&key)?;
    }
    Ok(())
}

pub(crate) fn load_group_post_transcript_record(
    store: &GroupStore,
    group_id: &[u8; 32],
    post_id: &[u8; 16],
) -> Result<Option<StoredVoiceTranscript>, SdkError> {
    store.read::<StoredVoiceTranscript>(
        MLS_VOICE_TRANSCRIPT_LABEL,
        &crate::client::voice_played::group_post_key(group_id, post_id),
    )
}

pub(crate) fn load_group_post_transcript_view(
    store: &GroupStore,
    group_id: &[u8; 32],
    post_id_b64: &str,
) -> Result<Option<VoiceTranscriptView>, SdkError> {
    let Ok(post_id) = parse_id16(post_id_b64) else {
        return Ok(None);
    };
    Ok(load_group_post_transcript_record(store, group_id, &post_id)?.map(VoiceTranscriptView::from))
}

pub(crate) fn clear_group_post_transcript(
    store: &GroupStore,
    group_id: &[u8; 32],
    post_id: &[u8; 16],
) -> Result<(), SdkError> {
    store.remove(
        MLS_VOICE_TRANSCRIPT_LABEL,
        &crate::client::voice_played::group_post_key(group_id, post_id),
    )
}

struct ParsedTranscribeArgs {
    conversation_id: Option<String>,
    group_id: Option<String>,
    message_id: Option<String>,
    post_id: Option<String>,
    language_hint: String,
    ui_locale: Option<String>,
    force: bool,
    local_audio_path: Option<PathBuf>,
    model_base_url: Option<String>,
}

fn valid_short_str(text: &str) -> bool {
    !text.is_empty() && text.len() <= 256 && !text.chars().any(char::is_control)
}

fn opt_string_field(
    map: &serde_json::Map<String, Value>,
    key: &'static str,
    max_len: usize,
) -> Result<Option<String>, SdkError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if trimmed.len() > max_len || trimmed.chars().any(char::is_control) {
                return Err(refused(GeneratedErrorCode::InvalidArgument, "invalid string field"));
            }
            Ok(Some(trimmed.to_owned()))
        }
        Some(_) => Err(refused(GeneratedErrorCode::InvalidArgument, "expected string field")),
    }
}

fn parse_transcribe_args(body: &Value) -> Result<ParsedTranscribeArgs, SdkError> {
    let Some(map) = body.as_object() else {
        return Err(refused(
            GeneratedErrorCode::InvalidArgument,
            "transcribe_voice body must be an object",
        ));
    };
    for key in map.keys() {
        let allowed = matches!(
            key.as_str(),
            "account_id"
                | "idempotency_key"
                | "conversation_id"
                | "group_id"
                | "message_id"
                | "post_id"
                | "language_hint"
                | "ui_locale"
                | "force"
                | "local_audio_path"
        ) || (cfg!(test) && key == "model_base_url");
        if !allowed {
            return Err(refused(
                GeneratedErrorCode::InvalidArgument,
                "unknown conversation.transcribe_voice field",
            ));
        }
    }
    let force = match map.get("force") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => {
            return Err(refused(GeneratedErrorCode::InvalidArgument, "force must be boolean"));
        }
    };
    let language_hint =
        opt_string_field(map, "language_hint", 64)?.unwrap_or_else(|| "auto".to_owned());
    let local_audio_path = match opt_string_field(map, "local_audio_path", 4096)? {
        None => None,
        Some(raw) => {
            let path = PathBuf::from(&raw);
            if !crate::attachment_send::offline_cache::is_safe_local_disk_audio_path(&path) {
                return Err(refused(
                    GeneratedErrorCode::InvalidArgument,
                    "local_audio_path must be a normalized local-disk absolute path",
                ));
            }
            Some(path)
        }
    };
    let model_base_url =
        if cfg!(test) { opt_string_field(map, "model_base_url", 1024)? } else { None };
    Ok(ParsedTranscribeArgs {
        conversation_id: opt_string_field(map, "conversation_id", 256)?,
        group_id: opt_string_field(map, "group_id", 256)?,
        message_id: opt_string_field(map, "message_id", 256)?,
        post_id: opt_string_field(map, "post_id", 256)?,
        language_hint,
        ui_locale: opt_string_field(map, "ui_locale", 64)?,
        force,
        local_audio_path,
        model_base_url,
    })
}

/// Validates and executes `voice.asr_models.status` or `voice.asr_models.clear`.
pub(crate) fn dispatch_asr_models_request(
    method: &str,
    body: &Value,
    data_root: &Path,
) -> Result<Value, SdkError> {
    let Some(map) = body.as_object() else {
        return Err(refused(
            GeneratedErrorCode::InvalidArgument,
            "voice.asr_models body must be a JSON object",
        ));
    };
    for key in map.keys() {
        let allowed = matches!(key.as_str(), "account_id" | "idempotency_key")
            || (cfg!(test) && key == "model_base_url");
        if !allowed {
            return Err(refused(
                GeneratedErrorCode::InvalidArgument,
                "unknown voice.asr_models field",
            ));
        }
    }
    if cfg!(test)
        && let Some(url) = opt_string_field(map, "model_base_url", 1024)?
    {
        let _ = crate::voice_asr::cache::resolve_base_url(Some(&url))
            .map_err(VoiceAsrError::into_sdk_error)?;
    }
    match method {
        "voice.asr_models.status" => Ok(crate::voice_asr::cache::models_status_json(data_root)),
        "voice.asr_models.clear" => crate::voice_asr::cache::clear_models_json(data_root)
            .map_err(VoiceAsrError::into_sdk_error),
        _ => Err(SdkError::LocalBus(format!("unsupported voice.asr_models method: {method}"))),
    }
}

fn response_json(scope: &TranscriptScope, stored: &StoredVoiceTranscript, cached: bool) -> Value {
    json!({
        "conversation_id": scope.conversation_id(),
        "group_id": scope.group_id_b64(),
        "message_id": scope.message_id(),
        "status": stored.status,
        "text": stored.text,
        "language": stored.language,
        "model_pack": stored.model_pack,
        "duration_ms": stored.duration_ms,
        "transcribed_at_ms": stored.transcribed_at_ms,
        "cached": cached,
    })
}

struct JournalTranscriptEvent<'a> {
    scope: &'a TranscriptScope,
    status: &'a str,
    phase: Option<&'a str>,
    progress_pct: u8,
    stored: Option<&'a StoredVoiceTranscript>,
    error_code: Option<&'a str>,
}

fn append_transcript_journal_event(
    db: &AccountDb,
    ev: &JournalTranscriptEvent<'_>,
) -> Result<(), SdkError> {
    let seq = next_event_seq();
    let source = format!("voice-transcript/{}/{}/{seq}", ev.scope.dedup_id(), ev.status);
    let body = json!({
        "conversation_id": ev.scope.conversation_id(),
        "group_id": ev.scope.group_id_b64(),
        "message_id": ev.scope.message_id(),
        "status": ev.status,
        "phase": ev.phase,
        "progress_pct": ev.progress_pct,
        "language": ev.stored.and_then(|s| s.language.as_deref()),
        "model_pack": ev.stored.and_then(|s| s.model_pack.as_deref()),
        "duration_ms": ev.stored.map(|s| s.duration_ms),
        "transcribed_at_ms": ev.stored.map(|s| s.transcribed_at_ms),
        "error_code": ev.error_code,
    });
    db.append_journal(
        &source,
        VOICE_TRANSCRIPT_TOPIC,
        &body,
        crate::time::now_unix_timestamp(),
        None,
    )?;
    Ok(())
}

/// Appends a non-terminal metadata-only `"voice.transcript.updated"` progress notification.
pub(crate) fn record_transcribe_progress(
    account: &LocalBusAccountState,
    progress: &TranscribeProgressInput,
) -> Result<(), SdkError> {
    let db = account.client.account_db()?;
    append_transcript_journal_event(
        db,
        &JournalTranscriptEvent {
            scope: &progress.scope,
            status: progress.phase.as_str(),
            phase: Some(progress.phase.as_str()),
            progress_pct: progress.phase.default_progress_pct(),
            stored: None,
            error_code: None,
        },
    )
}

/// Phase 1: Resolves target voice message/post, checks encrypted transcript cache, or extracts
/// authenticated audio bytes on `AccountActor` before releasing the actor for CPU/download work.
pub(crate) async fn prepare_transcribe_voice(
    account: &mut LocalBusAccountState,
    account_id: &str,
    data_root: &Path,
    body: &Value,
) -> Result<TranscribePrepareOutcome, SdkError> {
    let args = parse_transcribe_args(body)?;
    // Validate explicit language_hint or model_base_url upfront before touching audio I/O.
    if !args.language_hint.eq_ignore_ascii_case("auto")
        && crate::voice_asr::manifest::resolve_pack_for_language(
            &args.language_hint,
            &std::collections::BTreeSet::new(),
        )
        .is_none()
    {
        return Err(VoiceAsrError::UnsupportedLanguage.into_sdk_error());
    }
    if let Some(url) = args.model_base_url.as_deref() {
        let _ = crate::voice_asr::cache::resolve_base_url(Some(url))
            .map_err(VoiceAsrError::into_sdk_error)?;
    }

    let is_mls = args.group_id.is_some()
        || args
            .conversation_id
            .as_deref()
            .is_some_and(|cid| cid.starts_with("mls:") || cid.starts_with("group:"));

    if is_mls {
        prepare_mls_voice(account, account_id, data_root, args).await
    } else {
        prepare_direct_voice(account, account_id, data_root, args)
    }
}

fn prepare_direct_voice(
    account: &LocalBusAccountState,
    account_id: &str,
    data_root: &Path,
    args: ParsedTranscribeArgs,
) -> Result<TranscribePrepareOutcome, SdkError> {
    let Some(conversation_id) = args.conversation_id.filter(|cid| valid_short_str(cid)) else {
        return Err(refused(GeneratedErrorCode::InvalidArgument, "conversation_id is required"));
    };
    let Some(raw_mid) = args.message_id.filter(|mid| valid_short_str(mid)) else {
        return Err(refused(GeneratedErrorCode::InvalidArgument, "message_id is required"));
    };
    if g::dm_scope::is_notepad_id(&conversation_id) {
        let own = account.client.own_account_anchor()?;
        if g::dm_scope::validate_notepad(&conversation_id, &own) != Ok(true) {
            return Err(refused(
                GeneratedErrorCode::InvalidArgument,
                "foreign notepad conversation_id",
            ));
        }
    }

    let resolved_id = account.client.resolve_authored_message_id(&conversation_id, &raw_mid)?;
    let db = account.client.account_db()?;
    let row = db
        .direct_message_by_id(&resolved_id)?
        .filter(|row| row.conversation_id == conversation_id && !row.deleted)
        .ok_or_else(|| refused(GeneratedErrorCode::TargetNotFound, "message not found"))?;
    let _ = row;

    let (att_idx, media_ref) = find_direct_voice_media(db, &resolved_id)?;
    let scope = TranscriptScope::Direct {
        conversation_id: conversation_id.clone(),
        message_id: resolved_id.clone(),
    };

    if !args.force
        && let Some(cached) = load_dm_transcript_record(db, &conversation_id, &resolved_id)?
    {
        return Ok(TranscribePrepareOutcome::Cached(response_json(&scope, &cached, true)));
    }

    append_transcript_journal_event(
        db,
        &JournalTranscriptEvent {
            scope: &scope,
            status: TranscribePhase::FetchingAudio.as_str(),
            phase: Some(TranscribePhase::FetchingAudio.as_str()),
            progress_pct: TranscribePhase::FetchingAudio.default_progress_pct(),
            stored: None,
            error_code: None,
        },
    )?;

    let audio_source = match crate::attachment_send::voice_read::prepare_direct_voice_source(
        account,
        account_id,
        &resolved_id,
        att_idx,
        &media_ref,
        args.local_audio_path.as_deref(),
    ) {
        Ok(src) => src,
        Err(err) => {
            let code = sdk_error_reason_code(&err);
            let _ = append_transcript_journal_event(
                db,
                &JournalTranscriptEvent {
                    scope: &scope,
                    status: "failed",
                    phase: None,
                    progress_pct: 100,
                    stored: None,
                    error_code: Some(&code),
                },
            );
            return Err(err);
        }
    };

    let captured_cache = audio_source.captured_cache_handle();
    let dedup_key = (db.path.clone(), scope.dedup_id());
    Ok(TranscribePrepareOutcome::NeedInference(Box::new(PreparedVoiceTranscribe {
        scope,
        job: EngineJobInput {
            data_root: data_root.to_path_buf(),
            dedup_key,
            audio_source,
            mime_type: media_ref.mime_type,
            hint_duration_ms: media_ref.duration_ms,
            language_hint: args.language_hint,
            ui_locale: args.ui_locale,
            model_base_url: args.model_base_url,
        },
        captured_cache,
    })))
}

#[allow(clippy::too_many_lines)]
async fn prepare_mls_voice(
    account: &mut LocalBusAccountState,
    account_id: &str,
    data_root: &Path,
    args: ParsedTranscribeArgs,
) -> Result<TranscribePrepareOutcome, SdkError> {
    let cid_gid = args
        .conversation_id
        .as_deref()
        .and_then(|cid| cid.strip_prefix("mls:").or_else(|| cid.strip_prefix("group:")));
    let raw_group_id = match (args.group_id.as_deref(), cid_gid) {
        (Some(explicit), Some(from_cid)) => {
            let g1 = parse_id(explicit)?;
            let g2 = parse_id(from_cid)?;
            if g1 != g2 {
                return Err(refused(
                    GeneratedErrorCode::InvalidArgument,
                    "group_id and conversation_id mismatch",
                ));
            }
            g1
        }
        (Some(explicit), None) => parse_id(explicit)?,
        (None, Some(from_cid)) => parse_id(from_cid)?,
        (None, None) => {
            return Err(refused(GeneratedErrorCode::InvalidArgument, "group_id is required"));
        }
    };
    let group_id_b64 = b64_id(&raw_group_id);
    let canonical_cid = format!("mls:{group_id_b64}");

    let raw_post_id = match (args.post_id.as_deref(), args.message_id.as_deref()) {
        (Some(p), Some(m)) => {
            let p1 = parse_id16(p)?;
            let p2 = parse_id16(m)?;
            if p1 != p2 {
                return Err(refused(
                    GeneratedErrorCode::InvalidArgument,
                    "post_id and message_id mismatch",
                ));
            }
            p1
        }
        (Some(p), None) | (None, Some(p)) => parse_id16(p)?,
        (None, None) => {
            return Err(refused(
                GeneratedErrorCode::InvalidArgument,
                "post_id or message_id is required",
            ));
        }
    };
    let post_id_b64 = b64_id(&raw_post_id);

    let (att_idx, mime_type, hint_duration_ms, db_path) = {
        let db = account.client.account_db()?;
        let store = GroupStore::with_owner(db.mls_kv(), db.local_account_id.clone());
        let group = store
            .group(&raw_group_id)?
            .ok_or_else(|| SdkError::Mls { code: "not_member", detail: group_id_b64.clone() })?;
        if !group.member || group.removed || group.dissolved_seq.is_some() {
            return Err(SdkError::Mls { code: "not_member", detail: group_id_b64.clone() });
        }
        if crate::mls::group::media::is_deleted_or_fenced(&store, &raw_group_id, &raw_post_id)? {
            return Err(SdkError::Mls { code: "message_not_found", detail: "post".into() });
        }
        let history = store.visible_history(&raw_group_id)?;
        let row = history
            .iter()
            .find(|item| item.post_id == post_id_b64 && item.state != "deleted")
            .ok_or_else(|| SdkError::Mls { code: "message_not_found", detail: "post".into() })?;
        if row.kind != "attachment" {
            return Err(refused(
                GeneratedErrorCode::InvalidArgument,
                "group post is not a voice note",
            ));
        }
        let scope = TranscriptScope::Group {
            conversation_id: canonical_cid.clone(),
            group_id_b64: group_id_b64.clone(),
            raw_group_id,
            post_id_b64: post_id_b64.clone(),
            raw_post_id,
        };
        if !args.force
            && let Some(cached) =
                load_group_post_transcript_record(&store, &raw_group_id, &raw_post_id)?
        {
            return Ok(TranscribePrepareOutcome::Cached(response_json(&scope, &cached, true)));
        }
        // If remote metadata bundle hasn't been hydrated yet, row.attachments may still be empty;
        // default to attachment index 0 when online hydration is about to run, otherwise inspect.
        let found = if row.attachments.is_empty() {
            (0_u64, String::new(), None)
        } else {
            let (idx, att) = row
                .attachments
                .iter()
                .enumerate()
                .find(|(_, item)| {
                    item.voice_note == Some(true) || is_supported_audio_mime(&item.mime)
                })
                .ok_or_else(|| {
                    refused(
                        GeneratedErrorCode::InvalidArgument,
                        "group post does not carry a voice note",
                    )
                })?;
            (idx as u64, att.mime.clone(), att.duration_ms)
        };
        append_transcript_journal_event(
            db,
            &JournalTranscriptEvent {
                scope: &scope,
                status: TranscribePhase::FetchingAudio.as_str(),
                phase: Some(TranscribePhase::FetchingAudio.as_str()),
                progress_pct: TranscribePhase::FetchingAudio.default_progress_pct(),
                stored: None,
                error_code: None,
            },
        )?;
        (found.0, found.1, found.2, db.path.clone())
    };

    let scope = TranscriptScope::Group {
        conversation_id: canonical_cid,
        group_id_b64: group_id_b64.clone(),
        raw_group_id,
        post_id_b64: post_id_b64.clone(),
        raw_post_id,
    };

    let audio_source = match crate::attachment_send::voice_read::prepare_group_voice_source(
        account,
        account_id,
        &raw_group_id,
        &raw_post_id,
        att_idx,
        args.local_audio_path.as_deref(),
    )
    .await
    {
        Ok(source) => source,
        Err(err) => {
            if let Ok(db) = account.client.account_db() {
                let code = sdk_error_reason_code(&err);
                let _ = append_transcript_journal_event(
                    db,
                    &JournalTranscriptEvent {
                        scope: &scope,
                        status: "failed",
                        phase: None,
                        progress_pct: 100,
                        stored: None,
                        error_code: Some(&code),
                    },
                );
            }
            return Err(err);
        }
    };

    // Re-read hydrated attachment metadata if `row.attachments` was hydrated during `prepare_group_voice_source`.
    let (final_mime, final_duration) = if mime_type.is_empty() {
        let db = account.client.account_db()?;
        let store = GroupStore::with_owner(db.mls_kv(), db.local_account_id.clone());
        let visible = store.visible_history(&raw_group_id)?;
        let row = visible
            .iter()
            .find(|item| item.post_id == post_id_b64 && item.state != "deleted")
            .ok_or_else(|| SdkError::Mls { code: "message_not_found", detail: "post".into() })?;
        let idx = usize::try_from(att_idx).unwrap_or(0);
        let att = row
            .attachments
            .get(idx)
            .filter(|item| item.voice_note == Some(true) || is_supported_audio_mime(&item.mime))
            .ok_or_else(|| {
                refused(
                    GeneratedErrorCode::InvalidArgument,
                    "group post does not carry a voice note",
                )
            })?;
        (att.mime.clone(), att.duration_ms)
    } else {
        (mime_type, hint_duration_ms)
    };

    let captured_cache = audio_source.captured_cache_handle();
    Ok(TranscribePrepareOutcome::NeedInference(Box::new(PreparedVoiceTranscribe {
        scope: scope.clone(),
        job: EngineJobInput {
            data_root: data_root.to_path_buf(),
            dedup_key: (db_path, scope.dedup_id()),
            audio_source,
            mime_type: final_mime,
            hint_duration_ms: final_duration,
            language_hint: args.language_hint,
            ui_locale: args.ui_locale,
            model_base_url: args.model_base_url,
        },
        captured_cache,
    })))
}

/// Phase 3: Re-verifies liveness (never persisting if deleted while worker ran!), stores encrypted
/// transcript in `AccountDb` / `GroupStore`, emits terminal `"voice.transcript.updated"` metadata
/// and chat update events, and returns the wire response JSON.
#[allow(clippy::too_many_lines)]
pub(crate) fn commit_transcribe_voice(
    account: &LocalBusAccountState,
    commit: TranscribeCommitInput,
) -> Result<Value, SdkError> {
    let db = account.client.account_db()?;
    let mut engine_out = match commit.result {
        Ok(out) => out,
        Err(err) => {
            if let Err(journal_err) = append_transcript_journal_event(
                db,
                &JournalTranscriptEvent {
                    scope: &commit.scope,
                    status: "failed",
                    phase: None,
                    progress_pct: 100,
                    stored: None,
                    error_code: Some(err.reason_code()),
                },
            ) {
                tracing::warn!(error = %journal_err, "failed voice transcript journal append deferred");
            }
            if matches!(
                &err,
                VoiceAsrError::AttachmentFetchFailed(code)
                    if *code == crate::attachment_send::CODE_ATTACHMENT_DELETED
            ) {
                let fence_id = match &commit.scope {
                    TranscriptScope::Direct { conversation_id, message_id } => {
                        clear_dm_transcript(db, conversation_id, message_id)?;
                        message_id.clone()
                    }
                    TranscriptScope::Group { raw_group_id, raw_post_id, .. } => {
                        let store =
                            GroupStore::with_owner(db.mls_kv(), db.local_account_id.clone());
                        clear_group_post_transcript(&store, raw_group_id, raw_post_id)?;
                        crate::attachment_send::group_import::message_id(raw_group_id, raw_post_id)
                    }
                };
                crate::attachment_send::retire::fence_deleted(
                    db,
                    &fence_id,
                    crate::time::now_unix_timestamp().cast_unsigned(),
                )?;
            }
            return Err(err.into_sdk_error());
        }
    };

    let stored = StoredVoiceTranscript {
        status: engine_out.status.to_owned(),
        text: std::mem::take(&mut engine_out.text),
        language: engine_out.language.take(),
        model_pack: engine_out.model_pack.take(),
        duration_ms: engine_out.duration_ms,
        transcribed_at_ms: now_ms_i64(),
    };

    match &commit.scope {
        TranscriptScope::Direct { conversation_id, message_id } => {
            crate::attachment_send::retire::barrier(&account.client, message_id)?;
            db.write_transaction(|| {
                let row = db
                    .direct_message_by_id(message_id)?
                    .filter(|row| &row.conversation_id == conversation_id && !row.deleted)
                    .ok_or_else(|| {
                        refused(GeneratedErrorCode::TargetNotFound, "message was deleted")
                    })?;
                if find_direct_voice_media(db, message_id).is_err() {
                    return Err(refused(
                        GeneratedErrorCode::TargetNotFound,
                        "voice note content was erased",
                    ));
                }
                db.persist_message_actor_state(
                    message_id,
                    &dm_transcript_key(conversation_id, message_id),
                    &stored,
                )?;
                append_transcript_journal_event(
                    db,
                    &JournalTranscriptEvent {
                        scope: &commit.scope,
                        status: &stored.status,
                        phase: None,
                        progress_pct: 100,
                        stored: Some(&stored),
                        error_code: None,
                    },
                )?;
                if db.actor_state_exists(&format!("routed/generated-identity/{message_id}"))? {
                    let seq = next_event_seq();
                    let source = format!("voice-transcript-msg/{message_id}/{seq}");
                    let update =
                        account.client.generated_message_update(&row, conversation_id, 0)?;
                    db.append_message_update(
                        &source,
                        "message.updated",
                        &update,
                        crate::time::now_unix_timestamp(),
                    )?;
                }
                Ok::<_, SdkError>(())
            })?;
        }
        TranscriptScope::Group { raw_group_id, post_id_b64, raw_post_id, group_id_b64, .. } => {
            crate::attachment_send::retire::barrier(
                &account.client,
                &crate::attachment_send::group_import::message_id(raw_group_id, raw_post_id),
            )?;
            let store = GroupStore::with_owner(db.mls_kv(), db.local_account_id.clone());
            db.join_write(|| -> Result<(), SdkError> {
                let group = store.group(raw_group_id)?.ok_or_else(|| SdkError::Mls {
                    code: "not_member",
                    detail: group_id_b64.clone(),
                })?;
                if !group.member
                    || group.removed
                    || group.dissolved_seq.is_some()
                    || crate::mls::group::media::is_deleted_or_fenced(
                        &store,
                        raw_group_id,
                        raw_post_id,
                    )?
                {
                    return Err(SdkError::Mls {
                        code: "message_not_found",
                        detail: "post was deleted".into(),
                    });
                }
                let visible = store.visible_history(raw_group_id)?;
                if !visible
                    .iter()
                    .any(|item| &item.post_id == post_id_b64 && item.state != "deleted")
                {
                    return Err(SdkError::Mls {
                        code: "message_not_found",
                        detail: "post was deleted".into(),
                    });
                }
                store.write(
                    MLS_VOICE_TRANSCRIPT_LABEL,
                    &crate::client::voice_played::group_post_key(raw_group_id, raw_post_id),
                    &stored,
                )?;
                append_transcript_journal_event(
                    db,
                    &JournalTranscriptEvent {
                        scope: &commit.scope,
                        status: &stored.status,
                        phase: None,
                        progress_pct: 100,
                        stored: Some(&stored),
                        error_code: None,
                    },
                )?;
                Ok(())
            })?;
        }
    }

    if let Some(cache) =
        commit.captured_cache.and_then(|arc| arc.lock().ok().and_then(|mut slot| slot.take()))
        && let Err(error) = crate::attachment_send::offline_cache::persist_verified_voice_segments(
            db,
            &cache.message_id,
            cache.index,
            cache.plaintext_length,
            &cache.segments,
            &crate::attachment_send::live_import_ids(),
        )
    {
        tracing::warn!(%error, "voice attachment ciphertext cache persistence deferred");
    }

    Ok(response_json(&commit.scope, &stored, false))
}

/// Direct single-state fallback execution used by unit tests invoking `dispatch_message_bus_request`
/// outside `Supervisor`. Production daemon & C-ABI requests use the 3-phase Supervisor split.
pub(crate) async fn execute_direct_on_daemon_state(
    state: &mut LocalBusDaemonState,
    account_id: &str,
    body: &Value,
) -> Result<Value, SdkError> {
    let data_root = state.config.data_root.clone();
    let outcome = {
        let account = crate::bus::dispatch::local_bus_account_mut(state, account_id)?;
        prepare_transcribe_voice(account, account_id, &data_root, body).await?
    };
    let prepared = match outcome {
        TranscribePrepareOutcome::Cached(cached) => return Ok(cached),
        TranscribePrepareOutcome::NeedInference(prepared) => prepared,
    };
    let scope = prepared.scope;
    let captured_cache = prepared.captured_cache;
    let result = run_or_join_transcribe_job(prepared.job, |_| {}).await;
    let account = crate::bus::dispatch::local_bus_account(state, account_id)?;
    commit_transcribe_voice(account, TranscribeCommitInput { scope, result, captured_cache })
}

fn find_direct_voice_media(
    db: &AccountDb,
    message_id: &str,
) -> Result<(u64, g::MediaRef), SdkError> {
    let bytes = db
        .message_content_within(message_id, g::validation::MAX_INNER_BYTES)?
        .ok_or_else(|| refused(GeneratedErrorCode::TargetNotFound, "message content missing"))?;
    let (_, mut content) = RamfluxClient::decode_generated_inner(&bytes)?;
    if let Some(g::content::Value::Edit(edit)) = content.value.as_ref()
        && let Some(replacement) = edit.replacement.clone()
    {
        content.value = Some(g::content::Value::Message(replacement));
    }
    let Some(g::content::Value::Message(body)) = content.value else {
        return Err(refused(
            GeneratedErrorCode::InvalidArgument,
            "target message is not an active voice note",
        ));
    };
    let (idx, media) = body
        .media
        .into_iter()
        .enumerate()
        .find(|(_, item)| item.voice_note == Some(true) || is_supported_audio_mime(&item.mime_type))
        .ok_or_else(|| {
            refused(
                GeneratedErrorCode::InvalidArgument,
                "target message is not an active voice note",
            )
        })?;
    Ok((idx as u64, media))
}

fn sdk_error_reason_code(err: &SdkError) -> String {
    match err {
        SdkError::LocalBusRefused { code, .. } => code.clone(),
        SdkError::Mls { code, .. } => (*code).to_owned(),
        SdkError::NetworkingPending => "attachment_unavailable_offline".to_owned(),
        _ => "transcribe_failed".to_owned(),
    }
}
