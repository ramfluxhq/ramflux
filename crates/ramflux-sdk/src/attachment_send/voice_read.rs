// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated E2EE voice-note plaintext preparation for local `TinyASR` speech transcription.
//!
//! Prefers local offline-capable sources (`Recovered` backup media, `Owned` local prepare store,
//! or verified `attachment-imports/` segment cache) synchronously, and defers any live relay
//! streaming (`VoiceAudioSource::Remote`) off the `AccountActor` into Phase 2 worker execution.

use std::path::Path;
use std::sync::{Arc, Mutex};

use prost::Message as _;
use zeroize::Zeroizing;

use crate::SdkError;
use crate::bus::state::LocalBusAccountState;
use crate::mls::group::{GroupEngine, b64_id};
use crate::voice_asr::VoiceAsrError;

use super::budget::Meter;
use super::codes::{
    CODE_AUTHORITY_UNAVAILABLE, CODE_LAYOUT_INVALID, CODE_NOT_READY, CODE_STREAM_CLOSED, Refusal,
};
use super::group_bundle::array;
use super::import_job::{
    CachedRevocationProbe, CachedStreamTarget, Importer, Opened, SourcePin, canonical,
    find_verified_cached_dir, open_entry, open_entry_for_local_cache, stream_owned,
    stream_remote_collecting_segments, try_stream_cached,
};
use super::{Plane, bus, group_import, group_journal, handles, offline_cache, recovery, retire};

/// Verified remote ciphertext segments captured during Phase 2 off-Actor download so Phase 3
/// commit can persist them to the account's local encrypted `attachment-imports/` cache.
pub(crate) struct CapturedVoiceCache {
    pub message_id: String,
    pub index: u64,
    pub plaintext_length: u64,
    pub segments: Vec<(u32, Vec<u8>)>,
}

/// Hard memory ceiling for a single voice-note audio blob (`32 MiB`, well above 30 min Opus/AAC).
const MAX_VOICE_ATTACHMENT_BYTES: u64 = 32 * 1024 * 1024;

/// Off-Actor voice audio payload source: either already authenticated from local encrypted disk
/// (`Ready`), or bound to an `Opened` descriptor + `Arc<dyn Plane>` so `stream_remote` executes
/// outside `AccountActor` under the 2-worker `TinyASR` semaphore.
pub(crate) enum VoiceAudioSource {
    Ready(Zeroizing<Vec<u8>>),
    CachedWithProbe {
        bytes: Zeroizing<Vec<u8>>,
        opened: Box<Opened>,
        probe: Arc<CachedRevocationProbe>,
        cache_dir: Option<std::path::PathBuf>,
    },
    Remote {
        opened: Box<Opened>,
        plane: Arc<dyn Plane>,
        cap: usize,
        message_id: String,
        index: u64,
        captured_cache: Arc<Mutex<Option<CapturedVoiceCache>>>,
    },
}

impl VoiceAudioSource {
    /// Returns the shared handle populated during Phase 2 `materialize()` when remote segments
    /// are downloaded, so Phase 3 `commit_transcribe_voice` can persist them to disk.
    pub fn captured_cache_handle(&self) -> Option<Arc<Mutex<Option<CapturedVoiceCache>>>> {
        match self {
            Self::Ready(_) | Self::CachedWithProbe { .. } => None,
            Self::Remote { captured_cache, .. } => Some(Arc::clone(captured_cache)),
        }
    }

    /// Materializes and authenticates the decrypted audio bytes on the background ASR worker.
    pub fn materialize(self) -> Result<Zeroizing<Vec<u8>>, VoiceAsrError> {
        match self {
            Self::Ready(bytes) => Ok(bytes),
            Self::CachedWithProbe { bytes, opened, probe, cache_dir } => {
                probe
                    .check(&opened, cache_dir.as_deref(), &|| false)
                    .map_err(|r| map_remote_refusal_to_asr(&r))?;
                Ok(bytes)
            }
            Self::Remote { opened, plane, cap, message_id, index, captured_cache } => {
                let mut buf = Zeroizing::new(Vec::with_capacity(cap.min(16 * 1024 * 1024)));
                let local_meter = Meter::default();
                let segments = stream_remote_collecting_segments(
                    plane.as_ref(),
                    &opened,
                    &mut *buf,
                    &|| false,
                    &local_meter,
                )
                .map_err(|r| map_remote_refusal_to_asr(&r))?;
                if let Ok(mut slot) = captured_cache.lock() {
                    *slot = Some(CapturedVoiceCache {
                        message_id,
                        index,
                        plaintext_length: opened.plaintext_length(),
                        segments,
                    });
                }
                Ok(buf)
            }
        }
    }
}

fn map_remote_refusal_to_asr(refusal: &Refusal) -> VoiceAsrError {
    if matches!(refusal.code, CODE_AUTHORITY_UNAVAILABLE | CODE_NOT_READY | CODE_STREAM_CLOSED) {
        VoiceAsrError::AttachmentUnavailableOffline
    } else {
        VoiceAsrError::AttachmentFetchFailed(refusal.code)
    }
}

/// Synchronously prepares authenticated voice-note audio access for a 1:1 DM, Agent DM, or Notepad
/// row without performing any WAN download on `AccountActor`.
pub(crate) fn prepare_direct_voice_source(
    account: &LocalBusAccountState,
    account_id: &str,
    message_id: &str,
    index: u64,
    media: &ramflux_protocol::message::MediaRef,
    local_audio_path: Option<&Path>,
) -> Result<VoiceAudioSource, SdkError> {
    retire::barrier(&account.client, message_id)?;
    let reference = canonical(media)?;
    let length = reference.large_manifest.plaintext_length;
    if length == 0 {
        return Err(VoiceAsrError::AudioInvalid("voice attachment is empty").into_sdk_error());
    }
    if length > MAX_VOICE_ATTACHMENT_BYTES {
        return Err(VoiceAsrError::AudioTooLong.into_sdk_error());
    }
    let cap = usize::try_from(length).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let meter = Meter::default();
    let db = account.client.account_db()?;

    // 1. Offline-capable backup-recovered media segments.
    if let Some(saved) = recovery::stored(db, message_id, index, &media.encode_to_vec())? {
        let reader = db.open_backup_reader()?;
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        recovery::stream(&reader, &saved, &mut *out, &|| false, &meter)?;
        return Ok(VoiceAudioSource::Ready(out));
    }

    // 2. Offline-capable own-sent local prepare segments (including offline Notepad prepares).
    if let Some(prepare_id) = handles::prepare_at_on(db, message_id, index)? {
        let store = bus::open_store(&account.client, account_id)?;
        let row = store.load(&prepare_id)?;
        if row.plaintext_length != Some(length) {
            return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
        }
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        stream_owned(&store, &row, &mut *out, &|| false, &meter)?;
        return Ok(VoiceAudioSource::Ready(out));
    }

    // 3. Remote peer or sibling attachment: try local verified import cache first (works 100%
    //    offline even after relay capability expiry or without an online authority pin!), else
    //    defer WAN fetch off-Actor.
    let anchor = account.client.own_account_anchor()?;
    let local = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
    let secret = account.client.attachment_device_secret()?;
    let importer = Importer {
        account_anchor: &anchor,
        device_id: &local.device_id,
        device_epoch: local.device_epoch,
        secret: &secret,
    };
    let account_dir = bus::account_dir(&account.client)?;
    if let Ok(local_opened) = open_entry_for_local_cache(media, &importer) {
        let target = CachedStreamTarget { account_dir: &account_dir, db, message_id, index };
        let mut cached_out = Zeroizing::new(Vec::new());
        if try_stream_cached(&target, &local_opened, &mut *cached_out, &meter)? {
            let cache_dir = find_verified_cached_dir(&target, &local_opened).ok().flatten();
            return Ok(wrap_cached_voice_source(account, cached_out, local_opened, cache_dir));
        }
        if let Some(verified) = offline_cache::try_read_verified_local_audio_path(
            local_audio_path,
            &local_opened,
            &meter,
        ) {
            return Ok(wrap_cached_voice_source(account, verified, local_opened, None));
        }
    }

    if !has_live_plane(account) {
        return Err(VoiceAsrError::AttachmentUnavailableOffline.into_sdk_error());
    }
    let pin =
        bus::authority(&account.client).map_err(|err| map_offline_plane_error(account, err))?;
    let opened = open_entry(
        media,
        &importer,
        &SourcePin {
            source: &pin.source,
            generation: pin.generation,
            public_key: &pin.public_key,
            now: bus::unix_now()?,
        },
    )?;
    let plane = bus::plane_for(account).map_err(|err| map_offline_plane_error(account, err))?;
    Ok(VoiceAudioSource::Remote {
        opened: Box::new(opened),
        plane,
        cap,
        message_id: message_id.to_owned(),
        index,
        captured_cache: Arc::new(Mutex::new(None)),
    })
}

/// Prepares authenticated voice-note audio access for an MLS Group post attachment, deferring any
/// remote segment download (`stream_remote`) off `AccountActor`.
pub(crate) async fn prepare_group_voice_source(
    account: &LocalBusAccountState,
    account_id: &str,
    group: &[u8; 32],
    post: &[u8; 16],
    index: u64,
    local_audio_path: Option<&Path>,
) -> Result<VoiceAudioSource, SdkError> {
    let group_b64 = b64_id(group);
    let post_b64 = b64_id(post);
    let group_msg_id = group_import::message_id(group, post);
    retire::barrier(&account.client, &group_msg_id)?;
    let db = account.client.account_db()?;
    let meter = Meter::default();

    // 1. Offline-capable local prepare store if this device authored the MLS group post.
    let post_op_key = format!("attachment-group-post/{group_b64}/{post_b64}");
    if let Some(op_id) = db.load_actor_state::<String>(&post_op_key)?
        && let Some(record) = group_journal::PostRecord::existing(db, &op_id)?
        && !record.is_fenced()
        && let Ok(idx) = usize::try_from(index)
        && let Some(prepare_id) = record.prepares.get(idx)
    {
        let store = bus::open_store(&account.client, account_id)?;
        if let Ok(row) = store.load(prepare_id)
            && let Some(length) = row.plaintext_length
        {
            if length == 0 {
                return Err(
                    VoiceAsrError::AudioInvalid("voice attachment is empty").into_sdk_error()
                );
            }
            if length > MAX_VOICE_ATTACHMENT_BYTES {
                return Err(VoiceAsrError::AudioTooLong.into_sdk_error());
            }
            let cap = usize::try_from(length).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
            let mut out = Zeroizing::new(Vec::with_capacity(cap));
            if stream_owned(&store, &row, &mut *out, &|| false, &meter).is_ok() {
                return Ok(VoiceAudioSource::Ready(out));
            }
        }
    }

    // 2. Offline-capable local segment cache or zero-await remote descriptor when bundle is already hydrated.
    if let Some(source) =
        try_prepare_hydrated_group_voice(account, group, post, index, local_audio_path, &meter)?
    {
        return Ok(source);
    }

    // 3. Bundle metadata not yet hydrated locally: fetch small bundle metadata, then defer file download off-Actor.
    if !has_live_plane(account) {
        return Err(VoiceAsrError::AttachmentUnavailableOffline.into_sdk_error());
    }
    let (opened, length, _expires) = group_import::open(account, group, post, index)
        .await
        .map_err(|err| map_offline_plane_error(account, err))?;
    if length == 0 {
        return Err(VoiceAsrError::AudioInvalid("voice attachment is empty").into_sdk_error());
    }
    if length > MAX_VOICE_ATTACHMENT_BYTES {
        return Err(VoiceAsrError::AudioTooLong.into_sdk_error());
    }
    let cap = usize::try_from(length).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let plane = bus::plane_for(account).map_err(|err| map_offline_plane_error(account, err))?;
    Ok(VoiceAudioSource::Remote {
        opened: Box::new(opened),
        plane,
        cap,
        message_id: group_msg_id,
        index,
        captured_cache: Arc::new(Mutex::new(None)),
    })
}

fn try_prepare_hydrated_group_voice(
    account: &LocalBusAccountState,
    group: &[u8; 32],
    post: &[u8; 16],
    index: u64,
    local_audio_path: Option<&Path>,
    meter: &Meter,
) -> Result<Option<VoiceAudioSource>, SdkError> {
    let account_dir = bus::account_dir(&account.client)?;
    let group_msg_id = group_import::message_id(group, post);
    if let Some(local_opened) =
        offline_cache::open_hydrated_group_for_local_cache(&account.client, group, post, index)
    {
        let length = local_opened.plaintext_length();
        if length == 0 {
            return Err(VoiceAsrError::AudioInvalid("voice attachment is empty").into_sdk_error());
        }
        if length > MAX_VOICE_ATTACHMENT_BYTES {
            return Err(VoiceAsrError::AudioTooLong.into_sdk_error());
        }
        let target = CachedStreamTarget {
            account_dir: &account_dir,
            db: account.client.account_db()?,
            message_id: &group_msg_id,
            index,
        };
        let mut out = Zeroizing::new(Vec::new());
        if try_stream_cached(&target, &local_opened, &mut *out, meter).unwrap_or(false) {
            let cache_dir = find_verified_cached_dir(&target, &local_opened).ok().flatten();
            return Ok(Some(wrap_cached_voice_source(account, out, local_opened, cache_dir)));
        }
        if let Some(verified) = offline_cache::try_read_verified_local_audio_path(
            local_audio_path,
            &local_opened,
            meter,
        ) {
            return Ok(Some(wrap_cached_voice_source(account, verified, local_opened, None)));
        }
    }
    let Ok(pin) = bus::authority(&account.client) else {
        return Ok(None);
    };
    let mut slot = None;
    let Ok(runtime) = account.client.mls_runtime(&mut slot) else {
        return Ok(None);
    };
    let engine = GroupEngine::new(&account.client, runtime);
    if engine.media_group_gate(group).is_err() {
        return Ok(None);
    }
    let Ok((locator, bundle)) = engine.media_bundle(group, post) else {
        return Ok(None);
    };
    let Ok(idx) = usize::try_from(index) else {
        return Ok(None);
    };
    let Some(file) = bundle.files.get(idx) else {
        return Ok(None);
    };
    let Ok(seed_bytes) = array(&locator.bundle.read_secret) else {
        return Ok(None);
    };
    let seed = Zeroizing::new(seed_bytes);
    let now = bus::unix_now()?;
    let Ok(bound) = file.bind(
        &seed,
        &SourcePin {
            source: &pin.source,
            generation: pin.generation,
            public_key: &pin.public_key,
            now,
        },
    ) else {
        return Ok(None);
    };
    let length = bound.media.size;
    if length == 0 {
        return Err(VoiceAsrError::AudioInvalid("voice attachment is empty").into_sdk_error());
    }
    if length > MAX_VOICE_ATTACHMENT_BYTES {
        return Err(VoiceAsrError::AudioTooLong.into_sdk_error());
    }
    let Ok(cap) = usize::try_from(length) else {
        return Ok(None);
    };
    let Ok(opened) = Opened::group(bound) else {
        return Ok(None);
    };
    if has_live_plane(account)
        && let Ok(plane) = bus::plane_for(account)
    {
        return Ok(Some(VoiceAudioSource::Remote {
            opened: Box::new(opened),
            plane,
            cap,
            message_id: group_msg_id,
            index,
            captured_cache: Arc::new(Mutex::new(None)),
        }));
    }
    Ok(None)
}

fn wrap_cached_voice_source(
    account: &LocalBusAccountState,
    bytes: Zeroizing<Vec<u8>>,
    opened: Opened,
    cache_dir: Option<std::path::PathBuf>,
) -> VoiceAudioSource {
    if has_live_plane(account)
        && let Ok(plane) = bus::plane_for(account)
    {
        return VoiceAudioSource::CachedWithProbe {
            bytes,
            opened: Box::new(opened),
            probe: CachedRevocationProbe::new(plane),
            cache_dir,
        };
    }
    VoiceAudioSource::Ready(bytes)
}

fn has_live_plane(account: &LocalBusAccountState) -> bool {
    account.client.attachment_plane.is_some()
        || account.connection.as_ref().is_some_and(|conn| {
            conn.snapshot().state == crate::bus::connection_manager::NetworkingState::Live
        })
}

fn map_offline_plane_error(account: &LocalBusAccountState, error: SdkError) -> SdkError {
    if !has_live_plane(account) || matches!(error, SdkError::NetworkingPending) {
        return VoiceAsrError::AttachmentUnavailableOffline.into_sdk_error();
    }
    if let SdkError::LocalBusRefused { code, .. } = &error
        && code == CODE_AUTHORITY_UNAVAILABLE
        && !has_live_plane(account)
    {
        return VoiceAsrError::AttachmentUnavailableOffline.into_sdk_error();
    }
    error
}
