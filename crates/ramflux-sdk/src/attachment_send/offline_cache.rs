// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Offline-capable encrypted segment cache management, MLS local reader gating, and atomic
//! deletion/purge scrubbing for `attachment.import.*` and `TinyASR` voice transcription.
//!
//! Security & privacy invariants:
//! - Only authenticated E2EE ciphertext segments (`seg-*.bin`) are retained on disk after
//!   `attachment.import.finish` or `TinyASR` remote voice download; unencrypted staging files
//!   (`body.bin`, `body.part`) are wiped immediately upon `finish`.
//! - Decryption keys remain exclusively inside SQLCipher-encrypted `AccountDb` / `mls_kv`, and
//!   every cached read re-verifies `retire::barrier`, device `key_slots` grantee / MLS group
//!   active-membership & post-deletion gates, per-segment BLAKE3 ciphertext digests, AEAD tags,
//!   and whole-file BLAKE3 `plaintext_digest`.
//! - Message deletion, revocation, disappearing-message expiry, conversation/Notepad purge, MLS
//!   post deletion, and group leave immediately unlink all cached `attachment-imports/<id>/`
//!   segment directories on disk while keeping lightweight `ImportRecord` fence metadata intact.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use ramflux_storage::AccountDb;
use zeroize::Zeroizing;

use crate::bus::state::LocalBusAccountState;
use crate::mls::group::{GroupEngine, b64_id};
use crate::{RamfluxClient, SdkError};

use super::codes::{CODE_LAYOUT_INVALID, CODE_SEAL_FAILED, Refusal};
use super::group_bundle::array;
use super::import_job::{CachedStreamTarget, Opened, find_verified_cached_dir};
use super::import_journal::{self, ImportPhase, ImportRecord, RECORD_PREFIX};
use super::meta::Row;
use super::store::Store;
use super::upload::AckRecord;
use super::{bus, group_import, group_journal, import_cache, retire};

/// Maximum completed encrypted segment cache directories retained per account (`LRU`-bounded).
const MAX_COMPLETED_IMPORT_CACHES: usize = 64;

/// Maximum local audio fallback size (`32 MiB`, matching `voice_read::MAX_VOICE_ATTACHMENT_BYTES`).
const MAX_LOCAL_AUDIO_FALLBACK_BYTES: u64 = 32 * 1024 * 1024;

/// Local offline-capable source resolved for an MLS group post attachment.
pub(super) enum OfflineGroupSource {
    Owned { store: Store, row: Box<Row>, length: u64 },
    Cached { opened: Arc<Opened>, cache_dir: PathBuf, length: u64 },
}

/// Returns `true` when the account currently has a live relay plane (or test attachment plane).
#[must_use]
pub(crate) fn has_live_plane(account: &LocalBusAccountState) -> bool {
    account.client.attachment_plane.is_some()
        || account.connection.as_ref().is_some_and(|conn| {
            conn.snapshot().state == crate::bus::connection_manager::NetworkingState::Live
        })
}

/// Enforces local MLS group membership, absence of pending rejoin, and non-deleted post status
/// when serving already-cached or locally authored attachments while offline.
pub(crate) fn local_group_reader_gate(
    client: &RamfluxClient,
    group: &[u8; 32],
    post: &[u8; 16],
) -> Result<(), SdkError> {
    let group_msg_id = group_import::message_id(group, post);
    retire::barrier(client, &group_msg_id)?;
    let db = client.account_db()?;
    let store =
        crate::mls::group::store::Store::with_owner(db.mls_kv(), db.local_account_id.clone());
    if store.pending()?.iter().any(|row| &row.group_id == group) {
        return Err(SdkError::Mls { code: "rejoin_needed", detail: "rejoining".into() });
    }
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(client, runtime);
    engine.media_group_gate(group)?;
    engine.media_handle_gate(group, post)
}

/// Resolves an offline-capable `Owned` or `Cached` source for an MLS group post if present on
/// local encrypted storage.
pub(super) fn try_resolve_offline_group_source(
    account: &LocalBusAccountState,
    account_id: &str,
    group: &[u8; 32],
    post: &[u8; 16],
    index: u64,
) -> Result<Option<OfflineGroupSource>, SdkError> {
    local_group_reader_gate(&account.client, group, post)?;
    let db = account.client.account_db()?;
    let group_b64 = b64_id(group);
    let post_b64 = b64_id(post);

    // 1. Locally authored group post prepare store (`Source::Owned`).
    let post_op_key = format!("attachment-group-post/{group_b64}/{post_b64}");
    if let Some(op_id) = db.load_actor_state::<String>(&post_op_key)?
        && let Some(record) = group_journal::PostRecord::existing(db, &op_id)?
        && !record.is_fenced()
        && let Ok(idx) = usize::try_from(index)
        && let Some(prepare_id) = record.prepares.get(idx)
        && let Ok(store) = bus::open_store(&account.client, account_id)
        && let Ok(row) = store.load(prepare_id)
        && let Some(length) = row.plaintext_length
    {
        return Ok(Some(OfflineGroupSource::Owned { store, row: Box::new(row), length }));
    }

    // 2. Previously downloaded verified ciphertext segment cache (`Source::Cached`).
    let Some(opened) = open_hydrated_group_for_local_cache(&account.client, group, post, index)
    else {
        return Ok(None);
    };
    let account_dir = bus::account_dir(&account.client)?;
    let group_msg_id = group_import::message_id(group, post);
    let Some(cache_dir) = find_verified_cached_dir(
        &CachedStreamTarget { account_dir: &account_dir, db, message_id: &group_msg_id, index },
        &opened,
    )?
    else {
        return Ok(None);
    };
    let length = opened.plaintext_length();
    Ok(Some(OfflineGroupSource::Cached { opened: Arc::new(opened), cache_dir, length }))
}

/// Opens an already-hydrated MLS group post attachment descriptor for local ciphertext cache
/// verification without issuing network relay authority queries.
pub(crate) fn open_hydrated_group_for_local_cache(
    client: &RamfluxClient,
    group: &[u8; 32],
    post: &[u8; 16],
    index: u64,
) -> Option<Opened> {
    local_group_reader_gate(client, group, post).ok()?;
    let mut slot = None;
    let Ok(runtime) = client.mls_runtime(&mut slot) else {
        return None;
    };
    let engine = GroupEngine::new(client, runtime);
    let Ok((locator, bundle)) = engine.media_bundle(group, post) else {
        return None;
    };
    let Ok(idx) = usize::try_from(index) else {
        return None;
    };
    let file = bundle.files.get(idx)?;
    let Ok(seed_bytes) = array(&locator.bundle.read_secret) else {
        return None;
    };
    let seed = Zeroizing::new(seed_bytes);
    let Ok(bound) = file.bind_for_local_cache(&seed) else {
        return None;
    };
    Opened::group(bound).ok()
}

/// Wipes unencrypted plaintext staging files on `attachment.import.finish` while preserving
/// verified E2EE ciphertext `seg-*.bin` files for remote downloads so historical playback and
/// offline `TinyASR` transcription remain available without network connectivity.
pub(super) fn retire_finished_files(
    client: &RamfluxClient,
    job_path: &Path,
    job_dir: &Path,
    keep_encrypted_segments: bool,
    live_ids: &BTreeSet<String>,
) {
    remove_file_logged(job_path);
    remove_file_logged(&job_dir.join("body.part"));
    if !keep_encrypted_segments {
        remove_dir_all_logged(job_dir);
        return;
    }
    if let (Ok(db), Ok(account_dir)) = (client.account_db(), bus::account_dir(client)) {
        prune_excess_completed_caches(db, &account_dir, live_ids);
    }
}

fn remove_file_logged(path: &Path) {
    if let Err(error) = fs::remove_file(path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(kind = ?error.kind(), "attachment staging file cleanup failed");
    }
}

fn remove_dir_all_logged(path: &Path) {
    if let Err(error) = fs::remove_dir_all(path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(kind = ?error.kind(), "cached attachment directory cleanup failed");
    }
}

/// Persists verified E2EE ciphertext segments downloaded during an online `TinyASR` remote voice
/// transcription once Phase 3 commit has confirmed message/post liveness on `AccountActor`.
pub(crate) fn persist_verified_voice_segments(
    db: &AccountDb,
    message_id: &str,
    index: u64,
    plaintext_length: u64,
    segments: &[(u32, Vec<u8>)],
    live_ids: &BTreeSet<String>,
) -> Result<(), SdkError> {
    if segments.is_empty() {
        return Ok(());
    }
    let Some(account_dir) = db.path.parent() else {
        return Ok(());
    };
    let raw_id = ramflux_crypto::random_32().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let import_id = ramflux_protocol::encode_base64url(raw_id);
    let dir = account_dir.join("attachment-imports").join(&import_id);
    fs::create_dir_all(&dir).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let count = import_cache::segment_count(plaintext_length)?;
    let slots = usize::try_from(count).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let mut verified = vec![false; slots];
    for (seg_idx, cipher) in segments {
        if let Err(err) = import_cache::write(&dir, *seg_idx, cipher) {
            let _ = fs::remove_dir_all(&dir);
            return Err(err.into());
        }
        if let Ok(slot) = usize::try_from(*seg_idx)
            && let Some(bit) = verified.get_mut(slot)
        {
            *bit = true;
        }
    }
    let record = ImportRecord {
        import_id: import_id.clone(),
        generation: 1,
        message_id: message_id.to_owned(),
        index,
        operation_id: format!("voice-cache:{import_id}"),
        plaintext_length,
        expires_at: u64::MAX,
        phase: ImportPhase::Finished,
        revision: 1,
        verified,
        failure: None,
    };
    if let Err(err) = import_journal::save_record(db, &record) {
        let _ = fs::remove_dir_all(&dir);
        return Err(err);
    }
    prune_excess_completed_caches(db, account_dir, live_ids);
    Ok(())
}

/// Immediately erases all cached `attachment-imports/<id>/` files on disk for `message_id` while
/// keeping lightweight `ImportRecord` fence metadata intact so cold `read`/`status` probes still
/// report `attachment_deleted`.
pub(crate) fn purge_cached_imports_for_message_db(db: &AccountDb, message_id: &str) {
    let Some(account_dir) = db.path.parent() else {
        return;
    };
    let Ok(keys) = db.actor_state_keys(RECORD_PREFIX) else {
        return;
    };
    for key in keys {
        let Ok(Some(stored)) = db.load_actor_state::<AckRecord>(&key) else {
            continue;
        };
        let Ok(mut record) = import_journal::decode(&stored.acks) else {
            continue;
        };
        if record.message_id != message_id {
            continue;
        }
        remove_dir_all_logged(&account_dir.join("attachment-imports").join(&record.import_id));
        if !record.verified.is_empty() && record.verified.iter().any(|b| *b) {
            record.verified.fill(false);
            if let Err(error) = import_journal::save_record(db, &record) {
                tracing::warn!(%error, "cached attachment record scrub failed");
            }
        }
    }
}

/// Erases all cached `attachment-imports/<id>/` files on disk belonging to an MLS `group`.
pub(crate) fn purge_cached_imports_for_group_db(db: &AccountDb, group: &[u8; 32]) {
    let Some(account_dir) = db.path.parent() else {
        return;
    };
    let prefix = format!("group-media:{}:", b64_id(group));
    let Ok(keys) = db.actor_state_keys(RECORD_PREFIX) else {
        return;
    };
    for key in keys {
        let Ok(Some(stored)) = db.load_actor_state::<AckRecord>(&key) else {
            continue;
        };
        let Ok(mut record) = import_journal::decode(&stored.acks) else {
            continue;
        };
        if !record.message_id.starts_with(&prefix) {
            continue;
        }
        remove_dir_all_logged(&account_dir.join("attachment-imports").join(&record.import_id));
        if !record.verified.is_empty() && record.verified.iter().any(|b| *b) {
            record.verified.fill(false);
            if let Err(error) = import_journal::save_record(db, &record) {
                tracing::warn!(%error, "cached attachment record scrub failed");
            }
        }
    }
}

fn is_windows_verbatim_disk(raw: &str) -> bool {
    matches!(
        raw.as_bytes(),
        [b'\\', b'\\', b'?', b'\\', drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic()
    )
}

/// Validates that `path` names a normalized local-disk absolute path:
/// - Rejects `"\\\\"` / `"//"` network UNC and Win32 device namespace prefixes on every OS
///   (preventing Windows outbound `SMB` / `WebDAV` `NTLMv2` leaks or `\\.\pipe\...` device stalls).
/// - Requires `path.is_absolute()` and rejects `ParentDir` (`..`), `CurDir` (`.`), and any
///   `Component::Prefix` other than `Prefix::Disk(_)` or `Prefix::VerbatimDisk(_)`.
#[must_use]
pub(crate) fn is_safe_local_disk_audio_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    if raw.is_empty()
        || raw.len() > 4096
        || raw.chars().any(char::is_control)
        || (raw.starts_with("\\\\") && !is_windows_verbatim_disk(raw))
        || raw.starts_with("//")
        || raw.split(['/', '\\']).any(|seg| matches!(seg, "." | ".."))
    {
        return false;
    }
    if !path.is_absolute() {
        return false;
    }
    path.components().all(|part| match part {
        Component::RootDir | Component::Normal(_) => true,
        Component::Prefix(prefix) => {
            matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_))
        }
        Component::CurDir | Component::ParentDir => false,
    })
}

#[cfg(unix)]
fn open_regular_file_no_follow(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let flags = i32::try_from((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits())
        .map_err(std::io::Error::other)?;
    let file = fs::OpenOptions::new().read(true).custom_flags(flags).open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_regular_file_no_follow(path: &Path) -> std::io::Result<fs::File> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file =
        fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.file_type().is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_regular_file_no_follow(path: &Path) -> std::io::Result<fs::File> {
    let file = fs::OpenOptions::new().read(true).open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"));
    }
    Ok(file)
}

/// Reads a caller-supplied pre-upgrade client local audio file (`local_audio_path`) without
/// following symlinks or stalling on special files, and verifies its exact byte length and
/// cryptographic BLAKE3-256 `plaintext_digest` against the authenticated `Opened` descriptor
/// (`AccountDb` / `mls_kv`).
///
/// Returns `None` on any missing/non-regular/symlink/size/digest mismatch so offline callers fail
/// closed with the same `AttachmentUnavailableOffline` code (zero file-existence or content oracle)
/// and online callers fall back cleanly to WAN relay download.
pub(crate) fn try_read_verified_local_audio_path(
    local_audio_path: Option<&Path>,
    opened: &Opened,
    meter: &super::budget::Meter,
) -> Option<Zeroizing<Vec<u8>>> {
    let path = local_audio_path?;
    if !is_safe_local_disk_audio_path(path) {
        return None;
    }
    let expected_len = opened.plaintext_length();
    if expected_len == 0 || expected_len > MAX_LOCAL_AUDIO_FALLBACK_BYTES {
        return None;
    }
    let cap = usize::try_from(expected_len).ok()?;
    let link_meta = fs::symlink_metadata(path).ok()?;
    if !link_meta.file_type().is_file()
        || link_meta.file_type().is_symlink()
        || link_meta.len() != expected_len
    {
        return None;
    }
    let file = open_regular_file_no_follow(path).ok()?;
    let file_meta = file.metadata().ok()?;
    if !file_meta.file_type().is_file() || file_meta.len() != expected_len {
        return None;
    }
    let _held = super::budget::memory_metered(expected_len, meter).ok()?;
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    file.take(expected_len.saturating_add(1)).read_to_end(&mut buf).ok()?;
    opened.verify_plaintext_bytes(&buf).ok()?;
    Some(buf)
}

fn prune_excess_completed_caches(db: &AccountDb, account_dir: &Path, live_ids: &BTreeSet<String>) {
    let imports_root = account_dir.join("attachment-imports");
    let Ok(keys) = db.actor_state_keys(RECORD_PREFIX) else {
        return;
    };
    let mut completed = Vec::new();
    for key in keys {
        let Ok(Some(stored)) = db.load_actor_state::<AckRecord>(&key) else {
            continue;
        };
        let Ok(record) = import_journal::decode(&stored.acks) else {
            continue;
        };
        if record.phase != ImportPhase::Finished || live_ids.contains(&record.import_id) {
            continue;
        }
        let dir = imports_root.join(&record.import_id);
        if !dir.is_dir() {
            continue;
        }
        let mtime = fs::metadata(&dir).and_then(|m| m.modified()).ok();
        completed.push((mtime, record, dir));
    }
    if completed.len() <= MAX_COMPLETED_IMPORT_CACHES {
        return;
    }
    completed.sort_by_key(|(mtime, _, _)| *mtime);
    let evict_count = completed.len().saturating_sub(MAX_COMPLETED_IMPORT_CACHES);
    for (_, mut record, dir) in completed.into_iter().take(evict_count) {
        remove_dir_all_logged(&dir);
        if !record.verified.is_empty() {
            record.verified.fill(false);
            if let Err(error) = import_journal::save_record(db, &record) {
                tracing::warn!(%error, "evicted attachment cache record scrub failed");
            }
        }
    }
}
