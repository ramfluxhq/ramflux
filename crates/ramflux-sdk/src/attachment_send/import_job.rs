// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Select one entry, check it against the reference, and stream the plaintext out. Nothing
//! reaches the staging file unless its segment digest matches the manifest, and nothing is
//! marked ready unless the whole plaintext hashes to the manifest digest and length.
//! A range read may return one authenticated segment before that whole-file digest.
//! A missing entry shows the message and refuses the body before any relay read.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use prost::Message as _;
use ramflux_crypto::large_attachment::{
    AuthenticatedSegment, DeviceTarget, SegmentError, open_segment, segment_digest,
};
use ramflux_protocol::large_attachment::{
    AttachmentRegistrationReceipt, MediaManifest, MediaRef, PLAINTEXT_SEGMENT_BYTES, SEGMENT_BYTES,
    SegmentLayout, digest,
};

use super::budget;
use super::codes::{
    CODE_ATTACHMENT_DELETED, CODE_CANCELLED, CODE_DISK_FULL, CODE_LAYOUT_INVALID, CODE_NOT_GRANTEE,
    CODE_NOT_READY, CODE_SEAL_FAILED, CODE_STREAM_OFFSET, Refusal,
};
use super::meta::Row;
use super::plane::{Plane, ReadCall};
use super::seal_job::segment_name_of;
use super::store::Store;

pub(crate) const NETWORK_CHUNK: u32 = 524_288;
const READER_RIGHTS: u32 = 15;

/// The calling device. `secret` is its X25519 agreement secret.
pub(crate) struct Importer<'a> {
    pub account_anchor: &'a str,
    pub device_id: &'a str,
    pub device_epoch: u64,
    pub secret: &'a [u8; 32],
}

pub(crate) struct SourcePin<'a> {
    pub source: &'a str,
    pub generation: u64,
    pub public_key: &'a [u8; 32],
    pub now: u64,
}

/// A reference that passed every identity check, with the file key opened.
pub(crate) struct Opened {
    key: zeroize::Zeroizing<[u8; 32]>,
    object_id: [u8; 32],
    relay_hash: [u8; 32],
    layout: SegmentLayout,
    capability: Vec<u8>,
    manifest: MediaManifest,
    reader: Option<ed25519_dalek::SigningKey>,
}

impl Opened {
    pub(super) fn recovery_key(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(*self.key)
    }

    #[must_use]
    pub(crate) fn plaintext_length(&self) -> u64 {
        self.manifest.plaintext_length
    }

    /// Verifies candidate plaintext bytes against this opened descriptor's authenticated
    /// `plaintext_length` and `plaintext_digest` (BLAKE3-256).
    pub(crate) fn verify_plaintext_bytes(&self, bytes: &[u8]) -> Result<(), Refusal> {
        let written = u64::try_from(bytes.len()).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        finish_checks(written, *blake3::hash(bytes).as_bytes(), &self.manifest)
    }

    pub(super) fn group(bound: super::group_bundle::BoundFile) -> Result<Self, Refusal> {
        let manifest = bound.media.large_manifest;
        let key = manifest
            .read_capability
            .as_slice()
            .try_into()
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let object_id = super::group_bundle::array(&bound.media.object_id)?;
        Ok(Self {
            key: zeroize::Zeroizing::new(key),
            object_id,
            relay_hash: manifest.manifest_id,
            layout: manifest.layout(),
            capability: bound.capability,
            manifest,
            reader: Some(bound.read_key),
        })
    }
}

/// Decodes the canonical reference. This runs the codec's binding rules: entries equal the
/// manifest's, the manifest digest and size match, entries are unique, and no manifest-level
/// capability is present.
/// # Errors
/// Returns `layout_invalid` for any non-canonical or inconsistent reference.
pub(crate) fn canonical(media: &ramflux_protocol::message::MediaRef) -> Result<MediaRef, Refusal> {
    MediaRef::decode(&media.encode_to_vec())
        .map_err(|_| Refusal::because_of(CODE_LAYOUT_INVALID, "the reference is not canonical"))
}

/// Finds this device's one entry. Zero matches is `not_grantee`; the caller reads nothing.
/// # Errors
/// Returns `not_grantee` or `layout_invalid`.
pub(crate) fn select<'a>(
    reference: &'a MediaRef,
    importer: &Importer<'_>,
) -> Result<&'a ramflux_protocol::large_attachment::MediaKeySlot, Refusal> {
    let mut found = reference.key_slots.iter().filter(|slot| {
        slot.recipient.account_anchor == importer.account_anchor
            && slot.recipient.device_id == importer.device_id
            && slot.recipient.device_epoch == importer.device_epoch
    });
    let slot = found.next().ok_or(Refusal::new(CODE_NOT_GRANTEE))?;
    if found.next().is_some() {
        return Err(Refusal::because_of(CODE_LAYOUT_INVALID, "two entries name this device"));
    }
    Ok(slot)
}

/// Verifies the entry against the reference and opens the file key.
/// # Errors
/// Returns `not_grantee` before any relay read, `layout_invalid` for an identity mismatch,
/// and `seal_failed` when the key slot does not open.
pub(crate) fn open_entry(
    media: &ramflux_protocol::message::MediaRef,
    importer: &Importer<'_>,
    pin: &SourcePin<'_>,
) -> Result<Opened, Refusal> {
    let reference = canonical(media)?;
    let slot = select(&reference, importer)?;
    let manifest = reference.large_manifest.clone();
    let object_id: [u8; 32] = ramflux_protocol::decode_base64url(&reference.object_id)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    let (grant, _receipt) = AttachmentRegistrationReceipt::decode_capability(
        &slot.read_capability,
        pin.source,
        pin.generation,
        pin.public_key,
        pin.now,
    )
    .map_err(|_| Refusal::new(CODE_NOT_GRANTEE))?;
    let g = grant.grant();
    let grant_id: [u8; 32] =
        slot.grant_id.as_slice().try_into().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let expected_reference = reference_id(object_id, grant_id)?;
    let device = DeviceTarget {
        account_anchor: importer.account_anchor.to_owned(),
        device_id: importer.device_id.to_owned(),
        device_epoch: importer.device_epoch,
    };
    let device_audience = g.device_grantee().map_err(|_| Refusal::new(CODE_NOT_GRANTEE))?;
    let grantee = DeviceTarget {
        account_anchor: device_audience.account_anchor.clone(),
        device_id: device_audience.device_id.clone(),
        device_epoch: device_audience.device_epoch,
    };
    let recipient = DeviceTarget {
        account_anchor: slot.recipient.account_anchor.clone(),
        device_id: slot.recipient.device_id.clone(),
        device_epoch: slot.recipient.device_epoch,
    };
    if g.grant_id != grant_id
        || g.object_id != object_id
        || g.manifest_hash != manifest.manifest_id
        || g.reference_id != expected_reference
        || g.rights != READER_RIGHTS
        || grantee != device
        || recipient != device
    {
        let why = if g.grant_id != grant_id {
            "grant id differs from the entry"
        } else if g.object_id != object_id {
            "grant object differs from the reference"
        } else if g.manifest_hash != manifest.manifest_id {
            "grant manifest differs from the reference"
        } else if g.reference_id != expected_reference {
            "grant reference id is not derived from object and grant"
        } else if g.rights != READER_RIGHTS {
            "grant rights are not the reader set"
        } else if grantee != device {
            "grant grantee is not this device"
        } else {
            "entry recipient is not this device"
        };
        return Err(Refusal::because_of(CODE_LAYOUT_INVALID, why));
    }
    if manifest.network_chunk_bytes != NETWORK_CHUNK
        || manifest.encrypted_segment_bytes != SEGMENT_BYTES
    {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    // MLS has already authenticated and decrypted this common key. Relay grants
    // above still authorize this exact local device before any object read.
    let key: [u8; 32] = manifest
        .read_capability
        .as_slice()
        .try_into()
        .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let _ = importer.secret;
    Ok(Opened {
        key: zeroize::Zeroizing::new(key),
        object_id,
        relay_hash: manifest.manifest_id,
        layout: manifest.layout(),
        capability: slot.read_capability.clone(),
        manifest,
        reader: None,
    })
}

/// Verifies this device's authorized `MediaKeySlot` and structural `SignedGrant` binding against
/// an E2EE-authenticated `MediaRef` for reading already-downloaded local ciphertext segments
/// offline (without failing on expired relay download `expires_at` or requiring a live `SourcePin`).
pub(crate) fn open_entry_for_local_cache(
    media: &ramflux_protocol::message::MediaRef,
    importer: &Importer<'_>,
) -> Result<Opened, Refusal> {
    let reference = canonical(media)?;
    let slot = select(&reference, importer)?;
    let manifest = reference.large_manifest.clone();
    let object_id: [u8; 32] = ramflux_protocol::decode_base64url(&reference.object_id)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    let grant = AttachmentRegistrationReceipt::signed_grant(&slot.read_capability)
        .map_err(|_| Refusal::new(CODE_NOT_GRANTEE))?;
    let g = grant.grant();
    let grant_id: [u8; 32] =
        slot.grant_id.as_slice().try_into().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let expected_reference = reference_id(object_id, grant_id)?;
    let device = DeviceTarget {
        account_anchor: importer.account_anchor.to_owned(),
        device_id: importer.device_id.to_owned(),
        device_epoch: importer.device_epoch,
    };
    let device_audience = g.device_grantee().map_err(|_| Refusal::new(CODE_NOT_GRANTEE))?;
    let grantee = DeviceTarget {
        account_anchor: device_audience.account_anchor.clone(),
        device_id: device_audience.device_id.clone(),
        device_epoch: device_audience.device_epoch,
    };
    let recipient = DeviceTarget {
        account_anchor: slot.recipient.account_anchor.clone(),
        device_id: slot.recipient.device_id.clone(),
        device_epoch: slot.recipient.device_epoch,
    };
    if g.grant_id != grant_id
        || g.object_id != object_id
        || g.manifest_hash != manifest.manifest_id
        || g.reference_id != expected_reference
        || g.rights != READER_RIGHTS
        || grantee != device
        || recipient != device
    {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    if manifest.network_chunk_bytes != NETWORK_CHUNK
        || manifest.encrypted_segment_bytes != SEGMENT_BYTES
    {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    let key: [u8; 32] = manifest
        .read_capability
        .as_slice()
        .try_into()
        .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let _ = importer.secret;
    Ok(Opened {
        key: zeroize::Zeroizing::new(key),
        object_id,
        relay_hash: manifest.manifest_id,
        layout: manifest.layout(),
        capability: slot.read_capability.clone(),
        manifest,
        reader: None,
    })
}

/// The durable cache of one remote download: `verified[i]` says segment `i` is on disk and
/// digest-checked. `checkpoint` receives the bitmap after every newly written segment.
pub(crate) struct SegmentCache<'a> {
    pub(crate) dir: &'a std::path::Path,
    pub(crate) verified: Vec<bool>,
    pub(crate) checkpoint: &'a dyn Fn(&[bool]) -> Result<(), Refusal>,
    /// Announces a corrupt or missing cached segment before its refetch. The bit stays set until
    /// the fresh bytes are durable, so the counts never drop.
    pub(crate) integrity: &'a dyn Fn(u32) -> Result<(), Refusal>,
    /// Holds the worker while the download is paused. No relay read happens meanwhile.
    pub(crate) paused: &'a dyn Fn() -> bool,
    /// Serializes cache file replacement with a range read. Lock this before `bits`.
    pub(crate) io: &'a Mutex<()>,
    /// Segment bits shared with range reads. A set bit names a durable ciphertext file.
    pub(crate) bits: &'a Mutex<Vec<bool>>,
}

/// Altered ciphertext. The range read returns this and no plaintext.
const INTEGRITY_FAILED: &str = "integrity_failed";

/// How long a paused download sleeps between checks of its flag and the cancel fence.
const PAUSE_POLL: std::time::Duration = std::time::Duration::from_millis(250);

fn hold_while_paused(paused: &dyn Fn() -> bool, fenced: &dyn Fn() -> bool) -> Result<(), Refusal> {
    while paused() {
        if fenced() {
            return Err(Refusal::new(CODE_CANCELLED));
        }
        std::thread::sleep(PAUSE_POLL);
    }
    Ok(())
}

/// Streams the ciphertext from the relay in network-chunk ranges. Verified cached segments are
/// read from the cache (refetched if they no longer match); every other segment is fetched,
/// checked, persisted, and only then marked in the bitmap. Memory stays at one segment of
/// ciphertext plus one of plaintext.
/// # Errors
/// Returns `seal_failed` for any digest, length or open failure, and `cancelled` when
/// `fenced` reports the handle was fenced.
pub(crate) fn stream_remote(
    plane: &dyn Plane,
    opened: &Opened,
    sink: &mut dyn Write,
    fenced: &dyn Fn() -> bool,
    meter: &budget::Meter,
    mut cache: Option<&mut SegmentCache<'_>>,
) -> Result<(), Refusal> {
    let (count, _) = opened.layout.dimensions().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    if opened.manifest.segment_digests.len() != count as usize {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    if let Some(cache) = cache.as_ref() {
        let published = cache.bits.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len();
        if cache.verified.len() != count as usize || published != cache.verified.len() {
            return Err(Refusal::new(CODE_LAYOUT_INVALID));
        }
    }
    let mut plain_digest = blake3::Hasher::new();
    let mut written = 0_u64;
    let paused = cache.as_ref().map(|cache| cache.paused);
    let gate = || match paused {
        Some(paused) => hold_while_paused(paused, fenced),
        None => Ok(()),
    };
    for index in 0..count {
        if fenced() {
            return Err(Refusal::new(CODE_CANCELLED));
        }
        let _held = budget::memory_metered(2 * u64::from(SEGMENT_BYTES), meter)?;
        let slot = usize::try_from(index).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let expected =
            *opened.manifest.segment_digests.get(slot).ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
        if let Some(paused) = cache.as_ref().map(|cache| cache.paused) {
            hold_while_paused(paused, fenced)?;
        }
        let mut corrupt = false;
        let cached = match cache.as_ref() {
            Some(cache) => {
                let _io = cache.io.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let shared = bit_is_set(cache.bits, slot);
                let local = cache.verified.get(slot).copied().unwrap_or(false);
                if local || shared {
                    let hit = super::import_cache::read(cache.dir, index, expected);
                    corrupt = hit.is_none();
                    hit
                } else {
                    None
                }
            }
            None => None,
        };
        if corrupt && let Some(cache) = cache.as_ref() {
            (cache.integrity)(index)?;
        }
        let cipher = if let Some(bytes) = cached {
            if let Some(cache) = cache.as_mut()
                && let Some(bit) = cache.verified.get_mut(slot)
            {
                *bit = true;
            }
            bytes
        } else {
            let fresh = fetch_segment(plane, opened, index, &gate)?;
            if segment_digest(&fresh).map_err(|_| Refusal::new(CODE_SEAL_FAILED))? != expected {
                return Err(Refusal::new(CODE_SEAL_FAILED));
            }
            if let Some(cache) = cache.as_mut() {
                {
                    let _io = cache.io.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    super::import_cache::write(cache.dir, index, &fresh)?;
                    match cache.verified.get_mut(slot) {
                        Some(bit) => *bit = true,
                        None => return Err(Refusal::new(CODE_LAYOUT_INVALID)),
                    }
                    mark_published(cache.bits, slot)?;
                }
                (cache.checkpoint)(&cache.verified)?;
            }
            fresh
        };
        let plain =
            open_segment(&opened.key, &opened.object_id, opened.layout, u64::from(index), &cipher)
                .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let bytes = plain.as_staging_bytes();
        plain_digest.update(bytes);
        sink.write_all(bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        written = written.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    }
    finish_checks(written, *plain_digest.finalize().as_bytes(), &opened.manifest)
}

fn finish_checks(written: u64, plain: [u8; 32], manifest: &MediaManifest) -> Result<(), Refusal> {
    if written != manifest.plaintext_length || plain != manifest.plaintext_digest {
        return Err(Refusal::new(CODE_SEAL_FAILED));
    }
    Ok(())
}

pub(crate) struct CachedStreamTarget<'a> {
    pub account_dir: &'a Path,
    pub db: &'a ramflux_storage::AccountDb,
    pub message_id: &'a str,
    pub index: u64,
}

/// Attempts to stream verified plaintext from an existing local `attachment-imports/<import_id>/`
/// directory (either a ready `body.bin` or digest-verified encrypted `seg-*.bin` files) without
/// making any network relay request.
pub(crate) fn try_stream_cached(
    target: &CachedStreamTarget<'_>,
    opened: &Opened,
    sink: &mut dyn Write,
    meter: &budget::Meter,
) -> Result<bool, Refusal> {
    let (count, _) = opened.layout.dimensions().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let slot_count = usize::try_from(count).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    if opened.manifest.segment_digests.len() != slot_count {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    let keys = target
        .db
        .actor_state_keys(super::import_journal::RECORD_PREFIX)
        .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    for key in keys {
        let Ok(Some(stored)) = target.db.load_actor_state::<super::upload::AckRecord>(&key) else {
            continue;
        };
        let Ok(record) = super::import_journal::decode(&stored.acks) else {
            continue;
        };
        if record.message_id != target.message_id
            || record.index != target.index
            || record.plaintext_length != opened.manifest.plaintext_length
            || matches!(
                record.phase,
                super::import_journal::ImportPhase::Failed
                    | super::import_journal::ImportPhase::Cancelled
            )
            || record.verified.len() != slot_count
            || !record.verified.iter().all(|&bit| bit)
        {
            continue;
        }
        let dir = target.account_dir.join("attachment-imports").join(&record.import_id);
        let ready_body = dir.join("body.bin");
        if record.phase == super::import_journal::ImportPhase::Ready
            && ready_body.is_file()
            && let Ok(raw_bytes) = std::fs::read(&ready_body)
        {
            let bytes = zeroize::Zeroizing::new(raw_bytes);
            if u64::try_from(bytes.len()).ok() == Some(opened.manifest.plaintext_length)
                && *blake3::hash(&bytes).as_bytes() == opened.manifest.plaintext_digest
            {
                sink.write_all(&bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
                return Ok(true);
            }
        }
        let mut all_present = true;
        let mut ciphers = Vec::with_capacity(count as usize);
        for seg_idx in 0..count {
            let Some(&expected) = opened.manifest.segment_digests.get(seg_idx as usize) else {
                all_present = false;
                break;
            };
            if let Some(cipher) = super::import_cache::read(&dir, seg_idx, expected) {
                ciphers.push((seg_idx, cipher));
            } else {
                all_present = false;
                break;
            }
        }
        if !all_present {
            continue;
        }
        let mut plain_digest = blake3::Hasher::new();
        let mut written = 0_u64;
        for (seg_idx, cipher) in ciphers {
            let _held = budget::memory_metered(2 * u64::from(SEGMENT_BYTES), meter)?;
            let plain = open_segment(
                &opened.key,
                &opened.object_id,
                opened.layout,
                u64::from(seg_idx),
                &cipher,
            )
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
            let bytes = plain.as_staging_bytes();
            plain_digest.update(bytes);
            sink.write_all(bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
            written = written.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        }
        finish_checks(written, *plain_digest.finalize().as_bytes(), &opened.manifest)?;
        return Ok(true);
    }
    Ok(false)
}

/// Locates an existing local `attachment-imports/<import_id>/` directory whose encrypted
/// `seg-*.bin` files all pass per-segment BLAKE3 ciphertext digest verification against `opened`.
pub(crate) fn find_verified_cached_dir(
    target: &CachedStreamTarget<'_>,
    opened: &Opened,
) -> Result<Option<PathBuf>, Refusal> {
    let (count, _) = opened.layout.dimensions().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let slot_count = usize::try_from(count).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    if opened.manifest.segment_digests.len() != slot_count {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    let keys = target
        .db
        .actor_state_keys(super::import_journal::RECORD_PREFIX)
        .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    for key in keys {
        let Ok(Some(stored)) = target.db.load_actor_state::<super::upload::AckRecord>(&key) else {
            continue;
        };
        let Ok(record) = super::import_journal::decode(&stored.acks) else {
            continue;
        };
        if record.message_id != target.message_id
            || record.index != target.index
            || record.plaintext_length != opened.manifest.plaintext_length
            || matches!(
                record.phase,
                super::import_journal::ImportPhase::Failed
                    | super::import_journal::ImportPhase::Cancelled
            )
            || record.verified.len() != slot_count
            || !record.verified.iter().all(|&bit| bit)
        {
            continue;
        }
        let dir = target.account_dir.join("attachment-imports").join(&record.import_id);
        if !dir.is_dir() {
            continue;
        }
        let mut all_present = true;
        for seg_idx in 0..count {
            let Some(&expected) = opened.manifest.segment_digests.get(seg_idx as usize) else {
                all_present = false;
                break;
            };
            if super::import_cache::read(&dir, seg_idx, expected).is_none() {
                all_present = false;
                break;
            }
        }
        if all_present {
            return Ok(Some(dir));
        }
    }
    Ok(None)
}

/// Streams and authenticates all segments from a verified local `cache_dir` without network I/O.
pub(crate) fn stream_from_cached_dir(
    cache_dir: &Path,
    opened: &Opened,
    sink: &mut dyn Write,
    fenced: &dyn Fn() -> bool,
    meter: &budget::Meter,
) -> Result<(), Refusal> {
    let (count, _) = opened.layout.dimensions().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    if opened.manifest.segment_digests.len() != count as usize {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    let mut plain_digest = blake3::Hasher::new();
    let mut written = 0_u64;
    for index in 0..count {
        if fenced() {
            return Err(Refusal::new(CODE_CANCELLED));
        }
        let _held = budget::memory_metered(2 * u64::from(SEGMENT_BYTES), meter)?;
        let expected = *opened
            .manifest
            .segment_digests
            .get(index as usize)
            .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
        let cipher = super::import_cache::read(cache_dir, index, expected)
            .ok_or(Refusal::new(INTEGRITY_FAILED))?;
        let plain =
            open_segment(&opened.key, &opened.object_id, opened.layout, u64::from(index), &cipher)
                .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let bytes = plain.as_staging_bytes();
        plain_digest.update(bytes);
        sink.write_all(bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        written = written.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    }
    finish_checks(written, *plain_digest.finalize().as_bytes(), &opened.manifest)
}

/// Streams a remote attachment while capturing verified encrypted `(segment_index, ciphertext)`
/// chunks so Phase 3 voice-transcription commit can populate the local encrypted segment cache.
pub(crate) fn stream_remote_collecting_segments(
    plane: &dyn Plane,
    opened: &Opened,
    sink: &mut dyn Write,
    fenced: &dyn Fn() -> bool,
    meter: &budget::Meter,
) -> Result<Vec<(u32, Vec<u8>)>, Refusal> {
    let (count, _) = opened.layout.dimensions().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    if opened.manifest.segment_digests.len() != count as usize {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    let mut plain_digest = blake3::Hasher::new();
    let mut written = 0_u64;
    let mut collected = Vec::with_capacity(count as usize);
    let gate = || {
        if fenced() { Err(Refusal::new(CODE_CANCELLED)) } else { Ok(()) }
    };
    for index in 0..count {
        if fenced() {
            return Err(Refusal::new(CODE_CANCELLED));
        }
        let _held = budget::memory_metered(2 * u64::from(SEGMENT_BYTES), meter)?;
        let expected = *opened
            .manifest
            .segment_digests
            .get(index as usize)
            .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
        let fresh = fetch_segment(plane, opened, index, &gate)?;
        if segment_digest(&fresh).map_err(|_| Refusal::new(CODE_SEAL_FAILED))? != expected {
            return Err(Refusal::new(CODE_SEAL_FAILED));
        }
        let plain =
            open_segment(&opened.key, &opened.object_id, opened.layout, u64::from(index), &fresh)
                .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let bytes = plain.as_staging_bytes();
        plain_digest.update(bytes);
        sink.write_all(bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        written = written.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        collected.push((index, fresh));
    }
    finish_checks(written, *plain_digest.finalize().as_bytes(), &opened.manifest)?;
    Ok(collected)
}

/// Fetches one encrypted segment in network chunks. `gate` runs before every relay read, so a
/// paused download issues no further GET; it may block or refuse.
pub(super) fn fetch_segment(
    plane: &dyn Plane,
    opened: &Opened,
    index: u32,
    gate: &dyn Fn() -> Result<(), Refusal>,
) -> Result<Vec<u8>, Refusal> {
    let total = opened
        .layout
        .segment_plaintext_length(u64::from(index))
        .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?
        + 16;
    if total > u64::from(SEGMENT_BYTES) {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    let mut cipher = Vec::with_capacity(usize::try_from(total).unwrap_or(0));
    let mut offset = 0_u64;
    while offset < total {
        let length = (total - offset).min(u64::from(NETWORK_CHUNK));
        let call = ReadCall {
            operation: ramflux_protocol::attachment_wire::AttachmentReadOperation::Get,
            reader: opened.reader.as_ref().map(|key| super::plane::OpaqueReader {
                key,
                expires_at: opened.manifest.expires_at,
            }),
            capability: &opened.capability,
            object_id: &opened.object_id,
            manifest_hash: &opened.relay_hash,
            index: u64::from(index),
            offset,
            length,
        };
        gate()?;
        super::plane::read_bounded(&call)?;
        let part = plane.read(&call)?;
        if u64::try_from(part.len()).ok() != Some(length) {
            return Err(Refusal::new(CODE_SEAL_FAILED));
        }
        cipher.extend_from_slice(&part);
        offset += length;
    }
    Ok(cipher)
}

/// The sender opens a file this account sealed from its own account-sealed key and the local
/// segments. No entry is required, and the same segment and plaintext digests are checked.
/// # Errors
/// Returns `seal_failed` when the local segments do not open or do not match.
pub(crate) fn stream_owned(
    store: &Store,
    row: &Row,
    sink: &mut dyn Write,
    fenced: &dyn Fn() -> bool,
    meter: &budget::Meter,
) -> Result<(), Refusal> {
    let (key, object_id) = store.open_secret(row)?;
    let length = row.plaintext_length.ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    let expected = row.plaintext_digest.ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    let layout = SegmentLayout { plaintext_length: length, network_chunk_bytes: NETWORK_CHUNK };
    let (count, _) = layout.dimensions().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    if row.segment_digests.len() != count as usize {
        return Err(Refusal::new(CODE_SEAL_FAILED));
    }
    let mut plain_digest = blake3::Hasher::new();
    let mut written = 0_u64;
    for index in 0..count {
        if fenced() {
            return Err(Refusal::new(CODE_CANCELLED));
        }
        let _held = budget::memory_metered(2 * u64::from(SEGMENT_BYTES), meter)?;
        let cipher = store.read_named(&row.prepare_id, &segment_name_of(index))?;
        if segment_digest(&cipher).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?
            != *row.segment_digests.get(index as usize).ok_or(Refusal::new(CODE_LAYOUT_INVALID))?
        {
            return Err(Refusal::new(CODE_SEAL_FAILED));
        }
        let plain = open_segment(&key, &object_id, layout, u64::from(index), &cipher)
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let bytes = plain.as_staging_bytes();
        plain_digest.update(bytes);
        sink.write_all(bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        written = written.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    }
    if written != length || *plain_digest.finalize().as_bytes() != expected {
        return Err(Refusal::new(CODE_SEAL_FAILED));
    }
    Ok(())
}

fn reference_id(object_id: [u8; 32], grant_id: [u8; 32]) -> Result<[u8; 32], Refusal> {
    let mut material = [0_u8; 64];
    material[..32].copy_from_slice(&object_id);
    material[32..].copy_from_slice(&grant_id);
    digest("ramflux.attachment.reference.v1", &material)
        .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))
}

/// One-shot zero-byte `AttachmentReadOperation::Head` revocation check shared across
/// `Task::run` and ranged `attachment.import.read` handles when an account has a live plane.
///
/// - Explicit relay revocation (`CODE_ATTACHMENT_DELETED`) immediately unlinks any local
///   `cache_dir` and fails closed with `attachment_deleted`.
/// - Offline / WAN outage (`CODE_AUTHORITY_UNAVAILABLE`) or naturally aged-out historical
///   capability TTL (`CODE_EXPIRED` / `CODE_NOT_GRANTEE`) falls back cleanly to the verified
///   local ciphertext segment cache.
pub(crate) struct CachedRevocationProbe {
    plane: Arc<dyn Plane>,
    outcome: Mutex<Option<Result<(), &'static str>>>,
}

impl CachedRevocationProbe {
    #[must_use]
    pub(crate) fn new(plane: Arc<dyn Plane>) -> Arc<Self> {
        Arc::new(Self { plane, outcome: Mutex::new(None) })
    }

    pub(crate) fn check(
        &self,
        opened: &Opened,
        cache_dir: Option<&Path>,
        fenced: &dyn Fn() -> bool,
    ) -> Result<(), Refusal> {
        let mut guard = self.outcome.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(done) = *guard {
            return done.map_err(Refusal::new);
        }
        if fenced() {
            return Err(Refusal::new(CODE_CANCELLED));
        }
        let call = ReadCall {
            operation: ramflux_protocol::attachment_wire::AttachmentReadOperation::Head,
            reader: opened.reader.as_ref().map(|key| super::plane::OpaqueReader {
                key,
                expires_at: opened.manifest.expires_at,
            }),
            capability: &opened.capability,
            object_id: &opened.object_id,
            manifest_hash: &opened.relay_hash,
            index: 0,
            offset: 0,
            length: 0,
        };
        super::plane::read_bounded(&call)?;
        match self.plane.probe_head(&call) {
            Err(refusal) if refusal.code == CODE_ATTACHMENT_DELETED => {
                if let Some(dir) = cache_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                *guard = Some(Err(CODE_ATTACHMENT_DELETED));
                Err(Refusal::new(CODE_ATTACHMENT_DELETED))
            }
            Ok(_) | Err(_) => {
                *guard = Some(Ok(()));
                Ok(())
            }
        }
    }
}

/// What a range read can open. The whole-file path has no segment key.
pub(crate) enum RangeKey {
    Remote { opened: Arc<Opened>, plane: Arc<dyn Plane> },
    Cached { opened: Arc<Opened>, cache_dir: PathBuf, probe: Option<Arc<CachedRevocationProbe>> },
    Owned { store: Store, row: Arc<Row> },
    Whole,
}

/// One `import.read` span. `gate` runs before every relay chunk.
pub(crate) struct RangeRequest<'a> {
    pub(crate) offset: u64,
    pub(crate) len: u64,
    pub(crate) length: u64,
    pub(crate) dir: &'a Path,
    pub(crate) bits: &'a Mutex<Vec<bool>>,
    pub(crate) io: &'a Mutex<()>,
    pub(crate) meter: &'a budget::Meter,
    pub(crate) gate: &'a dyn Fn() -> Result<(), Refusal>,
}

/// Plaintext bytes covered by the contiguous verified prefix.
#[must_use]
pub(crate) fn prefix_through(length: u64, bits: &[bool]) -> u64 {
    let layout = SegmentLayout { plaintext_length: length, network_chunk_bytes: NETWORK_CHUNK };
    let mut through = 0_u64;
    for (index, bit) in bits.iter().enumerate() {
        if !bit {
            break;
        }
        let Ok(index) = u64::try_from(index) else { break };
        let Ok(plain) = layout.segment_plaintext_length(index) else { break };
        through = through.saturating_add(plain);
    }
    through
}

/// Authenticated plaintext for `[offset, offset+len)`. A segment that is not
/// available is `not_ready`. Altered ciphertext is `integrity_failed` and no
/// plaintext is returned.
/// # Errors
/// Returns `not_ready`, `integrity_failed`, `layout_invalid`, `seal_failed`, or
/// the relay refusal. The error body has no plaintext.
pub(crate) fn read_range(key: &RangeKey, request: &RangeRequest<'_>) -> Result<Vec<u8>, Refusal> {
    if request.len == 0 {
        return Ok(Vec::new());
    }
    if matches!(key, RangeKey::Whole) {
        return Err(Refusal::new(CODE_NOT_READY));
    }
    let spans = spans(request.length, request.offset, request.len)?;
    let cap = usize::try_from(request.len).map_err(|_| Refusal::new(CODE_STREAM_OFFSET))?;
    let mut out = Vec::new();
    out.try_reserve(cap).map_err(|_| Refusal::new(CODE_DISK_FULL))?;
    for (index, start, end) in spans {
        let plain = match key {
            RangeKey::Remote { opened, plane } => {
                remote_segment(plane.as_ref(), opened, index, request)?
            }
            RangeKey::Cached { opened, cache_dir, probe } => {
                cached_segment(cache_dir, opened, probe.as_deref(), index, request)?
            }
            RangeKey::Owned { store, row } => owned_segment(store, row, index, request)?,
            RangeKey::Whole => return Err(Refusal::new(CODE_NOT_READY)),
        };
        copy_span(plain.as_bytes(), start, end, &mut out)?;
    }
    Ok(out)
}

fn bit_is_set(bits: &Mutex<Vec<bool>>, slot: usize) -> bool {
    bits.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(slot)
        .copied()
        .unwrap_or(false)
}

fn mark_published(bits: &Mutex<Vec<bool>>, slot: usize) -> Result<(), Refusal> {
    let mut guard = bits.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let bit = guard.get_mut(slot).ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    *bit = true;
    Ok(())
}

fn spans(length: u64, offset: u64, len: u64) -> Result<Vec<(u32, u64, u64)>, Refusal> {
    let layout = SegmentLayout { plaintext_length: length, network_chunk_bytes: NETWORK_CHUNK };
    let end = offset.checked_add(len).ok_or(Refusal::new(CODE_STREAM_OFFSET))?;
    if end > length {
        return Err(Refusal::new(CODE_STREAM_OFFSET));
    }
    let mut cursor = offset;
    let mut out = Vec::new();
    while cursor < end {
        if out.len() == 2 {
            return Err(Refusal::new(CODE_STREAM_OFFSET));
        }
        let index_u = cursor / PLAINTEXT_SEGMENT_BYTES;
        let index = u32::try_from(index_u).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let seg_len = layout
            .segment_plaintext_length(index_u)
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let seg_off = index_u
            .checked_mul(PLAINTEXT_SEGMENT_BYTES)
            .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
        let seg_end = seg_off.checked_add(seg_len).ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
        if cursor < seg_off || seg_len == 0 || seg_end <= cursor {
            return Err(Refusal::new(CODE_LAYOUT_INVALID));
        }
        let take_end = end.min(seg_end);
        out.push((index, cursor - seg_off, take_end - seg_off));
        cursor = take_end;
    }
    Ok(out)
}

fn copy_span(plain: &[u8], start: u64, end: u64, out: &mut Vec<u8>) -> Result<(), Refusal> {
    let start = usize::try_from(start).map_err(|_| Refusal::new(CODE_STREAM_OFFSET))?;
    let end = usize::try_from(end).map_err(|_| Refusal::new(CODE_STREAM_OFFSET))?;
    let slice = plain.get(start..end).ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    out.extend_from_slice(slice);
    Ok(())
}

fn open_authenticated(
    key: &[u8; 32],
    object_id: &[u8; 32],
    layout: SegmentLayout,
    index: u32,
    cipher: &[u8],
    expected: &[u8; 32],
) -> Result<AuthenticatedSegment, Refusal> {
    AuthenticatedSegment::open(key, object_id, layout, u64::from(index), cipher, expected).map_err(
        |error| match error {
            SegmentError::Authentication => Refusal::new(INTEGRITY_FAILED),
            SegmentError::Format(_) => Refusal::new(CODE_LAYOUT_INVALID),
            SegmentError::NonceReuse | SegmentError::Random | SegmentError::Persisted => {
                Refusal::new(CODE_SEAL_FAILED)
            }
        },
    )
}

fn remote_segment(
    plane: &dyn Plane,
    opened: &Opened,
    index: u32,
    request: &RangeRequest<'_>,
) -> Result<AuthenticatedSegment, Refusal> {
    let _held = budget::memory_metered(2 * u64::from(SEGMENT_BYTES), request.meter)?;
    let slot = usize::try_from(index).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let expected =
        *opened.manifest.segment_digests.get(slot).ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    if let Some(cipher) =
        published_cipher(request.dir, index, slot, expected, request.bits, request.io)?
    {
        return open_authenticated(
            &opened.key,
            &opened.object_id,
            opened.layout,
            index,
            &cipher,
            &expected,
        );
    }
    let fresh = fetch_segment(plane, opened, index, request.gate)?;
    let plain = open_authenticated(
        &opened.key,
        &opened.object_id,
        opened.layout,
        index,
        &fresh,
        &expected,
    )?;
    let _io = request.io.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if bit_is_set(request.bits, slot) {
        let Some(stored) = super::import_cache::read(request.dir, index, expected) else {
            return Err(Refusal::new(INTEGRITY_FAILED));
        };
        return open_authenticated(
            &opened.key,
            &opened.object_id,
            opened.layout,
            index,
            &stored,
            &expected,
        );
    }
    std::fs::create_dir_all(request.dir).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    super::import_cache::write(request.dir, index, &fresh)?;
    mark_published(request.bits, slot)?;
    Ok(plain)
}

fn published_cipher(
    dir: &Path,
    index: u32,
    slot: usize,
    expected: [u8; 32],
    bits: &Mutex<Vec<bool>>,
    io: &Mutex<()>,
) -> Result<Option<Vec<u8>>, Refusal> {
    let _io = io.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !bit_is_set(bits, slot) {
        return Ok(None);
    }
    match super::import_cache::read(dir, index, expected) {
        Some(bytes) => Ok(Some(bytes)),
        None => Err(Refusal::new(INTEGRITY_FAILED)),
    }
}

fn owned_segment(
    store: &Store,
    row: &Row,
    index: u32,
    request: &RangeRequest<'_>,
) -> Result<AuthenticatedSegment, Refusal> {
    let _held = budget::memory_metered(2 * u64::from(SEGMENT_BYTES), request.meter)?;
    let slot = usize::try_from(index).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let expected = row.segment_digests.get(slot).ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    let length = row.plaintext_length.ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    let layout = SegmentLayout { plaintext_length: length, network_chunk_bytes: NETWORK_CHUNK };
    let cipher = match store.read_named(&row.prepare_id, &segment_name_of(index)) {
        Ok(bytes) => bytes,
        Err(refusal) if refusal.code == CODE_SEAL_FAILED => {
            return Err(Refusal::new(CODE_NOT_READY));
        }
        Err(refusal) => return Err(refusal),
    };
    let (key, object_id) = store.open_secret(row)?;
    let plain = open_authenticated(&key, &object_id, layout, index, &cipher, expected)?;
    mark_published(request.bits, slot)?;
    Ok(plain)
}

fn cached_segment(
    cache_dir: &Path,
    opened: &Opened,
    probe: Option<&CachedRevocationProbe>,
    index: u32,
    request: &RangeRequest<'_>,
) -> Result<AuthenticatedSegment, Refusal> {
    if let Some(probe) = probe {
        probe.check(opened, Some(cache_dir), &|| (request.gate)().is_err())?;
    }
    let _held = budget::memory_metered(2 * u64::from(SEGMENT_BYTES), request.meter)?;
    let slot = usize::try_from(index).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let expected =
        *opened.manifest.segment_digests.get(slot).ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    let cipher = super::import_cache::read(cache_dir, index, expected)
        .ok_or(Refusal::new(INTEGRITY_FAILED))?;
    let plain = open_authenticated(
        &opened.key,
        &opened.object_id,
        opened.layout,
        index,
        &cipher,
        &expected,
    )?;
    mark_published(request.bits, slot)?;
    Ok(plain)
}
