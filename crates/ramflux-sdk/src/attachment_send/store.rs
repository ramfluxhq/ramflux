// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable prepare directory. One row per prepare, fsynced before the caller continues.

use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use super::budget;
use super::chunks::{self, accept};
use super::codes::{
    CODE_CANCELLED, CODE_DIGEST_MISMATCH, CODE_DISABLED, CODE_DUPLICATE, CODE_EXPIRED,
    CODE_FILE_TOO_LARGE, CODE_LAYOUT_INVALID, CODE_NOT_OWNER, CODE_SEAL_FAILED,
    CODE_STALE_GENERATION, CODE_STREAM_OFFSET, Refusal,
};
use super::meta::{CHUNK, IndexEntry, Intent, MAX_PLAINTEXT, Phase, Recipient, Row, SnapshotKind};

mod group_snapshot;
use super::path_admit::open_anchored;
use super::seal::{self, seal_key};

#[derive(Clone)]
pub(crate) struct Store {
    pub(super) root: PathBuf,
    account: String,
    account_secret: [u8; 32],
}

const MAX_ROOT_SCAN_ENTRIES: usize = 4096;

impl Store {
    pub(crate) fn check_live_generation(&self, expected: &Row) -> Result<(), Refusal> {
        let current = self.load(&expected.prepare_id)?;
        if current.generation != expected.generation
            || matches!(current.phase, Phase::Cleaning | Phase::Fenced)
        {
            return Err(Refusal::new(super::codes::CODE_CANCELLED));
        }
        Ok(())
    }
    /// The account this store belongs to; transfer control is keyed by it.
    pub(crate) fn account_id(&self) -> &str {
        &self.account
    }

    /// # Errors
    /// Returns `seal_failed` when the account directory cannot be created.
    pub(crate) fn open(
        root: &Path,
        account: &str,
        account_secret: [u8; 32],
    ) -> Result<Self, Refusal> {
        let root = root.join("attachment-prepares");
        fs::create_dir_all(&root).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        Ok(Self { root, account: account.to_owned(), account_secret })
    }

    /// Read-only view for `attachment.transfer.list`, which runs on an account reader thread that
    /// holds no vault secret. It reads row files and ACK bitmaps only; no sealing path runs on it.
    pub(crate) fn open_reader(root: &Path, account: &str) -> Result<Self, Refusal> {
        Self::open(root, account, [0_u8; 32])
    }

    /// # Errors
    /// Returns a stable code when the intent, flag, path, or budget is refused.
    pub(crate) fn begin(
        &self,
        intent: Intent<'_>,
        enabled: bool,
        now: u64,
        path: Option<&Path>,
    ) -> Result<Row, Refusal> {
        self.begin_with_kind(intent, enabled, now, path, SnapshotKind::File)
    }

    fn begin_with_kind(
        &self,
        intent: Intent<'_>,
        enabled: bool,
        now: u64,
        path: Option<&Path>,
        kind: SnapshotKind,
    ) -> Result<Row, Refusal> {
        if !enabled {
            return Err(Refusal::new(CODE_DISABLED));
        }
        check_intent(&intent)?;
        if let Some(existing) = self.find(&intent, kind)? {
            return self.load(&existing.prepare_id);
        }
        let prepare_id = fresh_id()?;
        let mut row = Row::fresh_with_kind(intent, prepare_id, now, kind);
        let dir = self.dir(&row.prepare_id);
        fs::create_dir_all(&dir).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        sync_dir(&self.root)?;
        if let Some(relative) = path {
            self.copy_path(&mut row, relative)?;
        }
        self.save(&row)?;
        self.remember(&row)?;
        Ok(row)
    }

    /// # Errors
    /// Returns `stream_offset`, `stale_generation`, `disk_full`, or `file_too_large`.
    pub(crate) fn chunk(
        &self,
        prepare_id: &str,
        generation: u64,
        offset: u64,
        bytes: &[u8],
        now: u64,
    ) -> Result<Row, Refusal> {
        let mut row = self.owned(prepare_id, generation, now)?;
        let len = u64::try_from(bytes.len()).map_err(|_| Refusal::new(CODE_STREAM_OFFSET))?;
        if len > CHUNK {
            return Err(Refusal::new(CODE_STREAM_OFFSET));
        }
        let end = offset.saturating_add(len);
        // Only a chunk that appends grows the log; a replayed prefix writes and charges nothing.
        let extra = if offset == row.accepted_through { end - offset } else { 0 };
        if extra > 0 {
            budget::reserve_disk(&self.root, extra)?;
            row.charged = row.charged.saturating_add(extra);
        }
        if let Err(error) = accept(&self.dir(prepare_id), &mut row, offset, bytes) {
            if extra > 0 {
                budget::release_disk(extra);
                row.charged = row.charged.saturating_sub(extra);
            }
            self.save(&row)?;
            return Err(error);
        }
        self.save(&row)?;
        Ok(row)
    }

    /// # Errors
    /// Returns `digest_mismatch` and fences the generation when the log does not match.
    pub(crate) fn finish(
        &self,
        prepare_id: &str,
        generation: u64,
        length: u64,
        finished: super::metadata::Finished,
        now: u64,
    ) -> Result<Row, Refusal> {
        let mut row = self.owned(prepare_id, generation, now)?;
        let super::metadata::Finished { digest, thumbnail, metadata } = finished;
        metadata.validate_for(&row.mime, thumbnail.is_some())?;
        super::thumbnail::validate(thumbnail.as_ref())?;
        if length > MAX_PLAINTEXT {
            return Err(Refusal::new(CODE_FILE_TOO_LARGE));
        }
        if row.phase == Phase::Accepted
            && row.plaintext_length == Some(length)
            && row.plaintext_digest == Some(digest)
        {
            return if row.thumbnail == thumbnail && row.metadata == metadata {
                Ok(row)
            } else {
                Err(Refusal::new(CODE_DUPLICATE))
            };
        }
        if row.phase != Phase::Accepting {
            return Err(Refusal::new(CODE_DUPLICATE));
        }
        if row.accepted_through != length {
            self.fence(&mut row)?;
            return Err(Refusal::new(CODE_DIGEST_MISMATCH));
        }
        let got = if length == 0 {
            *blake3::hash(b"").as_bytes()
        } else {
            chunks::digest(&self.dir(prepare_id).join("plain.bin"), length)?
        };
        if got != digest {
            self.fence(&mut row)?;
            return Err(Refusal::new(CODE_DIGEST_MISMATCH));
        }
        // The ciphertext, the thumbnail workspace and the margin are reserved now that the
        // length is known. A refusal leaves the row open so the same finish can be retried.
        let need = budget::prepare_bytes(length)?.saturating_sub(row.charged);
        budget::reserve_disk(&self.root, need)?;
        row.charged = row.charged.saturating_add(need);
        row.plaintext_length = Some(length);
        row.plaintext_digest = Some(digest);
        row.thumbnail = thumbnail;
        row.metadata = metadata;
        row.phase = Phase::Accepted;
        if let Err(error) = self.save(&row).and_then(|()| self.remember(&row)) {
            budget::release_disk(need);
            return Err(error);
        }
        Ok(row)
    }

    pub(crate) fn status(&self, prepare_id: &str) -> Result<Row, Refusal> {
        self.load(prepare_id)
    }

    /// # Errors
    /// Returns `not_owner` for another account.
    pub(crate) fn cancel(&self, prepare_id: &str, generation: u64) -> Result<Row, Refusal> {
        let mut row = self.load(prepare_id)?;
        if row.account != self.account {
            return Err(Refusal::new(CODE_NOT_OWNER));
        }
        if row.generation != generation {
            return Err(Refusal::new(CODE_STALE_GENERATION));
        }
        row.phase = match row.phase {
            Phase::Cleaning | Phase::Committed | Phase::Granted | Phase::Admitted => {
                Phase::Cleaning
            }
            Phase::Accepting
            | Phase::Accepted
            | Phase::Reserved
            | Phase::Sealing
            | Phase::Bound
            | Phase::Uploading
            | Phase::Fenced => Phase::Fenced,
        };
        Self::release_charge(&mut row);
        self.save(&row)?;
        // HOOK(erase): the Cleaning or Fenced record above is the fence that authorizes the wipe.
        self.wipe_after_cancel(&row)?;
        Ok(row)
    }

    /// # Errors
    /// Returns `expired`, `cancelled`, or `stale_generation`.
    pub(crate) fn renew(
        &self,
        prepare_id: &str,
        generation: u64,
        now: u64,
    ) -> Result<Row, Refusal> {
        let mut row = self.load(prepare_id)?;
        if row.account != self.account {
            return Err(Refusal::new(CODE_NOT_OWNER));
        }
        if row.generation != generation || matches!(row.phase, Phase::Fenced) {
            return Err(Refusal::new(CODE_STALE_GENERATION));
        }
        if matches!(row.phase, Phase::Cleaning) {
            return Err(Refusal::new(CODE_CANCELLED));
        }
        if now >= row.expires_at || row.expires_at >= row.hard_deadline || now >= row.hard_deadline
        {
            return Err(Refusal::new(CODE_EXPIRED));
        }
        row.expires_at = row.expires_at.saturating_add(super::meta::LEASE).min(row.hard_deadline);
        self.save(&row)?;
        Ok(row)
    }

    /// Restart. A `Sealing` row is fenced even when no segment file exists, and a finished
    /// snapshot is hashed again against the finish digest before it may be sealed.
    /// # Errors
    /// Returns `seal_failed` when the row cannot be rewritten, and `digest_mismatch` when the
    /// durable snapshot no longer equals the finish digest (the generation is fenced).
    pub(crate) fn resume(&self, prepare_id: &str, now: u64) -> Result<Row, Refusal> {
        let mut row = self.load(prepare_id)?;
        let plain = self.dir(prepare_id).join("plain.bin");
        if plain.exists() && row.phase == Phase::Accepting {
            let len = fs::metadata(&plain).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?.len();
            if len > row.accepted_through {
                chunks::truncate(&plain, row.accepted_through)?;
            }
        }
        if row.phase == Phase::Sealing {
            self.remove_segments(prepare_id)?;
            self.destroy_secret(&row)?;
            Self::abandon(&mut row);
            row.segment_digests.clear();
            row.upload_acks.clear();
            row.manifest_hash = None;

            row.generation = row.generation.checked_add(1).ok_or(Refusal::new(CODE_SEAL_FAILED))?;
            row.phase = if now < row.hard_deadline && row.plaintext_digest.is_some() {
                Phase::Accepted
            } else {
                Phase::Fenced
            };
        }
        if matches!(row.phase, Phase::Accepted | Phase::Reserved) {
            self.verify_snapshot(&mut row)?;
        }
        if row.phase == Phase::Admitted {
            self.remove_admitted_plaintext(&row)?;
        }
        self.save(&row)?;
        Ok(row)
    }

    /// Hashes the durable accepted log against the finish length and digest. A corrupt or
    /// short snapshot is never sealed: the generation is fenced, its key destroyed, and the
    /// plaintext removed.
    /// # Errors
    /// Returns `digest_mismatch` after fencing.
    pub(crate) fn verify_snapshot(&self, row: &mut Row) -> Result<(), Refusal> {
        if row.snapshot_kind == SnapshotKind::GroupBundle {
            return if self.read_group_snapshot(row).is_ok() {
                Ok(())
            } else {
                self.invalidate_snapshot(row)
            };
        }
        let (Some(length), Some(digest)) = (row.plaintext_length, row.plaintext_digest) else {
            return Ok(());
        };
        let plain = self.dir(&row.prepare_id).join("plain.bin");
        let actual = if length == 0 {
            *blake3::hash(b"").as_bytes()
        } else {
            let on_disk = fs::metadata(&plain).map_or(0, |meta| meta.len());
            if on_disk == length {
                chunks::digest(&plain, length).unwrap_or([0_u8; 32])
            } else {
                [0_u8; 32]
            }
        };
        if actual == digest {
            return Ok(());
        }
        self.invalidate_snapshot(row)
    }

    fn invalidate_snapshot(&self, row: &mut Row) -> Result<(), Refusal> {
        self.destroy_secret(row)?;
        self.remove_segments(&row.prepare_id)?;
        Self::abandon(row);
        self.remove_plain_snapshot(row)?;
        row.phase = Phase::Fenced;
        Self::release_charge(row);
        self.save(row)?;
        Err(Refusal::new(CODE_DIGEST_MISMATCH))
    }

    /// Startup sweep over every prepare of this account: truncates unacknowledged tails,
    /// fences `Sealing`, and re-verifies finished snapshots. A prepare that fails stays
    /// fenced and is reported by its state, so one bad row never blocks the others.
    /// # Errors
    /// Returns `seal_failed` when the index cannot be read.
    pub(crate) fn recover_all(&self, now: u64) -> Result<usize, Refusal> {
        let mut touched = 0_usize;
        let mut held = 0_u64;
        for entry in self.index()? {
            match self.resume(&entry.prepare_id, now) {
                Ok(row) => {
                    touched += 1;
                    held = held.saturating_add(row.charged);
                }
                Err(Refusal { code: CODE_DIGEST_MISMATCH, .. }) => touched += 1,
                Err(error) => {
                    tracing::debug!(code = error.code, "attachment prepare did not recover");
                }
            }
        }
        if first_recovery(&self.root) {
            budget::adopt_disk(held);
        }
        Ok(touched)
    }

    /// Runs the startup sweep the first time this process opens the account's prepares.
    /// # Errors
    /// Returns `seal_failed` when the index cannot be read.
    pub(crate) fn recover_once(&self, now: u64) -> Result<(), Refusal> {
        static DONE: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
        {
            let mut done = DONE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if done.iter().any(|path| path == &self.root) {
                return Ok(());
            }
            done.push(self.root.clone());
        }
        self.recover_all(now).map(|_| ())
    }

    /// Draw a key and object id and store them before Reserve. Only from `Accepted` or a retry of `Reserved`.
    /// # Errors
    /// Returns `seal_failed` or `expired`.
    pub(crate) fn draw(&self, prepare_id: &str, now: u64) -> Result<Row, Refusal> {
        let mut row = self.load(prepare_id)?;
        if now >= row.hard_deadline {
            row.phase = Phase::Fenced;
            self.save(&row)?;
            return Err(Refusal::new(CODE_EXPIRED));
        }
        if row.phase == Phase::Reserved && row.object_id.is_some() && row.upload_id.is_some() {
            return Ok(row);
        }
        if row.phase != Phase::Accepted {
            return Err(Refusal::new(CODE_SEAL_FAILED));
        }
        let mut file_key = [0_u8; 32];
        let mut object_id = [0_u8; 32];
        let mut upload_id = [0_u8; 32];
        getrandom::fill(&mut file_key).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        getrandom::fill(&mut object_id).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        getrandom::fill(&mut upload_id).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let sealed = seal::seal(&self.wrap_key(&row.prepare_id), &file_key, &object_id)?;
        file_key.fill(0);
        write_atomic(&self.dir(&row.prepare_id).join("secret.bin"), &sealed)?;
        row.upload_id = Some(upload_id);
        row.object_id = Some(object_id);
        row.phase = Phase::Reserved;
        self.save(&row)?;
        Ok(row)
    }

    /// # Errors
    /// Returns `seal_failed` when the sealed key is missing or will not open.
    pub(crate) fn open_secret(
        &self,
        row: &Row,
    ) -> Result<(zeroize::Zeroizing<[u8; 32]>, [u8; 32]), Refusal> {
        let bytes = fs::read(self.dir(&row.prepare_id).join("secret.bin"))
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let (key, object) = seal::open(&self.wrap_key(&row.prepare_id), &bytes)?;
        if Some(object) != row.object_id {
            return Err(Refusal::new(CODE_SEAL_FAILED));
        }
        Ok((key, object))
    }

    /// Marks granted prepares admitted after the one message is submitted, and binds each row
    /// to the actual message id, then durably removes the plaintext staging copy. A repeat
    /// with the same id completes any interrupted cleanup without touching sealed sources.
    /// # Errors
    /// Returns `seal_failed` when a row cannot be rewritten, `duplicate_operation` when a row
    /// already belongs to another message.
    pub(crate) fn admit_granted(&self, ids: &[String], message_id: &str) -> Result<(), Refusal> {
        for id in ids {
            let mut row = self.load(id)?;
            match row.message_id.as_deref() {
                Some(existing) if existing != message_id => {
                    return Err(Refusal::new(CODE_DUPLICATE));
                }
                _ => {}
            }
            if row.phase == Phase::Granted || row.phase == Phase::Admitted {
                row.message_id = Some(message_id.to_owned());
                row.phase = Phase::Admitted;
                self.save(&row)?;
                self.remove_admitted_plaintext(&row)?;
            }
        }
        Ok(())
    }

    pub(crate) fn mark(&self, mut row: Row, phase: Phase) -> Result<Row, Refusal> {
        row.phase = phase;
        self.save(&row)?;
        Ok(row)
    }

    /// Prepares whose send is still pending (uploading, uploaded, or granted but not admitted),
    /// read from the durable rows. Bounded by the index; a row that does not load is skipped.
    /// # Errors
    /// Returns `seal_failed` when the index cannot be read.
    pub(crate) fn pending_rows(&self) -> Result<Vec<Row>, Refusal> {
        Ok(self
            .index()?
            .iter()
            .filter_map(|entry| self.load(&entry.prepare_id).ok())
            .filter(|row| {
                row.upload_id.is_some()
                    && matches!(
                        row.phase,
                        Phase::Reserved
                            | Phase::Sealing
                            | Phase::Bound
                            | Phase::Uploading
                            | Phase::Committed
                            | Phase::Granted
                    )
            })
            .collect())
    }

    pub(crate) fn load(&self, prepare_id: &str) -> Result<Row, Refusal> {
        let bytes = fs::read(self.dir(prepare_id).join("meta.json"))
            .map_err(|_| Refusal::new(CODE_NOT_OWNER))?;
        serde_json::from_slice(&bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))
    }

    /// Opens the prepare directory when it already exists.
    ///
    /// Does not create the directory and does not run recovery.
    ///
    /// # Errors
    /// Returns `seal_failed` when the directory cannot be inspected.
    pub(crate) fn open_if_present(
        account_dir: &Path,
        account: &str,
    ) -> Result<Option<Self>, Refusal> {
        let root = account_dir.join("attachment-prepares");
        match root.metadata() {
            Ok(meta) if meta.is_dir() => {
                Ok(Some(Self { root, account: account.to_owned(), account_secret: [0_u8; 32] }))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Ok(_) | Err(_) => Err(Refusal::new(CODE_SEAL_FAILED)),
        }
    }

    /// Reads every prepare row of `operation_id` without writing.
    ///
    /// Rows are ordered by `prepare_id`. The index file is not consulted: it keeps one
    /// prepare per operation, while a send can have several.
    ///
    /// # Errors
    /// Returns `seal_failed` when a row cannot be read, and `layout_invalid` when the
    /// operation has more prepares than `MAX_ATTACHMENTS`.
    pub(crate) fn rows_for_operation(&self, operation_id: &str) -> Result<Vec<Row>, Refusal> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(Refusal::new(CODE_SEAL_FAILED)),
        };
        let mut rows = Vec::new();
        let mut seen = 0_usize;
        for entry in entries {
            let entry = entry.map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
            seen = seen.saturating_add(1);
            if seen > MAX_ROOT_SCAN_ENTRIES {
                return Err(Refusal::new(CODE_SEAL_FAILED));
            }
            if !entry.file_type().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?.is_dir() {
                continue;
            }
            let meta = entry.path().join("meta.json");
            if !meta.is_file() {
                continue;
            }
            let row: Row = serde_json::from_slice(&read_capped(&meta)?)
                .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
            if row.account != self.account || row.operation_id != operation_id {
                continue;
            }
            if rows.len() == super::meta::MAX_ATTACHMENTS {
                return Err(Refusal::new(CODE_LAYOUT_INVALID));
            }
            rows.push(row);
        }
        rows.sort_by(|left, right| left.prepare_id.cmp(&right.prepare_id));
        Ok(rows)
    }

    #[cfg(test)]
    pub(crate) fn prepare_root(&self) -> &Path {
        &self.root
    }

    fn owned(&self, prepare_id: &str, generation: u64, now: u64) -> Result<Row, Refusal> {
        let row = self.load(prepare_id)?;
        if row.account != self.account {
            return Err(Refusal::new(CODE_NOT_OWNER));
        }
        if row.generation != generation {
            return Err(Refusal::new(CODE_STALE_GENERATION));
        }
        if matches!(row.phase, Phase::Fenced | Phase::Cleaning) {
            return Err(Refusal::new(CODE_CANCELLED));
        }
        if now >= row.expires_at || now >= row.hard_deadline {
            return Err(Refusal::new(CODE_EXPIRED));
        }
        Ok(row)
    }

    fn copy_path(&self, row: &mut Row, relative: &Path) -> Result<(), Refusal> {
        let mut file = open_anchored(self.root.parent().unwrap_or(&self.root), relative)?;
        let len = file.metadata().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?.len();
        if len > MAX_PLAINTEXT {
            return Err(Refusal::new(CODE_FILE_TOO_LARGE));
        }
        let need = budget::prepare_bytes(len)?;
        budget::reserve_disk(&self.root, need)?;
        row.charged = need;
        if let Err(error) = self.copy_body(row, &mut file, len) {
            Self::release_charge(row);
            let _ = fs::remove_dir_all(self.dir(&row.prepare_id));
            return Err(error);
        }
        Ok(())
    }

    fn copy_body(&self, row: &mut Row, file: &mut File, length: u64) -> Result<(), Refusal> {
        // No progress is admitted until begin saves the row. Copy the bounded
        // source once and fsync once, rather than fsyncing every network-sized
        // chunk while holding the account actor.
        let plain = self.dir(&row.prepare_id).join("plain.bin");
        let mut output = File::create(&plain).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let copied = std::io::copy(&mut file.take(length.saturating_add(1)), &mut output)
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        if copied != length {
            return Err(Refusal::new(CODE_STREAM_OFFSET));
        }
        output.sync_all().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        sync_parent(&plain)?;
        row.accepted_through = copied;
        Ok(())
    }

    /// # Errors
    /// Returns `seal_failed` when the row cannot be rewritten.
    pub(crate) fn save_row(&self, row: &Row) -> Result<(), Refusal> {
        self.save(row)
    }

    /// # Errors
    /// Returns `path_refused` for a name that is not a single path segment.
    pub(crate) fn write_named(
        &self,
        prepare_id: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), Refusal> {
        if !name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-') {
            return Err(Refusal::new(super::codes::CODE_PATH_REFUSED));
        }
        write_atomic(&self.dir(prepare_id).join(name), bytes)
    }

    /// # Errors
    /// Returns `seal_failed` when the named file is absent.
    pub(crate) fn read_named(&self, prepare_id: &str, name: &str) -> Result<Vec<u8>, Refusal> {
        fs::read(self.dir(prepare_id).join(name)).map_err(|_| Refusal::new(CODE_SEAL_FAILED))
    }

    pub(super) fn read_named_bounded(
        &self,
        prepare_id: &str,
        name: &str,
        cap: usize,
    ) -> Result<Vec<u8>, Refusal> {
        let limit = u64::try_from(cap)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
        let mut bytes = Vec::new();
        File::open(self.dir(prepare_id).join(name))
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        if bytes.len() > cap {
            return Err(Refusal::new(CODE_LAYOUT_INVALID));
        }
        Ok(bytes)
    }

    #[must_use]
    pub(crate) fn plain_path(&self, prepare_id: &str) -> PathBuf {
        self.dir(prepare_id).join("plain.bin")
    }

    /// Destroys the sealed key and fences the generation. The predecessor debt stays charged.
    /// # Errors
    /// Returns `seal_failed` when the row cannot be rewritten.
    pub(crate) fn fence_secret(&self, mut row: Row) -> Result<Row, Refusal> {
        self.destroy_secret(&row)?;
        Self::abandon(&mut row);
        row.phase = Phase::Fenced;
        Self::release_charge(&mut row);
        self.save(&row)?;
        Ok(row)
    }

    fn remove_segments(&self, prepare_id: &str) -> Result<(), Refusal> {
        let dir = self.dir(prepare_id);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(Refusal::new(CODE_SEAL_FAILED)),
        };
        for entry in entries {
            let entry = entry.map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
            let path = entry.path();
            let segment = path
                .file_name()
                .and_then(|item| item.to_str())
                .is_some_and(|item| item.starts_with("segment-"))
                && path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("bin"));
            if segment {
                fs::remove_file(path).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
            }
        }
        Ok(())
    }

    fn fence(&self, row: &mut Row) -> Result<(), Refusal> {
        chunks::remove_plain(&self.dir(&row.prepare_id));
        row.phase = Phase::Fenced;
        self.save(row)
    }

    fn destroy_secret(&self, row: &Row) -> Result<(), Refusal> {
        let path = self.dir(&row.prepare_id).join("secret.bin");
        if path.exists() {
            fs::remove_file(&path).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        }
        Ok(())
    }

    /// Records the reservation as abandoned. Its Retire to the relay is retried until confirmed.
    fn abandon(row: &mut Row) {
        if let Some(upload) = row.upload_id.take() {
            row.abandoned.push(upload);
            if let Some(object) = row.object_id {
                row.pending_abandon.push((upload, object));
            }
        }
        row.object_id = None;
    }

    pub(super) fn release_charge(row: &mut Row) {
        budget::release_disk(row.charged);
        row.charged = 0;
    }

    fn wrap_key(&self, prepare_id: &str) -> [u8; 32] {
        seal_key(&self.account_secret, prepare_id)
    }

    pub(super) fn dir(&self, prepare_id: &str) -> PathBuf {
        self.root.join(prepare_id)
    }

    pub(super) fn save(&self, row: &Row) -> Result<(), Refusal> {
        let _guard = self.lock_row(&row.prepare_id)?;
        let destination = self.dir(&row.prepare_id).join("meta.json");
        if destination.try_exists().map_err(|_| Refusal::new(CODE_SEAL_FAILED))? {
            let current = self.load(&row.prepare_id)?;
            if row.generation < current.generation {
                return Err(Refusal::new(CODE_STALE_GENERATION));
            }
            if matches!(current.phase, Phase::Cleaning | Phase::Fenced)
                && !matches!(row.phase, Phase::Cleaning | Phase::Fenced)
            {
                return Err(Refusal::new(CODE_CANCELLED));
            }
        }
        let bytes = serde_json::to_vec(row).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        write_atomic(&destination, &bytes)
    }

    /// Serializes local metadata and grant planning only. Never hold this across network I/O.
    /// # Errors
    /// Returns `seal_failed` when the lock file cannot be opened or locked.
    pub(super) fn lock_row(&self, prepare_id: &str) -> Result<File, Refusal> {
        let file =
            crate::platform::fs::open_owner_only_no_follow(&self.dir(prepare_id).join("row.lock"))
                .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        crate::platform::fs::lock_exclusive(&file).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        Ok(file)
    }

    fn remember(&self, row: &Row) -> Result<(), Refusal> {
        let mut index = self.index()?;
        index.retain(|entry| entry.prepare_id != row.prepare_id);
        index.push(IndexEntry {
            prepare_id: row.prepare_id.clone(),
            account: row.account.clone(),
            operation_id: row.operation_id.clone(),
            recipient: row.recipient.clone(),
            snapshot_kind: row.snapshot_kind,
            file_name: row.file_name.clone(),
            mime: row.mime.clone(),
            digest: row.plaintext_digest,
        });
        self.write_index(&index)
    }

    pub(super) fn prune_index(&self, prepare_ids: &[String]) -> Result<(), Refusal> {
        if prepare_ids.is_empty() || !self.root.join("index.json").exists() {
            return Ok(());
        }
        let mut index = self.index()?;
        let before = index.len();
        index.retain(|entry| !prepare_ids.iter().any(|id| id == &entry.prepare_id));
        if index.len() == before {
            return Ok(());
        }
        self.write_index(&index)
    }

    fn write_index(&self, index: &[IndexEntry]) -> Result<(), Refusal> {
        let bytes = serde_json::to_vec(index).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        write_atomic(&self.root.join("index.json"), &bytes)
    }

    fn find(&self, intent: &Intent<'_>, kind: SnapshotKind) -> Result<Option<IndexEntry>, Refusal> {
        for entry in self.index()? {
            if entry.operation_id != intent.operation_id {
                continue;
            }
            let same = entry.account == intent.account
                && entry.snapshot_kind == kind
                && entry.recipient == intent.recipient
                && entry.file_name == intent.file_name
                && entry.mime == intent.mime;
            if !same {
                return Err(Refusal::new(CODE_DUPLICATE));
            }
            return Ok(Some(entry));
        }
        Ok(None)
    }

    fn index(&self) -> Result<Vec<IndexEntry>, Refusal> {
        let path = self.root.join("index.json");
        if !path.exists() {
            return Ok(Vec::new());
        }
        let bytes = fs::read(path).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        serde_json::from_slice(&bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))
    }
}

/// True the first time this process recovers `root`, so a restart rebuilds the disk
/// reservation from the durable rows exactly once.
fn first_recovery(root: &Path) -> bool {
    static SEEN: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
    let mut seen = SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if seen.iter().any(|path| path == root) {
        return false;
    }
    seen.push(root.to_path_buf());
    true
}

const MAX_META_BYTES: u64 = 1 << 20;

fn read_capped(path: &Path) -> Result<Vec<u8>, Refusal> {
    let file = File::open(path).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let len = file.metadata().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?.len();
    if len > MAX_META_BYTES {
        return Err(Refusal::new(CODE_SEAL_FAILED));
    }
    let mut bytes = Vec::new();
    file.take(MAX_META_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    Ok(bytes)
}

fn check_intent(intent: &Intent<'_>) -> Result<(), Refusal> {
    if intent.operation_id.is_empty() || intent.operation_id.len() > 256 {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    if intent.file_name.is_empty()
        || intent.file_name.len() > 256
        || intent.mime.is_empty()
        || intent.mime.len() > 256
        || intent.file_name.chars().any(char::is_control)
    {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    match &intent.recipient {
        Recipient::Dm { peer } if peer.is_empty() => Err(Refusal::new(CODE_LAYOUT_INVALID)),
        Recipient::Dm { .. } => Ok(()),
        Recipient::Group { group_id } => crate::mls::group::parse_id(group_id)
            .map(|_| ())
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID)),
    }
}

fn fresh_id() -> Result<String, Refusal> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

/// Writes `bytes` so a power loss leaves either the old file or the new one: data and the
/// rename are both fsynced, the rename through its parent directory.
pub(super) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Refusal> {
    let tmp = path.with_extension("tmp");
    {
        let mut file = File::create(&tmp).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        file.write_all(bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        file.sync_all().map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    }
    fs::rename(&tmp, path).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    sync_parent(path)
}

/// Makes the directory entry of `path` durable.
pub(super) fn sync_parent(path: &Path) -> Result<(), Refusal> {
    let parent = path.parent().ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    sync_dir(parent)
}

#[cfg(unix)]
pub(super) fn sync_dir(dir: &Path) -> Result<(), Refusal> {
    File::open(dir).and_then(|handle| handle.sync_all()).map_err(|_| Refusal::new(CODE_SEAL_FAILED))
}

/// Windows has no directory fsync; a completed rename is the durable boundary there.
#[cfg(not(unix))]
pub(super) fn sync_dir(_dir: &Path) -> Result<(), Refusal> {
    Ok(())
}

#[cfg(test)]
mod cancel_tests {
    use super::*;

    #[test]
    fn cancel_keeps_a_cleaning_row_cleaning() {
        let root = tempfile::tempdir().expect("test: dir");
        let store = Store::open(root.path(), "acct", [3_u8; 32]).expect("test: open");
        let intent = Intent {
            account: "acct",
            operation_id: "op",
            recipient: Recipient::Dm { peer: "peer".into() },
            file_name: "note.bin",
            mime: "application/octet-stream",
        };
        let mut row = Row::fresh_with_kind(
            intent,
            "prep-clean".into(),
            1,
            crate::attachment_send::SnapshotKind::File,
        );
        row.phase = Phase::Cleaning;
        std::fs::create_dir_all(store.dir(&row.prepare_id)).expect("test: prepare dir");
        store.save(&row).expect("test: save");
        let cancelled = store.cancel(&row.prepare_id, row.generation).expect("test: cancel");
        assert_eq!(cancelled.phase, Phase::Cleaning, "cancel must not fence a cleaning row");
        assert_eq!(
            store.load(&row.prepare_id).expect("test: reload").phase,
            Phase::Cleaning,
            "the durable row stays cleaning",
        );
    }
}
