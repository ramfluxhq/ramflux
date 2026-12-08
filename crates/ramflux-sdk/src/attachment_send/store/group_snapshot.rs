// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Internal metadata uses the same segment cipher for a vault-sealed local snapshot.
//! Its plaintext (including file keys) is never written to a public prepare log.

use super::super::codes::{
    CODE_DIGEST_MISMATCH, CODE_DUPLICATE, CODE_LAYOUT_INVALID, CODE_SEAL_FAILED, Refusal,
};
use super::super::meta::{Intent, Phase, Row, SnapshotKind};
use super::super::{budget, chunks, seal};
use super::{Store, write_atomic};
use ramflux_crypto::large_attachment::{SegmentSealer, open_segment, segment_digest};
use ramflux_protocol::large_attachment::SegmentLayout;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

const MAX: usize = 1 << 20;
const CIPHER: &str = "group-cache.bin";
const KEY: &str = "group-cache-key.bin";

pub(super) struct GroupSnapshot {
    bytes: Zeroizing<Vec<u8>>,
    _held: budget::MemoryPermit<'static>,
}

impl Store {
    pub(crate) fn begin_group_metadata(
        &self,
        intent: Intent<'_>,
        body: &[u8],
        now: u64,
    ) -> Result<Row, Refusal> {
        if body.is_empty() || body.len() > MAX {
            return Err(Refusal::new(CODE_LAYOUT_INVALID));
        }
        let mut row = self.begin_with_kind(intent, true, now, None, SnapshotKind::GroupBundle)?;
        let length = u64::try_from(body.len()).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let digest = *blake3::hash(body).as_bytes();
        if row.phase != Phase::Accepting {
            return if row.plaintext_length == Some(length) && row.plaintext_digest == Some(digest) {
                Ok(row)
            } else {
                Err(Refusal::new(CODE_DUPLICATE))
            };
        }
        let held = budget::prepare_bytes(length)?
            .checked_add(16)
            .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
        budget::reserve_disk(&self.root, held)?;
        row.charged = held;
        if let Err(error) = self.write_group_snapshot(&mut row, body) {
            Self::release_charge(&mut row);
            self.remove_plain_snapshot(&row)?;
            return Err(error);
        }
        row.accepted_through = length;
        row.plaintext_length = Some(length);
        row.plaintext_digest = Some(digest);
        row.phase = Phase::Accepted;
        if let Err(error) = self.save(&row) {
            Self::release_charge(&mut row);
            self.remove_plain_snapshot(&row)?;
            return Err(error);
        }
        Ok(row)
    }

    fn write_group_snapshot(&self, row: &mut Row, body: &[u8]) -> Result<(), Refusal> {
        let _held = budget::memory(8 << 20)?;
        let length = u64::try_from(body.len()).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let layout = SegmentLayout { plaintext_length: length, network_chunk_bytes: 524_288 };
        let mut sealer = SegmentSealer::new(layout).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let key = seal::seal(
            &self.group_cache_key(&row.prepare_id),
            sealer.file_key(),
            sealer.object_id(),
        )?;
        let cipher = sealer.seal(0, body).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        row.cache_digest =
            Some(segment_digest(&cipher).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?);
        write_atomic(&self.dir(&row.prepare_id).join(KEY), &key)?;
        write_atomic(&self.dir(&row.prepare_id).join(CIPHER), &cipher)
    }

    pub(super) fn read_group_snapshot(&self, row: &Row) -> Result<GroupSnapshot, Refusal> {
        let length = row.plaintext_length.ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
        if row.snapshot_kind != SnapshotKind::GroupBundle || length > MAX as u64 {
            return Err(Refusal::new(CODE_LAYOUT_INVALID));
        }
        let held = budget::memory(8 << 20)?;
        let key = bounded(&self.dir(&row.prepare_id).join(KEY), 92)?;
        let (file_key, object) = seal::open(&self.group_cache_key(&row.prepare_id), &key)?;
        let cipher = bounded(&self.dir(&row.prepare_id).join(CIPHER), MAX + 16)?;
        let actual = segment_digest(&cipher).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        if row.cache_digest != Some(actual) {
            return Err(Refusal::new(CODE_DIGEST_MISMATCH));
        }
        let layout = SegmentLayout { plaintext_length: length, network_chunk_bytes: 524_288 };
        let opened = open_segment(&file_key, &object, layout, 0, &cipher)
            .map_err(|_| Refusal::new(CODE_DIGEST_MISMATCH))?;
        let plain = opened.as_staging_bytes();
        if row.plaintext_digest != Some(*blake3::hash(plain).as_bytes()) {
            return Err(Refusal::new(CODE_DIGEST_MISMATCH));
        }
        Ok(GroupSnapshot { bytes: Zeroizing::new(plain.to_vec()), _held: held })
    }

    pub(crate) fn read_plain_range(
        &self,
        row: &Row,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>, Refusal> {
        let size64 = u64::try_from(size).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        let end = offset.checked_add(size64).ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
        if size > 4_194_304
            || end > row.plaintext_length.ok_or(Refusal::new(CODE_LAYOUT_INVALID))?
        {
            return Err(Refusal::new(CODE_LAYOUT_INVALID));
        }
        match row.snapshot_kind {
            SnapshotKind::File => {
                chunks::read_range(&self.plain_path(&row.prepare_id), offset, size)
            }
            SnapshotKind::GroupBundle => {
                let plain = self.read_group_snapshot(row)?;
                let start =
                    usize::try_from(offset).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
                let end = start.checked_add(size).ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
                plain
                    .bytes
                    .get(start..end)
                    .map(<[u8]>::to_vec)
                    .ok_or(Refusal::new(CODE_LAYOUT_INVALID))
            }
        }
    }

    pub(crate) fn remove_plain_snapshot(&self, row: &Row) -> Result<(), Refusal> {
        if row.snapshot_kind == SnapshotKind::File {
            chunks::remove_plain(&self.dir(&row.prepare_id));
        } else {
            for name in [KEY, CIPHER] {
                match std::fs::remove_file(self.dir(&row.prepare_id).join(name)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(Refusal::new(CODE_SEAL_FAILED)),
                }
            }
        }
        Ok(())
    }

    fn group_cache_key(&self, prepare_id: &str) -> [u8; 32] {
        self.wrap_key(&format!("group-metadata-cache/{prepare_id}"))
    }
}

fn bounded(path: &Path, cap: usize) -> Result<Vec<u8>, Refusal> {
    let mut out = Vec::new();
    let limit = u64::try_from(cap)
        .ok()
        .and_then(|value| value.checked_add(1))
        .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    File::open(path)
        .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    if out.len() > cap {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    Ok(out)
}
