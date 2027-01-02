// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `ENOSPC`-recoverable tail migration writes for `ramflux-router-wal-v2` compaction.
//!
//! Normal client/router submissions (`compacted_from.is_none()`) always execute under
//! `fatal_durability::WriteGuard` fail-stop semantics. By contrast, background WAL compaction
//! migrates an already-durable live delivery from an intact cold segment: if disk space is
//! temporarily exhausted (`ENOSPC`) while rolling a migration segment (before `record_head`) or
//! appending the migrated frame, the writer deterministically rolls back the unrecorded file or
//! partial tail to `saved_offset` and returns an error to `compact_wal_directory` without
//! triggering a process-wide `SIGABRT`, allowing any already-completed pure-settled prefix to
//! commit and unlink first. Non-`ENOSPC` I/O errors or a failed rollback still trip
//! `fatal_durability::fence(false)`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use super::{
    NodeCoreError, RouterWalAppendRequest, RouterWalDiskLocation, RouterWalPayload,
    RouterWalRecordLocation, RouterWalState, RouterWalWriterState, identity,
    router_wal_segment_path,
};

#[must_use]
pub(super) fn io_error_is_enospc(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::StorageFull
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "propagates injected io::Error when durability-test-hooks is active"
)]
fn compaction_hook(path: &std::path::Path, operation: &str, after: bool) -> io::Result<()> {
    #[cfg(any(test, feature = "durability-test-hooks"))]
    crate::durability_test_hooks::notify(path, operation, after)?;
    #[cfg(not(any(test, feature = "durability-test-hooks")))]
    let _ = (path, operation, after);
    Ok(())
}

pub(super) fn handle_compaction_request(
    shard_id: Option<usize>,
    state: &mut RouterWalWriterState,
    request: RouterWalAppendRequest,
    old_location: &RouterWalDiskLocation,
    wal_state: &Arc<Mutex<RouterWalState>>,
) {
    if let Err(err) = crate::fatal_durability::check() {
        request.reply.send(Err(err));
        return;
    }
    match append_compacted_recoverable(state, &request.payload, request.sender_assigned) {
        Ok(location) => {
            let applied =
                wal_state.lock().map_err(|source| source.to_string()).and_then(|mut guard| {
                    let _gate =
                        crate::fatal_durability::publication().map_err(|e| e.to_string())?;
                    guard.apply_compacted_in_shard(
                        request.payload,
                        shard_id,
                        location.clone(),
                        request.sender_assigned,
                        old_location,
                    );
                    Ok(location)
                });
            match applied {
                Ok(loc) => request.reply.send(Ok(loc)),
                Err(error) => {
                    state.poisoned = true;
                    crate::fatal_durability::fence(false);
                    request.reply.send(Err(NodeCoreError::ItestJson(format!(
                        "router WAL index lock poisoned: {error}"
                    ))));
                }
            }
        }
        Err(error) => {
            request.reply.send(Err(error));
        }
    }
}

fn append_compacted_recoverable(
    state: &mut RouterWalWriterState,
    payload: &RouterWalPayload,
    sender_assigned: bool,
) -> Result<RouterWalRecordLocation, NodeCoreError> {
    crate::fatal_durability::check()?;
    if state.poisoned {
        return Err(identity::error("router WAL writer fenced"));
    }
    let stored = identity::encode_payload_with_assignment(
        state.association.as_deref(),
        payload,
        sender_assigned,
    )?;
    let encoded = postcard::to_allocvec(&stored)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
    let len = u32::try_from(encoded.len())
        .map_err(|_| NodeCoreError::ItestJson("router WAL record too large".to_owned()))?;
    let frame_len = 8_u64
        .checked_add(u64::from(len))
        .ok_or_else(|| NodeCoreError::ItestJson("router WAL frame too large".to_owned()))?;

    if state.offset > state.header_len
        && (state.offset.saturating_add(frame_len) > state.segment_bytes
            || state.segment_born.elapsed().is_ok_and(|age| age.as_secs() >= 3600))
    {
        roll_segment_recoverable(state)?;
    }

    let saved_offset = state.offset;
    let path = router_wal_segment_path(&state.root, state.segment_id);
    let crc = crc32fast::hash(&encoded);
    let mut frame = Vec::with_capacity(8_usize.saturating_add(encoded.len()));
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&crc.to_le_bytes());
    frame.extend_from_slice(&encoded);

    let write_outcome: io::Result<()> = (|| {
        compaction_hook(&path, "compaction_record_write", false)?;
        let mut writer = state.file.as_ref();
        writer.write_all(&frame)?;
        compaction_hook(&path, "compaction_record_write", true)?;
        state.file.sync_all()
    })();

    if let Err(io_err) = write_outcome {
        if io_error_is_enospc(&io_err)
            && state.file.set_len(saved_offset).is_ok()
            && state.file.sync_all().is_ok()
        {
            return Err(NodeCoreError::ItestJson(format!(
                "router WAL compaction deferred due to storage full: {io_err}"
            )));
        }
        state.poisoned = true;
        crate::fatal_durability::fence(false);
        return Err(NodeCoreError::ItestJson(io_err.to_string()));
    }

    state.offset = saved_offset.saturating_add(frame_len);
    Ok(RouterWalRecordLocation { segment_id: state.segment_id, offset: saved_offset, len })
}

fn roll_segment_recoverable(state: &mut RouterWalWriterState) -> Result<(), NodeCoreError> {
    if let Err(io_err) = state.file.sync_all() {
        if !io_error_is_enospc(&io_err) {
            state.poisoned = true;
            crate::fatal_durability::fence(false);
        }
        return Err(NodeCoreError::ItestJson(io_err.to_string()));
    }
    let next_seg_id = state.segment_id.saturating_add(1);
    let next_path = router_wal_segment_path(&state.root, next_seg_id);
    let header = identity::header(state.association.as_deref(), &state.root, next_seg_id)?;

    let prepared_file: io::Result<fs::File> = (|| {
        compaction_hook(&next_path, "compaction_roll_write", false)?;
        let mut file = OpenOptions::new().create(true).append(true).read(true).open(&next_path)?;
        file.write_all(&header)?;
        compaction_hook(&next_path, "compaction_roll_write", true)?;
        file.sync_all()?;
        Ok(file)
    })();

    let file = match prepared_file {
        Ok(file) => file,
        Err(io_err) => {
            let _ = fs::remove_file(&next_path);
            if !io_error_is_enospc(&io_err) {
                state.poisoned = true;
                crate::fatal_durability::fence(false);
            }
            return Err(NodeCoreError::ItestJson(io_err.to_string()));
        }
    };

    if let Err(dir_err) = super::durability_io::open_dir_for_compaction_sync(&state.root) {
        drop(file);
        let _ = fs::remove_file(&next_path);
        if !io_error_is_enospc(&dir_err) {
            state.poisoned = true;
            crate::fatal_durability::fence(false);
        }
        return Err(NodeCoreError::ItestJson(dir_err.to_string()));
    }

    if let Some(association) = &state.association
        && let Err(error) = association.record_head(&state.root, next_seg_id)
    {
        state.poisoned = true;
        crate::fatal_durability::fence(false);
        return Err(error);
    }

    state.segment_id = next_seg_id;
    state.file = Arc::new(file);
    state.segment_born = SystemTime::now();
    state.offset = u64::try_from(header.len()).unwrap_or(0);
    state.header_len = state.offset;
    Ok(())
}
