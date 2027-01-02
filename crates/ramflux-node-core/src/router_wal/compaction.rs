// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Checkpoint-based `ramflux-router-wal-v2` chained segment compaction and safe prefix truncation.
//!
//! Safety & crash-recovery invariants:
//! 1. Only closed prefix segments strictly below the active `head` segment and exceeding the
//!    retained closed-segment tail window are compacted, always advancing `chain.anchor` along
//!    a contiguous prefix so surviving segments `chain.anchor..=chain.head` preserve unbroken
//!    `ramflux-router-wal-v2` `(directory_id, segment, previous)` parent links (`0` unintended
//!    incarnation rotations).
//! 2. Sparse unsettled live deliveries remaining in cold prefix segments are verified (length,
//!    CRC32, `(target_delivery_id, inbox_seq, envelope_id)` coordinates), tail-copied and
//!    `fsync`ed into the active tail segment before `chain.anchor` advances, and re-pointed in
//!    `RouterCore` via `demote_published_entry` so `WalSegmentPin` ownership transfers cleanly.
//! 3. Any segment still holding an active `WalSegmentPin` (e.g. an in-flight concurrent reader)
//!    stops the prefix advance before that segment and is never unlinked.
//! 4. Settled active `(replay_key, replay_expires_at)` tuples, `LocalDeliveryEnvelopeRecord`
//!    (`SenderAssignment`) rows, `issued_by_target` sequence watermarks, `incarnations`, and
//!    the new `Association` `chain.anchor` are committed atomically in a single `redb`
//!    `Durability::Immediate` transaction strictly BEFORE unindexing from `RouterWalState` or
//!    unlinking retired `.wal` files under `segment_file_gate.write()`.
//! 5. Compaction runs in small bounded prefix batches (`<= 8` segments per checkpoint commit +
//!    immediate unlink), keeping temporary disk overhead tiny and `ENOSPC`-safe even when free
//!    disk space is tight.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use redb::ReadableTable as _;

use super::{
    RouterWalDiskLocation, RouterWalLocalDelivery, RouterWalPayload, RouterWalPinnedEntry,
    RouterWalStore, WalBackedInboxEntry, durability_io, identity, read_router_wal_entry_cached,
    router_wal_existing_shard_roots, router_wal_segment_ids, router_wal_segment_path,
};
use crate::router_store::{
    LocalDeliveryEnvelopeRecord, expiry_index, incarnation, local_delivery_storage_key,
    sender_retry::SenderAssignment,
};
use crate::{
    NodeCoreError, ROUTER_LOCAL_DELIVERY_ENVELOPE_TABLE, ROUTER_REPLAY_TUPLE_TABLE, RouterRedbStore,
};

const ROUTER_WAL_RETAINED_CLOSED_SEGMENTS_ENV: &str = "RAMFLUX_ROUTER_WAL_RETAINED_CLOSED_SEGMENTS";
/// Default hot closed-segment tail kept per WAL directory (`2` closed + `1` active head).
pub const ROUTER_WAL_RETAINED_CLOSED_SEGMENTS_DEFAULT: usize = 2;
/// Maximum contiguous prefix segments compacted and unlinked per atomic `redb` checkpoint batch.
const ROUTER_WAL_COMPACT_BATCH_SEGMENTS: usize = 8;

#[derive(Clone)]
struct SettledCheckpointBatch {
    replay_tuples: Vec<(String, i64)>,
    local_deliveries: Vec<(RouterWalLocalDelivery, i64, Option<SenderAssignment>)>,
    retired_replay_keys: Vec<(String, RouterWalDiskLocation)>,
    issued_by_target: BTreeMap<String, u64>,
    incarnations: BTreeMap<String, String>,
}

struct LiveMigrationCandidate {
    pinned: RouterWalPinnedEntry,
    effective_replay_expires_at: i64,
    sender_assigned: bool,
}

struct WalDirectoryCompact<'a> {
    wal: &'a RouterWalStore,
    association: &'a identity::Association,
    shard_id: Option<usize>,
    directory: &'a Path,
    now: i64,
    retained_closed_segments: usize,
}

fn retained_closed_segments_config() -> usize {
    crate::environment::parsed::<usize>(ROUTER_WAL_RETAINED_CLOSED_SEGMENTS_ENV)
        .unwrap_or(ROUTER_WAL_RETAINED_CLOSED_SEGMENTS_DEFAULT)
}

impl RouterRedbStore {
    /// Compacts and truncates cold `ramflux-router-wal-v2` prefix segments using the configured
    /// retained closed-segment window, returning the number of unlinked `.wal` segment files.
    ///
    /// # Errors
    /// Returns storage, WAL integrity, or durability fence errors without advancing `chain.anchor`
    /// past unmigrated or corrupted data.
    pub fn compact_checkpointed_wal(&self, now: i64) -> Result<usize, NodeCoreError> {
        self.compact_checkpointed_wal_with_retained(now, retained_closed_segments_config())
    }

    /// Compacts cold `ramflux-router-wal-v2` prefix segments while keeping at most
    /// `retained_closed_segments` closed segments (plus the active `head` segment) per directory.
    ///
    /// # Errors
    /// Returns storage, WAL integrity, or durability fence errors.
    pub fn compact_checkpointed_wal_with_retained(
        &self,
        now: i64,
        retained_closed_segments: usize,
    ) -> Result<usize, NodeCoreError> {
        let Some(wal) = &self.submission_wal else {
            return Ok(0);
        };
        let Some(association) = &wal.association else {
            return Ok(0);
        };
        crate::fatal_durability::check()?;
        for cursor in self.load_incremental_cursor_states()? {
            wal.observe_settlement(&cursor)?;
        }
        {
            let mut state = wal.state.lock().map_err(identity::error)?;
            let _ = state.prune(now);
        }

        let roots = std::iter::once((None, wal.reader.root.clone())).chain(
            router_wal_existing_shard_roots(&wal.reader.root)?
                .into_iter()
                .map(|(shard_id, path)| (Some(shard_id), path)),
        );

        let mut total_unlinked = 0_usize;
        for (shard_id, directory) in roots {
            total_unlinked = total_unlinked.saturating_add(self.compact_wal_directory(
                &WalDirectoryCompact {
                    wal,
                    association,
                    shard_id,
                    directory: &directory,
                    now,
                    retained_closed_segments,
                },
            )?);
        }
        Ok(total_unlinked)
    }

    fn compact_wal_directory(
        &self,
        params: &WalDirectoryCompact<'_>,
    ) -> Result<usize, NodeCoreError> {
        let WalDirectoryCompact { wal, association, shard_id, directory, now, .. } = *params;
        let mut unlinked_in_dir =
            unlink_orphan_segments_below_anchor(wal, association, shard_id, directory)?;
        let bounded_eligible = plan_bounded_eligible_segments(params)?;
        if bounded_eligible.is_empty() {
            return Ok(unlinked_in_dir);
        }

        let (phase1_unlinked, remaining_start, phase1_halted) =
            compact_pure_settled_prefix(params, &bounded_eligible)?;
        unlinked_in_dir = unlinked_in_dir.saturating_add(phase1_unlinked);
        if phase1_halted {
            return Ok(unlinked_in_dir);
        }

        // Phase 2: Migrate sparse unsettled deliveries from remaining eligible cold segments in
        // bounded batches. If a tail-migration append encounters a recoverable error (such as
        // `ENOSPC`), commit and unlink any already-completed prefix segments in the current batch
        // and exit the compaction round cleanly without losing progress or tripping `SIGABRT`.
        let remaining_slice = bounded_eligible.get(remaining_start..).unwrap_or(&[]);
        for candidate_slice in remaining_slice.chunks(ROUTER_WAL_COMPACT_BATCH_SEGMENTS) {
            crate::fatal_durability::check()?;
            let Some((anchor, head)) = association.current_chain(directory)? else {
                break;
            };
            if candidate_slice.first().copied() != Some(anchor) {
                break;
            }

            let mut retirable_prefix = Vec::with_capacity(candidate_slice.len());
            let mut stop_after_prefix = false;
            for &seg_id in candidate_slice {
                if seg_id >= head {
                    stop_after_prefix = true;
                    break;
                }
                let has_live_before = {
                    let state = wal.state.lock().map_err(identity::error)?;
                    state.live_entry_count(shard_id, seg_id) > 0
                };
                if has_live_before
                    && let Err(err) =
                        self.migrate_live_entries_from_segment(wal, shard_id, seg_id, now)
                {
                    crate::fatal_durability::check()?;
                    tracing::warn!(
                        shard_id = ?shard_id,
                        segment_id = seg_id,
                        %err,
                        "router WAL live-entry migration deferred; preserving completed prefix"
                    );
                    stop_after_prefix = true;
                    break;
                }
                let pinned_or_live = {
                    let state = wal.state.lock().map_err(identity::error)?;
                    state.live_entry_count(shard_id, seg_id) > 0
                        || wal.reader.has_pinned_segment(shard_id, seg_id)
                };
                if pinned_or_live {
                    stop_after_prefix = true;
                    break;
                }
                retirable_prefix.push(seg_id);
            }

            if retirable_prefix.is_empty() {
                break;
            }
            let Some(batch_unlinked) =
                commit_and_unlink_retirable_prefix(params, &retirable_prefix, head)?
            else {
                break;
            };
            unlinked_in_dir = unlinked_in_dir.saturating_add(batch_unlinked);
            if stop_after_prefix
                || retirable_prefix.len() < candidate_slice.len()
                || batch_unlinked < retirable_prefix.len()
            {
                break;
            }
        }
        Ok(unlinked_in_dir)
    }

    fn migrate_live_entries_from_segment(
        &self,
        wal: &RouterWalStore,
        shard_id: Option<usize>,
        segment_id: u64,
        now: i64,
    ) -> Result<(), NodeCoreError> {
        let candidates = {
            let state = wal.state.lock().map_err(identity::error)?;
            let mut found = Vec::new();
            for pinned in state.entries_by_coord.values() {
                if pinned.disk_location.shard_id != shard_id
                    || pinned.disk_location.location.segment_id != segment_id
                {
                    continue;
                }
                if pinned.meta.retain_until <= now {
                    continue;
                }
                let indexed = state.submissions_by_replay_key.get(&pinned.replay_key);
                let effective_replay_expires_at = indexed.map_or(pinned.replay_expires_at, |rec| {
                    pinned.replay_expires_at.max(rec.replay_expires_at)
                });
                let sender_assigned = indexed.is_none_or(|rec| {
                    rec.local_delivery.is_none() || rec.sender_assignment.is_some()
                });
                found.push(LiveMigrationCandidate {
                    pinned: pinned.clone(),
                    effective_replay_expires_at,
                    sender_assigned,
                });
            }
            found
        };

        if candidates.is_empty() {
            return Ok(());
        }

        let mut loaded = Vec::with_capacity(candidates.len());
        {
            let _file_gate = wal.reader.segment_file_gate.read().map_err(identity::error)?;
            let mut files = BTreeMap::new();
            for candidate in candidates {
                let entry = read_router_wal_entry_cached(
                    &wal.reader.root,
                    &mut files,
                    &candidate.pinned.disk_location,
                    &candidate.pinned.meta,
                )?;
                loaded.push((candidate, entry));
            }
        }

        for (candidate, entry) in loaded {
            let coord =
                (candidate.pinned.meta.target_delivery_id.clone(), candidate.pinned.meta.inbox_seq);
            let still_unsettled = {
                let state = wal.state.lock().map_err(identity::error)?;
                state
                    .entries_by_coord
                    .get(&coord)
                    .is_some_and(|cur| cur.disk_location == candidate.pinned.disk_location)
            };
            if !still_unsettled {
                continue;
            }
            let expected_meta = candidate.pinned.meta.clone();
            let old_location = candidate.pinned.disk_location.clone();
            let (new_shard, new_loc) = wal.writer.append_compacted_in_exact_shard(
                shard_id,
                RouterWalPayload::Submission {
                    replay_key: candidate.pinned.replay_key,
                    replay_expires_at: candidate.effective_replay_expires_at,
                    entry: Some(Box::new(entry)),
                    accepted_at: candidate.pinned.accepted_at,
                    local_delivery: candidate.pinned.local_delivery,
                },
                candidate.sender_assigned,
                old_location,
            )?;
            let backed = WalBackedInboxEntry::new(
                &wal.reader,
                RouterWalDiskLocation { shard_id: Some(new_shard), location: new_loc },
                expected_meta,
            );
            self.demote_published_entry(backed);
        }
        Ok(())
    }
}

fn plan_bounded_eligible_segments(
    params: &WalDirectoryCompact<'_>,
) -> Result<Vec<u64>, NodeCoreError> {
    let WalDirectoryCompact {
        wal, association, shard_id, directory, retained_closed_segments, ..
    } = *params;
    // Snapshot the pre-sweep `(initial_anchor, initial_head)` horizon once so any new tail
    // segments rolled while migrating sparse unsettled entries are never re-compacted in a
    // conveyor-belt loop during the same sweep.
    let Some((initial_anchor, initial_head)) = association.current_chain(directory)? else {
        return Ok(Vec::new());
    };
    let mut pre_sweep_ids = router_wal_segment_ids(directory)?;
    pre_sweep_ids.retain(|id| *id >= initial_anchor && *id <= initial_head);
    pre_sweep_ids.sort_unstable();
    if pre_sweep_ids.len() <= retained_closed_segments.saturating_add(1) {
        return Ok(Vec::new());
    }
    if pre_sweep_ids.first().copied() != Some(initial_anchor)
        || pre_sweep_ids.last().copied() != Some(initial_head)
    {
        return Ok(Vec::new());
    }
    let closed_count = pre_sweep_ids.len().saturating_sub(1);
    let eligible_count = closed_count.saturating_sub(retained_closed_segments);
    if eligible_count == 0 {
        return Ok(Vec::new());
    }
    let Some(eligible_slice) = pre_sweep_ids.get(..eligible_count) else {
        return Ok(Vec::new());
    };
    let eligible_ids = eligible_slice.to_vec();

    // Anti-churn guard: migrate sparse unsettled rows only while settled segments remain trapped
    // behind them; leave any trailing pure-unsettled suffix untouched across periodic sweeps.
    let last_segment_with_settled = {
        let state = wal.state.lock().map_err(identity::error)?;
        eligible_ids
            .iter()
            .copied()
            .rfind(|&seg_id| state.segment_has_settled_records(shard_id, seg_id))
    };
    let Some(compact_through_seg) = last_segment_with_settled else {
        return Ok(Vec::new());
    };
    Ok(eligible_ids.into_iter().take_while(|&seg_id| seg_id <= compact_through_seg).collect())
}

/// Phase 1 (`ENOSPC`-safe zero-append prefix truncation): checkpoints and unlinks any contiguous
/// leading pure-settled prefix (`live_entry_count == 0` and unpinned) strictly BEFORE attempting
/// any WAL tail-migration append. Returns `(unlinked_count, next_index, halted)`.
fn compact_pure_settled_prefix(
    params: &WalDirectoryCompact<'_>,
    bounded_eligible: &[u64],
) -> Result<(usize, usize, bool), NodeCoreError> {
    let WalDirectoryCompact { wal, association, shard_id, directory, .. } = *params;
    let mut unlinked = 0_usize;
    let mut remaining_start = 0_usize;
    while let Some(slice) = bounded_eligible.get(remaining_start..).filter(|s| !s.is_empty()) {
        crate::fatal_durability::check()?;
        let Some((anchor, head)) = association.current_chain(directory)? else {
            return Ok((unlinked, remaining_start, true));
        };
        if slice.first().copied() != Some(anchor) {
            break;
        }
        let max_batch = slice.len().min(ROUTER_WAL_COMPACT_BATCH_SEGMENTS);
        let mut pure_settled_prefix = Vec::with_capacity(max_batch);
        {
            let state = wal.state.lock().map_err(identity::error)?;
            for seg_id in slice.iter().copied().take(max_batch) {
                if seg_id >= head
                    || state.live_entry_count(shard_id, seg_id) > 0
                    || wal.reader.has_pinned_segment(shard_id, seg_id)
                {
                    break;
                }
                pure_settled_prefix.push(seg_id);
            }
        }
        if pure_settled_prefix.is_empty() {
            break;
        }
        let Some(batch_unlinked) =
            commit_and_unlink_retirable_prefix(params, &pure_settled_prefix, head)?
        else {
            return Ok((unlinked, remaining_start, true));
        };
        unlinked = unlinked.saturating_add(batch_unlinked);
        if batch_unlinked < pure_settled_prefix.len() {
            return Ok((unlinked, remaining_start, true));
        }
        remaining_start = remaining_start.saturating_add(pure_settled_prefix.len());
        if pure_settled_prefix.len() < max_batch {
            break;
        }
    }
    Ok((unlinked, remaining_start, false))
}

fn commit_and_unlink_retirable_prefix(
    params: &WalDirectoryCompact<'_>,
    retirable_prefix: &[u64],
    head_ceiling: u64,
) -> Result<Option<usize>, NodeCoreError> {
    let WalDirectoryCompact { wal, association, shard_id, directory, now, .. } = *params;
    let Some(&retired_last) = retirable_prefix.last() else {
        return Ok(None);
    };
    let current_head =
        association.current_chain(directory)?.map_or(head_ceiling, |(_, h)| h.max(head_ceiling));
    let mut current_ids = router_wal_segment_ids(directory)?;
    current_ids.sort_unstable();
    let Some(new_anchor) =
        current_ids.into_iter().find(|&id| id > retired_last && id <= current_head)
    else {
        return Ok(None);
    };
    let Some(checkpoint_batch) =
        snapshot_settled_segment_metadata(wal, shard_id, retirable_prefix, now)?
    else {
        return Ok(None);
    };
    let committed = association.checkpoint_retire_through(
        directory,
        retired_last,
        new_anchor,
        |txn, assoc_ids| write_settled_wal_checkpoint(txn, &checkpoint_batch, assoc_ids),
    )?;
    if !committed {
        return Ok(None);
    }
    unindex_checkpointed_replays(wal, &checkpoint_batch.retired_replay_keys)?;
    let batch_unlinked = unlink_retired_segments(wal, shard_id, directory, retirable_prefix)?;
    Ok(Some(batch_unlinked))
}

fn state_has_live_entries_in_segment(
    state: &super::RouterWalState,
    shard_id: Option<usize>,
    segment_id: u64,
) -> bool {
    state.live_entry_count(shard_id, segment_id) > 0
}

fn snapshot_settled_segment_metadata(
    wal: &RouterWalStore,
    shard_id: Option<usize>,
    retirable_prefix: &[u64],
    now: i64,
) -> Result<Option<SettledCheckpointBatch>, NodeCoreError> {
    let segment_set: BTreeSet<u64> = retirable_prefix.iter().copied().collect();
    for &seg_id in &segment_set {
        if wal.reader.has_pinned_segment(shard_id, seg_id) {
            return Ok(None);
        }
    }
    let state = wal.state.lock().map_err(identity::error)?;
    for &seg_id in &segment_set {
        if state_has_live_entries_in_segment(&state, shard_id, seg_id)
            || wal.reader.has_pinned_segment(shard_id, seg_id)
        {
            return Ok(None);
        }
    }

    let mut replay_tuples = Vec::new();
    let mut local_deliveries = Vec::new();
    let mut retired_replay_keys = Vec::new();
    for record in state.submissions_by_replay_key.values() {
        if record.disk_location.shard_id != shard_id
            || !segment_set.contains(&record.disk_location.location.segment_id)
        {
            continue;
        }
        retired_replay_keys.push((record.replay_key.clone(), record.disk_location.clone()));
        if record.replay_expires_at >= now {
            replay_tuples.push((record.replay_key.clone(), record.replay_expires_at));
        }
        if record.replay_expires_at > now
            && let Some(delivery) = &record.local_delivery
        {
            local_deliveries.push((
                delivery.clone(),
                record.replay_expires_at,
                record.sender_assignment.clone(),
            ));
        }
    }

    Ok(Some(SettledCheckpointBatch {
        replay_tuples,
        local_deliveries,
        retired_replay_keys,
        issued_by_target: state.issued_by_target.clone(),
        incarnations: state.incarnations.clone(),
    }))
}

fn write_settled_wal_checkpoint(
    txn: &redb::WriteTransaction,
    batch: &SettledCheckpointBatch,
    assoc_ids: &BTreeMap<String, String>,
) -> Result<(), NodeCoreError> {
    for (target, &issued) in &batch.issued_by_target {
        if let Some(id) = batch.incarnations.get(target).or_else(|| assoc_ids.get(target)) {
            incarnation::set_cursor(txn, target, issued, id, false)?;
        }
    }

    if !batch.replay_tuples.is_empty() {
        let mut updates = Vec::with_capacity(batch.replay_tuples.len());
        {
            let mut replay_table = txn
                .open_table(ROUTER_REPLAY_TUPLE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            for (replay_key, expires_at) in &batch.replay_tuples {
                crate::replay_guard::key_format::require_current_key(replay_key)?;
                let existing = replay_table
                    .get(replay_key.as_str())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?
                    .map(|val| {
                        serde_json::from_slice::<i64>(val.value())
                            .map_err(|err| NodeCoreError::SnapshotSerialization(err.to_string()))
                    })
                    .transpose()?;
                let merged_expires = existing.map_or(*expires_at, |old| old.max(*expires_at));
                if existing != Some(merged_expires) {
                    let bytes = serde_json::to_vec(&merged_expires)
                        .map_err(|err| NodeCoreError::SnapshotSerialization(err.to_string()))?;
                    replay_table
                        .insert(replay_key.as_str(), bytes.as_slice())
                        .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                    updates.push((replay_key.as_str(), merged_expires));
                }
            }
        }
        for (replay_key, merged_expires) in updates {
            expiry_index::index_replay_row(txn, replay_key, merged_expires)?;
        }
    }

    if !batch.local_deliveries.is_empty() {
        let mut indexed_keys = Vec::with_capacity(batch.local_deliveries.len());
        {
            let mut table = txn
                .open_table(ROUTER_LOCAL_DELIVERY_ENVELOPE_TABLE)
                .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
            for (delivery, expires_at, assignment) in &batch.local_deliveries {
                let key = local_delivery_storage_key(
                    &delivery.sender_root_commitment,
                    &delivery.envelope_id,
                    &delivery.target_delivery_id,
                );
                let existing = table
                    .get(key.as_str())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?
                    .map(|val| {
                        serde_json::from_slice::<LocalDeliveryEnvelopeRecord>(val.value())
                            .map_err(|err| NodeCoreError::SnapshotSerialization(err.to_string()))
                    })
                    .transpose()?;
                // Preserve any existing constrained `retain_until` in redb if already present.
                let merged = match existing {
                    Some(record) => {
                        let next_expires = record.expires_at.max(*expires_at);
                        let next_assignment =
                            record.assignment.clone().or_else(|| assignment.clone());
                        if record.expires_at == next_expires && record.assignment == next_assignment
                        {
                            continue;
                        }
                        LocalDeliveryEnvelopeRecord {
                            target_delivery_id: delivery.target_delivery_id.clone(),
                            expires_at: next_expires,
                            assignment: next_assignment,
                        }
                    }
                    None => LocalDeliveryEnvelopeRecord {
                        target_delivery_id: delivery.target_delivery_id.clone(),
                        expires_at: *expires_at,
                        assignment: assignment.clone(),
                    },
                };
                let bytes = serde_json::to_vec(&merged)
                    .map_err(|err| NodeCoreError::SnapshotSerialization(err.to_string()))?;
                table
                    .insert(key.as_str(), bytes.as_slice())
                    .map_err(|source| NodeCoreError::Redb(source.to_string()))?;
                indexed_keys.push((key, merged.expires_at));
            }
        }
        for (key, expires_at) in indexed_keys {
            expiry_index::index_local_delivery_row(txn, &key, expires_at)?;
        }
    }

    Ok(())
}

fn unindex_checkpointed_replays(
    wal: &RouterWalStore,
    retired_replay_keys: &[(String, RouterWalDiskLocation)],
) -> Result<(), NodeCoreError> {
    if retired_replay_keys.is_empty() {
        return Ok(());
    }
    let mut state = wal.state.lock().map_err(identity::error)?;
    for (replay_key, expected_loc) in retired_replay_keys {
        let matches = state
            .submissions_by_replay_key
            .get(replay_key)
            .is_some_and(|cur| &cur.disk_location == expected_loc);
        if matches && let Some(removed) = state.submissions_by_replay_key.remove(replay_key) {
            state.unindex_replay(&removed);
        }
    }
    Ok(())
}

fn unlink_orphan_segments_below_anchor(
    wal: &RouterWalStore,
    association: &identity::Association,
    shard_id: Option<usize>,
    directory: &Path,
) -> Result<usize, NodeCoreError> {
    let Some((anchor, _head)) = association.current_chain(directory)? else {
        return Ok(0);
    };
    let mut orphan_ids = router_wal_segment_ids(directory)?;
    orphan_ids.retain(|id| *id < anchor);
    orphan_ids.sort_unstable();
    if orphan_ids.is_empty() {
        return Ok(0);
    }
    unlink_retired_segments(wal, shard_id, directory, &orphan_ids)
}

fn unlink_retired_segments(
    wal: &RouterWalStore,
    shard_id: Option<usize>,
    directory: &Path,
    segment_ids: &[u64],
) -> Result<usize, NodeCoreError> {
    let mut unlinked = 0_usize;
    for &seg_id in segment_ids {
        let path = router_wal_segment_path(directory, seg_id);
        let removed_one = {
            let _file_gate = wal.reader.segment_file_gate.write().map_err(identity::error)?;
            let still_referenced = {
                let state = wal.state.lock().map_err(identity::error)?;
                state.has_segment_records(shard_id, seg_id)
                    || wal.reader.has_pinned_segment(shard_id, seg_id)
            };
            if still_referenced {
                false
            } else {
                match fs::remove_file(&path) {
                    Ok(()) => true,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                    Err(err) => return Err(identity::error(err)),
                }
            }
        };
        if removed_one {
            unlinked = unlinked.saturating_add(1);
        }
    }
    if unlinked > 0 {
        durability_io::sync_dir(directory).map_err(identity::error)?;
    }
    Ok(unlinked)
}

#[cfg(test)]
#[path = "compaction_tests.rs"]
mod compaction_tests;
