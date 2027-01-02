// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use crate::{InboxEntry, NodeCoreError, durability_io};

pub(crate) mod compaction;
mod compaction_io;
#[cfg(test)]
mod durability_tests;
#[cfg(test)]
pub(crate) mod fatal_tests;
pub(crate) mod identity;
#[cfg(test)]
pub(crate) mod identity_tests;
#[cfg(test)]
mod maintenance_tests;
#[cfg(test)]
mod segment_tests;
#[cfg(test)]
mod startup_tests;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const ROUTER_WAL_SEGMENT_BYTES_ENV: &str = "RAMFLUX_ROUTER_WAL_SEGMENT_BYTES";
const ROUTER_WAL_SEGMENT_BYTES_DEFAULT: u64 = 64 * 1024 * 1024;
const ROUTER_WAL_BATCH_MAX_ENV: &str = "RAMFLUX_ROUTER_WAL_BATCH_MAX";
const ROUTER_WAL_BATCH_MAX_DEFAULT: usize = 256;
const ROUTER_WAL_COMMIT_WINDOW_US_ENV: &str = "RAMFLUX_ROUTER_WAL_COMMIT_WINDOW_US";
const ROUTER_WAL_COMMIT_WINDOW_US_DEFAULT: u64 = 0;
const ROUTER_WAL_QUEUE_CAPACITY_ENV: &str = "RAMFLUX_ROUTER_WAL_QUEUE_CAPACITY";
const ROUTER_WAL_QUEUE_CAPACITY_DEFAULT: usize = 65_536;
const ROUTER_WAL_SHARDS_ENV: &str = "RAMFLUX_ROUTER_WAL_SHARDS";
const ROUTER_WAL_PIPELINE_ENV: &str = "RAMFLUX_ROUTER_WAL_PIPELINE";
const ROUTER_WAL_SHARD_DIR_PREFIX: &str = "router-wal-shard-";
const ROUTER_WAL_MAGIC: &[u8] = b"ramflux-router-wal-v1\n";
/// Extra time after the retention window before a closed segment is unlinked: one roll
/// interval plus the 30-second sweep, so recovered watermarks are checkpointed first.
const ROUTER_WAL_RETIRE_MARGIN_SECONDS: u64 = 3_600 + 30;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouterWalRecordLocation {
    pub segment_id: u64,
    pub offset: u64,
    pub len: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum RouterWalPayload {
    Submission {
        replay_key: String,
        replay_expires_at: i64,
        entry: Option<Box<InboxEntry>>,
        /// Server acceptance time; absent in records written before deadlines were logged.
        accepted_at: Option<i64>,
        local_delivery: Option<RouterWalLocalDelivery>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RouterWalLocalDelivery {
    pub sender_root_commitment: String,
    pub envelope_id: String,
    pub target_delivery_id: String,
}

/// Postcard encodes the variant index, so new record shapes are appended, never edited.
#[derive(Deserialize, Serialize)]
enum StoredRouterWalPayload {
    Submission {
        replay_key: String,
        replay_expires_at: i64,
        entry: Option<Box<StoredRouterWalInboxEntry>>,
    },
    SubmissionAccepted {
        replay_key: String,
        replay_expires_at: i64,
        accepted_at: i64,
        entry: Option<Box<StoredRouterWalInboxEntry>>,
    },
    SubmissionClassified {
        replay_key: String,
        replay_expires_at: i64,
        accepted_at: i64,
        entry: Option<Box<StoredRouterWalInboxEntry>>,
        local_delivery: RouterWalLocalDelivery,
    },
    Incarnated {
        incarnation_id: String,
        payload: Box<StoredRouterWalPayload>,
    },
    /// New classified receipts carry a complete sender assignment; older variants keep legacy replay.
    SenderAssigned {
        payload: Box<StoredRouterWalPayload>,
    },
}

#[derive(Deserialize, Serialize)]
struct StoredRouterWalInboxEntry {
    inbox_seq: u64,
    target_delivery_id: String,
    envelope: StoredRouterWalEnvelope,
}

#[derive(Deserialize, Serialize)]
struct StoredRouterWalEnvelope {
    schema: String,
    version: u32,
    domain: String,
    ext_json: Option<Vec<u8>>,
    signed: ramflux_protocol::SignedFields,
    envelope_id: String,
    source_principal_id: String,
    source_device_id: String,
    target_delivery_id: String,
    routing_set_id: Option<String>,
    delivery_class: ramflux_protocol::DeliveryClass,
    priority: ramflux_protocol::Priority,
    ttl: u32,
    created_at: i64,
    encrypted_payload: String,
    payload_hash: String,
    #[serde(default)]
    delivery_mode: Option<String>,
    #[serde(default)]
    collapse_tag: Option<String>,
    #[serde(default)]
    report_commitment: Option<String>,
}

impl StoredRouterWalPayload {
    fn sender_assigned(&self) -> bool {
        match self {
            Self::SenderAssigned { .. } => true,
            Self::Incarnated { payload, .. } => payload.sender_assigned(),
            _ => false,
        }
    }

    fn validate_persisted_format(&self) -> Result<(), NodeCoreError> {
        match self {
            Self::Incarnated { payload, .. } | Self::SenderAssigned { payload } => {
                payload.validate_persisted_format()
            }
            Self::Submission { .. } => {
                Err(NodeCoreError::UnsupportedPersistedFormat("router WAL acceptance time"))
            }
            Self::SubmissionAccepted { replay_key, .. }
            | Self::SubmissionClassified { replay_key, .. } => {
                crate::replay_guard::key_format::require_current_key(replay_key)
            }
        }
    }
}

impl TryFrom<&RouterWalPayload> for StoredRouterWalPayload {
    type Error = NodeCoreError;

    fn try_from(payload: &RouterWalPayload) -> Result<Self, Self::Error> {
        match payload {
            RouterWalPayload::Submission {
                replay_key,
                replay_expires_at,
                entry,
                accepted_at,
                local_delivery,
            } => {
                let entry = entry
                    .as_ref()
                    .map(|entry| StoredRouterWalInboxEntry::try_from(entry.as_ref()))
                    .transpose()?
                    .map(Box::new);
                let stored = match (accepted_at, local_delivery) {
                    (Some(accepted_at), Some(local_delivery)) => Self::SubmissionClassified {
                        replay_key: replay_key.clone(),
                        replay_expires_at: *replay_expires_at,
                        accepted_at: *accepted_at,
                        entry,
                        local_delivery: local_delivery.clone(),
                    },
                    (Some(accepted_at), None) => Self::SubmissionAccepted {
                        replay_key: replay_key.clone(),
                        replay_expires_at: *replay_expires_at,
                        accepted_at: *accepted_at,
                        entry,
                    },
                    (None, _) => {
                        return Err(NodeCoreError::UnsupportedPersistedFormat(
                            "router WAL acceptance time",
                        ));
                    }
                };
                Ok(if local_delivery.is_some() {
                    Self::SenderAssigned { payload: Box::new(stored) }
                } else {
                    stored
                })
            }
        }
    }
}

impl TryFrom<StoredRouterWalPayload> for RouterWalPayload {
    type Error = NodeCoreError;

    fn try_from(payload: StoredRouterWalPayload) -> Result<Self, Self::Error> {
        match payload {
            StoredRouterWalPayload::Incarnated { payload, .. } => (*payload).try_into(),
            StoredRouterWalPayload::SenderAssigned { payload } => {
                if !matches!(*payload, StoredRouterWalPayload::SubmissionClassified { .. }) {
                    return Err(identity::error("invalid sender assignment WAL wrapper"));
                }
                (*payload).try_into()
            }
            StoredRouterWalPayload::Submission { .. } => {
                Err(NodeCoreError::UnsupportedPersistedFormat("router WAL acceptance time"))
            }
            StoredRouterWalPayload::SubmissionAccepted {
                replay_key,
                replay_expires_at,
                accepted_at,
                entry,
            } => {
                crate::replay_guard::key_format::require_current_key(&replay_key)?;
                Ok(Self::Submission {
                    replay_key,
                    replay_expires_at,
                    entry: entry
                        .map(|entry| InboxEntry::try_from(*entry))
                        .transpose()?
                        .map(Box::new),
                    accepted_at: Some(accepted_at),
                    local_delivery: None,
                })
            }
            StoredRouterWalPayload::SubmissionClassified {
                replay_key,
                replay_expires_at,
                accepted_at,
                entry,
                local_delivery,
            } => {
                crate::replay_guard::key_format::require_current_key(&replay_key)?;
                Ok(Self::Submission {
                    replay_key,
                    replay_expires_at,
                    entry: entry
                        .map(|entry| InboxEntry::try_from(*entry))
                        .transpose()?
                        .map(Box::new),
                    accepted_at: Some(accepted_at),
                    local_delivery: Some(local_delivery),
                })
            }
        }
    }
}

impl TryFrom<&InboxEntry> for StoredRouterWalInboxEntry {
    type Error = NodeCoreError;

    fn try_from(entry: &InboxEntry) -> Result<Self, Self::Error> {
        Ok(Self {
            inbox_seq: entry.inbox_seq,
            target_delivery_id: entry.target_delivery_id.clone(),
            envelope: StoredRouterWalEnvelope::try_from(&entry.envelope)?,
        })
    }
}

impl TryFrom<StoredRouterWalInboxEntry> for InboxEntry {
    type Error = NodeCoreError;

    fn try_from(entry: StoredRouterWalInboxEntry) -> Result<Self, Self::Error> {
        Ok(Self {
            inbox_seq: entry.inbox_seq,
            target_delivery_id: entry.target_delivery_id,
            envelope: entry.envelope.try_into()?,
        })
    }
}

impl TryFrom<&ramflux_protocol::Envelope> for StoredRouterWalEnvelope {
    type Error = NodeCoreError;

    fn try_from(envelope: &ramflux_protocol::Envelope) -> Result<Self, Self::Error> {
        let ext_json = if envelope.ext.ext.is_empty() {
            None
        } else {
            Some(
                serde_json::to_vec(&envelope.ext.ext)
                    .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?,
            )
        };
        Ok(Self {
            schema: envelope.schema.clone(),
            version: envelope.version,
            domain: envelope.domain.clone(),
            ext_json,
            signed: envelope.signed.clone(),
            envelope_id: envelope.envelope_id.clone(),
            source_principal_id: envelope.source_principal_id.clone(),
            source_device_id: envelope.source_device_id.clone(),
            target_delivery_id: envelope.target_delivery_id.clone(),
            routing_set_id: envelope.routing_set_id.clone(),
            delivery_class: envelope.delivery_class.clone(),
            priority: envelope.priority.clone(),
            ttl: envelope.ttl,
            created_at: envelope.created_at,
            encrypted_payload: envelope.encrypted_payload.clone(),
            payload_hash: envelope.payload_hash.clone(),
            delivery_mode: envelope.delivery_mode.clone(),
            collapse_tag: envelope.collapse_tag.clone(),
            report_commitment: envelope.report_commitment.clone(),
        })
    }
}

impl TryFrom<StoredRouterWalEnvelope> for ramflux_protocol::Envelope {
    type Error = NodeCoreError;

    fn try_from(envelope: StoredRouterWalEnvelope) -> Result<Self, Self::Error> {
        let ext = match envelope.ext_json {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?,
            None => std::collections::BTreeMap::new(),
        };
        Ok(Self {
            schema: envelope.schema,
            version: envelope.version,
            domain: envelope.domain,
            ext: ramflux_protocol::Ext { ext },
            signed: envelope.signed,
            envelope_id: envelope.envelope_id,
            source_principal_id: envelope.source_principal_id,
            source_device_id: envelope.source_device_id,
            target_delivery_id: envelope.target_delivery_id,
            routing_set_id: envelope.routing_set_id,
            delivery_class: envelope.delivery_class,
            priority: envelope.priority,
            ttl: envelope.ttl,
            created_at: envelope.created_at,
            encrypted_payload: envelope.encrypted_payload,
            payload_hash: envelope.payload_hash,
            delivery_mode: envelope.delivery_mode,
            collapse_tag: envelope.collapse_tag,
            report_commitment: envelope.report_commitment,
        })
    }
}

#[derive(Clone, Debug)]
pub struct RouterWalSubmissionRecord {
    pub replay_key: String,
    pub replay_expires_at: i64,
    pub entry: Option<InboxEntry>,
    pub accepted_at: Option<i64>,
    pub local_delivery: Option<RouterWalLocalDelivery>,
    pub location: RouterWalRecordLocation,
}

impl RouterWalSubmissionRecord {
    /// Server retention deadline of the logged delivery (the envelope expiry for old records).
    #[must_use]
    pub fn retain_until(&self) -> i64 {
        self.entry.as_ref().map_or(self.replay_expires_at, |entry| {
            self.accepted_at.map_or_else(
                || i64::MIN,
                |accepted_at| crate::inbox_retain_until(&entry.envelope, accepted_at),
            )
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RouterWalDiskLocation {
    pub(crate) shard_id: Option<usize>,
    pub(crate) location: RouterWalRecordLocation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RouterWalEntryMeta {
    pub(crate) inbox_seq: u64,
    pub(crate) target_delivery_id: String,
    pub(crate) envelope_id: String,
    pub(crate) retain_until: i64,
}

pub(crate) struct RouterWalEntryReader {
    pub(crate) root: PathBuf,
    pub(crate) segment_file_gate: std::sync::RwLock<()>,
    pinned_segments: Mutex<BTreeMap<(Option<usize>, u64), usize>>,
}

impl RouterWalEntryReader {
    pub(crate) fn new(root: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            root,
            segment_file_gate: std::sync::RwLock::new(()),
            pinned_segments: Mutex::new(BTreeMap::new()),
        })
    }

    pub(crate) fn pin_segment(
        self: &Arc<Self>,
        shard_id: Option<usize>,
        segment_id: u64,
    ) -> Arc<WalSegmentPin> {
        let key = (shard_id, segment_id);
        let mut pinned =
            self.pinned_segments.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = pinned.entry(key).or_default();
        *count = count.saturating_add(1);
        drop(pinned);
        Arc::new(WalSegmentPin { reader: Arc::clone(self), key })
    }

    pub(crate) fn has_pinned_segment(&self, shard_id: Option<usize>, segment_id: u64) -> bool {
        self.pinned_segments
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(shard_id, segment_id))
            .is_some_and(|count| *count > 0)
    }
}

impl std::fmt::Debug for RouterWalEntryReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouterWalEntryReader").field("root", &self.root).finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub(crate) struct WalSegmentPin {
    reader: Arc<RouterWalEntryReader>,
    key: (Option<usize>, u64),
}

impl Drop for WalSegmentPin {
    fn drop(&mut self) {
        let mut pinned =
            self.reader.pinned_segments.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = pinned.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                pinned.remove(&self.key);
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct RouterWalFileCache {
    files: BTreeMap<(PathBuf, Option<usize>, u64), File>,
}

#[derive(Clone, Debug)]
pub(crate) struct WalBackedInboxEntry {
    reader: Arc<RouterWalEntryReader>,
    pin: Arc<WalSegmentPin>,
    disk_location: RouterWalDiskLocation,
    expected: RouterWalEntryMeta,
}

impl WalBackedInboxEntry {
    pub(crate) fn new(
        reader: &Arc<RouterWalEntryReader>,
        disk_location: RouterWalDiskLocation,
        expected: RouterWalEntryMeta,
    ) -> Self {
        let pin = reader.pin_segment(disk_location.shard_id, disk_location.location.segment_id);
        Self { reader: Arc::clone(reader), pin, disk_location, expected }
    }

    #[must_use]
    pub(crate) fn meta(&self) -> &RouterWalEntryMeta {
        &self.expected
    }

    #[must_use]
    pub(crate) fn record_byte_len(&self) -> u64 {
        u64::from(self.disk_location.location.len)
    }

    pub(crate) fn load(&self) -> Result<InboxEntry, NodeCoreError> {
        let mut cache = RouterWalFileCache::default();
        self.load_cached(&mut cache)
    }

    pub(crate) fn load_cached(
        &self,
        cache: &mut RouterWalFileCache,
    ) -> Result<InboxEntry, NodeCoreError> {
        debug_assert_eq!(
            self.pin.key,
            (self.disk_location.shard_id, self.disk_location.location.segment_id)
        );
        let _file_gate = self.reader.segment_file_gate.read().map_err(identity::error)?;
        read_router_wal_entry_from_reader_cache(
            &self.reader.root,
            &mut cache.files,
            &self.disk_location,
            &self.expected,
        )
    }
}

#[derive(Clone, Debug)]
struct RouterWalIndexedSubmission {
    replay_key: String,
    replay_expires_at: i64,
    logged_entry_meta: Option<RouterWalEntryMeta>,
    accepted_at: Option<i64>,
    local_delivery: Option<RouterWalLocalDelivery>,
    disk_location: RouterWalDiskLocation,
    sender_assignment: Option<crate::router_store::sender_retry::SenderAssignment>,
    /// `true` once this submission's inbox entry is settled (or had no entry) at `disk_location`.
    settled_in_segment: bool,
}

#[derive(Clone, Debug)]
struct RouterWalPinnedEntry {
    replay_key: String,
    replay_expires_at: i64,
    meta: RouterWalEntryMeta,
    accepted_at: Option<i64>,
    local_delivery: Option<RouterWalLocalDelivery>,
    disk_location: RouterWalDiskLocation,
}

#[derive(Clone, Debug, Default)]
struct RouterWalState {
    #[cfg(test)]
    ack_pause: Arc<Mutex<Option<acknowledgement_test::Pause>>>,
    submissions_by_replay_key: BTreeMap<String, RouterWalIndexedSubmission>,
    entries_by_coord: BTreeMap<(String, u64), RouterWalPinnedEntry>,
    submissions_by_target: BTreeMap<String, BTreeSet<u64>>,
    segment_live_entry_counts: BTreeMap<(Option<usize>, u64), usize>,
    segment_replay_counts: BTreeMap<(Option<usize>, u64), usize>,
    segment_settled_replay_counts: BTreeMap<(Option<usize>, u64), usize>,
    local_delivery_by_sender_envelope:
        HashMap<String, HashMap<(String, String), RouterWalLocalDeliveryIndex>>,
    /// Highest sequence ever logged per mailbox, including records that later expired.
    issued_by_target: BTreeMap<String, u64>,
    incarnations: BTreeMap<String, String>,
    incarnation_conflict: bool,
    replay_due: BTreeSet<(i64, String)>,
    entry_due: BTreeSet<(i64, String, u64)>,
}

#[derive(Clone, Debug)]
struct RouterWalLocalDeliveryIndex {
    replay_key: String,
    target_delivery_id: String,
    replay_expires_at: i64,
    assignment: Option<crate::router_store::sender_retry::SenderAssignment>,
}

impl RouterWalState {
    #[cfg(test)]
    fn apply(&mut self, payload: RouterWalPayload, location: RouterWalRecordLocation) {
        self.apply_in_shard(payload, None, location, true);
    }

    #[cfg(test)]
    fn apply_with_sender_assignment(
        &mut self,
        payload: RouterWalPayload,
        location: RouterWalRecordLocation,
        sender_assigned: bool,
    ) {
        self.apply_in_shard(payload, None, location, sender_assigned);
    }

    fn apply_in_shard(
        &mut self,
        payload: RouterWalPayload,
        shard_id: Option<usize>,
        location: RouterWalRecordLocation,
        sender_assigned: bool,
    ) {
        match payload {
            RouterWalPayload::Submission {
                replay_key,
                replay_expires_at,
                entry,
                accepted_at,
                local_delivery,
            } => {
                let mut entry_meta = None;
                let mut sender_assignment = None;
                if let Some(entry) = entry.as_ref() {
                    let issued =
                        self.issued_by_target.entry(entry.target_delivery_id.clone()).or_default();
                    *issued = (*issued).max(entry.inbox_seq);
                    let retain_until = accepted_at.map_or(i64::MIN, |accepted_at| {
                        crate::inbox_retain_until(&entry.envelope, accepted_at)
                    });
                    if local_delivery.is_some() && sender_assigned {
                        sender_assignment = self
                            .incarnations
                            .get(&entry.target_delivery_id)
                            .map(|id| {
                                crate::router_store::sender_retry::SenderAssignment::new(
                                    entry,
                                    id.clone(),
                                    retain_until,
                                )
                            })
                            .transpose()
                            .unwrap_or_else(|_| {
                                crate::fatal_durability::fence(false);
                                None
                            });
                    }
                    entry_meta = Some(RouterWalEntryMeta {
                        inbox_seq: entry.inbox_seq,
                        target_delivery_id: entry.target_delivery_id.clone(),
                        envelope_id: entry.envelope.envelope_id.clone(),
                        retain_until,
                    });
                }
                drop(entry);
                let disk_location = RouterWalDiskLocation { shard_id, location };
                if let Some(meta) = entry_meta.clone() {
                    let pinned = RouterWalPinnedEntry {
                        replay_key: replay_key.clone(),
                        replay_expires_at,
                        meta,
                        accepted_at,
                        local_delivery: local_delivery.clone(),
                        disk_location: disk_location.clone(),
                    };
                    self.insert_pinned_entry(pinned);
                }
                let settled_in_segment = !entry_meta.as_ref().is_some_and(|meta| {
                    self.entries_by_coord
                        .get(&(meta.target_delivery_id.clone(), meta.inbox_seq))
                        .is_some_and(|pinned| pinned.disk_location == disk_location)
                });
                let record = RouterWalIndexedSubmission {
                    replay_key: replay_key.clone(),
                    replay_expires_at,
                    logged_entry_meta: entry_meta,
                    accepted_at,
                    local_delivery,
                    disk_location,
                    sender_assignment,
                    settled_in_segment,
                };
                if let Some(previous) = self.submissions_by_replay_key.remove(&replay_key) {
                    self.unindex_replay(&previous);
                }
                self.index_replay(&record);
                self.submissions_by_replay_key.insert(replay_key, record);
            }
        }
    }

    fn apply_compacted_in_shard(
        &mut self,
        payload: RouterWalPayload,
        shard_id: Option<usize>,
        location: RouterWalRecordLocation,
        sender_assigned: bool,
        old_location: &RouterWalDiskLocation,
    ) {
        match payload {
            RouterWalPayload::Submission {
                replay_key,
                replay_expires_at,
                entry,
                accepted_at,
                local_delivery,
            } => {
                let new_disk_location = RouterWalDiskLocation { shard_id, location };
                let mut entry_meta = None;
                let mut sender_assignment = None;
                if let Some(entry) = entry.as_ref() {
                    let issued =
                        self.issued_by_target.entry(entry.target_delivery_id.clone()).or_default();
                    *issued = (*issued).max(entry.inbox_seq);
                    let retain_until = accepted_at.map_or(i64::MIN, |accepted_at| {
                        crate::inbox_retain_until(&entry.envelope, accepted_at)
                    });
                    if local_delivery.is_some() && sender_assigned {
                        sender_assignment = self
                            .incarnations
                            .get(&entry.target_delivery_id)
                            .map(|id| {
                                crate::router_store::sender_retry::SenderAssignment::new(
                                    entry,
                                    id.clone(),
                                    retain_until,
                                )
                            })
                            .transpose()
                            .unwrap_or_else(|_| {
                                crate::fatal_durability::fence(false);
                                None
                            });
                    }
                    entry_meta = Some(RouterWalEntryMeta {
                        inbox_seq: entry.inbox_seq,
                        target_delivery_id: entry.target_delivery_id.clone(),
                        envelope_id: entry.envelope.envelope_id.clone(),
                        retain_until,
                    });
                }
                // Only migrate `entries_by_coord` if the coordinate is still unsettled at
                // `old_location` (never resurrect an entry settled concurrently during fsync).
                if let Some(meta) = entry_meta.clone() {
                    let coord = (meta.target_delivery_id.clone(), meta.inbox_seq);
                    let still_at_old = self
                        .entries_by_coord
                        .get(&coord)
                        .is_some_and(|existing| &existing.disk_location == old_location);
                    if still_at_old {
                        let pinned = RouterWalPinnedEntry {
                            replay_key: replay_key.clone(),
                            replay_expires_at,
                            meta,
                            accepted_at,
                            local_delivery: local_delivery.clone(),
                            disk_location: new_disk_location.clone(),
                        };
                        self.insert_pinned_entry(pinned);
                    }
                }
                // Only re-point `submissions_by_replay_key` if it still references `old_location`
                // (never clobber a newer replacement submission on a later segment).
                let replace_replay = self
                    .submissions_by_replay_key
                    .get(&replay_key)
                    .is_some_and(|existing| &existing.disk_location == old_location);
                if replace_replay
                    && let Some(previous) = self.submissions_by_replay_key.remove(&replay_key)
                {
                    let preserved_expires = replay_expires_at.max(previous.replay_expires_at);
                    let preserved_assignment =
                        previous.sender_assignment.clone().or(sender_assignment);
                    self.unindex_replay(&previous);
                    let settled_in_segment = !entry_meta.as_ref().is_some_and(|meta| {
                        self.entries_by_coord
                            .get(&(meta.target_delivery_id.clone(), meta.inbox_seq))
                            .is_some_and(|pinned| pinned.disk_location == new_disk_location)
                    });
                    let record = RouterWalIndexedSubmission {
                        replay_key: replay_key.clone(),
                        replay_expires_at: preserved_expires,
                        logged_entry_meta: entry_meta,
                        accepted_at,
                        local_delivery,
                        disk_location: new_disk_location,
                        sender_assignment: preserved_assignment,
                        settled_in_segment,
                    };
                    self.index_replay(&record);
                    self.submissions_by_replay_key.insert(replay_key, record);
                }
            }
        }
    }

    fn increment_counter(
        map: &mut BTreeMap<(Option<usize>, u64), usize>,
        disk_location: &RouterWalDiskLocation,
    ) {
        let key = (disk_location.shard_id, disk_location.location.segment_id);
        let count = map.entry(key).or_default();
        *count = count.saturating_add(1);
    }

    fn decrement_counter(
        map: &mut BTreeMap<(Option<usize>, u64), usize>,
        disk_location: &RouterWalDiskLocation,
    ) {
        let key = (disk_location.shard_id, disk_location.location.segment_id);
        if let Some(count) = map.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&key);
            }
        }
    }

    fn insert_pinned_entry(&mut self, pinned: RouterWalPinnedEntry) {
        let coord = (pinned.meta.target_delivery_id.clone(), pinned.meta.inbox_seq);
        if let Some(previous) = self.entries_by_coord.remove(&coord) {
            self.unindex_pinned_entry(&previous);
        }
        Self::increment_counter(&mut self.segment_live_entry_counts, &pinned.disk_location);
        if let Some(existing_replay) = self.submissions_by_replay_key.get_mut(&pinned.replay_key)
            && existing_replay.disk_location == pinned.disk_location
            && existing_replay.settled_in_segment
        {
            existing_replay.settled_in_segment = false;
            Self::decrement_counter(
                &mut self.segment_settled_replay_counts,
                &existing_replay.disk_location,
            );
        }
        self.submissions_by_target
            .entry(pinned.meta.target_delivery_id.clone())
            .or_default()
            .insert(pinned.meta.inbox_seq);
        self.entry_due.insert((
            pinned.meta.retain_until,
            pinned.meta.target_delivery_id.clone(),
            pinned.meta.inbox_seq,
        ));
        self.entries_by_coord.insert(coord, pinned);
    }

    fn unindex_pinned_entry(&mut self, pinned: &RouterWalPinnedEntry) {
        Self::decrement_counter(&mut self.segment_live_entry_counts, &pinned.disk_location);
        if let Some(existing_replay) = self.submissions_by_replay_key.get_mut(&pinned.replay_key)
            && existing_replay.disk_location == pinned.disk_location
            && !existing_replay.settled_in_segment
        {
            existing_replay.settled_in_segment = true;
            Self::increment_counter(
                &mut self.segment_settled_replay_counts,
                &existing_replay.disk_location,
            );
        }
        self.entry_due.remove(&(
            pinned.meta.retain_until,
            pinned.meta.target_delivery_id.clone(),
            pinned.meta.inbox_seq,
        ));
        if let Some(sequences) = self.submissions_by_target.get_mut(&pinned.meta.target_delivery_id)
        {
            sequences.remove(&pinned.meta.inbox_seq);
            if sequences.is_empty() {
                self.submissions_by_target.remove(&pinned.meta.target_delivery_id);
            }
        }
    }

    fn index_replay(&mut self, record: &RouterWalIndexedSubmission) {
        Self::increment_counter(&mut self.segment_replay_counts, &record.disk_location);
        if record.settled_in_segment {
            Self::increment_counter(&mut self.segment_settled_replay_counts, &record.disk_location);
        }
        self.replay_due.insert((record.replay_expires_at, record.replay_key.clone()));
        if let Some(delivery) = &record.local_delivery {
            self.local_delivery_by_sender_envelope
                .entry(delivery.sender_root_commitment.clone())
                .or_default()
                .insert(
                    (delivery.envelope_id.clone(), delivery.target_delivery_id.clone()),
                    RouterWalLocalDeliveryIndex {
                        replay_key: record.replay_key.clone(),
                        target_delivery_id: delivery.target_delivery_id.clone(),
                        replay_expires_at: record.replay_expires_at,
                        assignment: record.sender_assignment.clone(),
                    },
                );
        }
    }

    fn unindex_replay(&mut self, record: &RouterWalIndexedSubmission) {
        Self::decrement_counter(&mut self.segment_replay_counts, &record.disk_location);
        if record.settled_in_segment {
            Self::decrement_counter(&mut self.segment_settled_replay_counts, &record.disk_location);
        }
        self.replay_due.remove(&(record.replay_expires_at, record.replay_key.clone()));
        if let Some(delivery) = &record.local_delivery {
            let remove_sender = if let Some(by_envelope) =
                self.local_delivery_by_sender_envelope.get_mut(&delivery.sender_root_commitment)
            {
                if by_envelope
                    .get(&(delivery.envelope_id.clone(), delivery.target_delivery_id.clone()))
                    .is_some_and(|indexed| indexed.replay_key == record.replay_key)
                {
                    by_envelope.remove(&(
                        delivery.envelope_id.clone(),
                        delivery.target_delivery_id.clone(),
                    ));
                }
                by_envelope.is_empty()
            } else {
                false
            };
            if remove_sender {
                self.local_delivery_by_sender_envelope.remove(&delivery.sender_root_commitment);
            }
        }
    }

    fn observe_settlement(&mut self, cursor: &crate::CursorAckState) {
        let Some(sequences) = self.submissions_by_target.get(&cursor.target_delivery_id) else {
            return;
        };
        let mut retired_seqs =
            sequences.range(..=cursor.settled_inbox_seq).copied().collect::<BTreeSet<_>>();
        for seq in cursor.acked_inbox_seqs.iter().chain(&cursor.retired_inbox_seqs) {
            if sequences.contains(seq) {
                retired_seqs.insert(*seq);
            }
        }
        for seq in retired_seqs {
            if let Some(pinned) =
                self.entries_by_coord.remove(&(cursor.target_delivery_id.clone(), seq))
            {
                self.unindex_pinned_entry(&pinned);
            }
        }
    }

    /// Visits only due index entries; returns the number of retired records and entries.
    fn prune(&mut self, now: i64) -> usize {
        let mut removed = 0;
        while let Some((expires_at, key)) = self.replay_due.first().cloned() {
            if expires_at >= now {
                break;
            }
            self.replay_due.pop_first();
            if let Some(record) = self.submissions_by_replay_key.remove(&key) {
                self.unindex_replay(&record);
                removed += 1;
            }
        }
        while let Some((deadline, target, seq)) = self.entry_due.first().cloned() {
            if deadline > now {
                break;
            }
            self.entry_due.pop_first();
            if let Some(pinned) = self.entries_by_coord.remove(&(target, seq)) {
                self.unindex_pinned_entry(&pinned);
                removed += 1;
            }
        }
        removed
    }

    fn has_local_delivery_envelope(
        &self,
        sender_root_commitment: &str,
        envelope_id: &str,
        target_delivery_id: &str,
        now: i64,
    ) -> bool {
        self.local_delivery_by_sender_envelope
            .get(sender_root_commitment)
            .and_then(|by_envelope| {
                by_envelope.get(&(envelope_id.to_owned(), target_delivery_id.to_owned()))
            })
            .is_some_and(|delivery| {
                delivery.target_delivery_id == target_delivery_id
                    && delivery.replay_expires_at > now
            })
    }

    fn due_count(&self, now: i64) -> usize {
        self.replay_due.iter().take_while(|(expires_at, _)| *expires_at < now).count()
            + self.entry_due.iter().take_while(|(deadline, _, _)| *deadline <= now).count()
    }

    fn has_segment_records(&self, shard_id: Option<usize>, segment_id: u64) -> bool {
        self.live_entry_count(shard_id, segment_id) > 0
            || self.replay_count(shard_id, segment_id) > 0
    }

    pub(crate) fn live_entry_count(&self, shard_id: Option<usize>, segment_id: u64) -> usize {
        self.segment_live_entry_counts.get(&(shard_id, segment_id)).copied().unwrap_or(0)
    }

    pub(crate) fn replay_count(&self, shard_id: Option<usize>, segment_id: u64) -> usize {
        self.segment_replay_counts.get(&(shard_id, segment_id)).copied().unwrap_or(0)
    }

    pub(crate) fn settled_replay_count(&self, shard_id: Option<usize>, segment_id: u64) -> usize {
        self.segment_settled_replay_counts.get(&(shard_id, segment_id)).copied().unwrap_or(0)
    }

    pub(crate) fn segment_has_settled_records(
        &self,
        shard_id: Option<usize>,
        segment_id: u64,
    ) -> bool {
        self.settled_replay_count(shard_id, segment_id) > 0
            || (self.live_entry_count(shard_id, segment_id) == 0
                && self.replay_count(shard_id, segment_id) == 0)
    }
}

pub struct RouterWalStore {
    reader: Arc<RouterWalEntryReader>,
    state: Arc<Mutex<RouterWalState>>,
    writer: RouterWalWriter,
    association: Option<Arc<identity::Association>>,
}

impl RouterWalStore {
    #[cfg(test)]
    pub(crate) fn durable_ingress_byte_len(&self) -> Result<u64, NodeCoreError> {
        fn directory_bytes(path: &Path) -> Result<u64, NodeCoreError> {
            let mut total = 0_u64;
            for entry in
                fs::read_dir(path).map_err(|error| NodeCoreError::Redb(error.to_string()))?
            {
                let path = entry.map_err(|error| NodeCoreError::Redb(error.to_string()))?.path();
                let metadata =
                    fs::metadata(&path).map_err(|error| NodeCoreError::Redb(error.to_string()))?;
                total = total.saturating_add(if metadata.is_dir() {
                    directory_bytes(&path)?
                } else if metadata.is_file() {
                    metadata.len()
                } else {
                    0
                });
            }
            Ok(total)
        }
        directory_bytes(&self.reader.root)
    }

    /// Decode existing records without repair, truncation, identity reservation or writes.
    pub(crate) fn validate_formats(root: &Path) -> Result<(), NodeCoreError> {
        if !root.try_exists().map_err(identity::error)? {
            return Ok(());
        }
        let directories = std::iter::once(root.to_path_buf())
            .chain(router_wal_existing_shard_roots(root)?.into_iter().map(|(_, path)| path));
        for directory in directories {
            for segment in router_wal_segment_ids(&directory)? {
                let mut file = File::open(router_wal_segment_path(&directory, segment))
                    .map_err(identity::error)?;
                // Structural damage, interrupted headers and pending quarantine moves retain
                // the existing recovery preflight and its typed operator diagnostics. This
                // pass never repairs them; it refuses retired authority in decodable records.
                if identity::read_header(&mut file).is_err() {
                    continue;
                }
                while let Ok(Some((stored, _))) = read_router_wal_record(&mut file) {
                    if let Err(error @ NodeCoreError::UnsupportedPersistedFormat(_)) =
                        stored.validate_persisted_format()
                    {
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }

    /// # Errors
    /// Returns an error when the WAL directory cannot be created, recovered, or opened.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, NodeCoreError> {
        Self::open_with_shards(root, router_wal_shard_count())
    }

    fn open_with_shards(root: impl AsRef<Path>, shard_count: usize) -> Result<Self, NodeCoreError> {
        Self::open_with_shards_config(root, shard_count, router_wal_pipeline_enabled())
    }

    fn open_with_shards_config(
        root: impl AsRef<Path>,
        shard_count: usize,
        pipeline: bool,
    ) -> Result<Self, NodeCoreError> {
        let root = root.as_ref().to_path_buf();
        Self::validate_formats(&root)?;
        durability_io::create_dir_all(&root)
            .map_err(|source| NodeCoreError::StoreDirectory { path: root.clone(), source })?;
        let shard_count = shard_count.max(1);
        let segment_bytes =
            router_wal_u64_env(ROUTER_WAL_SEGMENT_BYTES_ENV, ROUTER_WAL_SEGMENT_BYTES_DEFAULT)
                .max(1024 * 1024);
        let recovered = recover_router_wal(&root)?;
        let state = Arc::new(Mutex::new(recovered.state));
        let writer = RouterWalWriter::start(
            &root,
            segment_bytes,
            shard_count,
            &recovered.shards,
            &state,
            pipeline,
        )?;
        Ok(Self { reader: RouterWalEntryReader::new(root), state, writer, association: None })
    }

    /// # Errors
    /// Returns an error when the submission cannot be durably appended.
    pub fn record_submission(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
    ) -> Result<RouterWalRecordLocation, NodeCoreError> {
        self.record_submission_classified(replay_key, replay_expires_at, entry, None)
    }

    pub(crate) fn record_submission_classified(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
        local_delivery: Option<RouterWalLocalDelivery>,
    ) -> Result<RouterWalRecordLocation, NodeCoreError> {
        self.record_submission_classified_backed(
            replay_key,
            replay_expires_at,
            entry,
            local_delivery,
        )
        .map(|(location, _)| location)
    }

    pub(crate) fn record_submission_classified_backed(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
        local_delivery: Option<RouterWalLocalDelivery>,
    ) -> Result<(RouterWalRecordLocation, Option<WalBackedInboxEntry>), NodeCoreError> {
        crate::replay_guard::key_format::require_current_key(replay_key)?;
        self.prepare_sender_identity(entry)?;
        let accepted_at = router_wal_now();
        let expected = entry.map(|entry| RouterWalEntryMeta {
            inbox_seq: entry.inbox_seq,
            target_delivery_id: entry.target_delivery_id.clone(),
            envelope_id: entry.envelope.envelope_id.clone(),
            retain_until: crate::inbox_retain_until(&entry.envelope, accepted_at),
        });
        let (shard_id, location) = self.writer.append_in_shard(RouterWalPayload::Submission {
            replay_key: replay_key.to_owned(),
            replay_expires_at,
            entry: entry.cloned().map(Box::new),
            accepted_at: Some(accepted_at),
            local_delivery,
        })?;
        let backed = expected.map(|expected| {
            WalBackedInboxEntry::new(
                &self.reader,
                RouterWalDiskLocation { shard_id: Some(shard_id), location: location.clone() },
                expected,
            )
        });
        Ok((location, backed))
    }

    /// # Errors
    /// Returns an error when the submission cannot be durably appended.
    pub async fn record_submission_async(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
    ) -> Result<RouterWalRecordLocation, NodeCoreError> {
        self.record_submission_classified_async(replay_key, replay_expires_at, entry, None).await
    }

    pub(crate) async fn record_submission_classified_async(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
        local_delivery: Option<RouterWalLocalDelivery>,
    ) -> Result<RouterWalRecordLocation, NodeCoreError> {
        self.record_submission_classified_with_lease_async(
            replay_key,
            replay_expires_at,
            entry,
            local_delivery,
            None,
        )
        .await
    }

    pub(crate) async fn record_submission_classified_with_lease_async(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
        local_delivery: Option<RouterWalLocalDelivery>,
        lease: Option<crate::SubmissionLease>,
    ) -> Result<RouterWalRecordLocation, NodeCoreError> {
        self.record_submission_classified_with_lease_backed_async(
            replay_key,
            replay_expires_at,
            entry,
            local_delivery,
            lease,
        )
        .await
        .map(|(location, _)| location)
    }

    pub(crate) async fn record_submission_classified_with_lease_backed_async(
        &self,
        replay_key: &str,
        replay_expires_at: i64,
        entry: Option<&InboxEntry>,
        local_delivery: Option<RouterWalLocalDelivery>,
        lease: Option<crate::SubmissionLease>,
    ) -> Result<(RouterWalRecordLocation, Option<WalBackedInboxEntry>), NodeCoreError> {
        crate::replay_guard::key_format::require_current_key(replay_key)?;
        self.prepare_sender_identity(entry)?;
        let accepted_at = router_wal_now();
        let expected = entry.map(|entry| RouterWalEntryMeta {
            inbox_seq: entry.inbox_seq,
            target_delivery_id: entry.target_delivery_id.clone(),
            envelope_id: entry.envelope.envelope_id.clone(),
            retain_until: crate::inbox_retain_until(&entry.envelope, accepted_at),
        });
        let (shard_id, location) = self
            .writer
            .append_in_shard_async(
                RouterWalPayload::Submission {
                    replay_key: replay_key.to_owned(),
                    replay_expires_at,
                    entry: entry.cloned().map(Box::new),
                    accepted_at: Some(accepted_at),
                    local_delivery,
                },
                lease,
            )
            .await?;
        let backed = expected.map(|expected| {
            WalBackedInboxEntry::new(
                &self.reader,
                RouterWalDiskLocation { shard_id: Some(shard_id), location: location.clone() },
                expected,
            )
        });
        Ok((location, backed))
    }

    fn prepare_sender_identity(&self, entry: Option<&InboxEntry>) -> Result<(), NodeCoreError> {
        if let (Some(association), Some(entry)) = (&self.association, entry) {
            let id = association.reserve(&entry.target_delivery_id)?;
            self.state
                .lock()
                .map_err(identity::error)?
                .incarnations
                .insert(entry.target_delivery_id.clone(), id);
        }
        Ok(())
    }

    pub(crate) fn sender_assignment(
        &self,
        root: &str,
        envelope: &ramflux_protocol::Envelope,
        now: i64,
    ) -> Result<Option<crate::router_store::sender_retry::SenderAssignment>, NodeCoreError> {
        let state = self.state.lock().map_err(identity::error)?;
        Ok(state
            .local_delivery_by_sender_envelope
            .get(root)
            .and_then(|entries| {
                entries.get(&(envelope.envelope_id.clone(), envelope.target_delivery_id.clone()))
            })
            .filter(|index| index.replay_expires_at > now)
            .and_then(|index| index.assignment.clone()))
    }

    pub(crate) fn retry_lookup(
        &self,
        root: &str,
        envelope: &ramflux_protocol::Envelope,
        now: i64,
    ) -> crate::router_store::sender_retry::RetryLookup {
        let state = std::sync::Arc::downgrade(&self.state);
        let root = root.to_owned();
        let key = (envelope.envelope_id.clone(), envelope.target_delivery_id.clone());
        Box::new(move || {
            let state = state.upgrade().ok_or(NodeCoreError::Publication(
                crate::publication::PublicationRefusal::StoreClosed,
            ))?;
            let state = state.lock().map_err(identity::error)?;
            let assignment = state
                .local_delivery_by_sender_envelope
                .get(&root)
                .and_then(|rows| rows.get(&key))
                .filter(|row| row.replay_expires_at > now)
                .and_then(|row| row.assignment.clone());
            if let Some(assignment) = &assignment
                && state.incarnations.get(&key.1) != Some(&assignment.inbox_incarnation_id)
            {
                return Err(NodeCoreError::Publication(
                    crate::publication::PublicationRefusal::IncarnationMismatch,
                ));
            }
            Ok(assignment)
        })
    }

    /// # Errors
    /// Counts logical WAL retention candidates without changing delivery recovery state.
    pub fn retention_candidate_count(&self, now: i64) -> Result<usize, NodeCoreError> {
        let state =
            self.state.lock().map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
        Ok(state.due_count(now))
    }

    /// Highest mailbox sequence ever logged per target, so recovery never reissues one.
    #[must_use]
    pub fn issued_watermarks(&self) -> BTreeMap<String, u64> {
        self.state.lock().map_or_else(|_| BTreeMap::new(), |state| state.issued_by_target.clone())
    }

    pub(crate) fn issued_sequence(&self, target: &str) -> Result<u64, NodeCoreError> {
        Ok(self
            .state
            .lock()
            .map_err(identity::error)?
            .issued_by_target
            .get(target)
            .copied()
            .unwrap_or(0))
    }

    /// Visit only due entries, retaining the ordered sweep's bounded footprint.
    pub(crate) fn retention_targets(&self, now: i64) -> Result<BTreeSet<String>, NodeCoreError> {
        let state = self.state.lock().map_err(identity::error)?;
        Ok(state
            .entry_due
            .iter()
            .take_while(|(deadline, _, _)| *deadline <= now)
            .map(|(_, target, _)| target.clone())
            .collect())
    }

    /// Apply a durable ACK/NACK cursor to the live projection, retaining replay receipts and issued floors.
    pub(crate) fn observe_settlement(
        &self,
        cursor: &crate::CursorAckState,
    ) -> Result<(), NodeCoreError> {
        self.state
            .lock()
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?
            .observe_settlement(cursor);
        Ok(())
    }

    /// First durable live row after the previously committed floor; numeric gaps
    /// are skipped by the ordered index, never enumerated.
    pub(crate) fn settlement_head(
        &self,
        cursor: &crate::CursorAckState,
        previous: u64,
        wal_expired_at: Option<i64>,
    ) -> Result<Option<u64>, NodeCoreError> {
        let state = self.state.lock().map_err(identity::error)?;
        Ok(state.submissions_by_target.get(&cursor.target_delivery_id).and_then(|sequences| {
            sequences
                .range((std::ops::Bound::Excluded(previous), std::ops::Bound::Unbounded))
                .copied()
                .filter(|seq| {
                    !wal_expired_at.is_some_and(|now| {
                        state
                            .entries_by_coord
                            .get(&(cursor.target_delivery_id.clone(), *seq))
                            .is_none_or(|pinned| pinned.meta.retain_until <= now)
                    })
                })
                .find(|seq| !crate::router_store::settlement::retires(cursor, *seq))
        }))
    }

    /// Snapshot one mailbox's WAL view without walking unrelated accounts or swallowing lock errors.
    pub(crate) fn migration_target_view(
        &self,
        target: &str,
    ) -> Result<(u64, Vec<RouterWalSubmissionRecord>), NodeCoreError> {
        let _file_gate = self
            .reader
            .segment_file_gate
            .read()
            .map_err(|error| NodeCoreError::Redb(error.to_string()))?;
        let (issued, pinned_entries) = {
            let state =
                self.state.lock().map_err(|error| NodeCoreError::Redb(error.to_string()))?;
            let pinned_entries = state
                .submissions_by_target
                .get(target)
                .into_iter()
                .flat_map(|sequences| sequences.iter().copied())
                .map(|seq| {
                    state.entries_by_coord.get(&(target.to_owned(), seq)).cloned().ok_or_else(
                        || NodeCoreError::Redb("WAL target index lost submission".into()),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            (state.issued_by_target.get(target).copied().unwrap_or(0), pinned_entries)
        };
        let mut files = BTreeMap::new();
        let records = pinned_entries
            .into_iter()
            .map(|pinned| {
                let entry = read_router_wal_entry_cached(
                    &self.reader.root,
                    &mut files,
                    &pinned.disk_location,
                    &pinned.meta,
                )?;
                Ok(RouterWalSubmissionRecord {
                    replay_key: pinned.replay_key,
                    replay_expires_at: pinned.replay_expires_at,
                    entry: Some(entry),
                    accepted_at: pinned.accepted_at,
                    local_delivery: pinned.local_delivery,
                    location: pinned.disk_location.location,
                })
            })
            .collect::<Result<Vec<_>, NodeCoreError>>()?;
        Ok((issued, records))
    }

    pub(crate) fn recover_live_submissions(
        &self,
        now_unix_seconds: i64,
        incremental_cursors: &[crate::CursorAckState],
        incremental_rows: &mut Vec<(crate::inbox::PendingInboxRow, i64)>,
        incremental_replay_tuples: &mut Vec<(String, i64)>,
    ) -> Result<(), NodeCoreError> {
        let (indexed_replays, pinned_entries) = {
            let mut state = self.state.lock().map_err(identity::error)?;
            for cursor in incremental_cursors {
                state.observe_settlement(cursor);
            }
            let _ = state.prune(now_unix_seconds);
            (
                state
                    .submissions_by_replay_key
                    .values()
                    .map(|record| {
                        (record.replay_key.clone(), record.replay_expires_at, record.accepted_at)
                    })
                    .collect::<Vec<_>>(),
                state.entries_by_coord.values().cloned().collect::<Vec<_>>(),
            )
        };
        let mut seen_replay_keys = incremental_replay_tuples
            .iter()
            .map(|(key, _)| key.clone())
            .collect::<std::collections::HashSet<_>>();
        for (replay_key, replay_expires_at, accepted_at) in indexed_replays {
            if accepted_at.is_none()
                || !crate::replay_guard::key_format::is_current_key(&replay_key)
            {
                return Err(NodeCoreError::UnsupportedPersistedFormat("router WAL authority"));
            }
            if replay_expires_at >= now_unix_seconds && seen_replay_keys.insert(replay_key.clone())
            {
                incremental_replay_tuples.push((replay_key, replay_expires_at));
            }
        }
        let cursors_by_target = incremental_cursors
            .iter()
            .map(|cursor| (cursor.target_delivery_id.as_str(), cursor))
            .collect::<BTreeMap<_, _>>();
        let mut seen_inbox_coords = incremental_rows
            .iter()
            .map(|(row, _)| (row.target_delivery_id.clone(), row.inbox_seq))
            .collect::<BTreeSet<_>>();
        for pinned in pinned_entries {
            if pinned.accepted_at.is_none()
                || !crate::replay_guard::key_format::is_current_key(&pinned.replay_key)
            {
                return Err(NodeCoreError::UnsupportedPersistedFormat("router WAL authority"));
            }
            let meta = pinned.meta;
            if meta.retain_until <= now_unix_seconds {
                continue;
            }
            if cursors_by_target.get(meta.target_delivery_id.as_str()).is_some_and(|cursor| {
                cursor.acked_inbox_seqs.contains(&meta.inbox_seq)
                    || meta.inbox_seq <= cursor.settled_inbox_seq
            }) {
                continue;
            }
            let coord = (meta.target_delivery_id.clone(), meta.inbox_seq);
            if seen_inbox_coords.contains(&coord) {
                continue;
            }
            seen_inbox_coords.insert(coord);
            let retain_until = meta.retain_until;
            let row = crate::inbox::PendingInboxRow::from_wal(WalBackedInboxEntry::new(
                &self.reader,
                pinned.disk_location,
                meta,
            ));
            incremental_rows.push((row, retain_until));
        }
        Ok(())
    }

    /// Removes expired recovery records and closed segment files older than the full retention
    /// window. The newest segment of each directory is the writer's active file and is never
    /// unlinked, even when idle.
    /// # Errors
    /// Returns lock, directory or segment deletion errors.
    pub fn prune_expired(&self, now: i64) -> Result<usize, NodeCoreError> {
        let mut removed = self
            .state
            .lock()
            .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?
            .prune(now);
        let retire_after = u64::try_from(
            ramflux_protocol::MAX_ENVELOPE_TTL_SECONDS
                .saturating_add(ramflux_protocol::MAX_CLOCK_SKEW_SECONDS),
        )
        .unwrap_or(u64::MAX)
        .saturating_add(ROUTER_WAL_RETIRE_MARGIN_SECONDS);
        let roots = std::iter::once((None, self.reader.root.clone())).chain(
            router_wal_existing_shard_roots(&self.reader.root)?
                .into_iter()
                .map(|(shard_id, path)| (Some(shard_id), path)),
        );
        for (shard_id, root) in roots {
            let mut ids = router_wal_segment_ids(&root)?;
            ids.sort_unstable();
            ids.pop();
            for id in ids {
                let has_indexed_records = self
                    .state
                    .lock()
                    .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?
                    .has_segment_records(shard_id, id)
                    || self.reader.has_pinned_segment(shard_id, id);
                if has_indexed_records {
                    continue;
                }
                let path = router_wal_segment_path(&root, id);
                let expired = fs::metadata(&path)
                    .and_then(|metadata| metadata.modified())
                    .ok()
                    .and_then(|modified| modified.elapsed().ok())
                    .is_some_and(|age| age.as_secs() > retire_after);
                if expired {
                    if let Some(association) = &self.association
                        && !association.retire(&root, id)?
                    {
                        continue;
                    }
                    let unlinked = {
                        let _file_gate = self
                            .reader
                            .segment_file_gate
                            .write()
                            .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
                        let still_referenced = self
                            .state
                            .lock()
                            .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?
                            .has_segment_records(shard_id, id)
                            || self.reader.has_pinned_segment(shard_id, id);
                        if still_referenced {
                            false
                        } else {
                            fs::remove_file(&path)
                                .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
                            true
                        }
                    };
                    if !unlinked {
                        continue;
                    }
                    durability_io::sync_dir(&root).map_err(identity::error)?;
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    #[must_use]
    pub fn submissions(&self, now_unix_seconds: i64) -> Vec<RouterWalSubmissionRecord> {
        let Ok(_file_gate) = self.reader.segment_file_gate.read() else {
            return Vec::new();
        };
        let Ok(indexed) = self.state.lock().map(|state| {
            state
                .submissions_by_replay_key
                .values()
                .filter(|record| record.replay_expires_at >= now_unix_seconds)
                .cloned()
                .collect::<Vec<_>>()
        }) else {
            return Vec::new();
        };
        let mut files = BTreeMap::new();
        let mut records = Vec::with_capacity(indexed.len());
        for record in indexed {
            if let Ok(materialized) =
                materialize_router_wal_submission(&self.reader.root, &mut files, record)
            {
                records.push(materialized);
            } else {
                return Vec::new();
            }
        }
        records
    }

    #[must_use]
    pub fn has_local_delivery_envelope(
        &self,
        sender_root_commitment: &str,
        envelope_id: &str,
        target_delivery_id: &str,
        now: i64,
    ) -> bool {
        self.state.lock().is_ok_and(|state| {
            state.has_local_delivery_envelope(
                sender_root_commitment,
                envelope_id,
                target_delivery_id,
                now,
            )
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.state.lock().map_or(0, |state| state.submissions_by_replay_key.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

struct RouterWalWriter {
    shards: Vec<RouterWalWriterShard>,
}

struct RouterWalWriterShard {
    sender: Option<mpsc::SyncSender<RouterWalAppendRequest>>,
    thread: Option<thread::JoinHandle<()>>,
    fsync_thread: Option<thread::JoinHandle<()>>,
}

struct RouterWalAppendRequest {
    payload: RouterWalPayload,
    sender_assigned: bool,
    compacted_from: Option<RouterWalDiskLocation>,
    reply: RouterWalAppendReply,
}

enum RouterWalAppendReply {
    Sync(mpsc::SyncSender<Result<RouterWalRecordLocation, NodeCoreError>>),
    Async(
        tokio::sync::oneshot::Sender<Result<RouterWalRecordLocation, NodeCoreError>>,
        Option<crate::SubmissionLease>,
    ),
}

impl RouterWalAppendReply {
    fn send(self, result: Result<RouterWalRecordLocation, NodeCoreError>) {
        match self {
            Self::Sync(reply) => {
                let _sent = reply.send(result);
            }
            Self::Async(reply, _submission) => {
                let _sent = reply.send(result);
            }
        }
    }
}

impl RouterWalWriter {
    fn start(
        root: &Path,
        segment_bytes: u64,
        shard_count: usize,
        recovered_shards: &BTreeMap<usize, RouterWalRecoveredShard>,
        wal_state: &Arc<Mutex<RouterWalState>>,
        pipeline: bool,
    ) -> Result<Self, NodeCoreError> {
        Self::start_associated(
            root,
            segment_bytes,
            shard_count,
            recovered_shards,
            wal_state,
            pipeline,
            None,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal writer configuration preserves existing constructor"
    )]
    fn start_associated(
        root: &Path,
        segment_bytes: u64,
        shard_count: usize,
        recovered_shards: &BTreeMap<usize, RouterWalRecoveredShard>,
        wal_state: &Arc<Mutex<RouterWalState>>,
        pipeline: bool,
        association: Option<&Arc<identity::Association>>,
    ) -> Result<Self, NodeCoreError> {
        let batch_max =
            router_wal_usize_env(ROUTER_WAL_BATCH_MAX_ENV, ROUTER_WAL_BATCH_MAX_DEFAULT).max(1);
        let queue_capacity =
            router_wal_usize_env(ROUTER_WAL_QUEUE_CAPACITY_ENV, ROUTER_WAL_QUEUE_CAPACITY_DEFAULT)
                .max(batch_max);
        let window = Duration::from_micros(router_wal_u64_env(
            ROUTER_WAL_COMMIT_WINDOW_US_ENV,
            ROUTER_WAL_COMMIT_WINDOW_US_DEFAULT,
        ));
        let mut shards = Vec::with_capacity(shard_count);
        for shard_id in 0..shard_count {
            let shard_root = router_wal_shard_root(root, shard_id);
            let recovered = recovered_shards.get(&shard_id).cloned().unwrap_or_default();
            let state = RouterWalWriterState::open_associated(
                shard_root,
                recovered.last_segment_id.unwrap_or(0),
                recovered.current_offset,
                segment_bytes,
                association.cloned(),
            )?;
            let wal_state = Arc::clone(wal_state);
            let (sender, receiver) = mpsc::sync_channel(queue_capacity);
            if pipeline {
                let (fsync_sender, fsync_receiver) = mpsc::sync_channel(queue_capacity);
                let fsync_wal_state = Arc::clone(&wal_state);
                let fsync_thread = thread::Builder::new()
                    .name(format!("ramflux-router-wal-fsync-{shard_id}"))
                    .spawn(move || {
                        router_wal_fsync_loop(Some(shard_id), &fsync_receiver, &fsync_wal_state);
                    })
                    .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
                let thread = thread::Builder::new()
                    .name(format!("ramflux-router-wal-writer-{shard_id}"))
                    .spawn(move || {
                        router_wal_pipeline_writer_loop_with_state(PipelineWriterLoopArgs {
                            shard_id: Some(shard_id),
                            state,
                            receiver: &receiver,
                            fsync_sender,
                            wal_state: &wal_state,
                            batch_max,
                            window,
                        });
                    })
                    .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
                shards.push(RouterWalWriterShard {
                    sender: Some(sender),
                    thread: Some(thread),
                    fsync_thread: Some(fsync_thread),
                });
            } else {
                let thread = thread::Builder::new()
                    .name(format!("ramflux-router-wal-writer-{shard_id}"))
                    .spawn(move || {
                        router_wal_writer_loop(
                            Some(shard_id),
                            state,
                            &receiver,
                            &wal_state,
                            batch_max,
                            window,
                        );
                    })
                    .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
                shards.push(RouterWalWriterShard {
                    sender: Some(sender),
                    thread: Some(thread),
                    fsync_thread: None,
                });
            }
        }
        Ok(Self { shards })
    }

    #[cfg(test)]
    fn append(&self, payload: RouterWalPayload) -> Result<RouterWalRecordLocation, NodeCoreError> {
        self.append_in_shard(payload).map(|(_, location)| location)
    }

    fn append_in_shard(
        &self,
        payload: RouterWalPayload,
    ) -> Result<(usize, RouterWalRecordLocation), NodeCoreError> {
        let (reply, response) = mpsc::sync_channel(1);
        let shard = self.shard_for_payload(&payload)?;
        self.submit(
            shard,
            RouterWalAppendRequest {
                payload,
                sender_assigned: true,
                compacted_from: None,
                reply: RouterWalAppendReply::Sync(reply),
            },
        )?;
        let location = response.recv().map_err(|source| {
            crate::fatal_durability::fence(false);
            NodeCoreError::ItestJson(format!("router WAL append response closed: {source}"))
        })??;
        Ok((shard, location))
    }

    async fn append_in_shard_async(
        &self,
        payload: RouterWalPayload,
        lease: Option<crate::SubmissionLease>,
    ) -> Result<(usize, RouterWalRecordLocation), NodeCoreError> {
        let (reply, response) = tokio::sync::oneshot::channel();
        let shard = self.shard_for_payload(&payload)?;
        self.submit_async(
            shard,
            RouterWalAppendRequest {
                payload,
                sender_assigned: true,
                compacted_from: None,
                reply: RouterWalAppendReply::Async(reply, lease),
            },
        )
        .await?;
        let location = response.await.map_err(|source| {
            crate::fatal_durability::fence(false);
            NodeCoreError::ItestJson(format!("router WAL append response closed: {source}"))
        })??;
        Ok((shard, location))
    }

    fn append_compacted_in_exact_shard(
        &self,
        shard: Option<usize>,
        payload: RouterWalPayload,
        sender_assigned: bool,
        old_location: RouterWalDiskLocation,
    ) -> Result<(usize, RouterWalRecordLocation), NodeCoreError> {
        let (reply, response) = mpsc::sync_channel(1);
        let target_shard = match shard {
            Some(idx) if idx < self.shards.len() => idx,
            _ => self.shard_for_payload(&payload)?,
        };
        self.submit(
            target_shard,
            RouterWalAppendRequest {
                payload,
                sender_assigned,
                compacted_from: Some(old_location),
                reply: RouterWalAppendReply::Sync(reply),
            },
        )?;
        let location = response.recv().map_err(|source| {
            crate::fatal_durability::fence(false);
            NodeCoreError::ItestJson(format!("router WAL compaction response closed: {source}"))
        })??;
        Ok((target_shard, location))
    }

    fn shard_for_payload(&self, payload: &RouterWalPayload) -> Result<usize, NodeCoreError> {
        if self.shards.is_empty() {
            return Err(NodeCoreError::ItestJson("router WAL writer stopped".to_owned()));
        }
        Ok(router_wal_shard_for_payload(payload, self.shards.len()))
    }

    fn submit(&self, shard: usize, request: RouterWalAppendRequest) -> Result<(), NodeCoreError> {
        crate::fatal_durability::check()?;
        self.shards
            .get(shard)
            .and_then(|shard| shard.sender.as_ref())
            .ok_or_else(|| NodeCoreError::ItestJson("router WAL writer stopped".to_owned()))?
            .send(request)
            .map_err(|source| {
                crate::fatal_durability::fence(false);
                NodeCoreError::ItestJson(format!("router WAL writer stopped: {source}"))
            })
    }

    async fn submit_async(
        &self,
        shard: usize,
        mut request: RouterWalAppendRequest,
    ) -> Result<(), NodeCoreError> {
        let sender = self
            .shards
            .get(shard)
            .and_then(|shard| shard.sender.as_ref())
            .ok_or_else(|| NodeCoreError::ItestJson("router WAL writer stopped".to_owned()))?;
        loop {
            crate::fatal_durability::check()?;
            match sender.try_send(request) {
                Ok(()) => return Ok(()),
                Err(mpsc::TrySendError::Full(returned)) => {
                    request = returned;
                    crate::record_router_wal_submit_backpressure_yield();
                    tokio::task::yield_now().await;
                }
                Err(mpsc::TrySendError::Disconnected(_returned)) => {
                    crate::fatal_durability::fence(false);
                    return Err(NodeCoreError::ItestJson("router WAL writer stopped".to_owned()));
                }
            }
        }
    }
}

impl Drop for RouterWalWriter {
    fn drop(&mut self) {
        for shard in &mut self.shards {
            shard.sender.take();
        }
        for shard in &mut self.shards {
            if let Some(thread) = shard.thread.take() {
                let _joined = thread.join();
            }
        }
        for shard in &mut self.shards {
            if let Some(thread) = shard.fsync_thread.take() {
                let _joined = thread.join();
            }
        }
    }
}

struct RouterWalWriterState {
    root: PathBuf,
    segment_bytes: u64,
    segment_born: std::time::SystemTime,
    segment_id: u64,
    offset: u64,
    file: Arc<File>,
    association: Option<Arc<identity::Association>>,
    poisoned: bool,
    header_len: u64,
}

impl RouterWalWriterState {
    #[cfg(test)]
    fn open(
        root: PathBuf,
        segment_id: u64,
        offset: u64,
        segment_bytes: u64,
    ) -> Result<Self, NodeCoreError> {
        Self::open_associated(root, segment_id, offset, segment_bytes, None)
    }

    fn open_associated(
        root: PathBuf,
        segment_id: u64,
        offset: u64,
        segment_bytes: u64,
        association: Option<Arc<identity::Association>>,
    ) -> Result<Self, NodeCoreError> {
        durability_io::create_dir_all(&root)
            .map_err(|source| NodeCoreError::StoreDirectory { path: root.clone(), source })?;
        let path = router_wal_segment_path(&root, segment_id);
        writer_check(&root, "roll_open")?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&path)
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        if offset == 0 && file.metadata().map_or(0, |metadata| metadata.len()) == 0 {
            let header = identity::header(association.as_deref(), &root, segment_id)?;
            durability_io::write_header(&mut file, &path, &header)
                .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
            durability_io::sync_file(&file, &path)
                .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
            durability_io::sync_dir(&root)
                .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        }
        if let Some(association) = &association {
            association.record_head(&root, segment_id)?;
        }
        file.rewind().map_err(identity::error)?;
        let header_len = read_router_wal_magic(&mut file)?;
        let offset = file
            .seek(io::SeekFrom::End(0))
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        let segment_born = file
            .metadata()
            .and_then(|metadata| metadata.modified())
            .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
        Ok(Self {
            root,
            segment_bytes,
            segment_born,
            segment_id,
            offset,
            file: Arc::new(file),
            association,
            poisoned: false,
            header_len,
        })
    }

    fn append_batch(
        &mut self,
        payloads: &[(RouterWalPayload, bool)],
    ) -> Result<Vec<RouterWalRecordLocation>, NodeCoreError> {
        crate::fatal_durability::run(|| {
            let mut locations = Vec::with_capacity(payloads.len());
            let write_started = Instant::now();
            for (payload, sender_assigned) in payloads {
                crate::fatal_durability::check()?;
                if self.poisoned {
                    return Err(identity::error("router WAL writer fenced"));
                }
                writer_check(&self.root, "wal_convert")?;
                let stored = identity::encode_payload_with_assignment(
                    self.association.as_deref(),
                    payload,
                    *sender_assigned,
                )?;
                writer_check(&self.root, "wal_serialize")?;
                let encoded = postcard::to_allocvec(&stored)
                    .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
                writer_check(&self.root, "wal_frame_len")?;
                let frame_len = 8_u64
                    .checked_add(u64::try_from(encoded.len()).unwrap_or(u64::MAX))
                    .ok_or_else(|| {
                        NodeCoreError::ItestJson("router WAL frame too large".to_owned())
                    })?;
                if self.offset > self.header_len
                    && (self.offset.saturating_add(frame_len) > self.segment_bytes
                        || self.segment_born.elapsed().is_ok_and(|age| age.as_secs() >= 3600))
                {
                    durability_io::sync_file(
                        &self.file,
                        &router_wal_segment_path(&self.root, self.segment_id),
                    )
                    .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
                    self.roll_segment()?;
                }
                locations.push(self.write_record(&encoded)?);
            }
            crate::record_router_save_mutation_us(elapsed_us(write_started));
            let sync_started = Instant::now();
            durability_io::sync_file(
                &self.file,
                &router_wal_segment_path(&self.root, self.segment_id),
            )
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
            let sync_us = elapsed_us(sync_started);
            crate::record_router_save_commit_us(sync_us);
            crate::record_router_wal_batch(payloads.len(), sync_us);
            Ok(locations)
        })
    }

    fn append_batch_no_sync(
        &mut self,
        payloads: &[(RouterWalPayload, bool)],
    ) -> Result<RouterWalAppendGroup, NodeCoreError> {
        crate::fatal_durability::run(|| {
            let mut locations = Vec::with_capacity(payloads.len());
            let mut sync_files = Vec::with_capacity(1);
            let write_started = Instant::now();
            for (payload, sender_assigned) in payloads {
                crate::fatal_durability::check()?;
                if self.poisoned {
                    return Err(identity::error("router WAL writer fenced"));
                }
                writer_check(&self.root, "wal_convert")?;
                let stored = identity::encode_payload_with_assignment(
                    self.association.as_deref(),
                    payload,
                    *sender_assigned,
                )?;
                writer_check(&self.root, "wal_serialize")?;
                let encoded = postcard::to_allocvec(&stored)
                    .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
                writer_check(&self.root, "wal_frame_len")?;
                let frame_len = 8_u64
                    .checked_add(u64::try_from(encoded.len()).unwrap_or(u64::MAX))
                    .ok_or_else(|| {
                        NodeCoreError::ItestJson("router WAL frame too large".to_owned())
                    })?;
                if self.offset > self.header_len
                    && (self.offset.saturating_add(frame_len) > self.segment_bytes
                        || self.segment_born.elapsed().is_ok_and(|age| age.as_secs() >= 3600))
                {
                    self.roll_segment()?;
                }
                push_unique_router_wal_file(
                    &mut sync_files,
                    &router_wal_segment_path(&self.root, self.segment_id),
                    &self.file,
                );
                locations.push(self.write_record(&encoded)?);
            }
            crate::record_router_save_mutation_us(elapsed_us(write_started));
            Ok(RouterWalAppendGroup { locations, sync_files })
        })
    }

    fn write_record(&mut self, encoded: &[u8]) -> Result<RouterWalRecordLocation, NodeCoreError> {
        let len = u32::try_from(encoded.len())
            .map_err(|_| NodeCoreError::ItestJson("router WAL record too large".to_owned()))?;
        let offset = self.offset;
        let path = router_wal_segment_path(&self.root, self.segment_id);
        durability_io::boundary(&path, "record_write", || {
            write_router_wal_record_with_path(&self.file, encoded, &path).map_err(io::Error::other)
        })
        .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        self.offset = self.offset.saturating_add(8 + u64::from(len));
        Ok(RouterWalRecordLocation { segment_id: self.segment_id, offset, len })
    }

    fn roll_segment(&mut self) -> Result<(), NodeCoreError> {
        self.segment_id = self.segment_id.saturating_add(1);
        let path = router_wal_segment_path(&self.root, self.segment_id);
        writer_check(&self.root, "roll_open")?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&path)
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        let header = identity::header(self.association.as_deref(), &self.root, self.segment_id)?;
        durability_io::write_header(&mut file, &path, &header)
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        durability_io::sync_file(&file, &path)
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        durability_io::sync_dir(&self.root)
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        if let Some(association) = &self.association
            && let Err(error) = association.record_head(&self.root, self.segment_id)
        {
            self.poisoned = true;
            return Err(error);
        }
        self.file = Arc::new(file);
        self.segment_born = std::time::SystemTime::now();
        self.offset = u64::try_from(header.len()).unwrap_or(0);
        self.header_len = self.offset;
        Ok(())
    }
}

struct RouterWalAppendGroup {
    locations: Vec<RouterWalRecordLocation>,
    sync_files: Vec<(PathBuf, Arc<File>)>,
}

struct RouterWalFsyncGroup {
    batch: Vec<RouterWalAppendRequest>,
    payloads: Vec<(RouterWalPayload, bool, Option<RouterWalDiskLocation>)>,
    locations: Vec<RouterWalRecordLocation>,
    sync_files: Vec<(PathBuf, Arc<File>)>,
    barrier_ack: Option<mpsc::SyncSender<()>>,
}

fn router_wal_writer_loop(
    shard_id: Option<usize>,
    mut state: RouterWalWriterState,
    receiver: &mpsc::Receiver<RouterWalAppendRequest>,
    wal_state: &Arc<Mutex<RouterWalState>>,
    batch_max: usize,
    window: Duration,
) {
    let mut deferred: Option<RouterWalAppendRequest> = None;
    while crate::fatal_durability::check().is_ok() {
        let first = if let Some(req) = deferred.take() {
            req
        } else {
            let Ok(req) = receiver.recv() else { break };
            req
        };
        if let Some(old_loc) = first.compacted_from.clone() {
            compaction_io::handle_compaction_request(
                shard_id, &mut state, first, &old_loc, wal_state,
            );
            continue;
        }
        let Ok(batch_guard) = crate::fatal_durability::WriteGuard::new(false) else { return };
        if crate::fatal_durability::check().is_err() {
            return;
        }
        let Some(batch) =
            collect_non_compaction_batch(receiver, &mut deferred, first, batch_max, window)
        else {
            return;
        };
        let write_inputs = batch
            .iter()
            .map(|request| (request.payload.clone(), request.sender_assigned))
            .collect::<Vec<_>>();
        let ack_inputs = batch
            .iter()
            .map(|request| {
                (request.payload.clone(), request.sender_assigned, request.compacted_from.clone())
            })
            .collect::<Vec<_>>();
        match state.append_batch(&write_inputs) {
            Ok(locations) => {
                router_wal_ack_success(
                    shard_id,
                    batch,
                    &ack_inputs,
                    locations,
                    wal_state,
                    &state.root,
                );
            }
            Err(error) => router_wal_ack_error(batch, &error),
        }

        let _ = batch_guard.complete();
    }
}

fn collect_non_compaction_batch(
    receiver: &mpsc::Receiver<RouterWalAppendRequest>,
    deferred: &mut Option<RouterWalAppendRequest>,
    first: RouterWalAppendRequest,
    batch_max: usize,
    window: Duration,
) -> Option<Vec<RouterWalAppendRequest>> {
    let mut batch = Vec::with_capacity(batch_max);
    batch.push(first);
    let deadline = Instant::now() + window;
    while batch.len() < batch_max {
        if crate::fatal_durability::check().is_err() {
            return None;
        }
        match receiver.try_recv() {
            Ok(request) if request.compacted_from.is_some() => {
                *deferred = Some(request);
                break;
            }
            Ok(request) => batch.push(request),
            Err(mpsc::TryRecvError::Disconnected) => break,
            Err(mpsc::TryRecvError::Empty) => {
                if window.is_zero() {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                match receiver.recv_timeout(deadline.saturating_duration_since(now)) {
                    Ok(request) if request.compacted_from.is_some() => {
                        *deferred = Some(request);
                        break;
                    }
                    Ok(request) => batch.push(request),
                    Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {
                        break;
                    }
                }
            }
        }
    }
    Some(batch)
}

struct PipelineWriterLoopArgs<'a> {
    shard_id: Option<usize>,
    state: RouterWalWriterState,
    receiver: &'a mpsc::Receiver<RouterWalAppendRequest>,
    fsync_sender: mpsc::SyncSender<RouterWalFsyncGroup>,
    wal_state: &'a Arc<Mutex<RouterWalState>>,
    batch_max: usize,
    window: Duration,
}

#[cfg(test)]
fn router_wal_pipeline_writer_loop(
    state: RouterWalWriterState,
    receiver: &mpsc::Receiver<RouterWalAppendRequest>,
    fsync_sender: mpsc::SyncSender<RouterWalFsyncGroup>,
    batch_max: usize,
    window: Duration,
) {
    let wal_state = Arc::new(Mutex::new(RouterWalState::default()));
    router_wal_pipeline_writer_loop_with_state(PipelineWriterLoopArgs {
        shard_id: None,
        state,
        receiver,
        fsync_sender,
        wal_state: &wal_state,
        batch_max,
        window,
    });
}

fn drain_pipeline_fsync_before_compaction(
    fsync_sender: &mpsc::SyncSender<RouterWalFsyncGroup>,
) -> bool {
    let (barrier_tx, barrier_rx) = mpsc::sync_channel(1);
    fsync_sender
        .send(RouterWalFsyncGroup {
            batch: Vec::new(),
            payloads: Vec::new(),
            locations: Vec::new(),
            sync_files: Vec::new(),
            barrier_ack: Some(barrier_tx),
        })
        .is_ok()
        && barrier_rx.recv().is_ok()
}

fn router_wal_pipeline_writer_loop_with_state(args: PipelineWriterLoopArgs<'_>) {
    let PipelineWriterLoopArgs {
        shard_id,
        mut state,
        receiver,
        fsync_sender,
        wal_state,
        batch_max,
        window,
    } = args;
    let mut deferred: Option<RouterWalAppendRequest> = None;
    while crate::fatal_durability::check().is_ok() {
        let first = if let Some(req) = deferred.take() {
            req
        } else {
            let Ok(req) = receiver.recv() else { break };
            req
        };
        if let Some(old_loc) = first.compacted_from.clone() {
            if !drain_pipeline_fsync_before_compaction(&fsync_sender) {
                crate::fatal_durability::fence(false);
                first.reply.send(Err(NodeCoreError::ItestJson(
                    "router WAL fsync writer stopped".to_owned(),
                )));
                return;
            }
            compaction_io::handle_compaction_request(
                shard_id, &mut state, first, &old_loc, wal_state,
            );
            continue;
        }
        let Ok(batch_guard) = crate::fatal_durability::WriteGuard::new(false) else { return };
        if crate::fatal_durability::check().is_err() {
            return;
        }
        let Some(batch) =
            collect_non_compaction_batch(receiver, &mut deferred, first, batch_max, window)
        else {
            return;
        };
        let write_inputs = batch
            .iter()
            .map(|request| (request.payload.clone(), request.sender_assigned))
            .collect::<Vec<_>>();
        let payloads = batch
            .iter()
            .map(|request| {
                (request.payload.clone(), request.sender_assigned, request.compacted_from.clone())
            })
            .collect::<Vec<_>>();
        match state.append_batch_no_sync(&write_inputs) {
            Ok(group) => {
                let fsync_group = RouterWalFsyncGroup {
                    batch,
                    payloads,
                    locations: group.locations,
                    sync_files: group.sync_files,
                    barrier_ack: None,
                };
                if let Err(error) = writer_check(&state.root, "fsync_enqueue") {
                    router_wal_ack_error(fsync_group.batch, &error);
                    return;
                }
                if let Err(error) = fsync_sender.send(fsync_group) {
                    router_wal_ack_error(
                        error.0.batch,
                        &NodeCoreError::ItestJson("router WAL fsync writer stopped".to_owned()),
                    );
                }
            }
            Err(error) => router_wal_ack_error(batch, &error),
        }

        let _ = batch_guard.complete();
    }
    drop(fsync_sender);
}

fn router_wal_fsync_loop(
    shard_id: Option<usize>,
    receiver: &mpsc::Receiver<RouterWalFsyncGroup>,
    wal_state: &Arc<Mutex<RouterWalState>>,
) {
    while crate::fatal_durability::check().is_ok() {
        let Ok(first) = receiver.recv() else { break };
        let Ok(batch_guard) = crate::fatal_durability::WriteGuard::new(false) else { return };
        if crate::fatal_durability::check().is_err() {
            return;
        }
        let mut groups = Vec::new();
        let has_initial_barrier = first.barrier_ack.is_some();
        groups.push(first);
        if !has_initial_barrier {
            while crate::fatal_durability::check().is_ok() {
                let Ok(group) = receiver.try_recv() else { break };
                let is_barrier = group.barrier_ack.is_some();
                groups.push(group);
                if is_barrier {
                    break;
                }
            }
        }

        let mut sync_files = Vec::new();
        let mut record_count = 0usize;
        for group in &groups {
            record_count = record_count.saturating_add(group.payloads.len());
            for (path, file) in &group.sync_files {
                push_unique_router_wal_file(&mut sync_files, path, file);
            }
        }

        if sync_files.is_empty() && record_count == 0 {
            for group in groups {
                if let Some(ack) = group.barrier_ack {
                    let _ = ack.send(());
                }
            }
            let _ = batch_guard.complete();
            continue;
        }

        let sync_started = Instant::now();
        let sync_result = crate::fatal_durability::run(|| sync_router_wal_files(&sync_files));
        let sync_us = elapsed_us(sync_started);
        match sync_result {
            Ok(()) => {
                crate::record_router_save_commit_us(sync_us);
                crate::record_router_wal_batch(record_count, sync_us);
                for group in groups {
                    let barrier = group.barrier_ack;
                    if !group.batch.is_empty() {
                        router_wal_ack_success(
                            shard_id,
                            group.batch,
                            &group.payloads,
                            group.locations,
                            wal_state,
                            sync_files.first().map_or(Path::new(""), |(path, _)| path.as_path()),
                        );
                    }
                    if let Some(ack) = barrier {
                        let _ = ack.send(());
                    }
                }
            }
            Err(error) => {
                for group in groups {
                    if !group.batch.is_empty() {
                        router_wal_ack_error(group.batch, &error);
                    }
                }
            }
        }

        let _ = batch_guard.complete();
    }
}

fn router_wal_ack_success(
    shard_id: Option<usize>,
    batch: Vec<RouterWalAppendRequest>,
    payloads: &[(RouterWalPayload, bool, Option<RouterWalDiskLocation>)],
    locations: Vec<RouterWalRecordLocation>,
    wal_state: &Arc<Mutex<RouterWalState>>,
    path: &Path,
) {
    let Ok(guard) = crate::fatal_durability::WriteGuard::new(false) else { return };
    #[cfg(test)]
    let _pause = acknowledgement_test::before_apply(wal_state);
    if writer_check(path, "index_update").is_err() {
        crate::fatal_durability::fence(false);
        return;
    }
    let update_result = wal_state
        .lock()
        .map_err(|source| source.to_string())
        .map(|mut guard| {
            let _gate = crate::fatal_durability::publication().map_err(|e| e.to_string())?;
            for ((payload, sender_assigned, compacted_from), location) in
                payloads.iter().cloned().zip(locations.iter().cloned())
            {
                if let Some(old_loc) = compacted_from {
                    guard.apply_compacted_in_shard(
                        payload,
                        shard_id,
                        location,
                        sender_assigned,
                        &old_loc,
                    );
                } else {
                    guard.apply_in_shard(payload, shard_id, location, sender_assigned);
                }
            }
            Ok::<_, String>(())
        })
        .and_then(std::convert::identity);
    match update_result {
        Ok(()) => {
            for (request, location) in batch.into_iter().zip(locations) {
                let Ok(reply_guard) = crate::fatal_durability::WriteGuard::new(false) else {
                    return;
                };
                if writer_check(path, "writer_reply").is_err() {
                    crate::fatal_durability::fence(false);
                    return;
                }
                let Ok(_gate) = crate::fatal_durability::publication() else { return };
                request.reply.send(Ok(location));
                let _ = reply_guard.complete();
            }
        }
        Err(error) => {
            crate::fatal_durability::fence(false);
            for request in batch {
                request.reply.send(Err(NodeCoreError::ItestJson(format!(
                    "router WAL index lock poisoned: {error}"
                ))));
            }
        }
    }
    let _ = guard.complete();
}

fn router_wal_ack_error(batch: Vec<RouterWalAppendRequest>, error: &NodeCoreError) {
    crate::fatal_durability::fence(false);
    let message = error.to_string();
    for request in batch {
        request.reply.send(Err(NodeCoreError::ItestJson(message.clone())));
    }
}

struct RouterWalRecovery {
    state: RouterWalState,
    shards: BTreeMap<usize, RouterWalRecoveredShard>,
}

#[derive(Clone, Debug, Default)]
struct RouterWalRecoveredShard {
    last_segment_id: Option<u64>,
    current_offset: u64,
}

fn recover_router_wal(root: &Path) -> Result<RouterWalRecovery, NodeCoreError> {
    recover_router_wal_at(root, &BTreeMap::new())
}

fn recover_router_wal_at(
    root: &Path,
    anchors: &BTreeMap<String, u64>,
) -> Result<RouterWalRecovery, NodeCoreError> {
    let mut state = RouterWalState::default();
    let _legacy = recover_router_wal_directory(root, None, &mut state, anchors.get("").copied())?;
    let mut shards = BTreeMap::new();
    for (shard_id, shard_root) in router_wal_existing_shard_roots(root)? {
        let key = shard_root.strip_prefix(root).map_err(identity::error)?.to_string_lossy();
        let recovered = recover_router_wal_directory(
            &shard_root,
            Some(shard_id),
            &mut state,
            anchors.get(key.as_ref()).copied(),
        )?;
        durability_io::sync_dir(&shard_root)
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        if recovered.last_segment_id.is_some() {
            shards.insert(shard_id, recovered);
        }
    }
    durability_io::sync_dir(root).map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
    Ok(RouterWalRecovery { state, shards })
}

fn recover_router_wal_directory(
    root: &Path,
    shard_id: Option<usize>,
    state: &mut RouterWalState,
    anchor: Option<u64>,
) -> Result<RouterWalRecoveredShard, NodeCoreError> {
    let mut segments = router_wal_segment_ids(root)?;
    if let Some(anchor) = anchor {
        segments.retain(|segment| *segment >= anchor);
    }
    segments.sort_unstable();
    let newest = segments.last().copied();
    let mut current_offset = 0_u64;
    let mut last_segment_id = None;
    for segment_id in segments {
        let offset = recover_router_wal_segment(
            root,
            shard_id,
            segment_id,
            newest == Some(segment_id),
            state,
        )?;
        current_offset = offset;
        last_segment_id = Some(segment_id);
    }
    Ok(RouterWalRecoveredShard { last_segment_id, current_offset })
}

fn recover_router_wal_segment(
    root: &Path,
    shard_id: Option<usize>,
    segment_id: u64,
    newest: bool,
    state: &mut RouterWalState,
) -> Result<u64, NodeCoreError> {
    let path = router_wal_segment_path(root, segment_id);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
    // Only a newest header with no following bytes can be an empty crash residue.
    let size =
        file.metadata().map_err(|source| NodeCoreError::ItestJson(source.to_string()))?.len();
    let mut header_repaired = false;
    if newest && size <= ROUTER_WAL_MAGIC.len() as u64 {
        let mut header = Vec::new();
        file.read_to_end(&mut header)
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        file.rewind().map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        if header != ROUTER_WAL_MAGIC {
            durability_io::set_len(&file, &path, 0)
                .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
            durability_io::write_header(&mut file, &path, ROUTER_WAL_MAGIC)
                .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
            file.rewind().map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
            header_repaired = true;
        }
    }
    identity::repair_empty_header(&mut file, &path, newest)
        .map_err(|cause| identity::segment_error(&path, cause))?;
    let mut offset =
        read_router_wal_magic(&mut file).map_err(|cause| identity::segment_error(&path, cause))?;
    loop {
        let record_offset = offset;
        let Some((stored, len)) = read_router_wal_record(&mut file)? else {
            break;
        };
        offset = offset.saturating_add(8 + u64::from(len));
        let location = RouterWalRecordLocation { segment_id, offset: record_offset, len };
        let sender_assigned = stored.sender_assigned();
        let payload = identity::decode_payload(stored, state)?;
        state.apply_in_shard(payload, shard_id, location, sender_assigned);
    }
    if !header_repaired && (newest || offset != size) {
        durability_io::set_len(&file, &path, offset)
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
    }
    durability_io::sync_file(&file, &path)
        .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
    Ok(offset)
}

fn materialize_router_wal_submission(
    root: &Path,
    files: &mut BTreeMap<(Option<usize>, u64), File>,
    indexed: RouterWalIndexedSubmission,
) -> Result<RouterWalSubmissionRecord, NodeCoreError> {
    let entry = match &indexed.logged_entry_meta {
        Some(expected) => {
            Some(read_router_wal_entry_cached(root, files, &indexed.disk_location, expected)?)
        }
        None => None,
    };
    Ok(RouterWalSubmissionRecord {
        replay_key: indexed.replay_key,
        replay_expires_at: indexed.replay_expires_at,
        entry,
        accepted_at: indexed.accepted_at,
        local_delivery: indexed.local_delivery,
        location: indexed.disk_location.location,
    })
}

fn read_router_wal_entry_from_reader_cache(
    root: &Path,
    files: &mut BTreeMap<(PathBuf, Option<usize>, u64), File>,
    disk_location: &RouterWalDiskLocation,
    expected: &RouterWalEntryMeta,
) -> Result<InboxEntry, NodeCoreError> {
    let key = (root.to_path_buf(), disk_location.shard_id, disk_location.location.segment_id);
    let file = match files.entry(key) {
        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::btree_map::Entry::Vacant(slot) => {
            let directory = match disk_location.shard_id {
                Some(shard_id) => router_wal_shard_root(root, shard_id),
                None => root.to_path_buf(),
            };
            let path = router_wal_segment_path(&directory, disk_location.location.segment_id);
            let opened = File::open(&path).map_err(identity::error)?;
            slot.insert(opened)
        }
    };
    read_router_wal_entry_from_file(file, disk_location, expected)
}

fn read_router_wal_entry_cached(
    root: &Path,
    files: &mut BTreeMap<(Option<usize>, u64), File>,
    disk_location: &RouterWalDiskLocation,
    expected: &RouterWalEntryMeta,
) -> Result<InboxEntry, NodeCoreError> {
    let key = (disk_location.shard_id, disk_location.location.segment_id);
    let file = match files.entry(key) {
        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::btree_map::Entry::Vacant(slot) => {
            let directory = match disk_location.shard_id {
                Some(shard_id) => router_wal_shard_root(root, shard_id),
                None => root.to_path_buf(),
            };
            let path = router_wal_segment_path(&directory, disk_location.location.segment_id);
            let opened = File::open(&path).map_err(identity::error)?;
            slot.insert(opened)
        }
    };
    read_router_wal_entry_from_file(file, disk_location, expected)
}

fn read_router_wal_entry_from_file(
    file: &mut File,
    disk_location: &RouterWalDiskLocation,
    expected: &RouterWalEntryMeta,
) -> Result<InboxEntry, NodeCoreError> {
    file.seek(io::SeekFrom::Start(disk_location.location.offset)).map_err(identity::error)?;
    let mut header = [0_u8; 8];
    file.read_exact(&mut header).map_err(identity::error)?;
    let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let expected_crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if len != disk_location.location.len {
        return Err(identity::error("indexed router WAL record length mismatch"));
    }
    let len_usize = usize::try_from(len).map_err(identity::error)?;
    let mut payload = vec![0_u8; len_usize];
    file.read_exact(&mut payload).map_err(identity::error)?;
    if crc32fast::hash(&payload) != expected_crc {
        return Err(identity::error("indexed router WAL record CRC mismatch"));
    }
    let stored = postcard::from_bytes::<StoredRouterWalPayload>(&payload)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
    let RouterWalPayload::Submission { entry: Some(entry), .. } =
        RouterWalPayload::try_from(stored)?
    else {
        return Err(identity::error("indexed router WAL record missing inbox entry"));
    };
    if entry.target_delivery_id != expected.target_delivery_id
        || entry.inbox_seq != expected.inbox_seq
        || entry.envelope.envelope_id != expected.envelope_id
    {
        return Err(identity::error("indexed router WAL record coordinate mismatch"));
    }
    Ok(*entry)
}

fn read_router_wal_magic(file: &mut File) -> Result<u64, NodeCoreError> {
    identity::read_header(file).map(|header| header.0)
}

fn read_router_wal_record(
    file: &mut File,
) -> Result<Option<(StoredRouterWalPayload, u32)>, NodeCoreError> {
    let mut header = [0_u8; 8];
    match file.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(NodeCoreError::ItestJson(error.to_string())),
    }
    let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let expected_crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let current_pos =
        file.stream_position().map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
    let file_len =
        file.metadata().map_err(|error| NodeCoreError::ItestJson(error.to_string()))?.len();
    if u64::from(len) > file_len.saturating_sub(current_pos) {
        return Ok(None);
    }
    let len_usize = usize::try_from(len).unwrap_or(usize::MAX);
    let mut payload = vec![0_u8; len_usize];
    match file.read_exact(&mut payload) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(NodeCoreError::ItestJson(error.to_string())),
    }
    if crc32fast::hash(&payload) != expected_crc {
        return Ok(None);
    }
    let payload = postcard::from_bytes::<StoredRouterWalPayload>(&payload)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
    Ok(Some((payload, len)))
}

fn router_wal_segment_ids(root: &Path) -> Result<Vec<u64>, NodeCoreError> {
    let mut ids = Vec::new();
    if !root.exists() {
        return Ok(ids);
    }
    for entry in fs::read_dir(root)
        .map_err(|source| NodeCoreError::StoreDirectory { path: root.to_path_buf(), source })?
    {
        let entry = entry.map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(id) = router_wal_segment_id_from_name(&name) {
            ids.push(id);
        }
    }
    Ok(ids)
}

fn router_wal_existing_shard_roots(root: &Path) -> Result<Vec<(usize, PathBuf)>, NodeCoreError> {
    let mut shards = Vec::new();
    for entry in fs::read_dir(root)
        .map_err(|source| NodeCoreError::StoreDirectory { path: root.to_path_buf(), source })?
    {
        let entry = entry.map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
        if !entry
            .file_type()
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?
            .is_dir()
        {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(shard_id) = router_wal_shard_id_from_name(&name) {
            shards.push((shard_id, entry.path()));
        }
    }
    shards.sort_unstable_by_key(|(shard_id, _path)| *shard_id);
    Ok(shards)
}

fn router_wal_segment_id_from_name(name: &str) -> Option<u64> {
    name.strip_prefix("router-wal-")
        .and_then(|value| value.strip_suffix(".wal"))
        .and_then(|value| value.parse().ok())
}

fn router_wal_shard_id_from_name(name: &str) -> Option<usize> {
    name.strip_prefix(ROUTER_WAL_SHARD_DIR_PREFIX).and_then(|value| value.parse().ok())
}

fn router_wal_shard_root(root: &Path, shard_id: usize) -> PathBuf {
    root.join(format!("{ROUTER_WAL_SHARD_DIR_PREFIX}{shard_id:04}"))
}

fn router_wal_now() -> i64 {
    i64::try_from(crate::now_unix_seconds()).unwrap_or(i64::MAX)
}

fn router_wal_segment_path(root: &Path, segment_id: u64) -> PathBuf {
    root.join(format!("router-wal-{segment_id:020}.wal"))
}

fn router_wal_shard_for_payload(payload: &RouterWalPayload, shard_count: usize) -> usize {
    let key = match payload {
        RouterWalPayload::Submission { replay_key, entry, .. } => {
            entry.as_ref().map_or(replay_key.as_str(), |entry| entry.target_delivery_id.as_str())
        }
    };
    let hash = crc32fast::hash(key.as_bytes());
    usize::try_from(u64::from(hash) % u64::try_from(shard_count.max(1)).unwrap_or(1)).unwrap_or(0)
}

fn push_unique_router_wal_file(
    files: &mut Vec<(PathBuf, Arc<File>)>,
    path: &Path,
    file: &Arc<File>,
) {
    if !files.iter().any(|(_, existing)| Arc::ptr_eq(existing, file)) {
        files.push((path.to_path_buf(), Arc::clone(file)));
    }
}

fn sync_router_wal_files(files: &[(PathBuf, Arc<File>)]) -> Result<(), NodeCoreError> {
    for (path, file) in files {
        durability_io::sync_file(file, path)
            .map_err(|source| NodeCoreError::ItestJson(source.to_string()))?;
    }
    Ok(())
}

/// Writes a record in the format used before acceptance times were logged (test fixture).
#[cfg(test)]
pub(crate) fn write_legacy_router_wal_segment(
    root: &Path,
    replay_key: &str,
    replay_expires_at: i64,
    entry: &InboxEntry,
) -> Result<(), NodeCoreError> {
    fs::create_dir_all(root).map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
    let stored = StoredRouterWalPayload::Submission {
        replay_key: replay_key.to_owned(),
        replay_expires_at,
        entry: Some(Box::new(StoredRouterWalInboxEntry::try_from(entry)?)),
    };
    let encoded = postcard::to_allocvec(&stored)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
    let mut file = File::create(router_wal_segment_path(root, 0))
        .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
    file.write_all(ROUTER_WAL_MAGIC)
        .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
    write_router_wal_record_to_file(&file, &encoded)
}

/// Writes a current deadline-bound record for startup durability fixtures.
#[cfg(test)]
pub(crate) fn write_current_router_wal_segment(
    root: &Path,
    replay_key: &str,
    replay_expires_at: i64,
    entry: &InboxEntry,
) -> Result<(), NodeCoreError> {
    fs::create_dir_all(root).map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
    let stored = StoredRouterWalPayload::SubmissionAccepted {
        accepted_at: entry.envelope.created_at,

        replay_key: crate::tests::request_replay_fixture(replay_key),
        replay_expires_at,
        entry: Some(Box::new(StoredRouterWalInboxEntry::try_from(entry)?)),
    };
    let encoded = postcard::to_allocvec(&stored)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
    let mut file = File::create(router_wal_segment_path(root, 0))
        .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
    file.write_all(ROUTER_WAL_MAGIC)
        .map_err(|error| NodeCoreError::ItestJson(error.to_string()))?;
    write_router_wal_record_to_file(&file, &encoded)
}

fn writer_check(path: &Path, operation: &str) -> Result<(), NodeCoreError> {
    crate::fatal_durability::check()?;
    #[cfg(any(test, feature = "durability-test-hooks"))]
    crate::durability_test_hooks::notify(path, operation, false).map_err(identity::error)?;
    #[cfg(not(any(test, feature = "durability-test-hooks")))]
    let _ = (path, operation);
    Ok(())
}
fn write_router_wal_record_to_file(file: &File, encoded: &[u8]) -> Result<(), NodeCoreError> {
    write_router_wal_record_with_path(file, encoded, Path::new(""))
}
fn write_router_wal_record_with_path(
    file: &File,
    encoded: &[u8],
    path: &Path,
) -> Result<(), NodeCoreError> {
    let len = u32::try_from(encoded.len())
        .map_err(|_| NodeCoreError::ItestJson("router WAL record too large".to_owned()))?;
    let crc = crc32fast::hash(encoded);
    let mut writer = file;
    for (operation, bytes) in [
        ("record_length", len.to_le_bytes().as_slice()),
        ("record_crc", crc.to_le_bytes().as_slice()),
        ("record_payload", encoded),
    ] {
        durability_io::boundary(path, operation, || writer.write_all(bytes))
            .map_err(identity::error)?;
    }
    Ok(())
}

fn router_wal_usize_env(name: &str, default: usize) -> usize {
    crate::environment::parsed::<usize>(name).filter(|value| *value > 0).unwrap_or(default)
}

fn router_wal_u64_env(name: &str, default: u64) -> u64 {
    crate::environment::parsed::<u64>(name).filter(|value| *value > 0).unwrap_or(default)
}

fn router_wal_pipeline_enabled() -> bool {
    crate::environment::var(ROUTER_WAL_PIPELINE_ENV).is_ok_and(|value| {
        value == "1" || value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("on")
    })
}

fn router_wal_shard_count() -> usize {
    crate::environment::parsed::<usize>(ROUTER_WAL_SHARDS_ENV)
        .filter(|value| *value > 0)
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(8, usize::from))
        .max(1)
}

fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod acknowledgement_test;

#[cfg(test)]
mod retired_format_tests;
