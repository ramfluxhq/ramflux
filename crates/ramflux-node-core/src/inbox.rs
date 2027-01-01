// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]

use crate::{NodeCoreError, WakeHint};
use redb::{ReadableDatabase, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

mod ack_candidate;
#[cfg(test)]
mod ijson_tests;
mod pending_row;
mod pending_rows;
#[cfg(test)]
mod settlement_tests;

pub(crate) use pending_row::PendingInboxRow;

pub const ROUTER_ACK_WINDOW: usize = 1024;
/// Default maximum pending unacknowledged deliveries retained per offline mailbox before
/// oldest deliveries overflow into bounded dead-letter metadata.
pub const ROUTER_MAX_PENDING_PER_TARGET: usize = 2048;
/// Default maximum pending unacknowledged payload bytes retained per offline mailbox (`32 MiB`).
pub const ROUTER_MAX_PENDING_BYTES_PER_TARGET: u64 = 32 * 1024 * 1024;
const ROUTER_MAX_PENDING_PER_TARGET_ENV: &str = "RAMFLUX_ROUTER_MAX_PENDING_PER_TARGET";
const ROUTER_MAX_PENDING_BYTES_PER_TARGET_ENV: &str = "RAMFLUX_ROUTER_MAX_PENDING_BYTES_PER_TARGET";
/// NACKs accepted for one delivery before it leaves the redelivery window.
pub const ROUTER_NACK_RETRY_LIMIT: u32 = 3;
/// Metadata-only dead-letter records retained per mailbox.
pub const ROUTER_DEAD_LETTER_LIMIT: usize = 128;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InboxEntry {
    pub inbox_seq: u64,
    pub target_delivery_id: String,
    pub envelope: ramflux_protocol::Envelope,
}

impl Clone for InboxEntry {
    fn clone(&self) -> Self {
        #[cfg(test)]
        CLONED_ENTRIES.with(|counts| {
            *counts.borrow_mut().entry(self.target_delivery_id.clone()).or_default() += 1;
        });
        Self {
            inbox_seq: self.inbox_seq,
            target_delivery_id: self.target_delivery_id.clone(),
            envelope: self.envelope.clone(),
        }
    }
}
#[cfg(test)]
thread_local! { pub(crate) static CLONED_ENTRIES: std::cell::RefCell<BTreeMap<String,usize>> = const { std::cell::RefCell::new(BTreeMap::new()) }; }

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CursorAckState {
    pub target_delivery_id: String,
    pub inbox_seq: u64,
    pub last_envelope_id: Option<String>,
    #[serde(default)]
    pub settled_inbox_seq: u64,
    #[serde(default)]
    pub issued_inbox_seq: u64,
    #[serde(default)]
    pub recent_ack_ids: VecDeque<String>,
    pub acked_envelope_ids: BTreeSet<String>,
    #[serde(default)]
    pub acked_inbox_seqs: BTreeSet<u64>,
    #[serde(default)]
    pub last_acknowledged_inbox_seq: Option<u64>,
    pub nacked_envelope_ids: BTreeMap<String, ramflux_protocol::NackReason>,
    /// NACK count per outstanding sequence; bounded by the pending mailbox.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nack_attempts: BTreeMap<u64, u32>,
    /// Retired deliveries whose ciphertext was dropped so the ACK window can move.
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    pub dead_letters: VecDeque<DeadLetterRecord>,
    /// Sequences retired by the last mutation; storage removes their rows. Never persisted.
    #[serde(skip)]
    pub retired_inbox_seqs: Vec<u64>,
}

/// Why a delivery left the redelivery window without an ACK.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeadLetterReason {
    Nacked(ramflux_protocol::NackReason),
    AckWindowOverflow,
}

/// Dead letters keep no ciphertext: only the sequence, envelope id and reason.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DeadLetterRecord {
    pub inbox_seq: u64,
    pub envelope_id: String,
    pub reason: DeadLetterReason,
    pub retain_until: i64,
}

/// Retention deadline for a delivery accepted at server time `accepted_at`.
///
/// The envelope's own expiry applies, but never beyond seven days after acceptance, so a
/// future-dated `created_at` cannot extend storage.
#[must_use]
pub fn inbox_retain_until(envelope: &ramflux_protocol::Envelope, accepted_at: i64) -> i64 {
    let cap = ramflux_protocol::MAX_ENVELOPE_TTL_SECONDS;
    envelope
        .created_at
        .saturating_add(i64::from(envelope.ttl).min(cap))
        .min(accepted_at.saturating_add(cap))
}

impl CursorAckState {
    fn bound_receipts(&mut self) -> Vec<String> {
        let mut evicted = Vec::new();
        while self.dead_letters.len() > ROUTER_DEAD_LETTER_LIMIT {
            self.dead_letters.pop_front();
        }
        if self.recent_ack_ids.is_empty() {
            self.recent_ack_ids
                .extend(self.acked_envelope_ids.iter().rev().take(ROUTER_ACK_WINDOW).cloned());
        }
        while self.recent_ack_ids.len() > ROUTER_ACK_WINDOW {
            if let Some(old) = self.recent_ack_ids.pop_front() {
                evicted.push(old);
            }
        }
        let retained: BTreeSet<String> = self.recent_ack_ids.iter().cloned().collect();
        for old in std::mem::replace(&mut self.acked_envelope_ids, retained) {
            if !self.acked_envelope_ids.contains(&old) {
                evicted.push(old);
            }
        }
        while self.nacked_envelope_ids.len() > ROUTER_ACK_WINDOW {
            if let Some((old, _)) = self.nacked_envelope_ids.pop_first() {
                evicted.push(old);
            }
        }
        evicted
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EnvelopeSubmitResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_refusal: Option<ramflux_protocol::home_migration::Refusal>,
    pub outcome: String,
    pub target_delivery_id: String,
    pub inbox_seq: Option<u64>,
    pub cursor: Option<InboxCursorResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nack: Option<ramflux_protocol::Nack>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InboxCursorResponse {
    pub target_delivery_id: String,
    pub inbox_seq: u64,
    pub last_envelope_id: Option<String>,
    pub acked_envelope_ids: Vec<String>,
    pub nacked_envelope_ids: BTreeMap<String, ramflux_protocol::NackReason>,
}

/// Legacy ACK replies retain their cursor shape; temporary refusal has an explicit code.
#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum RouterAckResponse {
    Cursor(InboxCursorResponse),
    Rejected { reason: String },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TargetAckRequest {
    pub target_delivery_id: String,
    pub ack: ramflux_protocol::Ack,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TargetNackRequest {
    pub target_delivery_id: String,
    pub nack: ramflux_protocol::Nack,
}

impl From<&CursorAckState> for InboxCursorResponse {
    fn from(cursor: &CursorAckState) -> Self {
        Self {
            target_delivery_id: cursor.target_delivery_id.clone(),
            inbox_seq: cursor.inbox_seq,
            last_envelope_id: cursor.last_envelope_id.clone(),
            acked_envelope_ids: cursor.acked_envelope_ids.iter().cloned().collect(),
            nacked_envelope_ids: cursor.nacked_envelope_ids.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(try_from = "persisted::StoredInbox")]
pub struct OpaqueDeviceInbox {
    next_seq: BTreeMap<String, u64>,
    #[serde(skip)]
    pub(crate) publication:
        Option<std::sync::Arc<crate::router_store::publication::PublicationCore>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) aborted_ranges: BTreeMap<String, Vec<(u64, u64)>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    incarnations: BTreeMap<String, String>,
    /// One row per retained live delivery, rebuilt from durable rows at startup.
    /// ACK, NACK retirement, expiry, abort cleanup and target removal release it.
    #[serde(with = "pending_rows")]
    pub(crate) pending: BTreeMap<String, BTreeMap<crate::inbox_page::SequenceKey, PendingInboxRow>>,
    #[serde(skip)]
    pending_bytes: BTreeMap<String, u64>,
    cursors: BTreeMap<String, CursorAckState>,
    /// At most `ROUTER_DEAD_LETTER_LIMIT` per target; rebuilt on restore, released
    /// on metadata eviction, expiry, snapshot filtering, or target removal.
    #[serde(skip)]
    pub(crate) dead_letter_index:
        BTreeMap<String, BTreeMap<crate::inbox_page::SequenceKey, DeadLetterRecord>>,
    /// Server-assigned retention deadline per pending sequence.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retain_until: BTreeMap<String, BTreeMap<u64, i64>>,
    #[serde(skip)]
    expiry: InboxExpiryIndex,
    #[serde(skip)]
    checkpoint_due: BTreeSet<String>,
    /// Envelope ids evicted from pending/receipt windows, waiting for shard-external unindexing.
    #[serde(skip)]
    evicted_envelope_ids: Vec<(String, String)>,
}

/// Deadline-ordered index so expiry touches only due deliveries.
#[derive(Clone, Debug, Default)]
struct InboxExpiryIndex {
    ready: bool,
    due: BTreeSet<(i64, String, u64)>,
}

impl PartialEq for OpaqueDeviceInbox {
    fn eq(&self, other: &Self) -> bool {
        self.next_seq == other.next_seq
            && self.incarnations == other.incarnations
            && self.pending == other.pending
            && self.cursors == other.cursors
            && self.retain_until == other.retain_until
    }
}

impl Eq for OpaqueDeviceInbox {}

impl OpaqueDeviceInbox {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn append_published(
        &mut self,
        envelope: ramflux_protocol::Envelope,
        now: i64,
    ) -> Result<InboxEntry, NodeCoreError> {
        if let Some(core) = &self.publication {
            let id = self
                .incarnation_id(&envelope.target_delivery_id)
                .ok_or_else(|| NodeCoreError::Redb("uninitialized publication target".into()))?;
            let sequence = crate::router_store::publication::operation_allocate(
                core,
                &envelope.target_delivery_id,
                id,
            )?;
            self.next_seq.insert(envelope.target_delivery_id.clone(), sequence);
        }
        Ok(self.append_at(envelope, now))
    }

    fn published_limit(&self, target: &str) -> u64 {
        self.publication.as_ref().map_or(u64::MAX, |core| {
            self.incarnation_id(target).map_or(0, |id| core.view(target, id).0)
        })
    }

    pub(crate) fn filter_published(
        &mut self,
        views: &crate::router_store::publication::PublishedViews,
    ) {
        for (target, view) in views {
            let limit = &view.issued;
            let aborted = &view.aborted;
            let Some(id) = &view.incarnation else {
                self.remove_target(target);
                continue;
            };
            self.incarnations.insert(target.clone(), id.clone());
            self.aborted_ranges.insert(target.clone(), aborted.clone());
            if let Some(entries) = self.pending.get_mut(target) {
                entries.retain(|_, entry| {
                    entry.inbox_seq <= *limit
                        && !aborted.iter().any(|(a, b)| (*a..=*b).contains(&entry.inbox_seq))
                });
                let bytes: u64 = entries
                    .values()
                    .map(PendingInboxRow::estimated_bytes)
                    .fold(0_u64, u64::saturating_add);
                if bytes > 0 {
                    self.pending_bytes.insert(target.clone(), bytes);
                } else {
                    self.pending_bytes.remove(target);
                }
            } else {
                self.pending_bytes.remove(target);
            }
            if let Some(deadlines) = self.retain_until.get_mut(target) {
                deadlines.retain(|seq, _| *seq <= *limit);
            }
            self.next_seq.insert(target.clone(), limit.saturating_add(1));
            if let Some(cursor) = self.cursors.get_mut(target) {
                cursor.issued_inbox_seq = cursor.issued_inbox_seq.min(*limit);
                cursor.settled_inbox_seq = view.settled;
                cursor.inbox_seq = cursor.inbox_seq.min(*limit);
                cursor.acked_inbox_seqs.retain(|seq| *seq <= *limit);
                cursor.nack_attempts.retain(|seq, _| *seq <= *limit);
                cursor.dead_letters.retain(|row| row.inbox_seq <= *limit);
            }
        }
        for target in views.keys() {
            self.rebuild_dead_letter_index(target);
        }
        self.publication = None;
        self.expiry = InboxExpiryIndex::default();
    }

    /// Appends at the current server time.
    pub fn append(&mut self, envelope: ramflux_protocol::Envelope) -> InboxEntry {
        let now = i64::try_from(crate::now_unix_seconds()).unwrap_or(i64::MAX);
        self.append_at(envelope, now)
    }

    /// Appends a delivery accepted at server time `now`.
    pub fn append_at(&mut self, envelope: ramflux_protocol::Envelope, now: i64) -> InboxEntry {
        let target_delivery_id = envelope.target_delivery_id.clone();
        let retain_until = inbox_retain_until(&envelope, now);
        let next_seq = self.next_seq.entry(target_delivery_id.clone()).or_insert(1);
        let entry = InboxEntry {
            inbox_seq: *next_seq,
            target_delivery_id: target_delivery_id.clone(),
            envelope,
        };
        *next_seq = next_seq.saturating_add(1);
        let row = PendingInboxRow::from_entry(entry.clone());
        let row_bytes = row.estimated_bytes();
        if let Some(previous) = self
            .pending
            .entry(target_delivery_id.clone())
            .or_default()
            .insert(entry.inbox_seq.into(), row)
        {
            self.sub_pending_bytes(&target_delivery_id, previous.estimated_bytes());
        }
        self.add_pending_bytes(&target_delivery_id, row_bytes);
        self.cursors
            .entry(target_delivery_id.clone())
            .or_insert(CursorAckState { target_delivery_id, ..CursorAckState::default() })
            .issued_inbox_seq = entry.inbox_seq;
        self.set_deadline(&entry.target_delivery_id, entry.inbox_seq, retain_until);
        entry
    }

    pub(crate) fn demote_pending_to_wal(
        &mut self,
        target: &str,
        seq: u64,
        wal: crate::router_wal::WalBackedInboxEntry,
    ) {
        let mut delta = None;
        if let Some(row) = self.pending.get_mut(target).and_then(|rows| rows.get_mut(&seq)) {
            let before = row.estimated_bytes();
            row.demote_to_wal(wal);
            let after = row.estimated_bytes();
            delta = Some((before, after));
        }
        if let Some((before, after)) = delta {
            self.sub_pending_bytes(target, before);
            self.add_pending_bytes(target, after);
        }
    }

    fn add_pending_bytes(&mut self, target: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let entry = self.pending_bytes.entry(target.to_owned()).or_default();
        *entry = entry.saturating_add(bytes);
    }

    fn sub_pending_bytes(&mut self, target: &str, bytes: u64) {
        if let Some(entry) = self.pending_bytes.get_mut(target) {
            *entry = entry.saturating_sub(bytes);
            if *entry == 0 {
                self.pending_bytes.remove(target);
            }
        }
    }

    #[must_use]
    pub(crate) fn target_pending_bytes(&self, target: &str) -> u64 {
        self.pending_bytes.get(target).copied().unwrap_or_else(|| {
            self.pending.get(target).map_or(0, |rows| {
                rows.values().map(PendingInboxRow::estimated_bytes).fold(0_u64, u64::saturating_add)
            })
        })
    }

    /// Server retention deadline of a pending delivery.
    #[must_use]
    pub fn retain_until(&self, entry: &InboxEntry) -> i64 {
        self.retain_until_seq(&entry.target_delivery_id, entry.inbox_seq)
    }

    #[must_use]
    pub(crate) fn retain_until_seq(&self, target: &str, seq: u64) -> i64 {
        self.retain_until
            .get(target)
            .and_then(|deadlines| deadlines.get(&seq))
            .copied()
            .unwrap_or(i64::MIN)
    }

    #[must_use]
    pub(crate) fn retain_until_row(&self, row: &PendingInboxRow) -> i64 {
        self.retain_until_seq(&row.target_delivery_id, row.inbox_seq)
    }

    #[must_use]
    pub(crate) fn pending_count(&self, target: &str) -> usize {
        self.pending.get(target).map_or(0, BTreeMap::len)
    }

    #[must_use]
    pub(crate) fn has_any_pending(&self) -> bool {
        self.pending.values().any(|rows| !rows.is_empty())
    }

    pub(crate) fn set_deadline(&mut self, target: &str, seq: u64, deadline: i64) {
        let previous =
            self.retain_until.entry(target.to_owned()).or_default().insert(seq, deadline);
        if self.expiry.ready {
            if let Some(previous) = previous {
                self.expiry.due.remove(&(previous, target.to_owned(), seq));
            }
            self.expiry.due.insert((deadline, target.to_owned(), seq));
        }
    }

    fn ensure_expiry_index(&mut self) {
        if self.expiry.ready {
            return;
        }
        let mut due = BTreeSet::new();
        for entries in self.pending.values() {
            for row in entries.values() {
                due.insert((
                    self.retain_until_row(row),
                    row.target_delivery_id.clone(),
                    row.inbox_seq,
                ));
            }
        }
        self.expiry = InboxExpiryIndex { ready: true, due };
    }

    /// Removes one pending delivery and its deadline bookkeeping.
    pub(crate) fn retire_pending(&mut self, target: &str, seq: u64) -> Option<PendingInboxRow> {
        let entries = self.pending.get_mut(target)?;
        let row = entries.remove(&seq)?;
        let row_bytes = row.estimated_bytes();
        if entries.is_empty() {
            self.pending.remove(target);
            self.pending_bytes.remove(target);
        } else {
            self.sub_pending_bytes(target, row_bytes);
        }
        let deadline = self.retain_until_row(&row);
        if let Some(deadlines) = self.retain_until.get_mut(target) {
            deadlines.remove(&seq);
            if deadlines.is_empty() {
                self.retain_until.remove(target);
            }
        }
        if self.expiry.ready {
            self.expiry.due.remove(&(deadline, target.to_owned(), seq));
        }
        Some(row)
    }

    #[must_use]
    pub fn pull_after(
        &self,
        target_delivery_id: &str,
        after_inbox_seq: u64,
        limit: usize,
    ) -> Vec<InboxEntry> {
        self.pull_after_checked(target_delivery_id, after_inbox_seq, limit).unwrap_or_default()
    }

    /// Reads pending deliveries after `after_inbox_seq`, failing closed on storage corruption.
    /// # Errors
    /// Returns durability fence or WAL entry read errors without releasing partial data.
    pub fn pull_after_checked(
        &self,
        target_delivery_id: &str,
        after_inbox_seq: u64,
        limit: usize,
    ) -> Result<Vec<InboxEntry>, NodeCoreError> {
        crate::fatal_durability::check()?;
        let Some(entries) = self.pending.get(target_delivery_id) else {
            return Ok(Vec::new());
        };
        let published = self.published_limit(target_delivery_id);
        let mut cache = crate::router_wal::RouterWalFileCache::default();
        let mut out = Vec::new();
        for (_, row) in entries
            .range((
                std::ops::Bound::Excluded(crate::inbox_page::SequenceKey(after_inbox_seq)),
                std::ops::Bound::Unbounded,
            ))
            .take_while(|(_, row)| row.inbox_seq <= published)
            .take(limit)
        {
            let entry = row.resolve_cached(&mut cache)?;
            out.push(entry.into_owned());
        }
        Ok(out)
    }

    /// Reads only deliveries still inside their retention deadline, without mutating the shard.
    ///
    /// The page holds at most `limit` entries and stops before the encoded entries would pass
    /// [`crate::PAGE_BYTE_CAP`], so the complete frame that carries them stays below the frame
    /// limit. The first entry is always included: admission already bounds a single entry's
    /// frame below the limit. A short page is therefore not the end of the backlog; callers
    /// continue from the last returned sequence until a read returns no entry.
    #[must_use]
    pub fn pull_live_after(
        &self,
        target_delivery_id: &str,
        after_inbox_seq: u64,
        limit: usize,
        now: i64,
    ) -> Vec<InboxEntry> {
        self.pull_live_after_checked(target_delivery_id, after_inbox_seq, limit, now)
            .unwrap_or_default()
    }

    /// Checked variant of [`Self::pull_live_after`] that fails closed on storage read errors.
    /// # Errors
    /// Returns durability fence or WAL entry read errors without releasing an empty page.
    pub fn pull_live_after_checked(
        &self,
        target_delivery_id: &str,
        after_inbox_seq: u64,
        limit: usize,
        now: i64,
    ) -> Result<Vec<InboxEntry>, NodeCoreError> {
        crate::fatal_durability::check()?;
        let Some(entries) = self.pending.get(target_delivery_id) else {
            return Ok(Vec::new());
        };
        let published = self.published_limit(target_delivery_id);
        let live = entries
            .range((
                std::ops::Bound::Excluded(crate::inbox_page::SequenceKey(after_inbox_seq)),
                std::ops::Bound::Unbounded,
            ))
            .map(|(_, row)| row)
            .take_while(|row| row.inbox_seq <= published)
            .filter(|row| self.retain_until_row(row) > now)
            .take(limit);
        let mut cache = crate::router_wal::RouterWalFileCache::default();
        let mut page = Vec::new();
        let mut bytes = 0_usize;
        for row in live {
            let entry = row.resolve_cached(&mut cache)?;
            // Entries are separated by one comma inside the JSON array.
            let added = crate::entry_bound::serialized_size(entry.as_ref())
                .unwrap_or(usize::MAX)
                .saturating_add(usize::from(!page.is_empty()));
            let total = bytes.saturating_add(added);
            if !page.is_empty() && total > crate::PAGE_BYTE_CAP {
                break;
            }
            bytes = total;
            page.push(entry.into_owned());
        }
        Ok(page)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn apply_ack(
        &mut self,
        ack: &ramflux_protocol::Ack,
    ) -> Result<CursorAckState, NodeCoreError> {
        let Some(target_delivery_id) = self.target_for_envelope(&ack.envelope_id) else {
            if let Some(cursor) = self
                .cursors
                .values()
                .find(|cursor| cursor.acked_envelope_ids.contains(&ack.envelope_id))
            {
                return Ok(cursor.clone());
            }
            return Err(NodeCoreError::EnvelopeNotFound(ack.envelope_id.clone()));
        };
        self.apply_ack_for_target(&target_delivery_id, ack)
    }

    /// A server-assigned sequence selects one delivery even when sender-chosen IDs collide.
    /// # Errors
    /// Rejects missing deliveries, mismatched IDs, and missing sequence selectors.
    pub fn apply_ack_for_target(
        &mut self,
        target: &str,
        ack: &ramflux_protocol::Ack,
    ) -> Result<CursorAckState, NodeCoreError> {
        let entry_seq = match ack.ext.ext.get("inbox_seq") {
            Some(value) => value.as_u64().filter(|seq| *seq > 0).ok_or_else(|| {
                NodeCoreError::InvalidInboxSequence {
                    target: target.into(),
                    envelope_id: ack.envelope_id.clone(),
                }
            })?,
            None => {
                return Err(NodeCoreError::MissingInboxSequence {
                    target: target.into(),
                    envelope_id: ack.envelope_id.clone(),
                });
            }
        };
        let pending = self.pending.get(target).and_then(|entries| entries.get(&entry_seq));
        if let Some(row) = pending {
            if row.envelope_id != ack.envelope_id {
                return Err(NodeCoreError::EnvelopeNotFound(ack.envelope_id.clone()));
            }
        } else if !self.cursors.get(target).is_some_and(|cursor| {
            cursor.acked_inbox_seqs.contains(&entry_seq) || entry_seq <= cursor.settled_inbox_seq
        }) {
            return Err(NodeCoreError::EnvelopeNotFound(ack.envelope_id.clone()));
        }
        self.check_ack_window_room(target, entry_seq)?;
        let cursor = self.cursors.entry(target.into()).or_insert(CursorAckState {
            target_delivery_id: target.into(),
            ..CursorAckState::default()
        });
        cursor.retired_inbox_seqs.clear();
        self.make_ack_window_room(target, entry_seq);
        let cursor = self.cursors.entry(target.into()).or_insert(CursorAckState {
            target_delivery_id: target.into(),
            ..CursorAckState::default()
        });
        cursor.inbox_seq = cursor.inbox_seq.max(entry_seq);
        cursor.last_envelope_id = Some(ack.envelope_id.clone());
        cursor.last_acknowledged_inbox_seq = Some(entry_seq);
        if cursor.acked_envelope_ids.insert(ack.envelope_id.clone()) {
            cursor.recent_ack_ids.push_back(ack.envelope_id.clone());
        }
        let mut evicted = Vec::new();
        while cursor.recent_ack_ids.len() > ROUTER_ACK_WINDOW {
            if let Some(old) = cursor.recent_ack_ids.pop_front() {
                cursor.acked_envelope_ids.remove(&old);
                evicted.push(old);
            }
        }
        cursor.acked_inbox_seqs.insert(entry_seq);
        cursor.nack_attempts.remove(&entry_seq);
        let result = cursor.clone();
        self.retire_pending(target, entry_seq);
        self.advance_settled(target);
        for old in evicted {
            self.record_evicted_envelope_id(target, old);
        }
        Ok(self.cursors.get(target).cloned().unwrap_or(result))
    }

    // Refuse before touching the cursor or pending rows. A live pending head may
    // still be dead-lettered, but never to make room behind an unresolved guard.
    fn check_ack_window_room(&self, target: &str, entry_seq: u64) -> Result<(), NodeCoreError> {
        if let Some(cursor) = self.cursors.get(target)
            && cursor.acked_inbox_seqs.len() >= ROUTER_ACK_WINDOW
            && entry_seq > cursor.settled_inbox_seq.saturating_add(1)
            && !cursor.acked_inbox_seqs.contains(&entry_seq)
            && let Some(core) = &self.publication
            && let Some(id) = self.incarnation_id(target)
            && let Some(guard) = core.first_in_flight(target, id)
            && guard < entry_seq
            && cursor.acked_inbox_seqs.first().is_none_or(|seq| *seq >= guard)
        {
            return Err(NodeCoreError::AckBackpressureRetry);
        }
        Ok(())
    }

    /// One stuck delivery must not stall later ACKs: once the out-of-order window is full,
    /// the oldest outstanding deliveries move to the dead-letter record.
    fn make_ack_window_room(&mut self, target: &str, entry_seq: u64) {
        loop {
            let Some(cursor) = self.cursors.get(target) else {
                return;
            };
            if cursor.acked_inbox_seqs.len() < ROUTER_ACK_WINDOW
                || entry_seq <= cursor.settled_inbox_seq.saturating_add(1)
                || cursor.acked_inbox_seqs.contains(&entry_seq)
            {
                return;
            }
            let head = self
                .pending
                .get(target)
                .and_then(|entries| entries.range(..entry_seq).next().map(|(&seq, _)| seq.0));
            let Some(head) = head else {
                return;
            };
            self.dead_letter(target, head, DeadLetterReason::AckWindowOverflow);
            self.advance_settled(target);
        }
    }

    /// Drops the ciphertext and records only metadata, so redelivery and WAL replay skip it.
    fn dead_letter(&mut self, target: &str, seq: u64, reason: DeadLetterReason) {
        let Some(retain_until) = self
            .pending
            .get(target)
            .and_then(|entries| entries.get(&seq))
            .map(|row| self.retain_until_row(row))
        else {
            return;
        };
        let Some(row) = self.retire_pending(target, seq) else {
            return;
        };
        let cursor = self.cursors.entry(target.into()).or_insert(CursorAckState {
            target_delivery_id: target.into(),
            ..CursorAckState::default()
        });
        cursor.nack_attempts.remove(&seq);
        if seq > cursor.settled_inbox_seq {
            cursor.acked_inbox_seqs.insert(seq);
        }
        cursor.retired_inbox_seqs.push(seq);
        let dead_envelope_id = row.envelope_id.clone();
        cursor.dead_letters.push_back(DeadLetterRecord {
            inbox_seq: seq,
            envelope_id: row.envelope_id,
            reason,
            retain_until,
        });
        while cursor.dead_letters.len() > ROUTER_DEAD_LETTER_LIMIT {
            cursor.dead_letters.pop_front();
        }
        self.rebuild_dead_letter_index(target);
        self.checkpoint_due.insert(target.to_owned());
        self.record_evicted_envelope_id(target, dead_envelope_id);
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn apply_nack(
        &mut self,
        nack: &ramflux_protocol::Nack,
    ) -> Result<CursorAckState, NodeCoreError> {
        let Some(target_delivery_id) = self.target_for_envelope(&nack.envelope_id) else {
            if let Some(cursor) = self
                .cursors
                .values()
                .find(|cursor| cursor.nacked_envelope_ids.contains_key(&nack.envelope_id))
            {
                return Ok(cursor.clone());
            }
            if let Some(cursor) = self
                .cursors
                .values()
                .find(|cursor| cursor.acked_envelope_ids.contains(&nack.envelope_id))
            {
                return Ok(cursor.clone());
            }
            return Err(NodeCoreError::EnvelopeNotFound(nack.envelope_id.clone()));
        };
        self.apply_nack_for_target(&target_delivery_id, nack)
    }

    /// Records a NACK; after [`ROUTER_NACK_RETRY_LIMIT`] NACKs the delivery is dead-lettered.
    /// # Errors
    /// Rejects an invalid sequence selector or a missing sequence selector.
    pub fn apply_nack_for_target(
        &mut self,
        target: &str,
        nack: &ramflux_protocol::Nack,
    ) -> Result<CursorAckState, NodeCoreError> {
        let seq = match nack.ext.ext.get("inbox_seq") {
            Some(value) => Some(value.as_u64().filter(|seq| *seq > 0).ok_or_else(|| {
                NodeCoreError::InvalidInboxSequence {
                    target: target.into(),
                    envelope_id: nack.envelope_id.clone(),
                }
            })?),
            None => {
                return Err(NodeCoreError::MissingInboxSequence {
                    target: target.into(),
                    envelope_id: nack.envelope_id.clone(),
                });
            }
        }
        .filter(|seq| {
            self.pending.get(target).is_some_and(|entries| {
                entries.get(seq).is_some_and(|row| row.envelope_id == nack.envelope_id)
            })
        });
        let cursor = self.cursors.entry(target.into()).or_insert(CursorAckState {
            target_delivery_id: target.into(),
            ..CursorAckState::default()
        });
        cursor.retired_inbox_seqs.clear();
        cursor.nacked_envelope_ids.insert(nack.envelope_id.clone(), nack.reason.clone());
        let mut evicted = Vec::new();
        while cursor.nacked_envelope_ids.len() > ROUTER_ACK_WINDOW {
            if let Some((old, _)) = cursor.nacked_envelope_ids.pop_first() {
                evicted.push(old);
            }
        }
        if let Some(seq) = seq {
            let attempts = cursor.nack_attempts.entry(seq).or_default();
            *attempts = attempts.saturating_add(1);
            if *attempts >= ROUTER_NACK_RETRY_LIMIT {
                self.dead_letter(target, seq, DeadLetterReason::Nacked(nack.reason.clone()));
                self.advance_settled(target);
            }
        }
        for old in evicted {
            self.record_evicted_envelope_id(target, old);
        }
        self.cursors
            .get(target)
            .cloned()
            .ok_or_else(|| NodeCoreError::EnvelopeNotFound(nack.envelope_id.clone()))
    }

    pub(crate) fn settlement_boundary(&self, target: &str) -> u64 {
        let issued = self.next_seq.get(target).copied().unwrap_or(1).saturating_sub(1);
        // P is a finalized durable boundary: a guard with no pending row still
        // stops the walk. Offline fixtures/recovery use their finalized issued view.
        // Lock order is shard -> publication; neither data lock crosses storage I/O.
        self.publication.as_ref().map_or(issued, |core| {
            self.incarnation_id(target).map_or(0, |id| core.settled_view(target, id).0)
        })
    }

    fn advance_settled(&mut self, target: &str) {
        let boundary = self.settlement_boundary(target);
        self.advance_settled_through(target, boundary);
    }

    fn advance_settled_through(&mut self, target: &str, boundary: u64) {
        let issued = self.issued_sequence(target);
        let settled = self
            .pending
            .get(target)
            .and_then(BTreeMap::first_key_value)
            .map_or(boundary, |(&first, _)| boundary.min(first.0.saturating_sub(1)));
        let mut evicted = Vec::new();
        if let Some(cursor) = self.cursors.get_mut(target) {
            cursor.issued_inbox_seq = cursor.issued_inbox_seq.max(issued);
            cursor.settled_inbox_seq = cursor.settled_inbox_seq.max(settled);
            cursor.acked_inbox_seqs.retain(|seq| *seq > cursor.settled_inbox_seq);
            let pending = self.pending.get(target);
            cursor
                .nack_attempts
                .retain(|seq, _| pending.is_some_and(|entries| entries.contains_key(seq)));
            while cursor.acked_envelope_ids.len() > ROUTER_ACK_WINDOW {
                if let Some(old) = cursor.acked_envelope_ids.pop_first() {
                    evicted.push(old);
                }
            }
            while cursor.nacked_envelope_ids.len() > ROUTER_ACK_WINDOW {
                if let Some((old, _)) = cursor.nacked_envelope_ids.pop_first() {
                    evicted.push(old);
                }
            }
        }
        for old in evicted {
            self.record_evicted_envelope_id(target, old);
        }
    }

    /// Removes deliveries whose server deadline has passed, visiting only due index entries.
    pub(crate) fn expire(&mut self, now: i64) -> usize {
        self.expire_rows(now).len()
    }

    /// Removes due deliveries without reading disk-backed payloads, returning `(target, envelope_id)`.
    pub(crate) fn expire_rows(&mut self, now: i64) -> Vec<(String, String)> {
        self.ensure_expiry_index();
        let mut removed = Vec::new();
        let mut touched = BTreeSet::new();
        while let Some((deadline, target, seq)) = self.expiry.due.first().cloned() {
            if deadline > now {
                break;
            }
            self.expiry.due.pop_first();
            if let Some(row) = self.retire_pending(&target, seq) {
                removed.push((row.target_delivery_id, row.envelope_id));
            }
            touched.insert(target);
        }
        for target in touched {
            self.advance_settled(&target);
            if let Some(cursor) = self.cursors.get_mut(&target) {
                cursor.dead_letters.retain(|record| record.retain_until > now);
            }
            self.rebuild_dead_letter_index(&target);
            self.checkpoint_due.insert(target);
        }
        self.enforce_pending_bounds(&mut removed);
        removed
    }

    fn enforce_pending_bounds(&mut self, removed: &mut Vec<(String, String)>) {
        let max_rows = crate::environment::parsed::<usize>(ROUTER_MAX_PENDING_PER_TARGET_ENV)
            .filter(|limit| *limit > 0)
            .unwrap_or(ROUTER_MAX_PENDING_PER_TARGET);
        let max_bytes = crate::environment::parsed::<u64>(ROUTER_MAX_PENDING_BYTES_PER_TARGET_ENV)
            .filter(|limit| *limit > 0)
            .unwrap_or(ROUTER_MAX_PENDING_BYTES_PER_TARGET);
        self.enforce_pending_bounds_with_limits(max_rows, max_bytes, removed);
    }

    pub(crate) fn enforce_pending_bounds_with_limits(
        &mut self,
        max_rows: usize,
        max_bytes: u64,
        removed: &mut Vec<(String, String)>,
    ) {
        let over_limit_targets: Vec<String> = self
            .pending
            .iter()
            .filter_map(|(target, entries)| {
                let bytes = self.target_pending_bytes(target);
                (entries.len() > max_rows || bytes > max_bytes).then(|| target.clone())
            })
            .collect();
        for target in over_limit_targets {
            let guard = self.publication.as_ref().and_then(|core| {
                self.incarnation_id(&target).and_then(|id| core.first_in_flight(&target, id))
            });
            let boundary = self.settlement_boundary(&target);
            let mut evicted_any = false;
            loop {
                let count = self.pending.get(&target).map_or(0, BTreeMap::len);
                let bytes = self.target_pending_bytes(&target);
                if count <= max_rows && bytes <= max_bytes {
                    break;
                }
                let head = self.pending.get(&target).and_then(|entries| {
                    entries.first_key_value().map(|(&seq, row)| (seq.0, row.envelope_id.clone()))
                });
                let Some((head_seq, head_envelope_id)) = head else {
                    break;
                };
                if head_seq > boundary || guard.is_some_and(|in_flight| head_seq >= in_flight) {
                    break;
                }
                self.dead_letter(&target, head_seq, DeadLetterReason::AckWindowOverflow);
                removed.push((target.clone(), head_envelope_id));
                evicted_any = true;
            }
            if evicted_any {
                self.advance_settled(&target);
                self.checkpoint_due.insert(target);
            }
        }
    }

    /// Like [`Self::expire`], returning the removed deliveries for offline/test callers.
    #[cfg(test)]
    pub(crate) fn expire_entries(&mut self, now: i64) -> Vec<InboxEntry> {
        self.ensure_expiry_index();
        let mut cache = crate::router_wal::RouterWalFileCache::default();
        let mut removed = Vec::new();
        let mut touched = BTreeSet::new();
        while let Some((deadline, target, seq)) = self.expiry.due.first().cloned() {
            if deadline > now {
                break;
            }
            self.expiry.due.pop_first();
            if let Some(row) = self.retire_pending(&target, seq)
                && let Ok(entry) = row.resolve_cached(&mut cache)
            {
                removed.push(entry.into_owned());
            }
            touched.insert(target);
        }
        for target in touched {
            self.advance_settled(&target);
            if let Some(cursor) = self.cursors.get_mut(&target) {
                cursor.dead_letters.retain(|record| record.retain_until > now);
            }
            self.rebuild_dead_letter_index(&target);
            self.checkpoint_due.insert(target);
        }
        let mut overflow_removed = Vec::new();
        self.enforce_pending_bounds(&mut overflow_removed);
        removed
    }

    /// Recovery has finished merging every durable source before deriving R.
    pub(crate) fn finalize_recovered_settlement(&mut self) {
        let targets: Vec<_> = self.cursors.keys().cloned().collect();
        for target in targets {
            let previous = self.cursors.get(&target).map(|cursor| cursor.settled_inbox_seq);
            self.advance_settled(&target);
            if self.cursors.get(&target).map(|cursor| cursor.settled_inbox_seq) != previous {
                self.checkpoint_due.insert(target);
            }
        }
    }

    /// Cursors changed by expiry, dead-lettering or recovery that need a durable checkpoint.
    pub(crate) fn take_checkpoint_due(&mut self) -> Vec<CursorAckState> {
        std::mem::take(&mut self.checkpoint_due)
            .into_iter()
            .filter_map(|target| {
                self.advance_settled(&target);
                self.cursors.get(&target).cloned()
            })
            .collect()
    }

    /// Marks cursors whose checkpoint could not be saved as due again.
    pub(crate) fn requeue_checkpoints(&mut self, targets: impl IntoIterator<Item = String>) {
        for target in targets {
            if self.cursors.contains_key(&target) {
                self.rebuild_dead_letter_index(&target);
                self.checkpoint_due.insert(target);
            }
        }
    }

    /// Never reuse a sequence that a recovered log already issued, even if it expired.
    pub(crate) fn observe_issued_seq(&mut self, target: &str, seq: u64) {
        let next_seq = self.next_seq.entry(target.to_owned()).or_insert(1);
        if *next_seq > seq {
            return;
        }
        *next_seq = seq.saturating_add(1);
        let cursor = self.cursors.entry(target.to_owned()).or_insert(CursorAckState {
            target_delivery_id: target.to_owned(),
            ..CursorAckState::default()
        });
        cursor.issued_inbox_seq = cursor.issued_inbox_seq.max(seq);
        self.advance_settled(target);
        self.checkpoint_due.insert(target.to_owned());
    }

    /// Highest allocated/recovered sequence, including settled or expired deliveries.
    #[must_use]
    pub(crate) fn issued_sequence(&self, target: &str) -> u64 {
        self.next_seq.get(target).copied().unwrap_or(1).saturating_sub(1).max(
            self.cursors.get(target).map_or(0, |cursor| {
                cursor.issued_inbox_seq.max(cursor.inbox_seq).max(cursor.settled_inbox_seq)
            }),
        )
    }

    #[must_use]
    pub fn cursor_state(&self, target_delivery_id: &str) -> Option<&CursorAckState> {
        self.cursors.get(target_delivery_id)
    }

    /// The persisted incarnation installed by store recovery, if the target exists.
    #[must_use]
    pub fn incarnation_id(&self, target: &str) -> Option<&str> {
        self.incarnations.get(target).map(String::as_str)
    }

    pub(crate) fn restore_incarnation(&mut self, target: &str, id: String) {
        self.incarnations.insert(target.into(), id);
    }

    pub(crate) fn pending_rows(&self) -> impl Iterator<Item = &PendingInboxRow> {
        self.pending.values().flat_map(BTreeMap::values)
    }

    pub(crate) fn pending_rows_with_deadline(
        &self,
    ) -> impl Iterator<Item = (&PendingInboxRow, i64)> {
        self.pending_rows().map(|row| (row, self.retain_until_row(row)))
    }

    pub(crate) fn materialize_pending_entries_with_deadline(
        &self,
    ) -> Result<Vec<(InboxEntry, i64)>, NodeCoreError> {
        let mut cache = crate::router_wal::RouterWalFileCache::default();
        self.pending_rows()
            .map(|row| {
                let entry = row.resolve_cached(&mut cache)?.into_owned();
                Ok((entry, self.retain_until_row(row)))
            })
            .collect()
    }

    #[cfg(test)]
    #[allow(clippy::expect_used, reason = "test-only pending row inspection fails closed")]
    pub(crate) fn pending_entries(&self) -> impl Iterator<Item = std::borrow::Cow<'_, InboxEntry>> {
        self.pending_rows().map(|row| row.resolve().expect("test: materialize pending row"))
    }

    /// Pending deliveries with their server retention deadlines.
    #[cfg(test)]
    #[allow(clippy::expect_used, reason = "test-only pending row inspection fails closed")]
    pub(crate) fn pending_entries_with_deadline(
        &self,
    ) -> impl Iterator<Item = (std::borrow::Cow<'_, InboxEntry>, i64)> {
        self.pending_rows().map(|row| {
            (row.resolve().expect("test: materialize pending row"), self.retain_until_row(row))
        })
    }

    pub(crate) fn cursor_states(&self) -> impl Iterator<Item = &CursorAckState> {
        self.cursors.values()
    }

    /// Restores a current delivery with its persisted server-assigned deadline.
    #[cfg(test)]
    pub(crate) fn restore_pending_entry_until(&mut self, entry: InboxEntry, retain_until: i64) {
        self.restore_pending_row_until(PendingInboxRow::from_entry(entry), retain_until);
    }

    pub(crate) fn restore_pending_row_until(&mut self, row: PendingInboxRow, retain_until: i64) {
        let cursor =
            self.cursors.entry(row.target_delivery_id.clone()).or_insert_with(|| CursorAckState {
                target_delivery_id: row.target_delivery_id.clone(),
                ..CursorAckState::default()
            });
        cursor.issued_inbox_seq = cursor.issued_inbox_seq.max(row.inbox_seq);
        let next_seq = self.next_seq.entry(row.target_delivery_id.clone()).or_insert(1);
        *next_seq = (*next_seq).max(row.inbox_seq.saturating_add(1));
        let target = row.target_delivery_id.clone();
        let seq = row.inbox_seq;
        let deadline = retain_until;
        let entries = self.pending.entry(target.clone()).or_default();
        if let std::collections::btree_map::Entry::Vacant(slot) = entries.entry(seq.into()) {
            let row_bytes = row.estimated_bytes();
            slot.insert(row);
            self.add_pending_bytes(&target, row_bytes);
            self.set_deadline(&target, seq, deadline);
        }
    }

    fn rebuild_dead_letter_index(&mut self, target: &str) {
        let rows: BTreeMap<_, _> = self
            .cursors
            .get(target)
            .into_iter()
            .flat_map(|cursor| cursor.dead_letters.iter())
            .map(|record| (record.inbox_seq.into(), record.clone()))
            .collect();
        if rows.is_empty() {
            self.dead_letter_index.remove(target);
        } else {
            self.dead_letter_index.insert(target.into(), rows);
        }
    }

    /// Publish one durable migration retirement without replacing ACK/WAL-owned fields.
    pub(crate) fn settle_pending(&mut self, target: &str, seq: u64) {
        self.retire_pending(target, seq);
        let cursor = self.cursors.entry(target.to_owned()).or_insert_with(|| CursorAckState {
            target_delivery_id: target.to_owned(),
            ..CursorAckState::default()
        });
        if seq > cursor.settled_inbox_seq {
            cursor.acked_inbox_seqs.insert(seq);
        }
    }

    pub(crate) fn restore_cursor_state(&mut self, mut cursor: CursorAckState) {
        let evicted = cursor.bound_receipts();
        cursor.retired_inbox_seqs.clear();
        let next_seq = self.next_seq.entry(cursor.target_delivery_id.clone()).or_insert(1);
        *next_seq =
            (*next_seq).max(cursor.inbox_seq.max(cursor.issued_inbox_seq).saturating_add(1));
        let target = cursor.target_delivery_id.clone();
        self.cursors.insert(target.clone(), cursor);
        self.rebuild_dead_letter_index(&target);
        for old in evicted {
            self.record_evicted_envelope_id(&target, old);
        }
    }

    pub(crate) fn bound_retained_receipts(&mut self) {
        let mut evicted = Vec::new();
        for (target, cursor) in &mut self.cursors {
            for old in cursor.bound_receipts() {
                evicted.push((target.clone(), old));
            }
        }
        let targets: Vec<_> = self.cursors.keys().cloned().collect();
        for target in targets {
            self.rebuild_dead_letter_index(&target);
        }
        for (target, old) in evicted {
            self.record_evicted_envelope_id(&target, old);
        }
    }

    fn retains_envelope_id(&self, target: &str, envelope_id: &str) -> bool {
        self.cursors.get(target).is_some_and(|cursor| {
            cursor.acked_envelope_ids.contains(envelope_id)
                || cursor.nacked_envelope_ids.contains_key(envelope_id)
        }) || self
            .pending
            .get(target)
            .is_some_and(|entries| entries.values().any(|row| row.envelope_id == envelope_id))
    }

    pub(crate) fn record_evicted_envelope_id(&mut self, target: &str, envelope_id: String) {
        if !self.retains_envelope_id(target, &envelope_id) {
            self.evicted_envelope_ids.push((target.to_owned(), envelope_id));
        }
    }

    pub(crate) fn take_evicted_envelope_ids(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.evicted_envelope_ids)
    }

    pub(crate) fn merge_from(&mut self, other: &Self) {
        self.incarnations.extend(other.incarnations.clone());
        self.aborted_ranges.extend(other.aborted_ranges.clone());
        for (row, deadline) in other.pending_rows_with_deadline() {
            self.restore_pending_row_until(row.clone(), deadline);
        }
        for cursor in other.cursor_states().cloned() {
            self.restore_cursor_state(cursor);
        }
    }

    pub(crate) fn remove_target(&mut self, target_delivery_id: &str) -> usize {
        self.dead_letter_index.remove(target_delivery_id);
        self.incarnations.remove(target_delivery_id);
        self.aborted_ranges.remove(target_delivery_id);
        let pending_count =
            self.pending.remove(target_delivery_id).map_or(0, |entries| entries.len());
        self.pending_bytes.remove(target_delivery_id);
        if self.retain_until.remove(target_delivery_id).is_some() {
            self.expiry = InboxExpiryIndex::default();
        }
        self.checkpoint_due.remove(target_delivery_id);
        self.evicted_envelope_ids.retain(|(target, _)| target != target_delivery_id);
        let cursor_count = usize::from(self.cursors.remove(target_delivery_id).is_some());
        let seq_count = usize::from(self.next_seq.remove(target_delivery_id).is_some());
        pending_count.saturating_add(cursor_count).saturating_add(seq_count)
    }

    pub(crate) fn clear_pending_for_self_revoked_target(&mut self, target_delivery_id: &str) {
        self.dead_letter_index.remove(target_delivery_id);
        self.pending.remove(target_delivery_id);
        self.pending_bytes.remove(target_delivery_id);
    }

    pub(crate) fn target_for_envelope(&self, envelope_id: &str) -> Option<String> {
        self.pending.iter().find_map(|(target, entries)| {
            entries.values().any(|row| row.envelope_id == envelope_id).then(|| target.clone())
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OnlineDelivery {
    pub gateway_id: String,
    pub session_id: String,
    pub target_delivery_id: String,
    pub inbox_seq: u64,
    pub envelope: ramflux_protocol::Envelope,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfflineQueuedDelivery {
    pub entry: InboxEntry,
    pub wake_hint: WakeHint,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum RouterSubmitOutcome {
    Online(OnlineDelivery),
    OfflineQueued(OfflineQueuedDelivery),
    ForwardedHomeNodeMigrated(Box<crate::HomeNodeMigrationForwardDelivery>),
    ForwardInProgress { target_delivery_id: String },
    DuplicateFederatedForward { target_delivery_id: String },
    RejectedHomeNodeMigrated(crate::HomeNodeMigratedNackDelivery),
    RejectedDeactivated { target_delivery_id: String },
    RejectedDeleted { target_delivery_id: String },
    RejectedSecurity { target_delivery_id: String, reason: String },
}

#[cfg(test)]
mod retention_settlement_tests;

#[path = "inbox/persisted.rs"]
mod persisted;
