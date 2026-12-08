// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! W2 cover. One expected-(E,C) transaction writes loss, unpublished gap outbox,
//! terminal intent, cleanup and C. Dormant until the actor wires it in P20.
use super::ReceiveTransaction;
use crate::{ProjectionStore, StorageError};
use rusqlite::{OptionalExtension, params};

const BOUNDARY_LIMIT: usize = 64;
const SLOT_LIMIT: i64 = 1024;
const GAP_REASONS: &[&str] =
    &["expired", "ack_window_overflow", "nacked", "aborted", "oversize", "unknown"];
const GAP_CLASSIFICATIONS: &[&str] = &["unavailable", "legacy_unverified"];

/// Inclusive missing interval with no local receipt. Adjacent same-reason ranges merge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveGap<'a> {
    pub from_seq: u64,
    pub to_seq: u64,
    pub reason: &'a str,
    pub classification: &'a str,
}

/// How the live sequence at `ReceiveCover::sequence` is accounted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveCoverKind {
    /// Completed, duplicate, rejected or erased: intent + cleanup, then C = s.
    Terminal,
    /// Held or quarantined: keep work, omit intent, then C = s.
    Held,
    /// Compat W2: intent + C = s, keep work and receipt until WA or reset (S6b P18).
    CompatTerminal,
    /// Range-only cover: gaps then C = page.covered, no live receipt.
    GapOnly,
    /// `EntryTooLarge` without a local receipt: oversize gap + intent + C = s.
    Oversize,
}

/// One W2 step: preceding gaps plus the next ordered boundary.
#[derive(Clone, Copy, Debug)]
pub struct ReceiveCover<'a> {
    pub sequence: u64,
    pub kind: ReceiveCoverKind,
    pub gaps: &'a [ReceiveGap<'a>],
    /// Router `retain_until` for [`ReceiveCoverKind::Oversize`]; ignored otherwise.
    pub retain_until: i64,
}

/// Cover either commits the whole step or pauses without writing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveCoverResult {
    Covered,
    Paused,
}

impl ReceiveTransaction<'_> {
    /// Commits loss, unpublished gap outbox, optional intent/cleanup and C together.
    ///
    /// # Errors
    /// Refuses a retired incarnation, inverted/overflowed intervals, more than 64 boundaries,
    /// gaps that overlap a receipt or fall outside `(C, sequence]`, stale writer authority,
    /// and storage failures.
    pub fn cover(&self, input: ReceiveCover<'_>) -> Result<ReceiveCoverResult, StorageError> {
        self.cover_at(input, crate::unix_now())
    }

    /// `cover` against an explicit clock, so due-intent scans are tested without sleeps.
    ///
    /// # Errors
    /// Same as [`Self::cover`].
    pub fn cover_at(
        &self,
        input: ReceiveCover<'_>,
        now: i64,
    ) -> Result<ReceiveCoverResult, StorageError> {
        self.require_writer()?;
        self.refuse_retired()?;
        self.refuse_frozen()?;
        let gaps = merge_gaps(input.gaps)?;
        let live = match input.kind {
            ReceiveCoverKind::GapOnly | ReceiveCoverKind::Oversize => usize::from(gaps.is_empty()),
            ReceiveCoverKind::Terminal
            | ReceiveCoverKind::Held
            | ReceiveCoverKind::CompatTerminal => 1,
        };
        if gaps.len().saturating_add(live) > BOUNDARY_LIMIT {
            return Err(StorageError::Integrity("receive cover boundary limit"));
        }
        if input.sequence == 0 {
            return Err(StorageError::Integrity("receive sequence must be positive"));
        }
        if input.kind == ReceiveCoverKind::Oversize && input.retain_until == 0 {
            return Err(StorageError::Integrity("receive cover oversize retain_until"));
        }
        let cursor = self
            .db
            .projection_checkpoint(&cursor_name(self.target))?
            .map_or(Ok(0), |s| s.parse::<u64>().map_err(|_| StorageError::AuthorizationRejected))?;
        for gap in &gaps {
            if gap.from_seq <= cursor || gap.to_seq > input.sequence {
                return Err(StorageError::Integrity("receive cover interval outside page"));
            }
            if self.receipt_in_range(gap.from_seq, gap.to_seq)? {
                return Err(StorageError::Integrity("receive cover interval has a receipt"));
            }
        }
        span_page(cursor, input.sequence, input.kind, &gaps)?;
        if matches!(
            input.kind,
            ReceiveCoverKind::Terminal | ReceiveCoverKind::Held | ReceiveCoverKind::CompatTerminal
        ) {
            if input.sequence <= cursor {
                return Err(StorageError::Integrity("receive cover interval outside page"));
            }
            let disposition = self.disposition(input.sequence)?;
            let allowed = match input.kind {
                ReceiveCoverKind::Held => {
                    matches!(disposition.as_deref(), Some("staged" | "held" | "quarantined"))
                }
                ReceiveCoverKind::CompatTerminal => {
                    disposition.as_deref() == Some("staged") && self.work_present(input.sequence)?
                }
                ReceiveCoverKind::Terminal
                | ReceiveCoverKind::GapOnly
                | ReceiveCoverKind::Oversize => disposition.is_some(),
            };
            if !allowed {
                return Err(StorageError::Integrity("receive cover requires a receipt"));
            }
        }
        if matches!(
            input.kind,
            ReceiveCoverKind::Terminal
                | ReceiveCoverKind::Oversize
                | ReceiveCoverKind::CompatTerminal
        ) && self.intent_slots(input.sequence)? >= SLOT_LIMIT
        {
            return Ok(ReceiveCoverResult::Paused);
        }
        if self.loss_backpressure(&gaps)? {
            return Ok(ReceiveCoverResult::Paused);
        }
        for gap in &gaps {
            self.write_gap(gap, now)?;
        }
        match input.kind {
            ReceiveCoverKind::Terminal => self.finish_terminal(input.sequence, now)?,
            ReceiveCoverKind::CompatTerminal => self.finish_compat_terminal(input.sequence, now)?,
            ReceiveCoverKind::Held => self.mark_held(input.sequence)?,
            ReceiveCoverKind::GapOnly => {}
            ReceiveCoverKind::Oversize => {
                self.finish_oversize(input.sequence, input.retain_until, now)?;
            }
        }
        self.db
            .set_projection_checkpoint(&cursor_name(self.target), &input.sequence.to_string())?;
        before_commit()?;
        Ok(ReceiveCoverResult::Covered)
    }

    fn receipt_in_range(&self, from: u64, to: u64) -> Result<bool, StorageError> {
        let from = from.to_be_bytes();
        let to = to.to_be_bytes();
        let found: i64 = self.db.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM gateway_receive_receipt WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq>=?3 AND inbox_seq<=?4)",
            params![self.target, self.incarnation, from.as_slice(), to.as_slice()],
            |row| row.get(0),
        )?;
        Ok(found != 0)
    }

    fn disposition(&self, sequence: u64) -> Result<Option<String>, StorageError> {
        let seq = sequence.to_be_bytes();
        Ok(self.db.connection.query_row(
            "SELECT disposition FROM gateway_receive_receipt WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq=?3",
            params![self.target, self.incarnation, seq.as_slice()],
            |row| row.get(0),
        ).optional()?)
    }

    fn work_present(&self, sequence: u64) -> Result<bool, StorageError> {
        let seq = sequence.to_be_bytes();
        let found: i64 = self.db.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM gateway_receive_work WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq=?3)",
            params![self.target, self.incarnation, seq.as_slice()],
            |row| row.get(0),
        )?;
        Ok(found != 0)
    }

    fn intent_slots(&self, sequence: u64) -> Result<i64, StorageError> {
        let seq = sequence.to_be_bytes();
        Ok(self.db.connection.query_row(
            "SELECT count(*) FROM (
               SELECT incarnation_id,inbox_seq FROM gateway_ack_intent WHERE target_delivery_id=?1
               UNION
               SELECT incarnation_id,inbox_seq FROM gateway_receive_receipt
                WHERE target_delivery_id=?1 AND NOT (incarnation_id=?2 AND inbox_seq=?3)
             )",
            params![self.target, self.incarnation, seq.as_slice()],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn write_gap(&self, gap: &ReceiveGap<'_>, now: i64) -> Result<(), StorageError> {
        let count = interval_count(gap.from_seq, gap.to_seq)?;
        let from = gap.from_seq.to_be_bytes();
        let to = gap.to_seq.to_be_bytes();
        let count_bytes = count.to_be_bytes();
        self.db.connection.execute(
            "INSERT INTO gateway_inbox_loss VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                self.target,
                self.incarnation,
                from.as_slice(),
                to.as_slice(),
                count_bytes.as_slice(),
                gap.reason,
                now,
                gap.classification
            ],
        )?;
        let keys_json = super::loss::gap_keys_json(self.target, self.incarnation, gap, count)?;
        // Loss rows are append-only and keyed by (target, incarnation, from, to), the same
        // identity as the gap source_key. The loss INSERT above refuses a duplicate gap
        // before this runs, so no scan of runtime_outbox is needed.
        self.db.connection.execute(
            "INSERT INTO runtime_outbox(table_name,change_kind,row_id,published,keys_json)
             VALUES('gateway_inbox_loss','insert',0,0,?1)",
            params![keys_json],
        )?;
        Ok(())
    }

    /// True when terminal W2/WS already created an ACK intent for `sequence`.
    ///
    /// # Errors
    /// Refuses outside the writer transaction, and on storage failures.
    pub fn has_ack_intent(&self, sequence: u64) -> Result<bool, StorageError> {
        self.require_writer()?;
        let seq = sequence.to_be_bytes();
        let found: i64 = self.db.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM gateway_ack_intent WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq=?3)",
            params![self.target, self.incarnation, seq.as_slice()],
            |row| row.get(0),
        )?;
        Ok(found != 0)
    }

    /// Inserts the terminal intent if missing, then releases work and receipt (shared with WS).
    pub(crate) fn finish_terminal(&self, sequence: u64, now: i64) -> Result<(), StorageError> {
        self.insert_ack_intent(sequence, now, now.saturating_add(604_800))?;
        self.cleanup_settled(sequence)
    }

    /// Compat W2: intent + terminal receipt, keep the work copy until WA or P10 reset.
    pub(crate) fn finish_compat_terminal(
        &self,
        sequence: u64,
        now: i64,
    ) -> Result<(), StorageError> {
        self.insert_ack_intent(sequence, now, now.saturating_add(604_800))?;
        let seq = sequence.to_be_bytes();
        self.db.connection.execute(
            "UPDATE gateway_receive_receipt SET disposition='completed'
             WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq=?3",
            params![self.target, self.incarnation, seq.as_slice()],
        )?;
        Ok(())
    }

    fn insert_ack_intent(
        &self,
        sequence: u64,
        now: i64,
        expires_at: i64,
    ) -> Result<(), StorageError> {
        let seq = sequence.to_be_bytes();
        self.db.connection.execute(
            "INSERT OR IGNORE INTO gateway_ack_intent VALUES(?1,?2,?3,?4,0,?5,?6)",
            params![self.target, self.incarnation, seq.as_slice(), now, now, expires_at],
        )?;
        Ok(())
    }

    /// Drops terminal compat rows whose intents this incarnation is abandoning (U→E / new-E).
    /// Held work without an intent stays for local recovery. Does not write C (P10 owns reset).
    ///
    /// # Errors
    /// Requires the writer transaction; returns SQL errors.
    pub fn release_compat_on_reset(&self) -> Result<(), StorageError> {
        self.require_writer()?;
        self.db.connection.execute(
            "DELETE FROM gateway_receive_work WHERE target_delivery_id=?1 AND incarnation_id=?2
             AND inbox_seq IN (SELECT inbox_seq FROM gateway_ack_intent
                               WHERE target_delivery_id=?1 AND incarnation_id=?2)",
            params![self.target, self.incarnation],
        )?;
        self.db.connection.execute(
            "DELETE FROM gateway_receive_receipt WHERE target_delivery_id=?1 AND incarnation_id=?2
             AND inbox_seq IN (SELECT inbox_seq FROM gateway_ack_intent
                               WHERE target_delivery_id=?1 AND incarnation_id=?2)",
            params![self.target, self.incarnation],
        )?;
        self.db.connection.execute(
            "DELETE FROM gateway_ack_intent WHERE target_delivery_id=?1 AND incarnation_id=?2",
            params![self.target, self.incarnation],
        )?;
        Ok(())
    }

    /// Admission key of the staged work row for `sequence`, if any.
    ///
    /// # Errors
    /// Returns SQL errors.
    pub fn work_admission_key(&self, sequence: u64) -> Result<Option<String>, StorageError> {
        Ok(self
            .db
            .connection
            .query_row(
                "SELECT admission_key FROM gateway_receive_work
                 WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq=?3",
                params![self.target, self.incarnation, sequence.to_be_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Deletes work and receipt so the reserved slot is released. Drops retry and unrouted
    /// rows for that admission key only when no other live work uses it (P07 helper).
    pub(crate) fn cleanup_settled(&self, sequence: u64) -> Result<(), StorageError> {
        let seq = sequence.to_be_bytes();
        let key: Option<String> = self
            .db
            .connection
            .query_row(
                "SELECT admission_key FROM gateway_receive_work
                 WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq=?3",
                params![self.target, self.incarnation, seq.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        self.db.connection.execute(
            "DELETE FROM gateway_receive_work WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq=?3",
            params![self.target, self.incarnation, seq.as_slice()],
        )?;
        self.db.connection.execute(
            "DELETE FROM gateway_receive_receipt WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq=?3",
            params![self.target, self.incarnation, seq.as_slice()],
        )?;
        if let Some(key) = key {
            self.delete_retry_and_unrouted_if_unheld(&key)?;
        }
        Ok(())
    }

    fn mark_held(&self, sequence: u64) -> Result<(), StorageError> {
        let seq = sequence.to_be_bytes();
        self.db.connection.execute(
            "UPDATE gateway_receive_receipt SET disposition='held' WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq=?3 AND disposition='staged'",
            params![self.target, self.incarnation, seq.as_slice()],
        )?;
        Ok(())
    }

    fn finish_oversize(
        &self,
        sequence: u64,
        retain_until: i64,
        now: i64,
    ) -> Result<(), StorageError> {
        let seq = sequence.to_be_bytes();
        self.db.connection.execute(
            "INSERT INTO gateway_ack_intent VALUES(?1,?2,?3,?4,0,?5,?6)",
            params![self.target, self.incarnation, seq.as_slice(), now, now, retain_until],
        )?;
        Ok(())
    }
}

pub(crate) fn cursor_name(target: &str) -> String {
    format!("gateway_receive_cursor:{target}")
}

pub(crate) fn interval_count(from: u64, to: u64) -> Result<u64, StorageError> {
    if from == 0 {
        return Err(StorageError::Integrity("receive sequence must be positive"));
    }
    if to < from {
        return Err(StorageError::Integrity("receive cover interval inverted"));
    }
    to.checked_sub(from)
        .and_then(|span| span.checked_add(1))
        .ok_or(StorageError::Integrity("receive cover interval overflow"))
}

fn span_page(
    cursor: u64,
    sequence: u64,
    kind: ReceiveCoverKind,
    gaps: &[ReceiveGap<'_>],
) -> Result<(), StorageError> {
    let start =
        cursor.checked_add(1).ok_or(StorageError::Integrity("receive cover interval overflow"))?;
    let successor = |seq: u64| {
        seq.checked_add(1).ok_or(StorageError::Integrity("receive cover interval overflow"))
    };
    let chained = |ranges: &[ReceiveGap<'_>]| -> Result<bool, StorageError> {
        for pair in ranges.windows(2) {
            if successor(pair[0].to_seq)? != pair[1].from_seq {
                return Ok(false);
            }
        }
        Ok(true)
    };
    let covered = match kind {
        ReceiveCoverKind::GapOnly | ReceiveCoverKind::Oversize => {
            !gaps.is_empty()
                && gaps[0].from_seq == start
                && gaps.last().is_some_and(|gap| gap.to_seq == sequence)
                && chained(gaps)?
        }
        ReceiveCoverKind::Terminal | ReceiveCoverKind::Held | ReceiveCoverKind::CompatTerminal
            if start == sequence =>
        {
            gaps.is_empty()
        }
        ReceiveCoverKind::Terminal | ReceiveCoverKind::Held | ReceiveCoverKind::CompatTerminal => {
            match gaps.last() {
                None => false,
                Some(last) => {
                    gaps[0].from_seq == start
                        && successor(last.to_seq)? == sequence
                        && chained(gaps)?
                }
            }
        }
    };
    if covered {
        Ok(())
    } else {
        Err(StorageError::Integrity("receive cover interval outside page"))
    }
}

fn merge_gaps<'a>(gaps: &[ReceiveGap<'a>]) -> Result<Vec<ReceiveGap<'a>>, StorageError> {
    let mut ordered = gaps.to_vec();
    ordered.sort_by_key(|gap| gap.from_seq);
    let mut merged: Vec<ReceiveGap<'a>> = Vec::new();
    for gap in ordered {
        let _ = interval_count(gap.from_seq, gap.to_seq)?;
        if gap.reason.is_empty() || gap.classification.is_empty() {
            return Err(StorageError::Integrity("receive cover interval missing reason"));
        }
        if !GAP_REASONS.contains(&gap.reason) {
            return Err(StorageError::Integrity("receive cover interval unknown reason"));
        }
        if !GAP_CLASSIFICATIONS.contains(&gap.classification) {
            return Err(StorageError::Integrity("receive cover interval unknown classification"));
        }
        if let Some(last) = merged.last_mut() {
            if gap.from_seq <= last.to_seq {
                return Err(StorageError::Integrity("receive cover interval overlap"));
            }
            let adjacent = last
                .to_seq
                .checked_add(1)
                .ok_or(StorageError::Integrity("receive cover interval overflow"))?;
            if adjacent == gap.from_seq
                && last.reason == gap.reason
                && last.classification == gap.classification
            {
                last.to_seq = gap.to_seq;
                continue;
            }
        }
        merged.push(gap);
    }
    Ok(merged)
}

impl crate::AccountDb {
    /// Due ACK intents in sequence order, capped at `limit` (compat scans 16 per turn).
    ///
    /// # Errors
    /// Returns SQL errors.
    pub fn due_ack_intents(
        &self,
        target: &str,
        incarnation: &str,
        now: i64,
        limit: u32,
    ) -> Result<Vec<u64>, StorageError> {
        let mut query = self.connection.prepare(
            "SELECT inbox_seq FROM gateway_ack_intent
             WHERE target_delivery_id=?1 AND incarnation_id=?2 AND next_attempt_at<=?3
             ORDER BY inbox_seq LIMIT ?4",
        )?;
        let rows = query.query_map(params![target, incarnation, now, limit], |row| {
            let bytes: Vec<u8> = row.get(0)?;
            let seq =
                <[u8; 8]>::try_from(bytes.as_slice()).map_err(|_| rusqlite::Error::InvalidQuery)?;
            Ok(u64::from_be_bytes(seq))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(StorageError::from)
    }

    /// Envelope identity on the registered work copy. Missing work is `None`; a present
    /// row without `envelope.envelope_id` and `envelope.payload_hash` is a protocol error.
    ///
    /// # Errors
    /// Returns SQL errors and `compat work encoding` when the stored bytes are not a
    /// wrapped envelope identity.
    pub fn receive_work_content_proof(
        &self,
        target: &str,
        incarnation: &str,
        sequence: u64,
    ) -> Result<Option<(String, String)>, StorageError> {
        let seq = sequence.to_be_bytes();
        let found = self
            .connection
            .query_row(
                "SELECT json_extract(CAST(entry_json AS TEXT),'$.envelope.envelope_id'),
                        json_extract(CAST(entry_json AS TEXT),'$.envelope.payload_hash')
                 FROM gateway_receive_work
                 WHERE target_delivery_id=?1 AND incarnation_id=?2 AND inbox_seq=?3",
                params![target, incarnation, seq.as_slice()],
                |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()?;
        match found {
            None => Ok(None),
            Some((Some(envelope_id), Some(payload_hash)))
                if !envelope_id.is_empty() && !payload_hash.is_empty() =>
            {
                Ok(Some((envelope_id, payload_hash)))
            }
            Some(_) => Err(StorageError::Integrity("compat work encoding")),
        }
    }

    /// Envelope id for a standalone ACK retry after terminal cleanup deleted work.
    /// Prefers the registered work copy, then a dead-lettered entry at this sequence.
    ///
    /// # Errors
    /// Returns SQL errors.
    pub fn ack_envelope_id(
        &self,
        target: &str,
        incarnation: &str,
        sequence: u64,
    ) -> Result<Option<String>, StorageError> {
        if let Some((envelope_id, _)) =
            self.receive_work_content_proof(target, incarnation, sequence)?
        {
            return Ok(Some(envelope_id));
        }
        let Ok(seq) = i64::try_from(sequence) else {
            return Ok(None);
        };
        let found = self
            .connection
            .query_row(
                "SELECT json_extract(CAST(entry_json AS TEXT),'$.envelope.envelope_id')
                 FROM runtime_inbox_dead_letter
                 WHERE CAST(json_extract(CAST(entry_json AS TEXT),'$.inbox_seq') AS INTEGER)=?1
                 LIMIT 1",
                params![seq],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?;
        Ok(found.flatten().filter(|id| !id.is_empty()))
    }
}

fn before_commit() -> Result<(), StorageError> {
    if current_fault() == Fault::BeforeCommit {
        return Err(StorageError::Integrity("receive cover before-commit"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    None,
    BeforeCommit,
}

fn current_fault() -> Fault {
    #[cfg(test)]
    {
        FAULT.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        Fault::None
    }
}

#[cfg(test)]
thread_local! {
    static FAULT: std::cell::Cell<Fault> = const { std::cell::Cell::new(Fault::None) };
}

#[cfg(test)]
pub(crate) fn run<T>(fault: FaultKind, write: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FAULT.with(|slot| slot.set(Fault::None));
        }
    }
    let mapped = match fault {
        FaultKind::BeforeCommit => Fault::BeforeCommit,
    };
    FAULT.with(|slot| slot.set(mapped));
    let _reset = Reset;
    write()
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FaultKind {
    BeforeCommit,
}
