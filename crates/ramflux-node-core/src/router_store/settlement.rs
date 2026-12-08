// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Receiver cursor candidates are validated against durable rows and publication
//! before commit. The transaction serializes receiver checkpoints without holding
//! the publication data mutex across storage I/O. New allocations are above this
//! observed prefix; resolving an existing guard can only enlarge it.
use super::{
    CursorAckState, NodeCoreError, ROUTER_INBOX_ENTRY_TABLE, ReadableTable, RouterRedbStore,
    expiry_index, inbox_entry_storage_key, incarnation, incarnation_state,
};

pub(crate) fn retires(cursor: &CursorAckState, seq: u64) -> bool {
    cursor.last_acknowledged_inbox_seq == Some(seq)
        || cursor.acked_inbox_seqs.contains(&seq)
        || cursor.retired_inbox_seqs.contains(&seq)
}

impl RouterRedbStore {
    pub(super) fn publication_after_commit(
        &self,
        captured: Option<std::sync::Arc<super::publication::PublicationCore>>,
    ) -> Result<Option<std::sync::Arc<super::publication::PublicationCore>>, NodeCoreError> {
        match captured {
            Some(core) => Ok(Some(core)),
            None => self.publication.lock().map(|core| core.clone()).map_err(incarnation::error),
        }
    }

    pub(super) fn receiver_settlement(
        &self,
        txn: &redb::WriteTransaction,
        incoming: &CursorAckState,
        previous: Option<&CursorAckState>,
        core: Option<&super::publication::PublicationCore>,
    ) -> Result<(CursorAckState, Option<String>), NodeCoreError> {
        self.checkpoint_settlement(txn, incoming, previous, core, None)
    }

    pub(super) fn checkpoint_settlement(
        &self,
        txn: &redb::WriteTransaction,
        incoming: &CursorAckState,
        previous: Option<&CursorAckState>,
        core: Option<&super::publication::PublicationCore>,
        wal_expired_at: Option<i64>,
    ) -> Result<(CursorAckState, Option<String>), NodeCoreError> {
        let mut cursor = incoming.clone();
        let metadata = incarnation_state::read(txn, &cursor.target_delivery_id)?;
        let Some((id, mut issued)) = metadata else {
            return Ok((cursor, None));
        };
        if let Some(wal) = &self.submission_wal {
            issued = issued.max(wal.issued_sequence(&cursor.target_delivery_id)?);
        }
        cursor.issued_inbox_seq = cursor.issued_inbox_seq.max(issued);
        let previous_r = previous.map_or(0, |old| old.settled_inbox_seq);
        // Keep independently committed out-of-order dispositions during concurrent
        // receiver updates. Other checkpoint writers share the persisted cursor.
        if let Some(old) = previous {
            cursor.acked_inbox_seqs.extend(old.acked_inbox_seqs.iter().copied());
        }
        // The installation mutex was released before acquiring this writer.
        // Read the current durable boundary from that captured core here.
        let mut settled =
            core.map_or(issued, |core| core.settled_view(&cursor.target_delivery_id, &id).0);
        let entries = txn.open_table(ROUTER_INBOX_ENTRY_TABLE).map_err(incarnation::error)?;
        let start =
            inbox_entry_storage_key(&cursor.target_delivery_id, previous_r.saturating_add(1));
        let end = inbox_entry_storage_key(&cursor.target_delivery_id, u64::MAX);
        for row in entries.range(start.as_str()..=end.as_str()).map_err(incarnation::error)? {
            let (_, bytes) = row.map_err(incarnation::error)?;
            let (entry, _) = expiry_index::decode_entry(bytes.value())?;
            if !retires(&cursor, entry.inbox_seq) {
                settled = settled.min(entry.inbox_seq.saturating_sub(1));
                break;
            }
        }
        // Only sweep/startup omit expired WAL payloads. Receiver commits
        // still see the unswept rows served from the live in-memory inbox.
        if let Some(wal) = &self.submission_wal
            && let Some(seq) = wal.settlement_head(&cursor, previous_r, wal_expired_at)?
        {
            settled = settled.min(seq.saturating_sub(1));
        }
        cursor.settled_inbox_seq = settled;
        cursor.acked_inbox_seqs.retain(|seq| *seq > settled);
        Ok((cursor, Some(id)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router_store::{
        incarnation::test_store,
        publication::tests::{entry, fixture},
    };
    use redb::ReadableDatabase;

    #[test]
    fn receiver_checkpoint_does_not_wait_for_core_initializer_under_writer()
    -> Result<(), Box<dyn std::error::Error>> {
        busy_installation(false)
    }

    #[test]
    fn receiver_checkpoint_advances_r_after_busy_publication_lock()
    -> Result<(), Box<dyn std::error::Error>> {
        busy_installation(true)
    }

    fn busy_installation(bound: bool) -> Result<(), Box<dyn std::error::Error>> {
        let root = fixture("settlement-initializer");
        let store = std::sync::Arc::new(test_store(&root, 0, 1 << 20)?);
        store.record_inbox_entry(&entry(1))?;
        if bound {
            let _core = store.publication_core()?;
        }
        let (committed, observed) = std::sync::mpsc::sync_channel(1);
        let signal = std::sync::Mutex::new(Some(committed));
        let registration = crate::durability_test_hooks::observe(
            root.to_path_buf(),
            std::sync::Arc::new(move |_, operation, done| {
                if operation == "direct_commit"
                    && done
                    && let Some(signal) =
                        signal.lock().map_err(|_| std::io::Error::other("signal lock"))?.take()
                {
                    signal.send(()).map_err(std::io::Error::other)?;
                }
                Ok(())
            }),
        );
        // Installation owns the mutex before the ACK starts. The ACK must
        // wait without taking the DB writer, then persist the actual R.
        let initializing = store.publication.lock().map_err(incarnation::error)?;
        let worker_store = std::sync::Arc::clone(&store);
        let worker = std::thread::spawn(move || {
            worker_store.record_ack_increment(
                &CursorAckState {
                    target_delivery_id: "target".into(),
                    last_acknowledged_inbox_seq: Some(1),
                    acked_inbox_seqs: [1].into(),
                    ..CursorAckState::default()
                },
                "entry-1",
            )
        });
        let reached = observed.recv_timeout(std::time::Duration::from_millis(200));
        // A concurrent initializer must remain able to acquire the DB writer.
        let independent_writer = store.db.begin_write()?;
        independent_writer.abort()?;
        drop(initializing);
        worker.join().map_err(|_| incarnation::error("receiver worker panicked"))??;
        let tx = store.db.begin_read()?;
        let table = tx.open_table(crate::ROUTER_CURSOR_STATE_TABLE)?;
        let row = table.get("target")?.ok_or("cursor")?;
        let cursor = incarnation::decode_cursor(row.value())?;
        assert_eq!(cursor.settled_inbox_seq, 1, "contention cannot stall the last ACK");
        assert!(
            matches!(reached, Err(std::sync::mpsc::RecvTimeoutError::Timeout)),
            "ACK waits before taking the writer"
        );

        drop(row);
        drop(table);
        drop(tx);
        drop(registration);
        drop(store);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}

#[cfg(test)]
mod regression_tests;
