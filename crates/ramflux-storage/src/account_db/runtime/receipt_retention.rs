// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Receipt bookkeeping expires independently of stored messages and their wire shape.
use super::super::AccountDb;
use crate::StorageError;
use rusqlite::params;
const AGE: i64 = 30 * 24 * 60 * 60;
const PREFIXES: [&str; 2] = ["delivery-receipt/status/", "delivery-receipt/outbound/"];
const CURSOR: &str = "delivery-receipt/retention-cursor";
/// Enrollment walk position per account database file between passes of one process.
type WalkPositions =
    std::collections::BTreeMap<std::path::PathBuf, std::collections::BTreeMap<String, String>>;

fn walk_positions() -> &'static std::sync::Mutex<WalkPositions> {
    static POSITIONS: std::sync::OnceLock<std::sync::Mutex<WalkPositions>> =
        std::sync::OnceLock::new();
    POSITIONS.get_or_init(Default::default)
}

impl AccountDb {
    pub(super) fn install_receipt_retention_schema(&self) -> Result<(), StorageError> {
        self.connection.execute_batch("CREATE TABLE IF NOT EXISTS runtime_receipt_retention (state_kind TEXT PRIMARY KEY, at INTEGER NOT NULL); CREATE INDEX IF NOT EXISTS runtime_receipt_retention_age ON runtime_receipt_retention(at,state_kind);")?;
        Ok(())
    }

    /// Stores receipt metadata with a separate retention timestamp, preserving its JSON shape.
    /// # Errors
    /// Rejects unrelated namespaces and reports serialization or transaction errors.
    pub fn persist_receipt_state<T: serde::Serialize>(
        &self,
        kind: &str,
        state: &T,
        at: i64,
    ) -> Result<(), StorageError> {
        if !PREFIXES.iter().any(|prefix| kind.starts_with(prefix)) {
            return Err(StorageError::AuthorizationRejected);
        }
        self.write_transaction(|| {
            self.persist_actor_state(kind, state)?;
            self.connection.execute("INSERT INTO runtime_receipt_retention(state_kind,at) VALUES(?1,?2) ON CONFLICT(state_kind) DO UPDATE SET at=max(at,excluded.at)",params![kind,at])?;
            Ok(())
        })
    }
    // Each namespace walks a keyset cursor: no repeated anti-join over all history.
    // At most `batch` keys per namespace are enrolled, and wrapping also uses indexed ranges.
    // Once every key is enrolled the walk keeps cycling; its position is kept in memory and
    // persisted only with a page that enrolled a key, so an idle pass writes nothing. The new
    // position is returned; the caller stores it in memory only after the transaction commits.
    fn enroll_legacy_receipts(
        &self,
        now: i64,
        batch: u32,
    ) -> Result<std::collections::BTreeMap<String, String>, StorageError> {
        let old = self
            .load_actor_state::<std::collections::BTreeMap<String, String>>(CURSOR)?
            .unwrap_or_default();
        let mut cursors = walk_positions()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&self.path)
            .cloned()
            .unwrap_or_else(|| old.clone());
        cursors.remove("message/origin/");
        let mut enrolled = 0_usize;
        for prefix in PREFIXES {
            let after = cursors.get(prefix).cloned().unwrap_or_default();
            let mut keys = self.actor_state_key_page_after(prefix, &after, batch)?;
            if keys.is_empty() && !after.is_empty() {
                keys = self.actor_state_key_page_after(prefix, "", batch)?;
            }
            if let Some(last) = keys.last() {
                cursors.insert(prefix.into(), last.clone());
            } else {
                cursors.remove(prefix);
            }
            for key in keys {
                enrolled = enrolled.saturating_add(self.connection.execute(
                    "INSERT OR IGNORE INTO runtime_receipt_retention(state_kind,at) VALUES(?1,?2)",
                    params![key, now],
                )?);
            }
        }
        if enrolled > 0 && cursors != old {
            self.persist_actor_state(CURSOR, &cursors)?;
        }
        Ok(cursors)
    }
    /// Expires at most `batch` metadata rows and `batch` failed-receipt events after thirty days.
    /// Untimestamped legacy rows get thirty days from first observation, without changing payloads.
    /// # Errors
    /// Reports SQL/transaction errors and preserves journal gap detection on deletion.
    pub fn retain_delivery_receipts(&self, now: i64, batch: u32) -> Result<(), StorageError> {
        let batch = batch.clamp(1, 256);
        let cursors = self.write_transaction(|| {
            // Upgrade r1 ledgers without ever deleting their durable message attribution.
            self.connection.execute("DELETE FROM runtime_receipt_retention WHERE state_kind IN (SELECT state_kind FROM runtime_receipt_retention WHERE state_kind >= 'message/origin/' AND state_kind < 'message/origin0' ORDER BY state_kind LIMIT ?1)", rusqlite::params![batch])?;
            let cursors = self.enroll_legacy_receipts(now, batch)?;
            let cutoff=now.saturating_sub(AGE);
            self.connection.execute("DELETE FROM runtime_actor_state WHERE state_kind IN (SELECT state_kind FROM runtime_receipt_retention WHERE at<=?1 AND (state_kind >= 'delivery-receipt/status/' AND state_kind < 'delivery-receipt/status0' OR state_kind >= 'delivery-receipt/outbound/' AND state_kind < 'delivery-receipt/outbound0') ORDER BY at,state_kind LIMIT ?2)", params![cutoff,batch])?;
            self.connection.execute("DELETE FROM runtime_receipt_retention WHERE state_kind IN (SELECT state_kind FROM runtime_receipt_retention WHERE at<=?1 AND (state_kind >= 'delivery-receipt/status/' AND state_kind < 'delivery-receipt/status0' OR state_kind >= 'delivery-receipt/outbound/' AND state_kind < 'delivery-receipt/outbound0') ORDER BY at,state_kind LIMIT ?2)", params![cutoff,batch])?;
            let max_seq: Option<u64> = self.connection.query_row("SELECT max(seq) FROM (SELECT seq FROM runtime_journal WHERE topic='message.delivery_receipt.failed' AND at<=?1 ORDER BY seq LIMIT ?2)",params![cutoff,batch], |row|row.get(0))?;
            if let Some(seq)=max_seq {
                self.connection.execute("DELETE FROM message_footprint WHERE kind='journal' AND CAST(locator AS INTEGER) IN (SELECT seq FROM runtime_journal WHERE topic='message.delivery_receipt.failed' AND at<=?1 AND seq<=?2)",params![cutoff,seq])?;
                self.connection.execute("DELETE FROM runtime_journal WHERE topic='message.delivery_receipt.failed' AND at<=?1 AND seq<=?2",params![cutoff,seq])?;
                self.connection.execute("UPDATE runtime_journal_bounds SET pruned_through=max(pruned_through,?1) WHERE singleton=1",params![seq])?;
            }
            Ok::<_, StorageError>(cursors)
        })?;
        // A rolled-back pass returned above, so its page is walked again next time.
        walk_positions()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(self.path.clone(), cursors);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn origins_already_enrolled_by_r1_never_expire_even_beyond_the_migration_batch()
    -> Result<(), StorageError> {
        let (root, db) = crate::tests::test_db("receipt-origin-upgrade")?;
        let origin =
            serde_json::json!({"sender_device_id":"original","sender_root_commitment":"root"});
        for n in 0..5 {
            let key = format!("message/origin/{n}");
            db.persist_actor_state(&key, &origin)?;
            db.connection.execute(
                "INSERT INTO runtime_receipt_retention(state_kind,at) VALUES(?1,0)",
                rusqlite::params![key],
            )?;
        }
        for _ in 0..4 {
            db.retain_delivery_receipts(AGE * 3, 1)?;
            for n in 0..5 {
                assert_eq!(
                    db.load_actor_state::<serde_json::Value>(&format!("message/origin/{n}"))?,
                    Some(origin.clone())
                );
            }
        }
        drop(db);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn passes_over_fully_enrolled_receipts_never_rewrite_the_cursor() -> Result<(), StorageError> {
        let (root, db) = crate::tests::test_db("receipt-cursor-idle")?;
        for n in 0..5 {
            let key = format!("delivery-receipt/status/{n:02}");
            db.persist_receipt_state(&key, &serde_json::json!({"state":"sent"}), 10)?;
        }
        for now in 100..106 {
            db.retain_delivery_receipts(now, 2)?;
            assert!(!db.actor_state_exists(CURSOR)?, "pass at {now} rewrote the cursor");
        }
        assert_eq!(db.actor_state_usage("delivery-receipt/status/")?.0, 5);
        drop(db);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn rolled_back_pass_does_not_advance_the_walk_position() -> Result<(), StorageError> {
        let (root, db) = crate::tests::test_db("receipt-walk-rollback")?;
        for n in 0..3 {
            let key = format!("delivery-receipt/status/{n:02}");
            db.persist_receipt_state(&key, &serde_json::json!({"state":"sent"}), 10)?;
        }
        // Expiry is the statement after enrollment; aborting it rolls the whole pass back.
        db.connection.execute_batch("CREATE TEMP TRIGGER fail_expiry BEFORE DELETE ON runtime_actor_state BEGIN SELECT RAISE(ABORT,'forced'); END;")?;
        assert!(db.retain_delivery_receipts(AGE * 3, 2).is_err());
        let position = |db: &AccountDb| {
            walk_positions()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&db.path)
                .cloned()
        };
        assert_eq!(position(&db), None);
        db.connection.execute_batch("DROP TRIGGER fail_expiry;")?;
        db.retain_delivery_receipts(AGE * 3, 2)?;
        assert!(position(&db).is_some());
        assert_eq!(db.actor_state_usage("delivery-receipt/status/")?.0, 1);
        drop(db);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
