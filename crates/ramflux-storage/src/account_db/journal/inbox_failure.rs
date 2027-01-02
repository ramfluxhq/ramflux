// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded retry and dead-letter storage; admission never evicts another source.
use super::*;
impl AccountDb {
    /// Expires held work using its original local lifetime, never a sender-selected long TTL.
    /// # Errors
    /// Returns SQLite or journal serialization errors.
    pub fn expire_inbox_holds(&self, at: i64) -> Result<(), StorageError> {
        self.expire_inbox_holds_inner(at, true)
    }

    /// Non-ledger expiry: legacy hold release, retry dead-letter (skipping keys that
    /// still have ledger admission work), dead-letter GC, unrouted trim, legacy cleanup
    /// and policy cleanup. Ledger-owned retry keys are left untouched here.
    ///
    /// `trim_expired_unrouted` still calls `try_settle_admission` unfenced for expired
    /// unrouted rows whose keys the fenced pass did not cover (another target or
    /// incarnation, or a receipt that is not yet due). CARRY: fence that settle.
    /// # Errors
    /// Returns SQLite or journal serialization errors.
    pub fn expire_inbox_holds_non_ledger(&self, at: i64) -> Result<(), StorageError> {
        self.expire_inbox_holds_inner(at, false)
    }

    fn expire_inbox_holds_inner(&self, at: i64, settle_ledger: bool) -> Result<(), StorageError> {
        self.write_transaction(|| {
            self.release_expired_legacy_inbox(at)?;
            let mut q=self.connection.prepare("SELECT r.envelope_key,r.entry_json FROM runtime_inbox_retry r JOIN runtime_inbox_policy p USING(envelope_key) WHERE p.expires_at<=?1 AND NOT EXISTS(SELECT 1 FROM runtime_actor_state a WHERE a.state_kind='inbox/legacy-held/'||p.envelope_key)")?;
            let rows=q.query_map(params![at],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            drop(q);
            for (key,entry) in rows {
                if settle_ledger {
                    if self.settle_admission(&key, crate::ReceiveFailureReason::HeldExpired, at)? {
                        continue;
                    }
                } else if self.has_admission_work(&key)? {
                    continue;
                }
                if self.has_staged_only_admission(&key)? {
                    continue;
                }
                self.insert_inbox_dead_letter(&key,&entry,&serde_json::json!({"retry_key":key,"error_code":"retry_expired"}),at)?;
            }
            self.connection.execute("DELETE FROM runtime_inbox_dead_letter WHERE envelope_key IN (SELECT envelope_key FROM runtime_inbox_policy WHERE expires_at<=?1)",params![at])?;
            self.trim_expired_unrouted(at)?;
            self.cleanup_legacy_inbox_holds()?;
            self.cleanup_inbox_policy()
        })
    }
    /// Records terminal metadata before ACK; never-seen inputs retain bounded diagnostics.
    /// # Errors
    /// Returns SQLite or journal serialization errors.
    pub fn dead_letter_inbox(
        &self,
        key: &str,
        entry: &[u8],
        metadata: &serde_json::Value,
        at: i64,
    ) -> Result<(), StorageError> {
        self.write_transaction(|| {
            if self.settle_admission(key, crate::ReceiveFailureReason::PolicyRejected, at)? {
                self.insert_journal(
                    &format!("undeliverable:{key}"),
                    "message.undeliverable",
                    metadata,
                    at,
                    None,
                )?;
                return Ok(());
            }
            self.insert_inbox_dead_letter(key, entry, metadata, at)
        })
    }
    /// Terminal diagnostic for one explicitly dead-lettered key. Intended: the plain DELETE of
    /// the key's `runtime_inbox_retry` and `runtime_unrouted` rows removes every redrivable hold
    /// for a key that is now terminal, so it cannot be retried after its diagnostic is written.
    /// A key that only has staged W0 work owns no such row; both DELETEs then match nothing.
    pub(crate) fn insert_inbox_dead_letter(
        &self,
        key: &str,
        entry: &[u8],
        metadata: &serde_json::Value,
        at: i64,
    ) -> Result<(), StorageError> {
        if let Some(marker) = self.inbox_envelope_marker(entry)? {
            self.connection
                .execute("DELETE FROM runtime_inbox_retry WHERE envelope_key=?1", params![key])?;
            self.connection
                .execute("DELETE FROM runtime_unrouted WHERE envelope_id=?1", params![key])?;
            if self.actor_state_exists(&marker)? {
                return self.cleanup_inbox_policy();
            }
            if let Some(canonical) = self.deleted_inbox_envelope(entry)? {
                return self.insert_routed_dead_letter(
                    &canonical,
                    metadata
                        .get("error_code")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown"),
                    at,
                );
            }
        }
        let admitted = self.ensure_inbox_policy(key, entry, at)?;
        let bounded = if entry.len() <= 1024 * 1024 { entry } else { &[] };
        if admitted {
            let count: i64 = self.connection.query_row(
                "SELECT count(*) FROM runtime_inbox_dead_letter",
                [],
                |r| r.get(0),
            )?;
            if count < 64 {
                self.connection.execute("INSERT OR IGNORE INTO runtime_inbox_dead_letter SELECT ?1,?2,?3,first_seen FROM runtime_inbox_policy WHERE envelope_key=?1",params![key,bounded,metadata.get("error_code").and_then(serde_json::Value::as_str).unwrap_or("unknown")])?;
            }
        }
        self.insert_journal(
            &format!("undeliverable:{key}"),
            "message.undeliverable",
            metadata,
            at,
            None,
        )?;
        self.connection
            .execute("DELETE FROM runtime_inbox_retry WHERE envelope_key=?1", params![key])?;
        self.cleanup_inbox_policy()
    }
    pub(crate) fn insert_routed_dead_letter(
        &self,
        canonical_envelope: &[u8],
        code: &str,
        at: i64,
    ) -> Result<(), StorageError> {
        let marker = self.routed_seen_key(canonical_envelope)?;
        self.insert_inbox_dead_letter(
            &marker,
            &serde_json::to_vec(&serde_json::json!({"marker":marker}))?,
            &serde_json::json!({"marker":marker,"error_code":code}),
            at,
        )
    }
    /// Defers transient work; zero means its quota, lifetime, or attempt budget was exhausted.
    /// # Errors
    /// Returns SQLite errors or rejects a raw entry exceeding one MiB.
    pub fn defer_inbox_entry(&self, key: &str, entry: &[u8], at: i64) -> Result<u32, StorageError> {
        if entry.len() > 1024 * 1024 {
            return Err(StorageError::AuthorizationRejected);
        }
        self.write_transaction(|| self.defer_inbox_entry_inner(key, entry, at))
    }
    pub(crate) fn defer_inbox_entry_inner(
        &self,
        key: &str,
        entry: &[u8],
        at: i64,
    ) -> Result<u32, StorageError> {
        if let Some(marker) = self.inbox_envelope_marker(entry)?
            && self.actor_state_exists(&marker)?
            // Initial ACK failure may retain a live committed receipt. Deletion removes it.
            && !(key.starts_with("routed/committed/") && self.actor_state_exists(key)?)
        {
            return Ok(0);
        }
        if !self.ensure_inbox_policy(key, entry, at)? {
            return Ok(0);
        }
        let allowed:bool=self.connection.query_row("SELECT expires_at>?2 AND attempts<CASE WHEN trusted=1 THEN 8 ELSE 3 END FROM runtime_inbox_policy WHERE envelope_key=?1",params![key,at],|r|r.get(0))?;
        let count:i64=self.connection.query_row("SELECT count(*) FROM runtime_inbox_retry r JOIN runtime_inbox_policy p USING(envelope_key) WHERE r.envelope_key!=?1 AND p.expires_at>?2 AND r.next_at<9223372036854775807",params![key,at],|r|r.get(0))?;
        if !allowed || count >= 64 {
            return Ok(0);
        }
        self.connection.execute(
            "UPDATE runtime_inbox_policy SET attempts=attempts+1 WHERE envelope_key=?1",
            params![key],
        )?;
        self.connection.execute("INSERT INTO runtime_inbox_retry SELECT envelope_key,?2,attempts,?3+min(64,(1<<min(attempts,6))),first_seen FROM runtime_inbox_policy WHERE envelope_key=?1 ON CONFLICT(envelope_key) DO UPDATE SET attempts=excluded.attempts,next_at=excluded.next_at",params![key,entry,at])?;
        let attempts: u32 = self.connection.query_row(
            "SELECT attempts FROM runtime_inbox_policy WHERE envelope_key=?1",
            params![key],
            |r| r.get(0),
        )?;
        self.release_expired_legacy_inbox(at)?;
        Ok(attempts)
    }
    /// Checks backoff even when the gateway redelivers pending work.
    /// # Errors
    /// Returns SQLite errors.
    pub fn inbox_retry_ready(&self, key: &str, at: i64) -> Result<bool, StorageError> {
        Ok(self
            .connection
            .query_row(
                "SELECT next_at<=?2 FROM runtime_inbox_retry WHERE envelope_key=?1",
                params![key, at],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(true))
    }
    /// Reads at most 64 due admission keys without loading retained ciphertext.
    /// # Errors
    /// Returns SQLite errors.
    pub fn due_inbox_retry_keys(&self, at: i64) -> Result<Vec<String>, StorageError> {
        let mut query = self.connection.prepare(
            "SELECT envelope_key FROM runtime_inbox_retry \
             WHERE next_at<=?1 ORDER BY created_at,envelope_key LIMIT 64",
        )?;
        Ok(query.query_map(params![at], |row| row.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?)
    }
    /// Reads a bounded due retry page.
    /// # Errors
    /// Returns SQLite errors.
    pub fn due_inbox_retries(&self, at: i64) -> Result<Vec<Vec<u8>>, StorageError> {
        let mut q=self.connection.prepare("SELECT entry_json FROM runtime_inbox_retry WHERE next_at<=?1 ORDER BY created_at,envelope_key LIMIT 64")?;
        Ok(q.query_map(params![at], |r| r.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?)
    }
    /// Reads due retry rows together with their pre-retention admission keys.
    /// # Errors
    /// Returns SQLite errors.
    pub fn due_inbox_retry_rows(&self, at: i64) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let mut query = self.connection.prepare(
            "SELECT envelope_key,entry_json FROM runtime_inbox_retry \
             WHERE next_at<=?1 ORDER BY created_at,envelope_key LIMIT 64",
        )?;
        Ok(query
            .query_map(params![at], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }
    /// Asks `concerns` about each received entry that is not settled yet, until it answers true.
    /// It is given the storage key of the sender device that the policy of the entry trusts, and
    /// `None` for an entry that is staged but not applied or has no trusted policy. The source of
    /// an untrusted policy can be a label or a claim copied from the envelope, so it is not given.
    /// Stored keys only: no entry is parsed or returned, and the row caps of the retry, quarantine
    /// and hold tables bound the work.
    /// # Errors
    /// Returns SQLite errors.
    pub fn any_waiting_entry(
        &self,
        concerns: impl Fn(Option<&str>) -> bool,
    ) -> Result<bool, StorageError> {
        // The smallest reads come first. The work table leads the ledger joins: it holds only
        // unsettled entries, while settled receipts stay for a while. The last query reads a key
        // stored behind the entry body, so it runs only when nothing else answered.
        const ROWS: &str = "SELECT CASE WHEN p.trusted!=0 THEN p.source END \
             FROM (SELECT envelope_key AS key \
             FROM runtime_inbox_retry UNION ALL SELECT envelope_id FROM runtime_unrouted) \
             LEFT JOIN runtime_inbox_policy p ON p.envelope_key=key";
        const STAGED: &str = "SELECT NULL FROM gateway_receive_epoch e \
             CROSS JOIN gateway_receive_work w \
             USING(target_delivery_id,incarnation_id) \
             CROSS JOIN gateway_receive_receipt r \
             USING(target_delivery_id,incarnation_id,inbox_seq) \
             WHERE r.disposition='staged' LIMIT 1";
        const HELD: &str = "SELECT CASE WHEN p.trusted!=0 THEN p.source END \
             FROM gateway_receive_work w \
             CROSS JOIN gateway_receive_receipt r \
             USING(target_delivery_id,incarnation_id,inbox_seq) \
             LEFT JOIN runtime_inbox_policy p ON p.envelope_key=w.admission_key \
             WHERE r.disposition IN ('held','quarantined')";
        let ledger: &[&str] = if self.receive_ledger_present()? { &[STAGED, HELD] } else { &[] };
        for sql in std::iter::once(&ROWS).chain(ledger) {
            let mut query = self.connection.prepare(sql)?;
            for source in query.query_map([], |row| row.get::<_, Option<String>>(0))? {
                if concerns(source?.as_deref()) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    /// Clears successful retry work and its admission state.
    /// # Errors
    /// Returns SQLite errors.
    pub fn remove_inbox_retry(&self, key: &str) -> Result<(), StorageError> {
        self.connection
            .execute("DELETE FROM runtime_inbox_retry WHERE envelope_key=?1", params![key])?;
        self.cleanup_inbox_policy()
    }
    /// Advances normal backoff retry deadlines to `at` so freshly healed prerequisites drain
    /// waiting inbound entries immediately while leaving `i64::MAX` expiry-parked rows untouched.
    /// # Errors
    /// Returns SQLite errors.
    pub fn nudge_inbox_retries(&self, at: i64) -> Result<usize, StorageError> {
        Ok(self.connection.execute(
            "UPDATE runtime_inbox_retry SET next_at=?1 \
             WHERE next_at>?1 AND next_at<9223372036854775807",
            params![at],
        )?)
    }
    /// Returns whether the packet has pending retry work.
    /// # Errors
    /// Returns SQLite errors.
    pub fn has_inbox_retry(&self, key: &str) -> Result<bool, StorageError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM runtime_inbox_retry WHERE envelope_key=?1)",
            params![key],
            |r| r.get(0),
        )?)
    }
    /// Returns the latest actual membership/manifest change revision.
    /// # Errors
    /// Returns SQLite errors.
    pub fn inbox_recovery_revision(&self) -> Result<u64, StorageError> {
        Ok(self.connection.query_row(
            "SELECT revision FROM runtime_inbox_recovery WHERE singleton=1",
            [],
            |r| r.get(0),
        )?)
    }
}
