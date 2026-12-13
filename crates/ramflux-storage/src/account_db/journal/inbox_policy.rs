// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Source-isolated admission and original-lifetime bounds for retained ciphertext.
use super::*;
/// Authenticated identity scope and dependency for a retained inbox failure.
#[derive(Clone, Copy, Debug)]
pub struct InboxFailurePolicy<'a> {
    /// An independently verified source scope; absent for unauthenticated claims.
    pub verified_source: Option<&'a ramflux_crypto::RootQualifiedDeviceRef>,
    /// True only for an authenticated source with an existing local relationship.
    pub trusted: bool,
    /// Dependency class and subject used for selective redrive.
    pub dependency: (&'a str, &'a str),
    /// Receiver time at admission.
    pub at: i64,
}
impl AccountDb {
    /// Records a bounded failure policy. Only authenticated, locally related peers get longer holds.
    /// # Errors
    /// Returns SQLite or serialization errors.
    pub fn set_inbox_failure_policy(
        &self,
        key: &str,
        entry: &[u8],
        identity: InboxFailureSource<'_>,
        dependency: (&str, &str),
        at: i64,
    ) -> Result<bool, StorageError> {
        let (verified_source, trusted) = match identity {
            InboxFailureSource::Authenticated { device, related } => (Some(device), related),
            InboxFailureSource::Unverified => (None, false),
        };
        self.set_verified_inbox_failure_policy(
            key,
            entry,
            InboxFailurePolicy { verified_source, trusted, dependency, at },
        )
    }
    /// Sets failure policy with a verified identity scope independent of claimed device IDs.
    /// # Errors
    /// Returns SQLite or serialization errors.
    pub fn set_verified_inbox_failure_policy(
        &self,
        key: &str,
        entry: &[u8],
        policy: InboxFailurePolicy<'_>,
    ) -> Result<bool, StorageError> {
        self.write_transaction(|| self.apply_inbox_failure_policy(key, entry, policy))
    }
    /// Applies policy inside the caller's transaction (P08 admission).
    pub(crate) fn apply_inbox_failure_policy(
        &self,
        key: &str,
        entry: &[u8],
        policy: InboxFailurePolicy<'_>,
    ) -> Result<bool, StorageError> {
        let InboxFailurePolicy { verified_source, trusted, dependency: (class, subject), at } =
            policy;
        let trusted = trusted && verified_source.is_some();
        let source = verified_source.map_or_else(
            || format!("unverified/{}", ramflux_protocol::encode_base64url(key)),
            |source| source.storage_key().to_owned(),
        );
        let value: serde_json::Value = serde_json::from_slice(entry).unwrap_or_default();
        self.release_expired_legacy_inbox(at)?;
        if self.legacy_inbox_parked(key)? {
            return Ok(false);
        }
        let exists: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM runtime_inbox_policy WHERE envelope_key=?1)",
            params![key],
            |r| r.get(0),
        )?;
        if exists {
            if verified_source.is_some() {
                let count: i64 = self.connection.query_row("SELECT count(*) FROM runtime_inbox_policy WHERE source=?1 AND envelope_key!=?2 AND expires_at>?3",params![source,key,at],|r|r.get(0))?;
                if count >= if trusted { 8 } else { 2 } {
                    return Ok(false);
                }
                if trusted {
                    self.connection.execute("UPDATE runtime_inbox_retry SET next_at=?2 WHERE envelope_key=?1 AND EXISTS(SELECT 1 FROM runtime_inbox_policy WHERE envelope_key=?1 AND trusted=0)",params![key,at])?;
                }
                self.connection.execute(
                    "UPDATE runtime_inbox_policy SET source=?2 WHERE envelope_key=?1",
                    params![key, source],
                )?;
            }
            if trusted {
                self.connection.execute("UPDATE runtime_inbox_policy SET source=?2,trusted=1,expires_at=min(first_seen+600,?3) WHERE envelope_key=?1 AND trusted=0",params![key,source,value["envelope"]["created_at"].as_i64().zip(value["envelope"]["ttl"].as_i64()).map_or(i64::MAX, |(created, ttl)| created.saturating_add(ttl))])?;
            }
            if class != "none" {
                self.connection.execute("UPDATE runtime_inbox_policy SET failure_class=?2,subject=?3,last_revision=coalesce((SELECT revision FROM runtime_inbox_changes WHERE kind=?2 AND subject=?3),0) WHERE envelope_key=?1",params![key,class,subject])?;
            }
            return Ok(true);
        }
        let count: i64 = self.connection.query_row(
            "SELECT count(*) FROM runtime_inbox_policy WHERE source=?1 AND expires_at>?2",
            params![source, at],
            |r| r.get(0),
        )?;
        let total: i64 = self.connection.query_row(
            "SELECT count(*) FROM runtime_inbox_policy WHERE expires_at>?1",
            params![at],
            |r| r.get(0),
        )?;
        let strangers: i64 = self.connection.query_row(
            "SELECT count(*) FROM runtime_inbox_policy WHERE trusted=0 AND expires_at>?1",
            params![at],
            |r| r.get(0),
        )?;
        if count >= if trusted { 8 } else { 2 } || total >= 128 || (!trusted && strangers >= 16) {
            return Ok(false);
        }
        let window = if trusted { 600 } else { 30 };
        let wire_expiry = value["envelope"]["created_at"]
            .as_i64()
            .zip(value["envelope"]["ttl"].as_i64())
            .map_or(i64::MAX, |(created, ttl)| created.saturating_add(ttl));
        self.connection.execute(
            "INSERT INTO runtime_inbox_policy VALUES(?1,?2,?3,?4,?5,0,?6,?7,0,coalesce((SELECT revision FROM runtime_inbox_changes WHERE kind=?6 AND subject=?7),0))",
            params![
                key,
                source,
                trusted,
                at,
                at.saturating_add(window).min(wire_expiry),
                class,
                subject
            ],
        )?;
        Ok(true)
    }
    pub(super) fn ensure_inbox_policy(
        &self,
        key: &str,
        entry: &[u8],
        at: i64,
    ) -> Result<bool, StorageError> {
        self.set_inbox_failure_policy(key, entry, InboxFailureSource::Unverified, ("none", ""), at)
    }
    pub(super) fn cleanup_inbox_policy(&self) -> Result<(), StorageError> {
        if self.receive_ledger_present()? {
            self.connection.execute("DELETE FROM runtime_inbox_policy WHERE envelope_key NOT IN (SELECT envelope_key FROM runtime_inbox_retry UNION SELECT envelope_key FROM runtime_inbox_dead_letter) AND NOT EXISTS(SELECT 1 FROM gateway_receive_work WHERE admission_key=runtime_inbox_policy.envelope_key)",[])?;
        } else {
            self.connection.execute("DELETE FROM runtime_inbox_policy WHERE envelope_key NOT IN (SELECT envelope_key FROM runtime_inbox_retry UNION SELECT envelope_key FROM runtime_inbox_dead_letter)",[])?;
        }
        Ok(())
    }
    /// First-seen time of a held entry. Looks the policy row up under the staged work admission
    /// key of this inbox sequence first, then under the computed key.
    /// # Errors
    /// Returns SQLite errors.
    pub fn inbox_hold_first_seen(
        &self,
        computed_key: &str,
        sequence: u64,
    ) -> Result<Option<i64>, StorageError> {
        let staged: Option<String> = if self.receive_ledger_present()? {
            self.connection
                .query_row(
                    "SELECT admission_key FROM gateway_receive_work WHERE inbox_seq=?1 LIMIT 1",
                    params![sequence.to_be_bytes().as_slice()],
                    |r| r.get(0),
                )
                .optional()?
        } else {
            None
        };
        for key in staged.iter().map(String::as_str).chain([computed_key]) {
            let first: Option<i64> = self
                .connection
                .query_row(
                    "SELECT first_seen FROM runtime_inbox_policy WHERE envelope_key=?1",
                    params![key],
                    |r| r.get(0),
                )
                .optional()?;
            if first.is_some() {
                return Ok(first);
            }
        }
        Ok(None)
    }
    /// First-seen time and expiry of the hold kept under `key`. Hold expiry compares this same
    /// expiry value.
    /// # Errors
    /// Returns SQLite errors.
    pub fn inbox_hold_window(&self, key: &str) -> Result<Option<(i64, i64)>, StorageError> {
        Ok(self
            .connection
            .query_row(
                "SELECT first_seen,expires_at FROM runtime_inbox_policy WHERE envelope_key=?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }
    /// Raises a trusted (authenticated, related) source's hold to the envelope's own wire
    /// expiry. Used only for a typed not-ready prerequisite; the caller's age check is the
    /// bound that settles the page visibly, so the policy never expires it silently first.
    /// Idempotent: an expiry already at or past the target is left alone. Row counts and the
    /// per-source and account-wide row caps are unchanged.
    /// # Errors
    /// Returns SQLite errors.
    pub fn extend_trusted_inbox_hold(
        &self,
        key: &str,
        wire_expiry: i64,
    ) -> Result<bool, StorageError> {
        let moved = self.connection.execute(
            "UPDATE runtime_inbox_policy SET expires_at=?2 \
             WHERE envelope_key=?1 AND trusted=1 AND expires_at<?2",
            params![key, wire_expiry],
        )?;
        Ok(moved > 0)
    }
    /// Selectively wakes work affected by actual manifest changes. Each entry can be woken
    /// at most once per minute, without extending its first-seen lifetime or attempt budget.
    /// # Errors
    /// Returns SQLite errors.
    pub fn redrive_inbox_changes(&self, at: i64) -> Result<usize, StorageError> {
        self.write_transaction(|| {
            if self.load_actor_state::<i64>("inbox/redrive-at")?.is_some_and(|last| at<=last) { return Ok(0); }
            let mut q=self.connection.prepare("SELECT p.envelope_key FROM runtime_inbox_policy p JOIN runtime_inbox_retry r USING(envelope_key) WHERE p.failure_class IN ('manifest','message_target') AND p.expires_at>?1 AND p.attempts < CASE WHEN p.trusted=1 THEN 8 ELSE 3 END AND (p.last_redrive=0 OR p.last_redrive<=?1-60) AND EXISTS(SELECT 1 FROM runtime_inbox_changes c WHERE c.kind=p.failure_class AND c.subject=p.subject AND c.revision>p.last_revision) ORDER BY p.first_seen LIMIT 8")?;
            let keys=q.query_map(params![at],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            drop(q);
            let mut changed=0;
            for key in keys {
                let woke=self.connection.execute("UPDATE runtime_inbox_retry SET next_at=?2 WHERE envelope_key=?1",params![key,at])?;
                changed+=woke;
                if woke>0 { self.connection.execute("UPDATE runtime_inbox_policy SET last_redrive=?2,last_revision=coalesce((SELECT max(revision) FROM runtime_inbox_changes WHERE kind=failure_class AND runtime_inbox_changes.subject=runtime_inbox_policy.subject),last_revision) WHERE envelope_key=?1",params![key,at])?; }
            }
            if changed>0 { self.persist_actor_state("inbox/redrive-at",&at)?; }
            Ok(changed)
        })
    }
}
