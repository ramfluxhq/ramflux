// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Enrollment completion schedules one ordinary history attempt, independent of pairing success.
use super::AccountRuntime;
use crate::{
    SdkError, bus::io::local_bus_error_code, client::own_device_sync::PairingHistoryProgress,
};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
struct RetryEntry {
    attempts: u32,
    next_retry_at: Instant,
}

#[derive(Default)]
pub(crate) struct PairingOwnSyncState {
    entries: BTreeMap<String, RetryEntry>,
}

impl PairingOwnSyncState {
    pub(crate) fn backoff_delay(attempts: u32) -> Duration {
        Duration::from_secs((1_u64 << attempts.clamp(1, 6)).min(60))
    }

    pub(crate) fn is_due(&self, operation_id: &str, now: Instant) -> bool {
        self.entries.get(operation_id).is_none_or(|entry| now >= entry.next_retry_at)
    }

    pub(crate) fn note_waiting_for_target(&mut self, operation_id: &str, now: Instant) -> Duration {
        let previous = self.entries.get(operation_id).map_or(0, |entry| entry.attempts);
        let attempts = previous.saturating_add(1);
        let delay = Self::backoff_delay(attempts);
        self.entries
            .insert(operation_id.to_owned(), RetryEntry { attempts, next_retry_at: now + delay });
        delay
    }

    pub(crate) fn note_transfer_in_flight(&mut self, operation_id: &str, now: Instant) {
        let previous = self.entries.get(operation_id).map_or(0, |entry| entry.attempts);
        self.entries.insert(
            operation_id.to_owned(),
            RetryEntry { attempts: previous.max(1), next_retry_at: now + Duration::from_secs(1) },
        );
    }

    pub(crate) fn clear(&mut self, operation_id: &str) {
        self.entries.remove(operation_id);
    }

    pub(crate) fn blocks_operation_head_renewal(&self, operation_id: Option<&str>) -> bool {
        let Some(operation_id) = operation_id else {
            return false;
        };
        self.entries.get(operation_id).is_none_or(|entry| entry.attempts == 0)
    }

    pub(crate) fn blocks_head_renewal(
        &self,
        db: &ramflux_storage::AccountDb,
    ) -> Result<bool, SdkError> {
        let next = db.next_pairing_own_sync()?;
        Ok(self.blocks_operation_head_renewal(next.as_ref().map(|job| job.operation_id.as_str())))
    }
}

impl AccountRuntime {
    pub(super) async fn service_pairing_own_sync(&mut self) -> Result<bool, SdkError> {
        let mut shutdown = self.shutdown.clone();
        let mut preempt = self.preempt.clone();
        let budget = self.timeouts.sync;
        if *shutdown.borrow() || preempt.has_changed().unwrap_or(true) {
            return Ok(false);
        }
        let Some(account) = self.state.accounts.get_mut(&self.id) else { return Ok(false) };
        if account.client.node_relay_options.is_none() || account.client.born_v3_account.is_none() {
            return Ok(false);
        }
        // This service runs one attempt at a time, so an attempt still marked as started here was
        // interrupted by a crash or restart. The durable transfer makes running it again idempotent.
        account.client.account_db()?.requeue_interrupted_pairing_own_sync()?;
        let Some(job) = account.client.account_db()?.next_pairing_own_sync()? else {
            return Ok(false);
        };
        let Ok(mut engine) = account.live_session_client() else { return Ok(false) };
        let pool = account.relay_quic_pool()?;
        if !account.client.account_db()?.claim_pairing_own_sync(&job)? {
            return Ok(false);
        }
        let mut interrupted = false;
        let result = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                interrupted = true;
                Ok(PairingHistoryProgress::WaitingForTarget)
            }
            _ = preempt.changed() => {
                interrupted = true;
                Ok(PairingHistoryProgress::WaitingForTarget)
            }
            result = tokio::time::timeout(budget, Box::pin(account.client.export_pairing_history(&mut engine, &pool, &job))) => {
                result.unwrap_or_else(|_| {
                    interrupted = true;
                    Ok(PairingHistoryProgress::WaitingForTarget)
                })
            }
        };
        account.apply_session_metadata(engine);
        let result = if interrupted
            && account.client.has_due_generated_history_transfer().unwrap_or(false)
        {
            Ok(PairingHistoryProgress::TransferInFlight)
        } else {
            result
        };
        match result {
            Ok(PairingHistoryProgress::TransferInFlight) => {
                // The history courier continues the durable transfer; check again on a later pass.
                account.client.account_db()?.requeue_pairing_own_sync(&job)?;
                account.pairing_own_sync.note_transfer_in_flight(&job.operation_id, Instant::now());
                if let Some(connection) = &account.connection {
                    if account.client.has_due_generated_history_transfer().unwrap_or(false) {
                        connection.wake_courier("own-history");
                    }
                    if !account.client.contact_backfill_complete()? {
                        connection.wake_courier("own-contact-backfill");
                    }
                }
                Ok(true)
            }
            // A head publication (for example this account's own layer renewal) that is mid
            // installation, or a sibling without a published prekey yet, is transient: back off.
            Ok(PairingHistoryProgress::WaitingForTarget)
            | Err(SdkError::PairingCode("PublicationPending") | SdkError::InboundPending(_)) => {
                account.client.account_db()?.requeue_pairing_own_sync(&job)?;
                account.pairing_own_sync.note_waiting_for_target(&job.operation_id, Instant::now());
                Ok(false)
            }
            other => {
                account.pairing_own_sync.clear(&job.operation_id);
                let error = other.as_ref().err().map(local_bus_error_code);
                account.client.account_db()?.finish_pairing_own_sync(&job, error)?;
                if other.is_ok()
                    && let Some(connection) = &account.connection
                    && !account.client.contact_backfill_complete()?
                {
                    connection.wake_courier("own-contact-backfill");
                }
                if let Err(error) = &other {
                    tracing::warn!(
                        error_code = local_bus_error_code(error),
                        %error,
                        "pairing history synchronization incomplete; retry with device sync export"
                    );
                }
                Ok(true)
            }
        }
    }

    pub(super) async fn maintain_pairing_own_sync(&mut self) {
        if let Some(account) = self.state.accounts.get(&self.id)
            && account.client.node_relay_options.is_some()
            && account.client.born_v3_account.is_some()
            && let Ok(db) = account.client.account_db()
            && db.requeue_interrupted_pairing_own_sync().is_ok()
            && let Ok(Some(job)) = db.next_pairing_own_sync()
            && !account.pairing_own_sync.is_due(&job.operation_id, Instant::now())
        {
            return;
        }
        if let Err(error) = self.service_pairing_own_sync().await {
            tracing::debug!(
                error_code = local_bus_error_code(&error),
                "pairing history synchronization deferred"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PairingOwnSyncState;
    use ramflux_storage::{AccountDb, AccountDbKey, AccountIndex};
    use std::time::{Duration, Instant};

    #[test]
    fn backoff_delay_follows_exponential_schedule_capped_at_sixty_seconds() {
        let expected = [2_u64, 4, 8, 16, 32, 60, 60];
        for (idx, secs) in expected.iter().enumerate() {
            let attempts = u32::try_from(idx + 1).expect("test: small attempt index");
            assert_eq!(
                PairingOwnSyncState::backoff_delay(attempts),
                Duration::from_secs(*secs),
                "test: backoff_delay mismatch at attempt {attempts}"
            );
        }
    }

    #[test]
    fn retry_schedule_tracks_due_timestamps_and_head_renewal_blocking()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let index = AccountIndex::open(root.path())?;
        index.create_account("sync-test", "anchor-sync-test")?;
        let db = AccountDb::open(
            &index,
            "sync-test",
            &AccountDbKey::derive("sync-test", b"pairing-own-sync-test"),
        )?;

        let mut state = PairingOwnSyncState::default();
        assert!(
            !state.blocks_head_renewal(&db)?,
            "test: empty pairing_own_sync queue must not block head renewal"
        );
        assert!(
            state.blocks_operation_head_renewal(Some("op-1")),
            "test: brand-new queued operation with attempts == 0 gets one initial attempt"
        );

        let base = Instant::now();
        assert!(state.is_due("op-1", base), "test: unseen operation must be due immediately");

        let delay = state.note_waiting_for_target("op-1", base);
        assert_eq!(delay, Duration::from_secs(2), "test: first waiting backoff must be 2s");
        assert!(
            !state.is_due("op-1", base + Duration::from_secs(1)),
            "test: operation must not be due before next_retry_at"
        );
        assert!(
            state.is_due("op-1", base + Duration::from_secs(2)),
            "test: operation must be due at next_retry_at"
        );
        assert!(
            !state.blocks_operation_head_renewal(Some("op-1")),
            "test: attempts >= 1 after waiting must unblock head renewal"
        );

        state.note_transfer_in_flight("op-2", base);
        assert!(!state.is_due("op-2", base), "test: in-flight transfer waits 1s before next check");
        assert!(
            state.is_due("op-2", base + Duration::from_secs(1)),
            "test: in-flight transfer becomes due after 1s"
        );
        assert!(
            !state.blocks_operation_head_renewal(Some("op-2")),
            "test: attempts >= 1 in-flight must unblock head renewal"
        );

        state.clear("op-1");
        assert!(state.is_due("op-1", base), "test: cleared operation resets retry state");
        assert!(
            !state.blocks_operation_head_renewal(None),
            "test: cleared/finished queue with no next job must not block head renewal"
        );
        Ok(())
    }
}
