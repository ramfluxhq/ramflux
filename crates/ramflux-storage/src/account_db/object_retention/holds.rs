// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! A cancelled send releases its unconverted hold; durable expiry covers process death.
use super::*;

/// Owns a bounded, provisional retention claim until send success converts it to message edges.
///
/// This guard is thread-affine because its cleanup uses the account actor's SQLite connection.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<ramflux_storage::PreSendObjectHold>();
/// ```
pub struct PreSendObjectHold {
    connection: crate::database::Connection,
    segment_cleanup_pending: Arc<std::sync::atomic::AtomicBool>,
    commitment: String,
    observer: Option<ObjectRetirementObserver>,
    armed: bool,
    resources: resources::Resources,
    generations: generation::Resources,
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl PreSendObjectHold {
    pub(in crate::account_db) fn admits_segment_payload(
        &self,
        db: &AccountDb,
        wire: &str,
        manifest: &str,
    ) -> bool {
        self.armed
            && self.commitment
                == object_erasure_commitment(&db.principal_commitment, wire, manifest)
    }

    #[cfg(test)]
    pub(in crate::account_db) fn disarm_for_test(&mut self) {
        self.armed = false;
    }

    /// # Errors
    /// Returns transactional cleanup errors; the durable expiry remains available for recovery.
    pub fn release(mut self) -> Result<(), StorageError> {
        self.release_inner()?;
        self.armed = false;
        Ok(())
    }

    fn release_inner(&self) -> Result<(), StorageError> {
        let transaction = self.connection.immediate_transaction()?;
        self.connection.execute("DELETE FROM object_erasure_work", [])?;
        let changed = self.connection.execute("INSERT INTO object_erasure_work SELECT commitment,wire_id,manifest_hash FROM object_retention_payload p WHERE commitment=?1 AND retention_class='pre_send' AND NOT EXISTS(SELECT 1 FROM object_retention_reference r WHERE r.commitment=p.commitment)", params![self.commitment])?;
        let sql = self.connection.call(|db| schema::payload_erasure_body(db))?;
        self.connection.execute_batch(&sql)?;
        transaction.commit()?;
        self.segment_cleanup_pending.store(true, std::sync::atomic::Ordering::Release);
        if changed > 0 {
            let current = self.connection.query_row(
                "SELECT generation FROM account_erasure_generation WHERE singleton=1",
                [],
                |r| r.get(0),
            )?;
            generation::retire(&self.generations, current)?;
            if let Some(observer) = &self.observer {
                observer(Some(std::slice::from_ref(&self.commitment)));
            }
            resources::retire(&self.resources, Some(std::slice::from_ref(&self.commitment)))?;
        }

        Ok(())
    }
}

impl Drop for PreSendObjectHold {
    fn drop(&mut self) {
        if self.armed && self.release_inner().is_err() {
            tracing::warn!(
                error_code = "object_hold_cleanup_failed",
                "provisional object cleanup deferred to durable expiry"
            );
        }
    }
}

impl AccountDb {
    /// # Errors
    /// Creates a hold with a maximum lifetime of ten minutes, without copying keys or payloads.
    pub fn pre_send_object_hold(
        &self,
        wire: &str,
        manifest: &str,
    ) -> Result<PreSendObjectHold, StorageError> {
        self.retain_object(
            wire,
            manifest,
            ObjectRetention::PreSend { expires_at: self.now_unix().saturating_add(600) },
        )?;
        Ok(PreSendObjectHold {
            connection: self.connection.clone(),
            segment_cleanup_pending: Arc::clone(&self.object_retirement.segment_cleanup_pending),
            commitment: object_erasure_commitment(&self.principal_commitment, wire, manifest),
            observer: self.object_retirement.callback.borrow().clone(),
            armed: true,
            resources: Arc::clone(&self.object_retirement.resources),
            generations: Arc::clone(&self.object_retirement.generations),
            _not_send: std::marker::PhantomData,
        })
    }
}
