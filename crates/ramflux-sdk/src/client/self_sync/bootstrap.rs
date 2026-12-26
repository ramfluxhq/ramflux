// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Native directory backfill queues current registers once for each certified sibling incarnation.
use super::{RamfluxClient, SdkError};
use crate::client::identity_authority::NativeOperation;
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::custody::DeviceRef;

impl RamfluxClient {
    pub(crate) fn stage_native_self_sync_bootstrap(&self) -> Result<(), SdkError> {
        self.stage_native_self_sync_registers(true)
    }

    pub(crate) fn stage_native_self_sync_publications(&self) -> Result<(), SdkError> {
        self.stage_native_self_sync_registers(false)
    }

    fn remember_self_sync_stage_stamp(
        &self,
        enrollment_only: bool,
        local_key: String,
        authority_sig: String,
    ) -> Result<(), SdkError> {
        let stamp =
            self.account_db()?.exclusive_writer_stamp().map(|s| (s, local_key, authority_sig));
        let mut cache = self.steady_backfill_stamps.borrow_mut();
        if enrollment_only {
            cache.self_sync_bootstrap = stamp;
        } else {
            cache.self_sync_publications = stamp;
        }
        Ok(())
    }

    fn try_short_circuit_self_sync_stage(&self, enrollment_only: bool) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        let (Some(stamp), Ok(local)) = (db.exclusive_writer_stamp(), self.owned_device_identity())
        else {
            return Ok(false);
        };
        let cached_sig = {
            let cache = self.steady_backfill_stamps.borrow();
            let slot = if enrollment_only {
                &cache.self_sync_bootstrap
            } else {
                &cache.self_sync_publications
            };
            slot.as_ref().and_then(|(s, key, sig)| {
                (*s == stamp && key == local.storage_key()).then(|| sig.clone())
            })
        };
        let Some(expected_sig) = cached_sig else {
            return Ok(false);
        };
        let now = crate::custody::network_now()?;
        let Some(authority) = self.current_custody_authority(local.root_commitment(), now)? else {
            return Ok(false);
        };
        if authority.envelope().signature != expected_sig {
            return Ok(false);
        }
        let Some(local_entry) = authority
            .envelope()
            .body
            .devices
            .iter()
            .find(|entry| entry.device_id == local.device_id())
        else {
            return Ok(false);
        };
        let local_ref = DeviceRef {
            account_anchor: local.root_commitment().into(),
            device_id: local.device_id().into(),
            device_epoch: local_entry.device_epoch,
        };
        if authority.authorize(&local_ref, "sync", now).is_err() {
            return Ok(true);
        }
        match self.require_native_operation(&local, NativeOperation::Sync) {
            Ok(()) | Err(SdkError::FreshHeadRequired { .. }) => Ok(true),
            Err(error) => Err(error),
        }
    }

    fn has_pending_self_sync_enrollment(
        &self,
        local: &RootQualifiedDeviceRef,
        local_epoch: u64,
        authority: &ramflux_crypto::custody::VerifiedRecord,
        now: u64,
    ) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        for entry in &authority.envelope().body.devices {
            if entry.device_id == local.device_id() {
                continue;
            }
            let reference = DeviceRef {
                account_anchor: local.root_commitment().into(),
                device_id: entry.device_id.clone(),
                device_epoch: entry.device_epoch,
            };
            let Ok(certificate) = authority.authorize(&reference, "sync", now) else {
                continue;
            };
            let sibling = RootQualifiedDeviceRef::from_custody_record(authority, &entry.device_id)?;
            if db.client_device_record(&sibling)?.is_none() {
                continue;
            }
            let marker = format!(
                "self-sync/bootstrap/{}/{}/{}/{}/{}",
                local.storage_key(),
                local_epoch,
                sibling.storage_key(),
                entry.device_epoch,
                certificate.cert_id
            );
            if !db.load_actor_state::<bool>(&marker)?.unwrap_or(false) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn write_self_sync_registers(
        &self,
        enrollment_only: bool,
        local: &RootQualifiedDeviceRef,
        local_epoch: u64,
        authority: &ramflux_crypto::custody::VerifiedRecord,
        now: u64,
    ) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        let mut completed_all = true;
        db.write_transaction(|| {
            for entry in &authority.envelope().body.devices {
                if entry.device_id == local.device_id() {
                    continue;
                }
                let reference = DeviceRef {
                    account_anchor: local.root_commitment().into(),
                    device_id: entry.device_id.clone(),
                    device_epoch: entry.device_epoch,
                };
                let Ok(certificate) = authority.authorize(&reference, "sync", now) else {
                    continue;
                };
                let sibling =
                    RootQualifiedDeviceRef::from_custody_record(authority, &entry.device_id)?;
                if db.client_device_record(&sibling)?.is_none() {
                    continue;
                }
                let marker = format!(
                    "self-sync/bootstrap/{}/{}/{}/{}/{}",
                    local.storage_key(),
                    local_epoch,
                    sibling.storage_key(),
                    entry.device_epoch,
                    certificate.cert_id
                );
                if enrollment_only && db.load_actor_state::<bool>(&marker)?.unwrap_or(false) {
                    continue;
                }
                match self.bootstrap_self_sync(&sibling) {
                    Ok(()) => {}
                    Err(SdkError::InboundPending(_)) => {
                        completed_all = false;
                        continue;
                    }
                    Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
                        completed_all = false;
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                }
                if enrollment_only {
                    db.persist_actor_state(&marker, &true)?;
                }
            }
            Ok::<(), SdkError>(())
        })?;
        Ok(completed_all)
    }

    fn stage_native_self_sync_registers(&self, enrollment_only: bool) -> Result<(), SdkError> {
        if self.try_short_circuit_self_sync_stage(enrollment_only)? {
            return Ok(());
        }
        let db = self.account_db()?;
        if db.actor_state_keys("self-sync/state/")?.is_empty() {
            if let Ok(local) = self.owned_device_identity()
                && let Ok(now) = crate::custody::network_now()
                && let Some(authority) =
                    self.current_custody_authority(local.root_commitment(), now)?
            {
                self.remember_self_sync_stage_stamp(
                    enrollment_only,
                    local.storage_key().to_owned(),
                    authority.envelope().signature.clone(),
                )?;
            }
            return Ok(());
        }
        let local = self.owned_device_identity()?;
        let now = crate::custody::network_now()?;
        let Some(authority) = self.current_custody_authority(local.root_commitment(), now)? else {
            return Ok(());
        };
        let local_entry = authority
            .envelope()
            .body
            .devices
            .iter()
            .find(|entry| entry.device_id == local.device_id())
            .ok_or_else(|| SdkError::InboundRejected("local SelfSync authority missing".into()))?;
        let local_ref = DeviceRef {
            account_anchor: local.root_commitment().into(),
            device_id: local.device_id().into(),
            device_epoch: local_entry.device_epoch,
        };
        // Missing Sync is a certified feature restriction, not a directory failure.
        if authority.authorize(&local_ref, "sync", now).is_err() {
            return Ok(());
        }
        match self.require_native_operation(&local, NativeOperation::Sync) {
            Ok(()) => {}
            // Enrollment invalidates the directory freshness stamp. Backfill must be
            // able to fetch the new roster before bootstrap can authorize it.
            Err(SdkError::FreshHeadRequired { .. }) => return Ok(()),
            Err(error) => return Err(error),
        }
        if matches!(Self::require_self_sync_floor_bootstrap(), Err(SdkError::InboundPending(_))) {
            self.remember_self_sync_stage_stamp(
                enrollment_only,
                local.storage_key().to_owned(),
                authority.envelope().signature.clone(),
            )?;
            return Ok(());
        }
        if enrollment_only
            && !self.has_pending_self_sync_enrollment(
                &local,
                local_entry.device_epoch,
                &authority,
                now,
            )?
        {
            self.remember_self_sync_stage_stamp(
                true,
                local.storage_key().to_owned(),
                authority.envelope().signature.clone(),
            )?;
            return Ok(());
        }
        if self.write_self_sync_registers(
            enrollment_only,
            &local,
            local_entry.device_epoch,
            &authority,
            now,
        )? {
            self.remember_self_sync_stage_stamp(
                enrollment_only,
                local.storage_key().to_owned(),
                authority.envelope().signature.clone(),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::native_test_support::{Fixture, TestResult};

    fn registers(client: &RamfluxClient) -> TestResult<Vec<(String, Vec<u8>)>> {
        let db = client.account_db()?;
        db.actor_state_keys("self-sync/")?
            .into_iter()
            .map(|key| {
                let value = db
                    .load_actor_state::<Box<serde_json::value::RawValue>>(&key)?
                    .ok_or("register missing")?;
                Ok((key, value.get().as_bytes().to_vec()))
            })
            .collect()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn active_backfill_refuses_unavailable_floor_bootstrap_without_revising_registers()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(
            active_backfill_refuses_unavailable_floor_bootstrap_without_revising_registers_body(),
        )
        .await?
    }

    async fn active_backfill_refuses_unavailable_floor_bootstrap_without_revising_registers_body()
    -> TestResult {
        let mut own = Fixture::new("dormant-sync-backfill").await?;
        let sibling = own.enroll_sibling("dormant-sync-sibling", "sibling").await?;

        own.client.change_self_sync(
            "thread",
            ramflux_protocol::message::SelfSync { operation: 6, mute: true, ..Default::default() },
        )?;

        let before = registers(&own.client)?;
        assert!(!before.is_empty(), "fixture must retain an actual previously written register");
        own.client.stage_native_self_sync_bootstrap()?;
        own.client.stage_native_self_sync_publications()?;
        assert!(
            registers(&own.client)? == before,
            "unavailable authenticated bootstrap must not allocate new revisions"
        );
        assert_eq!(
            sibling.client.account_db()?.actor_state_usage("self-sync/repair/")?.0,
            0,
            "unavailable authenticated bootstrap must not publish values to the sibling"
        );
        Ok(())
    }
}
