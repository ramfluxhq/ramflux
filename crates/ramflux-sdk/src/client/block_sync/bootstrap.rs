// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Push current block decisions once to each certified sibling incarnation on directory refresh.
use crate::client::identity_authority::NativeOperation;
use crate::{RamfluxClient, SdkError};
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::custody::DeviceRef;

impl RamfluxClient {
    fn try_short_circuit_block_bootstrap(
        &self,
        now: u64,
        timestamp: i64,
    ) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        let (Some(stamp), Ok(local)) = (db.exclusive_writer_stamp(), self.owned_device_identity())
        else {
            return Ok(false);
        };
        let cached_sig = {
            let cache = self.steady_backfill_stamps.borrow();
            cache.block_bootstrap.as_ref().and_then(|(s, stamped_ts, key, sig)| {
                (*s == stamp && timestamp >= *stamped_ts && key == local.storage_key())
                    .then(|| sig.clone())
            })
        };
        let Some(expected_sig) = cached_sig else {
            return Ok(false);
        };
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

    fn has_pending_block_bootstrap(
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
            let target = RootQualifiedDeviceRef::from_custody_record(authority, &entry.device_id)?;
            if db.client_device_record(&target)?.is_none() {
                continue;
            }
            let marker = format!(
                "block-sync/bootstrap/{}/{}/{}/{}/{}",
                local.storage_key(),
                local_epoch,
                target.storage_key(),
                entry.device_epoch,
                certificate.cert_id,
            );
            if !db.load_actor_state::<bool>(&marker)?.unwrap_or(false) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn write_pending_block_bootstrap(
        &self,
        local: &RootQualifiedDeviceRef,
        local_epoch: u64,
        authority: &ramflux_crypto::custody::VerifiedRecord,
        now: u64,
        timestamp: i64,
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
                let target =
                    RootQualifiedDeviceRef::from_custody_record(authority, &entry.device_id)?;
                if db.client_device_record(&target)?.is_none() {
                    continue;
                }
                let marker = format!(
                    "block-sync/bootstrap/{}/{}/{}/{}/{}",
                    local.storage_key(),
                    local_epoch,
                    target.storage_key(),
                    entry.device_epoch,
                    certificate.cert_id,
                );
                if db.load_actor_state::<bool>(&marker)?.unwrap_or(false) {
                    continue;
                }
                match self.stage_block_decisions_to(&target, timestamp) {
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
                db.persist_actor_state(&marker, &true)?;
            }
            Ok::<(), SdkError>(())
        })?;
        Ok(completed_all)
    }

    /// Restore does not enroll a device: discover its new epoch through the verified roster.
    /// Queue and checkpoint atomically, independently of contact or history backfill progress.
    pub(crate) fn stage_block_decision_bootstrap(&self) -> Result<(), SdkError> {
        let now = crate::custody::network_now()?;
        let timestamp = i64::try_from(now)
            .map_err(|_| SdkError::InboundRejected("block sync time out of range".into()))?;
        if self.try_short_circuit_block_bootstrap(now, timestamp)? {
            return Ok(());
        }
        let db = self.account_db()?;
        // A stale restored archive must not answer another device's synchronization gate.
        if db.block_sync_pending(timestamp)? {
            return Ok(());
        }
        let local = self.owned_device_identity()?;
        let Some(authority) = self.current_custody_authority(local.root_commitment(), now)? else {
            return Ok(());
        };
        let local_entry = authority
            .envelope()
            .body
            .devices
            .iter()
            .find(|entry| entry.device_id == local.device_id())
            .ok_or_else(|| {
                SdkError::InboundRejected("block sync local authority missing".into())
            })?;
        let local_ref = DeviceRef {
            account_anchor: local.root_commitment().into(),
            device_id: local.device_id().into(),
            device_epoch: local_entry.device_epoch,
        };
        if authority.authorize(&local_ref, "sync", now).is_err() {
            return Ok(());
        }
        match self.require_native_operation(&local, NativeOperation::Sync) {
            Ok(()) => {}
            Err(SdkError::FreshHeadRequired { .. }) => return Ok(()),
            Err(error) => return Err(error),
        }
        if !self.has_pending_block_bootstrap(&local, local_entry.device_epoch, &authority, now)?
            || self.write_pending_block_bootstrap(
                &local,
                local_entry.device_epoch,
                &authority,
                now,
                timestamp,
            )?
        {
            self.steady_backfill_stamps.borrow_mut().block_bootstrap =
                db.exclusive_writer_stamp().map(|stamp| {
                    (
                        stamp,
                        timestamp,
                        local.storage_key().to_owned(),
                        authority.envelope().signature.clone(),
                    )
                });
        }
        Ok(())
    }
}
