// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Ordinary feature permissions recheck each native branch's certified operation scope.
use crate::client::identity_authority::HeadUse;
use crate::{RamfluxClient, SdkError};
use ramflux_crypto::RootQualifiedDeviceRef;
#[derive(Clone, Copy)]
pub(crate) enum NativeOperation {
    Call,
    Sync,
}
impl NativeOperation {
    const fn scope(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Sync => "sync",
        }
    }
}
impl RamfluxClient {
    /// A pairing or own-device sync step must not run while this account's head publication is
    /// still pending: the installed authority and the adopted head have not yet agreed.
    pub(crate) fn require_native_publication_settled(&self, root: &str) -> Result<(), SdkError> {
        if let Some(account) = &self.born_v3_account
            && account.record().body.account_anchor == root
            && !crate::custody::pairing::ordinary_session_admitted(
                self,
                account.local_account_id(),
            )?
        {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        Ok(())
    }
    /// This account's own authority advanced (device added or removed) and the directory cache
    /// has not caught up yet. A running device keeps its native authority only if the newer
    /// durable record still authorizes it; a removed device fails closed.
    fn native_authority_for(
        &self,
        device: &RootQualifiedDeviceRef,
        cached: ramflux_crypto::custody::VerifiedRecord,
        now: u64,
    ) -> Result<ramflux_crypto::custody::VerifiedRecord, SdkError> {
        let Some(durable) =
            self.owned_custody_floor_mismatch(device.root_commitment(), &cached, now)?
        else {
            self.require_cached_root_authority(HeadUse::NewAuthorization, device)?;
            return Ok(cached);
        };
        if durable.envelope().body.device_set_epoch <= cached.envelope().body.device_set_epoch {
            return Err(SdkError::InboundPending(
                "own custody cache is behind the durable authority floor".into(),
            ));
        }
        if self
            .account_db()?
            .load_actor_state::<bool>(&Self::device_revocation_key(device))?
            .unwrap_or(false)
        {
            return Err(super::invalid("device is locally fenced by a pending root revocation"));
        }
        Ok(durable)
    }
    pub(crate) fn require_native_operation(
        &self,
        device: &RootQualifiedDeviceRef,
        operation: NativeOperation,
    ) -> Result<(), SdkError> {
        let now = crate::custody::network_now()?;
        let Some(current) = self.current_custody_authority(device.root_commitment(), now)? else {
            return Err(SdkError::InboundPending("native operation authority unavailable".into()));
        };
        let current = self.native_authority_for(device, current, now)?;
        let entry = current
            .envelope()
            .body
            .devices
            .iter()
            .find(|entry| entry.device_id == device.device_id())
            .ok_or_else(|| super::invalid("native operation device absent"))?;
        current.authorize(
            &ramflux_protocol::custody::DeviceRef {
                account_anchor: device.root_commitment().into(),
                device_id: device.device_id().into(),
                device_epoch: entry.device_epoch,
            },
            operation.scope(),
            now,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::native_test_support::{Fixture, TestResult};
    #[tokio::test]
    async fn native_feature_scopes_cannot_be_replaced_by_message_permission() -> TestResult {
        let fixture = Fixture::new("native-feature-scopes").await?;
        let identity = fixture.client.owned_device_identity()?;
        let mut manifest = fixture.manifest.clone();
        let primary = fixture.vault.primary_for_public_key(
            &manifest
                .custody
                .as_ref()
                .ok_or("native")?
                .publication
                .record
                .body
                .master_certificate
                .body
                .self_signing_public_key,
        )?;
        for operation in [NativeOperation::Call, NativeOperation::Sync] {
            fixture.client.require_native_operation(&identity, operation)?;
            let native = manifest.custody.as_mut().ok_or("native")?;
            let mut body = native.publication.record.body.clone();
            body.previous_record_hash =
                Some(ramflux_protocol::custody::object_hash(&native.publication.record)?);
            body.device_set_epoch += 1;
            let mut certificate =
                body.devices[0].branch_certificate.as_ref().ok_or("branch")?.body.clone();
            certificate.capabilities.retain(|scope| scope != operation.scope());
            certificate.cert_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
            body.devices[0].branch_certificate = Some(primary.certify_branch(certificate)?);
            native.publication.record = primary.sign_record(body)?;
            manifest = crate::prekey::SdkDeviceManifestResponse::from_native((**native).clone())?;
            fixture.client.persist_observed_identity_directory_now(&manifest)?;
            fixture.client.require_current_device_authorization(&identity)?;
            assert!(fixture.client.require_native_operation(&identity, operation).is_err());
            match operation {
                NativeOperation::Call => assert!(fixture.client.call_local_endpoint().is_err()),
                NativeOperation::Sync => {}
            }
        }
        Ok(())
    }
}
