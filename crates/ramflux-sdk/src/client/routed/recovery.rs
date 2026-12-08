// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated fresh-X3DH recovery; a reset never travels outside the encrypted route.
use super::{GatewayInboxEntry, GatewaySessionAccess, RamfluxClient, SdkError, now_unix_timestamp};
use crate::client::identity_authority::HeadUse;
impl RamfluxClient {
    pub(crate) fn finish_pair_retirement(&self) -> Result<(), SdkError> {
        self.account_db()?.finish_secret_retirement_if_committed()?;
        Ok(())
    }
    pub(super) async fn open_routed_with_recovery(
        &self,
        engine: &mut impl GatewaySessionAccess,
        entry: &GatewayInboxEntry,
    ) -> Result<super::Opened, SdkError> {
        self.require_pair_device_active(&self.local_device_identity(&engine.config().device_id)?)?;
        match self.open_routed_for_apply(entry, &engine.config().device_id) {
            Ok(opened) => Ok(opened),
            Err(error) => {
                if matches!(
                    error,
                    SdkError::PairRecoveryRequired
                        | SdkError::Crypto(ramflux_crypto::CryptoError::MaxSkipExceeded)
                ) {
                    self.request_pair_recovery(engine, entry).await?;
                }
                Err(error)
            }
        }
    }

    pub(super) fn retire_pair(
        &self,
        local: &ramflux_crypto::RootQualifiedDeviceRef,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
        id: &str,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        db.erase_backup_pair(id)?;
        let pair = RamfluxClient::pair_key(local, remote)?;
        let successor = db.load_actor_state::<String>(&pair)?;
        db.persist_actor_state(&format!("dm-pair/retired/{id}"), &serde_json::json!({"pair":pair,"superseded_by":successor,"retired_at":now_unix_timestamp()}))?;
        db.persist_actor_state("secrets/retired", &true)?;
        for prefix in ["session", "bootstrap"] {
            db.remove_actor_state(&format!("dm-pair/{prefix}/{id}"))?;
        }
        db.prune_pair_metadata()?;
        Ok(())
    }
    pub(crate) fn pair_recovery_pending(
        &self,
        local: &ramflux_crypto::RootQualifiedDeviceRef,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<bool, SdkError> {
        Ok(self
            .account_db()?
            .load_actor_state::<bool>(&format!(
                "{}/reset-pending",
                RamfluxClient::pair_key(local, remote)?
            ))?
            .unwrap_or(false))
    }
    pub(super) async fn request_pair_recovery(
        &self,
        engine: &mut impl GatewaySessionAccess,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        // The triggering packet must have a valid signature from the pinned device. A stranger
        // cannot induce key churn, prekey requests or outgoing traffic.
        self.authenticated_envelope_sender(HeadUse::NewAuthorization, entry)?;
        let local = self.local_device_identity(&engine.config().device_id)?;
        let remote = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if !self.pair_recovery_allowed(&local, &remote)? {
            return Ok(());
        }
        let at = now_unix_timestamp();
        if self.begin_pair_recovery(&local, &remote, at)? {
            self.send_pair_reset(engine, &remote).await?;
        }
        Ok(())
    }

    /// Whether the pair-reset policy lets this entry's authenticated sender trigger a reset.
    /// An entry whose sender cannot be authenticated, or whom the policy excludes (removed,
    /// blocked, unknown), is answered with a recorded refusal instead of key churn.
    pub(crate) fn pair_recovery_permitted(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<bool, SdkError> {
        let local = self.owned_device_identity()?;
        let remote = match self.authenticated_device_identity(HeadUse::NewAuthorization, entry) {
            Ok(remote) => remote,
            Err(error) if crate::client::inbox_failure::deterministic(&error).is_some() => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        self.pair_recovery_allowed(&local, &remote)
    }
}
