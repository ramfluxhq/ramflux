// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Pair erasure and retry eligibility driven by verified device and relationship lifecycle.
use super::{RamfluxClient, SdkError, now_unix_timestamp};
use serde_json::{Value, json};
impl RamfluxClient {
    // Persisted local denial is decisive before any peer-directory network work.
    // Ordinary freshness checks still run at their existing authorization boundary.
    pub(crate) fn require_native_pair_device_not_revoked(&self) -> Result<(), SdkError> {
        if self.born_v3_account.is_some()
            && self
                .account_db()?
                .load_actor_state::<bool>(&Self::device_revocation_key(
                    &self.owned_device_identity()?,
                ))?
                .unwrap_or(false)
        {
            return Err(crate::client::identity_authority::invalid(
                "device is locally fenced by a pending root revocation",
            ));
        }
        Ok(())
    }

    pub(super) fn require_pair_device_active(
        &self,
        local: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<(), SdkError> {
        if *local != self.owned_device_identity()? {
            return Err(super::invalid("pair local root mismatch"));
        }
        if self.born_v3_account.is_some() {
            self.require_current_device_authorization(local)?;
        }
        if self
            .account_db()?
            .load_actor_state::<bool>(&Self::device_revocation_key(local))?
            .unwrap_or(false)
        {
            return Err(SdkError::InboundRejected("local device is revoked".to_owned()));
        }
        Ok(())
    }
    pub(super) fn pair_recovery_allowed(
        &self,
        local: &ramflux_crypto::RootQualifiedDeviceRef,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        if db.load_actor_state::<bool>(&Self::device_revocation_key(local))?.unwrap_or(false) {
            return Ok(false);
        }
        if db.load_actor_state::<bool>(&Self::device_revocation_key(remote))?.unwrap_or(false) {
            return Ok(false);
        }
        if self
            .current_custody_authority(remote.root_commitment(), crate::custody::network_now()?)?
            .is_some()
        {
            // A missing process-local head clock is not a relationship end.
            // The directory fetch restores it; deleting the due reset would not.
            match self.require_current_device_authorization(remote) {
                Ok(()) | Err(SdkError::FreshHeadRequired { .. }) => {}
                Err(_) => return Ok(false),
            }
        }
        let Some(record) = db.client_record("device", remote.storage_key())? else {
            return Ok(false);
        };
        let Some(principal) = record["principal_id"].as_str() else {
            return Ok(false);
        };
        if record["revoked"] == true || self.friend_rejection_reason(principal)?.is_some() {
            return Ok(false);
        }
        let own =
            self.device_branch.as_ref().is_some_and(|device| device.principal_id == principal);
        // Native contact consent is keyed by the authenticated root, not its display principal.
        // A re-added contact has no surviving pair to satisfy the recovery gate on its own.
        let friend = self.friend_link_peer_is_accepted(remote.root_commitment())?
            || self.friend_link_peer_is_accepted(principal)?;
        let paired = db.actor_state_exists(&RamfluxClient::pair_key(local, remote)?)?;
        let pending = self.pair_recovery_pending(local, remote)?;
        Ok(own || friend || paired || pending)
    }
    pub(crate) fn apply_verified_device_revocation(
        &self,
        remote: &str,
        principal: &str,
    ) -> Result<(), SdkError> {
        let own = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let identity = self.account_db()?.client_record("identity", principal)?;
        let commitment = if own.principal_id == principal {
            self.identity_root
                .as_ref()
                .map(|r| ramflux_crypto::identity_root_commitment(&r.signing_key.verifying_key()))
        } else {
            identity
                .as_ref()
                .and_then(|v| v["contact_identity_commitment"].as_str())
                .map(str::to_owned)
        }
        .ok_or_else(|| super::invalid("revocation root unavailable"))?;
        let record = self
            .account_db()?
            .load_actor_state::<ramflux_protocol::SignedDeviceSetRecord>(&format!(
                "identity/signed_set/{commitment}"
            ))?
            .ok_or_else(|| super::invalid("revocation requires signed authority"))?;
        let raw = crate::client::identity_authority::device_namespace::wire_device_id(remote)?;
        let reference = ramflux_protocol::qualified_device_id(&commitment, &raw)?;
        if ramflux_protocol::parse_qualified_device_id(remote)?
            .is_some_and(|(root, _)| root != commitment)
        {
            return Err(super::invalid("revocation root address mismatch"));
        }
        if record.principal_id != principal
            || !record.devices.iter().any(|d| {
                d.device_id == raw && d.status == ramflux_protocol::DeviceSetStatus::Revoked
            })
        {
            return Err(super::invalid("revocation is not root-authorized"));
        }
        let db = self.account_db()?;
        db.write_transaction(|| -> Result<(), SdkError> {
            if raw == own.device_id && principal == own.principal_id {
                for peer in db.pair_peer_devices(&self.owned_device_identity()?)? {
                    self.remove_device_pair(
                        &self.device_identity(&peer)?,
                        "root_signed_device_revoked",
                    )?;
                }
            } else {
                self.remove_device_pair(
                    &self.device_identity(&reference)?,
                    "root_signed_device_revoked",
                )?;
            }
            db.remove_actor_state(&format!("directory/device/{reference}"))?;
            db.persist_actor_state(
                &Self::device_revocation_key(&self.device_identity(&reference)?),
                &true,
            )?;
            Ok(())
        })?;
        self.finish_pair_retirement()
    }
    pub(crate) fn remove_device_pair(
        &self,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
        reason: &str,
    ) -> Result<(), SdkError> {
        let local = self.owned_device_identity()?;
        let db = self.account_db()?;
        db.join_write(|| -> Result<(), SdkError> {
            for id in db.pair_session_ids(&local, remote)? {
                self.retire_pair(&local, remote, &id)?;
            }
            let pair = RamfluxClient::pair_key(&local, remote)?;
            db.remove_actor_state(&pair)?;
            db.remove_actor_state(&format!("{pair}/archive"))?;
            db.remove_actor_state(&format!("{pair}/reset-pending"))?;
            db.remove_actor_state(&format!("dm-pair/reset-work/{pair}"))?;
            db.remove_actor_state(&format!("{pair}/manual"))?;
            db.prune_pair_metadata()?;
            let at = now_unix_timestamp();
            db.append_journal(
                &format!("pair-removed:{pair}:{reason}:{at}"),
                "session.reset",
                &json!({"device_id":remote.storage_key(),"state":"removed","reason":reason}),
                at,
                None,
            )?;
            Ok(())
        })?;
        self.finish_pair_retirement()
    }
    pub(super) fn mark_pair_manual(
        &self,
        local: &ramflux_crypto::RootQualifiedDeviceRef,
        remote: &ramflux_crypto::RootQualifiedDeviceRef,
        at: i64,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        db.write_transaction(||->Result<(),SdkError>{
            self.remove_device_pair(remote,"retry_lifetime_exhausted")?;
            db.persist_actor_state(&format!("{}/manual",RamfluxClient::pair_key(local, remote)?),&json!({"local_device_id":local.storage_key(),"device_id":remote.storage_key(),"state":"needs_manual_recovery","at":at}))?;
            db.append_journal(&format!("pair-manual:{}:{at}",RamfluxClient::pair_key(local, remote)?),"session.reset",&json!({"device_id":remote.storage_key(),"state":"needs_manual_recovery","reason":"retry_lifetime_exhausted"}),at,None)?;
            Ok(())
        })?;
        self.finish_pair_retirement()
    }
    pub(crate) fn remove_principal_pairs(&self, peer: &str) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let own = self.device_branch.as_ref().map(|device| device.principal_id.as_str());
        for key in db.actor_state_keys("directory/device/")? {
            let device = key.trim_start_matches("directory/device/");
            let record = db.client_record("device", device)?.unwrap_or(Value::Null);
            if (record["principal_id"] == peer || record["principal_commitment"] == peer)
                && record["principal_id"].as_str() != own
            {
                self.remove_device_pair(
                    &self.device_identity(device)?,
                    "contact_removed_or_blocked",
                )?;
            }
        }
        Ok(())
    }
    pub(crate) fn pair_recovery_metadata(&self, principal: &str) -> Result<Vec<Value>, SdkError> {
        let db = self.account_db()?;
        let mut result = Vec::new();
        for key in
            db.actor_state_keys("dm-pair/")?.into_iter().filter(|key| key.ends_with("/manual"))
        {
            if let Some(marker) = db.load_actor_state::<Value>(&key)?
                && let Some(remote) = marker["device_id"].as_str()
                && ramflux_protocol::parse_qualified_device_id(remote)?.is_some()
                && db
                    .client_record("device", remote)?
                    .is_some_and(|device| device["principal_id"] == principal)
            {
                result.push(marker);
            }
        }
        Ok(result)
    }
}
