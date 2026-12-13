// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Construct device identities only at the account's authenticated authority boundary.
use super::invalid;
use crate::client::identity_authority::HeadUse;
use crate::{GatewayInboxEntry, RamfluxClient, SdkError, prekey::SdkDeviceManifestResponse};
use ramflux_crypto::RootQualifiedDeviceRef;
impl RamfluxClient {
    /// Return the current device identity authenticated by this account's owned root.
    /// # Errors
    /// Rejects missing owned root/branch state or inconsistent account ownership.
    pub fn owned_device_identity(&self) -> Result<RootQualifiedDeviceRef, SdkError> {
        if let Some(account) = &self.born_v3_account {
            if account.branch_pending() {
                return Err(SdkError::NetworkingPending);
            }
            let device = self
                .device_branch
                .as_ref()
                .map_or(account.local_device_id()?, |branch| branch.device_id.as_str());
            return self.own_custody_device(device)?.ok_or(SdkError::IdentityRootMissing);
        }
        let branch = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        Ok(RootQualifiedDeviceRef::for_owned_device(
            self.identity_root.as_ref().ok_or(SdkError::IdentityRootMissing)?,
            branch,
        )?)
    }
    pub(crate) fn read_device_identity(&self) -> Result<Option<RootQualifiedDeviceRef>, SdkError> {
        if self.born_v3_account.as_ref().is_some_and(|account| account.branch_pending()) {
            return Ok(None);
        }
        if self.born_v3_account.is_some()
            || (self.identity_root.is_some() && self.device_branch.is_some())
        {
            return self.owned_device_identity().map(Some);
        }
        Ok(self.reader_device_identity.clone())
    }
    pub(crate) fn owned_account_device_identity(
        &self,
        selector: &str,
    ) -> Result<RootQualifiedDeviceRef, SdkError> {
        if let Some(account) = &self.born_v3_account {
            let device = match ramflux_protocol::parse_qualified_device_id(selector)? {
                Some((root, name)) if root == account.record().body.account_anchor => name,
                Some(_) => return Err(invalid("own account device root mismatch")),
                None => selector.to_owned(),
            };
            // Siblings are named from the current verified roster, never from the
            // roster loaded at unlock (see `device_identity_for_root`).
            return self.device_identity_for_root(&account.record().body.account_anchor, &device);
        }
        if let Some(reader) = &self.reader_device_identity {
            let device = match ramflux_protocol::parse_qualified_device_id(selector)? {
                Some((root, name)) if root == reader.root_commitment() => name,
                Some(_) => return Err(invalid("reader account device root mismatch")),
                None => selector.to_owned(),
            };
            return self.device_identity_for_root(reader.root_commitment(), &device);
        }
        let owner = self.identity_root.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let device = if let Some((root, name)) =
            ramflux_protocol::parse_qualified_device_id(selector)?
        {
            if root != ramflux_crypto::identity_root_commitment(&owner.signing_key.verifying_key())
            {
                return Err(invalid("own account device root mismatch"));
            }
            name
        } else {
            selector.to_owned()
        };
        Ok(RootQualifiedDeviceRef::for_owned_account_device(owner, &device)?)
    }
    pub(crate) fn local_device_identity(
        &self,
        device: &str,
    ) -> Result<RootQualifiedDeviceRef, SdkError> {
        let branch = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        if branch.device_id != device {
            return Err(invalid("local device context mismatch"));
        }
        self.owned_device_identity()
    }
    pub(crate) fn peer_device_identity(
        &self,
        principal: &str,
        name: &str,
    ) -> Result<RootQualifiedDeviceRef, SdkError> {
        if self.device_branch.as_ref().is_some_and(|b| b.principal_id == principal) {
            return self.owned_account_device_identity(name);
        }
        if let Some(root) = self
            .account_db()?
            .client_record("identity", principal)?
            .and_then(|record| record["contact_identity_commitment"].as_str().map(str::to_owned))
        {
            self.custody_message_roster(&root, principal)?.ok_or(SdkError::NetworkingPending)?;
            return self.device_identity_for_root(&root, name);
        }
        let manifest: crate::prekey::SdkDeviceManifestResponse = self
            .account_db()?
            .load_actor_state(&format!("identity/manifest/{principal}"))?
            .ok_or_else(|| SdkError::InboundPending("surface peer manifest unavailable".into()))?;
        if manifest.principal_id != principal {
            return Err(invalid("surface peer principal mismatch"));
        }
        self.device_identity_for_root(&manifest.principal_commitment, name)
    }
    pub(crate) fn device_identity(
        &self,
        reference: &str,
    ) -> Result<RootQualifiedDeviceRef, SdkError> {
        if let Some((root, device)) = ramflux_protocol::parse_qualified_device_id(reference)? {
            self.device_identity_for_root(&root, &device)
        } else {
            self.local_device_identity(reference)
        }
    }
    pub(crate) fn device_identity_for_root(
        &self,
        root: &str,
        device: &str,
    ) -> Result<RootQualifiedDeviceRef, SdkError> {
        if self.born_v3_account.as_ref().is_some_and(|a| a.record().body.account_anchor == root) {
            // Enrollment and scope changes can advance the verified directory beyond
            // the account loaded at unlock. Never name siblings from that stale roster.
            if let Some(authority) =
                self.current_custody_authority(root, crate::custody::network_now()?)?
            {
                return Ok(RootQualifiedDeviceRef::from_custody_record(&authority, device)?);
            }
            return self.own_custody_device(device)?.ok_or(SdkError::IdentityRootMissing);
        }
        if let (Some(own), Some(branch)) = (&self.identity_root, &self.device_branch)
            && branch.device_id == device
            && ramflux_crypto::identity_root_commitment(&own.signing_key.verifying_key()) == root
        {
            return Ok(RootQualifiedDeviceRef::for_owned_device(own, branch)?);
        }
        if let Some(own) = &self.identity_root
            && ramflux_crypto::identity_root_commitment(&own.signing_key.verifying_key()) == root
        {
            return Ok(RootQualifiedDeviceRef::for_owned_account_device(own, device)?);
        }
        let authority =
            self.current_custody_authority(root, crate::custody::network_now()?)?.ok_or_else(
                || SdkError::InboundPending("custody device authority unavailable".into()),
            )?;
        Ok(RootQualifiedDeviceRef::from_custody_record(&authority, device)?)
    }
    pub(crate) fn device_identity_from_manifest(
        manifest: &SdkDeviceManifestResponse,
        name: &str,
    ) -> Result<RootQualifiedDeviceRef, SdkError> {
        super::verify_manifest(manifest, &manifest.principal_commitment)?;
        if let Some(native) = &manifest.custody {
            let authority = super::custody_directory::verify_native_authority(
                native,
                &manifest.principal_commitment,
                crate::custody::network_now()?,
            )?;
            return Ok(RootQualifiedDeviceRef::from_custody_record(&authority, name)?);
        }
        Err(SdkError::CustodyModeDowngrade)
    }
    pub(crate) fn authenticated_device_identity(
        &self,
        purpose: HeadUse,
        entry: &GatewayInboxEntry,
    ) -> Result<RootQualifiedDeviceRef, SdkError> {
        self.authenticated_envelope_sender(purpose, entry)?;
        let encoded = self.inbound_device_reference(entry)?;
        let (root, device) = ramflux_protocol::parse_qualified_device_id(&encoded)?
            .ok_or_else(|| invalid("authenticated device requires root authority"))?;
        self.device_identity_for_root(&root, &device)
    }
}
