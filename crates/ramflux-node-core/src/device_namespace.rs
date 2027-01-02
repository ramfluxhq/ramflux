// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated device references at the registry's wire and persistence boundaries.
use crate::{IdentityRegistry, mvp1_registry::IdentityDeviceRecord};
use ramflux_crypto::RootQualifiedDeviceRef;
impl IdentityRegistry {
    pub(crate) fn device_storage_key(device: &RootQualifiedDeviceRef) -> String {
        device.storage_key().to_owned()
    }
    pub(crate) fn principal_device_lookup(principal: &str, device: &str) -> String {
        format!(
            "principal~{}",
            ramflux_protocol::encode_base64url(
                serde_json::to_vec(&(principal, device)).unwrap_or_default()
            )
        )
    }
    pub(crate) fn device_identity_for_root(
        &self,
        root: &str,
        name: &str,
    ) -> Option<RootQualifiedDeviceRef> {
        self.device_identity_for_root_at(root, name, crate::now_unix_seconds())
    }
    pub(crate) fn device_identity_for_root_at(
        &self,
        root: &str,
        name: &str,
        now: u64,
    ) -> Option<RootQualifiedDeviceRef> {
        if self.custody_anchor_known(root) {
            return self.custody_device_identity_at(root, name, now);
        }
        let public = ramflux_crypto::verifying_key_from_base64url(
            self.root_public_keys_by_commitment.get(root)?,
        )
        .ok()?;
        let record = self.signed_device_sets.get(root)?;
        RootQualifiedDeviceRef::from_signed_device_set(&public, record, name).ok()
    }
    pub(crate) fn device_identity_for_principal(
        &self,
        principal: &str,
        name: &str,
    ) -> Option<RootQualifiedDeviceRef> {
        self.device_identity_for_principal_at(principal, name, crate::now_unix_seconds())
    }
    pub(crate) fn device_identity_for_principal_at(
        &self,
        principal: &str,
        name: &str,
        now: u64,
    ) -> Option<RootQualifiedDeviceRef> {
        if let Some(anchor) = self.custody_anchor_for_principal(principal) {
            return self.custody_device_identity_at(anchor, name, now);
        }
        let public =
            ramflux_crypto::verifying_key_from_base64url(self.root_public_keys.get(principal)?)
                .ok()?;
        let root = ramflux_crypto::identity_root_commitment(&public);
        let device = self.device_identity_for_root_at(&root, name, now)?;
        (self.signed_device_sets.get(&root)?.principal_id == principal).then_some(device)
    }
    pub(crate) fn device_identity_for_session(
        &self,
        session: &crate::SessionDescriptor,
    ) -> Option<RootQualifiedDeviceRef> {
        if let Ok(Some((anchor, name))) =
            ramflux_protocol::parse_qualified_device_id(&session.target_delivery_id)
            && self.custody_anchor_known(&anchor)
        {
            let identity = self.custody_device_identity(&anchor, &name)?;
            let authority =
                self.custody_device_auth_key(&identity, crate::now_unix_seconds()).ok()??;
            return (authority.device_id == session.device_id
                && authority.device_epoch == session.device_epoch)
                .then_some(identity);
        }
        let mut records = self.devices.values().filter(|record| {
            record.target_delivery_id == session.target_delivery_id
                && record.device_id == session.device_id
                && record.device_epoch == session.device_epoch
        });
        let record = records.next()?;
        if records.next().is_some() {
            return None;
        }
        self.device_identity_for_root(&record.principal_commitment, &record.device_id)
    }
    /// Parse an external selector; an unqualified name never selects authenticated authority.
    pub(crate) fn resolve_device_selector(&self, selector: &str) -> Option<RootQualifiedDeviceRef> {
        self.resolve_device_selector_at(selector, crate::now_unix_seconds())
    }
    pub(crate) fn resolve_device_selector_at(
        &self,
        selector: &str,
        now: u64,
    ) -> Option<RootQualifiedDeviceRef> {
        if let Some(encoded) = selector.strip_prefix("principal~") {
            let bytes = ramflux_protocol::decode_base64url(encoded).ok()?;
            let (principal, name): (String, String) = serde_json::from_slice(&bytes).ok()?;
            return self.device_identity_for_principal_at(&principal, &name, now);
        }
        let (root, name) = ramflux_protocol::parse_qualified_device_id(selector).ok()??;
        self.device_identity_for_root_at(&root, &name, now)
    }
    pub(crate) fn storage_key_for_record(&self, record: &IdentityDeviceRecord) -> Option<String> {
        Some(Self::device_storage_key(
            &self.device_identity_for_root(&record.principal_commitment, &record.device_id)?,
        ))
    }
    pub(crate) fn device_record_for_principal(
        &self,
        principal: &str,
        name: &str,
    ) -> Option<&IdentityDeviceRecord> {
        self.device_record(&self.device_identity_for_principal(principal, name)?)
    }
    pub(crate) fn device_record(
        &self,
        device: &RootQualifiedDeviceRef,
    ) -> Option<&IdentityDeviceRecord> {
        self.devices
            .get(&Self::device_storage_key(device))
            .filter(|r| {
                r.principal_commitment == device.root_commitment()
                    && r.device_id == device.device_id()
            })
            .or_else(|| self.legacy_device_record(device))
    }
    pub(crate) fn legacy_device_keys(identity: &RootQualifiedDeviceRef) -> [String; 2] {
        [
            identity.device_id().into(),
            format!("{}:{}", identity.root_commitment(), identity.device_id()),
        ]
    }
    pub(crate) fn legacy_device_record(
        &self,
        device: &RootQualifiedDeviceRef,
    ) -> Option<&IdentityDeviceRecord> {
        Self::legacy_device_keys(device).iter().find_map(|key| {
            self.devices.get(key).filter(|old| {
                old.principal_commitment == device.root_commitment()
                    && old.device_id == device.device_id()
            })
        })
    }
    pub(crate) fn legacy_remove_device_metadata(&mut self, identity: &RootQualifiedDeviceRef) {
        for key in Self::legacy_device_keys(identity) {
            if self.devices.get(&key).is_some_and(|old| {
                old.principal_commitment == identity.root_commitment()
                    && old.device_id == identity.device_id()
            }) {
                self.devices.remove(&key);
                self.prekey_bundles.remove(&key);
            }
        }
    }
    pub(crate) fn legacy_prekey_bundle(
        &self,
        identity: &RootQualifiedDeviceRef,
    ) -> Option<&ramflux_crypto::PrekeyBundle> {
        Self::legacy_device_keys(identity).iter().find_map(|key| {
            self.devices
                .get(key)
                .filter(|row| {
                    row.principal_commitment == identity.root_commitment()
                        && row.device_id == identity.device_id()
                })
                .and_then(|_| self.prekey_bundles.get(key))
        })
    }
    pub(crate) fn legacy_device_manifest(
        &self,
        commitment: &str,
    ) -> Option<crate::DeviceManifestResponse> {
        let public = self.root_public_keys_by_commitment.get(commitment)?;
        let key = ramflux_crypto::verifying_key_from_base64url(public).ok()?;
        if ramflux_crypto::identity_root_commitment(&key) != commitment {
            return None;
        }
        let mut devices = Vec::new();
        for device in self.devices.values().filter(|row| {
            row.principal_commitment == commitment && row.branch_proof.key_binding.is_none()
        }) {
            if self.legacy_record_is_revoked(device)
                || ramflux_crypto::verify_branch_proof(
                    &key,
                    &device.branch_proof,
                    crate::IDENTITY_BIND_AUDIENCE,
                    crate::IDENTITY_BIND_CAPABILITY,
                    device.branch_proof.issued_at,
                )
                .is_err()
            {
                continue;
            }
            let Some(bundle) = self.prekey_bundles.get(&device.device_id) else { continue };
            devices.push(crate::DeviceManifestEntry {
                principal_id: device.principal_id.clone(),
                principal_commitment: commitment.into(),
                device_id: device.device_id.clone(),
                device_epoch: device.device_epoch,
                branch_public_key: device.branch_public_key.clone(),
                target_delivery_id: device.target_delivery_id.clone(),
                branch_proof: device.branch_proof.clone(),
                prekey_bundle: bundle.clone(),
                branch_authorized_event_id: format!(
                    "device.branch_authorized:{}:{}",
                    device.device_id, device.device_epoch
                ),
            });
        }
        devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let principal = devices.first()?.principal_id.clone();
        Some(crate::DeviceManifestResponse {
            custody: None,
            principal_id: principal,
            principal_commitment: commitment.into(),
            root_public_key: public.clone(),
            signed_device_set: None,
            devices,
            agent_lifecycle: None,
            hosted_agents: Vec::new(),
            send_cost: None,
            reach: None,
        })
    }
    pub(crate) fn record_is_revoked(&self, device: &IdentityDeviceRecord) -> bool {
        self.storage_key_for_record(device).is_none_or(|key| self.revoked_devices.contains(&key))
            || self.legacy_record_is_revoked(device)
    }
    fn legacy_record_is_revoked(&self, device: &IdentityDeviceRecord) -> bool {
        [device.device_id.clone(), format!("{}:{}", device.principal_commitment, device.device_id)]
            .iter()
            .any(|key| {
                self.revoked_devices.contains(key)
                    && self.devices.get(key).is_some_and(|old| {
                        !old.principal_commitment.is_empty()
                            && old.principal_commitment == device.principal_commitment
                            && old.device_id == device.device_id
                    })
            })
    }
}
