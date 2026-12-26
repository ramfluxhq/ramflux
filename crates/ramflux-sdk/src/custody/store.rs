// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Public local authority and irreversible born-v3 latch; never contains a master or phrase.
use super::{PrimaryVault, invalid, valid_id};
use crate::SdkError;
use ramflux_crypto::custody::{AuthorityPins, PinOutcome, VerifiedRecord, verify_record};
use ramflux_protocol::custody::{DeviceSet, Envelope};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};
mod genesis;
mod hosted_admission;
mod networking;
pub(crate) mod pairing;
mod publication;
pub(crate) mod record_trace;
mod revoked_reserve;
pub(crate) use revoked_reserve::with_anchor_ceremony;
mod verification_cache;
pub(crate) use verification_cache::PublicAuthorityCache;
#[cfg(test)]
mod race_hooks;
mod recovery;
#[cfg(test)]
pub(crate) mod sibling_fixture;
pub(crate) use publication::{
    accept_publication, pending_head_fence_blocks, remember_issued_layers,
    remember_pending_conflict, remember_refresh_conflict, remember_refresh_observation,
};
pub use recovery::RecoveryCeremony;
pub(crate) use recovery::{finish_recovery, pending_restore, previous_vault_refs};
const MAX_STORED_AUTHORITY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreationState {
    NetworkingPending,
    Live,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredAuthority {
    schema: String,
    local_account_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    local_device_id: String,
    state: CreationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_registration_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    networking_reason: Option<crate::AccountNetworkingReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    networking_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capacity_retry_at: Option<u64>,
    #[serde(default)]
    pending_branch: bool,
    custody_v3_observed: bool,
    #[serde(default)]
    pairing_adoption_required: bool,
    pub(super) primary_vault_ref: String,
    pub(super) branch_vault_ref: String,
    vault_class: String,
    record: Envelope<DeviceSet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compacted_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    custodian_publication: Option<Box<ramflux_protocol::custody::Publication>>,
    pins: AuthorityPins,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    message_layer_sequences: std::collections::BTreeMap<String, u64>,
    custodian_account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_provisioning_vault_ref: Option<String>,
}

/// One-use headless participant material. It deliberately contains no phrase or authority key.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProvisioningBundle {
    pub account_id: String,
    pub data_passphrase: String,
}
impl std::fmt::Debug for AgentProvisioningBundle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AgentProvisioningBundle(<redacted>)")
    }
}
impl Drop for AgentProvisioningBundle {
    fn drop(&mut self) {
        // The String's bytes are wiped over their whole allocation, not just their length.
        let mut bytes = std::mem::take(&mut self.data_passphrase).into_bytes();
        wipe_allocation(&mut bytes, "p07-export-passphrase");
    }
}
/// Wipes and (in tests) observes the complete owned allocation: spare capacity is initialized
/// without reallocating, the whole slice is zeroized, and only then is the length dropped.
fn wipe_allocation(buffer: &mut Vec<u8>, label: &'static str) {
    let capacity = buffer.capacity();
    buffer.resize(capacity, 0);
    buffer.as_mut_slice().zeroize();
    #[cfg(test)]
    super::observer::inspect_capacity(label, capacity, buffer);
    #[cfg(not(test))]
    let _ = label;
    buffer.clear();
}
/// Owned copy of the provisioning secret used for UTF-8 validation. It is wiped on every exit,
/// including the invalid-UTF-8 error: validation borrows from this guard (`str::from_utf8`), so no
/// unguarded `Vec`/`FromUtf8Error` buffer exists on any path.
struct ExportSource(Vec<u8>);
impl ExportSource {
    fn copy(secret: &[u8]) -> Self {
        Self(secret.to_vec())
    }
}
impl Drop for ExportSource {
    fn drop(&mut self) {
        wipe_allocation(&mut self.0, "p07-export-utf8");
    }
}
/// Canonical JSON bytes of an [`AgentProvisioningBundle`], written into a buffer that is sized
/// exactly up front (so nothing is ever reallocated and left behind) and wiped over its whole
/// allocation on every exit. The schema is closed: keys are in canonical order.
pub(super) struct BundleBytes(Vec<u8>);
impl BundleBytes {
    const ACCOUNT_KEY: &'static [u8] = br#"{"account_id":""#;
    const PASSPHRASE_KEY: &'static [u8] = br#"","data_passphrase":""#;
    const END: &'static [u8] = br#""}"#;
    pub(super) fn serialize(bundle: &AgentProvisioningBundle) -> Result<Self, SdkError> {
        Self::write(bundle, None)
    }
    /// Test seam: fail once `after` passphrase bytes have entered the buffer.
    #[cfg(test)]
    pub(super) fn serialize_failing(
        bundle: &AgentProvisioningBundle,
        after: usize,
    ) -> Result<Self, SdkError> {
        Self::write(bundle, Some(after))
    }
    /// Every error path drops `buffer`, which wipes the whole allocation. A capacity change
    /// (an escaped-length miscount that reallocated) fails closed instead of continuing.
    fn write(
        bundle: &AgentProvisioningBundle,
        fail_after: Option<usize>,
    ) -> Result<Self, SdkError> {
        let (account, passphrase) = (&bundle.account_id, &bundle.data_passphrase);
        let length = Self::ACCOUNT_KEY.len()
            + escaped_len(account)
            + Self::PASSPHRASE_KEY.len()
            + escaped_len(passphrase)
            + Self::END.len();
        let mut buffer = Self(Vec::with_capacity(length));
        let capacity = buffer.0.capacity();
        buffer.0.extend_from_slice(Self::ACCOUNT_KEY);
        escape_into(&mut buffer.0, account, None)?;
        buffer.0.extend_from_slice(Self::PASSPHRASE_KEY);
        escape_into(&mut buffer.0, passphrase, fail_after)?;
        buffer.0.extend_from_slice(Self::END);
        if buffer.0.len() != length || buffer.0.capacity() != capacity {
            return Err(invalid());
        }
        Ok(buffer)
    }
    #[cfg(test)]
    pub(super) fn as_slice(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for BundleBytes {
    fn drop(&mut self) {
        wipe_allocation(&mut self.0, "p07-export-serializer");
    }
}
/// JCS (RFC 8785) string escaping: short escapes for the five named controls, `\u00xx` for the
/// rest below U+0020, backslash and quote escaped, everything else (U+007F, U+2028, non-BMP) literal.
fn escaped_len(text: &str) -> usize {
    text.chars()
        .map(|character| match character {
            '"' | '\\' | '\u{8}' | '\t' | '\n' | '\u{c}' | '\r' => 2,
            '\0'..='\u{1f}' => 6,
            other => other.len_utf8(),
        })
        .sum()
}
fn escape_into(out: &mut Vec<u8>, text: &str, fail_after: Option<usize>) -> Result<(), SdkError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let start = out.len();
    for character in text.chars() {
        match character {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\0'..='\u{1f}' => {
                let code = character as usize;
                out.extend_from_slice(b"\\u00");
                out.push(HEX[code >> 4]);
                out.push(HEX[code & 0xf]);
            }
            other => {
                let mut utf8 = [0u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut utf8).as_bytes());
            }
        }
        if fail_after.is_some_and(|limit| out.len() - start >= limit) {
            return Err(invalid());
        }
    }
    Ok(())
}
#[derive(Clone, Copy)]
struct LayerPublication {
    max_layer: u32,
    validity: super::DeclarationValidity,
    reserved: Option<u64>,
}

/// An authenticated local account, with no legacy root signer or active session.
#[derive(Clone, Debug)]
pub struct BornAccount {
    stored: StoredAuthority,
    verified: VerifiedRecord,
    authority_blocked: bool,
    networking_path: PathBuf,
}
pub(super) fn require_current_authority(
    pins: &ramflux_crypto::custody::AuthorityPins,
    record: &VerifiedRecord,
) -> Result<(), SdkError> {
    pins.require_current(record).map_err(|error| {
        let body = &record.envelope().body;
        let range = ramflux_protocol::custody::decode_epoch(body.device_set_epoch)
            .ok()
            .map(|epoch| epoch.0);
        if range.is_some_and(|range| pins.conflict_evidence(&body.account_anchor, range).is_some())
        {
            SdkError::CustodyForkFenced
        } else {
            error.into()
        }
    })
}
impl BornAccount {
    pub(crate) fn refresh_pin_floor(&self) -> AuthorityPins {
        self.stored.pins.clone()
    }
    pub(crate) fn maintenance_pins(&self) -> Result<AuthorityPins, SdkError> {
        let anchor = &self.record().body.account_anchor;
        let range = ramflux_protocol::custody::decode_epoch(self.record().body.device_set_epoch)?.0;
        if self.branch_pending()
            || self.stored.pins.maximum_observed_range(anchor).is_some_and(|r| r != range)
            || self.stored.pins.conflict_evidence(anchor, range).is_some()
        {
            return Err(SdkError::CustodyForkFenced);
        }
        Ok(self.stored.pins.clone())
    }
    pub(crate) fn validate_refresh_target(
        &self,
        authority: &ramflux_protocol::custody::CustodyAuthority,
        now: u64,
    ) -> Result<(), SdkError> {
        if self.branch_pending() {
            return Err(SdkError::PairingCode("PublicationPending"));
        }
        let verified = ramflux_crypto::custody::verify_publication(authority, now)?;
        let mut pins = self.stored.pins.clone();
        match pins.observe_with_previous(&verified, Some(self.record()))? {
            ramflux_crypto::custody::PinOutcome::Advanced
            | ramflux_crypto::custody::PinOutcome::Unchanged => Ok(()),
            ramflux_crypto::custody::PinOutcome::Fenced(_) => Err(SdkError::CustodyForkFenced),
        }
    }
    pub(crate) fn pairing_adoption_required(&self) -> bool {
        self.stored.pairing_adoption_required
    }
    fn require_current_snapshot(&self) -> Result<(), SdkError> {
        let root = self.networking_path.parent().and_then(Path::parent).ok_or_else(invalid)?;
        let current = load_data_account(root, self.local_account_id(), super::network_now()?)?;
        require_current_authority(&current.stored.pins, &current.verified)?;
        pairing::require_installed_marker(root, &current)?;
        if ramflux_protocol::custody::object_hash(current.record())?
            != ramflux_protocol::custody::object_hash(self.record())?
        {
            return Err(super::pairing::publication::head_changed(
                "prepare_primary_snapshot_record",
            ));
        }
        Ok(())
    }
    #[cfg(test)]
    fn require_unfenced_primary_snapshot(&self) -> Result<std::fs::File, SdkError> {
        self.require_current_snapshot()?;
        if self.branch_pending() || self.authority_blocked {
            return Err(SdkError::NetworkingPending);
        }
        let lock = super::primary_signing::lock(&self.networking_path)?;
        super::primary_signing::require_available(
            &self.networking_path,
            self.local_account_id(),
            self.record(),
        )?;
        Ok(lock)
    }
    /// Build, but do not transmit, a branch-signed layer declaration endorsed by a new native head.
    /// The caller holds the primary signing barrier through `lease`; no second lock is taken, so
    /// the same lease may stay held through the prepared-journal commit that follows.
    /// # Errors
    /// Rejects a mismatched primary/branch credential, invalid validity bounds, exhausted native
    /// revision, or any candidate that fails native authority verification.
    pub(crate) fn candidate_message_layer_publication_leased(
        &self,
        root: &Path,
        lease: &super::PrimarySigningLease,
        branch: &super::BranchCredentials,
        validity: super::DeclarationValidity,
        revision: u64,
    ) -> Result<ramflux_protocol::custody::Publication, SdkError> {
        self.require_current_snapshot()?;
        if self.branch_pending() || self.authority_blocked {
            return Err(SdkError::NetworkingPending);
        }
        self.candidate_message_layer_publication_with(
            root,
            branch,
            lease,
            LayerPublication {
                max_layer: ramflux_protocol::custody::MAX_MESSAGE_LAYER,
                validity,
                reserved: Some(revision),
            },
        )
    }

    /// Fixture entry that takes the signing barrier itself. Product code uses the leased builder.
    /// # Errors
    /// As [`Self::candidate_message_layer_publication_leased`].
    #[cfg(test)]
    pub(crate) fn candidate_message_layer_publication(
        &self,
        root: &Path,
        branch: &super::BranchCredentials,
        primary: &ramflux_crypto::custody::SelfSigningKey,
        max_layer: u32,
        validity: super::DeclarationValidity,
    ) -> Result<ramflux_protocol::custody::Publication, SdkError> {
        let _signing = self.require_unfenced_primary_snapshot()?;
        self.candidate_message_layer_publication_with(
            root,
            branch,
            primary,
            LayerPublication { max_layer, validity, reserved: None },
        )
    }

    fn candidate_message_layer_publication_with(
        &self,
        root: &Path,
        branch: &super::BranchCredentials,
        primary: &ramflux_crypto::custody::SelfSigningKey,
        input: LayerPublication,
    ) -> Result<ramflux_protocol::custody::Publication, SdkError> {
        use ramflux_protocol::custody::{decode_epoch, encode_epoch};
        let LayerPublication { max_layer, validity, reserved } = input;
        let now = validity.issued_at;
        let expires_at = validity.expires_at;
        require_current_authority(&self.stored.pins, &self.verified)?;
        let current = self.record();
        let body = &current.body;
        if primary.public_key() != body.master_certificate.body.self_signing_public_key {
            return Err(invalid());
        }
        if now <= body.issued_at || now > ramflux_protocol::MAX_SAFE_JSON_INTEGER {
            return Err(invalid());
        }
        let device_id = self.local_device_id()?;
        let device =
            body.devices.iter().find(|device| device.device_id == device_id).ok_or_else(invalid)?;
        let certificate = device.branch_certificate.as_ref().ok_or_else(invalid)?;
        let device_ref = ramflux_protocol::custody::DeviceRef {
            account_anchor: body.account_anchor.clone(),
            device_id: device.device_id.clone(),
            device_epoch: device.device_epoch,
        };
        if branch.signing.hybrid_public_key()? != certificate.body.branch_signing_public_key {
            return Err(invalid());
        }
        let previous_sequence = self
            .stored
            .message_layer_sequences
            .get(&ramflux_protocol::qualified_device_id(&body.account_anchor, device_id)?)
            .copied()
            .into_iter()
            .chain(device.message_layer.iter().map(|value| value.declaration.declaration_sequence))
            .max()
            .unwrap_or_default();
        let sequence = previous_sequence.checked_add(1).ok_or_else(invalid)?;
        let signed = super::layer_declaration::candidate(
            &branch.signing,
            device_ref.clone(),
            max_layer,
            sequence,
            now,
            expires_at,
        )?;
        if now < certificate.body.not_before || expires_at > certificate.body.expires_at {
            return Err(invalid());
        }
        let body_bytes = ramflux_protocol::custody::signing_bytes(
            ramflux_protocol::domain::CUSTODY_MESSAGE_LAYER_DECLARATION,
            &signed.declaration,
        )?;
        ramflux_crypto::custody::verify_hybrid_signature(
            &body_bytes,
            &signed.branch_signature,
            &certificate.body.branch_signing_public_key,
        )?;

        let mut next = body.clone();
        let old_head = ramflux_protocol::custody::object_hash(current)?;
        let (range, revision) = decode_epoch(body.device_set_epoch)?;
        let reserved = reserved.unwrap_or(revision.checked_add(1).ok_or_else(invalid)?);
        if reserved <= revision {
            return Err(invalid());
        }
        next.device_set_epoch = encode_epoch(range, reserved)?;
        next.previous_record_hash = Some(old_head);
        next.issued_at = now;
        let updated = next
            .devices
            .iter_mut()
            .find(|entry| entry.device_id == device_id)
            .ok_or_else(invalid)?;
        updated.message_layer = Some(signed);
        let record = primary.sign_record(next)?;
        let custodian = self.verified_layer_custodian(root, now)?;
        let verified =
            verify_record(&record, now, self.stored.compacted_ids.as_deref(), custodian.as_ref())?;
        let mut pins = self.stored.pins.clone();
        if pins.observe_with_previous(&verified, Some(current))?
            != ramflux_crypto::custody::PinOutcome::Advanced
        {
            return Err(invalid());
        }
        Ok(ramflux_protocol::custody::Publication {
            record,
            compacted_ids: self.stored.compacted_ids.clone(),
        })
    }

    /// Human-primary lease for custody: pairing, recovery, transfer, device revoke and
    /// home declaration.
    pub(crate) fn group_primary(
        &self,
        vault: &dyn PrimaryVault,
    ) -> Result<super::PrimarySigningLease, SdkError> {
        self.primary_lease(vault, false)
    }
    /// Own-layer declaration signer: human primary or the local host of a `HeadlessAi` agent.
    pub(crate) fn layer_primary(
        &self,
        vault: &dyn PrimaryVault,
    ) -> Result<super::PrimarySigningLease, SdkError> {
        self.primary_lease(vault, self.hosts_agent_locally()?)
    }
    /// Whether this device signs and publishes its own `SignedLayerDeclaration` directly.
    pub(crate) fn signs_own_layer_locally(&self) -> Result<bool, SdkError> {
        self.signs_contact_consent_locally()
    }
    /// Publisher `DeviceRef` for own-layer `HeadKind::Layer`: human `primary_device_ref` or the
    /// hosted agent's own active device entry.
    pub(crate) fn local_layer_publisher_ref(
        &self,
    ) -> Result<ramflux_protocol::custody::DeviceRef, SdkError> {
        let local = self.local_device_id()?;
        if self.hosts_agent_locally()? {
            let body = &self.record().body;
            let device =
                body.devices.iter().find(|entry| entry.device_id == local).ok_or_else(invalid)?;
            return Ok(ramflux_protocol::custody::DeviceRef {
                account_anchor: body.account_anchor.clone(),
                device_id: device.device_id.clone(),
                device_epoch: device.device_epoch,
            });
        }
        let primary = &self.record().body.master_certificate.body.primary_device_ref;
        if primary.device_id != local {
            return Err(SdkError::PairingCode("PrimaryRequired"));
        }
        Ok(primary.clone())
    }
    fn verified_layer_custodian(
        &self,
        root: &Path,
        now: u64,
    ) -> Result<Option<VerifiedRecord>, SdkError> {
        let custodian = match self.stored.custodian_publication.as_ref() {
            Some(publication) => Some(ramflux_crypto::custody::verify_record(
                &publication.record,
                now,
                publication.compacted_ids.as_deref(),
                None,
            )?),
            None => self
                .stored
                .custodian_account_id
                .as_deref()
                .map(|id| load_human(root, id, now))
                .transpose()?,
        };
        Ok(custodian)
    }
    /// Hosted-agent admission without a signing lease. Call invites use it so a retired agent, or a host desktop the
    /// directory no longer lists as active, is refused before a call row exists.
    ///
    /// # Errors
    /// `AgentCreationRefused("agent_retired")` when the hosted agent must not publish.
    pub(crate) fn refuse_hosted_agent(
        &self,
        host: Option<&ramflux_crypto::custody::VerifiedRecord>,
    ) -> Result<(), SdkError> {
        hosted_admission::admit(self, host)
    }
    /// Account anchor of the custodian when this device hosts the agent.
    pub(crate) fn hosted_human_anchor(&self) -> Result<Option<String>, SdkError> {
        hosted_admission::hosted_human_anchor(self)
    }
    /// Data root that holds this account's custody directory.
    pub(crate) fn data_root(&self) -> Result<&Path, SdkError> {
        hosted_admission::data_root(self)
    }
    /// The signer of this account's contact card and contact consent. A human signs on its
    /// primary device. An agent's record names its custodian's primary phone as primary, and that
    /// phone never holds agent keys: the agent signs with its own self-signing key on the device
    /// that hosts it. Verifiers check only the master certificate's self-signing key.
    fn contact_signer(
        &self,
        vault: &dyn PrimaryVault,
    ) -> Result<super::PrimarySigningLease, SdkError> {
        self.primary_lease(vault, self.hosts_agent_locally()?)
    }
    /// Whether this is a headless agent custodied by a local human and this device is the agent's
    /// own device.
    fn hosts_agent_locally(&self) -> Result<bool, SdkError> {
        let body = &self.record().body;
        if body.principal_kind != ramflux_protocol::PrincipalKind::HeadlessAi
            || self.stored.custodian_account_id.is_none()
        {
            return Ok(false);
        }
        let local = self.local_device_id()?;
        Ok(body.devices.iter().any(|entry| entry.device_id == local))
    }
    pub(crate) fn renewal_base(
        &self,
        source: &super::pairing::refresh_owner::ValidatedRefreshHandover,
        current: &ramflux_protocol::custody::CustodyAuthority,
        vault: &dyn PrimaryVault,
        now: u64,
    ) -> Result<VerifiedRecord, SdkError> {
        source.require_account(self)?;
        source.require_native(current, now)?;
        self.validate_refresh_target(current, now)?;
        let verified = ramflux_crypto::custody::verify_publication(current, now)?;
        if current.publication.record.body.master_certificate
            != self.record().body.master_certificate
        {
            return Err(SdkError::PairingCode("HeadChanged"));
        }
        let reference = &verified.envelope().body.master_certificate.body.primary_device_ref;
        if reference.device_id != self.local_device_id()? {
            return Err(SdkError::PairingCode("PrimaryRequired"));
        }
        let device = verified
            .envelope()
            .body
            .devices
            .iter()
            .find(|d| {
                d.device_id == reference.device_id
                    && d.device_epoch == reference.device_epoch
                    && d.status == ramflux_protocol::DeviceSetStatus::Active
                    && d.migration_state == ramflux_protocol::custody::MigrationState::Native
            })
            .ok_or(SdkError::PairingCode("HeadChanged"))?;
        let certificate =
            device.branch_certificate.as_ref().ok_or(SdkError::PairingCode("HeadChanged"))?;
        let credentials = vault.load_branch(
            self.branch_vault_ref(),
            &self.record().body.principal_id,
            reference,
        )?;
        if credentials.signing.hybrid_public_key()? != certificate.body.branch_signing_public_key
            || ramflux_protocol::encode_base64url(credentials.agreement.public)
                != certificate.body.agreement_identity_public_key
        {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        Ok(verified)
    }
    pub(crate) fn renewal_primary_lease(
        &self,
        vault: &dyn PrimaryVault,
        source: &super::pairing::refresh_owner::ValidatedRefreshHandover,
    ) -> Result<super::PrimarySigningLease, SdkError> {
        if self.record().body.master_certificate.body.custody_kind
            != ramflux_protocol::custody::CustodyKind::LocalHuman
            || self.record().body.master_certificate.body.primary_device_ref.device_id
                != self.local_device_id()?
            || self.stored.primary_vault_ref.is_empty()
            || self.branch_pending()
        {
            return Err(SdkError::PairingCode("PrimaryRequired"));
        }
        source.require_account(self)?;
        let lock = super::primary_signing::lock(&self.networking_path)?;
        super::primary_signing::require_available(
            &self.networking_path,
            self.local_account_id(),
            self.record(),
        )?;
        let primary = vault.load_primary(&self.stored.primary_vault_ref)?;
        if primary.public_key()
            != self.record().body.master_certificate.body.self_signing_public_key
        {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        Ok(super::PrimarySigningLease::new(primary, lock))
    }
    fn primary_lease(
        &self,
        vault: &dyn PrimaryVault,
        hosted_agent: bool,
    ) -> Result<super::PrimarySigningLease, SdkError> {
        self.require_current_snapshot()?;
        if self.branch_pending() || self.authority_blocked {
            return Err(SdkError::NetworkingPending);
        }
        require_current_authority(&self.stored.pins, &self.verified)?;
        if self.stored.primary_vault_ref.is_empty()
            || (!hosted_agent
                && self.record().body.master_certificate.body.primary_device_ref.device_id
                    != self.local_device_id()?)
        {
            return Err(SdkError::PairingCode("PrimaryRequired"));
        }
        let lock = super::primary_signing::lock(&self.networking_path)?;
        super::primary_signing::require_available(
            &self.networking_path,
            self.local_account_id(),
            self.record(),
        )?;
        let primary = vault.load_primary(&self.stored.primary_vault_ref)?;
        self.require_current_snapshot()?;
        if primary.public_key()
            != self.record().body.master_certificate.body.self_signing_public_key
        {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        Ok(super::PrimarySigningLease::new(primary, lock))
    }
    /// Sign a personal avatar author body with the current primary lease.
    ///
    /// # Errors
    /// Returns `PrimaryRequired` when this device is not the current primary, and the
    /// transfer fence errors when publication is stopped.
    pub(crate) fn sign_avatar_author(
        &self,
        vault: &dyn PrimaryVault,
        canonical_body: &[u8],
    ) -> Result<String, SdkError> {
        let lease = self.primary_lease(vault, self.hosts_agent_locally()?)?;
        Ok(lease.sign_avatar_author(canonical_body)?)
    }

    pub(crate) fn sign_contact_card(
        &self,
        vault: &dyn PrimaryVault,
        body: ramflux_protocol::custody::ContactCardV3,
        now: u64,
    ) -> Result<Envelope<ramflux_protocol::custody::ContactCardV3>, SdkError> {
        if self.branch_pending() {
            return Err(SdkError::NetworkingPending);
        }
        require_current_authority(&self.stored.pins, &self.verified)?;
        Ok(self.contact_signer(vault)?.sign_contact_card_v3(&self.verified, body, now)?)
    }
    #[must_use]
    pub(crate) const fn branch_pending(&self) -> bool {
        self.stored.pending_branch
    }
    #[must_use]
    pub const fn state(&self) -> CreationState {
        if self.authority_blocked || self.stored.pending_branch {
            CreationState::NetworkingPending
        } else {
            self.stored.state
        }
    }
    /// The persisted cause; account status derives its remaining delay at display time.
    #[must_use]
    pub fn networking_reason(&self) -> Option<&crate::AccountNetworkingReason> {
        (self.state() == CreationState::NetworkingPending)
            .then_some(self.stored.networking_reason.as_ref())
            .flatten()
    }
    pub(crate) const fn authority_blocked(&self) -> bool {
        self.authority_blocked
    }
    #[must_use]
    pub fn local_account_id(&self) -> &str {
        &self.stored.local_account_id
    }
    /// Whether `anchor` is this owner's agent for rendering.
    ///
    /// `publication_bound` is the pinned current publication check. Both the hosted-account path
    /// and the phone path (no local account for `anchor`) require it, plus a non-retired record.
    /// A hosted account whose anchor matches must still agree; disagreement fails closed.
    pub(crate) fn owns_surface_agent(
        &self,
        author: &str,
        anchor: &str,
        now: u64,
        publication_bound: bool,
    ) -> Result<bool, SdkError> {
        if !publication_bound
            || self.authority_blocked
            || self.record().body.principal_kind != ramflux_protocol::PrincipalKind::Human
            || !self.records_own_agent(anchor)
        {
            return Ok(false);
        }
        self.hosted_agent_agrees(author, anchor, now)
    }
    fn hosted_agent_agrees(&self, author: &str, anchor: &str, now: u64) -> Result<bool, SdkError> {
        let root = self.networking_path.parent().and_then(Path::parent).ok_or_else(invalid)?;
        let mut saw_anchor = false;
        for summary in list_accounts(root, now)? {
            let Some(id) = summary.get("local_account_id").and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            let Ok(agent) = load_account(root, id, now) else {
                continue;
            };
            if agent.record().body.account_anchor != anchor {
                continue;
            }
            saw_anchor = true;
            if hosted_account_matches(self, &agent, author, root, now) {
                return Ok(true);
            }
        }
        Ok(!saw_anchor)
    }
    /// Whether this owner's agent record names `anchor` as one of its live agents. The record is
    /// a discovery hint written when a creation completes and synced to every own device. It is
    /// not ownership by itself: rendering and acceptance also require the pinned publication.
    /// A record that cannot be read is not an ownership claim.
    pub(crate) fn records_own_agent(&self, anchor: &str) -> bool {
        let record = self.agent_creation_store().and_then(|store| {
            crate::agent_record::AgentRecordStore::at(store.agent_record_dir()).load(anchor)
        });
        match record {
            Ok(Some(record)) => {
                record.lifecycle == crate::agent_record::LIFECYCLE_ACTIVE
                    && record.custodian_anchor == self.record().body.account_anchor
            }
            Ok(None) => false,
            Err(error) => {
                tracing::warn!(%error, "agent record unreadable; surface author not treated as own");
                false
            }
        }
    }
    /// The human account that custodies this headless account on this root, if any.
    #[must_use]
    pub(crate) fn custodian_account_id(&self) -> Option<&str> {
        self.stored.custodian_account_id.as_deref()
    }
    /// Fail-closed check when a co-hosted owner account exists on the same data root: requires
    /// that co-hosted owner's active `AgentRecordStore` to still record this agent as active.
    pub(crate) fn cohosted_owner_allows_self(&self, now: u64) -> bool {
        let Some(owner_id) = self.custodian_account_id() else {
            return true;
        };
        let Some(root) = self.networking_path.parent().and_then(Path::parent) else {
            return false;
        };
        if !root.join("custody_accounts").join(owner_id).exists() {
            return true;
        }
        load_account(root, owner_id, now)
            .is_ok_and(|owner| owner.records_own_agent(&self.record().body.account_anchor))
    }
    /// The agent creation store of this human account, opened on its data root.
    /// # Errors
    /// `CustodySetupInvalid` when the networking path is not under a data root;
    /// `CustodyVaultUnavailable` when the store directory cannot be created.
    pub(crate) fn agent_creation_store(
        &self,
    ) -> Result<super::agent_creation::AgentCreationStore, SdkError> {
        let root = self.networking_path.parent().and_then(Path::parent).ok_or_else(invalid)?;
        super::agent_creation::AgentCreationStore::open(root, self.local_account_id())
    }
    pub(crate) fn local_device_id(&self) -> Result<&str, SdkError> {
        let id = if self.stored.local_device_id.is_empty() {
            match self.record().body.devices.as_slice() {
                [only] => only.device_id.as_str(),
                _ => return Err(invalid()),
            }
        } else {
            &self.stored.local_device_id
        };
        ramflux_protocol::validate_device_name(id)?;
        Ok(id)
    }

    /// Highest declaration sequence this account has ever pinned for `device`, retained across
    /// expiry, restart and restore. Anything at or below it, unless it is the pinned statement
    /// itself, is a rollback or a mutation.
    pub(crate) fn retained_layer_sequence(
        &self,
        device: &ramflux_protocol::custody::DeviceRef,
    ) -> Result<u64, SdkError> {
        let key = ramflux_protocol::qualified_device_id(&device.account_anchor, &device.device_id)?;
        Ok(self.stored.message_layer_sequences.get(&key).copied().unwrap_or_default())
    }
    #[must_use]
    pub fn record(&self) -> &Envelope<DeviceSet> {
        &self.stored.record
    }
    #[must_use]
    pub(crate) fn branch_vault_ref(&self) -> &str {
        &self.stored.branch_vault_ref
    }
    /// Whether this device is the one that signs the account's contact consent: the primary
    /// device, or the device that hosts a headless agent (the same rule as `contact_signer`).
    /// A paired sibling is not, so it must never queue a consent control it cannot sign.
    ///
    /// # Errors
    /// Returns an error when the local device id cannot be read.
    pub(crate) fn signs_contact_consent_locally(&self) -> Result<bool, SdkError> {
        Ok(self.hosts_agent_locally()?
            || self.record().body.master_certificate.body.primary_device_ref.device_id
                == self.local_device_id()?)
    }
    #[must_use]
    pub(crate) fn primary_vault_ref(&self) -> &str {
        &self.stored.primary_vault_ref
    }
    /// Vault reference of a headless participant's one-use data passphrase, when one was stored.
    #[must_use]
    pub(crate) fn provisioning_vault_ref(&self) -> Option<&str> {
        self.stored
            .agent_provisioning_vault_ref
            .as_deref()
            .filter(|reference| !reference.is_empty())
    }
    #[must_use]
    pub(crate) fn publication(&self) -> ramflux_protocol::custody::Publication {
        ramflux_protocol::custody::Publication {
            record: self.stored.record.clone(),
            compacted_ids: self.stored.compacted_ids.clone(),
        }
    }
    #[must_use]
    pub fn verified(&self) -> &VerifiedRecord {
        &self.verified
    }
    pub(crate) fn sign_migration_authorization(
        &self,
        vault: &dyn PrimaryVault,
        body: &ramflux_protocol::home_migration::Authorization,
        digest: &str,
        now: u64,
    ) -> Result<
        ramflux_protocol::home_migration::Signed<ramflux_protocol::home_migration::Authorization>,
        SdkError,
    > {
        self.require_current_snapshot()?;
        if self.stored.primary_vault_ref.is_empty()
            || self.record().body.master_certificate.body.primary_device_ref.device_id
                != self.local_device_id()?
        {
            return Err(super::home_authorization::refused(
                ramflux_protocol::home_migration::Refusal::CustodyApprovalRequired,
            ));
        }
        let _primary_barrier = super::primary_signing::lock(&self.networking_path)?;
        super::primary_signing::require_available(
            &self.networking_path,
            self.local_account_id(),
            self.record(),
        )?;
        vault.home_authorization_preflight()?;
        let (actor, credentials) = self.credentials(vault, &body.actor.device_id, now)?;
        if actor != body.actor {
            return Err(invalid());
        }
        let request = super::HomeAuthorizationRequest::new(
            super::home_authorization::HomeAuthorizationInput {
                local_account_id: self.local_account_id(),
                reference: &self.stored.primary_vault_ref,
                body,
                branch: &credentials.signing,
                authority: self.verified(),
                digest,
                now,
            },
        )?;
        vault.sign_home_authorization(request)
    }
    /// V3 is latched at creation; numeric legacy epochs cannot outrank it.
    /// # Errors
    /// Always refuses v1/v2 and unsupported future modes.
    pub fn require_record_version(&self, version: u32) -> Result<(), SdkError> {
        if version != 3 {
            return Err(SdkError::CustodyModeDowngrade);
        }
        Ok(())
    }
    /// # Errors
    /// Rejects accounts that have not completed native registration. Live is durable
    /// registration status; only a fresh `CustodyConnection` grants an active session.
    pub fn require_networking(&self) -> Result<(), SdkError> {
        if self.state() == CreationState::Live { Ok(()) } else { Err(SdkError::NetworkingPending) }
    }
    #[must_use]
    pub fn summary(&self) -> serde_json::Value {
        self.summary_at(super::capacity_hint::unix_now())
    }
    pub(crate) fn summary_at(&self, now: u64) -> serde_json::Value {
        let mut value = serde_json::json!({"local_account_id":self.local_account_id(),"principal_id":self.stored.record.body.principal_id,
            "account_anchor":self.stored.record.body.account_anchor,"kind":self.stored.record.body.principal_kind,"display_name":self.stored.record.body.profile.display_name,
            "state":self.state(),"networking_reason":self.networking_view(now),"authority_blocked":self.authority_blocked,"custody_v3_observed":true,"vault_class":self.stored.vault_class,"custodian_account_id":self.stored.custodian_account_id});
        super::AccountDeleteCapabilities::for_account(self, super::mobile_primary_build_allowed())
            .write_into(&mut value);
        value
    }
}
fn directory(root: &Path, id: &str) -> Result<PathBuf, SdkError> {
    valid_id(id)?;
    Ok(root.join("custody_accounts").join(id))
}
pub(crate) fn reserve_pairing_account(
    root: &Path,
    id: &str,
    anchor: &str,
) -> Result<PathBuf, SdkError> {
    revoked_reserve::reserve_for_ceremony(root, id, anchor)
}

/// Production vault-ref allocator (`custody_vault_reference.v1`). Same bytes as genesis.
///
/// # Errors
/// Canonical encoding or path canonicalize failures.
pub(crate) fn custody_vault_reference(
    root: &Path,
    account_id: &str,
    anchor: &str,
) -> Result<String, SdkError> {
    Ok(ramflux_protocol::hash_base64url(
        "ramflux.local.custody_vault_reference.v1",
        &[
            &[0_u8][..],
            &ramflux_protocol::canonical_json_bytes(&(
                root.canonicalize()?.to_string_lossy(),
                account_id,
                anchor,
            ))?,
        ]
        .concat(),
    ))
}

/// Removes `custody_accounts/{id}`. A symlink at the directory or any child is refused.
///
/// # Errors
/// `Storage(Integrity("account erase symlink"))` when the path or a child is a symlink
/// or the path is not a directory. A missing directory succeeds.
pub(crate) fn remove_custody_tree(root: &Path, id: &str) -> Result<(), SdkError> {
    let dir = directory(root, id)?;
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(erase_symlink());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            return Err(erase_symlink());
        }
    }
    match fs::remove_dir_all(&dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other.map_err(SdkError::from),
    }
}

fn erase_symlink() -> SdkError {
    SdkError::Storage(ramflux_storage::StorageError::Integrity("account erase symlink"))
}

pub(crate) fn account_exists(root: &Path, id: &str) -> Result<bool, SdkError> {
    // This query also guards legacy paths: do not impose new identifier rules on them.
    if valid_id(id).is_err() {
        return Ok(false);
    }
    Ok(directory(root, id)?.try_exists()?)
}
/// A staging/reservation directory is not an installed native authority. Any existing
/// artifact, including a dangling symlink, must still pass the ordinary strict loader.
pub(crate) fn authority_exists(root: &Path, id: &str) -> Result<bool, SdkError> {
    match fs::symlink_metadata(directory(root, id)?.join("authority.json")) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}
pub(crate) fn reconcile_incomplete_markers(
    root: &Path,
    _lease: &crate::bus::data_root_lock::DataRootLock,
) -> Result<(), SdkError> {
    let parent = root.join("custody_accounts");
    if !parent.try_exists()? {
        return Ok(());
    }
    let index = ramflux_storage::AccountIndex::open(root)?;
    for entry in fs::read_dir(&parent)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(id) =
            entry.file_name().to_str().map(str::to_owned).filter(|id| valid_id(id).is_ok())
        else {
            tracing::warn!(
                reason_code = "custody_marker_invalid_name",
                "quarantined custody marker with invalid account name"
            );
            continue;
        };
        if let Err(error) = reconcile_marker(&index, &entry.path(), &id) {
            tracing::warn!(local_account_id=%id, reason_code="custody_marker_inconsistent", %error,
                "quarantined inconsistent custody account; other accounts remain available");
        }
    }
    crate::platform::fs::sync_path(parent)?;
    Ok(())
}
fn reconcile_marker(
    index: &ramflux_storage::AccountIndex,
    path: &Path,
    id: &str,
) -> Result<(), SdkError> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".authority-") && name.ends_with(".tmp") && entry.file_type()?.is_file()
        {
            fs::remove_file(entry.path())?;
        }
    }
    crate::platform::fs::sync_path(path)?;
    match index.account(id) {
        Ok(_) => Ok(()),
        Err(ramflux_storage::StorageError::AccountNotFound(_))
            if !path.join("authority.json").try_exists()? =>
        {
            fs::remove_dir(path)?;
            tracing::warn!(local_account_id=%id, reason_code="custody_orphan_marker_removed",
                "removed custody marker without an account-index reservation");
            Ok(())
        }
        Err(ramflux_storage::StorageError::AccountNotFound(_)) => Err(invalid()),
        Err(error) => Err(error.into()),
    }
}
fn hosted_account_matches(
    owner: &BornAccount,
    agent: &BornAccount,
    author: &str,
    root: &Path,
    now: u64,
) -> bool {
    !agent.authority_blocked
        && agent.record().body.principal_id == author
        && agent.record().body.principal_kind == ramflux_protocol::PrincipalKind::HeadlessAi
        && agent.stored.custodian_account_id.as_ref().is_some_and(|id| {
            load_account(root, id, now).is_ok_and(|custodian| {
                !custodian.authority_blocked
                    && custodian.record().body.account_anchor == owner.record().body.account_anchor
            })
        })
        && agent
            .record()
            .body
            .profile
            .custodian
            .as_ref()
            .is_some_and(|custodian| custodian.account_anchor == owner.record().body.account_anchor)
}

pub(crate) fn list_accounts(root: &Path, now: u64) -> Result<Vec<serde_json::Value>, SdkError> {
    let dir = root.join("custody_accounts");
    if !dir.try_exists()? {
        return Ok(Vec::new());
    }
    let mut accounts = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let Some(id) =
                entry.file_name().to_str().map(str::to_owned).filter(|id| valid_id(id).is_ok())
            else {
                continue;
            };
            let summary = if let Ok(account) = load_data_account(root, &id, now) {
                account.summary_at(now)
            } else if pairing_setup_in_progress(root, &id)? {
                serde_json::json!({"local_account_id":id,"state":CreationState::NetworkingPending,
                    "custody_v3_observed":true,"setup_incomplete":true,"setup_failed":false,
                    "reason":"pairing_in_progress"})
            } else {
                let failed = failed_setup(root, &id)?;
                serde_json::json!({"local_account_id":id,"state":CreationState::NetworkingPending,
                    "custody_v3_observed":true,"setup_incomplete":true,"setup_failed":failed.is_some(),
                    "reason":failed.unwrap_or("authority_unreadable"),"setup_error":"CustodySetupInvalid"})
            };
            accounts.push(summary);
        }
    }
    accounts.sort_by(|a, b| a["local_account_id"].as_str().cmp(&b["local_account_id"].as_str()));
    Ok(accounts)
}
/// True while `id` is an unpublished pairing or transfer recipient staging directory (`proposal_pending`,
/// `sas_pending`, `vault_durable`, or `adopt_prepared`) rather than an abandoned genesis reservation.
/// # Errors
/// Rejects invalid identifiers and filesystem failures.
pub(crate) fn pairing_setup_in_progress(root: &Path, id: &str) -> Result<bool, SdkError> {
    let dir = directory(root, id)?;
    if !dir.try_exists()? || dir.join("authority.json").try_exists()? {
        return Ok(false);
    }
    Ok(super::pairing::work_signal(root, id).is_some()
        || super::pairing::local_credential::reservation_held(root, id)
        || super::pairing::install_store::read_installed(root, id)?.is_some()
        || !super::pairing::install_store::list_pending(root, id)?.is_empty()
        || dir.join("pairing-reservation.json").try_exists()?)
}
/// A reservation whose creation failed before its authority was written stays latched and can
/// never be unlocked. Returns the reason code for such an entry.
/// # Errors
/// Rejects invalid identifiers and filesystem failures.
pub(crate) fn failed_setup(root: &Path, id: &str) -> Result<Option<&'static str>, SdkError> {
    let dir = directory(root, id)?;
    if !dir.try_exists()?
        || dir.join("authority.json").try_exists()?
        || pairing_setup_in_progress(root, id)?
    {
        return Ok(None);
    }
    Ok(Some("setup_failed_before_authority"))
}
/// Typed refusal for unlocking a failed setup, instead of a misleading networking state.
pub(crate) fn failed_setup_error(id: &str, reason: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: "CustodySetupFailed".into(),
        message: format!(
            "account {id} did not finish setup; its reservation is latched and cannot be \
             unlocked, so create a new account"
        ),
        body: Box::new(serde_json::json!({"reason_code": reason, "local_account_id": id})),
    }
}
/// Read public authority without unlocking the primary vault. Malformed or incomplete
/// custody state fails closed; it is never reinterpreted as a legacy manifest.
/// # Errors
/// Rejects missing/corrupt records, bad signatures, changed modes or missing custodian evidence.
pub fn load_account(root: &Path, id: &str, now: u64) -> Result<BornAccount, SdkError> {
    read_account(root, id, now, true, None)
}
/// Like [`load_account`], but when a local head installation is in flight it awaits that
/// installation's completion notification (bounded by 8 s, below the 15 s CLI subprocess
/// timeout of the e2e harness) instead of reporting it as
/// pending. A crashed installation never signals: the timeout elapses and the typed
/// `PublicationPending` is returned, to be repaired at unlock.
pub(crate) async fn load_account_after_install(
    root: &Path,
    id: &str,
    now: u64,
) -> Result<BornAccount, SdkError> {
    const WAIT: std::time::Duration = std::time::Duration::from_secs(8);
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        // Arm before reading so a completion between the read and the wait is not lost.
        let settled = super::pairing::activate::INSTALL_SETTLED.notified();
        tokio::pin!(settled);
        settled.as_mut().enable();
        match load_account(root, id, now) {
            Err(SdkError::PairingCode("PublicationPending")) => {
                if tokio::time::timeout_at(deadline, settled).await.is_err() {
                    // Still in flight: a typed, retryable refusal, never masked.
                    return load_account(root, id, now);
                }
            }
            other => return other,
        }
    }
}
/// A signed public record can name existing data while its authority is fenced. This
/// loader grants no branch permission and is used only by the data unlock/list paths.
pub(crate) fn load_data_account(root: &Path, id: &str, now: u64) -> Result<BornAccount, SdkError> {
    read_account(root, id, now, false, None)
}
/// Select human data accounts without trying to authorize paused agents against a new primary.
/// The decoded kind only excludes rows; every included human still receives full verification.
pub(super) fn load_human_data_account(
    root: &Path,
    id: &str,
    now: u64,
) -> Result<Option<BornAccount>, SdkError> {
    if read_stored(root, id)?.record.body.principal_kind != ramflux_protocol::PrincipalKind::Human {
        return Ok(None);
    }
    let account = load_data_account(root, id, now)?;
    // Recheck the verified kind in case the authority file changed between reads.
    Ok((account.record().body.principal_kind == ramflux_protocol::PrincipalKind::Human)
        .then_some(account))
}
pub(crate) fn load_account_with_cache(
    root: &Path,
    id: &str,
    now: u64,
    cache: &mut PublicAuthorityCache,
) -> Result<BornAccount, SdkError> {
    Ok(load_account_with_cache_and_hash(root, id, now, cache)?.0)
}
pub(crate) fn load_account_with_cache_and_hash(
    root: &Path,
    id: &str,
    now: u64,
    cache: &mut PublicAuthorityCache,
) -> Result<(BornAccount, String), SdkError> {
    read_account_cached(root, id, now, cache)
}
fn read_account_cached(
    root: &Path,
    id: &str,
    now: u64,
    cache: &mut PublicAuthorityCache,
) -> Result<(BornAccount, String), SdkError> {
    let path = directory(root, id)?.join("authority.json");
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take((MAX_STORED_AUTHORITY_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_STORED_AUTHORITY_BYTES {
        return Err(invalid());
    }
    if let Some(hit) = cache.try_load_cached(root, id, &bytes, now)? {
        return Ok(hit);
    }
    let (account, human) = decode_and_verify_account(root, id, &bytes, now, true, Some(cache))?;
    let hash = ramflux_protocol::custody::object_hash(account.record())?;
    cache.remember_disk(verification_cache::DiskCacheWrite {
        root,
        id,
        authority_bytes: &bytes,
        now,
        human: human.as_ref(),
        account: &account,
        record_object_hash: &hash,
    })?;
    Ok((account, hash))
}
fn read_account(
    root: &Path,
    id: &str,
    now: u64,
    require_current: bool,
    cache: Option<&mut PublicAuthorityCache>,
) -> Result<BornAccount, SdkError> {
    let path = directory(root, id)?.join("authority.json");
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take((MAX_STORED_AUTHORITY_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_STORED_AUTHORITY_BYTES {
        return Err(invalid());
    }
    Ok(decode_and_verify_account(root, id, &bytes, now, require_current, cache)?.0)
}
fn decode_and_verify_account(
    root: &Path,
    id: &str,
    bytes: &[u8],
    now: u64,
    require_current: bool,
    cache: Option<&mut PublicAuthorityCache>,
) -> Result<(BornAccount, Option<VerifiedRecord>), SdkError> {
    let stored: StoredAuthority =
        ramflux_protocol::custody::decode(bytes, MAX_STORED_AUTHORITY_BYTES)?;
    let stored = recovery::selected_authority(root, id, stored)?;
    if stored.schema != "ramflux.local.custody_account.v1"
        || stored.local_account_id != id
        || !stored.custody_v3_observed
    {
        return Err(invalid());
    }
    require_account_binding(root, id, &stored.record.body.account_anchor)?;
    let human = if let Some(publication) = &stored.custodian_publication {
        Some(verify_record(&publication.record, now, publication.compacted_ids.as_deref(), None)?)
    } else {
        stored.custodian_account_id.as_ref().map(|id| load_human(root, id, now)).transpose()?
    };
    // Namespace/recovery selection and an external custodian are checked on every read.
    let verified = if let Some(cache) = cache {
        cache.verify(&stored, human.as_ref(), now)?
    } else {
        verify_record(&stored.record, now, stored.compacted_ids.as_deref(), human.as_ref())?
    };
    let authority_blocked = stored.pins.require_current(&verified).is_err();
    if require_current {
        require_current_authority(&stored.pins, &verified)?;
    }
    let account =
        BornAccount { stored, verified, authority_blocked, networking_path: directory(root, id)? };
    if require_current {
        pairing::require_installed_marker(root, &account)?;
    }
    let _ = account.networking_view(now);
    Ok((account, human))
}
/// Stage D4 (contract 7.5): replace the authority of a headless agent account after its rebind. The
/// new record is verified against its custodian `human`, and the stored pins must observe it as the
/// successor of the stored record: a fork or an older head refuses. Only the authority file changes,
/// through the atomic write that creation uses. Replaying the same record changes nothing.
/// # Errors
/// `CustodySetupInvalid` for a missing or foreign account; `PairingCode("HeadChanged")` when the
/// pins do not advance or the local human is not the approved custodian; verification and I/O
/// failures pass through.
pub(crate) fn replace_rebound_authority(
    root: &Path,
    account_id: &str,
    record: &Envelope<DeviceSet>,
    custodian: Option<&VerifiedRecord>,
    now: u64,
) -> Result<(), SdkError> {
    let path = directory(root, account_id)?.join("authority.json");
    let mut stored = read_stored(root, account_id)?;
    if stored.local_account_id != account_id
        || stored.custodian_account_id.is_some() != custodian.is_some()
    {
        return Err(invalid());
    }
    let verified = verify_record(record, now, None, custodian)?;
    let custodian_publication = current_custodian_publication(root, &stored, custodian, now)?;
    if ramflux_protocol::custody::object_hash(&stored.record)?
        == ramflux_protocol::custody::object_hash(record)?
        && stored.custodian_publication == custodian_publication
    {
        return Ok(());
    }
    let outcome = stored.pins.observe_with_previous(&verified, Some(&stored.record))?;
    if !matches!(outcome, PinOutcome::Advanced | PinOutcome::Unchanged) {
        return Err(SdkError::PairingCode("HeadChanged"));
    }
    stored.record = record.clone();
    stored.compacted_ids = None;
    stored.custodian_publication = custodian_publication;
    let bytes = ramflux_protocol::canonical_json_bytes(&stored)?;
    record_trace::write("agent_authority_rebind", root, account_id, &stored.record, || {
        genesis::replace_public(&path, &bytes)
    })
}

fn current_custodian_publication(
    root: &Path,
    stored: &StoredAuthority,
    custodian: Option<&VerifiedRecord>,
    now: u64,
) -> Result<Option<Box<ramflux_protocol::custody::Publication>>, SdkError> {
    let Some(human_id) = stored.custodian_account_id.as_deref() else {
        return Ok(None);
    };
    let human = load_account(root, human_id, now)?;
    let approved = custodian.ok_or_else(invalid)?;
    if ramflux_protocol::custody::object_hash(human.record())?
        != ramflux_protocol::custody::object_hash(approved.envelope())?
    {
        return Err(SdkError::PairingCode("HeadChanged"));
    }
    Ok(Some(Box::new(human.publication())))
}

/// The stored record of one account, decoded and NOT verified. A rebind uses it: the stored agent
/// names the previous custodian primary, so it no longer verifies against the current human. The
/// approved plan's predecessor hashes authenticate it instead, and the new record is fully verified.
pub(crate) fn stored_record_unverified(
    root: &Path,
    account_id: &str,
) -> Result<Envelope<DeviceSet>, SdkError> {
    Ok(read_stored(root, account_id)?.record)
}

/// Point an agent account at a different local human id.
///
/// The signed record, pins and vault references stay. A second call with the same
/// destination changes nothing. A pointer that names neither account is refused.
///
/// # Errors
/// `CustodySetupInvalid` when the account is not a headless agent, or the stored pointer is a
/// third account. Storage failures pass through.
pub(crate) fn retarget_agent_custodian(
    root: &Path,
    agent_account_id: &str,
    from_human: &str,
    to_human: &str,
) -> Result<(), SdkError> {
    valid_id(agent_account_id)?;
    valid_id(from_human)?;
    valid_id(to_human)?;
    if from_human == to_human {
        return Err(invalid());
    }
    let mut stored = read_stored(root, agent_account_id)?;
    if stored.record.body.principal_kind != ramflux_protocol::PrincipalKind::HeadlessAi {
        return Err(invalid());
    }
    match stored.custodian_account_id.as_deref() {
        Some(current) if current == to_human => return Ok(()),
        Some(current) if current == from_human => {}
        _ => return Err(invalid()),
    }
    stored.custodian_account_id = Some(to_human.to_owned());
    let path = directory(root, agent_account_id)?.join("authority.json");
    let bytes = ramflux_protocol::canonical_json_bytes(&stored)?;
    record_trace::write("retarget_agent_custodian", root, agent_account_id, &stored.record, || {
        genesis::replace_public(&path, &bytes)
    })
}

/// Human id named by an agent account's stored authority.
///
/// A missing authority is `Ok(None)`. This read does not create a directory.
///
/// # Errors
/// `CustodySetupInvalid` for an invalid id or a corrupt authority. I/O failures pass through.
pub(crate) fn stored_custodian_id(
    root: &Path,
    account_id: &str,
) -> Result<Option<String>, SdkError> {
    valid_id(account_id)?;
    let path = directory(root, account_id)?.join("authority.json");
    match fs::File::open(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(file) => drop(file),
    }
    Ok(read_stored(root, account_id)?.custodian_account_id)
}

fn read_stored(root: &Path, account_id: &str) -> Result<StoredAuthority, SdkError> {
    let path = directory(root, account_id)?.join("authority.json");
    let mut bytes = Vec::new();
    fs::File::open(&path)?.take((MAX_STORED_AUTHORITY_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_STORED_AUTHORITY_BYTES {
        return Err(invalid());
    }
    ramflux_protocol::custody::decode(&bytes, MAX_STORED_AUTHORITY_BYTES).map_err(Into::into)
}

fn load_human(root: &Path, id: &str, now: u64) -> Result<VerifiedRecord, SdkError> {
    // Decode directly and reject nonhuman evidence before following any custodian reference.
    let mut bytes = Vec::new();
    fs::File::open(directory(root, id)?.join("authority.json"))?
        .take((MAX_STORED_AUTHORITY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    let stored: StoredAuthority =
        ramflux_protocol::custody::decode(&bytes, MAX_STORED_AUTHORITY_BYTES)?;
    if stored.local_account_id != id
        || stored.custodian_account_id.is_some()
        || !stored.custody_v3_observed
        || stored.schema != "ramflux.local.custody_account.v1"
    {
        return Err(invalid());
    }
    require_account_binding(root, id, &stored.record.body.account_anchor)?;
    let verified = verify_record(&stored.record, now, stored.compacted_ids.as_deref(), None)?;
    if stored.record.body.principal_kind != ramflux_protocol::PrincipalKind::Human {
        return Err(invalid());
    }
    require_current_authority(&stored.pins, &verified)?;
    Ok(verified)
}
fn require_account_binding(root: &Path, id: &str, anchor: &str) -> Result<(), SdkError> {
    if !root.join(ramflux_storage::ACCOUNT_INDEX_FILE).try_exists()? {
        return Err(invalid());
    }
    let account = ramflux_storage::AccountIndex::open(root)?.account(id)?;
    if account.principal_commitment != anchor {
        return Err(invalid());
    }
    Ok(())
}
fn private_directory(path: &Path) -> Result<(), SdkError> {
    crate::platform::fs::create_owner_only_dir(path)
}
fn create_private_temp(path: &Path, bytes: &[u8]) -> Result<(), SdkError> {
    let mut file = crate::platform::fs::create_new_owner_only(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
pub(super) struct GenesisMaterial<'a> {
    pub record: Envelope<DeviceSet>,
    pub primary: &'a ramflux_crypto::custody::SelfSigningKey,
    /// Branch seeds to store. Required unless `pre_staged`.
    pub branch: Option<&'a Zeroizing<[u8; 64]>>,
    pub now: u64,
    pub data_secret: Option<&'a [u8]>,
    pub commit_gate: Option<&'a super::CommitGate>,
    /// True when the primary, branch and provisioning secrets already sit in the vault under the
    /// final references (agent creation stages them at begin). Persist then writes no vault item
    /// and rolls back none.
    pub pre_staged: bool,
}
pub(super) fn persist(
    root: &Path,
    input: &super::CreateInput,
    material: GenesisMaterial<'_>,
    vault: &dyn PrimaryVault,
) -> Result<BornAccount, SdkError> {
    let GenesisMaterial { record, primary: key, branch, now, data_secret, commit_gate, pre_staged } =
        material;
    let human =
        input.custodian_account_id.as_ref().map(|id| load_human(root, id, now)).transpose()?;
    let verified = verify_record(&record, now, None, human.as_ref())?;
    let message_layer_sequences = super::layer_declaration::sequence_high_water(
        &record.body.account_anchor,
        &record.body.devices,
    )?;
    let mut pins = AuthorityPins::default();
    pins.observe(&verified)?;
    pins.discard_retained_records();
    let account_id = input.local_account_id.clone();
    let anchor = record.body.account_anchor.clone();
    let dir = genesis::reserve_account(root, &account_id, &anchor)?;
    let reference = match custody_vault_reference(root, &account_id, &anchor) {
        Ok(reference) => reference,
        Err(error) => {
            genesis::discard_unpublished(root, &account_id, &anchor)?;
            return Err(error);
        }
    };
    let branch_reference = format!("branch:{reference}");
    let agent_provisioning_reference = (input.principal_kind
        == ramflux_protocol::PrincipalKind::HeadlessAi)
        .then(|| format!("agent-provisioning:{reference}"));
    let mut primary_written = false;
    let mut branch_written = false;
    let mut provisioning_written = false;
    let result = (|| {
        if !pre_staged {
            let branch = branch.ok_or_else(invalid)?;
            vault.store_new(&reference, key)?;
            primary_written = true;
            vault.store_branch(&branch_reference, branch)?;
            branch_written = true;
            if let Some(agent_reference) = &agent_provisioning_reference {
                let secret = data_secret.ok_or_else(invalid)?;
                vault.store_provisioning_secret(agent_reference, secret)?;
                provisioning_written = true;
            }
        }
        if let Some(secret) = data_secret {
            let anchor = &record.body.account_anchor;
            seal_device_bound(root, vault, &input.local_account_id, anchor, secret)?;
        }
        let stored = networking_pending(
            input,
            &PendingRefs {
                primary: &reference,
                branch: &branch_reference,
                vault_class: vault.vault_class(),
                provisioning: &agent_provisioning_reference,
            },
            record,
            pins,
            message_layer_sequences,
        );
        #[cfg(test)]
        race_hooks::run(race_hooks::Stage::BeforeAuthorityPublish, root, &input.local_account_id)?;
        genesis::require_owned_reservation(
            root,
            &input.local_account_id,
            &stored.record.body.account_anchor,
            &dir,
        )?;
        if let Some(gate) = commit_gate {
            gate.commit()?;
        }
        genesis::write_public(
            &dir.join("authority.json"),
            &ramflux_protocol::canonical_json_bytes(&stored)?,
        )?;
        Ok(BornAccount { stored, verified, authority_blocked: false, networking_path: dir.clone() })
    })();
    if result.is_err() {
        if data_secret.is_some() {
            discard_device_secret(vault, &input.local_account_id);
        }
        rollback_unpublished(
            root,
            &account_id,
            &anchor,
            vault,
            &UnpublishedVaultWrites {
                primary_reference: &reference,
                primary_written,
                branch_reference: &branch_reference,
                branch_written,
                provisioning_reference: &agent_provisioning_reference,
                provisioning_written,
            },
        )?;
    }
    result
}

/// Seal new account data under its code and a freshly created platform-held device secret.
fn seal_device_bound(
    root: &Path,
    vault: &dyn PrimaryVault,
    id: &str,
    anchor: &str,
    secret: &[u8],
) -> Result<(), SdkError> {
    let mut data = crate::RamfluxClient::new();
    data.open_account_index(root)?;
    data.bind_device_unlock(root, vault, id, crate::client::device_unlock::DeviceSecret::Create)?;
    data.seal_new_account_data(id, anchor, secret)
}

/// Best-effort removal of the device secret of an unpublished account.
fn discard_device_secret(vault: &dyn PrimaryVault, id: &str) {
    if crate::client::device_unlock::delete_device_secret(vault, id).is_err() {
        tracing::warn!(reason_code = "device_unlock_cleanup", "device secret not removed");
    }
}

struct PendingRefs<'a> {
    primary: &'a str,
    branch: &'a str,
    vault_class: &'a str,
    provisioning: &'a Option<String>,
}

fn networking_pending(
    input: &super::CreateInput,
    refs: &PendingRefs<'_>,
    record: Envelope<DeviceSet>,
    pins: AuthorityPins,
    message_layer_sequences: std::collections::BTreeMap<String, u64>,
) -> StoredAuthority {
    StoredAuthority {
        schema: "ramflux.local.custody_account.v1".into(),
        local_account_id: input.local_account_id.clone(),
        local_device_id: input.device_id.clone(),
        state: CreationState::NetworkingPending,
        last_registration_hash: None,
        networking_reason: None,
        networking_node: None,
        capacity_retry_at: None,
        pending_branch: false,
        custody_v3_observed: true,
        pairing_adoption_required: false,
        primary_vault_ref: refs.primary.into(),
        branch_vault_ref: refs.branch.into(),
        vault_class: refs.vault_class.into(),
        record,
        compacted_ids: None,
        custodian_publication: None,
        pins,
        message_layer_sequences,
        custodian_account_id: input.custodian_account_id.clone(),
        agent_provisioning_vault_ref: refs.provisioning.clone(),
    }
}

struct UnpublishedVaultWrites<'a> {
    primary_reference: &'a str,
    primary_written: bool,
    branch_reference: &'a str,
    branch_written: bool,
    provisioning_reference: &'a Option<String>,
    provisioning_written: bool,
}

fn rollback_unpublished(
    root: &Path,
    account_id: &str,
    anchor: &str,
    vault: &dyn PrimaryVault,
    writes: &UnpublishedVaultWrites<'_>,
) -> Result<(), SdkError> {
    let branch_cleanup =
        if writes.branch_written { vault.delete(writes.branch_reference) } else { Ok(()) };
    let provisioning_cleanup = if writes.provisioning_written {
        vault.delete(writes.provisioning_reference.as_deref().ok_or_else(invalid)?)
    } else {
        Ok(())
    };
    let primary_cleanup =
        if writes.primary_written { vault.delete(writes.primary_reference) } else { Ok(()) };
    let discarded = genesis::discard_unpublished(root, account_id, anchor);
    branch_cleanup?;
    provisioning_cleanup?;
    primary_cleanup?;
    discarded
}

/// Export the one-use agent data credential for its live native human custodian.
/// The destination is created with owner-only permissions and is never overwritten.
/// # Errors
/// Rejects non-agent targets, the wrong custodian, non-live accounts, existing paths, and vault or
/// filesystem failures.
pub(crate) fn export_agent_credentials(
    root: &Path,
    owner_id: &str,
    account_id: &str,
    path: &Path,
    vault: &dyn PrimaryVault,
    now: u64,
) -> Result<(), SdkError> {
    let owner = load_account(root, owner_id, now)?;
    owner.require_networking()?;
    if owner.record().body.principal_kind != ramflux_protocol::PrincipalKind::Human {
        return Err(invalid());
    }
    let agent = load_account(root, account_id, now)?;
    agent.require_networking()?;
    if agent.record().body.principal_kind != ramflux_protocol::PrincipalKind::HeadlessAi
        || agent.stored.custodian_account_id.as_deref() != Some(owner_id)
    {
        return Err(invalid());
    }
    let reference = agent.stored.agent_provisioning_vault_ref.as_deref().ok_or_else(invalid)?;
    let secret = vault.load_provisioning_secret(reference)?;
    let passphrase = {
        let source = ExportSource::copy(&secret);
        std::str::from_utf8(&source.0).map_err(|_| invalid())?.to_owned()
    };
    let bundle =
        AgentProvisioningBundle { account_id: account_id.to_owned(), data_passphrase: passphrase };
    let bytes = BundleBytes::serialize(&bundle)?;
    let mut created = false;
    let result = (|| {
        let mut file = crate::platform::fs::create_new_owner_only(path)?;
        created = true;
        file.write_all(&bytes.0)?;
        file.sync_all()?;
        vault.delete(reference)?;
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(path);
    }
    result
}

impl BornAccount {
    pub(crate) fn custodian_publication(
        &self,
        root: &Path,
        now: u64,
    ) -> Result<Option<ramflux_protocol::custody::Publication>, SdkError> {
        if let Some(publication) = &self.stored.custodian_publication {
            verify_record(&publication.record, now, publication.compacted_ids.as_deref(), None)?;
            return Ok(Some((**publication).clone()));
        }
        self.stored
            .custodian_account_id
            .as_ref()
            .map(|id| {
                let human = load_account(root, id, now)?;
                Ok(human.publication())
            })
            .transpose()
    }

    pub(crate) fn sign_contact_consent(
        &self,
        vault: &dyn PrimaryVault,
        current: &VerifiedRecord,
        body: ramflux_protocol::custody::ContactConsentV2,
        now: u64,
    ) -> Result<Envelope<ramflux_protocol::custody::ContactConsentV2>, SdkError> {
        if self.authority_blocked
            || current.envelope().body.account_anchor != self.record().body.account_anchor
        {
            return Err(invalid());
        }
        let primary = self.contact_signer(vault)?;
        if primary.public_key()
            != current.envelope().body.master_certificate.body.self_signing_public_key
        {
            return Err(SdkError::CustodyVaultUnavailable);
        }
        Ok(primary.sign_contact_consent(current, body, now)?)
    }

    pub(crate) fn credentials(
        &self,
        vault: &dyn PrimaryVault,
        device_id: &str,
        now: u64,
    ) -> Result<(ramflux_protocol::custody::DeviceRef, super::BranchCredentials), SdkError> {
        self.require_current_snapshot()?;
        if self.branch_pending() {
            return Err(SdkError::NetworkingPending);
        }
        if device_id != self.local_device_id()? {
            return Err(invalid());
        }
        require_current_authority(&self.stored.pins, &self.verified)?;
        let entry = self
            .record()
            .body
            .devices
            .iter()
            .find(|d| d.device_id == device_id)
            .ok_or_else(invalid)?;
        let reference = ramflux_protocol::custody::DeviceRef {
            account_anchor: self.record().body.account_anchor.clone(),
            device_id: device_id.into(),
            device_epoch: entry.device_epoch,
        };
        let cert = self.verified.authorize(&reference, "register", now)?;
        let credentials = vault.load_branch(
            &self.stored.branch_vault_ref,
            &self.record().body.principal_id,
            &reference,
        )?;
        if credentials.signing.hybrid_public_key()? != cert.branch_signing_public_key
            || ramflux_protocol::encode_base64url(credentials.agreement.public)
                != cert.agreement_identity_public_key
        {
            return Err(invalid());
        }
        Ok((reference, credentials))
    }
    /// Evidence of a successful session, never a reusable authentication grant.
    pub(super) fn last_registration_hash(&self) -> Option<&str> {
        self.stored.last_registration_hash.as_deref()
    }
    pub(super) fn confirm_registration(&mut self, fingerprint: String) {
        self.stored.last_registration_hash = Some(fingerprint);
    }
    pub(super) fn mark_live(&mut self, root: &Path) -> Result<(), SdkError> {
        if self.branch_pending() {
            return Err(SdkError::NetworkingPending);
        }
        let dir = directory(root, self.local_account_id())?;
        let lock = crate::platform::fs::open_owner_only_read_write(&dir.join(".authority.lock"))?;
        crate::platform::fs::lock_exclusive(&lock)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| invalid())?
            .as_secs();
        let mut current = load_account(root, self.local_account_id(), now)?;
        if current.record() != self.record() {
            return Err(invalid());
        }
        if current.stored.last_registration_hash == self.stored.last_registration_hash
            && current.stored.state == CreationState::Live
            && current.stored.networking_reason.is_none()
            && current.stored.capacity_retry_at.is_none()
        {
            self.stored.state = CreationState::Live;
            self.stored.networking_reason = None;
            self.stored.capacity_retry_at = None;
            return Ok(());
        }
        current.stored.last_registration_hash.clone_from(&self.stored.last_registration_hash);
        current.stored.state = CreationState::Live;
        current.stored.networking_reason = None;
        current.stored.capacity_retry_at = None;
        let bytes = ramflux_protocol::canonical_json_bytes(&current.stored)?;
        if bytes.len() > MAX_STORED_AUTHORITY_BYTES {
            return Err(invalid());
        }
        let temp = dir.join(format!(
            ".authority-{}",
            ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
        ));
        create_private_temp(&temp, &bytes)?;
        record_trace::write(
            "registration_mark_live",
            root,
            self.local_account_id(),
            &current.stored.record,
            || fs::rename(temp, dir.join("authority.json")),
        )?;
        crate::platform::fs::sync_path(&dir)?;
        self.stored.state = CreationState::Live;
        self.stored.networking_reason = None;
        self.stored.capacity_retry_at = None;
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn mark_live_for_test(&mut self, root: &Path) -> Result<(), SdkError> {
        self.mark_live(root)
    }
}

#[cfg(test)]
mod reservation_tests;
