// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Endpoint H1 trust is the local SAS context/grant/lease, never a node's replacement keys.
use super::{
    FullDataKeys, FullHpkeScope, FullSenderSetup, HpkeSecrets, PairingRole, open_full_receiver,
    setup_full_sender,
};
use crate::{CryptoError, custody::verify_hybrid_signature};
use ramflux_protocol::custody::{
    Envelope,
    pairing::{
        PairingWire,
        context_v3::TranscriptV3,
        full_transfer::{
            DataBinding,
            lease::{BranchKeys, DataGrant, DataLease, ResumeProof},
            relay::{FullDiscovery, HpkeConfirmFull, ResumeTokenFull, StartFull},
        },
    },
};
use ramflux_protocol::{canonical_json_bytes, decode_base64url, encode_base64url};
use zeroize::Zeroizing;

mod record;
pub use record::FullResumeRecord;
/// The 32-byte hybrid transfer PSK, boxed so holders stay small; wiped on drop.
pub type TransferPsk = Box<Zeroizing<[u8; 32]>>;

type Result<T> = std::result::Result<T, CryptoError>;
/// Created from both-human-confirmed SAS by its owner; saved only in the local encrypted stage.
/// No Debug/serde: no node response can deserialize into this trust owner.
pub struct FullResumeTrust {
    role: PairingRole,
    context: TranscriptV3,
    grant: DataGrant,
    lease: Zeroizing<Vec<u8>>,
    base_manifest_hash: String,
    th: [u8; 32],
    allow_sas_key: bool,
    lease_expires_at: u64,
    transfer_psk: TransferPsk,
}
/// Outputs of the mutually confirmed SAS that the resume trust keeps: TH and the transfer PSK.
pub(super) struct ConfirmedSas {
    pub(super) role: PairingRole,
    pub(super) th: [u8; 32],
    pub(super) transfer_psk: TransferPsk,
}
impl FullResumeTrust {
    pub(super) fn from_confirmed(
        confirmed: ConfirmedSas,
        context: TranscriptV3,
        grant: DataGrant,
        lease: &Envelope<DataLease>,
        start: &StartFull,
    ) -> Result<Self> {
        let ConfirmedSas { role, th, transfer_psk } = confirmed;
        super::hpke::require_transfer_psk(&transfer_psk)?;
        context.validate()?;
        start.validate()?;
        grant.validate()?;
        lease.body.validate()?;
        let a = &context.initiator;
        let b = &context.responder;
        if start.transfer_id != grant.transfer_id
            || start.opaque_commitment != grant.opaque_commitment
            || lease.body.grant != grant
            || a.branch_key != grant.branch_keys.source
            || b.branch_key != grant.branch_keys.destination
            || a.device_ref != grant.source_ref
            || b.device_ref != grant.destination_ref
            || a.common.transfer_id.as_deref() != Some(grant.transfer_id.as_str())
        {
            return Err(CryptoError::Pairing("WrongContext"));
        }
        Ok(Self {
            role,
            context,
            grant,
            lease: Zeroizing::new(canonical_json_bytes(lease)?),
            base_manifest_hash: start.manifest_hash.clone(),
            th,
            allow_sas_key: true,
            lease_expires_at: lease.body.expires_at,
            transfer_psk,
        })
    }
    /// Actual verified lease deadline, which may precede the grant deadline.
    #[must_use]
    pub const fn lease_expires_at(&self) -> u64 {
        self.lease_expires_at
    }
    /// Select the still-unused SAS private half, or fresh keys after loss/restart.
    /// # Errors
    /// Refuses a private half that does not match this endpoint's own SAS key.
    pub fn key_owner(&self, mut sas: Option<HpkeSecrets>) -> Result<FullResumeKeyOwner> {
        if let Some(key) = &mut sas {
            if !self.allow_sas_key {
                key.cleanup();
                return Err(CryptoError::Pairing("WrongContext"));
            }
            let expected = match self.role {
                PairingRole::Initiator => self.context.initiator.hpke_key.as_deref(),
                PairingRole::Responder => self.context.responder.hpke_key.as_deref(),
            };
            if expected != Some(encode_base64url(key.public_key()).as_str()) {
                key.cleanup();
                return Err(CryptoError::Pairing("WrongContext"));
            }
        }
        Ok(FullResumeKeyOwner { unused_sas: sas })
    }
    /// Freeze the own actual key and exact received peer proposal for this attempt.
    /// # Errors
    /// Refuses a changed lease/grant. Every peer key requires its SAS-pinned branch proof.
    pub fn begin(
        &self,
        received_lease: &Envelope<DataLease>,
        own: HpkeSecrets,
        peer: [u8; 32],
        epoch: String,
    ) -> Result<FullResumeAttempt> {
        let own_public = encode_base64url(own.public_key());
        let peer_public = encode_base64url(peer);
        let keys = match self.role {
            PairingRole::Initiator => BranchKeys { source: own_public, destination: peer_public },
            PairingRole::Responder => BranchKeys { source: peer_public, destination: own_public },
        };
        let mut attempt = FullResumeAttempt {
            role: self.role,
            own: Some(own),
            peer,
            keys,
            epoch,
            lease_id: received_lease.body.lease_id.clone(),
            grant: self.grant.clone(),
            th: self.th,
            peer_branch_key: match self.role {
                PairingRole::Initiator => self.context.responder.branch_key.clone(),
                PairingRole::Responder => self.context.initiator.branch_key.clone(),
            },
            checked: None,
            base_record_hash: self.context.initiator.common.record_hash.clone(),
            base_manifest_hash: self.base_manifest_hash.clone(),
            transfer_psk: self.transfer_psk.clone(),
        };
        let (frozen_sas, actual) = match self.role {
            PairingRole::Initiator => {
                (self.context.initiator.hpke_key.as_deref(), attempt.keys.source.as_str())
            }
            PairingRole::Responder => {
                (self.context.responder.hpke_key.as_deref(), attempt.keys.destination.as_str())
            }
        };
        if !self.allow_sas_key && frozen_sas == Some(actual) {
            return attempt.fail();
        }
        let same_lease = received_lease.body.grant == self.grant
            && Zeroizing::new(canonical_json_bytes(received_lease)?).as_slice()
                == self.lease.as_slice();
        if !same_lease {
            return attempt.fail();
        }
        attempt.keys.validate_hpke()?;
        let decoded =
            decode_base64url(&attempt.epoch).map_err(|_| CryptoError::Pairing("WrongContext"))?;
        if decoded.len() != 32 || encode_base64url(decoded) != attempt.epoch {
            return attempt.fail();
        }
        Ok(attempt)
    }
}
/// Owns the fresh HPKE secret until both matching proofs authenticate under the local SAS key.
pub struct FullResumeAttempt {
    role: PairingRole,
    own: Option<HpkeSecrets>,
    peer: [u8; 32],
    keys: BranchKeys,
    epoch: String,
    lease_id: String,
    grant: DataGrant,
    th: [u8; 32],
    peer_branch_key: String,
    checked: Option<ResumeProof>,
    base_record_hash: String,
    base_manifest_hash: String,
    transfer_psk: TransferPsk,
}
impl Drop for FullResumeAttempt {
    fn drop(&mut self) {
        if let Some(own) = &mut self.own {
            own.cleanup();
        }
    }
}
impl FullResumeAttempt {
    fn fail<T>(&mut self) -> Result<T> {
        if let Some(mut own) = self.own.take() {
            own.cleanup();
        }
        self.checked = None;
        Err(CryptoError::Pairing("WrongContext"))
    }
    /// Return only the exact frozen template with this endpoint's original role for its signer.
    /// Check the complete discovery reply against the locally frozen lease/epoch/keys
    /// before any original-branch signer can receive its proof template.
    /// # Errors
    /// Refuses another lease/profile, changed proposal, absent peer or changed template.
    pub fn discovery_proof_to_sign(&mut self, discovery: &FullDiscovery) -> Result<ResumeProof> {
        if discovery.validate().is_err()
            || discovery.lease_id != self.lease_id
            || discovery.epoch != self.epoch
            || discovery.hpke_keys.source != self.keys.source
            || discovery.hpke_keys.destination.as_deref() != Some(self.keys.destination.as_str())
        {
            return self.fail();
        }
        let Some(template) = &discovery.template else {
            return self.fail();
        };
        self.proof_to_sign(template)
    }
    /// # Errors
    /// Refuses node substitution of either key/epoch/lease or replacement of a checked nonce.
    pub fn proof_to_sign(&mut self, template: &ResumeProof) -> Result<ResumeProof> {
        if self.own.is_none() {
            return self.fail();
        }
        if template.validate().is_err()
            || template.role != "initiator"
            || template.lease_id != self.lease_id
            || template.epoch != self.epoch
            || template.hpke_keys != self.keys
        {
            return self.fail();
        }
        let mut own_body = template.clone();
        own_body.role = match self.role {
            PairingRole::Initiator => "initiator",
            PairingRole::Responder => "responder",
        }
        .into();
        if self.checked.as_ref().is_some_and(|previous| previous != &own_body) {
            return self.fail();
        }
        self.checked = Some(own_body.clone());
        Ok(own_body)
    }
    /// H1 gate before ANY Auth-HPKE call. The verifying key is exclusively the local SAS key.
    /// # Errors
    /// Refuses missing/foreign peer proofs, node-held signing keys, another epoch or lease.
    pub fn verify_token(mut self, token: &ResumeTokenFull) -> Result<VerifiedFullResume> {
        let Some(body) = self.checked.as_ref() else {
            return self.fail();
        };
        if token.validate().is_err()
            || token.role != body.role
            || token.epoch != self.epoch
            || token.lease_id != self.lease_id
            || body.require_peer(&token.peer_proof.body).is_err()
        {
            return self.fail();
        }
        if verify_hybrid_signature(
            &token.peer_proof.body.signing_bytes()?,
            &token.peer_proof.signature,
            &self.peer_branch_key,
        )
        .is_err()
        {
            return self.fail();
        }
        let own = self.own.take().ok_or(CryptoError::Pairing("WrongContext"))?;
        Ok(VerifiedFullResume {
            role: self.role,
            own: Some(own),
            peer: self.peer,
            epoch: self.epoch.clone(),
            lease_id: self.lease_id.clone(),
            base_record_hash: self.base_record_hash.clone(),
            base_manifest_hash: self.base_manifest_hash.clone(),
            grant: self.grant.clone(),
            th: self.th,
            transfer_psk: self.transfer_psk.clone(),
        })
    }
}
/// Only the verified peer-proof gate constructs this HPKE setup owner.
pub struct VerifiedFullResume {
    role: PairingRole,
    own: Option<HpkeSecrets>,
    peer: [u8; 32],
    epoch: String,
    lease_id: String,
    base_record_hash: String,
    base_manifest_hash: String,
    grant: DataGrant,
    th: [u8; 32],
    transfer_psk: TransferPsk,
}
impl Drop for VerifiedFullResume {
    fn drop(&mut self) {
        if let Some(own) = &mut self.own {
            own.cleanup();
        }
    }
}
impl VerifiedFullResume {
    fn require_binding(&self, binding: &DataBinding) -> Result<()> {
        binding.validate()?;
        if binding.manifest_hash != self.base_manifest_hash
            || binding.base_record_hash != self.base_record_hash
            || binding.epoch != self.epoch
            || binding.transfer_id != self.grant.transfer_id
            || binding.source_ref != self.grant.source_ref
            || binding.destination_ref != self.grant.destination_ref
        {
            return Err(CryptoError::Pairing("WrongContext"));
        }
        Ok(())
    }
    /// # Errors
    /// Refuses another role/binding; no sender setup is possible before peer proof verification.
    pub fn setup_sender(mut self, binding: &DataBinding) -> Result<FullSenderSetup> {
        self.require_binding(binding)?;
        if self.role != PairingRole::Initiator {
            return Err(CryptoError::Pairing("WrongRole"));
        }
        setup_full_sender(
            self.own.take().ok_or(CryptoError::Pairing("WrongContext"))?,
            &self.peer,
            FullHpkeScope { th: &self.th, binding, psk: &self.transfer_psk },
        )
    }
    /// # Errors
    /// Refuses another role/binding or confirmation; uses the locally pinned full-v3 TH.
    pub fn open_receiver(
        &mut self,
        enc: &[u8; 32],
        confirmation: &[u8],
        binding: &DataBinding,
    ) -> Result<FullDataKeys> {
        self.require_binding(binding)?;
        if self.role != PairingRole::Responder {
            return Err(CryptoError::Pairing("WrongRole"));
        }
        open_full_receiver(
            self.own.take().ok_or(CryptoError::Pairing("WrongContext"))?,
            &self.peer,
            enc,
            confirmation,
            FullHpkeScope { th: &self.th, binding, psk: &self.transfer_psk },
        )
    }
    /// Open a polled control using only locally frozen operands for info/AAD.
    /// # Errors
    /// Refuses foreign scope before consuming the private half; an HPKE attempt always destroys it.
    pub fn open_control(
        &mut self,
        control: &HpkeConfirmFull,
        local_binding: &DataBinding,
    ) -> Result<FullDataKeys> {
        self.require_binding(local_binding)?;
        control.validate().map_err(|_| CryptoError::Pairing("WrongContext"))?;
        if control.lease_id != self.lease_id
            || control.epoch != self.epoch
            || control.role != "initiator"
        {
            return Err(CryptoError::Pairing("WrongContext"));
        }
        let enc =
            decode_base64url(&control.enc).map_err(|_| CryptoError::Pairing("WrongContext"))?;
        let enc = enc.as_slice().try_into().map_err(|_| CryptoError::Pairing("WrongContext"))?;
        let confirmation = Zeroizing::new(
            decode_base64url(&control.confirmation)
                .map_err(|_| CryptoError::Pairing("WrongContext"))?,
        );
        self.open_receiver(enc, &confirmation, local_binding)
    }
}

/// Memory-only single-use key source. Its state is never part of the resume record.
pub struct FullResumeKeyOwner {
    unused_sas: Option<HpkeSecrets>,
}
impl Drop for FullResumeKeyOwner {
    fn drop(&mut self) {
        if let Some(key) = &mut self.unused_sas {
            key.cleanup();
        }
    }
}
impl FullResumeKeyOwner {
    /// Whether the next attempt consumes this endpoint's still-unused SAS private half.
    /// This memory-only observation grants no restored approval or peer-key trust.
    #[must_use]
    pub fn next_uses_sas_key(&self) -> bool {
        self.unused_sas.is_some()
    }
    /// # Errors
    /// Refuses unavailable CSPRNG entropy when the SAS private half is already gone.
    pub fn next_key(&mut self) -> Result<HpkeSecrets> {
        self.unused_sas.take().map_or_else(HpkeSecrets::new, Ok)
    }
}
