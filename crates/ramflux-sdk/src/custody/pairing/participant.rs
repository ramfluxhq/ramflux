// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local storage/vault participant used by the shared ceremony coordinator.

use super::recipient::{
    RecipientKeyStaging, StageExisting, StageNew, stage_existing_for_generation,
    stage_new_for_generation,
};
use super::{
    HeadKind, HeadWrite, Installation, NodeHeadPersist, PairingAuthorityQuery, PublishedHead,
};
use crate::{RamfluxClient, SdkError, custody};
use ramflux_protocol::custody::pairing::channel::EnrollmentBody;
use ramflux_protocol::custody::pairing::native::Invitation;
use ramflux_protocol::custody::pairing::{PairingWire, Transcript};
use ramflux_protocol::custody::{
    BranchCertificate, DeviceRef, Envelope, object_hash, signing_bytes,
};
use ramflux_storage::{AccountDb, FloorRow, HeadRow, LiveRow};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// Requested declaration validity; the lease end still caps it.
const DECLARATION_VALIDITY_SECONDS: u64 =
    crate::bus::couriers::layer_publish::DECLARATION_VALIDITY_SECONDS;

/// Public, frozen ceremony context. Never contains SAS keys, tokens or credentials.
#[derive(Clone)]
pub struct ParticipantContext {
    pub invitation: Envelope<Invitation>,
    pub transcript: Transcript,
    pub transcript_hash: String,
    pub generation: u64,
}

/// One device's real account, vault and authenticated publication/query ports.
/// Ordinary frontends loan their account client for a coordinator operation; direct SDK
/// consumers may retain it here. No second account store or copied account key is opened.
pub struct LocalPairingParticipant {
    pub root: PathBuf,
    pub account_id: String,
    pub vault: Arc<dyn custody::PrimaryVault>,
    pub provider: Arc<dyn super::LocalCredentialProvider>,
    pub db: Mutex<Option<AccountDb>>,
    pub persist: Arc<dyn NodeHeadPersist>,
    pub query: Arc<dyn PairingAuthorityQuery>,
}

impl RecipientKeyStaging for LocalPairingParticipant {
    fn stage(
        &self,
        invitation: &Envelope<Invitation>,
        frontend_generation: u64,
    ) -> Result<DeviceRef, SdkError> {
        self.stage_with_generation(invitation, frontend_generation, 1)
    }
    fn stage_with_generation(
        &self,
        invitation: &Envelope<Invitation>,
        generation: u64,
        ceremony_generation: u64,
    ) -> Result<DeviceRef, SdkError> {
        let mut slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        if invitation.body.recipient_mode == "existing" {
            let mut client = RamfluxClient::new();
            client.active_account_db = slot.take();
            let result = (|| {
                let native =
                    custody::load_account(&self.root, &self.account_id, custody::network_now()?)?;
                let reference = invitation
                    .body
                    .destination_ref
                    .clone()
                    .ok_or(SdkError::PairingField("destination_ref"))?;
                let data_ref = ramflux_storage::FileVaultSecretSource::owner_ref(&self.account_id);
                let staged = stage_existing_for_generation(
                    &StageExisting {
                        new: StageNew {
                            root: &self.root,
                            account_id: &self.account_id,
                            invitation,
                            vault: self.vault.as_ref(),
                            provider: self.provider.as_ref(),
                            frontend_generation: generation,
                        },
                        recipient_ref: reference,
                        branch_vault_ref: native.branch_vault_ref(),
                        data_vault_ref: &data_ref,
                    },
                    &mut client,
                    ceremony_generation,
                )?;
                Ok(staged.recipient_ref)
            })();
            *slot = client.active_account_db.take();
            return result;
        }
        if slot.is_some() {
            return Err(SdkError::PairingCode("Busy"));
        }
        let mut client = RamfluxClient::new();
        let staged = stage_new_for_generation(
            &StageNew {
                root: &self.root,
                account_id: &self.account_id,
                invitation,
                vault: self.vault.as_ref(),
                provider: self.provider.as_ref(),
                frontend_generation: generation,
            },
            &mut client,
            ceremony_generation,
        )?;
        *slot = client.active_account_db.take();
        Ok(staged.recipient_ref)
    }
}

impl LocalPairingParticipant {
    pub(crate) fn prepare_next_generation(&self, recover_idle: bool) -> Result<u64, SdkError> {
        let slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        match slot.as_ref() {
            Some(db) => self.prepare_next_generation_in(db, recover_idle),
            None => Ok(1),
        }
    }

    pub(crate) fn prepare_next_generation_in(
        &self,
        db: &AccountDb,
        recover_idle: bool,
    ) -> Result<u64, SdkError> {
        self.full_selected_db(db, None)?;
        if recover_idle {
            db.recover_pairing()?;
        }
        if db.pairing_live_rows()?.len() >= super::coordinator::LIVE_CAP {
            return Err(SdkError::PairingCode("Busy"));
        }
        Ok(db.pairing_floor()?.map_or(1, |row| row.next_generation))
    }

    pub(crate) fn mark_ordinary_terminal(
        &self,
        operation: &str,
        phase: &str,
    ) -> Result<bool, SdkError> {
        let slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        let Some(db) = slot.as_ref() else {
            return Ok(false);
        };
        self.mark_ordinary_terminal_in(db, operation, phase)
    }

    pub(crate) fn mark_ordinary_terminal_in(
        &self,
        db: &AccountDb,
        operation: &str,
        phase: &str,
    ) -> Result<bool, SdkError> {
        self.full_selected_db(db, None)?;
        let Some(live) =
            db.pairing_live_rows()?.into_iter().find(|row| row.operation_id == operation)
        else {
            return Ok(false);
        };
        if live.full_stage_reference()?.is_some()
            || db.pairing_terminal_rows()?.iter().any(|stored| stored.operation_id == operation)
        {
            return Ok(false);
        }
        let head = db.pairing_head()?;
        if let Some(head) = &head
            && (head.operation_id != operation || head.state != "prepared")
        {
            return Ok(false);
        }
        let valid_live_phase = match live.phase.as_str() {
            "invited" | "commitments" | "revealed" | "sas_pending" | "mutually_confirmed"
            | "proposal_pending" | "cancelled" | "expired" | "rejected" => true,
            "prepared" => head.is_some(),
            _ => false,
        };
        if !valid_live_phase {
            return Ok(false);
        }
        let outcome = match phase {
            "expired" => "expired",
            "rejected" => "rejected",
            _ => "cancelled",
        };
        let terminal = ramflux_storage::TerminalRow {
            account_id: live.account_id,
            operation_id: live.operation_id,
            invitation_id: live.invitation_id,
            issuer_seq: live.issuer_seq,
            local_seq: live.local_seq,
            generation: live.generation,
            outcome: outcome.into(),
            record_hash: None,
            finished_at: custody::network_now()?,
            cleanup: "done".into(),
        };
        db.commit_pairing_terminal_cleanup(&terminal)?;
        Ok(true)
    }

    pub(crate) fn finish_install(
        &self,
        operation_id: &str,
        record_hash: &str,
    ) -> Result<(), SdkError> {
        let slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        let db = slot.as_ref().ok_or(SdkError::AccountDbNotUnlocked)?;
        self.finish_install_in(db, operation_id, record_hash)
    }
    pub(crate) fn finish_install_in(
        &self,
        db: &AccountDb,
        operation_id: &str,
        record_hash: &str,
    ) -> Result<(), SdkError> {
        self.full_selected_db(db, None)?;
        let live = db.pairing_live_rows()?.into_iter().find(|row| row.operation_id == operation_id);
        let Some(live) = live else {
            if db.pairing_terminal_rows()?.iter().any(|row| {
                row.operation_id == operation_id && row.record_hash.as_deref() == Some(record_hash)
            }) {
                return Ok(());
            }
            return Err(SdkError::PairingCode("PublicationPending"));
        };
        let adopted = db.pairing_adoption()?.ok_or(SdkError::PairingCode("PublicationPending"))?;
        if adopted.operation_id != operation_id || adopted.record_hash != record_hash {
            return Err(SdkError::PairingCode("HeadChanged"));
        }
        db.commit_pairing_adoption_cleanup(
            &adopted,
            &ramflux_storage::TerminalRow {
                account_id: self.account_id.clone(),
                operation_id: operation_id.into(),
                invitation_id: live.invitation_id,
                issuer_seq: live.issuer_seq,
                local_seq: live.local_seq,
                generation: live.generation,
                outcome: "completed".into(),
                record_hash: Some(record_hash.into()),
                finished_at: custody::network_now()?,
                cleanup: "done".into(),
            },
        )?;
        Ok(())
    }

    /// Loan the unlocked account DB for a bounded coordinator operation.
    /// # Errors
    /// Refuses a second owner or locked client. No account key is copied or reopened.
    pub fn take_client(&self, client: &mut RamfluxClient) -> Result<(), SdkError> {
        let mut slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        if slot.is_some() {
            return Err(SdkError::PairingCode("Busy"));
        }
        if client.account_db()?.local_account_id != self.account_id {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        *slot = client.active_account_db.take();
        Ok(())
    }

    /// Return the same DB capability to its frontend, with current local authority.
    /// # Errors
    /// Refuses another account owner or unresolved native authority.
    pub fn return_client(&self, client: &mut RamfluxClient) -> Result<(), SdkError> {
        if client.active_account_db.is_some() {
            return Err(SdkError::PairingCode("Busy"));
        }
        client.open_account_index(&self.root)?;
        client.born_v3_account = Some(Box::new(custody::load_account(
            &self.root,
            &self.account_id,
            custody::network_now()?,
        )?));
        client.active_account_db =
            self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?.take();
        Ok(())
    }

    /// Return the actual full-transfer data owner without creating native/session authority.
    /// Use this before native/relay I/O while an install remains pending, including
    /// a new recipient that has no authority file yet. No key is copied or reopened.
    /// # Errors
    /// Refuses another frontend/account/generation or an absent own full-stage reference.
    pub fn return_data_client(&self, client: &mut RamfluxClient) -> Result<(), SdkError> {
        if client.active_account_db.is_some() {
            return Err(SdkError::PairingCode("Busy"));
        }
        let mut slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        let db = slot.as_ref().ok_or(SdkError::AccountDbNotUnlocked)?;
        self.full_selected_db(db, None)?;
        if !db
            .pairing_live_rows()?
            .into_iter()
            .any(|row| row.full_stage_reference().is_ok_and(|reference| reference.is_some()))
        {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        client.open_account_index(&self.root)?;
        client.born_v3_account = None;
        client.identity_root = None;
        client.device_branch = None;
        client.reader_device_identity = None;
        client.reader_account_root = None;
        client.active_account_db = slot.take();
        Ok(())
    }

    /// Load the public keys from the exact staged or installed branch vault entry.
    /// # Errors
    /// Missing or foreign local entries refuse before commitment.
    pub fn public_keys(&self, reference: &DeviceRef) -> Result<(String, String), SdkError> {
        let entry = super::install_store::list_pending(&self.root, &self.account_id)?
            .into_iter()
            .find(|row| &row.recipient_ref == reference);
        let vault_ref = match entry {
            Some(row) => row.branch_vault_ref,
            None => {
                custody::load_data_account(&self.root, &self.account_id, custody::network_now()?)?
                    .branch_vault_ref()
                    .into()
            }
        };
        let branch = self.vault.load_branch(&vault_ref, &reference.account_anchor, reference)?;
        Ok((
            branch.signing.hybrid_public_key()?,
            ramflux_protocol::encode_base64url(branch.agreement.public),
        ))
    }

    /// Sign the one exact data grant authorized by the mutually confirmed full bootstrap.
    /// No arbitrary caller can construct this authorization or supply a replacement peer key.
    /// # Errors
    /// Refuses a locked account, foreign local branch or altered transcript/grant.
    pub fn sign_full_grant(
        &self,
        authorization: &super::FullGrantSigningRequest<'_>,
    ) -> Result<String, SdkError> {
        self.sign_full_grant_owned(authorization, None)
    }
    pub(in crate::custody::pairing) fn sign_full_grant_off_loan(
        &self,
        authorization: &super::FullGrantSigningRequest<'_>,
        unlocked: &ramflux_storage::FullLocalUnlockGuard,
    ) -> Result<String, SdkError> {
        unlocked.require_unlocked()?;
        let signature = self.sign_full_grant_owned(authorization, Some(unlocked))?;
        unlocked.require_unlocked()?;
        Ok(signature)
    }
    fn sign_full_grant_owned(
        &self,
        authorization: &super::FullGrantSigningRequest<'_>,
        unlocked: Option<&ramflux_storage::FullLocalUnlockGuard>,
    ) -> Result<String, SdkError> {
        let request = authorization.request();
        let context = authorization.context();
        request
            .bind_transcript(context, &request.transcript_hash)
            .map_err(|error| super::transport::wire(&error))?;
        let local = match authorization.role() {
            "initiator" => &context.initiator,
            "responder" => &context.responder,
            _ => return Err(SdkError::PairingCode("WrongRole")),
        };
        let bytes = request
            .signing_bytes(authorization.role())
            .map_err(|error| super::transport::wire(&error))?;
        let sign = |branch: &custody::BranchCredentials| Ok(branch.signing.sign_hybrid(&bytes)?);
        if let Some(unlocked) = unlocked {
            unlocked.require_unlocked()?;
            self.with_full_branch_vault(&local.device_ref, &local.branch_key, sign)
        } else {
            self.with_full_branch(&local.device_ref, &local.branch_key, sign)
        }
    }

    pub(crate) fn record_invitation(
        &self,
        invitation: &Envelope<Invitation>,
        generation: u64,
    ) -> Result<(), SdkError> {
        let slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        let db = slot.as_ref().ok_or(SdkError::AccountDbNotUnlocked)?;
        self.record_invitation_in(db, invitation, generation)
    }
    pub(crate) fn record_invitation_in(
        &self,
        db: &AccountDb,
        invitation: &Envelope<Invitation>,
        generation: u64,
    ) -> Result<(), SdkError> {
        self.full_selected_db(db, Some(&invitation.body.account_anchor))?;
        if db.pairing_live_rows()?.iter().any(|row| row.operation_id == invitation.body.request_id)
        {
            return Ok(());
        }
        let floor = db.pairing_floor()?;
        let seq = floor.as_ref().map_or(Ok(1), |row| {
            row.issued_seq.checked_add(1).ok_or(SdkError::PairingCode("Busy"))
        })?;
        let body = &invitation.body;
        let live = LiveRow {
            account_id: self.account_id.clone(),
            operation_id: body.request_id.clone(),
            invitation_id: body.invitation_id.clone(),
            issuer_seq: body.issuer_seq,
            local_seq: seq,
            generation,
            role: "initiator".into(),
            descriptor: ramflux_protocol::canonical_json_bytes(invitation)?,
            phase: "invited".into(),
            context: None,
            transcript_hash: None,
            proposal_hash: None,
            transfer_ciphertext_hash: None,
            candidate_id: None,
            branch_reservation: None,
            branch_vault_ref: None,
            primary_vault_ref: None,
            base_record_hash: body.base_record_hash.clone(),
            base_epoch: body.base_epoch,
            expires_at: body.expires_at,
            result: None,
        };
        db.commit_pairing_invitation(
            &FloorRow {
                account_id: self.account_id.clone(),
                account_anchor: body.account_anchor.clone(),
                issued_seq: seq,
                next_generation: generation.checked_add(1).ok_or(SdkError::PairingCode("Busy"))?,
            },
            &live,
        )
        .map_err(|error| match error {
            ramflux_storage::StorageError::PairingField("live_cap") => {
                SdkError::PairingCode("Busy")
            }
            other => other.into(),
        })?;
        Ok(())
    }

    pub(crate) fn proposal(
        &self,
        context: &ParticipantContext,
    ) -> Result<Envelope<EnrollmentBody>, SdkError> {
        let local = &context.transcript.responder;
        let common = &local.common;
        let pending = super::install_store::read_pending(
            &self.root,
            &self.account_id,
            &context.invitation.body.request_id,
        )?
        .ok_or(SdkError::PairingField("operation_id"))?;
        if pending.recipient_ref != local.device_ref {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        let branch = self.vault.load_branch(
            &pending.branch_vault_ref,
            &common.account_anchor,
            &local.device_ref,
        )?;
        // proposal() runs only while the phase is mutually_confirmed, before save_context_in has
        // saved a proposal, so nothing has been sent that a retry must match: mint a fresh declaration.
        let now = crate::custody::network_now()?;
        let message_layer = crate::custody::layer_declaration::candidate(
            &branch.signing,
            local.device_ref.clone(),
            ramflux_protocol::message::registry::COMPILED_LAYER,
            1,
            now,
            common.lease_expires_at.min(now.saturating_add(DECLARATION_VALIDITY_SECONDS)),
        )?;
        let body = EnrollmentBody {
            schema: "ramflux.identity.pairing.enrollment.v1".into(),
            version: 1,
            invitation_id: common.invitation_id.clone(),
            transcript_hash: context.transcript_hash.clone(),
            base_record_hash: common.record_hash.clone(),
            base_epoch: common.device_set_epoch,
            recipient_ref: local.device_ref.clone(),
            branch_signing_key: local.branch_key.clone(),
            agreement_key: local.agreement_key.clone(),
            requested_role: "secondary".into(),
            capabilities: common.capabilities.clone(),
            lease_expires_at: common.lease_expires_at,
            display_name: local.display_name.clone(),
            message_layer,
        };
        body.validate().map_err(|error| super::transport::wire(&error))?;
        let signature = branch.signing.sign_hybrid(&signing_bytes(&body.schema, &body)?)?;
        let proposal = Envelope { body, signature };
        self.save_context(context, &proposal)?;
        Ok(proposal)
    }

    pub(crate) fn save_context(
        &self,
        context: &ParticipantContext,
        proposal: &Envelope<EnrollmentBody>,
    ) -> Result<(), SdkError> {
        let slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        let db = slot.as_ref().ok_or(SdkError::AccountDbNotUnlocked)?;
        self.save_context_in(db, context, proposal)
    }
    pub(crate) fn save_context_in(
        &self,
        db: &AccountDb,
        context: &ParticipantContext,
        proposal: &Envelope<EnrollmentBody>,
    ) -> Result<(), SdkError> {
        self.full_selected_db(db, None)?;
        let mut live = db
            .pairing_live_rows()?
            .into_iter()
            .find(|row| row.operation_id == context.invitation.body.request_id)
            .ok_or(SdkError::PairingField("operation_id"))?;
        live.context = Some(ramflux_protocol::canonical_json_bytes(&serde_json::json!({
            "initiator": context.transcript.initiator, "responder": context.transcript.responder,
        }))?);
        live.transcript_hash = Some(context.transcript_hash.clone());
        live.proposal_hash = Some(object_hash(proposal)?);
        live.phase = "proposal_pending".into();
        db.put_pairing_live(&live)?;
        Ok(())
    }

    pub(crate) fn check_enrollment_capacity(&self) -> Result<(), SdkError> {
        let account = custody::load_account(&self.root, &self.account_id, custody::network_now()?)?;
        super::require_enrollment_capacity(account.record())
    }

    pub(crate) fn prepare_enrollment(
        &self,
        context: &ParticipantContext,
        proposal: &Envelope<EnrollmentBody>,
    ) -> Result<HeadWrite, SdkError> {
        let slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        let db = slot.as_ref().ok_or(SdkError::AccountDbNotUnlocked)?;
        let write = self.enrollment_write(db, context, proposal)?;
        let _ = super::publication::prepare_head_submission_in(
            db,
            &self.root,
            self.vault.as_ref(),
            &write,
        )?;
        Ok(write)
    }

    pub(crate) fn submit_prepared_enrollment(
        &self,
        write: &HeadWrite,
    ) -> Result<PublishedHead, SdkError> {
        let mut slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        let db = slot.take().ok_or(SdkError::AccountDbNotUnlocked)?;
        let db = Mutex::new(db);
        let result = super::publication::publish_ceremony_head(
            &db,
            &self.root,
            self.vault.as_ref(),
            write,
            self.persist.as_ref(),
        );
        *slot = Some(db.into_inner().map_err(|_| SdkError::PairingCode("Busy"))?);
        result
    }

    pub(crate) fn install_enrollment(
        &self,
        context: &ParticipantContext,
        hash: &str,
        epoch: u64,
    ) -> Result<(), SdkError> {
        let authority = self.query.current_authority(&context.invitation.body.account_anchor)?;
        if object_hash(&authority.publication.record)? != hash
            || authority.publication.record.body.device_set_epoch != epoch
        {
            return Err(SdkError::PairingCode("HeadChanged"));
        }
        let slot = self.db.lock().map_err(|_| SdkError::PairingCode("Busy"))?;
        let db = slot.as_ref().ok_or(SdkError::AccountDbNotUnlocked)?;
        let mut install = super::install_store::read_pending(
            &self.root,
            &self.account_id,
            &context.invitation.body.request_id,
        )?
        .ok_or(SdkError::PairingField("operation_id"))?;
        install.record_hash = Some(hash.into());
        let head = HeadRow {
            account_id: self.account_id.clone(),
            operation_id: context.invitation.body.request_id.clone(),
            invitation_id: Some(context.invitation.body.invitation_id.clone()),
            generation: context.generation,
            kind: "enroll".into(),
            base_record_hash: context.invitation.body.base_record_hash.clone(),
            base_epoch: context.invitation.body.base_epoch,
            publisher_ref: ramflux_protocol::canonical_json_bytes(
                &context.transcript.initiator.device_ref,
            )?,
            candidate: ramflux_protocol::canonical_json_bytes(&authority.publication)?,
            candidate_hash: hash.into(),
            state: "acknowledged".into(),
            ack: Some(ramflux_protocol::canonical_json_bytes(
                &serde_json::json!({"record_hash": hash, "device_set_epoch": epoch}),
            )?),
            recipient_ref: Some(ramflux_protocol::canonical_json_bytes(&install.recipient_ref)?),
            revoked_ref: None,
            created_at: custody::network_now()?,
        };
        custody::verify_pairing_local(
            &install,
            &authority,
            self.vault.as_ref(),
            custody::network_now()?,
        )?;
        db.commit_pairing_head(&head)?;
        super::install_store::write_pending(&self.root, &install)?;
        super::activate_recipient(
            &Installation {
                root: &self.root,
                db,
                vault: self.vault.as_ref(),
                now: custody::network_now()?,
            },
            &install,
            hash,
            self.query.as_ref(),
        )?;
        Ok(())
    }
}

mod full;
pub(crate) use full::FullDataResume;
pub(in crate::custody::pairing) use full::FullDestinationReady;
pub(crate) use full::FullProofSigner;
pub(in crate::custody::pairing) use full::FullTailResume;
pub use full::{
    FullPreparedTransferCandidate, FullRecipientNativeObservation, FullRecipientPublicationQuery,
    FullSourceCandidateObservation, FullSourceNativeObservation, FullSourcePublicationQuery,
    FullSourcePublished, FullSourceRetirementOutcome, FullSourceSubmission, FullTailContext,
    retry_full_source_cleanup,
};

mod enrollment;
