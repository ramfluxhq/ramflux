// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Retain actual sender evidence before the original seal can be retired.
use super::{RamfluxClient, SdkError, generated_transport, send_cache};
use crate::client::raw_inner_origin::RetainedOrigin;
use prost::Message as _;
use ramflux_protocol::message::{self as g, original_header::EvidenceError};

impl RamfluxClient {
    pub(crate) fn authored_sender_origin(
        &self,
        envelope: &ramflux_protocol::Envelope,
        exact: &[u8],
    ) -> Result<RetainedOrigin, SdkError> {
        let bad = EvidenceError::OriginCommitmentMismatch;
        let parsed = g::validation::scan_inner(exact).map_err(|_| bad)?;
        if !matches!(parsed.kind, 1 | 3) {
            return Err(bad.into());
        }
        let inner = g::Inner::decode(exact).map_err(|_| bad)?;
        let identity = inner.identity.as_ref().ok_or(bad)?;
        let author = identity.author.as_ref().ok_or(bad)?;
        let owned = self.owned_device_identity()?;
        if author.account_anchor != owned.root_commitment()
            || author.device_id != owned.device_id()
            || envelope.schema != g::outer::CANDIDATE_ENVELOPE_SCHEMA
        {
            return Err(bad.into());
        }
        let packet = super::decode(envelope)?;
        let ciphertext = &packet.ciphertext.ciphertext;
        let header = crate::mls::channel::outer_header(ciphertext)?;
        let binding = send_cache::Binding::new(exact, &header.group_id, header.epoch)?
            .ok_or(EvidenceError::OriginEvidenceMissing)?;
        let shared = binding.load_origin(self)?.ok_or(EvidenceError::OriginEvidenceMissing)?;
        if shared.message != *ciphertext || shared.epoch != header.epoch {
            return Err(bad.into());
        }
        let opening = shared.opening.ok_or(EvidenceError::OriginEvidenceMissing)?;
        let authority = self
            .current_custody_evidence(owned.root_commitment(), crate::custody::network_now()?)?
            .ok_or(EvidenceError::OriginEvidenceMissing)?;
        let manifest = ramflux_protocol::custody::CustodyManifest {
            publication: authority.publication,
            custodian_publication: authority.custodian_publication,
            devices: Vec::new(),
        };
        let origin = RetainedOrigin {
            evidence: g::HistoryOriginEvidence {
                canonical_sender_envelope: ramflux_protocol::sender_origin_evidence(envelope)?,
                source_authority: Some(g::NativeCustodyManifest {
                    canonical: ramflux_protocol::canonical_json_bytes(&manifest)?,
                }),
                report_opening: opening.to_vec(),
            },
            reported_inner: Vec::new(),
            routing: generated_transport::generated_plaintext(exact)?.routing,
        };
        origin.verify(identity, exact)?;
        Ok(origin)
    }

    /// Retain the original sender evidence of an authored Message or Edit in the transaction of
    /// its seal, owned by the message that erasure removes.
    pub(crate) fn retain_authored_sender_origin(
        &self,
        envelope: &ramflux_protocol::Envelope,
        exact: &[u8],
    ) -> Result<(), SdkError> {
        let origin = self.authored_sender_origin(envelope, exact)?;
        let inner = g::Inner::decode(exact).map_err(|_| EvidenceError::OriginCommitmentMismatch)?;
        let identity = inner.identity.ok_or(EvidenceError::OriginCommitmentMismatch)?;
        let event = ramflux_protocol::encode_base64url(&identity.id);
        if inner.kind == 3 {
            let target = g::Edit::decode(inner.body.as_slice())
                .map_err(|_| EvidenceError::EditTargetMismatch)?
                .target
                .ok_or(EvidenceError::EditTargetMismatch)?;
            let owner = ramflux_protocol::encode_base64url(&target.id);
            let db = self.account_db()?;
            return db.write_transaction(|| {
                db.persist_message_actor_state(
                    &owner,
                    &format!("{EDIT_PROOF}{event}"),
                    &origin.evidence,
                )?;
                Ok(())
            });
        }
        let entry = crate::GatewayInboxEntry {
            envelope: envelope.clone(),
            forwarded: false,
            inbox_seq: 0,
            target_delivery_id: envelope.target_delivery_id.clone(),
        };
        self.account_db()?.write_transaction(|| {
            self.capture_generated_original_header(&entry, exact)?;
            self.persist_known_origin(&event, &origin)
        })
    }

    /// The proof sealed with an authored Edit, read before applying the Edit retires the target's
    /// owned state. `None` for an Edit that was never sealed here.
    pub(crate) fn authored_edit_evidence(
        &self,
        edit_event: &[u8],
    ) -> Result<Option<g::HistoryOriginEvidence>, SdkError> {
        let event = ramflux_protocol::encode_base64url(edit_event);
        Ok(self
            .account_db()?
            .load_actor_state::<g::HistoryOriginEvidence>(&format!("{EDIT_PROOF}{event}"))?)
    }

    /// Make an accepted authored Edit the target's current-edit evidence, so enrollment history
    /// carries the edit with its original header.
    pub(crate) fn promote_authored_edit_evidence(
        &self,
        target: &str,
        exact_inner: &[u8],
        source_evidence: g::HistoryOriginEvidence,
    ) -> Result<(), SdkError> {
        let original = self
            .account_db()?
            .load_actor_state::<crate::client::generated_history::OriginalHeader>(&format!(
                "routed/original-header/{target}"
            ))?
            .ok_or(EvidenceError::OriginEvidenceMissing)?;
        let item = g::HistoryItem {
            exact_inner: exact_inner.to_vec(),
            source_evidence: Some(source_evidence),
            exact_original_identity: original.exact_identity,
            original_metadata_evidence: Some(original.evidence),
            tombstone: None,
        };
        self.verify_generated_edited_history_item(&item)?;
        self.store_generated_edited_evidence(target, &item)
    }
}

impl RamfluxClient {
    /// Make an applied peer Edit the target's current-edit evidence from the sender envelope it
    /// arrived in, so enrollment history can carry the edited Message with its original header.
    pub(crate) fn retain_received_edit_evidence(
        &self,
        opened: &super::Opened,
        entry: &crate::GatewayInboxEntry,
        exact: &[u8],
        identity: Option<&g::EventIdentity>,
    ) -> Result<(), SdkError> {
        let Some(origin) = self.capture_retained_origin(opened, entry)? else {
            return Ok(());
        };
        let identity = identity.ok_or(EvidenceError::OriginCommitmentMismatch)?;
        origin.verify(identity, exact)?;
        let inner = g::Inner::decode(exact).map_err(|_| EvidenceError::OriginCommitmentMismatch)?;
        let target = g::Edit::decode(inner.body.as_slice())
            .map_err(|_| EvidenceError::EditTargetMismatch)?
            .target
            .ok_or(EvidenceError::EditTargetMismatch)?;
        self.promote_authored_edit_evidence(
            &ramflux_protocol::encode_base64url(&target.id),
            exact,
            origin.evidence,
        )
    }
}

const EDIT_PROOF: &str = "routed/authored-edit-proof/";
