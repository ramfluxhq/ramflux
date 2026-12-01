// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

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

    pub(crate) fn retain_authored_sender_origin(
        &self,
        envelope: &ramflux_protocol::Envelope,
        exact: &[u8],
    ) -> Result<(), SdkError> {
        let origin = self.authored_sender_origin(envelope, exact)?;
        let entry = crate::GatewayInboxEntry {
            envelope: envelope.clone(),
            forwarded: false,
            inbox_seq: 0,
            target_delivery_id: envelope.target_delivery_id.clone(),
        };
        let identity = g::Inner::decode(exact)
            .map_err(|_| EvidenceError::OriginCommitmentMismatch)?
            .identity
            .ok_or(EvidenceError::OriginCommitmentMismatch)?;
        self.account_db()?.write_transaction(|| {
            self.capture_generated_original_header(&entry, exact)?;
            self.persist_known_origin(&ramflux_protocol::encode_base64url(&identity.id), &origin)
        })
    }
}
