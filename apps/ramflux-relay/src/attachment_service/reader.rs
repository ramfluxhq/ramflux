// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One source-authoritative reader path for device and opaque-key audiences.

use ed25519_dalek::Signer;
use ramflux_node_core::backend::{AttachmentBackend, BackendSegment};
use ramflux_node_core::{AttachmentLedgerError, AttachmentOwner, AttachmentReplayProof};
use ramflux_protocol::attachment_wire::{AttachmentReadOperation, AttachmentReaderProof};
use ramflux_protocol::large_attachment::{
    AttachmentAudience, AttachmentRegistrationReceipt, AttachmentToken, ContentManifest,
    QualifiedOwner, ReaderOperation, RequesterPop, VerifiedScopedGrant,
};

use super::{
    AttachmentService, CODE_LAYOUT, CODE_NOT_GRANTEE, CODE_UNAVAILABLE, ScopedGrantRegistry,
    ServedReply, ledger_code, ok, refuse, replay_code,
};

pub(super) struct ReadRequest<'a> {
    pub operation: AttachmentReadOperation,
    pub capability: &'a [u8],
    pub object: &'a [u8],
    pub manifest: &'a [u8],
    pub index: u64,
    pub offset: u64,
    pub length: u64,
    pub proof: Option<&'a AttachmentReaderProof>,
}

impl AttachmentService {
    pub(super) fn read(
        &self,
        registry: &ScopedGrantRegistry,
        requester: Option<&QualifiedOwner>,
        request: &ReadRequest<'_>,
        now: u64,
    ) -> ServedReply {
        let (Ok(object), Ok(manifest)) = (request.object.try_into(), request.manifest.try_into())
        else {
            return refuse(CODE_LAYOUT).into();
        };
        let operation = ReaderOperation {
            capability: request.capability,
            object_id: &object,
            manifest_hash: &manifest,
            right: request.operation.right(),
            index: request.index,
            offset: request.offset,
            length: request.length,
        };
        if operation.hash().is_err() {
            return refuse(CODE_LAYOUT).into();
        }
        let key = self.signer.verifying_key().to_bytes();
        let Ok((grant, receipt)) = AttachmentRegistrationReceipt::decode_capability(
            request.capability,
            &self.source,
            self.generation,
            &key,
            now,
        ) else {
            return refuse(CODE_NOT_GRANTEE).into();
        };
        let g = grant.grant();
        if g.object_id != object || g.manifest_hash != manifest {
            return refuse(CODE_LAYOUT).into();
        }
        let proof = match authenticate(
            requester,
            &grant,
            &operation,
            request.proof,
            now,
            receipt.expires_at,
        ) {
            Ok(proof) => proof,
            Err(code) => return refuse(code).into(),
        };
        let lease = match registry.admit_operation_after_authentication(
            &grant,
            operation.right,
            &proof,
            now,
        ) {
            Ok(lease) => lease,
            Err(error) => return replay_code(&error).into(),
        };
        let bytes =
            lease.publish(now, || self.reader_output(registry, &grant, request, &receipt, now));
        match bytes {
            Ok(bytes) => ServedReply { frame: ok(bytes), lease: Some(lease) },
            Err(error) => ledger_code(&error).into(),
        }
    }

    fn reader_output(
        &self,
        registry: &ScopedGrantRegistry,
        grant: &VerifiedScopedGrant,
        request: &ReadRequest<'_>,
        receipt: &AttachmentRegistrationReceipt,
        now: u64,
    ) -> Result<Vec<u8>, AttachmentLedgerError> {
        let segment = segment(registry, grant, request.index)?;
        if matches!(
            request.operation,
            AttachmentReadOperation::Get | AttachmentReadOperation::Renew
        ) && request.offset.checked_add(request.length).is_none_or(|end| end > segment.length())
        {
            return Err(AttachmentLedgerError::Invalid);
        }
        match request.operation {
            AttachmentReadOperation::Get => {
                let mut output = Vec::new();
                self.backend
                    .read_range(&segment, request.offset, request.length, &mut output)
                    .map_err(|_| AttachmentLedgerError::State)?;
                Ok(output)
            }
            AttachmentReadOperation::Head => serde_json::to_vec(&serde_json::json!({
                "index": request.index, "ciphertext_length": segment.length(),
                "expires_at": receipt.expires_at, "manifest_hash":
                    ramflux_protocol::encode_base64url(grant.grant().manifest_hash),
            }))
            .map_err(|_| AttachmentLedgerError::State),
            AttachmentReadOperation::Missing => {
                let status =
                    self.backend.checkpoint(&segment).map_err(|_| AttachmentLedgerError::State)?;
                serde_json::to_vec(&serde_json::json!({
                    "index": request.index, "missing": !status.committed,
                    "received_bitmap": status.received,
                }))
                .map_err(|_| AttachmentLedgerError::State)
            }
            AttachmentReadOperation::Renew => self.reader_token(grant, receipt, request, now),
        }
    }

    fn reader_token(
        &self,
        grant: &VerifiedScopedGrant,
        receipt: &AttachmentRegistrationReceipt,
        request: &ReadRequest<'_>,
        now: u64,
    ) -> Result<Vec<u8>, AttachmentLedgerError> {
        let g = grant.grant();
        let token = AttachmentToken {
            target_hash: ReaderOperation {
                capability: request.capability,
                object_id: &g.object_id,
                manifest_hash: &g.manifest_hash,
                right: 1,
                index: request.index,
                offset: request.offset,
                length: request.length,
            }
            .hash()
            .map_err(|_| AttachmentLedgerError::Invalid)?,
            grant_hash: g.hash().map_err(|_| AttachmentLedgerError::Invalid)?,
            grant_epoch: g.epoch,
            source_authority: self.source.clone(),
            authority_generation: self.generation,
            requester_digest: g
                .audience
                .requester_digest()
                .map_err(|_| AttachmentLedgerError::Invalid)?,
            rights: g.rights & 1,
            token_issuer: self.source.clone(),
            issued_at: now,
            expires_at: now
                .checked_add(300)
                .ok_or(AttachmentLedgerError::Invalid)?
                .min(g.expires_at)
                .min(receipt.expires_at),
        };
        let signature = self
            .signer
            .sign(&token.signing_bytes().map_err(|_| AttachmentLedgerError::Invalid)?)
            .to_bytes();
        token
            .signed_bytes(&self.signer.verifying_key().to_bytes(), &signature)
            .map_err(|_| AttachmentLedgerError::Invalid)
    }
}

fn authenticate(
    requester: Option<&QualifiedOwner>,
    grant: &VerifiedScopedGrant,
    operation: &ReaderOperation<'_>,
    wire: Option<&AttachmentReaderProof>,
    now: u64,
    expires_at: u64,
) -> Result<AttachmentReplayProof, &'static str> {
    match &grant.grant().audience {
        AttachmentAudience::Device(device) if requester != Some(device) => {
            return Err(CODE_NOT_GRANTEE);
        }
        AttachmentAudience::OpaqueKey(_) if requester.is_some() => return Err(CODE_NOT_GRANTEE),
        _ => {}
    }
    if let Some(wire) = wire {
        let proof = RequesterPop::decode(&wire.proof.0).map_err(|_| CODE_LAYOUT)?;
        let signature = wire.signature.0.as_slice().try_into().map_err(|_| CODE_LAYOUT)?;
        operation
            .verify(&grant.grant().audience, &proof, signature, now, expires_at)
            .map_err(|_| CODE_NOT_GRANTEE)?;
        return Ok(AttachmentReplayProof {
            nonce: proof.nonce,
            issued_at: proof.issued_at,
            expires_at: proof.expires_at,
        });
    }
    if matches!(grant.grant().audience, AttachmentAudience::OpaqueKey(_)) {
        return Err(CODE_NOT_GRANTEE);
    }
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| CODE_UNAVAILABLE)?;
    Ok(AttachmentReplayProof {
        nonce,
        issued_at: now,
        expires_at: now.checked_add(30).ok_or(CODE_LAYOUT)?.min(expires_at),
    })
}

fn segment(
    registry: &ScopedGrantRegistry,
    grant: &VerifiedScopedGrant,
    index: u64,
) -> Result<BackendSegment, AttachmentLedgerError> {
    let g = grant.grant();
    let row = registry.lookup(&g.grant_id)?.ok_or(AttachmentLedgerError::State)?;
    let owner = AttachmentOwner::from_authenticated_session(&g.owner.account_anchor)?;
    let record = registry.ledger_reservation(&owner, &row.upload_id)?;
    let generation = record.committed_generation.ok_or(AttachmentLedgerError::State)?;
    let native = ContentManifest::decode_signed(&record.manifest_bytes)
        .map_err(|_| AttachmentLedgerError::State)?;
    let index = u32::try_from(index).map_err(|_| AttachmentLedgerError::Invalid)?;
    BackendSegment::from_manifest(&native, generation, index)
        .map_err(|_| AttachmentLedgerError::Invalid)
}
