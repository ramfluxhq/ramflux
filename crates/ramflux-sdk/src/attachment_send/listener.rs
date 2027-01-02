// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Test listener. Owner admission, registration, and ranged read use the relay ledger.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::SigningKey;
use ramflux_node_core::backend::AttachmentBackend;
use ramflux_node_core::{
    AttachmentAuthority, AttachmentLedgerError, AttachmentPolicy, AttachmentReplayProof,
    OwnerAdmission, OwnerAdmissionError, RelayRedbStore,
};
use ramflux_protocol::large_attachment::{
    AttachmentRegistrationReceipt, AttachmentRetirement, ContentManifest, OwnerAttachmentOperation,
    QualifiedOwner, ScopedAttachmentGrant,
};

use super::codes::{
    CODE_AUTHORITY_UNAVAILABLE, CODE_EXPIRED, CODE_NOT_GRANTEE, CODE_QUOTA_EXCEEDED,
    CODE_UPLOAD_REJECTED, Refusal,
};
use super::plane::{OwnerCall, Plane, ReadCall, RegisterCall, RetireCall};

pub(crate) const NOW: u64 = 2_000_000_000;

pub(crate) struct Listener {
    registry: ramflux_node_core::ScopedGrantRegistry,
    backend: ramflux_node_core::backend::LocalAttachmentBackend,
    requester: QualifiedOwner,
    authority: SigningKey,
    now: u64,
    reserves: AtomicU64,
    owner_calls: AtomicU64,
    registers: AtomicU64,
    reads: AtomicU64,
    retires: AtomicU64,
    unreachable: std::sync::atomic::AtomicBool,
    reader: Mutex<QualifiedOwner>,
    manifests: Mutex<HashMap<[u8; 32], Vec<u8>>>,
}

impl Listener {
    pub(super) fn open(dir: &Path, requester: QualifiedOwner) -> Result<Self, String> {
        // owner_wire::submit signs each operation with the live clock (30 s proof window, #621).
        // Pin this thread's clock to the ledger clock so the fixture's owner proofs verify.
        #[cfg(test)]
        crate::time::FixedClock::advance_to(i64::try_from(NOW).unwrap_or(i64::MAX));
        Self::open_at(dir, requester, NOW)
    }

    /// A listener whose ledger clock is `now`, for callers whose account clock is the real one.
    pub(crate) fn open_at(dir: &Path, requester: QualifiedOwner, now: u64) -> Result<Self, String> {
        let store =
            RelayRedbStore::open(dir.join("relay.redb")).map_err(|error| error.to_string())?;
        let authority = SigningKey::from_bytes(&[77; 32]);
        let registry = store
            .attachment_ledger(AttachmentPolicy::default())
            .map_err(|error| error.to_string())?
            .scoped_grants(AttachmentAuthority {
                source: "node-a".into(),
                generation: 4,
                signing_public_key: authority.verifying_key().to_bytes(),
            })
            .map_err(|error| error.to_string())?;
        let backend = store
            .local_attachment_backend([1; 32], dir.join("objects"))
            .map_err(|error| error.to_string())?;
        Ok(Self {
            registry,
            backend,
            reader: Mutex::new(requester.clone()),
            requester,
            authority,
            now,
            reserves: AtomicU64::new(0),
            owner_calls: AtomicU64::new(0),
            registers: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            retires: AtomicU64::new(0),
            unreachable: std::sync::atomic::AtomicBool::new(false),
            manifests: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn set_reader(&self, reader: QualifiedOwner) {
        *self.reader.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = reader;
    }

    pub(super) fn reserves(&self) -> u64 {
        self.reserves.load(Ordering::Relaxed)
    }

    /// Every owner operation that reached the relay ledger.
    pub(super) fn owner_calls(&self) -> u64 {
        self.owner_calls.load(Ordering::Relaxed)
    }

    /// Every registration call that reached the relay ledger, repeated ones included.
    pub(super) fn registers(&self) -> u64 {
        self.registers.load(Ordering::Relaxed)
    }

    pub(super) fn retires(&self) -> u64 {
        self.retires.load(Ordering::Relaxed)
    }

    /// Simulates a relay that cannot be reached; later calls succeed again after `false`.
    pub(super) fn set_unreachable(&self, down: bool) {
        self.unreachable.store(down, Ordering::Relaxed);
    }

    pub(super) fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }

    fn now(&self) -> u64 {
        self.now
    }
}

impl Plane for Listener {
    fn authority(&self) -> Result<Vec<u8>, Refusal> {
        if self.unreachable.load(Ordering::Relaxed) {
            return Err(Refusal::new(CODE_AUTHORITY_UNAVAILABLE));
        }
        serde_json::to_vec(&ramflux_protocol::attachment_wire::AttachmentAuthorityReply {
            source: "node-a".into(),
            generation: 4,
            signing_public_key: ramflux_protocol::encode_base64url(
                self.authority.verifying_key().to_bytes(),
            ),
            home_node_id: "node-a".into(),
        })
        .map_err(|_| Refusal::new(CODE_AUTHORITY_UNAVAILABLE))
    }

    fn upload_status(
        &self,
        query: &super::plane::UploadQuery,
    ) -> Result<ramflux_protocol::attachment_wire::AttachmentUploadStatus, Refusal> {
        self.registry
            .checkpoint_after_authentication(
                &self.requester,
                &ramflux_node_core::AttachmentCheckpoint {
                    upload_id: query.upload_id,
                    object_id: query.object_id,
                    manifest_hash: query.manifest_hash,
                    payload_generation: query.payload_generation,
                    index: query.index,
                },
                &self.backend,
                self.now(),
            )
            .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))
    }
    fn owner(&self, call: &OwnerCall<'_>) -> Result<Vec<u8>, Refusal> {
        self.owner_calls.fetch_add(1, Ordering::Relaxed);
        if OwnerAttachmentOperation::decode(call.operation).is_ok_and(|op| op.op == 9) {
            self.reserves.fetch_add(1, Ordering::Relaxed);
        }
        let admitted = self.registry.admit_owner_operation_after_authentication(
            &OwnerAdmission {
                operation: call.operation,
                body: call.body,
                proof: call.proof,
                proof_signature: call.signature,
                requester: &self.requester,
                now: self.now(),
            },
            &self.backend,
        );
        match admitted {
            Ok(bytes) => Ok(bytes),
            Err(OwnerAdmissionError::Ledger(AttachmentLedgerError::AccountQuotaExceeded {
                ..
            })) => Err(Refusal::new(CODE_QUOTA_EXCEEDED)),
            Err(OwnerAdmissionError::Ledger(AttachmentLedgerError::Expired)) => {
                Err(Refusal::new(CODE_EXPIRED))
            }
            Err(_) => Err(Refusal::new(CODE_UPLOAD_REJECTED)),
        }
    }

    fn register(&self, call: &RegisterCall<'_>) -> Result<Vec<u8>, Refusal> {
        self.registers.fetch_add(1, Ordering::Relaxed);
        let native = ContentManifest::decode_signed(call.manifest)
            .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        let grant = ScopedAttachmentGrant::decode_signed(call.grant)
            .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        let registered = self
            .registry
            .register_attested(&ramflux_node_core::AttestedRegistration {
                requester: &self.requester,
                upload_id: call.upload_id,
                native: &native,
                grant: &grant,
                signer: &self.authority,
                now: self.now(),
            })
            .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        let raw = ramflux_protocol::decode_base64url(&registered.capability)
            .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        self.manifests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(native.manifest().object_id, call.manifest.to_vec());
        Ok(raw)
    }

    fn read(&self, call: &ReadCall<'_>) -> Result<Vec<u8>, Refusal> {
        if self.unreachable.load(Ordering::Relaxed) {
            return Err(Refusal::new(CODE_AUTHORITY_UNAVAILABLE));
        }
        let key = self.authority.verifying_key().to_bytes();
        let (grant, _) = AttachmentRegistrationReceipt::decode_capability(
            call.capability,
            "node-a",
            4,
            &key,
            self.now(),
        )
        .map_err(|_| Refusal::new(CODE_NOT_GRANTEE))?;
        let reader = self.reader.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        let proof = AttachmentReplayProof {
            nonce,
            issued_at: self.now(),
            expires_at: self.now().saturating_add(30),
        };
        match self.registry.admit_reader_after_authentication(
            &reader,
            &grant,
            call.operation.right(),
            &proof,
            self.now(),
        ) {
            Ok(_) => {}
            Err(ramflux_node_core::AttachmentReplayError::Ledger(
                ramflux_node_core::AttachmentLedgerError::State,
            )) if matches!(
                call.operation,
                ramflux_protocol::attachment_wire::AttachmentReadOperation::Head
            ) =>
            {
                return Err(Refusal::new(super::codes::CODE_ATTACHMENT_DELETED));
            }
            Err(_) => return Err(Refusal::new(CODE_NOT_GRANTEE)),
        }
        if matches!(
            call.operation,
            ramflux_protocol::attachment_wire::AttachmentReadOperation::Head
        ) {
            return Ok(b"{}".to_vec());
        }
        let stored = self
            .manifests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(call.object_id)
            .cloned()
            .ok_or(Refusal::new(CODE_UPLOAD_REJECTED))?;
        let native = ContentManifest::decode_signed(&stored)
            .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        let index = u32::try_from(call.index).map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        let spec = ramflux_node_core::backend::BackendSegment::from_manifest(&native, 1, index)
            .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        let mut output = Vec::new();
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.backend
            .read_range(&spec, call.offset, call.length, &mut output)
            .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        Ok(output)
    }

    fn retire(&self, call: &RetireCall<'_>) -> Result<Vec<u8>, Refusal> {
        if self.unreachable.load(Ordering::Relaxed) {
            return Err(Refusal::new(CODE_AUTHORITY_UNAVAILABLE));
        }
        let signed = AttachmentRetirement::verify(
            call.retirement,
            call.signature,
            &self.requester.signing_public_key,
        )
        .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        let outcome = self
            .registry
            .retire_attested(&self.requester, &signed, self.now())
            .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        self.retires.fetch_add(1, Ordering::Relaxed);
        let retired = matches!(outcome, ramflux_node_core::RetirementOutcome::Retired);
        let erased = retired
            && self
                .registry
                .erase_unreferenced(&signed.request().grant_id, &self.backend)
                .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))?;
        serde_json::to_vec(&serde_json::json!({
            "state": if retired { "retired" } else { "pending" },
            "object_erased": erased,
        }))
        .map_err(|_| Refusal::new(CODE_UPLOAD_REJECTED))
    }
}
