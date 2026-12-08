// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The single native grant producer and registration path for both audiences.

use super::codes::{CODE_EXPIRED, CODE_LAYOUT_INVALID, CODE_SEAL_FAILED, Refusal};
use super::plane::{self, Plane, RegisterCall};
use ed25519_dalek::{Signer, SigningKey};
use ramflux_protocol::large_attachment::{
    AttachmentAudience, QualifiedOwner, ScopedAttachmentGrant, digest,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Planned {
    pub grant_id: [u8; 32],
    pub reference_id: [u8; 32],
    pub signed_grant: Vec<u8>,
    pub capability: Option<Vec<u8>>,
}

impl Planned {
    pub(crate) fn expired(&self, now: u64) -> Result<bool, Refusal> {
        let signed = ScopedAttachmentGrant::decode_signed(&self.signed_grant)
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        Ok(now >= signed.grant().expires_at)
    }
}

pub(super) struct GrantInput<'a> {
    pub owner: &'a QualifiedOwner,
    pub key: &'a SigningKey,
    pub object: [u8; 32],
    pub manifest: [u8; 32],
    pub audience: AttachmentAudience,
    pub now: u64,
    pub expires_at: u64,
}

pub(super) fn plan(input: GrantInput<'_>) -> Result<Planned, Refusal> {
    if input.expires_at <= input.now.saturating_add(60) {
        return Err(Refusal::new(CODE_EXPIRED));
    }
    let mut grant_id = [0_u8; 32];
    getrandom::fill(&mut grant_id).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    let reference_id = reference(input.object, grant_id)?;
    let grant = ScopedAttachmentGrant {
        grant_id,
        reference_id,
        object_id: input.object,
        manifest_hash: input.manifest,
        owner: input.owner.clone(),
        audience: input.audience,
        epoch: 1,
        rights: 15,
        issued_at: input.now,
        expires_at: input.expires_at,
    };
    let signature = input
        .key
        .sign(&grant.signing_bytes().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?)
        .to_bytes();
    let signed_grant =
        grant.signed_bytes(&signature).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    Ok(Planned { grant_id, reference_id, signed_grant, capability: None })
}

pub(super) fn register(
    plane: &dyn Plane,
    upload: &[u8; 32],
    manifest: &[u8],
    signed_grant: &[u8],
) -> Result<Vec<u8>, Refusal> {
    let call = RegisterCall { upload_id: upload, manifest, grant: signed_grant };
    plane::register_ready(&call)?;
    let capability = plane.register(&call)?;
    if capability.is_empty() || capability.len() > 8192 {
        return Err(Refusal::new(CODE_LAYOUT_INVALID));
    }
    Ok(capability)
}

pub(super) fn reference(object: [u8; 32], grant: [u8; 32]) -> Result<[u8; 32], Refusal> {
    let mut material = Vec::with_capacity(64);
    material.extend_from_slice(&object);
    material.extend_from_slice(&grant);
    digest("ramflux.attachment.reference.v1", &material)
        .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))
}
