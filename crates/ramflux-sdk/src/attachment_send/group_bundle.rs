// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Private MLS metadata. Native manifests carry the only segment-digest arrays.

use super::codes::{CODE_LAYOUT_INVALID, CODE_MANIFEST_TOO_LARGE, CODE_NOT_GRANTEE, Refusal};
use super::group_preflight::{BUNDLE_MAX, LOCATOR_MAX};
use super::import_job::SourcePin;
use super::meta::MAX_ATTACHMENTS;
use super::metadata::Metadata;
use ramflux_protocol::large_attachment::{
    AttachmentAudience, AttachmentRegistrationReceipt, ContentManifest, MediaAudience,
    MediaManifest, MediaRef, SEGMENT_BYTES,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileDescriptor {
    pub name: String,
    pub mime: String,
    pub metadata: Metadata,
    pub thumbnail: Option<ramflux_protocol::message::Thumbnail>,
    pub signed_manifest: String,
    pub plaintext_digest: String,
    pub key: String,
    pub relay_origin: String,
    pub read_capability: String,
    pub expires_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupMediaBundle {
    pub group_id: String,
    pub post_id: String,
    pub post_epoch: u64,
    pub caption: String,
    pub files: Vec<FileDescriptor>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleObject {
    pub object_id: String,
    pub manifest_hash: String,
    pub key: String,
    pub segment_digest: String,
    pub signed_manifest: String,
    pub plaintext_digest: String,
    pub plaintext_length: u64,
    pub ciphertext_length: u64,
    pub encrypted_segment_bytes: u32,
    pub network_chunk_bytes: u32,
    pub relay_origin: String,
    pub read_capability: String,
    pub read_secret: String,
    pub expires_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Locator {
    pub bundle: BundleObject,
    pub count: usize,
}

pub(crate) struct BoundFile {
    pub media: MediaRef,
    pub capability: Vec<u8>,
    pub read_key: ed25519_dalek::SigningKey,
}

impl GroupMediaBundle {
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        self.check()?;
        let body = Zeroizing::new(serde_json::to_vec(self).map_err(|_| layout())?);
        if body.len() > BUNDLE_MAX {
            return Err(Refusal::new(CODE_MANIFEST_TOO_LARGE));
        }
        Ok(body)
    }

    pub(crate) fn decode(
        body: &[u8],
        group: &str,
        post: &str,
        epoch: u64,
        count: usize,
    ) -> Result<Self, Refusal> {
        if body.len() > BUNDLE_MAX {
            return Err(Refusal::new(CODE_MANIFEST_TOO_LARGE));
        }
        let value: Self = ramflux_protocol::parse_i_json_secret(body).map_err(|_| layout())?;
        value.check()?;
        if value.group_id != group
            || value.post_id != post
            || value.post_epoch != epoch
            || value.files.len() != count
        {
            return Err(layout());
        }
        Ok(value)
    }

    fn check(&self) -> Result<(), Refusal> {
        array::<32>(&self.group_id)?;
        array::<16>(&self.post_id)?;
        if self.files.is_empty()
            || self.files.len() > MAX_ATTACHMENTS
            || self.caption.len() > ramflux_protocol::message::validation::MAX_TEXT_BYTES
        {
            return Err(layout());
        }
        Ok(())
    }
}

impl FileDescriptor {
    /// Checks the signed native manifest and independently pinned registration receipt.
    pub(crate) fn bind(&self, seed: &[u8; 32], pin: &SourcePin<'_>) -> Result<BoundFile, Refusal> {
        self.metadata.validate_for(&self.mime, self.thumbnail.is_some())?;
        super::thumbnail::validate(self.thumbnail.as_ref())?;
        if self.name.is_empty()
            || self.name.len() > 256
            || self.mime.len() > 256
            || self.name.chars().any(char::is_control)
            || self.relay_origin != pin.source
        {
            return Err(layout());
        }
        let bytes = decode(&self.signed_manifest, 1 << 20)?;
        let verified = ContentManifest::decode_signed(&bytes).map_err(|_| layout())?;
        let native = verified.manifest();
        let manifest_hash = native.hash().map_err(|_| layout())?;
        let capability = decode(&self.read_capability, 8192)?;
        let signed =
            AttachmentRegistrationReceipt::signed_grant(&capability).map_err(|_| layout())?;
        let (grant, receipt) = AttachmentRegistrationReceipt::decode_capability(
            &capability,
            pin.source,
            pin.generation,
            pin.public_key,
            signed.grant().issued_at,
        )
        .map_err(|_| Refusal::new(CODE_NOT_GRANTEE))?;
        let key = ed25519_dalek::SigningKey::from_bytes(seed);
        let grant = grant.grant();
        if grant.audience != AttachmentAudience::OpaqueKey(key.verifying_key().to_bytes())
            || grant.owner != native.owner
            || grant.object_id != native.object_id
            || grant.manifest_hash != manifest_hash
            || grant.rights != 15
            || grant.reference_id
                != super::grant_register::reference(native.object_id, grant.grant_id)?
            || self.expires_at > grant.expires_at
            || self.expires_at > receipt.expires_at
            || grant.issued_at > pin.now.saturating_add(5)
        {
            return Err(Refusal::new(CODE_NOT_GRANTEE));
        }
        if self.expires_at <= pin.now {
            return Err(Refusal::new(super::codes::CODE_EXPIRED));
        }
        let (_, ciphertext_length) = native.layout.dimensions().map_err(|_| layout())?;
        let manifest = MediaManifest {
            manifest_id: manifest_hash,
            plaintext_digest: array(&self.plaintext_digest)?,
            plaintext_length: native.layout.plaintext_length,
            ciphertext_length,
            encrypted_segment_bytes: SEGMENT_BYTES,
            network_chunk_bytes: native.layout.network_chunk_bytes,
            segment_digests: native.segment_digests.clone(),
            key_slots: Vec::new(),
            relay_origin: self.relay_origin.clone(),
            read_capability: array::<32>(&self.key)?.to_vec(),
            expires_at: self.expires_at,
            retention_class: "relay_retained.v1".into(),
        };
        let media = MediaRef {
            object_id: ramflux_protocol::encode_base64url(native.object_id),
            manifest_digest: manifest.hash_for(MediaAudience::Group).map_err(|_| layout())?,
            mime_type: self.mime.clone(),
            size: native.layout.plaintext_length,
            file_name: Some(self.name.clone()),
            width: self.metadata.width,
            height: self.metadata.height,
            duration_ms: self.metadata.duration_ms,
            animated: self.metadata.animated,
            voice_note: self.metadata.voice_note,
            waveform: self.metadata.waveform.clone(),
            inline_thumbnail: self.thumbnail.as_ref().map(super::thumbnail::to_canonical),
            key_slots: Vec::new(),
            large_manifest: manifest,
        };
        media.canonical_bytes_for(MediaAudience::Group).map_err(|_| layout())?;
        media.validate_binding_for(&verified, MediaAudience::Group).map_err(|_| layout())?;
        Ok(BoundFile { media, capability, read_key: key })
    }

    /// Verifies the signed `ContentManifest` and structural `SignedGrant` binding of an already
    /// hydrated MLS group file descriptor for reading locally cached ciphertext segments offline
    /// (without failing on expired relay download `expires_at` or requiring a live `SourcePin`).
    pub(crate) fn bind_for_local_cache(&self, seed: &[u8; 32]) -> Result<BoundFile, Refusal> {
        self.metadata.validate_for(&self.mime, self.thumbnail.is_some())?;
        super::thumbnail::validate(self.thumbnail.as_ref())?;
        if self.name.is_empty()
            || self.name.len() > 256
            || self.mime.len() > 256
            || self.name.chars().any(char::is_control)
        {
            return Err(layout());
        }
        let bytes = decode(&self.signed_manifest, 1 << 20)?;
        let verified = ContentManifest::decode_signed(&bytes).map_err(|_| layout())?;
        let native = verified.manifest();
        let manifest_hash = native.hash().map_err(|_| layout())?;
        let capability = decode(&self.read_capability, 8192)?;
        let signed =
            AttachmentRegistrationReceipt::signed_grant(&capability).map_err(|_| layout())?;
        let key = ed25519_dalek::SigningKey::from_bytes(seed);
        let grant = signed.grant();
        if grant.audience != AttachmentAudience::OpaqueKey(key.verifying_key().to_bytes())
            || grant.owner != native.owner
            || grant.object_id != native.object_id
            || grant.manifest_hash != manifest_hash
            || grant.rights != 15
            || grant.reference_id
                != super::grant_register::reference(native.object_id, grant.grant_id)?
            || self.expires_at > grant.expires_at
        {
            return Err(Refusal::new(CODE_NOT_GRANTEE));
        }
        let (_, ciphertext_length) = native.layout.dimensions().map_err(|_| layout())?;
        let manifest = MediaManifest {
            manifest_id: manifest_hash,
            plaintext_digest: array(&self.plaintext_digest)?,
            plaintext_length: native.layout.plaintext_length,
            ciphertext_length,
            encrypted_segment_bytes: SEGMENT_BYTES,
            network_chunk_bytes: native.layout.network_chunk_bytes,
            segment_digests: native.segment_digests.clone(),
            key_slots: Vec::new(),
            relay_origin: self.relay_origin.clone(),
            read_capability: array::<32>(&self.key)?.to_vec(),
            expires_at: self.expires_at,
            retention_class: "relay_retained.v1".into(),
        };
        let media = MediaRef {
            object_id: ramflux_protocol::encode_base64url(native.object_id),
            manifest_digest: manifest.hash_for(MediaAudience::Group).map_err(|_| layout())?,
            mime_type: self.mime.clone(),
            size: native.layout.plaintext_length,
            file_name: Some(self.name.clone()),
            width: self.metadata.width,
            height: self.metadata.height,
            duration_ms: self.metadata.duration_ms,
            animated: self.metadata.animated,
            voice_note: self.metadata.voice_note,
            waveform: self.metadata.waveform.clone(),
            inline_thumbnail: self.thumbnail.as_ref().map(super::thumbnail::to_canonical),
            key_slots: Vec::new(),
            large_manifest: manifest,
        };
        media.canonical_bytes_for(MediaAudience::Group).map_err(|_| layout())?;
        media.validate_binding_for(&verified, MediaAudience::Group).map_err(|_| layout())?;
        Ok(BoundFile { media, capability, read_key: key })
    }
}

impl Locator {
    pub(crate) fn open(&self, pin: &SourcePin<'_>) -> Result<super::import_job::Opened, Refusal> {
        self.check()?;
        let b = &self.bundle;
        let file = FileDescriptor {
            name: "metadata.json".into(),
            mime: "application/json".into(),
            metadata: Metadata::default(),
            thumbnail: None,
            signed_manifest: b.signed_manifest.clone(),
            plaintext_digest: b.plaintext_digest.clone(),
            key: b.key.clone(),
            relay_origin: b.relay_origin.clone(),
            read_capability: b.read_capability.clone(),
            expires_at: b.expires_at,
        };
        let seed = Zeroizing::new(array(&b.read_secret)?);
        let bound = file.bind(&seed, pin)?;
        let m = &bound.media.large_manifest;
        if bound.media.object_id != b.object_id
            || m.manifest_id != array(&b.manifest_hash)?
            || m.plaintext_length != b.plaintext_length
            || m.ciphertext_length != b.ciphertext_length
            || m.segment_digests.as_slice() != [array::<32>(&b.segment_digest)?]
        {
            return Err(layout());
        }
        super::import_job::Opened::group(bound)
    }

    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        self.check()?;
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| layout())?);
        if bytes.len() > LOCATOR_MAX {
            return Err(Refusal::new(CODE_MANIFEST_TOO_LARGE));
        }
        Ok(bytes)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > LOCATOR_MAX {
            return Err(Refusal::new(CODE_MANIFEST_TOO_LARGE));
        }
        let value: Self = ramflux_protocol::parse_i_json_secret(bytes).map_err(|_| layout())?;
        value.check()?;
        Ok(value)
    }

    fn check(&self) -> Result<(), Refusal> {
        let b = &self.bundle;
        if self.count == 0
            || self.count > MAX_ATTACHMENTS
            || b.plaintext_length == 0
            || b.plaintext_length > BUNDLE_MAX as u64
            || b.ciphertext_length != b.plaintext_length.saturating_add(16)
            || b.encrypted_segment_bytes != SEGMENT_BYTES
            || b.network_chunk_bytes != 524_288
        {
            return Err(layout());
        }
        for field in [
            &b.object_id,
            &b.manifest_hash,
            &b.key,
            &b.segment_digest,
            &b.plaintext_digest,
            &b.read_secret,
        ] {
            array::<32>(field)?;
        }
        decode(&b.signed_manifest, 8192)?;
        decode(&b.read_capability, 8192)?;
        Ok(())
    }
}

pub(super) fn array<const N: usize>(text: &str) -> Result<[u8; N], Refusal> {
    decode(text, N)?.try_into().map_err(|_| layout())
}

fn decode(text: &str, cap: usize) -> Result<Vec<u8>, Refusal> {
    if text.len() > cap.saturating_mul(4).saturating_add(2) / 3 {
        return Err(layout());
    }
    let bytes = ramflux_protocol::decode_base64url(text).map_err(|_| layout())?;
    if bytes.len() > cap || ramflux_protocol::encode_base64url(&bytes) != text {
        return Err(layout());
    }
    Ok(bytes)
}

fn layout() -> Refusal {
    Refusal::new(CODE_LAYOUT_INVALID)
}
