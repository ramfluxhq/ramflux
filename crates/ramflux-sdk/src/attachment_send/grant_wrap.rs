// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One MLS-protected file key; per-target entries contain only relay access grants.
//! Every step is durable and idempotent: the grant ids and signed bytes are written before the
//! first registration, a retry registers the same id, and a finished wrap is never redone.

use ed25519_dalek::SigningKey;
use prost::Message as _;
use ramflux_protocol::large_attachment::{
    MediaKeySlot, MediaManifest, MediaRef, QualifiedDevice, QualifiedOwner, SEGMENT_BYTES,
    SegmentLayout,
};
use ramflux_protocol::message::outer::{MAX_INNER_BYTES, MAX_UNPADDED_PLAINTEXT_BYTES};

use super::codes::{CODE_LAYOUT_INVALID, CODE_MANIFEST_TOO_LARGE, CODE_SEAL_FAILED, Refusal};
use super::meta::{GrantRecord, Row};
use super::plane::Plane;
use super::preflight;
use super::store::Store;
use super::targets::MediaDevice;

const NETWORK_CHUNK: u32 = 524_288;
const GRANTS: &str = "grants.json";
const MEDIA: &str = "media.bin";
const INNER: &str = "inner.bin";
// Match the account retirement association budget; historical grants can outnumber
// the 64 current media entries after roster changes during an interrupted wrap.
const MAX_GRANT_RECORDS: usize = 4096;

pub(crate) struct WrapInput<'a> {
    pub store: &'a Store,
    pub plane: &'a dyn Plane,
    pub row: &'a Row,
    pub owner: &'a QualifiedOwner,
    pub owner_key: &'a SigningKey,
    pub targets: &'a [MediaDevice],
    pub manifest: &'a [u8],
    pub relay_hash: [u8; 32],
    pub source: &'a str,
    pub now: u64,
    pub caption: &'a str,
}

#[derive(Debug)]
pub(crate) struct Wrapped {
    pub media: ramflux_protocol::message::MediaRef,
    /// Grants of devices that stopped being targets before the Inner was built. They are in
    /// no entry and the caller retires them.
    pub excluded: Vec<GrantRecord>,
}

/// # Errors
/// Returns a stable refusal when a grant, the Inner, or the group frame does not fit.
pub(crate) fn wrap(input: &WrapInput<'_>) -> Result<Wrapped, Refusal> {
    // A dropped async waiter must not let a second wrapper overwrite the first plan.
    let _wrap = wrap_lock(input.store, &input.row.prepare_id)?;
    let mut grants = load(input.store, &input.row.prepare_id)?;
    live(input)?;
    if let Ok(stored) = input.store.read_named(&input.row.prepare_id, MEDIA) {
        input.store.read_named(&input.row.prepare_id, INNER)?;
        let media = ramflux_protocol::message::MediaRef::decode(stored.as_slice())
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        let excluded = grants.into_iter().filter(|grant| grant.excluded).collect();
        return Ok(Wrapped { media, excluded });
    }
    let file_key = {
        let _guard = input.store.lock_row(&input.row.prepare_id)?;
        live(input)?;
        let secret = input.store.open_secret(input.row)?;
        plan(input, &mut grants, secret.1)?;
        // Cancel sees either this entire durable plan or a fence that prevents the plan.
        save(input.store, &input.row.prepare_id, &grants)?;
        secret.0
    };
    for index in 0..grants.len() {
        live(input)?;
        if grants.get(index).ok_or(Refusal::new(CODE_SEAL_FAILED))?.excluded {
            continue;
        }
        if grants.get(index).ok_or(Refusal::new(CODE_SEAL_FAILED))?.capability.is_none() {
            register(input, grants.get_mut(index).ok_or(Refusal::new(CODE_SEAL_FAILED))?)?;
            save(input.store, &input.row.prepare_id, &grants)?;
        }
        if grants.get(index).ok_or(Refusal::new(CODE_SEAL_FAILED))?.slot.is_none() {
            let grant = grants.get(index).ok_or(Refusal::new(CODE_SEAL_FAILED))?;
            let target = input
                .targets
                .iter()
                .find(|target| same_device(grant, target))
                .ok_or(Refusal::new(CODE_SEAL_FAILED))?;
            let slot = one_grant(target, grants.get(index).ok_or(Refusal::new(CODE_SEAL_FAILED))?)?;
            grants.get_mut(index).ok_or(Refusal::new(CODE_SEAL_FAILED))?.slot =
                Some(prost_slot(&slot).encode_to_vec());
            save(input.store, &input.row.prepare_id, &grants)?;
        }
    }
    let slots = ordered_slots(input.targets, &grants)?;
    let reference = media_ref(input, slots, &file_key)?;
    let prost_media = preflight::to_prost(&reference);
    let inner = ramflux_protocol::message::Message {
        text: input.caption.to_owned(),
        media: vec![prost_media.clone()],
        ..Default::default()
    }
    .encode_to_vec();
    if inner.len() > MAX_INNER_BYTES
        || inner.len().saturating_add(36) > MAX_UNPADDED_PLAINTEXT_BYTES
    {
        return Err(Refusal::new(CODE_MANIFEST_TOO_LARGE));
    }
    {
        let _guard = input.store.lock_row(&input.row.prepare_id)?;
        live(input)?;
        input.store.write_named(&input.row.prepare_id, MEDIA, &prost_media.encode_to_vec())?;
        input.store.write_named(&input.row.prepare_id, INNER, &inner)?;
    }
    let excluded = grants.into_iter().filter(|grant| grant.excluded).collect();
    Ok(Wrapped { media: prost_media, excluded })
}

fn wrap_lock(store: &Store, prepare: &str) -> Result<std::fs::File, Refusal> {
    let file =
        crate::platform::fs::open_owner_only_no_follow(&store.dir(prepare).join("wrap.lock"))
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    crate::platform::fs::try_lock_exclusive(&file)
        .map_err(|_| Refusal::new(super::codes::CODE_UPLOAD_REJECTED))?;
    Ok(file)
}

fn live(input: &WrapInput<'_>) -> Result<(), Refusal> {
    let row = input.store.load(&input.row.prepare_id)?;
    super::retire::barrier_prepare(&row, input.row.generation)
}

/// The grants this prepare has recorded, registered or not.
/// # Errors
/// Returns `seal_failed` when the file is unreadable.
pub(crate) fn load(store: &Store, prepare_id: &str) -> Result<Vec<GrantRecord>, Refusal> {
    match std::fs::read(store.dir(prepare_id).join(GRANTS)) {
        Ok(bytes) => {
            let grants: Vec<GrantRecord> =
                serde_json::from_slice(&bytes).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
            if grants.len() > MAX_GRANT_RECORDS {
                return Err(Refusal::new(CODE_LAYOUT_INVALID));
            }
            Ok(grants)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(Refusal::new(CODE_SEAL_FAILED)),
    }
}

/// # Errors
/// Returns `seal_failed` when the file cannot be written durably.
pub(crate) fn save(store: &Store, prepare_id: &str, grants: &[GrantRecord]) -> Result<(), Refusal> {
    let bytes = serde_json::to_vec(grants).map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
    store.write_named(prepare_id, GRANTS, &bytes)
}

/// Decodes the retained media reference of a finished wrap, if any.
/// # Errors
/// Returns `seal_failed` when the stored bytes do not decode.
pub(crate) fn stored_media(
    store: &Store,
    prepare_id: &str,
) -> Result<Option<ramflux_protocol::message::MediaRef>, Refusal> {
    match store.read_named(prepare_id, MEDIA) {
        Ok(bytes) => ramflux_protocol::message::MediaRef::decode(bytes.as_slice())
            .map(Some)
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED)),
        Err(_) => Ok(None),
    }
}

/// Marks a recorded grant as no longer part of the roster. The grant is kept so it can be retired.
fn plan(
    input: &WrapInput<'_>,
    grants: &mut Vec<GrantRecord>,
    object_id: [u8; 32],
) -> Result<(), Refusal> {
    for grant in grants.iter_mut() {
        grant.excluded = !input.targets.iter().any(|target| same_device(grant, target));
    }
    for target in input.targets {
        if grants.iter().any(|grant| same_device(grant, target)) {
            continue;
        }
        if grants.len() >= MAX_GRANT_RECORDS {
            return Err(Refusal::new(super::codes::CODE_RECIPIENT_LIMIT));
        }
        grants.push(new_grant(input, target, object_id)?);
    }
    Ok(())
}

fn new_grant(
    input: &WrapInput<'_>,
    target: &MediaDevice,
    object_id: [u8; 32],
) -> Result<GrantRecord, Refusal> {
    let planned = super::grant_register::plan(super::grant_register::GrantInput {
        owner: input.owner,
        key: input.owner_key,
        object: object_id,
        manifest: input.relay_hash,
        audience: grantee(target)?.into(),
        now: input.now,
        expires_at: input.row.hard_deadline,
    })?;
    Ok(GrantRecord {
        account_anchor: target.account_anchor.clone(),
        device_id: target.device_id.clone(),
        device_epoch: target.device_epoch,
        grant_id: planned.grant_id,
        reference_id: planned.reference_id,
        signed_grant: planned.signed_grant,
        capability: planned.capability,
        slot: None,
        excluded: false,
    })
}

fn register(input: &WrapInput<'_>, grant: &mut GrantRecord) -> Result<(), Refusal> {
    let upload = input.row.upload_id.ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    let capability =
        super::grant_register::register(input.plane, &upload, input.manifest, &grant.signed_grant)?;
    grant.capability = Some(capability);
    Ok(())
}

fn one_grant(target: &MediaDevice, grant: &GrantRecord) -> Result<MediaKeySlot, Refusal> {
    let capability = grant.capability.clone().ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    Ok(MediaKeySlot {
        recipient: QualifiedDevice {
            account_anchor: target.account_anchor.clone(),
            device_id: target.device_id.clone(),
            device_epoch: target.device_epoch,
        },
        encrypted_key: Vec::new(),
        format: 2,
        grant_id: grant.grant_id.to_vec(),
        read_capability: capability,
    })
}

fn ordered_slots(
    targets: &[MediaDevice],
    grants: &[GrantRecord],
) -> Result<Vec<MediaKeySlot>, Refusal> {
    let mut slots = Vec::with_capacity(targets.len());
    for target in targets {
        let record = grants
            .iter()
            .find(|grant| !grant.excluded && same_device(grant, target))
            .ok_or(Refusal::new(CODE_SEAL_FAILED))?;
        let bytes = record.slot.as_deref().ok_or(Refusal::new(CODE_SEAL_FAILED))?;
        let slot = ramflux_protocol::message::MediaKeySlot::decode(bytes)
            .map_err(|_| Refusal::new(CODE_SEAL_FAILED))?;
        slots.push(from_prost_slot(&slot)?);
    }
    Ok(slots)
}

fn prost_slot(slot: &MediaKeySlot) -> ramflux_protocol::message::MediaKeySlot {
    ramflux_protocol::message::MediaKeySlot {
        recipient: Some(ramflux_protocol::message::QualifiedDevice {
            account_anchor: slot.recipient.account_anchor.clone(),
            device_id: slot.recipient.device_id.clone(),
            device_epoch: slot.recipient.device_epoch,
        }),
        encrypted_key: slot.encrypted_key.clone(),
        format: slot.format,
        grant_id: slot.grant_id.clone(),
        read_capability: slot.read_capability.clone(),
    }
}

fn from_prost_slot(
    slot: &ramflux_protocol::message::MediaKeySlot,
) -> Result<MediaKeySlot, Refusal> {
    let recipient = slot.recipient.as_ref().ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    Ok(MediaKeySlot {
        recipient: QualifiedDevice {
            account_anchor: recipient.account_anchor.clone(),
            device_id: recipient.device_id.clone(),
            device_epoch: recipient.device_epoch,
        },
        encrypted_key: slot.encrypted_key.clone(),
        format: slot.format,
        grant_id: slot.grant_id.clone(),
        read_capability: slot.read_capability.clone(),
    })
}

fn same_device(grant: &GrantRecord, target: &MediaDevice) -> bool {
    grant.account_anchor == target.account_anchor
        && grant.device_id == target.device_id
        && grant.device_epoch == target.device_epoch
}

fn media_ref(
    input: &WrapInput<'_>,
    slots: Vec<MediaKeySlot>,
    file_key: &[u8; 32],
) -> Result<MediaRef, Refusal> {
    preflight::manifest_capability(file_key)?;
    let length = input.row.plaintext_length.ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    let layout = SegmentLayout { plaintext_length: length, network_chunk_bytes: NETWORK_CHUNK };
    let (_, cipher) = layout.dimensions().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let digest_bytes = input.row.plaintext_digest.ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    let large = MediaManifest {
        manifest_id: input.relay_hash,
        plaintext_digest: digest_bytes,
        plaintext_length: length,
        ciphertext_length: cipher,
        encrypted_segment_bytes: SEGMENT_BYTES,
        network_chunk_bytes: NETWORK_CHUNK,
        segment_digests: input.row.segment_digests.clone(),
        key_slots: slots.clone(),
        relay_origin: input.source.to_owned(),
        read_capability: file_key.to_vec(),
        expires_at: input.row.hard_deadline,
        retention_class: "relay_retained.v1".into(),
    };
    let manifest_digest = large.hash().map_err(|_| Refusal::new(CODE_MANIFEST_TOO_LARGE))?;
    let reference = MediaRef {
        mime_type: input.row.mime.clone(),
        file_name: Some(input.row.file_name.clone()),
        width: input.row.metadata.width,
        height: input.row.metadata.height,
        duration_ms: input.row.metadata.duration_ms,
        animated: input.row.metadata.animated,
        voice_note: input.row.metadata.voice_note,
        waveform: input.row.metadata.waveform.clone(),
        inline_thumbnail: input.row.thumbnail.as_ref().map(super::thumbnail::to_canonical),
        object_id: ramflux_protocol::encode_base64url(
            input.row.object_id.ok_or(Refusal::new(CODE_SEAL_FAILED))?,
        ),
        manifest_digest,
        size: length,
        key_slots: slots,
        large_manifest: large,
    };
    reference.canonical_bytes().map_err(|_| Refusal::new(CODE_MANIFEST_TOO_LARGE))?;
    Ok(reference)
}

fn grantee(target: &MediaDevice) -> Result<QualifiedOwner, Refusal> {
    let signing_public_key =
        ramflux_crypto::custody::HybridVerifyingKey::from_bytes(&target.signing_public)
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?
            .ed25519_bytes();
    Ok(QualifiedOwner {
        account_anchor: target.account_anchor.clone(),
        device_id: target.device_id.clone(),
        device_epoch: target.device_epoch,
        signing_public_key,
        home_node_id: target.home_node_id.clone(),
    })
}
