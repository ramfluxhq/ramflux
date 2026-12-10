// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Group publication reuses native owner upload, grants and retirement.

use super::codes::{CODE_LAYOUT_INVALID, CODE_SEAL_FAILED, Refusal};
pub(crate) use super::grant_register::Planned;
use super::group_bundle::{BundleObject, FileDescriptor, Locator};
use super::import_job::SourcePin;
use super::meta::{Intent, Phase, Recipient, Row};
use super::{AuthorityPin, PublishInput, Store};
use crate::{SdkError, bus::state::LocalBusAccountState};
use ramflux_protocol::large_attachment::{
    AttachmentAudience, AttachmentRegistrationReceipt, MediaAudience,
};

pub(crate) struct Job {
    pub store: Store,
    pub plane: std::sync::Arc<dyn super::Plane>,
    pub owner: ramflux_protocol::large_attachment::QualifiedOwner,
    pub key: ed25519_dalek::SigningKey,
    pub pin: AuthorityPin,
    caption: String,
    journal: super::upload::JournalSink,
}

impl Job {
    pub(crate) fn bind_prepares(
        &self,
        group: &[u8; 32],
        prepares: &[String],
    ) -> Result<(), Refusal> {
        super::group_fence::bind(
            self.store.account_id(),
            group,
            self.journal.fence().ok_or_else(layout)?,
            prepares,
        )
    }
    pub(crate) fn capture(
        account: &LocalBusAccountState,
        id: &str,
        caption: &str,
        group: &[u8; 32],
    ) -> Result<(Self, tokio::sync::mpsc::Receiver<super::upload::JournalCall>), SdkError> {
        if !super::bus::flag(&account.client)? {
            return Err(Refusal::new(super::codes::CODE_DISABLED).into());
        }
        let (mut job, calls) = Self::capture_authority(account, id, caption)?;
        job.journal = job.journal.with_fence(super::group_fence::register(id, group)?);
        Ok((job, calls))
    }

    pub(super) fn capture_cleanup(
        account: &LocalBusAccountState,
        id: &str,
    ) -> Result<Self, SdkError> {
        Self::capture_authority(account, id, "").map(|(job, _)| job)
    }

    fn capture_authority(
        account: &LocalBusAccountState,
        id: &str,
        caption: &str,
    ) -> Result<(Self, tokio::sync::mpsc::Receiver<super::upload::JournalCall>), SdkError> {
        let pin = super::authority(&account.client)?;
        let branch = account.client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let owner = ramflux_protocol::large_attachment::QualifiedOwner {
            account_anchor: account.client.own_account_anchor()?,
            device_id: branch.device_id.clone(),
            device_epoch: branch.device_epoch,
            signing_public_key: branch.signing_key.verifying_key().to_bytes(),
            home_node_id: pin.home.clone(),
        };
        let (journal, calls) = super::upload::JournalSink::channel();
        let job = Self {
            store: super::open_store(&account.client, id)?,
            plane: super::plane_for(account)?,
            owner,
            key: branch.signing_key.clone(),
            pin,
            caption: caption.to_owned(),
            journal,
        };
        Ok((job, calls))
    }

    pub(crate) fn input(&self) -> Result<PublishInput<'_>, Refusal> {
        Ok(PublishInput {
            media_audience: MediaAudience::Group,
            store: &self.store,
            plane: self.plane.as_ref(),
            owner: &self.owner,
            owner_key: &self.key,
            targets: &[],
            audience: &self.pin.source,
            authority_generation: self.pin.generation,
            source: &self.pin.source,
            now: super::unix_now().map_err(|_| layout())?,
            caption: &self.caption,
            journal: &self.journal,
        })
    }
}

pub(crate) fn preflight(job: &Job, rows: &[Row]) -> Result<(), Refusal> {
    super::group_preflight::measure(rows, &job.owner, &job.pin.source, &job.caption)
}

pub(crate) fn remember_owned(
    db: &ramflux_storage::AccountDb,
    job: &Job,
    rows: &[Row],
    bundle: &super::group_bundle::GroupMediaBundle,
    seed: &[u8; 32],
) -> Result<(), SdkError> {
    if bundle.files.len() != rows.len() {
        return Err(layout().into());
    }
    for (file, row) in bundle.files.iter().zip(rows) {
        let media = file
            .bind(
                seed,
                &SourcePin {
                    source: &job.pin.source,
                    generation: job.pin.generation,
                    public_key: &job.pin.public_key,
                    now: super::unix_now()?,
                },
            )?
            .media;
        super::group_journal::remember_owned(db, &bundle.group_id, &row.prepare_id, &media)?;
    }
    Ok(())
}

pub(crate) struct MetadataBudget {
    _held: super::budget::MemoryPermit<'static>,
}
pub(crate) fn metadata_budget() -> Result<MetadataBudget, Refusal> {
    Ok(MetadataBudget { _held: super::budget::memory(4 << 20)? })
}

pub(crate) fn plan(
    input: &PublishInput<'_>,
    row: &Row,
    read_public: [u8; 32],
) -> Result<Planned, Refusal> {
    input.journal.check_active()?;
    if input.media_audience != MediaAudience::Group {
        return Err(layout());
    }
    super::grant_register::plan(super::grant_register::GrantInput {
        owner: input.owner,
        key: input.owner_key,
        object: row.object_id.ok_or(layout())?,
        manifest: row.manifest_hash.ok_or(layout())?,
        audience: AttachmentAudience::OpaqueKey(read_public),
        now: input.now,
        expires_at: row.hard_deadline,
    })
}

pub(crate) fn register(
    input: &PublishInput<'_>,
    row: &Row,
    planned: &Planned,
) -> Result<Vec<u8>, Refusal> {
    input.journal.check_active()?;
    let manifest = input.store.read_named_bounded(&row.prepare_id, "manifest.bin", 1 << 20)?;
    super::grant_register::register(
        input.plane,
        &row.upload_id.ok_or(layout())?,
        &manifest,
        &planned.signed_grant,
    )
}

pub(crate) fn descriptor(
    input: &PublishInput<'_>,
    row: &Row,
    planned: &Planned,
    seed: &[u8; 32],
    pin: &AuthorityPin,
) -> Result<FileDescriptor, Refusal> {
    let capability = planned.capability.as_deref().ok_or(Refusal::new(CODE_SEAL_FAILED))?;
    let (_, receipt) = AttachmentRegistrationReceipt::decode_capability(
        capability,
        &pin.source,
        pin.generation,
        &pin.public_key,
        input.now,
    )
    .map_err(|_| layout())?;
    let native = input.store.read_named_bounded(&row.prepare_id, "manifest.bin", 1 << 20)?;
    let (key, object) = input.store.open_secret(row)?;
    if row.object_id != Some(object) {
        return Err(layout());
    }
    let file = FileDescriptor {
        name: row.file_name.clone(),
        mime: row.mime.clone(),
        metadata: row.metadata.clone(),
        thumbnail: row.thumbnail.clone(),
        signed_manifest: b64(&native),
        plaintext_digest: b64(row.plaintext_digest.ok_or(layout())?),
        key: b64(*key),
        relay_origin: pin.source.clone(),
        read_capability: b64(capability),
        expires_at: receipt.expires_at.min(row.hard_deadline),
    };
    let bound = file.bind(
        seed,
        &SourcePin {
            source: &pin.source,
            generation: pin.generation,
            public_key: &pin.public_key,
            now: input.now,
        },
    )?;
    if bound.media.object_id != b64(object)
        || Some(bound.media.large_manifest.manifest_id) != row.manifest_hash
        || bound.media.large_manifest.segment_digests != row.segment_digests
    {
        return Err(layout());
    }
    Ok(file)
}

pub(crate) fn begin_metadata(
    store: &Store,
    group: &str,
    operation: &str,
    bytes: &[u8],
    now: u64,
) -> Result<Row, Refusal> {
    store.begin_group_metadata(
        Intent {
            account: store.account_id(),
            operation_id: operation,
            recipient: Recipient::Group { group_id: group.to_owned() },
            file_name: "metadata.json",
            mime: "application/json",
        },
        bytes,
        now,
    )
}

pub(crate) fn abandon_metadata(job: &Job, row: &Row) -> Result<(), Refusal> {
    if row.snapshot_kind != super::meta::SnapshotKind::GroupBundle {
        return Err(layout());
    }
    abandon_upload(job, row)
}

pub(crate) fn abandon_upload(job: &Job, row: &Row) -> Result<(), Refusal> {
    if let (Some(upload), Some(object)) = (row.upload_id, row.object_id) {
        super::publish::retire(&job.input()?, upload, object)?;
    }
    Ok(())
}

pub(crate) fn locator(
    descriptor: &FileDescriptor,
    row: &Row,
    seed: &[u8; 32],
    count: usize,
) -> Result<Locator, Refusal> {
    let length = row.plaintext_length.ok_or(layout())?;
    let [segment] = row.segment_digests.as_slice() else {
        return Err(layout());
    };
    let locator = Locator {
        count,
        bundle: BundleObject {
            object_id: b64(row.object_id.ok_or(layout())?),
            manifest_hash: b64(row.manifest_hash.ok_or(layout())?),
            key: descriptor.key.clone(),
            segment_digest: b64(segment),
            signed_manifest: descriptor.signed_manifest.clone(),
            plaintext_digest: descriptor.plaintext_digest.clone(),
            plaintext_length: length,
            ciphertext_length: length.checked_add(16).ok_or(layout())?,
            encrypted_segment_bytes: 4_194_304,
            network_chunk_bytes: 524_288,
            relay_origin: descriptor.relay_origin.clone(),
            read_capability: descriptor.read_capability.clone(),
            read_secret: b64(seed),
            expires_at: descriptor.expires_at,
        },
    };
    locator.encode()?;
    Ok(locator)
}

pub(crate) fn bind_before_post(
    account: &LocalBusAccountState,
    pin: &AuthorityPin,
    message: &str,
    rows: &[Row],
    grants: &[Planned],
) -> Result<(), SdkError> {
    if rows.len() != grants.len() {
        return Err(layout().into());
    }
    let mut native = Vec::with_capacity(rows.len());
    for (row, grant) in rows.iter().zip(grants) {
        if grant.capability.is_none() && grant.expired(super::unix_now()?)? {
            continue;
        }
        native.push(super::retire::NativeSent {
            prepare_id: &row.prepare_id,
            object_id: row.object_id.ok_or(layout())?,
            manifest_hash: row.manifest_hash.ok_or(layout())?,
            capability: grant.capability.as_deref().ok_or(layout())?,
        });
    }
    let custody = account.gateway_config.custody.as_ref().ok_or(SdkError::NetworkingPending)?;
    super::retire::with_client_ctx(&account.client, custody, |ctx| {
        super::retire::bind_native_message(
            ctx,
            message,
            &native,
            &super::retire::Source {
                authority: &pin.source,
                generation: pin.generation,
                public_key: &pin.public_key,
            },
            super::unix_now()?,
        )
    })
}

pub(crate) fn admit(store: &Store, rows: &[Row]) -> Result<(), Refusal> {
    for row in rows {
        let current = store.load(&row.prepare_id)?;
        if matches!(current.phase, Phase::Committed | Phase::Granted | Phase::Admitted) {
            let admitted = store.mark(current, Phase::Admitted)?;
            store.remove_admitted_plaintext(&admitted)?;
        } else {
            return Err(layout());
        }
    }
    Ok(())
}

pub(crate) async fn retire_attempt(
    account: &LocalBusAccountState,
    pin: &AuthorityPin,
    plane: std::sync::Arc<dyn super::Plane>,
    message: &str,
) -> Result<bool, SdkError> {
    let custody = account.gateway_config.custody.as_ref().ok_or(SdkError::NetworkingPending)?;
    super::retire::with_client_ctx(&account.client, custody, |ctx| {
        super::retire::begin_native_retirement(ctx, message, super::unix_now()?)
    })?;
    super::hooks::deliver_pending(account, plane, pin).await?;
    super::retire::with_client_ctx(&account.client, custody, |ctx| {
        super::retire::native_retired(ctx, message)
    })
}

fn b64(bytes: impl AsRef<[u8]>) -> String {
    ramflux_protocol::encode_base64url(bytes)
}
fn layout() -> Refusal {
    Refusal::new(CODE_LAYOUT_INVALID)
}
