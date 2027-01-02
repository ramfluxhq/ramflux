// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable cancellation intents, independent of completed media wrapping and source availability.

use ramflux_protocol::large_attachment::ScopedAttachmentGrant;
use ramflux_storage::{NativeGrantAssociation, ObjectReferenceAdmission, ObjectReferenceOwner};
use serde_json::json;

use super::{FileRecord, GrantRow, MessageRecord, RetireCtx, Source};
use crate::attachment_retirement::AttachmentRetirementOutbox;
use crate::attachment_send::{CODE_LAYOUT_INVALID, Refusal, Row, grant_wrap, send_reconcile};
use crate::{RamfluxClient, SdkError};

const PENDING: &str = "attachment-cancel-pending/";

/// Persist before wiping anything, including when the source authority cannot be loaded.
pub(crate) fn request(client: &RamfluxClient, row: &Row, generation: u64) -> Result<(), SdkError> {
    if row.account != client.account_db()?.local_account_id {
        return Err(Refusal::new(super::super::codes::CODE_NOT_OWNER).into());
    }
    if row.generation != generation {
        return Err(Refusal::new(super::CODE_STALE_GENERATION).into());
    }
    let db = client.account_db()?;
    db.write_transaction(|| {
        let key = format!("{PENDING}{}", row.prepare_id);
        let limit = (u64::from(crate::bus::dispatch::conversation_journal::LIMIT)
            * u64::try_from(super::super::MAX_ATTACHMENTS)
                .map_err(|_| SdkError::ReplayMismatch)?)
        .max(65_536);
        if !db.actor_state_exists(&key)? && db.actor_state_usage(PENDING)?.0 >= limit {
            return Err(Refusal::new(super::super::codes::CODE_QUOTA_EXCEEDED).into());
        }
        db.persist_actor_state(&key, &true)?;
        send_reconcile::cancel_prepare(client, &row.prepare_id)
    })
}

/// Queue every pre-persisted signed grant, including a lost registration response. These
/// intents authorize retirement only; no source receipt or read authority is fabricated.
pub(crate) fn queue(
    ctx: &RetireCtx<'_>,
    prepare_id: &str,
    source: &Source<'_>,
    now: u64,
) -> Result<(), SdkError> {
    let row = ctx.store.load(prepare_id)?;
    // Recovery can see an intent whose caller crashed before saving Cleaning. Fence
    // under the same row lock as planning before taking the final grant snapshot.
    let row = ctx.store.cancel(prepare_id, row.generation)?;
    let grants = grant_wrap::load(ctx.store, prepare_id)?;
    for stored in grants {
        queue_grant(ctx, &row, &stored, source, now)?;
    }
    // A crash before this removal replays the same reference/outbox work, never new grant IDs.
    ctx.db.remove_actor_state(&format!("{PENDING}{prepare_id}"))?;
    Ok(())
}

fn queue_grant(
    ctx: &RetireCtx<'_>,
    row: &Row,
    stored: &crate::attachment_send::meta::GrantRecord,
    source: &Source<'_>,
    now: u64,
) -> Result<(), SdkError> {
    let grant = ScopedAttachmentGrant::decode_signed(&stored.signed_grant)
        .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    let g = grant.grant();
    if g.grant_id != stored.grant_id
        || g.reference_id != stored.reference_id
        || Some(g.object_id) != row.object_id
        || Some(g.manifest_hash) != row.manifest_hash
        || g.owner.account_anchor != ctx.account.record().body.account_anchor
    {
        return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
    }
    if now >= g.expires_at.saturating_add(5) {
        return Ok(());
    }
    let existing = ctx.db.native_reference_message(&g.reference_id)?;
    let message = existing
        .clone()
        .or_else(|| row.message_id.clone())
        .unwrap_or_else(|| format!("unadmitted:{}", row.prepare_id));
    let object = super::encode_hex(&g.object_id);
    let manifest = super::encode_hex(&g.manifest_hash);
    let reference = super::reference_hash(&message, &object, &manifest)?;
    let mut record = super::load_record(ctx.db, &message)?.unwrap_or_else(|| MessageRecord {
        message_id: message.clone(),
        revoked: false,
        files: Vec::new(),
    });
    if record
        .files
        .iter()
        .flat_map(|file| &file.grants)
        .any(|row| row.grant_id == super::encode_hex(&g.grant_id) && row.retired)
    {
        return Ok(());
    }
    if existing.is_none() {
        ctx.db.register_object_reference(
            ObjectReferenceAdmission::FreshMessage,
            &ObjectReferenceOwner {
                reference_hash: &reference,
                wire_id: &object,
                manifest_hash: &manifest,
                selector: &object,
                message_id: &message,
                reference: &json!({}),
                metadata: &json!({}),
            },
        )?;
        ctx.db.bind_native_grant(
            &message,
            &reference,
            &NativeGrantAssociation {
                grant: grant.clone(),
                source_authority: source.authority.into(),
                authority_generation: source.generation,
            },
        )?;
    }
    remember(&mut record, &row.prepare_id, &object, &reference, g);
    super::save_record(ctx.db, &record)?;
    AttachmentRetirementOutbox::new(ctx.db, ctx.index, ctx.account)?.begin(
        &g.reference_id,
        ctx.vault,
        now,
    )?;
    Ok(())
}

fn remember(
    record: &mut MessageRecord,
    prepare: &str,
    object: &str,
    reference: &str,
    grant: &ramflux_protocol::large_attachment::ScopedAttachmentGrant,
) {
    if !record.files.iter().any(|file| file.prepare_id == prepare) {
        record.files.push(FileRecord {
            prepare_id: prepare.into(),
            object_id: object.into(),
            reference_hash: reference.into(),
            grants: Vec::new(),
            erased: false,
            preserve_payload: false,
        });
    }
    if let Some(file) = record.files.iter_mut().find(|file| file.prepare_id == prepare) {
        let id = super::encode_hex(&grant.grant_id);
        if !file.grants.iter().any(|row| row.grant_id == id) {
            file.grants.push(GrantRow {
                grant_id: id,
                reference_id: super::encode_hex(&grant.reference_id),
                retired: false,
                expires_at: grant.expires_at,
            });
        }
    }
}

/// One bounded recovery page. A missing authority leaves the marker and all grant material intact.
pub(crate) fn resume(ctx: &RetireCtx<'_>, source: &Source<'_>, now: u64) -> Result<(), SdkError> {
    for key in ctx.db.actor_state_key_page(PENDING, 64)? {
        let prepare = key.strip_prefix(PENDING).ok_or(SdkError::ReplayMismatch)?;
        if let Err(error) = queue(ctx, prepare, source, now) {
            tracing::warn!(%error, "cancelled attachment retirement remains pending");
        }
    }
    Ok(())
}

pub(crate) fn state(
    ctx: &RetireCtx<'_>,
    prepare: &str,
    now: u64,
) -> Result<&'static str, SdkError> {
    let row = ctx.store.load(prepare)?;
    if now >= row.hard_deadline.saturating_add(5) {
        return Ok("expired");
    }
    if ctx.db.actor_state_exists(&format!("{PENDING}{prepare}"))? {
        return Ok("retirement_pending");
    }
    let grants = grant_wrap::load(ctx.store, prepare)?;
    if grants.is_empty() {
        return Ok("not_registered");
    }
    let mut expired = false;
    for grant in grants {
        let decoded = ScopedAttachmentGrant::decode_signed(&grant.signed_grant)
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
        if now >= decoded.grant().expires_at.saturating_add(5) {
            expired = true;
            continue;
        }
        let Some(message) = ctx.db.native_reference_message(&grant.reference_id)? else {
            return Ok("retirement_pending");
        };
        let Some(record) = super::load_record(ctx.db, &message)? else {
            return Ok("retirement_pending");
        };
        if !record
            .files
            .iter()
            .flat_map(|file| &file.grants)
            .any(|row| row.grant_id == super::encode_hex(&grant.grant_id) && row.retired)
        {
            return Ok("retirement_pending");
        }
    }
    Ok(if expired { "expired" } else { "retired" })
}
