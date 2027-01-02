// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Retirement end to end: bind registered grants to the sent message, revoke with a durable
//! tombstone before any wipe, deliver per-grant retirements through the source plane, and
//! report `relay_erased` only after every grant is retired and the source erased the bytes.
//! Retiring one grant never touches another recipient's grant.

// The bind, sweep and subset entry points are called from the send path in
// bus/dispatch/attachment_prepare.rs and from account unlock; remove this once both callers land.
#![cfg_attr(
    not(test),
    allow(dead_code, reason = "bind/sweep/subset callers are wired by the send path")
)]

use ramflux_protocol::large_attachment::AttachmentRegistrationReceipt;
use ramflux_protocol::message::MediaRef;
use ramflux_storage::{AccountDb, AccountIndex, ObjectReferenceAdmission, ObjectReferenceOwner};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::SdkError;
use crate::attachment_retirement::{
    AttachmentRetirementOutbox, RetirementDeliveryStatus, RetirementSource,
};
use crate::bus::state::LocalBusAccountState;
use crate::custody::{BornAccount, PrimaryVault};

use super::codes::{
    CODE_ATTACHMENT_DELETED, CODE_CANCELLED, CODE_LAYOUT_INVALID, CODE_NOT_OWNER,
    CODE_RETIREMENT_PENDING, CODE_STALE_GENERATION, Refusal,
};
use super::handles::{self, RETIREMENT, TOMBSTONE};
use super::meta::{Phase, Row};
use super::owner_wire::{decode_hex, encode_hex};
use super::plane::{Plane, RetireCall};
use super::store::Store;

pub(crate) mod cancelled;

/// Per-message record of what was bound and what the source has retired.
const GRANTS: &str = "attachment-grants";
const INNER: &str = "attachment-inner";
const DELETE_PENDING: &str = "attachment-delete/";

/// Captures an authorized everyone-delete in the caller's write transaction, before
/// message erasure can discard its ownership. Recipients have no locally owned grants.
/// The separate queue survives message cleanup and is completed after commit.
pub(crate) fn request_delete(db: &AccountDb, message_id: &str, now: u64) -> Result<(), SdkError> {
    fence_deleted(db, message_id, now)?;
    let Some(mut record) = load_record(db, message_id)? else { return Ok(()) };
    if !record.revoked {
        record.revoked = true;
        save_record(db, &record)?;
        db.persist_client_record(RETIREMENT, message_id, &json!({ "relay_erased": false }))?;
        db.persist_actor_state(&format!("{DELETE_PENDING}{message_id}"), &true)?;
    }
    Ok(())
}

/// Invalidates this device's imports without retiring another recipient's grants.
pub(crate) fn fence_deleted(db: &AccountDb, message_id: &str, now: u64) -> Result<(), SdkError> {
    db.persist_client_record(TOMBSTONE, message_id, &json!({ "revoked_at": now }))?;
    handles::fence_message(message_id);
    super::offline_cache::purge_cached_imports_for_message_db(db, message_id);
    if load_record(db, message_id)?.is_some_and(|record| !record.revoked) {
        db.persist_actor_state(&format!("{DELETE_PENDING}{message_id}"), &false)?;
    }
    Ok(())
}

/// Finishes one bounded page of committed deletion intents. Signing or cleanup failure
/// leaves the marker durable; removing it happens only after every retirement is queued.
pub(crate) fn resume_deletes(ctx: &RetireCtx<'_>, now: u64) -> Result<(), SdkError> {
    for key in ctx.db.actor_state_key_page(DELETE_PENDING, 64)? {
        let message_id = key.strip_prefix(DELETE_PENDING).ok_or(SdkError::ReplayMismatch)?;
        if ctx.db.load_actor_state::<bool>(&key)?.ok_or(SdkError::ReplayMismatch)? {
            revoke_local(ctx, message_id, now)?;
        } else if let Some(record) = load_record(ctx.db, message_id)? {
            for file in &record.files {
                release_local(ctx.store, &file.prepare_id)?;
            }
        }
        ctx.db.remove_actor_state(&key)?;
    }
    Ok(())
}

/// The pinned source authority a capability and a retirement must name.
pub(crate) struct Source<'a> {
    pub authority: &'a str,
    pub generation: u64,
    pub public_key: &'a [u8; 32],
}

/// One prepared file of a message: its prepare and the media entry that carries every grant.
pub(crate) struct Sent<'a> {
    pub prepare_id: &'a str,
    pub media: &'a MediaRef,
}

/// A native object grant; group callers carry no invented device key slots.
pub(super) struct NativeSent<'a> {
    pub prepare_id: &'a str,
    pub object_id: [u8; 32],
    pub manifest_hash: [u8; 32],
    pub capability: &'a [u8],
}

struct BoundInput<'a> {
    prepare_id: &'a str,
    object_hex: String,
    relay_hex: String,
    capabilities: Vec<&'a [u8]>,
    preserve_payload: bool,
}

pub(super) fn bind_native_message(
    ctx: &RetireCtx<'_>,
    message_id: &str,
    files: &[NativeSent<'_>],
    source: &Source<'_>,
    now: u64,
) -> Result<(), SdkError> {
    if let Some(record) = load_record(ctx.db, message_id)? {
        for sent in files {
            let signed = AttachmentRegistrationReceipt::signed_grant(sent.capability)
                .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
            if signed.grant().object_id != sent.object_id
                || signed.grant().manifest_hash != sent.manifest_hash
                || !matches!(
                    signed.grant().audience,
                    ramflux_protocol::large_attachment::AttachmentAudience::OpaqueKey(_)
                )
            {
                return Err(SdkError::ReplayMismatch);
            }
            let id = encode_hex(&signed.grant().grant_id);
            let expected_reference = reference_hash(
                message_id,
                &encode_hex(&sent.object_id),
                &encode_hex(&sent.manifest_hash),
            )?;
            if !record.files.iter().any(|file| {
                file.preserve_payload
                    && file.prepare_id == sent.prepare_id
                    && file.object_id == encode_hex(&sent.object_id)
                    && file.reference_hash == expected_reference
                    && file.grants.iter().any(|grant| grant.grant_id == id)
            }) {
                return Err(SdkError::ReplayMismatch);
            }
        }
        return Ok(());
    }
    let inputs: Vec<_> = files
        .iter()
        .map(|file| BoundInput {
            prepare_id: file.prepare_id,
            object_hex: encode_hex(&file.object_id),
            relay_hex: encode_hex(&file.manifest_hash),
            capabilities: vec![file.capability],
            preserve_payload: true,
        })
        .collect();
    bind_inputs(ctx, message_id, &inputs, source, now, None).map(|_| ())
}

/// Retire an audience generation without destroying files reused by its successor.
pub(super) fn begin_native_retirement(
    ctx: &RetireCtx<'_>,
    message: &str,
    now: u64,
) -> Result<(), SdkError> {
    let record = load_record(ctx.db, message)?.ok_or(SdkError::ReplayMismatch)?;
    if record.files.iter().any(|file| !file.preserve_payload) {
        return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
    }
    begin_all(ctx, &record, None, now)?;
    Ok(())
}

pub(super) fn native_retired(ctx: &RetireCtx<'_>, message: &str) -> Result<bool, SdkError> {
    let record = load_record(ctx.db, message)?.ok_or(SdkError::ReplayMismatch)?;
    let now = super::unix_now()?;
    Ok(record
        .files
        .iter()
        .all(|file| file.grants.iter().all(|grant| grant.retired || now >= grant.expires_at)))
}

/// The grants to retire before admission: `only` names a subset of the files' grants.
pub(crate) struct Subset<'a> {
    pub message_id: &'a str,
    pub files: &'a [Sent<'a>],
    pub only: &'a [[u8; 32]],
}

/// Everything retirement needs from the account.
pub(crate) struct RetireCtx<'a> {
    pub db: &'a AccountDb,
    pub index: &'a AccountIndex,
    pub account: &'a BornAccount,
    pub vault: &'a dyn PrimaryVault,
    pub store: &'a Store,
}

/// What one delivery pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Delivery {
    pub retired: usize,
    pub pending: usize,
    pub unreachable: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MessageRecord {
    message_id: String,
    revoked: bool,
    files: Vec<FileRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FileRecord {
    prepare_id: String,
    object_id: String,
    reference_hash: String,
    grants: Vec<GrantRow>,
    erased: bool,
    preserve_payload: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GrantRow {
    grant_id: String,
    reference_id: String,
    retired: bool,
    expires_at: u64,
}

#[derive(Deserialize)]
struct RetireReply {
    state: String,
    #[serde(default)]
    object_erased: bool,
}

/// Builds the context from a live bus account.
/// # Errors
/// Returns an error when custody, the account database or the index is not available.
pub(crate) fn with_ctx<T>(
    account: &LocalBusAccountState,
    action: impl FnOnce(&RetireCtx<'_>) -> Result<T, SdkError>,
) -> Result<T, SdkError> {
    let custody = account.gateway_config.custody.as_ref().ok_or(SdkError::NetworkingPending)?;
    with_client_ctx(&account.client, custody, action)
}

/// As [`with_ctx`], for code that holds the client and the custody config but no bus account.
/// # Errors
/// Returns an error when custody, the account database or the index is not available.
pub(crate) fn with_client_ctx<T>(
    client: &crate::RamfluxClient,
    custody: &crate::gateway::GatewayCustodyConfig,
    action: impl FnOnce(&RetireCtx<'_>) -> Result<T, SdkError>,
) -> Result<T, SdkError> {
    let born = crate::custody::load_account(
        &custody.account_root,
        &custody.account_id,
        crate::custody::network_now()?,
    )?;
    let store = super::open_store(client, &custody.account_id)?;
    action(&RetireCtx {
        db: client.account_db()?,
        index: client.account_index()?,
        account: &born,
        vault: custody.vault.as_ref(),
        store: &store,
    })
}

/// Binds every grant of the message to its object reference and the retirement outbox.
/// Call after all grants are registered and wrapped and BEFORE any envelope is admitted.
/// Idempotent for the same message.
/// # Errors
/// Refuses a capability that does not decode against `source`, a foreign owner, or storage failure.
pub(crate) fn bind_message(
    ctx: &RetireCtx<'_>,
    message_id: &str,
    files: &[Sent<'_>],
    source: &Source<'_>,
    now: u64,
) -> Result<(), SdkError> {
    bind(ctx, message_id, files, source, now, None).map(|_| ())
}

/// Signs and delivers retirements for `only`, a subset of a prepare's grants, for devices that
/// stopped being targets before the message was admitted. The message is not tombstoned.
/// # Errors
/// As [`bind_message`], plus signing failures.
pub(crate) fn retire_grants(
    ctx: &RetireCtx<'_>,
    plane: Option<&dyn Plane>,
    subset: &Subset<'_>,
    source: &Source<'_>,
    now: u64,
) -> Result<Delivery, SdkError> {
    let record = bind(ctx, subset.message_id, subset.files, source, now, Some(subset.only))?;
    begin_all(ctx, &record, Some(subset.only), now)?;
    deliver(ctx, plane, source, now)
}

/// Queue every durable owner-signed grant of a cancelled prepare, including interrupted
/// wrapping and already admitted messages. The local key was wiped by the cancel itself.
/// # Errors
/// As [`retire_grants`]. Uncertain registrations remain pending until source ACK or expiry.
pub(crate) fn cancel_registered(
    ctx: &RetireCtx<'_>,
    plane: Option<&dyn Plane>,
    prepare_id: &str,
    source: &Source<'_>,
    now: u64,
) -> Result<Delivery, SdkError> {
    cancelled::queue(ctx, prepare_id, source, now)?;
    deliver(ctx, plane, source, now)
}

/// Revokes a sent message. The retirement intent and the terminal tombstone are durable before
/// any key is wiped or any retirement is signed. Returns `relay_erased` or `retirement_pending`.
/// # Errors
/// `not_owner` for a message this account did not send, or a storage failure.
pub(crate) fn revoke(
    ctx: &RetireCtx<'_>,
    plane: Option<&dyn Plane>,
    message_id: &str,
    source: &Source<'_>,
    now: u64,
) -> Result<&'static str, SdkError> {
    revoke_local(ctx, message_id, now)?;
    deliver(ctx, plane, source, now)?;
    revoke_state_of(ctx, message_id)
}

/// The durable half of a revoke: intent, tombstone, fence, wipe, and signed queued
/// retirements. Nothing here touches the network.
/// # Errors
/// `not_owner` for a message this account did not send, or a storage failure.
pub(crate) fn revoke_local(
    ctx: &RetireCtx<'_>,
    message_id: &str,
    now: u64,
) -> Result<(), SdkError> {
    let mut record = load_record(ctx.db, message_id)?
        .ok_or_else(|| SdkError::from(Refusal::new(CODE_NOT_OWNER)))?;
    if !record.revoked {
        let existing = ctx.db.client_record(RETIREMENT, message_id)?;
        if handles::revoke_state(existing.as_ref()) != "relay_erased" {
            ctx.db.persist_client_record(
                RETIREMENT,
                message_id,
                &json!({ "relay_erased": false }),
            )?;
        }
        record.revoked = true;
        save_record(ctx.db, &record)?;
        ctx.db.persist_client_record(TOMBSTONE, message_id, &json!({ "revoked_at": now }))?;
    }
    handles::fence_message(message_id);
    super::offline_cache::purge_cached_imports_for_message_db(ctx.db, message_id);
    ctx.db.persist_client_record(INNER, message_id, &json!({ "retired": true }))?;
    for file in &record.files {
        ctx.store.retire_and_wipe(&file.prepare_id)?;
    }
    begin_all(ctx, &record, None, now)
}

/// `relay_erased` or `retirement_pending` for a message.
/// # Errors
/// Returns a storage failure.
pub(crate) fn revoke_state_of(
    ctx: &RetireCtx<'_>,
    message_id: &str,
) -> Result<&'static str, SdkError> {
    let row = ctx.db.client_record(RETIREMENT, message_id)?;
    Ok(handles::revoke_state(row.as_ref()))
}

/// Re-delivers every queued retirement and finishes interrupted local wipes. Call when the
/// account unlocks, and again whenever the source may be reachable.
/// # Errors
/// Returns a storage or signing failure. An unreachable source is not an error.
pub(crate) fn sweep(
    ctx: &RetireCtx<'_>,
    plane: Option<&dyn Plane>,
    source: &Source<'_>,
    now: u64,
) -> Result<Delivery, SdkError> {
    ctx.store.cleanup_cancelled(now)?;
    deliver(ctx, plane, source, now)
}

/// Import and publication barrier. `attachment_deleted` once the message or attachment is deleted, `retirement_pending`
/// while a revoke is recorded and not yet confirmed.
/// # Errors
/// Returns the stable refusal above.
pub(crate) fn barrier(client: &crate::RamfluxClient, message_id: &str) -> Result<(), SdkError> {
    barrier_db(client.account_db()?, message_id)
}

/// [`barrier`] on a database handle.
/// # Errors
/// As [`barrier`].
pub(crate) fn barrier_db(db: &AccountDb, message_id: &str) -> Result<(), SdkError> {
    if db.message_is_deleted(message_id)? || db.client_record(TOMBSTONE, message_id)?.is_some() {
        return Err(Refusal::new(CODE_ATTACHMENT_DELETED).into());
    }
    if let Some(row) = db.client_record(RETIREMENT, message_id)?
        && handles::revoke_state(Some(&row)) != "relay_erased"
    {
        return Err(Refusal::new(CODE_RETIREMENT_PENDING).into());
    }
    Ok(())
}

/// Seal-checkpoint and publication barrier for one prepare generation.
/// # Errors
/// `stale_generation` for another generation, `cancelled` for a fenced or cleaning prepare.
pub(crate) fn barrier_prepare(row: &Row, generation: u64) -> Result<(), Refusal> {
    if row.generation != generation {
        return Err(Refusal::new(CODE_STALE_GENERATION));
    }
    if matches!(row.phase, Phase::Fenced | Phase::Cleaning) {
        return Err(Refusal::new(CODE_CANCELLED));
    }
    Ok(())
}

/// Deleting or revoking the last local reference to a prepare removes its key, snapshot and
/// segment cache. It retires no grant and asks the source for no erasure.
/// # Errors
/// Returns `seal_failed` when the record or a file cannot be written or removed.
pub(crate) fn release_local(store: &Store, prepare_id: &str) -> Result<(), Refusal> {
    store.retire_and_wipe(prepare_id).map(|_| ())
}

fn bind(
    ctx: &RetireCtx<'_>,
    message_id: &str,
    files: &[Sent<'_>],
    source: &Source<'_>,
    now: u64,
    only: Option<&[[u8; 32]]>,
) -> Result<MessageRecord, SdkError> {
    let mut inputs = Vec::with_capacity(files.len());
    for sent in files {
        let (object_hex, relay_hex) = identity(sent.media)?;
        let mut capabilities = Vec::with_capacity(sent.media.key_slots.len());
        for slot in &sent.media.key_slots {
            let (grant, _) = AttachmentRegistrationReceipt::decode_capability(
                &slot.read_capability,
                source.authority,
                source.generation,
                source.public_key,
                now,
            )
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
            if grant.grant().grant_id != hash32(&slot.grant_id)? {
                return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
            }
            capabilities.push(slot.read_capability.as_slice());
        }
        inputs.push(BoundInput {
            prepare_id: sent.prepare_id,
            object_hex,
            relay_hex,
            capabilities,
            preserve_payload: false,
        });
    }
    bind_inputs(ctx, message_id, &inputs, source, now, only)
}

fn bind_inputs(
    ctx: &RetireCtx<'_>,
    message_id: &str,
    files: &[BoundInput<'_>],
    source: &Source<'_>,
    now: u64,
    only: Option<&[[u8; 32]]>,
) -> Result<MessageRecord, SdkError> {
    let outbox = AttachmentRetirementOutbox::new(ctx.db, ctx.index, ctx.account)?;
    let retirement_source = RetirementSource {
        authority: source.authority,
        generation: source.generation,
        signing_public_key: source.public_key,
    };
    let mut record = load_record(ctx.db, message_id)?.unwrap_or_else(|| MessageRecord {
        message_id: message_id.to_owned(),
        revoked: false,
        files: Vec::new(),
    });
    for sent in files {
        let object_hex = &sent.object_hex;
        let relay_hex = &sent.relay_hex;
        let reference_hash = reference_hash(message_id, object_hex, relay_hex)?;
        ctx.db.register_object_reference(
            ObjectReferenceAdmission::FreshMessage,
            &ObjectReferenceOwner {
                reference_hash: &reference_hash,
                wire_id: object_hex,
                manifest_hash: relay_hex,
                selector: object_hex,
                message_id,
                reference: &json!({}),
                metadata: &json!({}),
            },
        )?;
        let at = if let Some(at) =
            record.files.iter().position(|file| file.prepare_id == sent.prepare_id)
        {
            at
        } else {
            record.files.push(FileRecord {
                prepare_id: sent.prepare_id.to_owned(),
                object_id: object_hex.clone(),
                reference_hash: reference_hash.clone(),
                grants: Vec::new(),
                erased: false,
                preserve_payload: sent.preserve_payload,
            });
            record.files.len() - 1
        };
        for capability in &sent.capabilities {
            let verify_at = if sent.preserve_payload {
                AttachmentRegistrationReceipt::signed_grant(capability)
                    .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?
                    .grant()
                    .issued_at
            } else {
                now
            };
            let (grant, _) = AttachmentRegistrationReceipt::decode_capability(
                capability,
                source.authority,
                source.generation,
                source.public_key,
                verify_at,
            )
            .map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
            let grant_id = grant.grant().grant_id;
            if only.is_some_and(|ids| !ids.contains(&grant_id)) {
                continue;
            }
            if encode_hex(&grant.grant().object_id) != *object_hex
                || encode_hex(&grant.grant().manifest_hash) != *relay_hex
            {
                return Err(Refusal::new(CODE_LAYOUT_INVALID).into());
            }
            if sent.preserve_payload {
                outbox.bind_opaque_retirement(
                    message_id,
                    &reference_hash,
                    capability,
                    &retirement_source,
                    now,
                )?;
            } else {
                outbox.bind_registered(
                    message_id,
                    &reference_hash,
                    capability,
                    &retirement_source,
                    now,
                )?;
            }
            let id = encode_hex(&grant_id);
            let file = record.files.get_mut(at).ok_or(SdkError::ReplayMismatch)?;
            if !file.grants.iter().any(|row| row.grant_id == id) {
                file.grants.push(GrantRow {
                    grant_id: id,
                    reference_id: encode_hex(&grant.grant().reference_id),
                    retired: false,
                    expires_at: grant.grant().expires_at,
                });
            }
        }
    }
    save_record(ctx.db, &record)?;
    Ok(record)
}

fn begin_all(
    ctx: &RetireCtx<'_>,
    record: &MessageRecord,
    only: Option<&[[u8; 32]]>,
    now: u64,
) -> Result<(), SdkError> {
    let outbox = AttachmentRetirementOutbox::new(ctx.db, ctx.index, ctx.account)?;
    for file in &record.files {
        for grant in file.grants.iter().filter(|row| !row.retired) {
            if file.preserve_payload && now >= grant.expires_at {
                continue;
            }
            if only
                .is_some_and(|ids| !ids.contains(&decode_hex(&grant.grant_id).unwrap_or([0; 32])))
            {
                continue;
            }
            outbox.begin(&decode_hex(&grant.reference_id)?, ctx.vault, now)?;
        }
    }
    Ok(())
}

/// Delivers queued retirements. A timeout, an unreachable source or a `pending` answer keeps
/// the work queued; only `retired` settles it.
fn deliver(
    ctx: &RetireCtx<'_>,
    plane: Option<&dyn Plane>,
    source: &Source<'_>,
    now: u64,
) -> Result<Delivery, SdkError> {
    let mut out = Delivery::default();
    let mut after: Option<[u8; 32]> = None;
    loop {
        let page = pending_page(ctx, after.as_ref(), now)?;
        let Some(last) = page.last() else { break };
        after = Some(last.signed.request().operation_id);
        for item in &page {
            let reply = plane.map(|plane| call_retire(plane, item));
            settle(ctx, source, item, reply, &mut out)?;
        }
        if page.len() < 64 {
            break;
        }
    }
    Ok(out)
}

/// One page of queued retirements, re-signed with the current device key when needed.
/// # Errors
/// Returns a storage or signing failure.
pub(crate) fn pending_page(
    ctx: &RetireCtx<'_>,
    after: Option<&[u8; 32]>,
    now: u64,
) -> Result<Vec<ramflux_storage::PendingAttachmentRetirement>, SdkError> {
    let outbox = AttachmentRetirementOutbox::new(ctx.db, ctx.index, ctx.account)?;
    outbox.pending(after, 64, ctx.vault, now)
}

/// Sends one queued retirement through a plane.
pub(crate) fn call_retire(
    plane: &dyn Plane,
    item: &ramflux_storage::PendingAttachmentRetirement,
) -> Result<Vec<u8>, Refusal> {
    let canonical =
        item.signed.request().canonical_bytes().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    plane.retire(&RetireCall { retirement: &canonical, signature: item.signed.signature() })
}

/// Applies one reply. `None` or an unparsable reply leaves the work queued as unreachable.
/// # Errors
/// Returns a storage failure.
pub(crate) fn settle(
    ctx: &RetireCtx<'_>,
    source: &Source<'_>,
    item: &ramflux_storage::PendingAttachmentRetirement,
    reply: Option<Result<Vec<u8>, Refusal>>,
    out: &mut Delivery,
) -> Result<(), SdkError> {
    let outbox = AttachmentRetirementOutbox::new(ctx.db, ctx.index, ctx.account)?;
    let retirement_source = RetirementSource {
        authority: source.authority,
        generation: source.generation,
        signing_public_key: source.public_key,
    };
    let request = item.signed.request();
    let parsed = reply
        .and_then(Result::ok)
        .and_then(|bytes| serde_json::from_slice::<RetireReply>(&bytes).ok());
    let Some(parsed) = parsed else {
        out.pending = out.pending.saturating_add(1);
        out.unreachable = true;
        return Ok(());
    };
    if parsed.state == "retired" {
        // The ACK may reclaim the outbox row. Commit its per-prepare confirmation in the
        // same transaction so a crash cannot strand a cancellation as pending forever.
        let record = ctx.db.write_transaction(|| {
            let message = ctx.db.native_reference_message(&request.reference_id)?;
            outbox.apply_authenticated_response(
                request,
                &retirement_source,
                RetirementDeliveryStatus::Retired,
            )?;
            match message {
                Some(message) => {
                    note_retired(ctx, &message, &request.grant_id, parsed.object_erased)
                }
                None => Ok(None),
            }
        })?;
        if let Some(record) = record {
            finish(ctx, &record)?;
        }
        out.retired = out.retired.saturating_add(1);
    } else {
        outbox.apply_authenticated_response(
            request,
            &retirement_source,
            RetirementDeliveryStatus::RevocationPending,
        )?;
        out.pending = out.pending.saturating_add(1);
    }
    Ok(())
}

fn note_retired(
    ctx: &RetireCtx<'_>,
    message_id: &str,
    grant_id: &[u8; 32],
    erased: bool,
) -> Result<Option<MessageRecord>, SdkError> {
    let Some(mut record) = load_record(ctx.db, message_id)? else {
        return Ok(None);
    };
    let id = encode_hex(grant_id);
    for file in &mut record.files {
        if let Some(row) = file.grants.iter_mut().find(|row| row.grant_id == id) {
            row.retired = true;
            if erased {
                file.erased = true;
            }
        }
    }
    save_record(ctx.db, &record)?;
    Ok(Some(record))
}

/// ACK cleanup: once every grant of the message is retired, the capabilities kept for
/// delivery are wiped, and a revoked message becomes `relay_erased` when the source also
/// erased every object.
fn finish(ctx: &RetireCtx<'_>, record: &MessageRecord) -> Result<(), SdkError> {
    let all_retired = record.files.iter().all(|file| file.grants.iter().all(|row| row.retired));
    if !all_retired {
        return Ok(());
    }
    for file in &record.files {
        if !file.preserve_payload {
            ctx.store.wipe_grant_material(&file.prepare_id)?;
        } else if file.erased {
            ctx.store.retire_and_wipe(&file.prepare_id)?;
        }
    }
    if record.revoked && record.files.iter().all(|file| file.erased) {
        ctx.db.persist_client_record(
            RETIREMENT,
            &record.message_id,
            &json!({ "relay_erased": true }),
        )?;
    }
    Ok(())
}

fn load_record(db: &AccountDb, message_id: &str) -> Result<Option<MessageRecord>, SdkError> {
    let Some(value) = db.client_record(GRANTS, message_id)? else {
        return Ok(None);
    };
    serde_json::from_value(value).map(Some).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID).into())
}

fn save_record(db: &AccountDb, record: &MessageRecord) -> Result<(), SdkError> {
    let value: Value =
        serde_json::to_value(record).map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))?;
    db.persist_client_record(GRANTS, &record.message_id, &value)?;
    Ok(())
}

fn identity(media: &MediaRef) -> Result<(String, String), Refusal> {
    let object: [u8; 32] = ramflux_protocol::decode_base64url(&media.object_id)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    let manifest = media.large_manifest.as_ref().ok_or(Refusal::new(CODE_LAYOUT_INVALID))?;
    let relay = hash32(&manifest.manifest_id)?;
    Ok((encode_hex(&object), encode_hex(&relay)))
}

fn reference_hash(
    message_id: &str,
    object_hex: &str,
    manifest_hex: &str,
) -> Result<String, SdkError> {
    Ok(ramflux_crypto::blake3_256_base64url(
        "ramflux.object.transport.owner.v1",
        &ramflux_protocol::canonical_json_bytes(&(object_hex, manifest_hex, message_id))?,
    ))
}

fn hash32(bytes: &[u8]) -> Result<[u8; 32], Refusal> {
    bytes.try_into().map_err(|_| Refusal::new(CODE_LAYOUT_INVALID))
}
