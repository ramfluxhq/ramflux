// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Private native-media locators and verified bundle projection.

use super::commit::{load_group, require_member};
use super::host::{b64, b64_fixed, fail};
use super::store::{GroupFileRef, Store};
use crate::SdkError;
use crate::attachment_send::group_bundle::{GroupMediaBundle, Locator};
use serde::{Deserialize, Serialize};

const MEDIA: &str = "rf/lg/native-media";
const GUARD: &str = "rf/lg/native-media-live";
const FENCED: &str = "rf/lg/native-media-fenced";
const READY: &str = "rf/lg/native-media-ready";
const WANTED: &str = "rf/lg/native-media-wanted";
const DELETIONS: &str = "rf/lg/post-deletions";

pub(crate) struct NativePost {
    pub post_id: [u8; 16],
    pub epoch: u64,
    pub locator: Locator,
    pub bundle: GroupMediaBundle,
    pub base_seq: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PendingMedia {
    pub group_id: [u8; 32],
    pub post_id: [u8; 16],
    pub epoch: u64,
    pub locator: Locator,
}

#[derive(Clone, Serialize, Deserialize)]
struct MediaRow {
    pending: PendingMedia,
    bundle: Option<GroupMediaBundle>,
    base_seq: u64,
    accepted: bool,
    deleted: bool,
}

pub(super) fn remember_outgoing(
    store: &Store,
    group: &[u8; 32],
    draft: &NativePost,
) -> Result<Vec<GroupFileRef>, SdkError> {
    if store.read::<bool>(FENCED, &key(group, &draft.post_id))?.unwrap_or(false) {
        return Err(fail("attachment_revoked", "post"));
    }
    let gid = b64(group);
    let post = b64(&draft.post_id);
    if draft.bundle.group_id != gid
        || draft.bundle.post_id != post
        || draft.bundle.post_epoch != draft.epoch
        || draft.bundle.files.len() != draft.locator.count
    {
        return Err(fail("layout_invalid", "bundle scope"));
    }
    if let Some(old) = load(store, group, &draft.post_id)?
        && (old.deleted || old.accepted)
    {
        return Err(fail("duplicate_operation", "post already terminal"));
    }
    let refs = public_refs(group, &draft.post_id, &draft.bundle)?;
    let row = MediaRow {
        pending: PendingMedia {
            group_id: *group,
            post_id: draft.post_id,
            epoch: draft.epoch,
            locator: draft.locator.clone(),
        },
        bundle: Some(draft.bundle.clone()),
        base_seq: draft.base_seq,
        accepted: false,
        deleted: false,
    };
    store.write(MEDIA, &key(group, &draft.post_id), &row)?;
    store.write(READY, &key(group, &draft.post_id), &true)?;
    Ok(refs)
}

pub(super) fn remember_received(
    store: &Store,
    group: &[u8; 32],
    post: &[u8; 16],
    epoch: u64,
    bytes: &[u8],
) -> Result<(), SdkError> {
    let locator = Locator::decode(bytes)?;
    let row = MediaRow {
        pending: PendingMedia { group_id: *group, post_id: *post, epoch, locator },
        bundle: None,
        base_seq: 0,
        accepted: true,
        deleted: false,
    };
    if let Some(old) = load(store, group, post)? {
        if old.pending.epoch != epoch || old.pending.locator.encode()?.as_slice() != bytes {
            return Err(fail("layout_invalid", "post locator changed"));
        }
        return accept(store, group, post);
    }
    store.write(MEDIA, &key(group, post), &row)?;
    accept(store, group, post)
}

pub(super) fn payload(
    store: &Store,
    group: &[u8; 32],
    post: &[u8; 16],
    epoch: u64,
) -> Result<Vec<u8>, SdkError> {
    let row = load(store, group, post)?.ok_or_else(|| fail("layout_invalid", "missing bundle"))?;
    if row.deleted {
        return Err(fail("attachment_revoked", "post"));
    }
    if row.pending.epoch != epoch {
        return Err(fail("epoch_changed", "metadata must be resealed"));
    }
    if store.read::<bool>(FENCED, &key(group, post))?.unwrap_or(false) {
        return Err(fail("attachment_revoked", "post"));
    }
    let now = crate::attachment_send::unix_now()?;
    if now >= row.pending.locator.bundle.expires_at
        || row
            .bundle
            .as_ref()
            .is_some_and(|bundle| bundle.files.iter().any(|file| now >= file.expires_at))
    {
        return Err(fail("attachment_expired", "post"));
    }
    Ok(row.pending.locator.encode()?.to_vec())
}

pub(super) fn caption(
    store: &Store,
    group: &[u8; 32],
    post: &[u8; 16],
) -> Result<String, SdkError> {
    Ok(load(store, group, post)?.and_then(|row| row.bundle).map_or_default(|bundle| bundle.caption))
}

pub(super) fn pending(store: &Store, group: &[u8; 32]) -> Result<Vec<PendingMedia>, SdkError> {
    require_access(store, group)?;
    let mut out: Vec<PendingMedia> = Vec::new();
    let recent: Vec<[u8; 16]> = store
        .history(group)?
        .iter()
        .rev()
        .filter(|post| {
            post.kind == "attachment" && post.log_seq.is_some() && post.state != "deleted"
        })
        .take(16)
        .map(|post| b64_fixed(&post.post_id))
        .collect::<Result<_, _>>()?;
    let requested = wanted(store, group)?;
    for id in recent.iter().take(8).chain(&requested).chain(recent.iter().skip(8)) {
        if !out.iter().any(|row| row.post_id == *id)
            && let Some(row) = pending_post(store, group, id)?
        {
            out.push(row);
        }
        if out.len() == 16 {
            break;
        }
    }
    Ok(out)
}

pub(super) fn note_attempt(
    store: &Store,
    group: &[u8; 32],
    post: &[u8; 16],
) -> Result<(), SdkError> {
    let mut ids = wanted(store, group)?;
    if ids.contains(post) {
        ids.retain(|id| id != post);
        ids.push(*post);
        store.write(WANTED, group, &ids)?;
    }
    Ok(())
}

pub(super) fn has_pending(store: &Store, group: &[u8; 32]) -> Result<bool, SdkError> {
    for id in wanted(store, group)? {
        if needs_metadata(store, group, &id)? {
            return Ok(true);
        }
    }
    for post in store.history(group)?.iter().rev().take(16) {
        if post.kind == "attachment"
            && post.log_seq.is_some()
            && post.state != "deleted"
            && needs_metadata(store, group, &b64_fixed(&post.post_id)?)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn pending_post(
    store: &Store,
    group: &[u8; 32],
    post: &[u8; 16],
) -> Result<Option<PendingMedia>, SdkError> {
    require_access(store, group)?;
    if !needs_metadata(store, group, post)? {
        return Ok(None);
    }
    Ok(load(store, group, post)?
        .filter(|row| row.accepted && !row.deleted && row.bundle.is_none())
        .map(|row| row.pending))
}

pub(super) fn needs_metadata(
    store: &Store,
    group: &[u8; 32],
    post: &[u8; 16],
) -> Result<bool, SdkError> {
    Ok(store.read::<bool>(GUARD, &key(group, post))?.unwrap_or(false)
        && !store.read::<bool>(READY, &key(group, post))?.unwrap_or(false)
        && !store.read::<bool>(FENCED, &key(group, post))?.unwrap_or(false))
}

/// Bounded cache hints; post data and publication journals are never evicted here.
pub(super) fn queue(store: &Store, group: &[u8; 32], posts: &[[u8; 16]]) -> Result<(), SdkError> {
    let mut ids = wanted(store, group)?;
    for post in posts.iter().take(200) {
        if !ids.contains(post) {
            ids.push(*post);
        }
    }
    let excess = ids.len().saturating_sub(200);
    let ids: Vec<_> = ids.into_iter().skip(excess).collect();
    store.write(WANTED, group, &ids)
}

fn wanted(store: &Store, group: &[u8; 32]) -> Result<Vec<[u8; 16]>, SdkError> {
    let ids: Vec<[u8; 16]> = store.read(WANTED, group)?.unwrap_or_default();
    if ids.len() > 200 {
        return Err(fail("layout_invalid", "metadata queue"));
    }
    Ok(ids)
}

pub(super) fn install(
    store: &Store,
    expected: &PendingMedia,
    bundle: GroupMediaBundle,
) -> Result<(), SdkError> {
    require_access(store, &expected.group_id)?;
    if store.read::<bool>(FENCED, &key(&expected.group_id, &expected.post_id))?.unwrap_or(false) {
        return Err(fail("attachment_revoked", "post"));
    }
    let mut row = load(store, &expected.group_id, &expected.post_id)?
        .ok_or_else(|| fail("attachment_revoked", "post removed"))?;
    if row.deleted
        || row.pending.epoch != expected.epoch
        || row.pending.locator.encode()?.as_slice() != expected.locator.encode()?.as_slice()
    {
        return Err(fail("attachment_revoked", "stale metadata completion"));
    }
    let refs = public_refs(&expected.group_id, &expected.post_id, &bundle)?;
    let mut history = store.history(&expected.group_id)?;
    let post = history
        .iter_mut()
        .find(|post| post.post_id == b64(&expected.post_id))
        .ok_or_else(|| fail("attachment_revoked", "post removed"))?;
    if post.state == "deleted" {
        return Err(fail("attachment_revoked", "post deleted"));
    }
    post.body.clone_from(&bundle.caption);
    post.attachments = refs;
    row.bundle = Some(bundle);
    store.write(MEDIA, &key(&expected.group_id, &expected.post_id), &row)?;
    store.write(READY, &key(&expected.group_id, &expected.post_id), &true)?;
    let mut ids = wanted(store, &expected.group_id)?;
    ids.retain(|id| id != &expected.post_id);
    store.write(WANTED, &expected.group_id, &ids)?;
    store.put_history(&expected.group_id, &history)
}

pub(super) fn bundle(
    store: &Store,
    group: &[u8; 32],
    post: &[u8; 16],
) -> Result<(Locator, GroupMediaBundle), SdkError> {
    require_access(store, group)?;
    if store.read::<bool>(FENCED, &key(group, post))?.unwrap_or(false) {
        return Err(fail("attachment_revoked", "post"));
    }
    let row = load(store, group, post)?.ok_or_else(|| fail("message_not_found", "post"))?;
    if row.deleted {
        return Err(fail("attachment_revoked", "post"));
    }
    if !row.accepted {
        return Err(fail("not_ready", "post not accepted"));
    }
    Ok((
        row.pending.locator,
        row.bundle.ok_or_else(|| fail("authority_unavailable", "metadata pending"))?,
    ))
}

pub(super) fn accept(store: &Store, group: &[u8; 32], post: &[u8; 16]) -> Result<(), SdkError> {
    if let Some(mut row) = load(store, group, post)? {
        row.accepted = true;
        store.write(MEDIA, &key(group, post), &row)?;
        if !store.read::<bool>(FENCED, &key(group, post))?.unwrap_or(false) {
            store.write(GUARD, &key(group, post), &true)?;
        }
    }
    Ok(())
}

pub(crate) fn erase(store: &Store, group: &[u8; 32], post: &[u8; 16]) -> Result<(), SdkError> {
    fence_post(store, group, post)?;
    crate::client::voice_played::clear_group_post_played(store, group, post)?;
    store.remove(READY, &key(group, post))?;
    store.remove(MEDIA, &key(group, post))
}

pub(crate) fn clear_wanted(store: &Store, group: &[u8; 32]) -> Result<(), SdkError> {
    store.remove(WANTED, group)
}

pub(super) fn fence_post(store: &Store, group: &[u8; 32], post: &[u8; 16]) -> Result<(), SdkError> {
    store.write(FENCED, &key(group, post), &true)?;
    store.remove(GUARD, &key(group, post))
}

pub(crate) fn is_deleted_or_fenced(
    store: &Store,
    group: &[u8; 32],
    post: &[u8; 16],
) -> Result<bool, SdkError> {
    let post_key = key(group, post);
    Ok(store.read::<u64>(DELETIONS, &post_key)?.is_some()
        || store.read::<bool>(FENCED, &post_key)?.unwrap_or(false))
}

pub(super) fn deleted_seq(
    store: &Store,
    group: &[u8; 32],
    post: &str,
) -> Result<Option<u64>, SdkError> {
    store.read(DELETIONS, &key(group, &b64_fixed(post)?))
}

pub(super) fn mark_deleted(
    store: &Store,
    group: &[u8; 32],
    post: &str,
    seq: u64,
) -> Result<(), SdkError> {
    store.write(DELETIONS, &key(group, &b64_fixed(post)?), &seq)?;
    erase(store, group, &b64_fixed(post)?)
}

pub(super) fn restore_projection(
    store: &Store,
    group: &[u8; 32],
    post: &[u8; 16],
    history: &mut super::store::HistoryRow,
) -> Result<(), SdkError> {
    if let Some(row) = load(store, group, post)?
        && let Some(bundle) = row.bundle
    {
        history.body.clone_from(&bundle.caption);
        history.attachments = public_refs(group, post, &bundle)?;
    }
    Ok(())
}

pub(super) fn gate(store: &Store, group: &[u8; 32], post: &[u8; 16]) -> Result<(), SdkError> {
    require_access(store, group)?;
    if store.read::<bool>(FENCED, &key(group, post))?.unwrap_or(false) {
        return Err(fail("attachment_revoked", "post"));
    }
    if !store.read::<bool>(GUARD, &key(group, post))?.unwrap_or(false) {
        return Err(fail("attachment_revoked", "post"));
    }
    Ok(())
}

pub(super) fn fence_unpublished(store: &Store, group: &[u8; 32]) -> Result<(), SdkError> {
    let mut rows = store.history(group)?;
    for row in
        rows.iter_mut().filter(|row| row.is_me && row.log_seq.is_none() && row.kind == "attachment")
    {
        "failed".clone_into(&mut row.state);
        row.send = Some(serde_json::json!({ "state":"failed", "reason":"not_member" }));
        row.attachments.clear();
    }
    store.put_history(group, &rows)
}

pub(super) fn fail_post(
    store: &Store,
    group: &[u8; 32],
    post: &[u8; 16],
    reason: &str,
) -> Result<(), SdkError> {
    let mut rows = store.history(group)?;
    if let Some(row) =
        rows.iter_mut().find(|row| row.is_me && row.post_id == b64(post) && row.log_seq.is_none())
    {
        row.state = "failed".into();
        row.send = Some(serde_json::json!({"state":"failed","reason":reason}));
        row.attachments.clear();
        store.put_history(group, &rows)?;
    }
    Ok(())
}

/// A completely replayed, retained prefix can prove an old-epoch post unaccepted.
/// A pruned prefix cannot; its original outbox and grants remain fenced from replacement.
pub(super) fn reconcile_outbox(
    store: &Store,
    group: &super::store::GroupRow,
    outbox: &super::store::OutboxRow,
) -> Result<bool, SdkError> {
    if outbox.kind != "post" || outbox.epoch >= group.epoch {
        return Ok(false);
    }
    let envelope = ramflux_crypto::large_group::Envelope::decode(&outbox.bytes)
        .map_err(|_| fail("layout_invalid", "outbox envelope"))?;
    let Some(row) = load(store, &group.group_id, &envelope.header.post_id)? else {
        return Ok(false);
    };
    if row.accepted {
        return Ok(false);
    }
    if group.applied_seq != group.log_seq || group.floor_seq > row.base_seq.saturating_add(1) {
        return Err(fail("reconciliation_required", "original post acceptance is unknown"));
    }
    store.clear_outbox(&group.group_id)?;
    Ok(true)
}

fn public_refs(
    group: &[u8; 32],
    post: &[u8; 16],
    bundle: &GroupMediaBundle,
) -> Result<Vec<GroupFileRef>, SdkError> {
    let mut rows = Vec::with_capacity(bundle.files.len());
    for (index, file) in bundle.files.iter().enumerate() {
        let native = ramflux_protocol::large_attachment::ContentManifest::decode_signed(
            &ramflux_protocol::decode_base64url(&file.signed_manifest)
                .map_err(|_| fail("layout_invalid", "manifest"))?,
        )
        .map_err(|_| fail("layout_invalid", "manifest"))?;
        let mut identity = key(group, post);
        identity.extend_from_slice(
            &u64::try_from(index).map_err(|_| fail("layout_invalid", "index"))?.to_be_bytes(),
        );
        let id = blake3::derive_key("ramflux.group.attachment-id.v1", &identity);
        rows.push(GroupFileRef {
            attachment_id: b64(&id),
            state: if crate::attachment_send::unix_now()? >= file.expires_at {
                "expired"
            } else {
                "available"
            }
            .into(),
            name: file.name.clone(),
            mime: file.mime.clone(),
            size: native.manifest().layout.plaintext_length,
            expires_at: file.expires_at,
            thumb: file.thumbnail.as_ref().map(serde_json::to_value).transpose()?,
            width: file.metadata.width,
            height: file.metadata.height,
            duration_ms: file.metadata.duration_ms,
            animated: file.metadata.animated,
            voice_note: file.metadata.voice_note,
            waveform: file.metadata.waveform.clone(),
        });
    }
    Ok(rows)
}

fn key(group: &[u8; 32], post: &[u8; 16]) -> Vec<u8> {
    let mut key = Vec::with_capacity(48);
    key.extend_from_slice(group);
    key.extend_from_slice(post);
    key
}

fn load(store: &Store, group: &[u8; 32], post: &[u8; 16]) -> Result<Option<MediaRow>, SdkError> {
    store.read(MEDIA, &key(group, post))
}

fn require_access(store: &Store, group: &[u8; 32]) -> Result<(), SdkError> {
    let row = load_group(store, group)?;
    require_member(&row)?;
    super::ownership::require_active(&row)?;
    super::ban_policy::require_ready(store, group)
}
