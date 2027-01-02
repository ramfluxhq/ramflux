// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-sealed group operations bind the original post, file objects and audience.

use super::Store;
use super::codes::{CODE_DUPLICATE, CODE_LAYOUT_INVALID, CODE_NOT_OWNER, Refusal};
use super::group_bundle::Locator;
use super::group_publish::Planned;
use super::meta::{MAX_ATTACHMENTS, Recipient, Row, SnapshotKind};
use crate::SdkError;
use prost::Message as _;
use ramflux_protocol::large_attachment::{MediaAudience, MediaRef};
use ramflux_storage::AccountDb;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PREFIX: &str = "attachment-group-send/";
const OWNED: &str = "attachment-group-owned/";
const PENDING: &str = "attachment-group-pending/";
const POSTS: &str = "attachment-group-post/";
pub(super) const CLEANUP: &str = "attachment-group-cleanup/";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CleanupState {
    Open,
    Pending,
    Settled,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PostRecord {
    pub group_id: String,
    pub operation_id: String,
    pub fingerprint: [u8; 32],
    pub post_id: [u8; 16],
    pub post_epoch: u64,
    pub base_seq: u64,
    pub read_seed: [u8; 32],
    pub prepares: Vec<String>,
    pub grants: Vec<Planned>,
    pub metadata_prepare: Option<String>,
    pub metadata_grant: Option<Planned>,
    pub locator: Option<Locator>,
    pub attempt: u32,
    pub submitted: bool,
    pub log_seq: Option<u64>,
    cleanup: CleanupState,
    pub delete_requested: bool,
    pub failure: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct OwnedReference {
    group_id: String,
    prepare_id: String,
    canonical: Vec<u8>,
}

impl PostRecord {
    #[must_use]
    pub(crate) fn is_fenced(&self) -> bool {
        self.cleanup != CleanupState::Open
    }
    pub(crate) fn fence(&mut self) {
        self.cleanup = CleanupState::Pending;
    }
    pub(crate) fn settle(&mut self) {
        self.cleanup = CleanupState::Settled;
    }

    pub(crate) fn existing(db: &AccountDb, operation: &str) -> Result<Option<Self>, SdkError> {
        Ok(db.load_actor_state(&key(operation))?)
    }
    pub(crate) fn load_or_create(
        db: &AccountDb,
        store: &Store,
        operation: &str,
        group: &str,
        body: &Value,
        epoch: u64,
    ) -> Result<Self, SdkError> {
        if operation.is_empty() || operation.len() > 256 {
            return Err(layout().into());
        }
        let fingerprint =
            *blake3::hash(&ramflux_protocol::canonical_json_bytes(&(group, body))?).as_bytes();
        if let Some(record) = db.load_actor_state::<Self>(&key(operation))? {
            if record.fingerprint != fingerprint || record.group_id != group {
                return Err(Refusal::new(CODE_DUPLICATE).into());
            }
            return Ok(record);
        }
        let prepares = inputs(db, store, group, body)?;
        if db.actor_state_usage(&format!("{PENDING}{group}/"))?.0 >= 64 {
            return Err(Refusal::new(super::codes::CODE_DISK_FULL).into());
        }
        let (records, bytes) = db.actor_state_usage(PREFIX)?;
        if records >= 4096 || bytes >= 64 << 20 {
            return Err(Refusal::new(super::codes::CODE_DISK_FULL).into());
        }
        let mut post_id = [0_u8; 16];
        let mut read_seed = [0_u8; 32];
        getrandom::fill(&mut post_id).map_err(|_| layout())?;
        getrandom::fill(&mut read_seed).map_err(|_| layout())?;
        let record = Self {
            group_id: group.to_owned(),
            operation_id: operation.to_owned(),
            fingerprint,
            post_id,
            post_epoch: epoch,
            base_seq: 0,
            read_seed,
            prepares,
            grants: Vec::new(),
            metadata_prepare: None,
            metadata_grant: None,
            locator: None,
            attempt: 1,
            submitted: false,
            log_seq: None,
            cleanup: CleanupState::Open,
            delete_requested: false,
            failure: None,
        };
        record.save(db)?;
        Ok(record)
    }

    pub(crate) fn save(&self, db: &AccountDb) -> Result<(), SdkError> {
        let key = key(&self.operation_id);
        db.write_transaction(|| {
            if let Some(current) = db.load_actor_state::<Self>(&key)?
                && ((current.is_fenced() && !self.is_fenced())
                    || current.attempt > self.attempt
                    || (current.log_seq.is_some() && self.log_seq.is_none()))
            {
                return Err(ramflux_storage::StorageError::AuthorizationRejected);
            }
            db.persist_actor_state(&key, self)?;
            db.persist_actor_state(
                &format!(
                    "{POSTS}{}/{}",
                    self.group_id,
                    ramflux_protocol::encode_base64url(self.post_id)
                ),
                &self.operation_id,
            )?;
            let hash = blake3::hash(self.operation_id.as_bytes()).to_hex();
            let pending = format!("{PENDING}{}/{hash}", self.group_id);
            if self.is_fenced() || self.log_seq.is_some() {
                db.remove_actor_state(&pending)?;
            } else {
                db.persist_actor_state(&pending, &true)?;
            }
            let cleanup = format!("{CLEANUP}{hash}");
            if self.cleanup == CleanupState::Pending {
                db.persist_actor_state(&cleanup, &true)?;
            } else {
                db.remove_actor_state(&cleanup)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub(crate) fn rows(&self, store: &Store) -> Result<Vec<Row>, Refusal> {
        let mut rows = Vec::with_capacity(self.prepares.len());
        for id in &self.prepares {
            let row = store.load(id)?;
            if !matches!(&row.recipient, Recipient::Group { group_id } if group_id == &self.group_id)
                || row.account != store.account_id()
                || row.snapshot_kind != SnapshotKind::File
            {
                return Err(Refusal::new(CODE_NOT_OWNER));
            }
            rows.push(row);
        }
        Ok(rows)
    }

    pub(crate) fn message_id(&self) -> String {
        format!(
            "group:{}:{}:files",
            self.group_id,
            ramflux_protocol::encode_base64url(self.post_id)
        )
    }

    pub(crate) fn metadata_message_id(&self) -> String {
        format!(
            "group:{}:{}:metadata:{}",
            self.group_id,
            ramflux_protocol::encode_base64url(self.post_id),
            self.attempt
        )
    }
}

pub(crate) fn remember_owned(
    db: &AccountDb,
    group: &str,
    prepare: &str,
    media: &MediaRef,
) -> Result<(), SdkError> {
    let row = OwnedReference {
        group_id: group.to_owned(),
        prepare_id: prepare.to_owned(),
        canonical: media.canonical_bytes_for(MediaAudience::Group).map_err(|_| layout())?,
    };
    db.persist_actor_state(&owned_key(media), &row)?;
    Ok(())
}

fn inputs(
    db: &AccountDb,
    store: &Store,
    group: &str,
    body: &Value,
) -> Result<Vec<String>, SdkError> {
    let prepares = body.get("prepares").filter(|value| !value.is_null());
    let media = body.get("media").filter(|value| !value.is_null());
    if prepares.is_some() == media.is_some()
        || body.get("card_json").is_some_and(|value| !value.is_null())
    {
        return Err(layout().into());
    }
    let mut ids = Vec::new();
    if let Some(prepares) = prepares {
        for item in prepares.as_array().ok_or_else(layout)? {
            ids.push(item.get("prepare_id").and_then(Value::as_str).ok_or_else(layout)?.to_owned());
        }
    } else if let Some(media) = media {
        let entries: Vec<ramflux_protocol::message::MediaRef> =
            serde_json::from_value(media.clone())?;
        if entries.len() > MAX_ATTACHMENTS {
            return Err(too_many());
        }
        for entry in entries {
            let reference = MediaRef::decode_for(&entry.encode_to_vec(), MediaAudience::Group)
                .map_err(|_| layout())?;
            let owned = db
                .load_actor_state::<OwnedReference>(&owned_key(&reference))?
                .ok_or(Refusal::new(CODE_NOT_OWNER))?;
            if owned.group_id != group
                || owned.canonical
                    != reference.canonical_bytes_for(MediaAudience::Group).map_err(|_| layout())?
            {
                return Err(Refusal::new(CODE_NOT_OWNER).into());
            }
            ids.push(owned.prepare_id);
        }
    }
    if ids.len() > MAX_ATTACHMENTS {
        return Err(too_many());
    }
    if ids.is_empty() {
        return Err(layout().into());
    }
    let mut distinct = std::collections::BTreeSet::new();
    for id in &ids {
        if !distinct.insert(id) {
            return Err(layout().into());
        }
        let row = store.load(id)?;
        if !matches!(&row.recipient, Recipient::Group { group_id } if group_id == group)
            || row.account != store.account_id()
            || row.snapshot_kind != SnapshotKind::File
        {
            return Err(Refusal::new(CODE_NOT_OWNER).into());
        }
    }
    Ok(ids)
}

fn key(operation: &str) -> String {
    format!("{PREFIX}{}", blake3::hash(operation.as_bytes()).to_hex())
}

/// Persist explicit cancellation before any source call or host tombstone.
pub(crate) fn request_delete(
    client: &crate::RamfluxClient,
    group: &str,
    post: &str,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    if let Some(operation) = db.load_actor_state::<String>(&format!("{POSTS}{group}/{post}"))? {
        let mut record: PostRecord =
            db.load_actor_state(&key(&operation))?.ok_or(SdkError::ReplayMismatch)?;
        if !record.delete_requested {
            record.delete_requested = true;
            record.fence();
            record.read_seed.fill(0);
            record.locator = None;
            record.save(db)?;
        }
        let group = crate::mls::group::parse_id(group)?;
        let post = crate::mls::group::parse_id16(post)?;
        crate::mls::group::fence_native_post(client, &group, &post)?;
        super::fence_group_post(&group, &post);
    }
    Ok(())
}

pub(crate) fn cancel_prepare(
    client: &crate::RamfluxClient,
    group: &str,
    prepare: &str,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    super::group_fence::cancel(
        &db.local_account_id,
        &crate::mls::group::parse_id(group)?,
        prepare,
    )?;
    let prefix = format!("{PENDING}{group}/");
    for marker in db.actor_state_key_page(&prefix, 64)? {
        let hash = marker.strip_prefix(&prefix).ok_or(SdkError::ReplayMismatch)?;
        let record: PostRecord =
            db.load_actor_state(&format!("{PREFIX}{hash}"))?.ok_or(SdkError::ReplayMismatch)?;
        if record.prepares.iter().any(|id| id == prepare) {
            request_delete(client, group, &ramflux_protocol::encode_base64url(record.post_id))?;
        }
    }
    Ok(())
}

fn too_many() -> SdkError {
    SdkError::Mls { code: "too_many_attachments", detail: MAX_ATTACHMENTS.to_string() }
}

/// The MLS membership projection is already durable when this is called.
pub(crate) fn fence_group(client: &crate::RamfluxClient, group: &[u8; 32]) -> Result<(), SdkError> {
    let db = client.account_db()?;
    super::group_fence::fence(&db.local_account_id, group);
    super::offline_cache::purge_cached_imports_for_group_db(db, group);
    let prefix = format!("{PENDING}{}/", crate::mls::group::b64_id(group));
    for pending in db.actor_state_key_page(&prefix, 64)? {
        let hash = pending.strip_prefix(&prefix).ok_or(SdkError::ReplayMismatch)?;
        let mut record: PostRecord =
            db.load_actor_state(&format!("{PREFIX}{hash}"))?.ok_or(SdkError::ReplayMismatch)?;
        if record.log_seq.is_none() {
            record.fence();
            if !record.submitted {
                record.read_seed.fill(0);
                record.locator = None;
            }
            record.save(db)?;
        } else {
            db.remove_actor_state(&pending)?;
        }
    }
    Ok(())
}

pub(super) fn cleanup_page(db: &AccountDb) -> Result<Vec<PostRecord>, SdkError> {
    let mut records = Vec::new();
    let cursor = "attachment-group-cleanup-cursor";
    let after = db.load_actor_state::<String>(cursor)?.unwrap_or_default();
    let mut page = db.actor_state_key_page_after(CLEANUP, &after, 16)?;
    if page.is_empty() && !after.is_empty() {
        page = db.actor_state_key_page(CLEANUP, 16)?;
    }
    if let Some(last) = page.last() {
        db.persist_actor_state(cursor, last)?;
    }
    for marker in page {
        let hash = marker.strip_prefix(CLEANUP).ok_or(SdkError::ReplayMismatch)?;
        records.push(
            db.load_actor_state(&format!("{PREFIX}{hash}"))?.ok_or(SdkError::ReplayMismatch)?,
        );
    }
    Ok(records)
}
fn owned_key(media: &MediaRef) -> String {
    format!(
        "{OWNED}{}/{}",
        media.object_id,
        ramflux_protocol::encode_base64url(media.manifest_digest)
    )
}
fn layout() -> Refusal {
    Refusal::new(CODE_LAYOUT_INVALID)
}
