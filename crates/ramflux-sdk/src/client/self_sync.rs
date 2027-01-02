// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Same-root `SelfSync` state. Receive calls join the routed W1 transaction.
use crate::client::identity_authority::NativeOperation;
use crate::{RamfluxClient, SdkError};
use prost::Message as _;
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::message::{
    self as g,
    self_sync::{self, Operation},
};
use serde::{Deserialize, Serialize};

mod bootstrap;
pub(crate) mod delivery;
mod draft;
mod fence;
pub(crate) mod refresh;
pub(crate) mod restore;
mod retirement;

pub const SELF_SYNC_MAX_PINS_PER_CONVERSATION: usize = 100;
const SELF_SYNC_MAX_UNSEEN_CONVERSATIONS: usize = 4096;
pub(super) const DEFERRED_READ_THROUGH_PREFIX: &str = "own-device/deferred-read-through/";
const DEFERRED_NOTEPAD_CLEAR_KEY: &str = "own-device/deferred-notepad-clear";

/// Accepted state for one revision scope; includes the explicit clear operation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub conversation_id: String,
    pub value: g::SelfSync,
    pub exact_body: Vec<u8>,
    pub tie_break: [u8; 32],
    #[serde(default)]
    publication_identity: Option<g::EventIdentity>,
    #[serde(default)]
    read_publication_identity: Option<g::EventIdentity>,
    pub read_marker: Option<g::MessageRef>,
    pending_read: Option<PendingRead>,
    #[serde(default)]
    read_marker_body: Option<ReadBody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared_hlc: Option<u64>,
    // Named references participate in the generic erasure/backup registration.
    references: Vec<Reference>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Reference {
    message_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct ReadBody {
    revision: u64,
    tie_break: [u8; 32],
    exact_body: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingRead {
    #[serde(default)]
    exact_body: Vec<u8>,
    reference: g::MessageRef,
    revision: u64,
    tie_break: [u8; 32],
}

struct ReadRegisters {
    marker: Option<g::MessageRef>,
    pending: Option<PendingRead>,
    body: Option<ReadBody>,
}

type DisplayOrder = g::identity::EventOrder;

fn refused(reason: &str) -> SdkError {
    SdkError::InboundRejected(format!("self sync: {reason}"))
}

fn key(root: &str, conversation: &str, value: &g::SelfSync) -> Result<String, SdkError> {
    let operation = self_sync::validate(value).map_err(|_| refused("invalid operation payload"))?;
    let target = value.pin.as_ref().map(|pin| (&pin.author_anchor, &pin.id));
    let scope =
        ramflux_protocol::canonical_json_bytes(&(root, conversation, operation.family(), target))?;
    Ok(format!("self-sync/state/{}", ramflux_protocol::encode_base64url(scope)))
}

fn body_hash(body: &[u8]) -> Result<[u8; 32], SdkError> {
    self_sync::body_hash(body).map_err(|_| refused("body too large"))
}

fn apply_list_state_self_sync_projection(
    db: &ramflux_storage::AccountDb,
    conversation: &str,
    operation: Operation,
) -> Result<(), SdkError> {
    match operation {
        Operation::ArchiveSet => db.set_conversation_archived(conversation, true)?,
        Operation::ArchiveClear => db.set_conversation_archived(conversation, false)?,
        Operation::HideSet => {
            db.hide_conversation_at(conversation, crate::time::now_unix_timestamp())?;
        }
        Operation::HideClear => {
            let _ = db.unhide_conversation(conversation)?;
        }
        _ => {}
    }
    Ok(())
}

impl RamfluxClient {
    pub(crate) fn persist_self_sync_delivery(
        &self,
        conversation: &str,
        value: &g::SelfSync,
        envelope: &ramflux_protocol::Envelope,
    ) -> Result<(), SdkError> {
        let references = self.self_sync_references(conversation, value, true)?;
        self.persist_self_sync_owned_state(
            &format!("self-sync/pending/{}", envelope.envelope_id),
            &serde_json::json!({
                "conversation_id": conversation, "scope":key(&self.own_account_anchor()?, conversation, value)?,
                "envelope": envelope, "references": references,
            }), &references,
        )?;
        Ok(())
    }

    pub(crate) fn authorize_self_sync(
        &self,
        source: &RootQualifiedDeviceRef,
        conversation: &str,
    ) -> Result<(), SdkError> {
        self.authorize_self_sync_value(source, conversation, None)
    }

    pub(crate) fn authorize_self_sync_value(
        &self,
        source: &RootQualifiedDeviceRef,
        conversation: &str,
        value: Option<&g::SelfSync>,
    ) -> Result<(), SdkError> {
        let local = self.owned_device_identity()?;
        if source.root_commitment() != local.root_commitment() {
            return Err(refused("foreign root"));
        }
        self.require_native_operation(&local, NativeOperation::Sync)?;
        self.require_native_operation(source, NativeOperation::Sync)?;
        if source != &local {
            self.note_self_sync_sibling_reachable(source)?;
            match value {
                Some(value) => Self::require_self_sync_live_read(value)?,
                None => Self::require_self_sync_floor_bootstrap()?,
            }
        }
        if conversation.is_empty() {
            return Err(refused("conversation is not authorized locally"));
        }
        if g::dm_scope::is_notepad_id(conversation)
            && g::dm_scope::validate_notepad(conversation, local.root_commitment()) != Ok(true)
        {
            return Err(refused("foreign or malformed personal notepad conversation"));
        }
        Ok(())
    }

    /// Read one accepted state using an operation-shaped scope (including a pin target).
    /// # Errors
    /// Refuses malformed scopes and returns storage errors.
    pub fn self_sync_state(
        &self,
        conversation: &str,
        scope: &g::SelfSync,
    ) -> Result<Option<State>, SdkError> {
        let root = self.owned_device_identity()?;
        Ok(self.account_db()?.load_actor_state(&key(
            root.root_commitment(),
            conversation,
            scope,
        )?)?)
    }

    /// Allocate and apply a local change. The durable revision advances only on commit.
    /// # Errors
    /// Refuses invalid payloads, unauthorized conversations and counter overflow.
    pub fn change_self_sync(
        &self,
        conversation: &str,
        mut value: g::SelfSync,
    ) -> Result<g::SelfSync, SdkError> {
        let source = self.owned_device_identity()?;
        self.authorize_self_sync(&source, conversation)?;
        self.require_backup_outbound_ready()?;
        value.revision = 1;
        let state_key = key(source.root_commitment(), conversation, &value)?;
        let db = self.account_db()?;
        db.write_transaction(|| {
            self.require_self_sync_restore_refresh(&state_key)?;
            let old = db.load_actor_state::<State>(&state_key)?;
            value.revision = old
                .as_ref()
                .map_or(0, |state| state.value.revision)
                .max(self.self_sync_revision_floor(&state_key)?)
                .checked_add(1)
                .ok_or_else(|| refused("revision exhausted"))?;
            if value.revision == u64::MAX {
                return Err(refused("revision exhausted"));
            }
            if value.operation == 4 && self.self_sync_pin_overflow(conversation, &state_key)? {
                return Err(SdkError::PinLimitReached);
            }
            if !self.apply_self_sync_in(&source, conversation, &value)? {
                return Err(SdkError::ObjectErased);
            }
            Ok(value)
        })
    }

    /// Apply an authenticated sibling change in a transaction shared with receive/ACK.
    /// Equal and lower revisions are successful no-ops; neither can overwrite state.
    pub(crate) fn apply_self_sync_in(
        &self,
        source: &RootQualifiedDeviceRef,
        conversation: &str,
        value: &g::SelfSync,
    ) -> Result<bool, SdkError> {
        self.apply_self_sync_exact(source, conversation, value, &value.encode_to_vec())
    }

    pub(crate) fn apply_self_sync_exact(
        &self,
        source: &RootQualifiedDeviceRef,
        conversation: &str,
        value: &g::SelfSync,
        exact_body: &[u8],
    ) -> Result<bool, SdkError> {
        self.apply_self_sync_exact_at_hlc(source, conversation, value, exact_body, None)
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn apply_self_sync_exact_at_hlc(
        &self,
        source: &RootQualifiedDeviceRef,
        conversation: &str,
        value: &g::SelfSync,
        exact_body: &[u8],
        inbound_hlc: Option<u64>,
    ) -> Result<bool, SdkError> {
        self.authorize_self_sync_value(source, conversation, Some(value))?;
        self.note_device_seen(source)?;
        // A register is applied only under a roster at or beyond the refresh barrier.
        self.enter_self_sync_refresh()?;
        let operation =
            self_sync::validate(value).map_err(|_| refused("invalid operation payload"))?;
        if operation == Operation::NotepadClear {
            if g::dm_scope::validate_notepad(conversation, source.root_commitment()) != Ok(true) {
                return Err(refused(
                    "notepad_clear requires the account's canonical notepad scope",
                ));
            }
            if source != &self.owned_device_identity()? && inbound_hlc.is_none() {
                return Err(refused("inbound notepad_clear requires authenticated identity hlc"));
            }
        }
        let state_key = key(source.root_commitment(), conversation, value)?;
        let db = self.account_db()?;
        let old = db.load_actor_state::<State>(&state_key)?;
        if self.self_sync_conversation_erased(source.root_commitment(), conversation)? {
            return Ok(false);
        }
        if old.is_none() && value.revision <= self.self_sync_revision_floor(&state_key)? {
            return Ok(false);
        }
        if old.is_none() {
            self.require_self_sync_conversation_capacity(conversation)?;
        }
        let references = self.self_sync_references(conversation, value, true)?;
        let tie_break = body_hash(exact_body)?;
        let wins = old.as_ref().is_none_or(|state| {
            (value.revision, tie_break) > (state.value.revision, state.tie_break)
        });
        if operation == Operation::PinSet
            && self.self_sync_pin_overflow(conversation, &state_key)?
        {
            return Ok(false);
        }
        let ReadRegisters { marker, pending, body: read_body } =
            self.merge_self_sync_read(conversation, value, exact_body, tie_break, old.as_ref())?;
        for reference in &references {
            if db.message_is_deleted(&reference.message_id)? && operation != Operation::ReadThrough
            {
                return Ok(false);
            }
        }
        self.note_self_sync_sibling_reachable(source)?;
        if !wins {
            if let Some(mut state) = old {
                let mut clear_advanced = false;
                if operation == Operation::NotepadClear
                    && let Some(hlc) = inbound_hlc
                    && state.cleared_hlc.is_none_or(|prev| hlc > prev)
                {
                    state.cleared_hlc = Some(hlc);
                    clear_advanced = true;
                }
                let changed = clear_advanced
                    || state.read_marker != marker
                    || state.read_marker_body != read_body
                    || state.pending_read.as_ref().map(|p| (&p.reference, p.revision, p.tie_break))
                        != pending.as_ref().map(|p| (&p.reference, p.revision, p.tie_break));
                if changed {
                    self.retire_self_sync_publications(&state_key)?;
                    state.read_marker = marker;
                    if state.read_marker_body != read_body {
                        state.read_publication_identity = None;
                    }
                    state.read_marker_body = read_body;
                    state.pending_read = pending;
                    state.references = self.self_sync_state_references(
                        conversation,
                        &state.value,
                        state.read_marker.as_ref(),
                        state.pending_read.as_ref(),
                    )?;
                    self.remember_self_sync_revision(
                        conversation,
                        &state_key,
                        state.value.revision,
                    )?;
                    db.persist_actor_state(&state_key, &state)?;
                }
                if clear_advanced {
                    self.apply_inbound_notepad_clear(conversation, state.cleared_hlc)?;
                }
                if operation != Operation::ReadThrough
                    && (value.revision, tie_break) < (state.value.revision, state.tie_break)
                {
                    self.queue_self_sync_repair(source, &state_key, &state)?;
                }
                return Ok(changed);
            }
            return Ok(false);
        }
        let cleared_hlc = if operation == Operation::NotepadClear {
            old.as_ref().and_then(|s| s.cleared_hlc).into_iter().chain(inbound_hlc).max()
        } else {
            old.as_ref().and_then(|s| s.cleared_hlc)
        };
        self.retire_self_sync_publications(&state_key)?;
        self.remember_self_sync_revision(conversation, &state_key, value.revision)?;
        db.persist_actor_state(
            &state_key,
            &State {
                conversation_id: conversation.to_owned(),
                value: value.clone(),
                exact_body: exact_body.to_vec(),
                tie_break,
                publication_identity: None,
                read_publication_identity: None,
                references: self.self_sync_state_references(
                    conversation,
                    value,
                    marker.as_ref(),
                    pending.as_ref(),
                )?,
                read_marker: marker,
                read_marker_body: read_body,
                cleared_hlc,
                pending_read: pending,
            },
        )?;
        apply_list_state_self_sync_projection(db, conversation, operation)?;
        if operation == Operation::NotepadClear && inbound_hlc.is_some() {
            self.apply_inbound_notepad_clear(conversation, cleared_hlc)?;
        }
        Ok(true)
    }

    fn require_self_sync_conversation_capacity(&self, conversation: &str) -> Result<(), SdkError> {
        let db = self.account_db()?;
        if db.client_record("conversation", conversation)?.is_none() {
            let mut conversations = std::collections::BTreeSet::new();
            for scope in db.actor_state_keys("self-sync/state/")? {
                if let Some(state) = db.load_actor_state::<State>(&scope)? {
                    if state.conversation_id == conversation {
                        conversations.insert(conversation.to_owned());
                        break;
                    }
                    if db.client_record("conversation", &state.conversation_id)?.is_none() {
                        conversations.insert(state.conversation_id);
                    }
                }
            }
            if !conversations.contains(conversation)
                && conversations.len() >= SELF_SYNC_MAX_UNSEEN_CONVERSATIONS
            {
                return Err(refused("unseen conversation limit reached"));
            }
        }
        Ok(())
    }

    fn merge_self_sync_read(
        &self,
        conversation: &str,
        value: &g::SelfSync,
        exact_body: &[u8],
        tie_break: [u8; 32],
        old: Option<&State>,
    ) -> Result<ReadRegisters, SdkError> {
        let mut marker = old.and_then(|state| state.read_marker.clone());
        let mut pending = old.and_then(|state| state.pending_read.clone());
        if let Some(reference) = value.read_through.as_ref() {
            let id = ramflux_protocol::encode_base64url(&reference.id);
            if self.direct_message_by_id(&id)?.is_none()
                && pending
                    .as_ref()
                    .is_none_or(|old| (value.revision, tie_break) > (old.revision, old.tie_break))
            {
                pending = Some(PendingRead {
                    exact_body: exact_body.to_vec(),
                    reference: reference.clone(),
                    revision: value.revision,
                    tie_break,
                });
            }
        }
        if value.operation == 1 {
            self.advance_self_sync_read(conversation, value.read_through.as_ref(), &mut marker)?;
        }
        let mut read_body = old.and_then(|state| state.read_marker_body.clone());
        if old.and_then(|state| state.read_marker.as_ref()) != marker.as_ref() {
            read_body = None;
        }
        if marker.is_some()
            && marker.as_ref() == value.read_through.as_ref()
            && read_body
                .as_ref()
                .is_none_or(|body| (value.revision, tie_break) > (body.revision, body.tie_break))
        {
            read_body = Some(ReadBody {
                revision: value.revision,
                tie_break,
                exact_body: exact_body.to_vec(),
            });
        }
        Ok(ReadRegisters { marker, pending, body: read_body })
    }

    pub(crate) fn resolve_self_sync_read_references(
        &self,
        conversation: &str,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        for key in db.actor_state_keys("self-sync/state/")? {
            let Some(mut state) = db.load_actor_state::<State>(&key)? else {
                continue;
            };
            if state.conversation_id != conversation {
                continue;
            }
            if let Some(pending) = state.pending_read.clone() {
                self.advance_self_sync_read(
                    conversation,
                    Some(&pending.reference),
                    &mut state.read_marker,
                )?;
                if state.read_marker.as_ref() == Some(&pending.reference)
                    && state.read_marker_body.as_ref().is_none_or(|body| {
                        (pending.revision, pending.tie_break) > (body.revision, body.tie_break)
                    })
                {
                    self.retire_self_sync_publications(&key)?;
                    state.read_publication_identity = None;
                    state.read_marker_body = Some(ReadBody {
                        revision: pending.revision,
                        tie_break: pending.tie_break,
                        exact_body: pending.exact_body.clone(),
                    });
                }
                let id = ramflux_protocol::encode_base64url(&pending.reference.id);
                if self.self_sync_read_order(&id)?.is_some() || db.message_is_deleted(&id)? {
                    state.pending_read = None;
                }
                state.references = self.self_sync_state_references(
                    conversation,
                    &state.value,
                    state.read_marker.as_ref(),
                    state.pending_read.as_ref(),
                )?;
                self.remember_self_sync_revision(conversation, &key, state.value.revision)?;
                db.persist_actor_state(&key, &state)?;
            }
        }
        Ok(())
    }

    /// Queue the exact accepted registers for a newly enrolled or restored sibling.
    /// # Errors
    /// Requires same-root Sync authority and returns storage errors.
    pub fn bootstrap_self_sync(&self, sibling: &RootQualifiedDeviceRef) -> Result<(), SdkError> {
        if sibling.root_commitment() != self.own_account_anchor()? {
            return Err(refused("foreign bootstrap target"));
        }
        self.require_native_operation(sibling, NativeOperation::Sync)?;
        self.require_native_operation(&self.owned_device_identity()?, NativeOperation::Sync)?;
        Self::require_self_sync_floor_bootstrap()?;
        let db = self.account_db()?;
        db.write_transaction(|| {
            for scope in db.actor_state_keys("self-sync/state/")? {
                if let Some(state) = db.load_actor_state::<State>(&scope)? {
                    self.queue_self_sync_repair(sibling, &scope, &state)?;
                }
            }
            Ok(())
        })
    }

    fn self_sync_pin_overflow(
        &self,
        conversation: &str,
        state_key: &str,
    ) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        if db.load_actor_state::<State>(state_key)?.is_some_and(|state| state.value.operation == 4)
        {
            return Ok(false);
        }
        let mut count = 0;
        for key in db.actor_state_keys("self-sync/state/")? {
            if db.load_actor_state::<State>(&key)?.is_some_and(|state| {
                state.conversation_id == conversation && state.value.operation == 4
            }) {
                count += 1;
            }
        }
        Ok(count >= SELF_SYNC_MAX_PINS_PER_CONVERSATION)
    }

    fn queue_self_sync_repair(
        &self,
        source: &RootQualifiedDeviceRef,
        scope: &str,
        state: &State,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let epoch = if source == &self.owned_device_identity()? {
            self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?.device_epoch
        } else if let Some(authority) = self
            .current_custody_authority(source.root_commitment(), crate::custody::network_now()?)?
        {
            authority
                .envelope()
                .body
                .devices
                .iter()
                .find(|entry| entry.device_id == source.device_id())
                .map(|entry| entry.device_epoch)
                .ok_or_else(|| refused("repair target epoch missing"))?
        } else {
            db.client_device_record(source)?
                .and_then(|record| record["device_epoch"].as_u64())
                .ok_or_else(|| refused("repair target epoch missing"))?
        };
        let local = self.owned_device_identity()?;
        let local_epoch = self.self_sync_target_epoch(&local)?;
        let target_certificate = self.self_sync_target_certificate(source)?;
        let id = ramflux_protocol::encode_base64url(ramflux_protocol::canonical_json_bytes(&(
            scope,
            local.storage_key(),
            local_epoch,
            source.storage_key(),
            epoch,
            &target_certificate,
            state.value.revision,
            state.tie_break,
            state.read_marker_body.as_ref().map(|body| (body.revision, body.tie_break)),
        ))?);
        let sent = format!("self-sync/repair-sent/{id}");
        if db.actor_state_exists(&sent)? {
            return Ok(());
        }
        let marker = serde_json::json!({
            "conversation_id": state.conversation_id, "scope":scope, "references":state.references,
        });
        self.persist_self_sync_owned_state(&format!("self-sync/repair/{id}"), &serde_json::json!({
            "conversation_id": state.conversation_id, "scope":scope, "target": source.storage_key(), "target_epoch": epoch, "target_certificate": target_certificate,
            "exact_body": state.exact_body, "references": state.references,
            "read_marker_body": state.read_marker_body.as_ref().map(|body| &body.exact_body),
        }), &state.references)?;
        self.persist_self_sync_owned_state(&sent, &marker, &state.references)?;
        Ok(())
    }

    fn self_sync_state_references(
        &self,
        conversation: &str,
        value: &g::SelfSync,
        marker: Option<&g::MessageRef>,
        pending: Option<&PendingRead>,
    ) -> Result<Vec<Reference>, SdkError> {
        let mut references = self.self_sync_references(conversation, value, false)?;
        for reference in marker.into_iter().chain(pending.map(|pending| &pending.reference)) {
            let message_id = ramflux_protocol::encode_base64url(&reference.id);
            if !references.iter().any(|reference| reference.message_id == message_id) {
                references.push(Reference { message_id });
            }
        }
        references.sort_by(|left, right| left.message_id.cmp(&right.message_id));
        Ok(references)
    }

    fn self_sync_references(
        &self,
        conversation: &str,
        value: &g::SelfSync,
        validate_known: bool,
    ) -> Result<Vec<Reference>, SdkError> {
        let mut references = Vec::new();
        let draft_refs = value
            .draft
            .iter()
            .flat_map(|draft| {
                [
                    draft.reply_to.as_ref(),
                    draft.forward.as_ref().and_then(|forward| forward.original.as_ref()),
                ]
            })
            .flatten();
        for reference in [value.read_through.as_ref(), value.pin.as_ref()]
            .into_iter()
            .flatten()
            .chain(draft_refs)
        {
            if reference.conversation_id != conversation {
                return Err(refused("reference belongs to another conversation"));
            }
            let id = ramflux_protocol::encode_base64url(&reference.id);
            if validate_known && self.self_sync_reference_matches(reference)? == Some(false) {
                return Err(refused("reference does not match authenticated target"));
            }
            if validate_known
                && !self.account_db()?.message_is_deleted(&id)?
                && let Some(target) = self.direct_message_by_id(&id)?
                && target.conversation_id != conversation
            {
                return Err(refused("reference belongs to another conversation"));
            }
            references.push(Reference { message_id: id });
        }
        Ok(references)
    }

    fn advance_self_sync_read(
        &self,
        conversation: &str,
        incoming: Option<&g::MessageRef>,
        marker: &mut Option<g::MessageRef>,
    ) -> Result<(), SdkError> {
        let Some(reference) = incoming else {
            return Ok(());
        };
        let id = ramflux_protocol::encode_base64url(&reference.id);
        if reference.conversation_id != conversation
            || self.self_sync_reference_matches(reference)? != Some(true)
            || self.account_db()?.message_is_deleted(&id)?
        {
            return Ok(());
        }
        let Some(order) = self.self_sync_read_order(&id)? else {
            return Ok(());
        };
        if let Some(previous) = marker.as_ref() {
            let previous_id = ramflux_protocol::encode_base64url(&previous.id);
            if self.self_sync_read_order(&previous_id)?.is_some_and(|previous| previous >= order) {
                return Ok(());
            }
        }
        let reader = self.owned_device_identity()?;
        if let Some(current) = self
            .account_db()?
            .conversation_read_position(conversation, Some(&reader))?
            .read_through_message_id
            && self.self_sync_read_order(&current)?.is_some_and(|current| current > order)
        {
            return Ok(());
        }
        self.account_db()?.mark_read(conversation, &reader, &id)?;
        *marker = Some(reference.clone());
        Ok(())
    }

    // A matching application id alone cannot authorize a reference to another root
    // or conversation. Unknown identities remain parked until authenticated receipt.
    fn self_sync_reference_matches(
        &self,
        reference: &g::MessageRef,
    ) -> Result<Option<bool>, SdkError> {
        let id = ramflux_protocol::encode_base64url(&reference.id);
        let identity = self
            .account_db()?
            .load_actor_state::<g::EventIdentity>(&format!("routed/generated-identity/{id}"))?;
        Ok(identity.map(|identity| {
            identity.id == reference.id
                && identity.conversation_id == reference.conversation_id
                && identity
                    .author
                    .as_ref()
                    .is_some_and(|author| author.account_anchor == reference.author_anchor)
        }))
    }

    fn self_sync_read_order(&self, id: &str) -> Result<Option<DisplayOrder>, SdkError> {
        let Some(identity) = self
            .account_db()?
            .load_actor_state::<g::EventIdentity>(&format!("routed/generated-identity/{id}"))?
        else {
            return Ok(None);
        };
        Ok(Some(
            g::identity::order_key(&identity)
                .map_err(|_| refused("read target identity incomplete"))?,
        ))
    }

    /// Commit one `ReadThrough` when `message_id` is strictly ahead of the stored marker.
    /// The same cursor again publishes nothing.
    ///
    /// # Errors
    /// Returns storage and self-sync errors when the advancing commit fails.
    pub(crate) fn commit_read_through(
        &self,
        conversation: &str,
        message_id: &str,
    ) -> Result<(), SdkError> {
        let Some(reference) = self.read_through_reference(conversation, message_id)? else {
            return Ok(());
        };
        let scope = g::SelfSync {
            operation: Operation::ReadThrough as u32,
            read_through: Some(reference),
            revision: 1,
            ..Default::default()
        };
        if let Some(state) = self.self_sync_state(conversation, &scope)? {
            let current = scope.read_through.as_ref();
            if state.read_marker.as_ref() == current || state.value.read_through.as_ref() == current
            {
                return Ok(());
            }
            if let Some(marker) = state.read_marker.as_ref() {
                let marker_id = ramflux_protocol::encode_base64url(&marker.id);
                let previous = self.self_sync_read_order(&marker_id)?;
                let incoming = self.self_sync_read_order(message_id)?;
                if previous.is_some_and(|previous| incoming.is_some_and(|next| previous >= next)) {
                    return Ok(());
                }
            }
        }
        let (inner, id) = self.account_db()?.write_transaction(|| {
            let value = self.change_self_sync(conversation, scope)?;
            let inner = self.self_sync_publication_inner(conversation, &value)?;
            let (identity, _) = Self::decode_generated_inner(&inner)?;
            Ok::<_, SdkError>((inner, ramflux_protocol::encode_base64url(&identity.id)))
        })?;
        let deferred_key = format!("{DEFERRED_READ_THROUGH_PREFIX}{conversation}");
        match crate::bus::own_device_copy::stage_coalesced_read_through(
            self,
            crate::client::own_device_copy::OwnMessageInput {
                payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                id: &id,
                created_at: crate::time::now_unix_timestamp(),
                conversation,
                body: &inner,
            },
            Some(("message", message_id)),
        ) {
            Ok(()) => {
                self.account_db()?.remove_actor_state(&deferred_key)?;
                Ok(())
            }
            Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => {
                self.account_db()?.persist_message_actor_state(
                    message_id,
                    &deferred_key,
                    &message_id.to_owned(),
                )?;
                tracing::warn!(
                    %error,
                    conversation,
                    message_id,
                    "local DM read marker committed; sibling ReadThrough fanout deferred under full own-device queue"
                );
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn flush_deferred_read_through(&self) -> Result<(), SdkError> {
        self.flush_deferred_notepad_clear()?;
        let db = self.account_db()?;
        let keys = db.actor_state_keys(DEFERRED_READ_THROUGH_PREFIX)?;
        if keys.is_empty() {
            return Ok(());
        }
        let own = self.owned_device_identity()?;
        for key in keys {
            if !crate::bus::own_device_copy::has_stage_headroom(self)? {
                break;
            }
            let Some(conversation) = key.strip_prefix(DEFERRED_READ_THROUGH_PREFIX) else {
                continue;
            };
            let Some(message_id) = db.load_actor_state::<String>(&key)? else {
                continue;
            };
            if self.self_sync_conversation_erased(own.root_commitment(), conversation)?
                || db.message_is_deleted(&message_id)?
            {
                db.remove_actor_state(&key)?;
                continue;
            }
            let Some((inner, id, owner_msg_id)) =
                self.rebuild_deferred_read_through_publication(conversation, &message_id)?
            else {
                db.remove_actor_state(&key)?;
                continue;
            };
            match crate::bus::own_device_copy::stage_coalesced_read_through(
                self,
                crate::client::own_device_copy::OwnMessageInput {
                    payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                    id: &id,
                    created_at: crate::time::now_unix_timestamp(),
                    conversation,
                    body: &inner,
                },
                Some(("message", owner_msg_id.as_str())),
            ) {
                Ok(()) => {
                    db.remove_actor_state(&key)?;
                }
                Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => break,
                Err(error) => {
                    tracing::debug!(%error, conversation, "deferred ReadThrough flush skipped");
                }
            }
        }
        Ok(())
    }

    fn rebuild_deferred_read_through_publication(
        &self,
        conversation: &str,
        message_id: &str,
    ) -> Result<Option<(Vec<u8>, String, String)>, SdkError> {
        let Some(reference) = self.read_through_reference(conversation, message_id)? else {
            return Ok(None);
        };
        let probe = g::SelfSync {
            operation: Operation::ReadThrough as u32,
            read_through: Some(reference),
            revision: 1,
            ..Default::default()
        };
        let Some(state) = self.self_sync_state(conversation, &probe)? else {
            return Ok(None);
        };
        let Some(marker) = state.read_marker.as_ref() else {
            return Ok(None);
        };
        let owner_msg_id = ramflux_protocol::encode_base64url(&marker.id);
        if self.account_db()?.message_is_deleted(&owner_msg_id)? {
            return Ok(None);
        }
        let value = if state.value.operation == Operation::ReadThrough as u32
            && state.value.read_through.as_ref() == Some(marker)
        {
            state.value.clone()
        } else if let Some(body) = state.read_marker_body.as_ref() {
            self_sync::decode_stored_body(&body.exact_body)
                .map_err(|_| refused("invalid stored publication body"))?
        } else {
            return Ok(None);
        };
        let inner = self.self_sync_publication_inner(conversation, &value)?;
        let (identity, _) = Self::decode_generated_inner(&inner)?;
        Ok(Some((inner, ramflux_protocol::encode_base64url(&identity.id), owner_msg_id)))
    }

    fn read_through_reference(
        &self,
        conversation: &str,
        message_id: &str,
    ) -> Result<Option<g::MessageRef>, SdkError> {
        let Some(identity) = self.account_db()?.load_actor_state::<g::EventIdentity>(&format!(
            "routed/generated-identity/{message_id}"
        ))?
        else {
            return Ok(None);
        };
        if identity.conversation_id != conversation
            || identity.id.len() != 32
            || ramflux_protocol::encode_base64url(&identity.id) != message_id
        {
            return Ok(None);
        }
        let Some(author) = identity.author else {
            return Ok(None);
        };
        if author.account_anchor.is_empty() {
            return Ok(None);
        }
        Ok(Some(g::MessageRef {
            id: identity.id,
            conversation_id: conversation.to_owned(),
            author_anchor: author.account_anchor,
        }))
    }
}

#[cfg(test)]
mod refresh_tests;
#[cfg(test)]
mod tests;

mod publication;

impl RamfluxClient {
    /// Best-effort own-device sync of content-free list-state transitions (`archived`, `hidden`).
    /// Never blocks or fails a local offline list-state mutation when single-device or gated.
    pub(crate) fn commit_list_state_sync(&self, conversation: &str, operation: Operation) {
        if self.device_branch.is_none()
            || !matches!(
                operation,
                Operation::ArchiveSet
                    | Operation::ArchiveClear
                    | Operation::HideSet
                    | Operation::HideClear
            )
        {
            return;
        }
        let scope = g::SelfSync { operation: operation as u32, revision: 1, ..Default::default() };
        let Ok(Some(db)) = self.account_db().map(Some) else {
            return;
        };
        if let Ok(Some(existing)) = self.self_sync_state(conversation, &scope)
            && existing.value.operation == operation as u32
        {
            return;
        }
        let staged = db.write_transaction(|| {
            let value = self.change_self_sync(conversation, scope)?;
            let inner = self.self_sync_publication_inner(conversation, &value)?;
            let (identity, _) = Self::decode_generated_inner(&inner)?;
            Ok::<_, SdkError>((inner, ramflux_protocol::encode_base64url(&identity.id)))
        });
        if let Ok((inner, id)) = staged {
            let _ = crate::bus::own_device_copy::stage_coalesced_self_sync_family(
                self,
                crate::client::own_device_copy::OwnMessageInput {
                    payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                    id: &id,
                    created_at: crate::time::now_unix_timestamp(),
                    conversation,
                    body: &inner,
                },
                operation.family(),
                None,
            );
        }
    }

    /// Returns the highest causal HLC cleared on Notepad, if a `NotepadClear` register exists.
    pub(crate) fn notepad_cleared_hlc(&self, conversation: &str) -> Result<Option<u64>, SdkError> {
        let scope = g::SelfSync {
            operation: Operation::NotepadClear as u32,
            revision: 1,
            ..Default::default()
        };
        Ok(self.self_sync_state(conversation, &scope)?.and_then(|state| state.cleared_hlc))
    }

    fn apply_inbound_notepad_clear(
        &self,
        conversation: &str,
        cutoff_hlc: Option<u64>,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let now_u64 = crate::attachment_send::unix_now()?;
        db.join_write(|| {
            let existing = db.direct_messages(conversation)?;
            let mut previews = Vec::new();
            for row in &existing {
                if let Some(cutoff) = cutoff_hlc {
                    let row_hlc = db
                        .load_actor_state::<u64>(&format!(
                            "routed/generated-order/{}",
                            row.message_id
                        ))?
                        .or_else(|| {
                            db.load_actor_state::<g::EventIdentity>(&format!(
                                "routed/generated-identity/{}",
                                row.message_id
                            ))
                            .ok()
                            .flatten()
                            .map(|id| id.hlc)
                        });
                    if row_hlc.is_some_and(|hlc| hlc > cutoff) {
                        continue;
                    }
                }
                previews
                    .extend(crate::bus::dispatch::object_erasure::preview(db, &row.message_id)?);
                crate::attachment_send::fence_deleted(db, &row.message_id, now_u64)?;
                crate::client::voice_played::clear_dm_played(db, conversation, &row.message_id)?;
            }
            let (messages_erased, _) =
                db.purge_notepad_history_through_hlc(conversation, cutoff_hlc)?;
            if cutoff_hlc.is_none() || db.direct_messages(conversation)?.iter().all(|r| r.deleted) {
                crate::client::voice_transcript::clear_conversation_transcripts(db, conversation)?;
            }
            let _ = crate::bus::dispatch::object_erasure::confirm_counts(db, &previews)?;
            self.scrub_notepad_pending_edits(conversation, cutoff_hlc)?;
            let now_ts = crate::time::now_unix_timestamp();
            let hlc_tag = cutoff_hlc.unwrap_or(0);
            db.append_journal(
                &format!("notepad-clear/{conversation}/{hlc_tag}/{now_ts}"),
                "conversation.updated",
                &serde_json::json!({
                    "conversation_id": conversation,
                    "cleared": true,
                    "messages_erased": messages_erased,
                }),
                now_ts,
                None,
            )?;
            Ok(())
        })
    }

    /// Commits a new `NotepadClear` revision on the canonical Notepad conversation, records
    /// its causal HLC cutoff, and reliably stages `own_device_copy` sync to all linked own
    /// devices across primary and secondary devices (even under stale directory head cache,
    /// active restore-refresh quiet timer, or a full `own-device/send/` queue).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn commit_notepad_clear_sync(&self, conversation: &str) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let own_root = self.own_account_anchor()?;
        if g::dm_scope::validate_notepad(conversation, &own_root) != Ok(true) {
            return Err(refused("notepad_clear requires canonical own notepad scope"));
        }
        let Some(source) = self.read_device_identity()? else {
            return Ok(());
        };
        if source.root_commitment() != own_root {
            return Err(refused("foreign root"));
        }
        if let Err(
            SdkError::FreshHeadRequired { root } | SdkError::SenderManifestRequired { root },
        ) = self.require_native_operation(&source, NativeOperation::Sync)
        {
            self.manifest_demand.request(&root);
        }

        let probe = g::SelfSync {
            operation: Operation::NotepadClear as u32,
            revision: 1,
            ..Default::default()
        };
        let state_key = key(&own_root, conversation, &probe)?;
        let (inner, id, clear_hlc) = db.write_transaction(|| {
            let old = db.load_actor_state::<State>(&state_key)?;
            let next_rev = old
                .as_ref()
                .map_or(0, |state| state.value.revision)
                .max(self.self_sync_revision_floor(&state_key)?)
                .checked_add(1)
                .ok_or_else(|| refused("revision exhausted"))?;
            if next_rev == u64::MAX {
                return Err(refused("revision exhausted"));
            }
            let value = g::SelfSync {
                operation: Operation::NotepadClear as u32,
                revision: next_rev,
                ..Default::default()
            };
            let exact_body = value.encode_to_vec();
            let tie_break = body_hash(&exact_body)?;
            let identity = self.allocate_generated_identity(
                conversation,
                crate::client::generated_identity::now_ms(),
                true,
            )?;
            g::identity::verify(&identity)
                .map_err(|_| refused("invalid notepad_clear publication identity"))?;
            let clear_hlc = old
                .as_ref()
                .and_then(|s| s.cleared_hlc)
                .into_iter()
                .chain(Some(identity.hlc))
                .max()
                .unwrap_or(identity.hlc);
            self.retire_self_sync_publications(&state_key)?;
            self.remember_self_sync_revision(conversation, &state_key, value.revision)?;
            db.persist_actor_state(
                &state_key,
                &State {
                    conversation_id: conversation.to_owned(),
                    value: value.clone(),
                    exact_body: exact_body.clone(),
                    tie_break,
                    publication_identity: Some(identity.clone()),
                    read_publication_identity: None,
                    references: Vec::new(),
                    read_marker: old.as_ref().and_then(|s| s.read_marker.clone()),
                    read_marker_body: old.as_ref().and_then(|s| s.read_marker_body.clone()),
                    cleared_hlc: Some(clear_hlc),
                    pending_read: old.and_then(|s| s.pending_read),
                },
            )?;
            let layer = Self::required_content_layer(&g::Content {
                value: Some(g::content::Value::SelfSync(value)),
            })?;
            let inner =
                g::Inner { layer, kind: 12, identity: Some(identity.clone()), body: exact_body }
                    .encode_to_vec();
            Ok::<_, SdkError>((inner, ramflux_protocol::encode_base64url(&identity.id), clear_hlc))
        })?;

        match crate::bus::own_device_copy::stage_coalesced_self_sync_family(
            self,
            crate::client::own_device_copy::OwnMessageInput {
                payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                id: &id,
                created_at: crate::time::now_unix_timestamp(),
                conversation,
                body: &inner,
            },
            Operation::NotepadClear.family(),
            Some(clear_hlc),
        ) {
            Ok(()) => {
                db.remove_actor_state(DEFERRED_NOTEPAD_CLEAR_KEY)?;
                Ok(())
            }
            Err(error)
                if crate::bus::own_device_copy::is_capacity_exceeded(&error)
                    || self.require_backup_outbound_ready().is_err() =>
            {
                let encoded = ramflux_protocol::encode_base64url(&inner);
                db.persist_actor_state(
                    DEFERRED_NOTEPAD_CLEAR_KEY,
                    &serde_json::json!({
                        "conversation": conversation,
                        "id": id,
                        "inner_b64": encoded,
                        "clear_hlc": clear_hlc,
                    }),
                )?;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn flush_deferred_notepad_clear(&self) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let Some(saved) = db.load_actor_state::<serde_json::Value>(DEFERRED_NOTEPAD_CLEAR_KEY)?
        else {
            return Ok(());
        };
        if self.require_backup_outbound_ready().is_err() {
            return Ok(());
        }
        let (Some(conversation), Some(id), Some(inner_b64), Some(clear_hlc)) = (
            saved.get("conversation").and_then(serde_json::Value::as_str),
            saved.get("id").and_then(serde_json::Value::as_str),
            saved.get("inner_b64").and_then(serde_json::Value::as_str),
            saved.get("clear_hlc").and_then(serde_json::Value::as_u64),
        ) else {
            db.remove_actor_state(DEFERRED_NOTEPAD_CLEAR_KEY)?;
            return Ok(());
        };
        let Ok(inner) = ramflux_protocol::decode_base64url(inner_b64) else {
            db.remove_actor_state(DEFERRED_NOTEPAD_CLEAR_KEY)?;
            return Ok(());
        };
        match crate::bus::own_device_copy::stage_coalesced_self_sync_family(
            self,
            crate::client::own_device_copy::OwnMessageInput {
                payload_kind: crate::client::own_device_copy::OwnPayloadKind::RawInner,
                id,
                created_at: crate::time::now_unix_timestamp(),
                conversation,
                body: &inner,
            },
            Operation::NotepadClear.family(),
            Some(clear_hlc),
        ) {
            Ok(()) => {
                db.remove_actor_state(DEFERRED_NOTEPAD_CLEAR_KEY)?;
                Ok(())
            }
            Err(error) if crate::bus::own_device_copy::is_capacity_exceeded(&error) => Ok(()),
            Err(error) => {
                tracing::debug!(%error, "deferred NotepadClear flush skipped");
                Ok(())
            }
        }
    }

    /// Live read marks and content-free `archive`/`hide`/`notepad_clear` flags carry no message bodies
    /// or message references. Replaceable content registers (`Draft`/`Pin`/`Mute`) still require bootstrap.
    pub(crate) fn require_self_sync_live_read(value: &g::SelfSync) -> Result<(), SdkError> {
        if matches!(
            self_sync::validate(value),
            Ok(Operation::ReadThrough
                | Operation::ArchiveSet
                | Operation::ArchiveClear
                | Operation::HideSet
                | Operation::HideClear
                | Operation::NotepadClear)
        ) {
            return Ok(());
        }
        Self::require_self_sync_floor_bootstrap()
    }

    pub(crate) fn require_self_sync_live_read_body(body: &[u8]) -> Result<(), SdkError> {
        match self_sync::decode_stored_body(body) {
            Ok(value) => Self::require_self_sync_live_read(&value),
            Err(_) => Self::require_self_sync_floor_bootstrap(),
        }
    }

    /// CLOSED v0: the current profile has no authenticated floor/erase carrier.
    /// A descriptor amendment and audited atomic bootstrap are required to open it.
    pub(crate) fn require_self_sync_floor_bootstrap() -> Result<(), SdkError> {
        Err(SdkError::InboundPending(
            "self sync: authenticated floor/erase bootstrap is unavailable".into(),
        ))
    }
}
