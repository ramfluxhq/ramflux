// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Generated receive projection. Called only after source, AEAD and C verification, inside W1.
use super::{Kind, Opened, invalid};
use crate::client::identity_authority::{HeadUse, NativeOperation};
use crate::{GatewayInboxEntry, RamfluxClient, SdkError};
use prost::Message as _;
use ramflux_protocol::message::{
    self as g,
    validation::{self, ScanOutcome},
};
use ramflux_storage::{MessageMetadata, RawInnerCopyKind, RawInnerCopyWrite};
use serde::{Deserialize, Serialize};

pub(super) enum GeneratedProjection {
    Handled(Option<Vec<u8>>),
}

struct GeneratedCommit<'a> {
    opened: &'a Opened,
    entry: &'a GatewayInboxEntry,
    bytes: &'a [u8],
    metadata: Option<&'a MessageMetadata>,
    identity: Option<g::EventIdentity>,
}

pub(super) fn mutation_erasure_targets(
    bytes: &[u8],
) -> (bool, Vec<super::committed::ErasureTarget>) {
    let Ok(inner) = g::Inner::decode(bytes) else {
        return (false, Vec::new());
    };
    if matches!(inner.kind, 3..=5) {
        return nested_erasure_targets(bytes);
    }
    if inner.kind == 8
        && let Ok(control) = g::Control::decode(inner.body.as_slice())
    {
        match control.payload {
            Some(g::control::Payload::OwnMessageCopy(copy)) => {
                return own_copy_erasure_targets(&copy);
            }
            Some(g::control::Payload::OwnHistory(page)) => {
                let mut targets = Vec::new();
                let mut delete = false;
                for item in page.items {
                    let (is_delete, owners) = nested_erasure_targets(&item.exact_inner);
                    delete |= is_delete;
                    targets.extend(owners);
                }
                return (delete, targets);
            }
            _ => (),
        }
    }
    (false, Vec::new())
}

// These are ownership hints only. The caller commits them only after native own-root
// transport and original-item authority succeed in the same writer transaction.
fn own_copy_erasure_targets(
    copy: &g::OwnMessageCopy,
) -> (bool, Vec<super::committed::ErasureTarget>) {
    let bytes = match copy.payload.as_ref() {
        Some(g::own_message_copy::Payload::Item(item)) => item.exact_inner.as_slice(),
        Some(g::own_message_copy::Payload::Sent(sent)) => sent.exact_inner.as_slice(),
        None => return (false, Vec::new()),
    };
    nested_erasure_targets(bytes)
}

fn nested_erasure_targets(bytes: &[u8]) -> (bool, Vec<super::committed::ErasureTarget>) {
    let Ok(inner) = g::Inner::decode(bytes) else {
        return (false, Vec::new());
    };
    let ids = match inner.kind {
        1 => inner.identity.into_iter().map(|identity| identity.id).collect::<Vec<_>>(),
        3 => g::Edit::decode(inner.body.as_slice())
            .ok()
            .and_then(|edit| edit.target)
            .into_iter()
            .map(|target| target.id)
            .collect(),
        4 => return (true, Vec::new()),
        5 => g::Reaction::decode(inner.body.as_slice())
            .ok()
            .and_then(|reaction| reaction.target)
            .into_iter()
            .map(|target| target.id)
            .collect(),
        _ => Vec::new(),
    };
    (
        false,
        ids.into_iter()
            .map(|id| super::committed::ErasureTarget {
                message_id: ramflux_protocol::encode_base64url(id),
            })
            .collect(),
    )
}

/// Only immutable authenticated receive provenance is retained, never a fresh authority grant.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Provenance {
    pub source: String,
    pub conversation: String,
    pub message: String,
    pub envelope_id: String,
    pub payload_hash: String,
    pub expires_at: i64,
    pub original_mode: String,
    pub source_epoch: u64,
    pub original_route: String,
    pub outer_receipt_key: String,
    #[serde(default)]
    pub source_evidence_copy: Option<String>,
    pub received_erasure_generation: i64,
}

impl RamfluxClient {
    pub(super) fn project_generated_entry(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        bytes: &[u8],
        metadata: Option<&MessageMetadata>,
    ) -> Result<GeneratedProjection, SdkError> {
        self.project_generated_entry_in(opened, entry, bytes, metadata).map_err(|error| match error
        {
            SdkError::Storage(ramflux_storage::StorageError::UnsupportedRawQuotaExceeded {
                source_anchor,
                scope,
            }) => SdkError::StorageCapacity { source_anchor, scope },
            SdkError::LocalBus(reason) => SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::Content,
                reason,
            },
            SdkError::InboundRejected(reason) => SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::Authority,
                reason,
            },
            other => other,
        })
    }

    fn project_generated_entry_in(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        bytes: &[u8],
        metadata: Option<&MessageMetadata>,
    ) -> Result<GeneratedProjection, SdkError> {
        let scanned =
            validation::scan_inner(bytes).map_err(|error| SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::Content,
                reason: error.to_string(),
            })?;
        let inner = g::Inner::decode(bytes).ok();
        self.authorize_generated_origin(opened, entry, &scanned)?;
        Self::verify_generated_message_header(entry, bytes)?;
        if self.prepare_generated_identity(
            &opened.routing,
            entry,
            bytes,
            scanned.kind,
            inner.as_ref().and_then(|inner| inner.identity.as_ref()),
        )? {
            return Ok(GeneratedProjection::Handled(None));
        }
        self.capture_generated_original_header(entry, bytes)?;
        if scanned.outcome == ScanOutcome::Unsupported
            || inner.as_ref().is_none_or(|inner| inner.identity.is_none())
        {
            self.retain_generated_unsupported(opened, entry, &scanned)?;
            return Ok(GeneratedProjection::Handled(None));
        }
        let content = match g::registry::decode_body(scanned.kind, scanned.body, scanned.layer) {
            Ok(content) => content,
            Err(
                validation::ValidationError::Malformed | validation::ValidationError::Unsupported,
            ) => {
                self.retain_generated_unsupported(opened, entry, &scanned)?;
                return Ok(GeneratedProjection::Handled(None));
            }
            Err(error) => {
                return Err(SdkError::InboundRejected(format!(
                    "invalid generated content: {error}"
                )));
            }
        };
        self.project_known_generated(
            &GeneratedCommit {
                opened,
                entry,
                bytes,
                metadata,
                identity: inner.and_then(|inner| inner.identity),
            },
            content,
        )
    }

    // True means the authenticated identity is already retired, deleted or projected.
    pub(super) fn prepare_generated_identity(
        &self,
        routing: &super::Routing,
        entry: &GatewayInboxEntry,
        bytes: &[u8],
        kind: u32,
        identity: Option<&g::EventIdentity>,
    ) -> Result<bool, SdkError> {
        let Some(identity) = identity else {
            return Ok(false);
        };
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        // Missing directory metadata is the new device not landing in the local roster yet.
        // `device_epoch_of` reads the born roster and, when that is also empty, stays pending
        // instead of a permanent routing refusal.
        let source_epoch = self.device_epoch_of(&source)?;
        if identity.conversation_id != routing.conversation_id
            || identity.author.as_ref().is_none_or(|author| {
                author.account_anchor != source.root_commitment()
                    || author.device_id != source.device_id()
                    || author.device_epoch != source_epoch
            })
        {
            return Err(SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::Identity,
                reason: "identity differs from authenticated source or conversation".into(),
            });
        }

        g::identity::verify(identity).map_err(|_| SdkError::GeneratedRefused {
            code: crate::error::GeneratedRefusalCode::Identity,
            reason: "event id transcript mismatch".into(),
        })?;
        if kind != 12
            && g::dm_scope::is_notepad_id(&routing.conversation_id)
            && let Some(cutoff) = self.notepad_cleared_hlc(&routing.conversation_id)?
            && identity.hlc <= cutoff
        {
            return Ok(true);
        }
        if self.apply_generated_delete_fence(identity)? {
            return Ok(true);
        }
        // An Edit retires the original payload, including fresh recipient copies.
        // Authenticate its outer and header before ignoring it without retention.
        if kind == 1
            && self
                .account_db()?
                .load_actor_state::<bool>(&format!(
                    "routed/report-opening-retired/{}",
                    routing.message_id
                ))?
                .unwrap_or(false)
        {
            return Ok(true);
        }
        if kind == 1
            && let Some(stored) = self.account_db()?.message_content(&routing.message_id)?
        {
            if stored == bytes {
                return Ok(true);
            }
            return Err(SdkError::ReplayMismatch);
        }
        let now_ms = crate::client::generated_identity::now_ms();
        self.merge_generated_clock(identity.hlc, now_ms)?;
        self.account_db()?.persist_message_actor_state(
            &routing.message_id,
            &format!("routed/generated-identity/{}", routing.message_id),
            identity,
        )?;
        let order = crate::client::generated_identity::order_hlc(identity.hlc, now_ms);
        self.account_db()?.persist_message_actor_state(
            &routing.message_id,
            &format!("routed/generated-order/{}", routing.message_id),
            &identity.hlc,
        )?;
        self.account_db()?.persist_message_actor_state(
            &routing.message_id,
            &format!("routed/generated-display-hlc/{}", routing.message_id),
            &order,
        )?;
        Ok(false)
    }

    pub(crate) fn verify_generated_message_header(
        entry: &GatewayInboxEntry,
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        use g::original_header::{self, EvidenceError};
        let issued =
            u64::try_from(entry.envelope.created_at).map_err(|_| invalid("negative issue time"))?;
        let expires = issued
            .checked_add(u64::from(entry.envelope.ttl))
            .ok_or_else(|| invalid("expiry overflow"))?;
        original_header::verify_inner_extension(&entry.envelope.ext, bytes, issued, expires)
            .map_err(|error| SdkError::GeneratedRefused {
                code: if error == EvidenceError::OriginEvidenceMissing {
                    crate::error::GeneratedRefusalCode::OriginEvidenceMissing
                } else {
                    crate::error::GeneratedRefusalCode::OriginCommitmentMismatch
                },
                reason: error.to_string(),
            })
    }

    fn retain_direct_message_origin(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        bytes: &[u8],
        identity: Option<&g::EventIdentity>,
    ) -> Result<(), SdkError> {
        if let Some(origin) = self.capture_retained_origin(opened, entry)? {
            origin.verify(identity.ok_or_else(|| invalid("Message identity missing"))?, bytes)?;
            self.persist_known_origin(&opened.routing.message_id, &origin)?;
        }
        Ok(())
    }

    fn project_known_generated_control(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        identity: &g::EventIdentity,
        control: &g::Control,
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        crate::client::generated_control::validate_control_native(control)?;
        if matches!(control.operation, 1 | 2) {
            self.apply_generated_pair_control(opened, entry, identity, control, bytes)?;
        } else if matches!(control.payload.as_ref(), Some(g::control::Payload::ContactControl(_))) {
            self.receive_generated_contact_control(entry, &opened.routing, bytes)?;
        } else if matches!(control.payload.as_ref(), Some(g::control::Payload::OwnHistory(_))) {
            let scanned = validation::scan_inner(bytes)
                .map_err(|_| invalid("history Control Inner missing"))?;
            self.receive_generated_history_page(entry, scanned.body)?;
        } else if let Some(g::control::Payload::OwnMessageCopy(copy)) = control.payload.as_ref() {
            self.receive_generated_own_message_copy(opened, entry, copy)?;
        } else if let Some(g::control::Payload::OwnContactSync(contact)) = control.payload.as_ref()
        {
            let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
            let applied =
                self.apply_generated_metadata_control_once(entry, identity, bytes, || {
                    self.receive_generated_own_contact_with_origin(
                        contact, &source, identity, bytes,
                    )
                })?;
            if applied {
                // The primary's consent just landed: replay parked Welcomes now, outside the
                // consent transaction so a failed join can never undo the accepted link.
                if let Err(error) =
                    crate::bus::dispatch::conversation_security::replay_admitted_strangers(self)
                {
                    tracing::warn!(%error, "parked Welcome replay after own-contact consent");
                }
            }
        } else if let Some(g::control::Payload::OwnContactTombstone(tombstone)) =
            control.payload.as_ref()
        {
            self.apply_generated_metadata_control_once(entry, identity, bytes, || {
                self.receive_generated_contact_tombstone(tombstone)
            })?;
        } else if let Some(g::control::Payload::OwnLayerRenewal(renewal)) = control.payload.as_ref()
        {
            let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
            self.apply_generated_metadata_control_once(entry, identity, bytes, || {
                self.receive_own_layer_renewal(&source, renewal)
            })?;
        } else if let Some(g::control::Payload::Avatar(author)) = control.payload.as_ref() {
            self.apply_avatar_author(entry, author)?;
        } else if let Some(g::control::Payload::OwnDeviceLabel(label)) = control.payload.as_ref() {
            let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
            self.apply_generated_metadata_control_once(entry, identity, bytes, || {
                self.receive_device_label(&source, label)
            })?;
        } else if let Some(g::control::Payload::OwnGroup(packet)) = control.payload.as_ref() {
            if std::env::var_os("RAMFLUX_OWNER_CONTROL_TRACE").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                let request = match packet.packet.as_ref() {
                    Some(g::own_group_control::Packet::Request(request)) => Some(request),
                    Some(g::own_group_control::Packet::Reply(reply)) => reply.request.as_ref(),
                    _ => None,
                };
                if let Some(request) = request {
                    tracing::debug!(target: "ramflux_sdk::owner_control",
                        operation = %blake3::hash(request.operation_id.as_bytes()).to_hex().chars().take(12).collect::<String>(),
                        group = %blake3::hash(&request.group_id).to_hex().chars().take(12).collect::<String>(),
                        inbox_seq = entry.inbox_seq, stage = "inbox_receipt", "owner control");
                }
            }
            let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
            self.apply_generated_metadata_control_once(entry, identity, bytes, || {
                crate::mls::group::receive_own_control(self, &source, packet)
            })?;
        } else if let Some(g::control::Payload::Friend(friend)) = control.payload.as_ref() {
            self.apply_generated_friend_control(entry, identity, friend, bytes)?;
        } else if let Some(g::control::Payload::RecoveryControl(recovery)) =
            control.payload.as_ref()
        {
            self.apply_generated_recovery(opened, entry, identity, recovery, bytes)?;
        } else if let Some(g::control::Payload::A2i(event)) = control.payload.as_ref() {
            self.apply_generated_a2i(opened, entry, identity, event, bytes)?;
        } else if let Some(g::control::Payload::ObjectRevoke(revoke)) = control.payload.as_ref() {
            self.apply_generated_object_revoke(opened, entry, identity, revoke, bytes)?;
        } else if let Some(g::control::Payload::AgentSync(packet)) = control.payload.as_ref() {
            self.apply_generated_agent_sync(opened, entry, packet)?;
        } else if let Some(g::control::Payload::BlockSync(packet)) = control.payload.as_ref() {
            self.apply_generated_metadata_control_once(entry, identity, bytes, || {
                self.apply_generated_block_sync(entry, packet)
            })?;
        } else if matches!(control.operation, 8 | 10) {
            return Err(SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::Content,
                reason: "HomeMigration and LivePresence are unavailable in v1".into(),
            });
        } else {
            // Only an operation this build has no arm for can arrive here.
            return Err(SdkError::InboundPending(
                "generated control operation is unknown to this build".into(),
            ));
        }
        Ok(())
    }

    fn project_known_generated(
        &self,
        frame: &GeneratedCommit<'_>,
        content: g::Content,
    ) -> Result<GeneratedProjection, SdkError> {
        let GeneratedCommit { opened, entry, bytes, metadata, ref identity } = *frame;
        let projected = match content.value.ok_or_else(|| invalid("generated content missing"))? {
            g::content::Value::Message(message) => {
                let source =
                    self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
                if let Some(reason) = self.friend_rejection_reason(source.root_commitment())? {
                    self.account_db()?.reject_inbox_message(
                        &opened.routing.conversation_id,
                        &opened.routing.message_id,
                        &entry.envelope.source_principal_id,
                        &reason,
                        crate::time::now_unix_timestamp(),
                    )?;
                    None
                } else {
                    self.project_generated_direct_message(frame, &message)?;
                    Some(message.text.into_bytes())
                }
            }
            g::content::Value::Edit(_) => {
                let applied = self.apply_generated_edit_with_metadata(
                    entry,
                    &opened.routing.conversation_id,
                    bytes,
                    metadata,
                )?;
                if applied {
                    self.retain_received_edit_evidence(opened, entry, bytes, identity.as_ref())?;
                }
                None
            }
            g::content::Value::Delete(delete) => {
                self.project_generated_delete_content(opened, entry, identity.as_ref(), &delete)?;
                None
            }
            g::content::Value::Reaction(reaction) => {
                if identity.as_ref().is_none_or(|event| reaction.operation_id != event.id) {
                    return Err(invalid("Reaction operation id mismatch"));
                }
                self.apply_generated_reaction_entry(
                    entry,
                    identity.as_ref().ok_or_else(|| invalid("Reaction identity missing"))?,
                    &opened.routing.conversation_id,
                    &reaction,
                )?;
                None
            }
            g::content::Value::SelfSync(sync) => {
                let source =
                    self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
                let scanned =
                    validation::scan_inner(bytes).map_err(|_| invalid("SelfSync body missing"))?;
                self.apply_self_sync_exact_at_hlc(
                    &source,
                    &opened.routing.conversation_id,
                    &sync,
                    scanned.body,
                    identity.as_ref().map(|id| id.hlc),
                )?;
                None
            }
            g::content::Value::Control(control) => {
                self.project_known_generated_control(
                    opened,
                    entry,
                    identity.as_ref().ok_or_else(|| invalid("Control identity missing"))?,
                    &control,
                    bytes,
                )?;
                None
            }
            value @ (g::content::Value::Call(_)
            | g::content::Value::Surface(_)
            | g::content::Value::Task(_)
            | g::content::Value::Service(_)) => {
                self.project_generated_application(frame, value)?;
                None
            }
            g::content::Value::Receipt(receipt) => {
                self.apply_generated_receipt(
                    entry,
                    identity.as_ref().ok_or_else(|| invalid("Receipt identity missing"))?,
                    &receipt,
                )?;
                None
            }
            g::content::Value::Typing(_) => {
                return Err(invalid("Typing is forbidden on durable admission"));
            }
        };
        Ok(GeneratedProjection::Handled(projected))
    }

    fn project_generated_delete_content(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        identity: Option<&g::EventIdentity>,
        delete: &g::Delete,
    ) -> Result<(), SdkError> {
        let event = identity.ok_or_else(|| invalid("Delete identity missing"))?;
        if delete.tombstone_id.as_slice()
            != g::identity::delete_tombstone(&event.id)
                .map_err(|_| invalid("Delete event id invalid"))?
        {
            return Err(invalid("Delete tombstone id mismatch"));
        }
        self.apply_generated_delete_entry(entry, event, &opened.routing.conversation_id, delete)?;
        Ok(())
    }
    fn project_generated_direct_message(
        &self,
        frame: &GeneratedCommit<'_>,
        message: &g::Message,
    ) -> Result<(), SdkError> {
        Self::attachment_message_content(&message.text, &message.media)?;
        self.ensure_generated_direct_conversation(frame.opened, frame.entry)?;
        if g::dm_scope::is_notepad_id(&frame.opened.routing.conversation_id)
            && let Some(cutoff) = self.notepad_cleared_hlc(&frame.opened.routing.conversation_id)?
            && frame.identity.as_ref().is_some_and(|id| id.hlc <= cutoff)
        {
            return Ok(());
        }
        self.append_plaintext_projection_once(
            &frame.opened.routing.conversation_id,
            &frame.opened.routing.message_id,
            frame.entry,
            frame.bytes,
            frame.metadata,
        )?;
        self.record_received_media_objects(frame, message)?;
        self.retain_direct_message_origin(
            frame.opened,
            frame.entry,
            frame.bytes,
            frame.identity.as_ref(),
        )?;
        let _ = self.account_db()?.unhide_conversation(&frame.opened.routing.conversation_id)?;
        Ok(())
    }

    /// The revoke authorizer needs the admitted message, and a never-imported object
    /// tombstones only when a retention reference supplies its manifest.
    fn record_received_media_objects(
        &self,
        frame: &GeneratedCommit<'_>,
        message: &g::Message,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let message_id = &frame.opened.routing.message_id;
        let conversation_id = &frame.opened.routing.conversation_id;
        db.write_transaction(|| {
            for media in &message.media {
                if media.object_id.is_empty() || media.manifest_digest.is_empty() {
                    continue;
                }
                let existing = db.client_record("object", &media.object_id)?;
                let bound = existing.as_ref().is_some_and(|record| {
                    record
                        .get("message_id")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|id| !id.is_empty())
                });
                if !bound {
                    db.persist_client_record(
                        "object",
                        &media.object_id,
                        &serde_json::json!({
                            "object_id": media.object_id,
                            "message_id": message_id,
                            "conversation_id": conversation_id,
                        }),
                    )?;
                }
                let manifest_hash = ramflux_protocol::encode_base64url(&media.manifest_digest);
                let reference_hash = ramflux_crypto::blake3_256_base64url(
                    "ramflux.object.transport.owner.v1",
                    &ramflux_protocol::canonical_json_bytes(&(
                        &media.object_id,
                        &manifest_hash,
                        message_id,
                    ))?,
                );
                let reference = serde_json::json!({});
                let metadata = serde_json::json!({});
                db.register_object_reference(
                    ramflux_storage::ObjectReferenceAdmission::FreshMessage,
                    &ramflux_storage::ObjectReferenceOwner {
                        reference_hash: &reference_hash,
                        wire_id: &media.object_id,
                        manifest_hash: &manifest_hash,
                        selector: &media.object_id,
                        message_id,
                        reference: &reference,
                        metadata: &metadata,
                    },
                )?;
            }
            Ok::<(), SdkError>(())
        })
    }

    fn project_generated_application(
        &self,
        frame: &GeneratedCommit<'_>,
        value: g::content::Value,
    ) -> Result<(), SdkError> {
        let opened = frame.opened;
        let entry = frame.entry;
        let bytes = frame.bytes;
        let metadata = frame.metadata;
        if g::dm_scope::is_notepad_id(&opened.routing.conversation_id)
            && matches!(
                value,
                g::content::Value::Call(_)
                    | g::content::Value::Surface(_)
                    | g::content::Value::Task(_)
            )
        {
            return Err(invalid("personal notepad refuses Call, Surface, and Task payloads"));
        }
        match value {
            g::content::Value::Call(call) => {
                let native = crate::client::generated_call::native::to_native(call)?;
                self.project_native_call_control(
                    entry,
                    &opened.routing.conversation_id,
                    &native,
                    bytes,
                )?;
            }
            g::content::Value::Surface(surface) => {
                if opened.routing.kind == Kind::Direct {
                    self.ensure_generated_direct_conversation(opened, entry)?;
                }
                self.project_generated_surface(&opened.routing, entry, &surface, bytes, metadata)?;
            }
            g::content::Value::Task(task) => {
                if opened.routing.kind == Kind::Direct {
                    self.ensure_generated_direct_conversation(opened, entry)?;
                }
                self.project_generated_task(&opened.routing, entry, &task, bytes, metadata)?;
            }
            g::content::Value::Service(_) => {
                self.append_plaintext_projection_once(
                    &opened.routing.conversation_id,
                    &opened.routing.message_id,
                    entry,
                    bytes,
                    metadata,
                )?;
            }
            _ => return Err(invalid("structured application kind mismatch")),
        }
        Ok(())
    }

    fn authorize_generated_origin(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        scanned: &validation::ScannedInner<'_>,
    ) -> Result<(), SdkError> {
        self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if scanned.kind == 8 {
            let control = g::Control::decode(scanned.body)
                .map_err(|_| invalid("generated Control missing"))?;
            if matches!(control.operation, 8 | 10) {
                return Err(SdkError::GeneratedRefused {
                    code: crate::error::GeneratedRefusalCode::Content,
                    reason: "HomeMigration and LivePresence are unavailable in v1".into(),
                });
            }
        }
        if (scanned.kind == 1 && opened.routing.kind != Kind::Direct)
            || (scanned.kind == 6 && opened.routing.kind != Kind::Receipt)
            || (scanned.kind == 12 && opened.routing.kind != Kind::Control)
        {
            return Err(SdkError::InboundRejected(
                "generated kind conflicts with authenticated route".into(),
            ));
        }
        if scanned.kind == 7 {
            return Err(SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::TypingDurable,
                reason: "known Typing requires the ephemeral channel".into(),
            });
        }
        self.authorize_generated_scope(opened, entry, scanned)?;
        self.authorize_generated_native_fields(opened, entry, scanned)
    }

    fn authorize_generated_scope(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        scanned: &validation::ScannedInner<'_>,
    ) -> Result<(), SdkError> {
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if g::dm_scope::is_notepad_id(&opened.routing.conversation_id) {
            return self.validate_generated_direct_scope(opened, entry);
        }
        if source.root_commitment() != self.own_account_anchor()?
            && opened.routing.conversation_id.starts_with(g::dm_scope::PREFIX)
        {
            g::dm_scope::validate_direct(
                &opened.routing.conversation_id,
                &self.own_account_anchor()?,
                source.root_commitment(),
            )
            .map_err(|_| invalid("reserved DM root pair mismatch"))?;
        }
        if source.root_commitment() != self.own_account_anchor()?
            && !(scanned.kind == 8
                && g::Control::decode(scanned.body).is_ok_and(|c| matches!(c.operation, 3 | 4)))
        {
            self.validate_generated_direct_scope(opened, entry)?;
        }
        Ok(())
    }

    fn authorize_generated_native_fields(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        scanned: &validation::ScannedInner<'_>,
    ) -> Result<(), SdkError> {
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if scanned.kind == 2 {
            let service =
                g::Service::decode(scanned.body).map_err(|_| invalid("Service missing"))?;
            if !service.native_authority_proof.is_empty() {
                return Err(invalid("Service authority proof forbidden in v1"));
            }
        }
        if scanned.kind == 12 {
            let value = g::self_sync::decode_stored_body(scanned.body)
                .map_err(|_| invalid("SelfSync body malformed"))?;
            self.authorize_self_sync_value(&source, &opened.routing.conversation_id, Some(&value))?;
        }
        if scanned.kind == 8 {
            self.authorize_generated_control_fields(opened, entry, scanned)?;
        }
        Ok(())
    }

    fn authorize_generated_control_fields(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        scanned: &validation::ScannedInner<'_>,
    ) -> Result<(), SdkError> {
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;

        let control = g::Control::decode(scanned.body)
            .map_err(|_| invalid("control authority fields missing"))?;
        if crate::client::generated_control::requires_control_binding(control.operation)
            && crate::client::generated_control::validate_control_operation(&control).is_err()
        {
            return Err(SdkError::GeneratedRefused {
                code: crate::error::GeneratedRefusalCode::Content,
                reason: "known Control operation/payload mismatch".into(),
            });
        }

        if matches!(control.operation, 6 | 7 | 13 | 14 | 15 | 17 | 20) {
            if source.root_commitment() != self.own_account_anchor()? {
                return Err(SdkError::InboundRejected("own control requires same root".into()));
            }
            self.require_native_operation(&source, NativeOperation::Sync)?;
            self.require_native_operation(&self.owned_device_identity()?, NativeOperation::Sync)?;
        }
        if matches!(control.payload.as_ref(), Some(g::control::Payload::ContactControl(_))) {
            self.verify_contact_control(entry, &opened.routing, scanned.exact_inner)?;
        }
        if matches!(control.operation, 1 | 2) {
            self.authorize_generated_pair_control(opened, entry)?;
        }
        if matches!(control.payload.as_ref(), Some(g::control::Payload::OwnHistory(_))) {
            self.authorize_generated_history_page(&source, entry, scanned.body)?;
        }
        match control.payload.as_ref() {
            Some(g::control::Payload::RecoveryControl(recovery)) => {
                self.authorize_generated_recovery(opened, entry, recovery)?;
            }
            Some(g::control::Payload::A2i(event)) => {
                self.authorize_generated_a2i(opened, entry, event)?;
            }
            Some(g::control::Payload::ObjectRevoke(revoke)) => {
                self.authorize_received_object_revoke(opened, entry, revoke)?;
            }
            _ => {}
        }
        if let Some(g::control::Payload::Friend(friend)) = control.payload.as_ref() {
            self.authorize_generated_friend_control(&source, friend)?;
        }
        if let Some(g::control::Payload::OwnContactSync(contact)) = control.payload.as_ref() {
            self.authorize_generated_own_contact(contact)?;
        }
        if let Some(g::control::Payload::OwnContactTombstone(tombstone)) = control.payload.as_ref()
        {
            self.authorize_generated_contact_tombstone(tombstone)?;
        }
        if let Some(g::control::Payload::OwnMessageCopy(copy)) = control.payload.as_ref() {
            self.authorize_generated_own_message_copy(opened, entry, copy)?;
        }
        if let Some(g::control::Payload::AgentSync(packet)) = control.payload.as_ref() {
            self.authorize_generated_agent_sync(opened, entry, packet)?;
        }
        Ok(())
    }

    pub(super) fn finish_generated_projection(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        if opened.routing.kind == Kind::Direct {
            self.resolve_generated_pending_edit(
                &opened.routing.conversation_id,
                &opened.routing.message_id,
            )?;
            self.resolve_generated_pending_history_edit(&opened.routing.message_id)?;
        }
        self.resolve_self_sync_read_references(&opened.routing.conversation_id)?;
        self.journal_generated_receive_updates(&opened.body)?;
        self.clear_generated_capacity(entry)?;
        Ok(())
    }

    fn retain_generated_unsupported(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        scanned: &validation::ScannedInner<'_>,
    ) -> Result<(), SdkError> {
        self.retain_generated_unsupported_origin(opened, entry, scanned, None)
    }

    fn retain_generated_unsupported_origin(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        scanned: &validation::ScannedInner<'_>,
        supplied_origin: Option<&crate::client::raw_inner_origin::RetainedOrigin>,
    ) -> Result<(), SdkError> {
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        let private = source.root_commitment() == self.own_account_anchor()?
            && (scanned.kind == 12
                || scanned.kind == 8
                    && g::Control::decode(scanned.body)
                        .is_ok_and(|control| matches!(control.operation, 6 | 7 | 13 | 14 | 15)));
        let nonchat = private || matches!(scanned.kind, 6 | 7 | 8 | 12);
        let (_, private_targets) = if private {
            mutation_erasure_targets(scanned.exact_inner)
        } else {
            (false, Vec::new())
        };
        if private && self.retired_private_original(scanned)? {
            return Ok(());
        }
        let target = match scanned.kind {
            3 => g::Edit::decode(scanned.body).ok().and_then(|edit| edit.target),
            5 => g::Reaction::decode(scanned.body).ok().and_then(|reaction| reaction.target),
            _ => None,
        };
        if let Some(target) = target.as_ref() {
            if target.conversation_id != opened.routing.conversation_id {
                return Err(invalid("Unsupported mutation target conversation mismatch"));
            }
            if self
                .account_db()?
                .message_is_deleted(&ramflux_protocol::encode_base64url(&target.id))?
            {
                return Ok(());
            }
        }
        let copy_id = self.authenticated_committed_key(HeadUse::NewAuthorization, entry)?;
        let captured_origin = self.capture_retained_origin(opened, entry)?;
        let origin = supplied_origin.or(captured_origin.as_ref());
        let origin_copy =
            origin.map(super::super::raw_inner_origin::RetainedOrigin::copy_id).transpose()?;
        let provenance =
            self.generated_provenance(opened, entry, &source, &copy_id, origin_copy.clone())?;
        let db = self.account_db()?;
        if !nonchat
            && (opened.routing.kind == Kind::Direct
                || source.root_commitment() != self.own_account_anchor()?)
        {
            self.ensure_generated_direct_conversation(opened, entry)?;
        }
        if let (Some(origin), Some(origin_copy)) = (origin, origin_copy.as_ref()) {
            self.retain_raw_origin_copy(
                &opened.routing.message_id,
                source.root_commitment(),
                origin_copy,
                origin,
                target.as_ref(),
            )?;
        }
        db.put_unsupported_raw_copy(RawInnerCopyWrite {
            owner_id: &opened.routing.message_id,
            verified_source_anchor: source.root_commitment(),
            copy_id: &copy_id,
            kind: RawInnerCopyKind::OuterInner,
            bytes: scanned.exact_inner,
            bounded_metadata: &serde_json::to_vec(&provenance)?,
        })?;
        if let Some(target) = target {
            db.bind_raw_inner_copy(&copy_id, &ramflux_protocol::encode_base64url(target.id))?;
        }
        for target in private_targets {
            db.bind_raw_inner_copy(&copy_id, &target.message_id)?;
            if let Some(origin_copy) = origin_copy.as_ref() {
                db.bind_raw_inner_copy(origin_copy, &target.message_id)?;
            }
        }
        if nonchat {
            return Ok(());
        }
        self.persist_generated_unsupported_view(&opened.routing.message_id, &copy_id, scanned)?;
        db.import_direct_message_projection(ramflux_storage::DirectMessageWrite {
            conversation_id: &opened.routing.conversation_id,
            message_id: &opened.routing.message_id,
            sender_id: &entry.envelope.source_principal_id,
            encrypted_body: &[],
            metadata: &MessageMetadata::default(),
            created_at: entry.envelope.created_at,
        })?;
        self.mark_projection_owned_by_own_author(&opened.routing.message_id, &source)?;
        let _ = db.unhide_conversation(&opened.routing.conversation_id)?;
        self.stage_delivery_receipt(
            &opened.routing.conversation_id,
            &opened.routing.message_id,
            entry,
        )?;
        Ok(())
    }

    fn generated_provenance(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        copy_id: &str,
        origin_copy: Option<String>,
    ) -> Result<Provenance, SdkError> {
        Ok(Provenance {
            source: source.storage_key().to_owned(),
            conversation: opened.routing.conversation_id.clone(),
            message: opened.routing.message_id.clone(),
            envelope_id: entry.envelope.envelope_id.clone(),
            payload_hash: entry.envelope.payload_hash.clone(),
            expires_at: entry.envelope.created_at.saturating_add(i64::from(entry.envelope.ttl)),
            original_mode: entry.envelope.delivery_mode.clone().unwrap_or_else(|| "durable".into()),
            source_epoch: self.device_epoch_of(source)?,
            original_route: serde_json::to_string(&opened.routing)?,
            outer_receipt_key: copy_id.to_owned(),
            source_evidence_copy: origin_copy,
            received_erasure_generation: self.account_db()?.privacy_erasure_generation()?,
        })
    }

    fn retired_private_original(
        &self,
        scanned: &validation::ScannedInner<'_>,
    ) -> Result<bool, SdkError> {
        if scanned.kind != 8 {
            return Ok(false);
        }
        let control =
            g::Control::decode(scanned.body).map_err(|_| invalid("private Control missing"))?;
        let originals = match control.payload {
            Some(g::control::Payload::OwnHistory(page)) => {
                page.items.into_iter().map(|item| item.exact_inner).collect::<Vec<_>>()
            }
            Some(g::control::Payload::OwnMessageCopy(copy)) => match copy.payload {
                Some(g::own_message_copy::Payload::Item(item)) => vec![item.exact_inner],
                Some(g::own_message_copy::Payload::Sent(sent)) => vec![sent.exact_inner],
                None => Vec::new(),
            },
            _ => Vec::new(),
        };
        for exact in originals {
            let inner = g::Inner::decode(exact.as_slice())
                .map_err(|_| invalid("private original Inner missing"))?;
            if inner.kind == 1
                && let Some(identity) = inner.identity
            {
                let id = ramflux_protocol::encode_base64url(&identity.id);
                let db = self.account_db()?;
                if db.message_is_deleted(&id)?
                    || db
                        .load_actor_state::<bool>(&format!("routed/report-opening-retired/{id}"))?
                        .unwrap_or(false)
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn validate_generated_direct_scope(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        let own = self.own_account_anchor()?;
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        let conversation = &opened.routing.conversation_id;
        if g::dm_scope::is_notepad_id(conversation) {
            if source.root_commitment() != own
                || self.mls_group_peer(&opened.group_id)? != own
                || g::dm_scope::validate_notepad(conversation, &own) != Ok(true)
            {
                return Err(invalid("personal notepad scope mismatch"));
            }
            if let Some(old) = self.account_db()?.client_record("conversation", conversation)? {
                let roots = old["participant_roots"]
                    .as_array()
                    .ok_or_else(|| invalid("notepad participant roots absent"))?;
                if old["kind"] != "notepad"
                    || !old["group_id"].is_null()
                    || roots.len() != 1
                    || roots.first().and_then(serde_json::Value::as_str) != Some(own.as_str())
                {
                    return Err(invalid("notepad conversation binding conflict"));
                }
            }
            return Ok(());
        }
        let peer_root = if source.root_commitment() == own {
            self.mls_group_peer(&opened.group_id)?
        } else {
            source.root_commitment().to_owned()
        };
        let peer = peer_root.as_str();
        g::dm_scope::validate_direct(conversation, &own, peer)
            .map_err(|_| invalid("reserved DM root pair mismatch"))?;
        if let Some(old) = self.account_db()?.client_record("conversation", conversation)? {
            if old["kind"] != "direct"
                || !old["group_id"].is_null()
                || !self.authenticated_direct_participant(&old, entry)?
            {
                return Err(invalid("DM conversation binding conflict"));
            }
            let roots = old["participant_roots"]
                .as_array()
                .ok_or_else(|| invalid("DM participant roots absent or malformed"))?;
            if roots.len() != 2
                || roots
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<std::collections::BTreeSet<_>>()
                    != std::collections::BTreeSet::from([own.as_str(), peer])
            {
                return Err(invalid("DM participant roots conflict"));
            }
        } else if conversation
            != &g::dm_scope::derive(&own, peer).map_err(|_| invalid("invalid DM roots"))?
        {
            return Err(invalid("unknown DM requires canonical root pair id"));
        }
        Ok(())
    }

    fn ensure_generated_direct_conversation(
        &self,
        opened: &Opened,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let local = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        let own = self.own_account_anchor()?;
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        let conversation = &opened.routing.conversation_id;
        if g::dm_scope::is_notepad_id(conversation) {
            return db.write_transaction(|| -> Result<(), SdkError> {
                self.validate_generated_direct_scope(opened, entry)?;
                if db.client_record("conversation", conversation)?.is_none() {
                    db.persist_client_record(
                        "conversation",
                        conversation,
                        &serde_json::json!({
                            "id": conversation,
                            "kind": "notepad",
                            "title": serde_json::Value::Null,
                            "group_id": serde_json::Value::Null,
                            "participants": [local.principal_id],
                            "participant_roots": [own],
                        }),
                    )?;
                }
                Ok(())
            });
        }
        let peer_root = if source.root_commitment() == own {
            self.mls_group_peer(&opened.group_id)?
        } else {
            source.root_commitment().to_owned()
        };
        let peer = peer_root.as_str();
        let source_principal = if source.root_commitment() == own {
            crate::client::recipient_home::principal_for_commitment(self, peer)?.ok_or_else(
                || SdkError::InboundPending("MLS DM peer identity is not available yet".into()),
            )?
        } else {
            entry.envelope.source_principal_id.clone()
        };
        let canonical =
            g::dm_scope::derive(&own, peer).map_err(|_| invalid("invalid DM root pair"))?;
        g::dm_scope::validate_direct(conversation, &own, peer)
            .map_err(|_| invalid("reserved DM root pair mismatch"))?;
        db.write_transaction(|| -> Result<(), SdkError> {
            self.validate_generated_direct_scope(opened, entry)?;
            if db.client_record("conversation", conversation)?.is_none() {
                if conversation != &canonical {
                    return Err(invalid("unknown DM requires canonical root pair id"));
                }
                db.persist_client_record(
                    "conversation",
                    conversation,
                    &serde_json::json!({
                        "id": conversation, "kind": "direct", "group_id": null,
                        "participants": [local.principal_id, source_principal],
                        "participant_roots": [own, peer],
                    }),
                )?;
            }
            Ok(())
        })?;
        Ok(())
    }
}
