// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One durable identity and private revision per local send operation, before recipient fan-out.
use super::identity_authority::HeadUse;
use crate::attachment_send::send_reconcile;
use crate::{GatewayDirectMessage, RamfluxClient, SdkError};
use prost::Message as _;
use ramflux_protocol::message as g;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub(crate) struct PreparedMessage {
    pub(crate) exact: Vec<u8>,
    pub(crate) wire: Vec<u8>,
    pub(crate) created_at: i64,
    // Public transport identifiers contain no plaintext/key material.
    #[zeroize(skip)]
    pub(crate) envelope_ids: std::collections::BTreeMap<String, String>,
    pub(crate) ttl: u32,
}

fn refused(reason: &str) -> SdkError {
    SdkError::InboundRejected(format!("authored message: {reason}"))
}

impl RamfluxClient {
    pub(crate) fn validate_user_authored_content(
        &self,
        content: &g::Content,
        conversation: &str,
    ) -> Result<(), SdkError> {
        let local = self.owned_device_identity()?;
        let principal = self.direct_local_principal()?;
        match content.value.as_ref() {
            Some(g::content::Value::Message(value)) if value.erasure_nonce.is_empty() => {
                Self::attachment_message_content(&value.text, &value.media)?;
                Ok(())
            }
            Some(g::content::Value::Delete(delete)) => {
                self.validate_authored_delete(delete, conversation)
            }
            Some(g::content::Value::Surface(surface)) => {
                let Some(g::surface::Payload::Delivery(delivery)) = surface.payload.as_ref() else {
                    return Err(refused("user Surface requires a peer delivery"));
                };
                let control = super::surface::SurfaceControl::from_generated(delivery)?;
                if control.kind != super::surface::ControlKind::Peer
                    || control.context.is_some()
                    || !control.manifests.is_empty()
                {
                    return Err(refused("user Surface cannot carry own-device authority"));
                }
                let value =
                    delivery.carrier.as_ref().ok_or_else(|| refused("Surface carrier missing"))?;
                let carrier = super::surface::Carrier::from_generated(value)?;
                if carrier.conversation_id != conversation {
                    return Err(refused("Surface conversation mismatch"));
                }
                self.verify_surface_carrier(&carrier, &principal, local.device_id())?;
                Ok(())
            }
            Some(g::content::Value::Task(task)) => {
                let Some(g::task::Payload::Carrier(value)) = task.payload.as_ref() else {
                    return Err(refused("user Task requires a carrier"));
                };
                let carrier = super::task::carrier::Carrier::from_generated(value)?;
                if carrier.conversation_id != conversation
                    || carrier.principal_id != principal
                    || carrier.device_id != local.device_id()
                {
                    return Err(refused("Task source or conversation mismatch"));
                }
                carrier.verify(&self.task_signer_key(&principal, local.device_id())?)?;
                Ok(())
            }
            _ => Err(refused(
                "user content requires Message, Delete, Surface delivery or Task carrier",
            )),
        }
    }

    /// Local operation tokens are not event identities. A retry reuses the retained exact
    /// revision; an erased operation never allocates another identity or regenerates entropy.
    #[cfg(test)]
    pub(crate) fn prepare_authored_message(
        &self,
        message: &mut GatewayDirectMessage,
        content: &g::Message,
    ) -> Result<PreparedMessage, SdkError> {
        self.prepare_authored_content(
            message,
            &g::Content { value: Some(g::content::Value::Message(content.clone())) },
        )
    }

    fn validate_authored_source(
        &self,
        message: &GatewayDirectMessage,
        content: &g::Content,
    ) -> Result<(ramflux_crypto::RootQualifiedDeviceRef, bool), SdkError> {
        if message.message_id.is_empty() || message.message_id.len() > 256 {
            return Err(refused("operation token must be 1..256 bytes"));
        }
        if matches!(content.value.as_ref(), Some(g::content::Value::Message(value)) if !value.erasure_nonce.is_empty())
        {
            return Err(refused("caller cannot choose private revision entropy"));
        }
        if let Some(g::content::Value::Message(value)) = content.value.as_ref() {
            Self::attachment_message_content(&value.text, &value.media)?;
        }
        let own = self.owned_device_identity()?;
        if message.sender_id != own.device_id() {
            return Err(refused("sender differs from the local device"));
        }
        if let Some(g::content::Value::Delete(delete)) = content.value.as_ref() {
            self.validate_authored_delete(delete, &message.conversation_id)?;
            for target in &delete.targets {
                self.delete_target_identity(
                    &message.conversation_id,
                    &ramflux_protocol::encode_base64url(&target.id),
                )?;
            }
        }
        self.require_backup_outbound_ready()?;
        self.current_custody_authority(own.root_commitment(), crate::custody::network_now()?)?
            .ok_or(SdkError::NetworkingPending)?;
        let is_notepad = g::dm_scope::is_notepad_id(&message.conversation_id);
        if is_notepad {
            if g::dm_scope::validate_notepad(&message.conversation_id, own.root_commitment())
                != Ok(true)
                || message.recipient_principal_commitment.as_deref() != Some(own.root_commitment())
            {
                return Err(refused("notepad requires the local account's canonical notepad id"));
            }
            return Ok((own, false));
        }
        let own_only = message.recipient_principal_commitment.as_deref()
            == Some(own.root_commitment())
            && !matches!(content.value, Some(g::content::Value::Message(_)));
        if !own_only {
            let peer = self.device_identity(&Self::qualified_recipient(message)?)?;
            let expected = self.generated_direct_conversation_id(&peer)?;
            if message.conversation_id != expected {
                return Err(refused("ordinary DM requires its canonical root-pair conversation"));
            }
        }
        let required_layer = Self::required_content_layer(content)?;
        if required_layer > g::registry::PROFILE_FLOOR {
            let (kind, call) = match content.value.as_ref() {
                Some(g::content::Value::Call(call)) => (g::KindId::KindCall, Some(call)),
                _ => (g::KindId::KindMessage, None),
            };
            self.require_dm_layer_with_call_proof(message, kind, required_layer, call)?;
        }
        Ok((own, own_only))
    }

    pub(crate) fn require_dm_layer_with_call_proof(
        &self,
        message: &GatewayDirectMessage,
        kind: g::KindId,
        required_layer: u32,
        call: Option<&g::Call>,
    ) -> Result<(), SdkError> {
        let plan = Self::candidate_target_plan(|| self.dm_selection_request(message, kind))?;
        match self.require_dm_layer(message, plan, required_layer) {
            Ok(()) => Ok(()),
            Err(SdkError::LocalBusRefused { ref code, .. })
                if code == "PeerUpgradeRequired"
                    && call.is_some_and(|call| {
                        self.peer_proved_call_video_layer(message, call, required_layer)
                    }) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn peer_proved_call_video_layer(
        &self,
        message: &GatewayDirectMessage,
        call_msg: &g::Call,
        required_layer: u32,
    ) -> bool {
        if required_layer > g::registry::COMPILED_LAYER {
            return false;
        }
        let Some(g::call::Payload::Control(ref control)) = call_msg.payload else {
            return false;
        };
        let Some(live) = self.voice_calls.get(&control.call_id) else {
            return false;
        };
        if live.video_offer.is_none() && !live.video.is_capable() {
            return false;
        }
        let peer = if live.local == live.caller { &live.callee } else { &live.caller };
        if message.recipient_device_id.as_deref() != Some(peer.device_id.as_str())
            || crate::identity_root_public_key_commitment(&peer.root_public_key).ok().as_deref()
                != message.recipient_principal_commitment.as_deref()
        {
            return false;
        }
        if live.local == live.caller {
            live.row.answered_at.is_some() && live.video.peer_selected_layer6()
        } else {
            live.video_offer.is_some()
                || (live.row.answered_at.is_some() && live.video.peer_selected_layer6())
        }
    }

    fn authored_operation_keys(
        &self,
        message: &GatewayDirectMessage,
        own: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<(String, String), SdkError> {
        let operation =
            self.authored_operation_key(&message.conversation_id, &message.message_id, own)?;
        let transport = ramflux_protocol::hash_base64url(
            "ramflux.message.send-target.v1",
            &ramflux_protocol::canonical_json_bytes(&(
                &message.recipient_principal_commitment,
                &message.recipient_device_id,
                &message.target_delivery_id,
            ))?,
        );
        Ok((operation, transport))
    }

    fn authored_operation_key(
        &self,
        conversation_id: &str,
        message_id: &str,
        own: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<String, SdkError> {
        Ok(format!(
            "message-send/operation/{}",
            ramflux_crypto::blake3_256_base64url(
                "ramflux.sdk.message-send.operation.v1",
                &ramflux_protocol::canonical_json_bytes(&(
                    own.storage_key(),
                    self.device_epoch_of(own)?,
                    conversation_id,
                    message_id,
                ))?,
            )
        ))
    }

    /// The generated message id stored for this send, if `prepare_authored_content` has
    /// allocated one. `client_message_id` is the id the send used before allocation.
    ///
    /// # Errors
    /// Returns identity or storage errors. A missing alias is `Ok(None)`.
    pub(crate) fn allocated_message_id(
        &self,
        conversation_id: &str,
        client_message_id: &str,
    ) -> Result<Option<String>, SdkError> {
        let db = self.account_db()?;
        let alias_key = format!(
            "message-send/client-alias/{}",
            ramflux_crypto::blake3_256_base64url(
                "ramflux.sdk.message-send.client-alias.v1",
                &ramflux_protocol::canonical_json_bytes(&(conversation_id, client_message_id))?,
            )
        );
        if let Some(id) = db.load_actor_state::<String>(&alias_key)? {
            return Ok(Some(id));
        }
        let own = self.owned_device_identity()?;
        let operation = self.authored_operation_key(conversation_id, client_message_id, &own)?;
        Ok(db.load_actor_state(&operation)?)
    }

    /// Resolves either a canonical message id or a fast-accepted `client_message_id` that has
    /// already allocated its authored message id in `conversation_id`.
    pub(crate) fn resolve_authored_message_id(
        &self,
        conversation_id: &str,
        message_or_client_id: &str,
    ) -> Result<String, SdkError> {
        if self.direct_message_by_id(message_or_client_id)?.is_some() {
            return Ok(message_or_client_id.to_owned());
        }
        if let Some(allocated) = self.allocated_message_id(conversation_id, message_or_client_id)? {
            return Ok(allocated);
        }
        Ok(message_or_client_id.to_owned())
    }

    pub(crate) fn ensure_authored_direct_context(
        &self,
        message: &GatewayDirectMessage,
        own: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<(), SdkError> {
        let Some(peer_root) = message.recipient_principal_commitment.as_deref() else {
            return Err(refused("recipient root missing"));
        };
        let own_anchor = self.own_account_anchor()?;
        if peer_root == own_anchor || peer_root == own.root_commitment() {
            return Ok(());
        }
        let canonical = g::dm_scope::derive(&own_anchor, peer_root)
            .map_err(|_| refused("invalid authored root pair"))?;
        if canonical != message.conversation_id {
            return Err(refused("authored conversation scope differs"));
        }
        let db = self.account_db()?;
        if db.client_record("conversation", &canonical)?.is_some() {
            if !self.repair_unbound_direct_roots(&canonical, &own_anchor, peer_root)? {
                return Err(refused("direct root binding mismatch"));
            }
            return Ok(());
        }
        let peer = self.device_identity(&Self::qualified_recipient(message)?)?;
        let record = self.trusted_device(HeadUse::NewAuthorization, &peer)?;
        let peer_principal = record
            .get("principal_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| refused("recipient principal missing"))?;
        let principal = self.direct_local_principal()?;
        // Bind local UI context from the verified recipient before own-history capture.
        // This grants no contact consent or peer authority.
        db.persist_client_record(
            "conversation",
            &canonical,
            &serde_json::json!({
                "id": canonical, "kind":"direct", "group_id":null,
                "participants":[principal, peer_principal],
                "participant_roots":[own_anchor, peer_root],
            }),
        )?;
        Ok(())
    }

    /// An omitted read time means the first captured acknowledgement time, even after reopen.
    /// Explicit times still pass through the exact content comparison in preparation.
    pub(crate) fn retained_read_receipt_at(
        &self,
        message: &GatewayDirectMessage,
        target_id: &str,
    ) -> Result<Option<i64>, SdkError> {
        let db = self.account_db()?;
        db.load_actor_state::<g::EventIdentity>(&format!("routed/generated-identity/{target_id}"))?
            .ok_or_else(|| refused("receipt target has no authenticated identity"))?;
        let own = self.owned_device_identity()?;
        let (operation, _) = self.authored_operation_keys(message, &own)?;
        let Some(id) = db.load_actor_state::<String>(&operation)? else { return Ok(None) };
        let prepared = db
            .load_actor_state::<PreparedMessage>(&format!("message-send/prepared/{id}"))?
            .ok_or_else(|| refused("operation content was retired"))?;
        let (_, content) = Self::decode_generated_inner(&prepared.exact)?;
        let Some(g::content::Value::Receipt(receipt)) = content.value else {
            return Err(SdkError::ReplayMismatch);
        };
        if receipt.state != i32::from(g::ReceiptState::ReceiptRead) {
            return Err(SdkError::ReplayMismatch);
        }
        Ok(Some(i64::try_from(receipt.at).map_err(|_| refused("receipt timestamp overflow"))?))
    }

    pub(crate) fn prepare_authored_content(
        &self,
        message: &mut GatewayDirectMessage,
        content: &g::Content,
    ) -> Result<PreparedMessage, SdkError> {
        let (own, own_only) = self.validate_authored_source(message, content)?;
        let (operation, transport) = self.authored_operation_keys(message, &own)?;
        let send_token = message.message_id.clone();
        let db = self.account_db()?;
        db.write_transaction(|| {
            self.ensure_authored_direct_context(message, &own)?;
            if let Some(id) = db.load_actor_state::<String>(&operation)? {
                let mut prepared = db
                    .load_actor_state::<PreparedMessage>(&format!("message-send/prepared/{id}"))?
                    .ok_or_else(|| refused("operation content was retired"))?;
                let (_, mut retained) = Self::decode_generated_inner(&prepared.exact)?;
                if let Some(g::content::Value::Message(value)) = retained.value.as_mut() {
                    value.erasure_nonce.clear();
                }
                if let Some(g::content::Value::Delete(delete)) = retained.value.as_mut() {
                    delete.tombstone_id.clear();
                }
                if &retained != content {
                    return Err(SdkError::ReplayMismatch);
                }
                send_reconcile::bind_identity(self, &send_token, &id, &message.conversation_id)?;
                message.message_id.clone_from(&id);
                self.refresh_expired_receipt_transport(message, &mut prepared, content, &id)?;
                message.created_at = prepared.created_at;
                self.reuse_authored_transport(message, &mut prepared, &transport, content)?;
                message.ttl = prepared.ttl;
                return Ok(prepared);
            }
            let identity = self.allocate_generated_identity(
                &message.conversation_id,
                super::generated_identity::now_ms(),
                own_only,
            )?;
            let id = ramflux_protocol::encode_base64url(&identity.id);
            let mut allocated = content.clone();
            if let Some(g::content::Value::Delete(delete)) = allocated.value.as_mut() {
                delete.tombstone_id = g::identity::delete_tombstone(&identity.id)
                    .map_err(|_| refused("Delete identity invalid"))?
                    .to_vec();
            }
            let exact = Self::encode_generated_inner(identity, &allocated)?;
            message.message_id.clone_from(&id);
            let wire = exact.clone();
            let prepared = PreparedMessage {
                exact,
                wire,
                created_at: message.created_at,
                ttl: message.ttl,
                envelope_ids: [(transport.clone(), message.envelope_id.clone())].into(),
            };
            self.persist_authored_prepared(&operation, &id, content, &prepared)?;
            send_reconcile::bind_identity(self, &send_token, &id, &message.conversation_id)?;
            Ok(prepared)
        })
    }

    /// The operation the peer send already prepared, for a transport-only handoff to another
    /// member device of the same DM group. Never allocates: a missing operation is refused.
    pub(crate) fn prepared_for_group_sibling(
        &self,
        message: &mut GatewayDirectMessage,
    ) -> Result<PreparedMessage, SdkError> {
        let own = self.owned_device_identity()?;
        if message.sender_id != own.device_id() {
            return Err(refused("sender differs from the local device"));
        }
        let (operation, transport) = self.authored_operation_keys(message, &own)?;
        let db = self.account_db()?;
        let id = db
            .load_actor_state::<String>(&operation)?
            .ok_or_else(|| refused("sibling handoff needs the prepared operation"))?;
        let mut prepared = db
            .load_actor_state::<PreparedMessage>(&format!("message-send/prepared/{id}"))?
            .ok_or_else(|| refused("operation content was retired"))?;
        let (identity, content) = Self::decode_generated_inner(&prepared.exact)?;
        if identity.conversation_id != message.conversation_id {
            return Err(refused("sibling handoff conversation differs"));
        }
        message.message_id.clone_from(&id);
        message.created_at = prepared.created_at;
        message.ttl = prepared.ttl;
        db.write_transaction(|| {
            self.reuse_authored_transport(message, &mut prepared, &transport, &content)
        })?;
        Ok(prepared)
    }

    fn persist_authored_prepared(
        &self,
        operation: &str,
        id: &str,
        content: &g::Content,
        prepared: &PreparedMessage,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        // The alias prevents resurrection after private revision bytes have been erased.
        let owner = Self::prepared_message_owner(content, id);
        db.persist_message_actor_state(&owner, &format!("message-send/prepared/{id}"), prepared)?;
        db.persist_actor_state(operation, &id)?;
        Ok(())
    }

    /// A receipt keeps its logical identity (content, id, envelope id) across retries. Only its
    /// transport envelope time moves, and only once the cached envelope is past its own TTL, so
    /// the recipient deduplicates the re-sealed copy.
    fn refresh_expired_receipt_transport(
        &self,
        message: &GatewayDirectMessage,
        prepared: &mut PreparedMessage,
        content: &g::Content,
        id: &str,
    ) -> Result<(), SdkError> {
        if matches!(content.value, Some(g::content::Value::Receipt(_)))
            && message.created_at > prepared.created_at.saturating_add(i64::from(prepared.ttl))
        {
            prepared.created_at = message.created_at;
            self.account_db()?.persist_message_actor_state(
                &Self::prepared_message_owner(content, id),
                &format!("message-send/prepared/{id}"),
                prepared,
            )?;
        }
        Ok(())
    }

    fn reuse_authored_transport(
        &self,
        message: &mut GatewayDirectMessage,
        prepared: &mut PreparedMessage,
        transport: &str,
        content: &g::Content,
    ) -> Result<(), SdkError> {
        if let Some(envelope) = prepared.envelope_ids.get(transport) {
            message.envelope_id.clone_from(envelope);
        } else {
            if prepared.envelope_ids.len() >= 4096 {
                return Err(SdkError::PayloadTooLarge);
            }
            if prepared.envelope_ids.values().any(|envelope| envelope == &message.envelope_id) {
                message.envelope_id = ramflux_protocol::hash_base64url(
                    "ramflux.message.send-target.envelope.v1",
                    &ramflux_protocol::canonical_json_bytes(&(&message.message_id, transport))?,
                );
            }
            prepared.envelope_ids.insert(transport.to_owned(), message.envelope_id.clone());
            let owner = Self::prepared_message_owner(content, &message.message_id);
            self.account_db()?.persist_message_actor_state(
                &owner,
                &format!("message-send/prepared/{}", message.message_id),
                prepared,
            )?;
        }
        Ok(())
    }

    fn prepared_message_owner(content: &g::Content, id: &str) -> String {
        match content.value.as_ref() {
            Some(g::content::Value::Receipt(receipt)) => receipt.targets.first().map_or_else(
                || id.to_owned(),
                |target| ramflux_protocol::encode_base64url(&target.id),
            ),
            _ => id.to_owned(),
        }
    }

    pub(crate) fn project_authored_message(
        &self,
        message: &GatewayDirectMessage,
        exact: &[u8],
        encrypted: &[u8],
    ) -> Result<(), SdkError> {
        let inner = g::Inner::decode(exact).map_err(|_| refused("exact Inner missing"))?;
        let identity = inner.identity.ok_or_else(|| refused("exact identity missing"))?;
        if message.message_id != ramflux_protocol::encode_base64url(&identity.id)
            || message.conversation_id != identity.conversation_id
        {
            return Err(refused("projection identity differs from prepared operation"));
        }
        let own = self.owned_device_identity()?;
        if message.sender_id != own.device_id()
            || identity.author.as_ref().is_none_or(|author| {
                author.account_anchor != own.root_commitment()
                    || author.device_id != own.device_id()
            })
        {
            return Err(refused("projection author differs from the owned device"));
        }
        if inner.kind == 4 {
            let delete = g::Delete::decode(inner.body.as_slice())
                .map_err(|_| refused("authored Delete body invalid"))?;
            return self.project_authored_delete(message, &identity, &delete, exact);
        }
        let db = self.account_db()?;
        db.write_transaction(|| {
            if db.message_is_deleted(&message.message_id)? {
                return Err(refused("message was erased"));
            }
            if let Some(previous) = db.direct_message_by_id(&message.message_id)? {
                let edited =
                    db.actor_state_exists(&format!("routed/edit-revision/{}", message.message_id))?;
                if previous.conversation_id != message.conversation_id
                    || previous.sender_id != message.sender_id
                    || (!edited
                        && db.message_content(&message.message_id)?.as_deref() != Some(exact))
                {
                    return Err(SdkError::ReplayMismatch);
                }
            } else {
                db.send_direct_message_at_with_metadata(ramflux_storage::DirectMessageWrite {
                    conversation_id: &message.conversation_id,
                    message_id: &message.message_id,
                    sender_id: &message.sender_id,
                    encrypted_body: encrypted,
                    metadata: &ramflux_storage::MessageMetadata::default(),
                    created_at: message.created_at,
                })?;
            }
            let own = self.owned_device_identity()?;
            self.ensure_authored_direct_context(message, &own)?;
            db.store_message_content(&message.conversation_id, &message.message_id, exact)?;
            for (prefix, value) in [
                ("routed/generated-order/", identity.hlc),
                ("routed/generated-display-hlc/", identity.hlc),
            ] {
                db.persist_message_actor_state(
                    &message.message_id,
                    &format!("{prefix}{}", message.message_id),
                    &value,
                )?;
            }
            db.persist_message_actor_state(
                &message.message_id,
                &format!("routed/generated-identity/{}", message.message_id),
                &identity,
            )?;
            db.mark_generated_message_owned(&message.message_id, &own)?;
            self.persist_authored_origin(db, message, &own)?;
            self.clear_self_sync_draft_after_send(&message.conversation_id)?;
            self.journal_generated_receive_updates(exact)?;
            self.bind_local_media_owners(&message.message_id, exact)
        })
    }

    fn persist_authored_origin(
        &self,
        db: &ramflux_storage::AccountDb,
        message: &GatewayDirectMessage,
        own: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<(), SdkError> {
        let origin_actor_key =
            super::delivery_receipts::origin_key(&message.conversation_id, &message.message_id)?;
        let client_msg_id =
            match crate::attachment_send::send_reconcile::current_client_message_id(self) {
                Some(cid) => Some(cid.to_owned()),
                None => db.load_actor_state::<String>(&format!(
                    "routed/client-message-id/{}",
                    message.message_id
                ))?,
            };
        let mut origin_record = serde_json::json!({
            "direction": "outgoing",
            "sender_device_id": own.device_id(),
            "sender_root_commitment": own.root_commitment(),
            "sender_device_display": own.storage_key(),
            "envelope_id": message.envelope_id,
        });
        if let Some(cid) = client_msg_id.as_deref() {
            origin_record["client_message_id"] = serde_json::json!(cid);
            db.persist_message_actor_state(
                &message.message_id,
                &format!("routed/client-message-id/{}", message.message_id),
                &cid,
            )?;
            let alias_key = format!(
                "message-send/client-alias/{}",
                ramflux_crypto::blake3_256_base64url(
                    "ramflux.sdk.message-send.client-alias.v1",
                    &ramflux_protocol::canonical_json_bytes(&(&message.conversation_id, cid,))?,
                )
            );
            db.persist_actor_state(&alias_key, &message.message_id)?;
        }
        db.persist_message_actor_state(&message.message_id, &origin_actor_key, &origin_record)?;
        Ok(())
    }

    /// Bind a locally stored object whose id matches a sent media reference.
    /// A reference with no local object stays a remote attachment and is skipped.
    fn bind_local_media_owners(&self, message_id: &str, exact: &[u8]) -> Result<(), SdkError> {
        let (_, content) = Self::decode_generated_inner(exact)?;
        let Some(g::content::Value::Message(body)) = content.value else {
            return Ok(());
        };
        crate::attachment_send::hooks::bind_authored(self, message_id, &body.media)?;
        let db = self.account_db()?;
        #[cfg(test)]
        let mut bound = 0_usize;
        for media in &body.media {
            if media.object_id.is_empty() {
                continue;
            }
            let Some((stored, _)) =
                db.load_object::<ramflux_sync::EncryptedObject>(&media.object_id)?
            else {
                continue;
            };
            let reference_hash = ramflux_crypto::blake3_256_base64url(
                "ramflux.object.local_media_owner.v1",
                &ramflux_protocol::canonical_json_bytes(&(message_id, &media.object_id))?,
            );
            let reference = serde_json::json!({});
            let metadata = serde_json::json!({});
            db.register_object_reference(
                ramflux_storage::ObjectReferenceAdmission::FreshMessage,
                &ramflux_storage::ObjectReferenceOwner {
                    reference_hash: &reference_hash,
                    wire_id: &stored.object_id,
                    manifest_hash: &stored.manifest_hash,
                    selector: &stored.object_id,
                    message_id,
                    reference: &reference,
                    metadata: &metadata,
                },
            )?;
            #[cfg(test)]
            {
                bound = bound.saturating_add(1);
                if media_owner_stopped(bound) {
                    return Err(SdkError::InboundRejected(
                        "media owner registration stopped".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
std::thread_local! {
    static MEDIA_OWNER_STOP: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Stop after `bound` owners have been inserted in the open projection transaction.
#[cfg(test)]
pub(crate) fn stop_media_owners_after(bound: usize) {
    MEDIA_OWNER_STOP.with(|cell| cell.set(bound));
}

#[cfg(test)]
fn media_owner_stopped(bound: usize) -> bool {
    MEDIA_OWNER_STOP.with(|cell| {
        let stop = cell.get();
        stop > 0 && bound >= stop
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::call::state::LiveCall;
    use crate::client::native_test_support::{Fixture, TestResult};

    #[tokio::test]
    async fn callee_can_answer_video_call_when_caller_layer_declaration_is_stale() -> TestResult {
        let now = crate::custody::network_now()?;
        let mut origin =
            Fixture::with_device_at("video-caller-stale", "primary", now.saturating_sub(90_000))
                .await?;
        let mut target = Fixture::new("video-callee-fresh").await?;
        // Downgrade origin's endorsed declaration to the profile floor so unproved Layer-6 DM
        // sends fail closed with PeerUpgradeRequired unless live call video proof is present.
        {
            let id = origin.client.account_db()?.local_account_id.clone();
            let account = crate::custody::load_account(&origin.root.0, &id, now)?;
            let (_, branch) =
                account.credentials(origin.vault.as_ref(), &origin.config.device_id, now)?;
            let primary = origin.vault.primary_for_public_key(
                &account.record().body.master_certificate.body.self_signing_public_key,
            )?;
            let publication = account.candidate_message_layer_publication(
                &origin.root.0,
                &branch,
                &primary,
                ramflux_protocol::custody::MESSAGE_LAYER_FLOOR,
                crate::custody::DeclarationValidity {
                    issued_at: now.saturating_sub(3_600),
                    expires_at: now.saturating_sub(10),
                },
            )?;
            let mut native = (**origin.manifest.custody.as_ref().ok_or("native")?).clone();
            native.publication = publication.clone();
            native.devices[0].message_layer =
                publication.record.body.devices[0].message_layer.clone();
            origin.manifest = crate::prekey::SdkDeviceManifestResponse::from_native(native)?;
        }
        target.accept_peer(&origin)?;

        let origin_endpoint = origin.client.call_local_endpoint()?;
        let target_endpoint = target.client.call_local_endpoint()?;
        let conversation_id = target
            .client
            .generated_direct_conversation_id(&origin.client.owned_device_identity()?)?;
        let call_id = ramflux_protocol::encode_base64url([44_u8; 16]);
        let outgoing = LiveCall::outgoing(
            call_id.clone(),
            conversation_id.clone(),
            origin_endpoint,
            vec![target_endpoint.clone()],
            true,
            crate::time::now_unix_timestamp(),
        )?;
        let invite = outgoing.pending.into_iter().next().ok_or("missing invite")?;
        let mut live =
            LiveCall::incoming(&invite, target_endpoint, crate::time::now_unix_timestamp())?;
        live.allow_media();
        live.video.set_accept(true);
        live.answer(crate::time::now_unix_timestamp())?;
        let answer_control = live
            .pending
            .iter()
            .find(|c| matches!(c.body, ramflux_protocol::CallAction::Answer { .. }))
            .ok_or("missing answer control")?
            .clone();
        let call_proto = crate::client::generated_call::native::from_native(&answer_control)?;
        let content = g::Content { value: Some(g::content::Value::Call(call_proto)) };
        let mut message = GatewayDirectMessage {
            conversation_id,
            message_id: "answer-video-op".into(),
            envelope_id: "env-answer-video".into(),
            source_principal_id: target.manifest.principal_id.clone(),
            sender_id: target.config.device_id.clone(),
            recipient_device_id: Some(origin.config.device_id.clone()),
            recipient_principal_commitment: Some(origin.manifest.principal_commitment.clone()),
            target_delivery_id: origin.config.target_delivery_id.clone(),
            encrypted_body: Vec::new(),
            created_at: crate::time::now_unix_timestamp(),
            ttl: crate::offline_retention::CALL_SIGNAL_TTL_SECS,
        };

        // Without a live call proving caller's video offer, stale declaration is refused.
        let unproved = target.client.prepare_authored_content(&mut message, &content);
        assert!(
            matches!(
                unproved,
                Err(SdkError::LocalBusRefused { ref code, .. }) if code == "PeerUpgradeRequired"
            ),
            "layer-6 Answer without live call proof must still fail with PeerUpgradeRequired"
        );

        target.client.voice_calls.insert(call_id, live);
        let _ = target.client.manifest_demand.take();
        let prepared = target.client.prepare_authored_content(&mut message, &content)?;
        assert!(
            target.client.manifest_demand.take().contains(&origin.manifest.principal_commitment),
            "stale peer declaration must still trigger manifest_demand refresh"
        );
        target.client.require_generated_send_layer(&message, &prepared.wire)?;
        Ok(())
    }
}
