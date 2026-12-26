// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use crate::client::identity_authority::HeadUse;
use crate::prelude::*;
#[cfg(test)]
mod fanout_tests;
#[cfg(test)]
mod legacy_receive;
#[cfg(test)]
pub(crate) struct LegacyReceive<'a> {
    pub conversation_id: &'a str,
    pub auto_fetch_attachments: bool,
    pub relay_service_key_base64: Option<String>,
}

/// One DM copy sealed for its recipient device and not yet submitted.
pub(crate) struct SealedDirect {
    pub(crate) message: GatewayDirectMessage,
    pub(crate) envelope: ramflux_protocol::Envelope,
}

/// A DM copy sealed for a sibling device of the sender, with the node it is submitted to.
pub(crate) struct SiblingCopy {
    pub(crate) envelope: ramflux_protocol::Envelope,
    pub(crate) target: Option<String>,
}

impl RamfluxClient {
    pub fn append_gateway_delivery(&self, entry: &GatewayInboxEntry) -> Result<(), SdkError> {
        crate::client::routed::validate_routed_ciphertext(entry)?;
        if self.routed_seen_marker(entry)?.is_some() {
            return Ok(());
        }
        let event = format!("gateway/delivery/v2/{}", self.inbox_admission_key(entry)?);
        if self.event_body(&event)?.is_some() {
            return Ok(());
        }
        let body = ramflux_protocol::canonical_json_bytes(&entry.envelope)?;
        self.append_event(&event, "gateway.deliver.opaque", &body)
    }

    pub fn send_direct_message(
        &self,
        conversation_id: &str,
        message_id: &str,
        sender_id: &str,
        encrypted_body: &[u8],
    ) -> Result<(), SdkError> {
        Ok(self.account_db()?.send_direct_message(
            conversation_id,
            message_id,
            sender_id,
            encrypted_body,
        )?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn send_direct_message_with_metadata(
        &self,
        conversation_id: &str,
        message_id: &str,
        sender_id: &str,
        encrypted_body: &[u8],
        metadata: &MessageMetadata,
    ) -> Result<(), SdkError> {
        Ok(self.account_db()?.send_direct_message_with_metadata(
            conversation_id,
            message_id,
            sender_id,
            encrypted_body,
            metadata,
        )?)
    }

    /// # Errors
    /// Returns an error when local projection write or gateway submit fails.
    pub fn send_direct_message_via_gateway(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: GatewayDirectMessage,
    ) -> std::future::Ready<Result<GatewayInboxEntry, SdkError>> {
        let _ = (engine, message);
        std::future::ready(Err(SdkError::GeneratedRefused {
            code: crate::GeneratedRefusalCode::Content,
            reason: "retired unbound encrypted send; use generated Message content".into(),
        }))
    }

    /// # Errors
    /// Returns an error when the gateway rejects or cannot deliver the envelope.
    pub fn submit_direct_message_via_gateway(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: GatewayDirectMessage,
    ) -> std::future::Ready<Result<GatewayInboxEntry, SdkError>> {
        let _ = (engine, message);
        std::future::ready(Err(SdkError::GeneratedRefused {
            code: crate::GeneratedRefusalCode::Content,
            reason: "retired unbound encrypted send; use generated Message content".into(),
        }))
    }

    /// # Errors
    /// Returns an error when SDK-owned DM encryption, local projection write, or gateway submit
    /// fails.
    pub async fn send_plaintext_direct_message_via_gateway(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: GatewayDirectMessage,
        plaintext: &[u8],
    ) -> Result<GatewayInboxEntry, SdkError> {
        let text = std::str::from_utf8(plaintext)
            .map_err(|_| SdkError::InboundRejected("Message text must be UTF-8".into()))?;
        let (_, entry) = self
            .send_generated_content_via_gateway(
                engine,
                message,
                &ramflux_protocol::message::Content {
                    value: Some(ramflux_protocol::message::content::Value::Message(
                        ramflux_protocol::message::Message {
                            text: text.into(),
                            ..Default::default()
                        },
                    )),
                },
            )
            .await?;
        Ok(entry)
    }

    /// Build generation-1 attachment content from prepared r4 references.
    /// # Errors
    /// Refuses absent or inconsistent large manifests before identity/ratchet allocation.
    pub fn attachment_message_content(
        text: &str,
        media: &[ramflux_protocol::message::MediaRef],
    ) -> Result<ramflux_protocol::message::Content, SdkError> {
        use prost::Message as _;
        if media.len() > 16 {
            return Err(SdkError::GeneratedRefused {
                code: crate::GeneratedRefusalCode::Content,
                reason: "attachment reference count exceeds 16".into(),
            });
        }
        for reference in media {
            if reference.encoded_len() > ramflux_protocol::large_attachment::MAX_MANIFEST_BYTES {
                return Err(SdkError::GeneratedRefused {
                    code: crate::GeneratedRefusalCode::Content,
                    reason: "attachment reference exceeds byte cap".into(),
                });
            }
            ramflux_protocol::large_attachment::MediaRef::decode(&reference.encode_to_vec())
                .map_err(|error| SdkError::GeneratedRefused {
                    code: crate::error::GeneratedRefusalCode::Content,
                    reason: format!("invalid r4 media reference: {error}"),
                })?;
        }
        Ok(ramflux_protocol::message::Content {
            value: Some(ramflux_protocol::message::content::Value::Message(
                ramflux_protocol::message::Message {
                    text: text.into(),
                    media: media.to_vec(),
                    ..Default::default()
                },
            )),
        })
    }

    /// Send prepared r4 attachment references as an ordinary generated Message.
    /// # Errors
    /// Returns typed content refusal, persistence, encryption or gateway errors.
    pub async fn send_media_direct_message_via_gateway(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: GatewayDirectMessage,
        caption: &str,
        media: &[ramflux_protocol::message::MediaRef],
    ) -> Result<GatewayInboxEntry, SdkError> {
        let content = Self::attachment_message_content(caption, media)?;
        self.send_generated_content_via_gateway(engine, message, &content)
            .await
            .map(|(_, entry)| entry)
    }

    pub(crate) async fn send_generated_content_via_gateway(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: GatewayDirectMessage,
        content: &ramflux_protocol::message::Content,
    ) -> Result<(String, GatewayInboxEntry), SdkError> {
        let (id, sealed) = self.seal_generated_content(engine, message, content).await?;
        let entry = self.submit_sealed_direct(engine, sealed, None).await?;
        Ok((id, entry))
    }

    /// Seal the identical DM bytes for another member device of the DM group and name the node
    /// the copy goes to. Nothing is submitted: the caller hands the copy over after its send.
    pub(crate) fn seal_for_group_sibling(
        &self,
        engine: &impl GatewaySessionAccess,
        mut message: GatewayDirectMessage,
    ) -> Result<SiblingCopy, SdkError> {
        self.require_native_pair_device_not_revoked()?;
        let prepared = self.prepared_for_group_sibling(&mut message)?;
        let mut sealed = self.account_db()?.write_transaction(|| {
            self.seal_routed_for_group_sibling(&engine.config().device_id, &message, &prepared.wire)
        })?;
        // The original seal owns the sender evidence; a handoff never replaces it.
        sealed.authored_inner = None;
        let envelope = gateway_envelope_from_sealed(
            self,
            &engine.sealing_config()?,
            &mut message,
            sealed,
            None,
        )?;
        let target = match message.recipient_principal_commitment.as_deref() {
            Some(commitment) => crate::client::recipient_home::foreign_target(self, commitment)?,
            None => None,
        };
        Ok(SiblingCopy { envelope, target })
    }

    pub(crate) async fn seal_open_text_via_gateway(
        &self,
        engine: &mut impl GatewaySessionAccess,
        mut message: GatewayDirectMessage,
        text: &str,
    ) -> Result<(GatewayDirectMessage, ramflux_protocol::Envelope), SdkError> {
        let content = ramflux_protocol::message::Content {
            value: Some(ramflux_protocol::message::content::Value::Message(
                ramflux_protocol::message::Message { text: text.to_owned(), ..Default::default() },
            )),
        };
        message.ttl = self.content_ttl()?;
        let client_message_id = message.message_id.clone();
        self.resolve_message_recipient(engine.config(), &mut message).await?;
        let prepared = self.prepare_authored_content(&mut message, &content)?;
        let sealed = self.seal_open_message(engine, &message, &prepared.wire).await?;
        let envelope = gateway_envelope_from_sealed(
            self,
            &engine.sealing_config()?,
            &mut message,
            sealed,
            None,
        )?;
        if !client_message_id.is_empty() && client_message_id != message.message_id {
            let db = self.account_db()?;
            db.write_transaction(|| {
                if !db.message_is_deleted(&message.message_id)? {
                    db.persist_message_actor_state(
                        &message.message_id,
                        &format!("routed/client-message-id/{}", message.message_id),
                        &client_message_id,
                    )?;
                }
                Ok::<_, SdkError>(())
            })?;
        }
        self.project_authored_message(&message, &prepared.wire, &message.encrypted_body)?;
        Ok((message, envelope))
    }

    pub(crate) async fn send_plaintext_direct_message_without_franking(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: GatewayDirectMessage,
        plaintext: &[u8],
        route: crate::client::routed::Route,
    ) -> Result<GatewayInboxEntry, SdkError> {
        self.send_plaintext_direct_message_via_gateway_inner(
            engine, message, plaintext, route, None,
        )
        .await
    }

    async fn send_plaintext_direct_message_via_gateway_inner(
        &self,
        engine: &mut impl GatewaySessionAccess,
        message: GatewayDirectMessage,
        plaintext: &[u8],
        route: crate::client::routed::Route,
        send_cost: Option<crate::send_cost_job::OpenCostJob>,
    ) -> Result<GatewayInboxEntry, SdkError> {
        let sealed = self.seal_plaintext_direct(engine, message, plaintext, route).await?;
        let solved = match &send_cost {
            Some(job) => Some(crate::send_cost_job::solve(&sealed.envelope, job).await?),
            None => None,
        };
        self.submit_sealed_direct(engine, sealed, solved).await
    }

    /// Seals one generated DM copy for its recipient device and returns its message id with it;
    /// nothing is submitted.
    pub(crate) async fn seal_generated_content(
        &self,
        engine: &mut impl GatewaySessionAccess,
        mut message: GatewayDirectMessage,
        content: &ramflux_protocol::message::Content,
    ) -> Result<(String, SealedDirect), SdkError> {
        message.ttl = self.content_ttl()?;
        self.resolve_message_recipient(engine.config(), &mut message).await?;
        let prepared = self.prepare_authored_content(&mut message, content)?;
        let id = message.message_id.clone();
        let route = crate::client::routed::Route::direct();
        let sealed = self.seal_plaintext_direct(engine, message, &prepared.wire, route).await?;
        Ok((id, sealed))
    }

    async fn seal_plaintext_direct(
        &self,
        engine: &mut impl GatewaySessionAccess,
        mut message: GatewayDirectMessage,
        plaintext: &[u8],
        route: crate::client::routed::Route,
    ) -> Result<SealedDirect, SdkError> {
        use prost::Message as _;
        use ramflux_protocol::message as g;
        self.require_native_pair_device_not_revoked()?;
        self.resolve_message_recipient(engine.config(), &mut message).await?;
        let kind = crate::client::target_selection::kind_id_for_route(&route.kind);
        let _ = Self::candidate_target_plan(|| self.dm_selection_request(&message, kind))?;
        let inner = g::Inner::decode(plaintext)
            .map_err(|_| SdkError::InboundRejected("generated Inner required".into()))?;
        let identity = inner
            .identity
            .as_ref()
            .ok_or_else(|| SdkError::InboundRejected("generated identity required".into()))?;
        message.message_id = ramflux_protocol::encode_base64url(&identity.id);
        let sealed = self.seal_routed_as(engine, &message, plaintext, route).await?;
        let config = engine.sealing_config()?;
        // The sender-origin record and the authored projection of one copy are one commit.
        let envelope = self.account_db()?.write_transaction(|| {
            let envelope = gateway_envelope_from_sealed(self, &config, &mut message, sealed, None)?;
            if matches!(inner.kind, 1 | 4 | 9 | 10) {
                self.project_authored_message(&message, plaintext, &message.encrypted_body)?;
            }
            Ok::<_, SdkError>(envelope)
        })?;
        #[cfg(feature = "itest-rfd-fault")]
        crate::itest_rfd_fault::barrier(crate::itest_rfd_fault::Mode::DmSend).await?;
        Ok(SealedDirect { message, envelope })
    }

    /// Submits one sealed DM copy and records its delivery outcome.
    pub(crate) async fn submit_sealed_direct(
        &self,
        engine: &mut impl GatewaySessionAccess,
        sealed: SealedDirect,
        send_cost: Option<ramflux_protocol::send_cost::SendCost>,
    ) -> Result<GatewayInboxEntry, SdkError> {
        let SealedDirect { message, envelope } = sealed;
        crate::attachment_send::send_reconcile::delivery(self, &message, None)?;
        let submitted = crate::client::recipient_home::submit_addressed(
            self,
            engine,
            envelope,
            message.recipient_principal_commitment.as_deref(),
            send_cost,
        )
        .await;
        crate::attachment_send::send_reconcile::delivery(
            self,
            &message,
            Some(submitted.as_ref().map(|_| ())),
        )?;
        submitted
    }

    /// # Errors
    /// Always returns typed Content refusal: the old attachment carrier is retired.
    /// Use `send_media_direct_message_via_gateway` with prepared r4 references.
    pub fn send_plaintext_direct_message_with_attachments_via_gateway(
        &mut self,
        engine: &mut impl GatewaySessionAccess,
        pool: &ramflux_transport::RelayQuicPool,
        message: GatewayDirectMessage,
        plaintext: &[u8],
        attachments: &[LocalBusMessageAttachmentInput],
    ) -> std::future::Ready<Result<GatewayInboxEntry, SdkError>> {
        let _ = (engine, pool, message, plaintext, attachments);
        std::future::ready(Err(SdkError::GeneratedRefused {
            code: crate::error::GeneratedRefusalCode::Content,
            reason: "retired attachment API; send Message.media with large_manifest".into(),
        }))
    }

    /// # Errors
    /// Returns an error when receipt serialization, encryption, local projection, or gateway
    /// delivery fails.
    pub(crate) async fn send_receipt_event_via_gateway(
        &self,
        engine: &mut impl GatewaySessionAccess,
        mut message: GatewayDirectMessage,
        envelope: SdkReceiptEventEnvelope,
    ) -> Result<GatewayInboxEntry, SdkError> {
        let prepared = self.prepare_generated_receipt(&mut message, &envelope)?;
        let sealed = self
            .seal_routed_as(
                engine,
                &message,
                &prepared.wire,
                crate::client::routed::Route::receipt(),
            )
            .await?;
        let envelope = crate::dm::gateway_generated_envelope_from_sealed(
            self,
            &engine.sealing_config()?,
            &mut message,
            sealed,
        )?;
        crate::client::recipient_home::submit_addressed(
            self,
            engine,
            envelope,
            message.recipient_principal_commitment.as_deref(),
            None,
        )
        .await
    }

    /// # Errors
    /// Returns an error when the target device prekey cannot be fetched, the A2I control event
    pub async fn receive_gateway_deliveries(
        &self,
        engine: &mut impl GatewaySessionAccess,
        limit: usize,
    ) -> Result<Vec<GatewayInboxEntry>, SdkError> {
        self.account_db()?.refuse_legacy_receive()?;
        let after_inbox_seq = self.gateway_cursor(engine.target_delivery_id())?;
        let entries = engine.resume_after(after_inbox_seq, limit).await?;
        for entry in &entries {
            self.append_gateway_delivery(entry)?;
        }
        Ok(entries)
    }

    /// # Errors
    /// Returns an error when resume fails, the opaque delivery cannot be appended locally, or SDK
    /// DM decryption fails.
    #[allow(clippy::too_many_lines)]
    pub async fn receive_gateway_plaintext_deliveries(
        &mut self,
        engine: &mut impl GatewaySessionAccess,
        pool: &ramflux_transport::RelayQuicPool,
        limit: usize,
        conversation_id: &str,
    ) -> Result<Vec<GatewayPlaintextDelivery>, SdkError> {
        self.account_db()?.refuse_legacy_receive()?;
        let after_inbox_seq = self.gateway_receive_cursor(engine.target_delivery_id())?;
        let mut entries = engine.resume_after(after_inbox_seq, limit).await?;
        entries.retain(|entry| entry.inbox_seq > after_inbox_seq);
        for bytes in self.account_db()?.unrouted_entries()? {
            let entry: GatewayInboxEntry = serde_json::from_slice(&bytes)?;
            if !entries.iter().any(|e| e.envelope.envelope_id == entry.envelope.envelope_id) {
                entries.push(entry);
            }
        }
        entries.sort_by_key(|entry| entry.inbox_seq);
        let mut plaintext = Vec::new();
        for entry in entries {
            if crate::client::routed::decode(&entry.envelope).is_ok() {
                let delivery: crate::client::routed::Delivery = self
                    .apply_routed_entry(engine, pool, &entry)
                    .await
                    .map_err(SdkError::without_directory_context)?;
                self.persist_gateway_receive_cursor(engine.target_delivery_id(), entry.inbox_seq)?;
                if delivery
                    .routing
                    .as_ref()
                    .is_some_and(|route| route.conversation_id == conversation_id)
                    && let Some(message) = delivery.plaintext
                {
                    plaintext.push(message);
                }
                continue;
            }
            return Err(SdkError::GeneratedRefused {
                code: crate::GeneratedRefusalCode::Content,
                reason: "retired or malformed application carrier".into(),
            });
        }
        Ok(plaintext)
    }

    #[cfg(test)]
    fn catch_up_legacy_cursor(
        &self,
        conversation_id: &str,
        entry: &GatewayInboxEntry,
        target: &str,
    ) -> Result<bool, SdkError> {
        if self.legacy_receive_checkpoint_current(conversation_id, entry)? {
            self.persist_legacy_committed(entry, conversation_id)?;
            self.persist_gateway_receive_cursor(target, entry.inbox_seq)?;
            return Ok(true);
        }
        Ok(false)
    }

    #[cfg(test)]
    pub(crate) fn decrypt_legacy_entry(
        &self,
        conversation_id: &str,
        entry: &GatewayInboxEntry,
    ) -> Result<
        (SdkDmEncryptedEnvelope, ramflux_crypto::DmSession, ramflux_crypto::DmDecryptionOutput),
        SdkError,
    > {
        let ciphertext_bytes = ramflux_protocol::decode_base64url(
            &entry.envelope.encrypted_payload,
        )
        .map_err(|error| SdkError::LocalBus(format!("invalid encrypted payload: {error}")))?;
        let envelope: SdkDmEncryptedEnvelope = serde_json::from_slice(&ciphertext_bytes)?;
        let mut session =
            self.load_or_create_recv_dm_session(conversation_id, envelope.x3dh.as_ref())?;
        let decrypted = session.decrypt_with_franking_keys(
            &envelope.ciphertext,
            dm_associated_data(conversation_id),
        )?;
        Ok((envelope, session, decrypted))
    }

    #[cfg(test)]
    fn legacy_receive_checkpoint_current(
        &self,
        conversation: &str,
        entry: &GatewayInboxEntry,
    ) -> Result<bool, SdkError> {
        // The persisted ratchet checkpoint, not a partial plaintext projection, permits cursor catch-up.
        let projected = self.plaintext_projection_delivery(conversation, entry)?.is_some();
        let committed =
            self.recv_session_checkpoint_at(conversation, &entry.envelope.envelope_id)?;
        Ok(matches!(
            receive_terminal_recovery(projected, committed),
            ReceiveTerminalDecision::CursorCatchUp
        ))
    }
    #[cfg(test)]
    fn reject_legacy_peer(
        &self,
        conversation: &str,
        entry: &GatewayInboxEntry,
        target: &str,
        session: &ramflux_crypto::DmSession,
        persist_cursor: bool,
    ) -> Result<bool, SdkError> {
        if let Some(reason) = self.friend_rejection_reason(&entry.envelope.source_principal_id)? {
            self.account_db()?.reject_inbox_message(
                conversation,
                &entry.envelope.envelope_id,
                &entry.envelope.source_principal_id,
                &reason,
                now_unix_timestamp(),
            )?;
            self.commit_legacy_terminal(conversation, entry, target, session, persist_cursor)?;
            return Ok(true);
        }
        Ok(false)
    }
    #[cfg(test)]
    fn quarantine_legacy_control(
        &self,
        entry: &GatewayInboxEntry,
        conversation: &str,
        target: &str,
        session: &ramflux_crypto::DmSession,
        persist_cursor: bool,
    ) -> Result<(), SdkError> {
        let key = self.legacy_committed_key(entry)?;
        let db = self.account_db()?;
        db.write_transaction(|| {
            db.dead_letter_inbox(&key,&serde_json::to_vec(entry)?,&serde_json::json!({"envelope_id":entry.envelope.envelope_id,"error_code":"legacy_control_rejected"}),now_unix_timestamp())?;
            self.commit_legacy_terminal(conversation,entry,target,session,persist_cursor)?;
            db.remove_unrouted(&key)?;
            db.remove_unrouted(&entry.envelope.envelope_id)?;
            Ok::<_,SdkError>(())
        })
    }
    #[cfg(test)]
    fn commit_legacy_terminal(
        &self,
        conversation: &str,
        entry: &GatewayInboxEntry,
        target: &str,
        session: &ramflux_crypto::DmSession,
        persist_cursor: bool,
    ) -> Result<(), SdkError> {
        if persist_cursor {
            self.commit_legacy_receive(conversation, entry, target, session)
        } else {
            self.commit_legacy_effect(conversation, entry, session)
        }
    }
    #[cfg(test)]
    fn commit_legacy_receive(
        &self,
        conversation: &str,
        entry: &GatewayInboxEntry,
        target: &str,
        session: &ramflux_crypto::DmSession,
    ) -> Result<(), SdkError> {
        self.account_db()?.write_transaction(|| -> Result<(), SdkError> {
            self.commit_legacy_effect(conversation, entry, session)?;
            self.persist_gateway_receive_cursor(target, entry.inbox_seq)
        })
    }

    /// Ratchet + terminal marker only. Cursor/ACK stay off this cut (ledger WA).
    #[cfg(test)]
    pub(crate) fn commit_legacy_effect(
        &self,
        conversation: &str,
        entry: &GatewayInboxEntry,
        session: &ramflux_crypto::DmSession,
    ) -> Result<(), SdkError> {
        self.persist_dm_session(conversation, &entry.envelope.envelope_id, "recv", session)?;
        self.persist_legacy_committed(entry, conversation)
    }

    /// # Errors
    /// Returns an error when the message is missing, has no stored franking report metadata, or
    /// the stored plaintext cannot be represented as the selected evidence string.
    pub fn selected_franking_evidence_for_direct_message(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<SdkSelectedFrankingEvidence, SdkError> {
        if self
            .account_db()?
            .load_actor_state::<bool>(&format!("routed/report-opening-retired/{message_id}"))?
            .unwrap_or(false)
        {
            return Err(
                ramflux_protocol::message::original_header::EvidenceError::ReportOpeningRetired
                    .into(),
            );
        }
        let message = self
            .direct_message_by_id(message_id)?
            .ok_or_else(|| SdkError::LocalBus(format!("message not found: {message_id}")))?;
        if message.conversation_id != conversation_id {
            return Err(SdkError::LocalBus(format!(
                "message {message_id} is not in conversation {conversation_id}"
            )));
        }
        let Some(franking) = message.metadata.franking_report else {
            return Err(SdkError::LocalBus(format!(
                "message has no stored franking evidence: {message_id}"
            )));
        };
        let plaintext = ramflux_protocol::decode_base64url(&franking.plaintext_base64)
            .map_err(|error| SdkError::LocalBus(format!("invalid stored plaintext: {error}")))?;
        let plaintext_excerpt = String::from_utf8(plaintext).map_err(|error| {
            SdkError::LocalBus(format!("stored plaintext is not UTF-8 evidence: {error}"))
        })?;
        Ok(SdkSelectedFrankingEvidence {
            evidence_kind: SdkFrankingEvidenceKind::ReceiverAttestedDm,
            node_id: franking.node_id,
            envelope_id: franking.envelope_id,
            plaintext_excerpt,
            opening_key: franking.opening_key,
            commitment_key: franking.commitment_key,
            sender_device_id_hash: franking.sender_device_id_hash,
            msg_event_id: franking.msg_event_id,
            canonical_header_bytes: franking.canonical_header_bytes,
            associated_data: franking.associated_data,
            ciphertext: franking.ciphertext,
            header_hash: franking.header_hash,
            associated_data_hash: franking.associated_data_hash,
            ciphertext_hash: franking.ciphertext_hash,
            franking_commitment: franking.franking_commitment,
            commitment: franking.commitment,
            franking_tag: franking.franking_tag,
            franking_timestamp: franking.franking_timestamp,
            group_header_signature: None,
        })
    }

    /// # Errors
    /// Returns an error when the gateway resume fails or an A2I control envelope cannot be
    pub(crate) fn plaintext_projection_delivery(
        &self,
        conversation_id: &str,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<GatewayPlaintextDelivery>, SdkError> {
        let route = self.committed_routing(HeadUse::NewAuthorization, entry)?;
        let message_id =
            route.as_ref().map_or(&entry.envelope.envelope_id, |route| &route.message_id);
        let Some(message) = self.direct_message_by_id(message_id)? else {
            return Ok(None);
        };
        if message.conversation_id != conversation_id {
            return Ok(None);
        }
        Ok(Some(GatewayPlaintextDelivery {
            entry: entry.clone(),
            conversation_id: conversation_id.to_owned(),
            message_id: message.message_id,
            sender_id: message.sender_id,
            plaintext_body_base64: ramflux_protocol::encode_base64url(&message.encrypted_body),
            attachments: Vec::new(),
        }))
    }

    /// Acknowledge one exact delivery under the account's authenticated device identity.
    /// # Errors
    /// Rejects a foreign mailbox/engine identity, or a failed ACK/cursor commit.
    pub async fn ack_gateway_entry(
        &self,
        engine: &mut impl GatewaySessionAccess,
        entry: &GatewayInboxEntry,
        received_at: i64,
    ) -> Result<GatewayCursor, SdkError> {
        self.account_db()?.refuse_legacy_receive()?;
        let receiver = self.owned_device_identity()?;
        if engine.config().source_identity.as_ref() != Some(&receiver)
            || entry.target_delivery_id != engine.target_delivery_id()
        {
            return Err(SdkError::InboundRejected("ACK mailbox identity mismatch".into()));
        }
        let mut ack = gateway_ack(&entry.envelope.envelope_id, &receiver, received_at);
        ack.ext.ext.insert("inbox_seq".into(), serde_json::json!(entry.inbox_seq));
        let cursor = engine.ack(ack).await?;
        self.persist_gateway_cursor(&cursor.target_delivery_id, cursor.inbox_seq)?;
        Ok(cursor)
    }

    /// # Errors
    /// Returns an error when the gateway ack fails or the durable cursor cannot be persisted.
    pub async fn ack_gateway_delivery(
        &self,
        engine: &mut impl GatewaySessionAccess,
        envelope_id: &str,
        receiver: &ramflux_crypto::RootQualifiedDeviceRef,
        received_at: i64,
    ) -> Result<GatewayCursor, SdkError> {
        self.account_db()?.refuse_legacy_receive()?;
        if self.owned_device_identity()? != *receiver
            || engine.config().source_identity.as_ref() != Some(receiver)
        {
            return Err(SdkError::InboundRejected("ACK receiver context mismatch".into()));
        }
        let ack = gateway_ack(envelope_id, receiver, received_at);
        let cursor = engine.ack(ack).await?;
        self.persist_gateway_cursor(&cursor.target_delivery_id, cursor.inbox_seq)?;
        Ok(cursor)
    }

    /// # Errors
    pub(crate) fn append_plaintext_projection_once(
        &self,
        conversation_id: &str,
        message_id: &str,
        entry: &GatewayInboxEntry,
        plaintext: &[u8],
        metadata: Option<&MessageMetadata>,
    ) -> Result<(), SdkError> {
        self.account_db()?.write_transaction(|| {
            if self.account_db()?.message_is_deleted(message_id)? {
                return Ok(());
            }
            let db = self.account_db()?;
            db.store_message_content(conversation_id, message_id, plaintext)?;
            crate::client::voice_played::promote_early_dm_if_voice_note(
                db,
                conversation_id,
                message_id,
            )?;
            let already_projected = self
                .direct_message_by_id(message_id)?
                .is_some_and(|message| message.conversation_id == conversation_id);
            if already_projected {
                self.stage_delivery_receipt(conversation_id, message_id, entry)?;
                return Ok(());
            }
            // A held message may be accepted days later; reception/consent must not rewrite
            // its authenticated send time in the ordinary conversation projection.
            self.account_db()?.send_direct_message_at_with_metadata(
                ramflux_storage::DirectMessageWrite {
                    conversation_id,
                    message_id,
                    sender_id: &entry.envelope.source_principal_id,
                    encrypted_body: plaintext,
                    metadata: &metadata.cloned().unwrap_or_default(),
                    created_at: entry.envelope.created_at,
                },
            )?;
            self.mark_received_own_projection(message_id, entry)?;
            self.stage_delivery_receipt(conversation_id, message_id, entry)?;
            Ok(())
        })
    }

    /// A received copy of a message authored by another device of this account is owned
    /// here too. Ownership follows the authenticated sender root of the entry, which the
    /// generated identity check already bound to the stored author; nothing the sender
    /// merely claims is consulted. Rows without an authenticated generated identity stay
    /// as written.
    fn mark_received_own_projection(
        &self,
        message_id: &str,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        if !self
            .account_db()?
            .actor_state_exists(&format!("routed/generated-identity/{message_id}"))?
        {
            return Ok(());
        }
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        self.mark_projection_owned_by_own_author(message_id, &source)
    }

    /// The single ownership decision for a projected message: owned exactly when its
    /// verified author belongs to this account. The storage write re-checks the stored
    /// generated author against the runtime account identity in the same statement.
    /// # Errors
    /// Returns storage errors, or an authorization refusal when the stored author differs.
    pub(crate) fn mark_projection_owned_by_own_author(
        &self,
        message_id: &str,
        author: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<(), SdkError> {
        if author.root_commitment() != self.own_account_anchor()? {
            return Ok(());
        }
        self.account_db()?.mark_generated_message_owned(message_id, author)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn apply_receipt_event_plaintext(
        &self,
        body: &[u8],
        source: &ramflux_crypto::RootQualifiedDeviceRef,
        authenticated_conversation: &str,
    ) -> Result<Option<SdkReceiptEventEnvelope>, SdkError> {
        let Ok(mut envelope) = serde_json::from_slice::<SdkReceiptEventEnvelope>(body) else {
            return Ok(None);
        };
        if envelope.schema != "ramflux.sdk.receipt_event.v1" {
            return Ok(None);
        }
        let raw_device = source.device_id();
        let conversation = match &envelope.event {
            SdkReceiptEventBody::Delivered { conversation_id, .. }
            | SdkReceiptEventBody::ReadPrivate { conversation_id, .. }
            | SdkReceiptEventBody::ReadPublic { conversation_id, .. } => conversation_id,
        };
        if conversation != authenticated_conversation {
            return Err(SdkError::InboundRejected(
                "receipt conversation differs from authenticated route".into(),
            ));
        }
        if envelope.reader_device_id != raw_device {
            return Err(SdkError::LocalBus(format!(
                "receipt reader_device_id mismatch: claimed {}, authenticated {}",
                envelope.reader_device_id, raw_device
            )));
        }
        if let SdkReceiptEventBody::Delivered { message_id, .. } = &mut envelope.event {
            *message_id = self.resolve_delivery_receipt_message(
                source,
                authenticated_conversation,
                message_id,
            )?;
        }
        let inserted = match &envelope.event {
            SdkReceiptEventBody::Delivered {
                conversation_id,
                message_id,
                delivered_at,
                receiver_device_id,
                ttl_seconds,
                ..
            } => {
                if receiver_device_id != raw_device {
                    return Err(SdkError::LocalBus(format!(
                        "receipt receiver_device_id mismatch: claimed {receiver_device_id}, authenticated {raw_device}"
                    )));
                }
                let inserted = self.account_db()?.record_receipt_event_once(ReceiptEventWrite {
                    receipt_id: &envelope.receipt_id,
                    conversation_id,
                    message_id,
                    receipt_type: "delivered",
                    actor: source,
                    created_at: *delivered_at,
                })?;
                if inserted {
                    self.mark_delivered(
                        conversation_id,
                        source,
                        message_id,
                        *delivered_at,
                        i64::from(*ttl_seconds),
                    )?;
                }
                inserted
            }
            SdkReceiptEventBody::ReadPrivate {
                conversation_id,
                message_id,
                reader_identity,
                read_at,
                ..
            } => {
                if reader_identity != raw_device {
                    return Err(SdkError::LocalBus(format!(
                        "receipt reader identity mismatch: claimed {reader_identity}, authenticated {raw_device}"
                    )));
                }
                let inserted = self.account_db()?.record_receipt_event_once(ReceiptEventWrite {
                    receipt_id: &envelope.receipt_id,
                    conversation_id,
                    message_id,
                    receipt_type: "read",
                    actor: source,
                    created_at: *read_at,
                })?;
                if inserted {
                    self.mark_read(conversation_id, source, message_id)?;
                }
                inserted
            }
            SdkReceiptEventBody::ReadPublic { .. } => {
                return Err(SdkError::LocalBus(
                    "public read receipts are not accepted on the E2EE receipt path".to_owned(),
                ));
            }
        };
        let _ = inserted;
        Ok(Some(envelope))
    }
}

#[allow(dead_code, reason = "MLS: allowance removed in D16")]
pub(crate) fn franking_report_metadata_for_delivery(
    conversation_id: &str,
    entry: &GatewayInboxEntry,
    envelope: &SdkDmEncryptedEnvelope,
    decrypted: &ramflux_crypto::DmDecryptionOutput,
    aad_override: Option<&[u8]>,
) -> Result<Option<MessageMetadata>, SdkError> {
    let Some(franking_value) = entry.envelope.ext.ext.get("franking") else {
        return Ok(None);
    };
    if franking_value.get("franking_tag").is_none()
        || franking_value.get("node_id").is_none()
        || franking_value.get("accepted_at").is_none()
    {
        return Ok(None);
    }
    let franking: SdkReceivedFrankingMetadata = serde_json::from_value(franking_value.clone())?;
    if franking.sender_device_id_hash
        != ramflux_protocol::encode_base64url(envelope.ciphertext.sender_device_id_hash)
        || franking.message_event_id != envelope.ciphertext.message_event_id
        || franking.commitment != envelope.ciphertext.commitment
        || franking.ciphertext_hash != envelope.ciphertext.ciphertext_hash
    {
        return Err(SdkError::InboundRejected(
            "received franking metadata does not match DM ciphertext".to_owned(),
        ));
    }
    let aad = aad_override.unwrap_or_else(|| dm_associated_data(conversation_id));
    let commitment =
        ramflux_crypto::franking_commitment(&ramflux_crypto::FrankingCommitmentInput {
            plaintext: &decrypted.plaintext,
            sender_device_id_hash: &envelope.ciphertext.sender_device_id_hash,
            message_event_id: &envelope.ciphertext.message_event_id,
            canonical_header_bytes: &envelope.ciphertext.canonical_header_bytes,
            associated_data: aad,
            ciphertext: &envelope.ciphertext.ciphertext,
            opening_key: &decrypted.opening_key,
            commitment_key: &decrypted.commitment_key,
        });
    Ok(Some(MessageMetadata {
        franking_report: Some(FrankingReportMetadata {
            node_id: franking.node_id,
            envelope_id: entry.envelope.envelope_id.clone(),
            plaintext_base64: ramflux_protocol::encode_base64url(&decrypted.plaintext),
            opening_key: ramflux_protocol::encode_base64url(decrypted.opening_key),
            commitment_key: ramflux_protocol::encode_base64url(decrypted.commitment_key),
            sender_device_id_hash: franking.sender_device_id_hash,
            msg_event_id: franking.message_event_id,
            canonical_header_bytes: ramflux_protocol::encode_base64url(
                &envelope.ciphertext.canonical_header_bytes,
            ),
            associated_data: ramflux_protocol::encode_base64url(aad),
            ciphertext: ramflux_protocol::encode_base64url(&envelope.ciphertext.ciphertext),
            header_hash: commitment.header_hash,
            associated_data_hash: commitment.associated_data_hash,
            ciphertext_hash: commitment.ciphertext_hash,
            franking_commitment: commitment.franking_commitment,
            commitment: commitment.commitment,
            franking_tag: franking.franking_tag,
            franking_timestamp: franking.accepted_at,
        }),
        ..MessageMetadata::default()
    }))
}

#[cfg(test)]
pub(crate) fn decode_dm_attachment_body(
    body: &[u8],
) -> Result<(Vec<u8>, Vec<SdkDmAttachmentRef>), SdkError> {
    let Ok(envelope) = serde_json::from_slice::<SdkDmAttachmentEnvelope>(body) else {
        return Ok((body.to_vec(), Vec::new()));
    };
    if envelope.schema != "ramflux.sdk.dm_attachment_envelope.v1" {
        return Ok((body.to_vec(), Vec::new()));
    }
    let body = ramflux_protocol::decode_base64url(&envelope.body_base64)
        .map_err(|error| SdkError::LocalBus(format!("invalid DM attachment body: {error}")))?;
    Ok((body, envelope.attachments))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(test_name: &str) -> ramflux_test_support::TestPath {
        let nanos =
            SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_nanos());
        ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!("ramflux-sdk-dm-{test_name}-{}-{nanos}", std::process::id()))
    }

    fn test_client(
        test_name: &str,
    ) -> Result<(ramflux_test_support::TestPath, RamfluxClient), SdkError> {
        let root = temp_root(test_name);
        let mut client = RamfluxClient::new();
        client.open_account_index(&root)?;
        client.create_account("acct", "principal")?;
        client.unlock_account("acct", b"test-secret")?;
        Ok((root, client))
    }

    #[test]
    fn selected_franking_evidence_is_built_from_stored_message_metadata() -> Result<(), SdkError> {
        let (_root, client) = test_client("franking-evidence")?;
        let metadata = MessageMetadata {
            franking_report: Some(FrankingReportMetadata {
                node_id: "localhost".to_owned(),
                envelope_id: "env_report".to_owned(),
                plaintext_base64: ramflux_protocol::encode_base64url(b"selected report text"),
                opening_key: "opening".to_owned(),
                commitment_key: "commitment-key".to_owned(),
                sender_device_id_hash: "sender-hash".to_owned(),
                msg_event_id: "msg-event".to_owned(),
                canonical_header_bytes: "header".to_owned(),
                associated_data: "ad".to_owned(),
                ciphertext: "ciphertext".to_owned(),
                header_hash: "header-hash".to_owned(),
                associated_data_hash: "ad-hash".to_owned(),
                ciphertext_hash: "ciphertext-hash".to_owned(),
                franking_commitment: "franking-commitment".to_owned(),
                commitment: "commitment".to_owned(),
                franking_tag: "node-tag".to_owned(),
                franking_timestamp: 1_760_001_234_567,
            }),
            ..MessageMetadata::default()
        };
        client.send_direct_message_with_metadata(
            "conv_report",
            "msg_report",
            "alice",
            b"selected report text",
            &metadata,
        )?;

        let evidence =
            client.selected_franking_evidence_for_direct_message("conv_report", "msg_report")?;
        assert_eq!(evidence.evidence_kind, SdkFrankingEvidenceKind::ReceiverAttestedDm);
        assert_eq!(evidence.node_id, "localhost");
        assert_eq!(evidence.envelope_id, "env_report");
        assert_eq!(evidence.plaintext_excerpt, "selected report text");
        assert_eq!(evidence.franking_tag, "node-tag");
        assert_eq!(evidence.franking_timestamp, 1_760_001_234_567);

        Ok(())
    }

    // ---- T24-B1a: client DB crash-resume invariants (evidence-first) ----

    fn reopen_client(root: &std::path::Path) -> Result<RamfluxClient, SdkError> {
        let mut client = RamfluxClient::new();
        client.open_account_index(root)?;
        client.unlock_account("acct", b"test-secret")?;
        Ok(client)
    }

    fn seed_session(tag: u8) -> Result<ramflux_crypto::DmSession, SdkError> {
        Ok(ramflux_crypto::DmSession::initiator([tag; 32], [2; 32], [3; 32], [4; 32])?)
    }

    // B1b conflict proof: replaying the same deterministic event id with a DIFFERENT ratchet
    // snapshot must fail closed and preserve the original event. Byte-identical replay is covered
    // by the storage-level idempotency regression.
    #[test]
    fn dm_session_reappend_with_changed_snapshot_is_rejected_fail_closed() -> Result<(), SdkError> {
        let (_root, client) = test_client("b1a-event-replay")?;
        let first = seed_session(1)?;
        client.persist_dm_session("conv_x", "env_1", "recv", &first)?;
        assert!(client.recv_session_checkpoint_at("conv_x", "env_1")?);

        // Resume re-persists the same coordinates (a different in-memory session value, same id).
        let replay = seed_session(9)?;
        let redo = client.persist_dm_session("conv_x", "env_1", "recv", &replay);
        assert!(
            matches!(
                redo,
                Err(SdkError::Storage(ramflux_storage::StorageError::EventIdConflict(ref event_id)))
                    if event_id == &dm_session_event_id("conv_x", "recv", "env_1")
            ),
            "same event id with a changed snapshot must fail closed; got {redo:?}"
        );

        // The originally-committed row must be unchanged (checkpoint still points at env_1).
        assert!(client.recv_session_checkpoint_at("conv_x", "env_1")?);

        Ok(())
    }

    // B1a DM-reopen proof: a persisted recv session snapshot + gateway receive cursor survive a
    // full client drop/reopen keyed by the same account secret, and the recovery decision honors
    // the recv-session checkpoint (not projection presence).
    #[test]
    fn dm_recv_session_and_cursor_survive_client_reopen() -> Result<(), SdkError> {
        let (root, client) = test_client("b1a-dm-reopen")?;
        let mut session = seed_session(1)?;
        // advance the receive ratchet a few steps so a non-zero counter must round-trip
        session.receive_counter = 7;
        client.persist_dm_session("conv_r", "env_r", "recv", &session)?;
        client.persist_gateway_receive_cursor("target_r", 42)?;
        drop(client);

        let restored = reopen_client(&root)?;
        let loaded = restored.load_dm_session("conv_r", "recv")?;
        assert_eq!(loaded.receive_counter, 7, "recv ratchet counter must persist across reopen");
        assert_eq!(loaded.session_id, session.session_id, "session identity must persist");
        assert_eq!(
            restored.gateway_receive_cursor("target_r")?,
            42,
            "gateway receive cursor must persist across reopen"
        );

        // Recovery-decision boundary against the durable checkpoint.
        assert!(restored.recv_session_checkpoint_at("conv_r", "env_r")?);
        assert!(!restored.recv_session_checkpoint_at("conv_r", "env_other")?);
        assert_eq!(
            crate::dm::receive_terminal_recovery(true, true),
            crate::dm::ReceiveTerminalDecision::CursorCatchUp
        );
        assert_eq!(
            crate::dm::receive_terminal_recovery(true, false),
            crate::dm::ReceiveTerminalDecision::Decrypt,
            "projection present but checkpoint not current must still re-decrypt"
        );

        Ok(())
    }

    // B1a send-window mechanism: a client reopen reloads the PERSISTED send counter, not an
    // in-flight advance that was never persisted. Production send paths now persist the advance
    // before remote submit; this test keeps the underlying crash invariant pinned.
    #[test]
    fn send_session_reopen_reloads_persisted_counter_not_inflight_advance() -> Result<(), SdkError>
    {
        let (root, client) = test_client("b1a-send-window")?;
        let mut session = seed_session(1)?;
        let _ = session.encrypt(b"m0", b"ad")?; // send_counter 0 -> 1
        let persisted_counter = session.send_counter;
        client.persist_dm_session("conv_s", "env_s0", "send", &session)?;
        // "submitted but not persisted" next message advances the in-memory counter only.
        let _ = session.encrypt(b"m1", b"ad")?; // -> 2, never persisted
        assert_eq!(session.send_counter, persisted_counter + 1);
        drop(client);

        let restored = reopen_client(&root)?;
        let reloaded = restored.load_dm_session("conv_s", "send")?;
        assert_eq!(
            reloaded.send_counter, persisted_counter,
            "reopen must reload the persisted counter, not the un-persisted in-flight advance"
        );

        Ok(())
    }

    // B1a send-window mechanism (crypto layer): encryption at a given counter is deterministic
    // — the nonce is counter-derived, not fresh-random. Therefore reloading an old counter (part 1)
    // and re-encrypting a DIFFERENT plaintext reuses the SAME nonce, an AEAD key/nonce-reuse hazard.
    // This is the mechanism; the production send path cannot be driven end-to-end without a live
    // gateway (see report §Stop / B1b seam recommendation).
    #[test]
    fn dm_encrypt_at_reloaded_counter_reuses_nonce_across_different_plaintext()
    -> Result<(), SdkError> {
        let (root, client) = test_client("b1a-nonce-reuse")?;
        let session = seed_session(1)?; // send_counter 0
        client.persist_dm_session("conv_n", "env_n0", "send", &session)?;
        drop(client);

        // Two independent reloads of the SAME persisted counter re-encrypt different plaintexts.
        let restored = reopen_client(&root)?;
        let mut a = restored.load_dm_session("conv_n", "send")?;
        let mut b = restored.load_dm_session("conv_n", "send")?;
        assert_eq!(a.send_counter, b.send_counter, "both reloads start at the same counter");
        let ca = a.encrypt(b"first-plaintext", b"ad")?;
        let cb = b.encrypt(b"second-DIFFERENT-plaintext", b"ad")?;

        assert_eq!(ca.counter, cb.counter, "both encrypt at the reloaded counter");
        assert_eq!(
            ca.nonce, cb.nonce,
            "nonce is counter-derived, so an unpersisted/reloaded counter would reuse \
             the nonce across different plaintext (AEAD catastrophe)"
        );
        assert_ne!(ca.ciphertext, cb.ciphertext, "different plaintext under the reused nonce");

        Ok(())
    }
}
