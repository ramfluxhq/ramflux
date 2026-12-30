// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Same-root transport authority and original Message evidence remain separate.
use super::{EvidenceError, OriginalHeader, RamfluxClient, SdkError, Value, g};
use crate::client::identity_authority::NativeOperation;
use crate::client::raw_inner_origin::{RetainedOrigin, VerifiedOrigin};

fn scope_bad(check: &'static str) -> EvidenceError {
    tracing::debug!(check, "history scope check failed");
    EvidenceError::OriginCommitmentMismatch
}

impl RamfluxClient {
    pub(crate) fn import_generated_history_message(
        &self,
        sibling: &ramflux_crypto::RootQualifiedDeviceRef,
        item: &g::HistoryItem,
    ) -> Result<bool, SdkError> {
        if crate::client::contact_verification_cas::history_item_carries_safety_grant(
            &item.exact_inner,
        ) {
            return Ok(false);
        }
        if let Some((identity, summary)) =
            crate::client::call::history::open_summary_history(&item.exact_inner)?
        {
            return self.import_call_summary(sibling, item, &identity, &summary);
        }
        if sibling.root_commitment() != self.own_account_anchor()? {
            return Err(EvidenceError::EditAuthorMismatch.into());
        }
        self.require_native_operation(sibling, NativeOperation::Sync)?;
        self.require_native_operation(&self.owned_device_identity()?, NativeOperation::Sync)?;
        let (identity, origin, verified) = Self::verify_history_message_origin(item)?;
        if identity.device_sequence & (1 << 63) != 0 {
            return Err(EvidenceError::OriginCommitmentMismatch.into());
        }
        let db = self.account_db()?;
        db.write_transaction(|| {
            self.authorize_history_message_scope(&identity)?;
            let id = ramflux_protocol::encode_base64url(&identity.id);
            if db.message_is_deleted(&id)? || self.apply_generated_delete_fence(&identity)? {
                return Ok(false);
            }
            if db
                .load_actor_state::<bool>(&format!("routed/report-opening-retired/{id}"))?
                .unwrap_or(false)
            {
                // A copy of the replaced original cannot reopen its body or report oracle.
                return Ok(false);
            }
            if let Some(stored) = db.message_content(&id)? {
                return if stored == item.exact_inner {
                    Ok(false)
                } else {
                    Err(SdkError::ReplayMismatch)
                };
            }
            self.install_history_message(item, &identity, &origin, &verified)
        })
    }

    pub(crate) fn authorize_history_message_scope(
        &self,
        identity: &g::EventIdentity,
    ) -> Result<(), SdkError> {
        self.authorize_direct_history_scope(identity)
    }

    fn authorize_direct_history_scope(&self, identity: &g::EventIdentity) -> Result<(), SdkError> {
        let author = identity.author.as_ref().ok_or_else(|| scope_bad("scope_author_missing"))?;
        let own = self.own_account_anchor()?;
        let thread = self.account_db()?.client_record("conversation", &identity.conversation_id)?;
        if g::dm_scope::is_notepad_id(&identity.conversation_id) {
            if author.account_anchor != own
                || g::dm_scope::validate_notepad(&identity.conversation_id, &own) != Ok(true)
            {
                return Err(scope_bad("scope_notepad_id_invalid").into());
            }
            if let Some(thread) = thread {
                let valid_roots = thread["participant_roots"].as_array().is_some_and(|r| {
                    r.len() == 1 && r.first().and_then(Value::as_str) == Some(own.as_str())
                });
                if thread["kind"] != "notepad" || !thread["group_id"].is_null() || !valid_roots {
                    return Err(scope_bad("scope_notepad_thread_shape").into());
                }
            }
            return Ok(());
        }
        let roots = thread
            .as_ref()
            .and_then(|thread| thread["participant_roots"].as_array())
            .filter(|roots| roots.len() == 2)
            .map(|roots| {
                roots
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<std::collections::BTreeSet<_>>()
            });
        // Prerequisites that this device has not received yet are not a proof failure: contact
        // bootstrap can land after the history page. A missing record for an own-authored item
        // (its peer scope cannot be derived) and a record still without participant roots are
        // not ready; the inbound retry, bounded by the inbox policy and the page's not-ready
        // counter, asks again. A record that is present and disagrees stays terminal below.
        let unestablished = thread.as_ref().is_some_and(|row| row["participant_roots"].is_null())
            || (thread.is_none() && author.account_anchor == own);
        if unestablished {
            return Err(super::page::history_not_ready("peer conversation not established yet"));
        }
        // A genuine original outgoing envelope has the local root as its author.
        // Its peer scope must already be established by native contact bootstrap;
        // an own-root history forwarder cannot invent a new relationship here.
        let peer = if author.account_anchor == own {
            roots
                .as_ref()
                .filter(|roots| roots.len() == 2 && roots.contains(&own))
                .and_then(|roots| roots.iter().find(|root| *root != &own))
                .cloned()
                .ok_or_else(|| scope_bad("scope_peer_not_in_roots"))?
        } else {
            author.account_anchor.clone()
        };
        g::dm_scope::validate_direct(&identity.conversation_id, &own, &peer)
            .map_err(|_| scope_bad("scope_direct_id_invalid"))?;
        if let Some(thread) = thread {
            if thread["kind"] != "direct"
                || !thread["group_id"].is_null()
                || roots != Some(std::collections::BTreeSet::from([own, peer]))
            {
                return Err(scope_bad("scope_thread_shape_or_roots").into());
            }
        } else if identity.conversation_id
            != g::dm_scope::derive(&own, &peer).map_err(|_| scope_bad("scope_derive_failed"))?
        {
            return Err(scope_bad("scope_derived_id_differs").into());
        }
        Ok(())
    }

    fn install_history_message(
        &self,
        item: &g::HistoryItem,
        identity: &g::EventIdentity,
        origin: &RetainedOrigin,
        verified: &VerifiedOrigin,
    ) -> Result<bool, SdkError> {
        if g::dm_scope::is_notepad_id(&identity.conversation_id)
            && self
                .notepad_cleared_hlc(&identity.conversation_id)?
                .is_some_and(|cutoff| identity.hlc <= cutoff)
        {
            return Ok(false);
        }
        let db = self.account_db()?;
        let id = ramflux_protocol::encode_base64url(&identity.id);
        let scanned = g::validation::scan_inner(&item.exact_inner)
            .map_err(|_| EvidenceError::OriginCommitmentMismatch)?;
        let supported = scanned.outcome == g::validation::ScanOutcome::Supported;
        self.bind_history_message_conversation(identity, verified)?;
        db.import_direct_message_projection(ramflux_storage::DirectMessageWrite {
            conversation_id: &identity.conversation_id,
            message_id: &id,
            sender_id: &verified.outer.source_principal_id,
            encrypted_body: &[],
            metadata: &ramflux_storage::MessageMetadata::default(),
            created_at: verified.outer.created_at,
        })?;
        db.persist_message_actor_state(&id, &format!("routed/generated-identity/{id}"), identity)?;
        self.mark_projection_owned_by_own_author(&id, &verified.author.device)?;
        db.persist_message_actor_state(&id, &crate::client::delivery_receipts::origin_key(&identity.conversation_id, &id)?, &serde_json::json!({
            "sender_device_id": verified.author.device.device_id(), "sender_root_commitment": verified.author.root,
            "sender_device_display": verified.author.device.storage_key(),
            "direction": if verified.author.root == self.own_account_anchor()? { "outgoing" } else { "incoming" },
        }))?;
        self.install_history_original_header(&id, &item.exact_inner, origin)?;
        db.persist_message_actor_state(
            &id,
            &format!("routed/generated-order/{id}"),
            &identity.hlc,
        )?;
        db.persist_message_actor_state(
            &id,
            &format!("routed/generated-display-hlc/{id}"),
            &crate::client::generated_identity::order_hlc(
                identity.hlc,
                crate::client::generated_identity::now_ms(),
            ),
        )?;
        if supported {
            db.replace_generated_message_content(
                &identity.conversation_id,
                &id,
                &item.exact_inner,
                &ramflux_storage::MessageMetadata::default(),
            )?;
            self.persist_known_origin(&id, origin)?;
            self.resolve_generated_pending_edit(&identity.conversation_id, &id)?;
            self.resolve_generated_pending_history_edit(&id)?;
        } else {
            self.retain_history_unsupported(item, identity, origin, verified)?;
        }
        let row = self.direct_message_by_id(&id)?.ok_or(EvidenceError::OriginCommitmentMismatch)?;
        let update = self.generated_message_update(&row, &identity.conversation_id, 0)?;
        db.append_message_update(
            &format!("history/item/{id}"),
            "message.received",
            &update,
            crate::time::now_unix_timestamp(),
        )?;
        Ok(true)
    }

    fn import_call_summary(
        &self,
        sibling: &ramflux_crypto::RootQualifiedDeviceRef,
        item: &g::HistoryItem,
        identity: &g::EventIdentity,
        summary: &g::CallSummary,
    ) -> Result<bool, SdkError> {
        self.admit_call_summary_item(sibling, item)?;
        self.account_db()?
            .write_transaction(|| self.install_call_summary_item(item, identity, summary))
    }

    fn admit_call_summary_item(
        &self,
        sibling: &ramflux_crypto::RootQualifiedDeviceRef,
        item: &g::HistoryItem,
    ) -> Result<(), SdkError> {
        if item.tombstone.is_some()
            || item.source_evidence.is_some()
            || item.original_metadata_evidence.is_some()
            || !item.exact_original_identity.is_empty()
        {
            return Err(EvidenceError::OriginCommitmentMismatch.into());
        }
        if sibling.root_commitment() != self.own_account_anchor()? {
            return Err(EvidenceError::EditAuthorMismatch.into());
        }
        self.require_native_operation(sibling, NativeOperation::Sync)?;
        self.require_native_operation(&self.owned_device_identity()?, NativeOperation::Sync)?;
        Ok(())
    }

    fn install_call_summary_item(
        &self,
        item: &g::HistoryItem,
        identity: &g::EventIdentity,
        summary: &g::CallSummary,
    ) -> Result<bool, SdkError> {
        self.authorize_history_message_scope(identity)?;
        let db = self.account_db()?;
        let id = ramflux_protocol::encode_base64url(&identity.id);
        if db.message_is_deleted(&id)? || self.apply_generated_delete_fence(identity)? {
            return Ok(false);
        }
        let peer = crate::client::call::history::bound_summary_peer(self, identity, summary)?;
        if let Some(stored) = db.message_content(&id)? {
            if stored != item.exact_inner {
                return Err(SdkError::ReplayMismatch);
            }
            crate::client::call::history::persist_summary_identity(
                self,
                &summary.call_id,
                identity,
            )?;
            return Ok(false);
        }
        self.bind_imported_summary_conversation(identity, &peer)?;
        let sender = identity.author.as_ref().ok_or(EvidenceError::OriginCommitmentMismatch)?;
        db.import_direct_message_projection(ramflux_storage::DirectMessageWrite {
            conversation_id: &identity.conversation_id,
            message_id: &id,
            sender_id: &sender.device_id,
            encrypted_body: &[],
            metadata: &ramflux_storage::MessageMetadata::default(),
            created_at: summary.created_at,
        })?;
        db.persist_actor_state(&format!("routed/generated-identity/{id}"), identity)?;
        if sender.account_anchor == self.own_account_anchor()? {
            let owner = self.owned_device_identity()?;
            self.mark_projection_owned_by_own_author(&id, &owner)?;
        }
        db.replace_call_summary_body(&identity.conversation_id, &id, &item.exact_inner)?;
        crate::client::call::history::persist_summary_identity(self, &summary.call_id, identity)?;
        let row = self.direct_message_by_id(&id)?.ok_or(EvidenceError::OriginCommitmentMismatch)?;
        let update = self.generated_message_update(&row, &identity.conversation_id, 0)?;
        db.append_message_update(
            &format!("history/item/{id}"),
            "message.received",
            &update,
            crate::time::now_unix_timestamp(),
        )?;
        Ok(true)
    }

    fn bind_imported_summary_conversation(
        &self,
        identity: &g::EventIdentity,
        peer_principal: &str,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        if db.client_record("conversation", &identity.conversation_id)?.is_some() {
            return Ok(());
        }
        let own = self.own_account_anchor()?;
        let author = identity.author.as_ref().ok_or(EvidenceError::OriginCommitmentMismatch)?;
        if author.account_anchor == own || peer_principal.is_empty() {
            return Err(EvidenceError::OriginCommitmentMismatch.into());
        }
        let local = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
        db.persist_client_record(
            "conversation",
            &identity.conversation_id,
            &serde_json::json!({
                "kind": "direct",
                "group_id": null,
                "title": null,
                "direct_route": null,
                "participants": [local.principal_id, peer_principal],
                "participant_roots": std::collections::BTreeSet::from([
                    own,
                    author.account_anchor.clone(),
                ]),
            }),
        )?;
        Ok(())
    }
}

impl RamfluxClient {
    pub(super) fn bind_history_message_conversation(
        &self,
        identity: &g::EventIdentity,
        verified: &VerifiedOrigin,
    ) -> Result<(), SdkError> {
        if g::dm_scope::is_notepad_id(&identity.conversation_id) {
            let _ = self.ensure_notepad_conversation_record()?;
            return Ok(());
        }
        let db = self.account_db()?;
        if db.client_record("conversation", &identity.conversation_id)?.is_none() {
            let local = self.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?;
            // An outgoing copy names this account on both ends. The contact projection creates
            // the peer row; a self-pair would conflict with that conversation.
            if verified.outer.source_principal_id == local.principal_id {
                return Ok(());
            }
            let own = self.own_account_anchor()?;
            db.persist_client_record("conversation", &identity.conversation_id, &serde_json::json!({
                "kind": "direct", "group_id": null, "title": null, "direct_route": null,
                "participants": [local.principal_id, verified.outer.source_principal_id],
                "participant_roots": std::collections::BTreeSet::from([own, verified.author.root.clone()]),
            }))?;
        }
        Ok(())
    }

    fn install_history_original_header(
        &self,
        id: &str,
        bytes: &[u8],
        origin: &RetainedOrigin,
    ) -> Result<(), SdkError> {
        let bad = EvidenceError::OriginCommitmentMismatch;
        let scanned = g::validation::scan_inner(bytes).map_err(|_| bad)?;
        let original = OriginalHeader {
            exact_identity: g::original_header::exact_identity(bytes)?.to_vec(),
            evidence: g::HistoryOriginalMetadataEvidence {
                canonical_sender_envelope: origin.evidence.canonical_sender_envelope.clone(),
                source_authority: origin.evidence.source_authority.clone(),
                layer: scanned.layer,
            },
        };
        let db = self.account_db()?;
        let key = format!("routed/original-header/{id}");
        if let Some(previous) = db.load_actor_state::<OriginalHeader>(&key)? {
            if !previous.matches(&original)? {
                return Err(bad.into());
            }
        } else {
            db.persist_message_actor_state(id, &key, &original)?;
        }
        Ok(())
    }

    fn retain_history_unsupported(
        &self,
        item: &g::HistoryItem,
        identity: &g::EventIdentity,
        origin: &RetainedOrigin,
        verified: &VerifiedOrigin,
    ) -> Result<(), SdkError> {
        use crate::client::routed::generated_receive::Provenance;
        use ramflux_storage::{RawInnerCopyKind, RawInnerCopyWrite};
        let id = ramflux_protocol::encode_base64url(&identity.id);
        let proof_id = origin.copy_id()?;
        let copy_id = format!("{proof_id}/inner");
        let db = self.account_db()?;
        let provenance = Provenance {
            source: verified.author.device.storage_key().into(),
            conversation: identity.conversation_id.clone(),
            message: id.clone(),
            envelope_id: verified.outer.envelope_id.clone(),
            payload_hash: verified.outer.payload_hash.clone(),
            expires_at: verified.outer.created_at.saturating_add(i64::from(verified.outer.ttl)),
            original_mode: "durable".into(),
            source_epoch: identity
                .author
                .as_ref()
                .ok_or(EvidenceError::OriginCommitmentMismatch)?
                .device_epoch,
            original_route: serde_json::to_string(&origin.routing)?,
            outer_receipt_key: copy_id.clone(),
            source_evidence_copy: Some(proof_id.clone()),
            received_erasure_generation: db.privacy_erasure_generation()?,
        };
        self.retain_raw_origin_copy(&id, &verified.author.root, &proof_id, origin, None)?;
        db.put_unsupported_raw_copy(RawInnerCopyWrite {
            owner_id: &id,
            verified_source_anchor: &verified.author.root,
            copy_id: &copy_id,
            kind: RawInnerCopyKind::OuterInner,
            bytes: &item.exact_inner,
            bounded_metadata: &serde_json::to_vec(&provenance)?,
        })?;
        let scanned = g::validation::scan_inner(&item.exact_inner)
            .map_err(|_| EvidenceError::OriginCommitmentMismatch)?;
        self.persist_generated_unsupported_view(&id, &copy_id, &scanned)?;
        Ok(())
    }
}
