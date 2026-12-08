// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable delivery intents created only with authenticated, stored peer messages.
use crate::client::identity_authority::HeadUse;
use crate::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
pub(crate) const PREFIX: &str = "delivery-receipt/pending/";
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Work {
    #[serde(default)]
    pub status_id: String,
    pub conversation: String,
    pub message: String,
    #[serde(default)]
    pub wire_message: Option<String>,
    pub receiver: String,
    pub sender: String,
    pub root: Option<String>,
    /// Identity time of the receipt: `created_at`, `event_seq` and `delivered_at` derive from it
    /// and the cached sealed packet is bound to it, so it never changes across retries.
    pub at: i64,
    /// `created_at` of the transport envelope that carries the receipt. It starts at `at` and is
    /// moved forward only when the cached envelope is past its TTL, so the receipt identity
    /// (receipt id, `event_seq`, `delivered_at`) is unchanged while the gateway accepts the packet.
    pub sealed_at: i64,
    /// Start of the current retry window; the lifetime budget counts from here, not from `at`.
    pub retry_from: i64,
    pub attempts: u32,
    pub next_at: i64,
    pub packet: Option<ramflux_protocol::Envelope>,
}
impl Work {
    /// Re-seals only the transport once the cached envelope is past `created_at + ttl`: the
    /// logical receipt identity stays, so the recipient deduplicates it. Returns whether it moved.
    pub(crate) fn refresh_expired_transport(&mut self, now: i64) -> bool {
        let ttl = i64::from(crate::offline_retention::RECEIPT_TTL_SECS);
        if now <= self.sealed_at.saturating_add(ttl) {
            return false;
        }
        self.sealed_at = now;
        self.packet = None;
        true
    }
}
pub(crate) fn id(
    conversation: &str,
    message: &str,
    receiver: &ramflux_crypto::RootQualifiedDeviceRef,
) -> Result<String, SdkError> {
    Ok(ramflux_crypto::blake3_256_base64url(
        "ramflux.delivery-receipt.v1",
        &ramflux_protocol::canonical_json_bytes(&(conversation, message, receiver.storage_key()))?,
    ))
}
pub(super) fn origin_key(conversation: &str, message: &str) -> Result<String, SdkError> {
    Ok(format!(
        "message/origin/{}",
        ramflux_crypto::blake3_256_base64url(
            "ramflux.delivery-receipt.v1",
            &ramflux_protocol::canonical_json_bytes(&(conversation, message, ""))?
        )
    ))
}
impl RamfluxClient {
    pub(crate) fn message_origin(
        &self,
        conversation: &str,
        message: &str,
    ) -> Result<Option<Value>, SdkError> {
        Ok(self.account_db()?.load_actor_state(&origin_key(conversation, message)?)?)
    }
    pub(crate) fn stage_delivery_receipt(
        &self,
        conversation: &str,
        message: &str,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        if self.account_db()?.message_is_deleted(message)? {
            return Ok(());
        }
        let ciphertext = ramflux_protocol::decode_base64url(&entry.envelope.encrypted_payload)
            .map_err(|_| SdkError::InboundRejected("invalid receipt ciphertext encoding".into()))?;
        self.stage_delivery_receipt_for_ciphertext(conversation, message, entry, &ciphertext)
    }
    pub(crate) fn stage_delivery_receipt_for_ciphertext(
        &self,
        conversation: &str,
        message: &str,
        entry: &GatewayInboxEntry,
        ciphertext: &[u8],
    ) -> Result<(), SdkError> {
        if self.account_db()?.message_is_deleted(message)? {
            return Ok(());
        }
        let Some(local_branch) = self.device_branch.as_ref() else {
            return Ok(());
        };
        let local = match self.owned_device_identity() {
            Ok(local) => local,
            // A receipt is auxiliary: legacy SDK clients without a local root must still
            // commit the authenticated message, and cannot sign a peer receipt yet.
            Err(SdkError::IdentityRootMissing) => return Ok(()),
            Err(error) => return Err(error),
        };
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        let db = self.account_db()?;
        let device = self.trusted_device(HeadUse::NewAuthorization, &source)?;
        let root = Some(source.root_commitment().to_owned());
        if source.root_commitment() == local.root_commitment() {
            db.persist_message_actor_state(message, &origin_key(conversation, message)?, &json!({
                "sender_device_id":source.device_id(),"sender_root_commitment":source.root_commitment(),
                "sender_device_display":source.storage_key(),"direction":"outgoing",
                "envelope_id":entry.envelope.envelope_id
            }))?;
            // Receipt staging can also precede projection in callers that only record provenance.
            // A replay reference must describe an existing timeline row and its deletion state.
            if db.direct_message_by_id(message)?.is_some() {
                let digest = (!ciphertext.is_empty())
                    .then(|| super::own_sent_message::own_sent_ciphertext_hash(ciphertext));
                self.index_own_sent_projection(
                    &source,
                    &entry.envelope.envelope_id,
                    message,
                    digest.as_deref(),
                )?;
            }
            return Ok(());
        }
        if entry.envelope.source_principal_id == local_branch.principal_id {
            return Ok(());
        }
        let key = id(conversation, message, &local)?;
        let status_key = format!("delivery-receipt/status/{key}");
        if db.actor_state_exists(&status_key)? {
            return Ok(());
        }
        let at = now_unix_timestamp();
        let work = Work {
            status_id: key.clone(),
            conversation: conversation.into(),
            message: message.into(),
            wire_message: Some(entry.envelope.envelope_id.clone()),
            receiver: local.storage_key().into(),
            sender: source.storage_key().into(),
            root: root.clone(),
            at,
            sealed_at: at,
            retry_from: at,
            attempts: 0,
            next_at: at,
            packet: None,
        };
        let sender = source.device_id();
        let label = device["label"].as_str().unwrap_or(sender);
        db.persist_message_actor_state(message, &origin_key(conversation, message)?, &json!({"sender_device_id":sender,"sender_root_commitment":root,"sender_device_display":root.as_ref().map(|root|format!("{label}@{root}"))}))?;
        db.persist_actor_state(&format!("{PREFIX}{key}"), &work)?;
        db.persist_receipt_state(&status_key, &json!({"state":"pending","delivered_at":at}), at)?;
        Ok(())
    }
    pub(crate) fn delivery_receipt_status(
        &self,
        conversation: &str,
        message: &str,
        receiver: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<Option<Value>, SdkError> {
        Ok(self.account_db()?.load_actor_state(&format!(
            "delivery-receipt/status/{}",
            id(conversation, message, receiver)?
        ))?)
    }
}

impl RamfluxClient {
    pub(crate) fn restage_failed_delivery_receipt(
        &self,
        conversation: &str,
        message: &str,
        local: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<Option<i64>, SdkError> {
        if local != &self.owned_device_identity()? {
            return Err(SdkError::InboundRejected("receipt retry is not the owned device".into()));
        }
        if self.account_db()?.message_is_deleted(message)? {
            return Ok(None);
        }
        let status_id = id(conversation, message, local)?;
        let db = self.account_db()?;
        db.write_transaction(|| {
            let status_key = format!("delivery-receipt/status/{status_id}");
            let Some(status) = db.load_actor_state::<Value>(&status_key)? else { return Ok(None) };
            if status["state"] != "failed" {
                return Ok(None);
            }
            let mut work: Work = if status["retry_work"].is_null() {
                // Older failed statuses predate saved retry work. Their existing authenticated
                // origin still identifies the peer; retain the legacy logical-message receipt.
                let Some(origin) = self.message_origin(conversation, message)? else {
                    return Ok(None);
                };
                let (Some(root), Some(sender)) = (
                    origin["sender_root_commitment"].as_str(),
                    origin["sender_device_id"].as_str(),
                ) else {
                    return Ok(None);
                };
                // The status keeps the receipt's identity time; a retry must not mint a new one.
                let Some(delivered_at) = status["delivered_at"].as_i64() else {
                    return Ok(None);
                };
                let source = self.device_identity_for_root(root, sender)?;
                Work {
                    status_id: status_id.clone(),
                    conversation: conversation.into(),
                    message: message.into(),
                    wire_message: None,
                    receiver: local.storage_key().into(),
                    sender: source.storage_key().into(),
                    root: Some(root.into()),
                    at: delivered_at,
                    sealed_at: delivered_at,
                    retry_from: delivered_at,
                    attempts: 0,
                    next_at: 0,
                    packet: None,
                }
            } else {
                serde_json::from_value(status["retry_work"].clone())?
            };
            if work.conversation != conversation
                || work.message != message
                || work.receiver != local.storage_key()
            {
                return Err(SdkError::InboundRejected("receipt retry binding differs".into()));
            }
            // The receipt keeps its identity (`at`). Within the envelope TTL the cached sealed
            // packet is resent unchanged; past it the transport is re-sealed with a new
            // `created_at` and the same receipt identity.
            let now = now_unix_timestamp();
            work.retry_from = now;
            work.next_at = now;
            work.attempts = 0;
            work.refresh_expired_transport(now);
            db.persist_actor_state(&format!("{PREFIX}{status_id}"), &work)?;
            db.persist_receipt_state(
                &status_key,
                &json!({"state":"pending","delivered_at":work.at}),
                now,
            )?;
            Ok(Some(work.at))
        })
    }
}
