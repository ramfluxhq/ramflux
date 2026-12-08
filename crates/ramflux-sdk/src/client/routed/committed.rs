// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Replay receipts retain authenticated attribution and are scoped by sender device and envelope.
use super::{
    Deserialize, GatewayInboxEntry, Kind, RamfluxClient, Routing, SdkError, Serialize, invalid,
};
use crate::client::identity_authority::HeadUse;
#[derive(Serialize, Deserialize)]
pub(crate) struct Committed {
    pub routing: Routing,
    pub entry: GatewayInboxEntry,
    #[serde(default = "already_projected")]
    pub projected: bool,
    #[serde(default)]
    pub erasure_targets: Vec<ErasureTarget>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ErasureTarget {
    pub message_id: String,
}
fn already_projected() -> bool {
    true
}

pub(crate) fn committed_key(
    source: &ramflux_crypto::RootQualifiedDeviceRef,
    envelope: &str,
) -> Result<String, SdkError> {
    let bytes = ramflux_protocol::canonical_json_bytes(&(
        source.root_commitment(),
        source.device_id(),
        envelope,
    ))?;
    Ok(format!(
        "routed/committed/{}",
        ramflux_crypto::blake3_256_base64url("ramflux.sdk.receipt.v3", &bytes)
    ))
}

impl RamfluxClient {
    /// This lookup restricts retention only. A hit never authenticates or authorizes an entry.
    /// It also handles invalid signatures so failure paths cannot restore an erased envelope.
    pub(crate) fn routed_seen_marker(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<(String, String)>, SdkError> {
        let db = self.account_db()?;
        for marker in
            db.routed_seen_keys(&ramflux_protocol::canonical_json_bytes(&entry.envelope)?)?
        {
            if let Some(hash) = db
                .load_actor_state::<serde_json::Value>(&marker)?
                .and_then(|value| value["payload_hash"].as_str().map(str::to_owned))
            {
                return Ok(Some((marker, hash)));
            }
        }
        Ok(None)
    }

    pub(crate) fn persist_routed_seen(&self, entry: &GatewayInboxEntry) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let marker =
            db.routed_seen_key(&ramflux_protocol::canonical_json_bytes(&entry.envelope)?)?;
        Ok(db.persist_actor_state(
            &marker,
            &serde_json::json!({"payload_hash":entry.envelope.payload_hash}),
        )?)
    }

    pub(crate) fn authenticated_committed_key(
        &self,
        purpose: HeadUse,
        entry: &GatewayInboxEntry,
    ) -> Result<String, SdkError> {
        committed_key(
            &self.authenticated_device_identity(purpose, entry)?,
            &entry.envelope.envelope_id,
        )
    }
    /// Unauthenticated inputs have no device identity and cannot reserve a device's retry bucket.
    /// They use an opaque, globally bounded quarantine key until manifest discovery authenticates them.
    pub(crate) fn inbox_admission_key(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<String, SdkError> {
        if let Ok(key) = self.authenticated_committed_key(HeadUse::NewAuthorization, entry) {
            return Ok(key);
        }
        Ok(format!(
            "inbox/unverified/{}",
            ramflux_protocol::hash_base64url(
                "ramflux.sdk.unverified_inbox.v1",
                &ramflux_protocol::canonical_json_bytes(&entry.envelope)?
            )
        ))
    }
    #[cfg(test)]
    pub(crate) fn persist_legacy_committed(
        &self,
        entry: &GatewayInboxEntry,
        conversation: &str,
    ) -> Result<(), SdkError> {
        let key = self.legacy_committed_key(entry)?;
        let db = self.account_db()?;
        db.write_transaction(|| {
            let new = db.load_actor_state::<String>(&key)?.is_none();
            db.persist_actor_state(&key, &conversation)?;
            if new {
                db.persist_actor_state(&format!("{key}/projected"), &false)?;
            }
            Ok(())
        })
    }
    /// Claim the application projection durably before ACK, independent of the bounded RAM cache.
    pub(crate) fn claim_inbox_projection(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<bool, SdkError> {
        let db = self.account_db()?;
        let key = self.authenticated_committed_key(HeadUse::NewAuthorization, entry)?;
        db.write_transaction(|| Self::write_inbox_projection_claim_at(db, &key))
    }

    /// Writes the projected flag on the caller's open connection (live claim and P16 W1).
    pub(crate) fn write_inbox_projection_claim_at(
        db: &ramflux_storage::AccountDb,
        key: &str,
    ) -> Result<bool, SdkError> {
        if let Some(mut receipt) = db.load_actor_state::<Committed>(key)? {
            if receipt.projected {
                return Ok(false);
            }
            receipt.projected = true;
            db.persist_actor_state(key, &receipt)?;
            return Ok(true);
        }
        Ok(false)
    }
    pub(crate) fn committed_routing(
        &self,
        purpose: HeadUse,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<Routing>, SdkError> {
        Ok(self
            .account_db()?
            .load_actor_state::<Committed>(&self.authenticated_committed_key(purpose, entry)?)?
            .map(|receipt| receipt.routing))
    }

    pub(crate) fn retained_committed_receipt_key(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<String>, SdkError> {
        let encoded = self.inbound_device_reference(entry)?;
        let (root, device) = ramflux_protocol::parse_qualified_device_id(&encoded)?
            .ok_or_else(|| SdkError::InboundRejected("retained sender root missing".to_owned()))?;
        let source = self.device_identity_for_root(&root, &device)?;
        let key = committed_key(&source, &entry.envelope.envelope_id)?;
        let Some(receipt) = self.account_db()?.load_actor_state::<Committed>(&key)? else {
            return Ok(None);
        };
        if receipt.entry.envelope.payload_hash != entry.envelope.payload_hash {
            return Err(SdkError::InboundRejected(
                "envelope id reused with a different authenticated payload".to_owned(),
            ));
        }
        if receipt.entry.envelope.signed.signature != entry.envelope.signed.signature
            || retained_sender_header(&receipt.entry.envelope)?
                != retained_sender_header(&entry.envelope)?
        {
            return Err(SdkError::InboundRejected(
                "envelope id reused with a different authenticated payload or header".into(),
            ));
        }
        if !entry.envelope.encrypted_payload.is_empty() {
            super::validate_routed_ciphertext(entry)?;
        }
        Ok(Some(key))
    }

    /// A stripped local receipt can cover only its exact previously authenticated header.
    pub(crate) fn validate_routed_receipt_or_ciphertext(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<(), SdkError> {
        if entry.envelope.encrypted_payload.is_empty()
            && self.retained_committed_receipt_key(entry)?.is_some()
        {
            return Ok(());
        }
        super::validate_routed_ciphertext(entry)
    }
}

/// Read-model metadata only; this index is never consulted as a replay receipt.
impl RamfluxClient {
    pub(crate) fn routed_message_metadata(&self, id: &str) -> Result<Option<Routing>, SdkError> {
        Ok(self.account_db()?.load_actor_state(&format!("routed/message-metadata/{id}"))?)
    }
}
pub(crate) fn conversation_watermark(conversation: &str) -> String {
    format!(
        "routed/commit-watermark/{}",
        ramflux_crypto::blake3_256_base64url(
            "ramflux.sdk.receive.watermark.v2",
            conversation.as_bytes()
        )
    )
}
pub(crate) fn object_watermark(
    object: &str,
    recipient: &ramflux_crypto::RootQualifiedDeviceRef,
) -> Result<String, SdkError> {
    let bytes = ramflux_protocol::canonical_json_bytes(&(object, recipient.storage_key()))?;
    Ok(format!(
        "routed/slot-watermark/{}",
        ramflux_crypto::blake3_256_base64url("ramflux.sdk.slot.watermark.v2", &bytes)
    ))
}

impl RamfluxClient {
    pub(super) fn projection_id(
        &self,
        entry: &GatewayInboxEntry,
        route: &Routing,
    ) -> Result<String, SdkError> {
        if route.kind == Kind::GroupMessage {
            let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
            let logical = if let Some(logical) = route.group_message_id.as_deref() {
                logical
            } else {
                let upgrade = self
                    .account_db()?
                    .load_actor_state::<i64>("group-message/upgrade-start")?
                    .ok_or_else(|| invalid("group upgrade window unavailable"))?;
                if crate::time::now_unix_timestamp() > upgrade.saturating_add(7 * 86400)
                    || entry.envelope.created_at > upgrade
                {
                    return Err(invalid("group logical id missing outside upgrade window"));
                }
                &entry.envelope.envelope_id
            };
            return Ok(ramflux_protocol::group_message_id(
                route.group_id.as_deref().ok_or_else(|| invalid("group id missing"))?,
                source.root_commitment(),
                source.device_id(),
                logical,
            )?);
        }
        self.projection_id_for(
            entry,
            route.group_message_id.as_deref().unwrap_or(&entry.envelope.envelope_id),
        )
    }
    pub(super) fn projection_id_for(
        &self,
        entry: &GatewayInboxEntry,
        wire: &str,
    ) -> Result<String, SdkError> {
        let db = self.account_db()?;
        let scoped = format!(
            "routed:{}",
            self.authenticated_committed_key(HeadUse::NewAuthorization, entry)?
                .trim_start_matches("routed/committed/")
        );
        let key = format!("routed/projection/{scoped}");
        if let Some(id) = db.load_actor_state::<String>(&key)? {
            return Ok(id);
        }
        // Callers cannot pre-claim reserved identifiers: their wire IDs are escaped again.
        if !wire.starts_with("routed:")
            && !wire.starts_with("groupmsg:")
            && self.direct_message_by_id(wire)?.is_none()
            && db.load_actor_state::<String>(&format!("routed/message-owner/{wire}"))?.is_none()
        {
            return Ok(wire.to_owned());
        }
        if self.direct_message_by_id(&scoped)?.is_some()
            || db.load_actor_state::<String>(&format!("routed/message-owner/{scoped}"))?.is_some()
        {
            return Ok(format!(
                "{scoped}:{}",
                ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
            ));
        }
        Ok(scoped)
    }
    pub(super) fn persist_projection_owner(
        &self,
        entry: &GatewayInboxEntry,
        id: &str,
    ) -> Result<(), SdkError> {
        let db = self.account_db()?;
        let scoped = format!(
            "routed:{}",
            self.authenticated_committed_key(HeadUse::NewAuthorization, entry)?
                .trim_start_matches("routed/committed/")
        );
        db.persist_actor_state(&format!("routed/projection/{scoped}"), &id)?;
        db.persist_actor_state(
            &format!("routed/message-owner/{id}"),
            &self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?.storage_key(),
        )?;
        Ok(())
    }
}

impl RamfluxClient {
    pub(crate) fn committed_direct_context(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<Option<(String, String)>, SdkError> {
        // Prefetch only follows an exact previously committed delivery. A stripped
        // control or an erased original is not an attachment-bearing Message.
        let Some(key) = self.retained_committed_receipt_key(entry)? else { return Ok(None) };
        let Some(receipt) = self.account_db()?.load_actor_state::<Committed>(&key)? else {
            return Ok(None);
        };
        Ok((receipt.routing.kind == super::Kind::Direct)
            .then_some((receipt.routing.conversation_id, receipt.routing.message_id)))
    }

    #[cfg(test)]
    pub(crate) fn legacy_committed_key(
        &self,
        entry: &GatewayInboxEntry,
    ) -> Result<String, SdkError> {
        Ok(format!(
            "legacy/committed-root/{}",
            self.authenticated_committed_key(HeadUse::NewAuthorization, entry)?
        ))
    }
}

/// Compare prior authenticated origin evidence; this never authenticates new ciphertext.
fn retained_sender_header(envelope: &ramflux_protocol::Envelope) -> Result<Vec<u8>, SdkError> {
    let mut evidence = serde_json::to_value(envelope)?;
    evidence
        .as_object_mut()
        .ok_or_else(|| invalid("retained envelope object missing"))?
        .remove("encrypted_payload");
    // The checked transcript retains every sender field and excludes only independently
    // appended node metadata. Its signature is compared separately to the committed one.
    Ok(ramflux_protocol::sender_signed_transcript(
        &evidence,
        ramflux_protocol::SenderTranscriptMode::Evidence,
    )?
    .bytes)
}
