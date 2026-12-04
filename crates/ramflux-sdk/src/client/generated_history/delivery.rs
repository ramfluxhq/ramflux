// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Durable five-page history window. Only a receiver ACK settles retained ciphertext.
use super::producer::{InFlight, Outgoing, TRANSFER, WINDOW, page_key};
use super::{RamfluxClient, SdkError};
use crate::client::identity_authority::NativeOperation;
use crate::client::routed::{Route, SendMaterial, SendMaterialRequest};
use crate::{GatewayDirectMessage, GatewaySessionConfig};
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::Envelope;
use serde::{Deserialize, Serialize};

pub(super) const MAX_PAGE_ATTEMPTS: u32 = 256;
pub(super) const ACK_RETRY_SECS: i64 = 60;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Cached {
    pub(super) transfer_id: Vec<u8>,
    pub(super) page: u64,
    pub(super) envelope: Envelope,
}

pub(crate) struct Plan {
    pub(super) key: String,
    pub(super) fingerprint: serde_json::Value,
    pub(super) target: RootQualifiedDeviceRef,
    pub(super) retry_page: Option<u64>,
    pub(crate) message: GatewayDirectMessage,
    pub(crate) request: SendMaterialRequest,
    pub(crate) envelope: Option<Envelope>,
}

pub(super) fn backoff(attempts: u32) -> i64 {
    (1_i64 << attempts.min(6)).min(ACK_RETRY_SECS)
}

impl RamfluxClient {
    /// Select a due retransmit before granting a new page a free window slot.
    /// # Errors
    /// Returns storage and authority errors; transient authority only defers the target.
    pub(crate) fn prepare_generated_history_delivery(
        &self,
        config: &GatewaySessionConfig,
    ) -> Result<Option<Plan>, SdkError> {
        self.maintain_generated_history()?;
        let db = self.account_db()?;
        let now = crate::time::now_unix_timestamp();
        for key in db.actor_state_key_page(TRANSFER, 64)? {
            let Some(mut row) = db.load_actor_state::<Outgoing>(&key)? else { continue };
            if row.done || row.failure.is_some() {
                continue;
            }
            let Some(target) = self.live_history_target(&key, &mut row)? else { continue };
            let Some(selected) = self.select_history_page(&key, &mut row, now)? else {
                continue;
            };
            let message = GatewayDirectMessage {
                conversation_id: String::new(),
                message_id: String::new(),
                envelope_id: crate::new_surface_message_id()?,
                source_principal_id: config.principal_id.clone(),
                sender_id: config.device_id.clone(),
                recipient_device_id: Some(target.device_id().into()),
                recipient_principal_commitment: Some(target.root_commitment().into()),
                target_delivery_id: target.storage_key().into(),
                encrypted_body: Vec::new(),
                created_at: now,
                ttl: self.content_ttl()?,
            };
            let request = self.routed_send_material_request(config, &message)?;
            return Ok(Some(Plan {
                key,
                fingerprint: serde_json::to_value(&row)?,
                target,
                retry_page: selected.retry_page,
                message,
                request,
                envelope: selected.envelope,
            }));
        }
        Ok(None)
    }

    pub(super) fn current_history_transfer(
        &self,
        plan: &Plan,
    ) -> Result<Option<Outgoing>, SdkError> {
        let Some(mut row) = self.account_db()?.load_actor_state::<Outgoing>(&plan.key)? else {
            return Ok(None);
        };
        if row.failure.is_some()
            || row.done
            || serde_json::to_value(&row)? != plan.fingerprint
            || self.history_target_epoch(&plan.target)? != Some(row.target_epoch)
        {
            return Ok(None);
        }
        if crate::time::now_unix_timestamp() >= row.deadline {
            self.fail_history_transfer(&plan.key, &mut row, "deadline")?;
            return Ok(None);
        }
        if let Some(page) = plan.retry_page {
            let Some(waiting) = row.awaiting.iter().find(|entry| entry.flight.page == page) else {
                return Ok(None);
            };
            if !self.retained_history_flight(&row, &waiting.flight, true)? {
                return Ok(None);
            }
        } else if !self.history_cached_page_current(&row)? {
            return Ok(None);
        }
        self.require_native_operation(&self.owned_device_identity()?, NativeOperation::Sync)?;
        self.require_native_operation(&plan.target, NativeOperation::Sync)?;
        Ok(Some(row))
    }

    fn history_cached_page_current(&self, row: &Outgoing) -> Result<bool, SdkError> {
        row.in_flight
            .as_ref()
            .map_or(Ok(true), |flight| self.retained_history_flight(row, flight, false))
    }

    /// Seal a new page atomically, or return the unchanged retained retransmission.
    /// # Errors
    /// Returns sealing, authority and storage errors. A stale plan changes nothing.
    pub(crate) fn seal_generated_history_delivery(
        &self,
        config: &crate::SealingConfig,
        mut plan: Plan,
        material: SendMaterial,
    ) -> Result<Option<(Plan, Envelope)>, SdkError> {
        let db = self.account_db()?;
        db.write_transaction(|| {
            let Some(mut row) = self.current_history_transfer(&plan)? else { return Ok(None) };
            if let Some(envelope) = plan.envelope.clone() {
                return Ok(Some((plan, envelope)));
            }
            if row.awaiting.len() >= WINDOW {
                return Ok(None);
            }
            let Some(built) = self.build_generated_history_page(
                &row.transfer_id,
                row.next_page,
                &row.last_digest,
                row.cursor.as_ref(),
            )?
            else {
                row.scan_done = true;
                row.done = row.awaiting.is_empty();
                row.attempts = 0;
                db.persist_actor_state(&plan.key, &row)?;
                return Ok(None);
            };
            if built.page.items.is_empty() {
                row.cursor = Some(built.after);
                row.skipped = row.skipped.saturating_add(built.skipped);
                row.attempts = 0;
                row.next_at = crate::time::now_unix_timestamp();
                db.persist_actor_state(&plan.key, &row)?;
                return Ok(None);
            }
            let (identity, inner) = self.encode_generated_history_page(&built)?;
            let inner = zeroize::Zeroizing::new(inner);
            plan.message.conversation_id.clone_from(&built.conversation);
            plan.message.message_id = ramflux_protocol::encode_base64url(&identity.id);
            let sealed = self.seal_generated_routed_prepared(
                config,
                &plan.message,
                &inner,
                Route::control(),
                material,
            )?;
            let envelope = crate::dm::gateway_generated_envelope_from_sealed(
                self,
                config,
                &mut plan.message,
                sealed,
            )?;
            let page = page_key(&row.target);
            db.retire_history_page_container(&page)?;
            db.persist_actor_state(
                &page,
                &Cached {
                    transfer_id: row.transfer_id.clone(),
                    page: row.next_page,
                    envelope: envelope.clone(),
                },
            )?;
            for owner in &built.owners {
                db.bind_message_container_reference(owner, &page)?;
            }
            row.in_flight = Some(InFlight {
                page: row.next_page,
                previous: row.last_digest.clone(),
                digest: built.page.page_digest,
                after: built.after,
                owners: built.owners,
                skipped: built.skipped,
                envelope_id: envelope.envelope_id.clone(),
                payload_hash: envelope.payload_hash.clone(),
            });
            db.persist_actor_state(&plan.key, &row)?;
            plan.fingerprint = serde_json::to_value(&row)?;
            Ok(Some((plan, envelope)))
        })
    }

    /// Gateway acceptance occupies credit; it never acknowledges receiver import.
    /// # Errors
    /// Returns storage errors. Retained bytes and cursors survive either daemon restarting.
    pub(crate) fn complete_generated_history_delivery(&self, plan: &Plan) -> Result<(), SdkError> {
        let db = self.account_db()?;
        db.write_transaction(|| {
            let Some(mut row) = self.current_history_transfer(plan)? else { return Ok(()) };
            if plan.retry_page.is_none() {
                self.history_page_submitted(&mut row)?;
            }
            db.persist_actor_state(&plan.key, &row)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::producer::Cursor;
    use super::*;
    use crate::client::native_test_support::{Fixture, TestResult};

    #[tokio::test]
    async fn history_captured_page_is_rechecked_after_an_owner_is_erased() -> TestResult {
        let own = Fixture::new("history-stale-plan-erasure").await?;
        own.client.send_direct_message("c", "owner", "sender", b"body")?;
        let mut row = Outgoing::new(&own.client.owned_device_identity()?, 1)?;
        let envelope = Envelope {
            schema: "ramflux.envelope.v2".into(),
            version: 2,
            domain: "ramflux.envelope.v2".into(),
            ext: ramflux_protocol::Ext::default(),
            signed: ramflux_protocol::SignedFields {
                signing_key_id: "key".into(),
                signature_alg: ramflux_protocol::SignatureAlg::Ed25519,
                signature: "signature".into(),
            },
            envelope_id: "captured-page".into(),
            source_principal_id: "source".into(),
            source_device_id: "source-device".into(),
            target_delivery_id: row.target.clone(),
            routing_set_id: None,
            delivery_class: ramflux_protocol::DeliveryClass::Message,
            priority: ramflux_protocol::Priority::Normal,
            ttl: 300,
            created_at: crate::time::now_unix_timestamp(),
            encrypted_payload: "ciphertext".into(),
            payload_hash: "payload-hash".into(),
            delivery_mode: Some("durable".into()),
            collapse_tag: Some("IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI".into()),
            report_commitment: Some("MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM".into()),
        };
        row.in_flight = Some(InFlight {
            page: 0,
            previous: vec![0; 32],
            digest: vec![1; 32],
            after: Cursor { conversation: "c".into(), created_at: 1, message: "owner".into() },
            owners: vec!["owner".into()],
            skipped: 0,
            envelope_id: envelope.envelope_id.clone(),
            payload_hash: envelope.payload_hash.clone(),
        });
        let db = own.client.account_db()?;
        let key = page_key(&row.target);
        db.write_transaction(|| {
            db.persist_actor_state(
                &key,
                &Cached {
                    transfer_id: row.transfer_id.clone(),
                    page: 0,
                    envelope: envelope.clone(),
                },
            )?;
            db.bind_message_container_reference("owner", &key)?;
            Ok::<(), SdkError>(())
        })?;
        assert!(own.client.history_cached_page_current(&row)?);
        let captured = envelope.clone();
        db.delete_direct_message("c", "owner", "local", "erase-owner")?;
        assert!(!captured.encrypted_payload.is_empty(), "the prepared plan still owns ciphertext");
        assert!(
            !own.client.history_cached_page_current(&row)?,
            "retiring the stored page revokes a previously captured plan even when its transfer fingerprint survives"
        );
        Ok(())
    }
}
