// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use super::*;
use crate::conversation_helpers::has_unread_after_read;
use rusqlite::OptionalExtension;

impl AccountDb {
    pub fn mark_read(
        &self,
        conversation_id: &str,
        reader: &ramflux_crypto::RootQualifiedDeviceRef,
        message_id: &str,
    ) -> Result<(), StorageError> {
        self.ensure_read_through_can_advance(conversation_id, reader, message_id)?;
        let reader_id = reader.storage_key();
        self.connection.execute(
            "INSERT INTO conversation_read_state
                (conversation_id, reader_id, read_through_message_id, read_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(conversation_id, reader_id)
             DO UPDATE SET read_through_message_id = excluded.read_through_message_id,
                           read_at = excluded.read_at",
            params![conversation_id, reader_id, message_id, self.now_unix()],
        )?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn mark_delivered(
        &self,
        conversation_id: &str,
        receiver: &ramflux_crypto::RootQualifiedDeviceRef,
        message_id: &str,
        delivered_at: i64,
        ttl_seconds: i64,
    ) -> Result<DeliveryReceiptRecord, StorageError> {
        if let Some(existing) = self.delivery_receipt(conversation_id, receiver)?
            && !self.message_is_at_or_after(
                conversation_id,
                message_id,
                &existing.delivered_through_message_id,
            )?
        {
            return Ok(existing);
        }
        let receiver_device_id = receiver.storage_key();
        let ttl_seconds = bounded_ttl_seconds(
            ttl_seconds,
            DEFAULT_DELIVERY_RECEIPT_TTL_SECONDS,
            MAX_DELIVERY_RECEIPT_TTL_SECONDS,
        );
        self.connection.execute(
            "INSERT INTO conversation_delivery_state
                (conversation_id, receiver_device_id, delivered_through_message_id, delivered_at, ttl_seconds)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(conversation_id, receiver_device_id)
             DO UPDATE SET delivered_through_message_id = excluded.delivered_through_message_id,
                           delivered_at = excluded.delivered_at,
                           ttl_seconds = excluded.ttl_seconds",
            params![conversation_id, receiver_device_id, message_id, delivered_at, ttl_seconds],
        )?;
        Ok(DeliveryReceiptRecord {
            conversation_id: conversation_id.to_owned(),
            receiver_device_id: receiver.device_id().to_owned(),
            receiver_principal_commitment: receiver.root_commitment().to_owned(),
            delivered_through_message_id: message_id.to_owned(),
            delivered_at,
            ttl_seconds,
        })
    }

    /// # Errors
    /// Returns an error when storage cannot record or inspect the receipt id.
    pub fn record_receipt_event_once(
        &self,
        event: ReceiptEventWrite<'_>,
    ) -> Result<bool, StorageError> {
        let key = format!(
            "receipt/v3/{}",
            ramflux_protocol::hash_base64url(
                "ramflux.receipt.actor.v3",
                &ramflux_protocol::canonical_json_bytes(&(
                    event.actor.storage_key(),
                    event.receipt_id
                ))?
            )
        );
        let changed = self.connection.execute(
            "INSERT OR IGNORE INTO receipt_projection
                (receipt_id, conversation_id, message_id, receipt_type, actor_device_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                key,
                event.conversation_id,
                event.message_id,
                event.receipt_type,
                event.actor.storage_key(),
                event.created_at
            ],
        )?;
        Ok(changed > 0)
    }

    fn ensure_read_through_can_advance(
        &self,
        conversation_id: &str,
        reader: &ramflux_crypto::RootQualifiedDeviceRef,
        new_message_id: &str,
    ) -> Result<(), StorageError> {
        let reader_id = reader.storage_key();
        self.message_created_at(conversation_id, new_message_id)?;
        let existing = self
            .connection
            .query_row(
                "SELECT read_through_message_id
                   FROM conversation_read_state
                  WHERE conversation_id = ?1 AND reader_id = ?2",
                params![conversation_id, reader_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        if let Some(existing_message_id) = existing
            && !existing_message_id.is_empty()
            && !self.message_is_at_or_after(
                conversation_id,
                new_message_id,
                &existing_message_id,
            )?
        {
            return Err(StorageError::AuthorizationRejected);
        }
        Ok(())
    }

    fn message_is_at_or_after(
        &self,
        conversation_id: &str,
        candidate_message_id: &str,
        floor_message_id: &str,
    ) -> Result<bool, StorageError> {
        let candidate = self.load_actor_state::<ramflux_protocol::message::EventIdentity>(
            &format!("routed/generated-identity/{candidate_message_id}"),
        )?;
        let floor = self.load_actor_state::<ramflux_protocol::message::EventIdentity>(&format!(
            "routed/generated-identity/{floor_message_id}"
        ))?;
        match (candidate, floor) {
            (Some(candidate), Some(floor)) => {
                let order = |identity: &ramflux_protocol::message::EventIdentity| {
                    ramflux_protocol::message::identity::order_key(identity)
                        .map_err(|_| StorageError::AuthorizationRejected)
                };
                return Ok(order(&candidate)? >= order(&floor)?);
            }
            (None, None) => (),
            _ => return Err(StorageError::AuthorizationRejected),
        }
        let candidate_created_at =
            self.message_created_at(conversation_id, candidate_message_id)?;
        let floor_created_at = self.message_created_at(conversation_id, floor_message_id)?;
        Ok((candidate_created_at, candidate_message_id) >= (floor_created_at, floor_message_id))
    }

    /// # Errors
    /// Returns an error when expired receipt cleanup fails.
    pub fn expire_delivery_receipts(&self, now: i64) -> Result<usize, StorageError> {
        let current = self.connection.execute(
            "DELETE FROM conversation_delivery_state WHERE delivered_at + ttl_seconds <= ?1",
            params![now],
        )?;
        let legacy = self.connection.execute(
            "DELETE FROM legacy_conversation_delivery_state WHERE delivered_at + ttl_seconds <= ?1",
            params![now],
        )?;
        Ok(current + legacy)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn delivery_receipt(
        &self,
        conversation_id: &str,
        receiver: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<Option<DeliveryReceiptRecord>, StorageError> {
        let receiver_device_id = receiver.storage_key();
        Ok(self
            .connection
            .query_row(
                "SELECT conversation_id, receiver_device_id, delivered_through_message_id,
                        delivered_at, ttl_seconds
                   FROM conversation_delivery_state
                  WHERE conversation_id = ?1 AND receiver_device_id = ?2
                    AND delivered_through_message_id<>''",
                params![conversation_id, receiver_device_id],
                |row| {
                    Ok(DeliveryReceiptRecord {
                        conversation_id: row.get(0)?,
                        receiver_device_id: receiver.device_id().to_owned(),
                        receiver_principal_commitment: receiver.root_commitment().to_owned(),
                        delivered_through_message_id: row.get(2)?,
                        delivered_at: row.get(3)?,
                        ttl_seconds: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn set_unread_marker(
        &self,
        conversation_id: &str,
        owner: &ramflux_crypto::RootQualifiedDeviceRef,
        message_id: &str,
        marker_epoch: u64,
    ) -> Result<(), StorageError> {
        let marker_owner = owner.storage_key();
        let marker_epoch =
            i64::try_from(marker_epoch).map_err(|_err| StorageError::AuthorizationRejected)?;
        self.connection.execute(
            "INSERT INTO conversation_unread_marker
                (conversation_id, marker_owner, message_id, marker_epoch, active, updated_at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5)
             ON CONFLICT(conversation_id, marker_owner)
             DO UPDATE SET message_id = excluded.message_id,
                           marker_epoch = excluded.marker_epoch,
                           active = 1,
                           updated_at = excluded.updated_at",
            params![conversation_id, marker_owner, message_id, marker_epoch, self.now_unix()],
        )?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn clear_unread_marker(
        &self,
        conversation_id: &str,
        owner: &ramflux_crypto::RootQualifiedDeviceRef,
        marker_epoch: u64,
    ) -> Result<(), StorageError> {
        let marker_owner = owner.storage_key();
        let marker_epoch =
            i64::try_from(marker_epoch).map_err(|_err| StorageError::AuthorizationRejected)?;
        self.connection.execute(
            "INSERT INTO conversation_unread_marker
                (conversation_id, marker_owner, message_id, marker_epoch, active, updated_at)
             VALUES (?1, ?2, '', ?3, 0, ?4)
             ON CONFLICT(conversation_id, marker_owner)
             DO UPDATE SET marker_epoch = excluded.marker_epoch,
                           active = 0,
                           updated_at = excluded.updated_at",
            params![conversation_id, marker_owner, marker_epoch, self.now_unix()],
        )?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn conversation_projection(
        &self,
        conversation_id: &str,
        reader: Option<&ramflux_crypto::RootQualifiedDeviceRef>,
    ) -> Result<ConversationProjection, StorageError> {
        let reader_id = reader.map(ramflux_crypto::RootQualifiedDeviceRef::storage_key);
        let list_state = self.read_conversation_list_state(conversation_id)?;
        let cleared_at = list_state.cleared_at.unwrap_or(i64::MIN);
        let addressable = crate::conversation_helpers::ADDRESSABLE_PROJECTION_M_SQL;
        let message_count = self.connection.query_row(
            &format!(
                "SELECT COUNT(*)
                   FROM direct_message_projection m
                  WHERE m.conversation_id = ?1 AND m.deleted = 0 AND m.created_at > ?2
                    AND {addressable}"
            ),
            params![conversation_id, cleared_at],
            |row| row.get::<_, u64>(0),
        )?;
        let last_message_id = self
            .connection
            .query_row(
                &format!(
                    "SELECT m.message_id
                       FROM direct_message_projection m
                      WHERE m.conversation_id = ?1 AND m.deleted = 0 AND m.created_at > ?2
                        AND {addressable}
                      ORDER BY m.created_at DESC, m.message_id DESC
                      LIMIT 1"
                ),
                params![conversation_id, cleared_at],
                |row| row.get(0),
            )
            .optional()?;
        let last_message_created_at = self
            .connection
            .query_row(
                &format!(
                    "SELECT m.created_at
                       FROM direct_message_projection m
                      WHERE m.conversation_id = ?1 AND m.deleted = 0
                        AND {addressable}
                      ORDER BY m.created_at DESC, m.message_id DESC
                      LIMIT 1"
                ),
                params![conversation_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        // NULLIF turns a cleared '' cursor into SQL NULL. That is absence.
        let read_through_message_id = self
            .connection
            .query_row(
                "SELECT NULLIF(read_through_message_id,'')
                   FROM conversation_read_state
                  WHERE conversation_id = ?1 AND reader_id = ?2",
                params![conversation_id, reader_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
        let delivered_through_message_id = self
            .connection
            .query_row(
                "SELECT NULLIF(delivered_through_message_id,'')
                   FROM conversation_delivery_state
                  WHERE conversation_id = ?1 AND receiver_device_id = ?2",
                params![conversation_id, reader_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
        let manual_unread_message_id = self
            .connection
            .query_row(
                "SELECT message_id
                   FROM conversation_unread_marker
                  WHERE conversation_id = ?1 AND marker_owner = ?2 AND active = 1",
                params![conversation_id, reader_id],
                |row| row.get(0),
            )
            .optional()?;
        let is_unread = manual_unread_message_id.is_some()
            || has_unread_after_read(
                &self.connection,
                conversation_id,
                read_through_message_id.as_deref(),
            )?;
        Ok(ConversationProjection {
            conversation_id: conversation_id.to_owned(),
            message_count,
            last_message_id,
            read_through_message_id,
            delivered_through_message_id,
            manual_unread_message_id,
            is_unread,
            is_archived: list_state.archived,
            pin_order: list_state.pin_order,
            mute_until: list_state.mute_until,
            is_hidden: list_state.hidden_at.is_some_and(|hidden_at| {
                last_message_created_at.is_none_or(|created_at| created_at <= hidden_at)
            }),
            cleared_at: list_state.cleared_at,
        })
    }
}
