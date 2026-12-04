// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use super::*;
use rusqlite::OptionalExtension;

/// Content-free ordered position for the bounded own-device history scan.
#[derive(Clone, Debug)]
pub struct HistoryMessagePosition {
    /// Native conversation identifier.
    pub conversation: String,
    /// Original projection timestamp.
    pub created_at: i64,
    /// Native message identifier.
    pub message: String,
    /// An erased row advances the scan without exporting content.
    pub deleted: bool,
}

impl AccountDb {
    /// Read at most 256 content-free positions after an exclusive ordered cursor.
    /// # Errors
    /// Returns storage errors; never loads message bodies or receipts.
    pub fn history_message_positions(
        &self,
        after: Option<(&str, i64, &str)>,
    ) -> Result<Vec<HistoryMessagePosition>, StorageError> {
        let sql = if after.is_some() {
            "SELECT conversation_id, created_at, message_id, deleted
             FROM direct_message_projection
             WHERE (conversation_id, created_at, message_id) > (?1, ?2, ?3)
             ORDER BY conversation_id, created_at, message_id LIMIT 256"
        } else {
            "SELECT conversation_id, created_at, message_id, deleted
             FROM direct_message_projection
             WHERE conversation_id >= ?1 AND created_at >= ?2 AND message_id >= ?3
             ORDER BY conversation_id, created_at, message_id LIMIT 256"
        };
        let mut statement = self.connection.prepare(sql)?;
        let (conversation, created_at, message) = after.unwrap_or(("", i64::MIN, ""));
        statement
            .query_map(params![conversation, created_at, message], |row| {
                Ok(HistoryMessagePosition {
                    conversation: row.get(0)?,
                    created_at: row.get(1)?,
                    message: row.get(2)?,
                    deleted: row.get::<_, i64>(3)? != 0,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StorageError::from)
    }

    pub fn send_direct_message(
        &self,
        conversation_id: &str,
        message_id: &str,
        sender_id: &str,
        encrypted_body: &[u8],
    ) -> Result<(), StorageError> {
        self.send_direct_message_with_metadata(
            conversation_id,
            message_id,
            sender_id,
            encrypted_body,
            &MessageMetadata::default(),
        )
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
    ) -> Result<(), StorageError> {
        self.send_direct_message_at_with_metadata(DirectMessageWrite {
            conversation_id,
            message_id,
            sender_id,
            encrypted_body,
            metadata,
            created_at: self.now_unix(),
        })
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn send_direct_message_at_with_metadata(
        &self,
        message: DirectMessageWrite<'_>,
    ) -> Result<(), StorageError> {
        self.ensure_identity_can_send(message.sender_id)?;
        self.insert_direct_message_projection(message)
    }

    /// Mark a verified generated author from this account as the owner of its projection.
    /// # Errors
    /// Refuses a missing/deleted projection, a foreign account or mismatched generated author.
    pub fn mark_generated_message_owned(
        &self,
        message_id: &str,
        owner: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<(), StorageError> {
        let changed = self.connection.execute(
            "UPDATE direct_message_projection SET is_own=1
             WHERE message_id=?1 AND deleted=0
               AND EXISTS(SELECT 1 FROM runtime_account_identity WHERE singleton=1 AND principal_commitment=?2)
               AND EXISTS(SELECT 1 FROM runtime_actor_state
                          WHERE state_kind='routed/generated-identity/'||?1
                            AND json_valid(CAST(state_json AS TEXT))
                            AND json_extract(CAST(state_json AS TEXT),'$.author.accountAnchor')=?2)",
            params![message_id, owner.root_commitment()],
        )?;
        if changed != 1 {
            return Err(StorageError::AuthorizationRejected);
        }
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn import_direct_message_projection(
        &self,
        message: DirectMessageWrite<'_>,
    ) -> Result<(), StorageError> {
        self.insert_direct_message_projection(message)
    }

    /// Applies an imported tombstone without reintroducing sender identity or content.
    ///
    /// # Errors
    /// Returns an error when the message is absent or its stored fields cannot be scrubbed.
    pub fn import_deleted_message_projection(
        &self,
        conversation_id: &str,
        message_id: &str,
        is_own: bool,
        created_at: i64,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "INSERT OR IGNORE INTO direct_message_projection(conversation_id,message_id,sender_id,encrypted_body,metadata_json,deleted,is_own,created_at) VALUES(?1,?2,'',x'',x'7b7d',1,?3,?4)",
            params![conversation_id, message_id, i64::from(is_own), created_at],
        )?;
        self.scrub_message_for_deletion(conversation_id, message_id, Some(is_own))?;
        self.direct_message_by_id(message_id)?
            .ok_or_else(|| StorageError::MessageNotFound(message_id.to_owned()))?;
        Ok(())
    }

    /// Bind the first physical envelope to a pending logical message without replacing an earlier body.
    /// # Errors
    /// Returns storage errors while preserving the original logical message scope.
    pub fn fill_pending_message_body(
        &self,
        conversation: &str,
        message: &str,
        sender: &str,
        encrypted: &[u8],
    ) -> Result<(), StorageError> {
        self.connection.execute("UPDATE direct_message_projection SET encrypted_body=?1 WHERE conversation_id=?2 AND message_id=?3 AND sender_id=?4 AND length(encrypted_body)=0", params![encrypted, conversation, message, sender])?;
        Ok(())
    }

    fn insert_direct_message_projection(
        &self,
        message: DirectMessageWrite<'_>,
    ) -> Result<(), StorageError> {
        if self.message_is_deleted(message.message_id)? {
            return Ok(());
        }
        let metadata_json = serde_json::to_vec(message.metadata)?;
        let inserted = self.connection.execute(
            "INSERT OR IGNORE INTO direct_message_projection
                (conversation_id, message_id, sender_id, encrypted_body, metadata_json, deleted, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![
                message.conversation_id,
                message.message_id,
                message.sender_id,
                message.encrypted_body,
                metadata_json,
                message.created_at
            ],
        )?;
        if inserted == 0 {
            let Some(existing) = self.direct_message_by_id(message.message_id)? else {
                return Err(StorageError::MessageIdConflict(message.message_id.to_owned()));
            };
            if existing.deleted {
                return Ok(());
            }
            if existing.conversation_id != message.conversation_id
                || existing.sender_id != message.sender_id
                || existing.encrypted_body != message.encrypted_body
            {
                return Err(StorageError::MessageIdConflict(message.message_id.to_owned()));
            }
        }
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn message_mentions(
        &self,
        conversation_id: &str,
        message_id: &str,
        identity_commitment: &str,
    ) -> Result<bool, StorageError> {
        let metadata = self.message_metadata(conversation_id, message_id)?;
        Ok(metadata.mentions.iter().any(|mention| mention == identity_commitment))
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn message_metadata(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<MessageMetadata, StorageError> {
        let metadata_json: Vec<u8> = self.connection.query_row(
            "SELECT metadata_json
               FROM direct_message_projection
              WHERE conversation_id = ?1 AND message_id = ?2",
            params![conversation_id, message_id],
            |row| row.get(0),
        )?;
        Ok(serde_json::from_slice(&metadata_json)?)
    }

    /// Content-free generated identities and the durable sequence of each row's last change.
    /// # Errors
    /// Returns storage or metadata decoding errors.
    pub fn generated_message_identities(
        &self,
        conversation: &str,
    ) -> Result<Vec<(ramflux_protocol::message::EventIdentity, u64)>, StorageError> {
        let mut query = self.connection.prepare(
            "SELECT a.state_json,coalesce(s.seq,0)
            FROM direct_message_projection m JOIN runtime_actor_state a
              ON a.state_kind='routed/generated-identity/'||m.message_id
            LEFT JOIN runtime_message_sequence s ON s.message_id=m.message_id
            WHERE m.conversation_id=?1",
        )?;
        query
            .query_map(params![conversation], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, u64>(1)?))
            })?
            .map(|row| {
                let (bytes, seq) = row?;
                Ok((serde_json::from_slice(&bytes)?, seq))
            })
            .collect()
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn direct_messages(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<DirectMessageRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT conversation_id, message_id, sender_id, encrypted_body, metadata_json, deleted, is_own, created_at
               FROM direct_message_projection
              WHERE conversation_id = ?1
              ORDER BY created_at ASC, message_id ASC",
        )?;
        let rows = statement.query_map(params![conversation_id], |row| {
            let metadata_json: Vec<u8> = row.get(4)?;
            Ok(DirectMessageRecord {
                conversation_id: row.get(0)?,
                message_id: row.get(1)?,
                sender_id: row.get(2)?,
                encrypted_body: row.get(3)?,
                metadata: serde_json::from_slice(&metadata_json).map_err(|err| {
                    rusqlite::Error::FromSqlConversionFailure(
                        4,
                        rusqlite::types::Type::Blob,
                        Box::new(err),
                    )
                })?,
                deleted: row.get::<_, i64>(5)? != 0,
                is_own: row.get::<_, i64>(6)? != 0,
                created_at: row.get(7)?,
                receipts: Vec::new(),
            })
        })?;
        let mut messages = Vec::new();
        for row in rows {
            let mut message = row?;
            if !message.deleted {
                message.receipts =
                    self.message_receipts(&message.conversation_id, &message.message_id)?;
            }
            messages.push(message);
        }
        Ok(messages)
    }

    /// # Errors
    /// Returns an error when storage lookup fails.
    pub fn all_direct_messages(&self) -> Result<Vec<DirectMessageRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT conversation_id, message_id, sender_id, encrypted_body, metadata_json, deleted, is_own, created_at
               FROM direct_message_projection
              ORDER BY created_at ASC, message_id ASC",
        )?;
        let rows = statement.query_map([], |row| {
            let metadata_json: Vec<u8> = row.get(4)?;
            Ok(DirectMessageRecord {
                conversation_id: row.get(0)?,
                message_id: row.get(1)?,
                sender_id: row.get(2)?,
                encrypted_body: row.get(3)?,
                metadata: serde_json::from_slice(&metadata_json).map_err(|err| {
                    rusqlite::Error::FromSqlConversionFailure(
                        4,
                        rusqlite::types::Type::Blob,
                        Box::new(err),
                    )
                })?,
                deleted: row.get::<_, i64>(5)? != 0,
                is_own: row.get::<_, i64>(6)? != 0,
                created_at: row.get(7)?,
                receipts: Vec::new(),
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StorageError::from)
    }

    /// # Errors
    /// Returns an error when storage lookup fails.
    pub fn direct_message_by_id(
        &self,
        message_id: &str,
    ) -> Result<Option<DirectMessageRecord>, StorageError> {
        let mut message = self
            .connection
            .query_row(
                "SELECT conversation_id, message_id, sender_id, encrypted_body, metadata_json, deleted, is_own, created_at
                   FROM direct_message_projection
                  WHERE message_id = ?1",
                params![message_id],
                |row| {
                    let metadata_json: Vec<u8> = row.get(4)?;
                    Ok(DirectMessageRecord {
                        conversation_id: row.get(0)?,
                        message_id: row.get(1)?,
                        sender_id: row.get(2)?,
                        encrypted_body: row.get(3)?,
                        metadata: serde_json::from_slice(&metadata_json).map_err(|err| {
                            rusqlite::Error::FromSqlConversionFailure(
                                4,
                                rusqlite::types::Type::Blob,
                                Box::new(err),
                            )
                        })?,
                        deleted: row.get::<_, i64>(5)? != 0,
                        is_own: row.get::<_, i64>(6)? != 0,
                        created_at: row.get(7)?,
                        receipts: Vec::new(),
                    })
                },
            )
            .optional()?;
        if let Some(message) = message.as_mut().filter(|message| !message.deleted) {
            message.receipts =
                self.message_receipts(&message.conversation_id, &message.message_id)?;
        }
        Ok(message)
    }

    fn message_receipts(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<Vec<MessageReceiptState>, StorageError> {
        let message_created_at = self.message_created_at(conversation_id, message_id)?;
        let mut receipts = BTreeMap::<String, MessageReceiptState>::new();
        let mut delivered = self.connection.prepare(
            "SELECT receiver_device_id, delivered_at
               FROM conversation_delivery_state AS delivery
               JOIN direct_message_projection AS marker
                 ON marker.conversation_id = delivery.conversation_id
                AND marker.message_id = delivery.delivered_through_message_id
              WHERE delivery.conversation_id = ?1
                AND marker.created_at >= ?2",
        )?;
        let delivered_rows = delivered
            .query_map(params![conversation_id, message_created_at], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
        for row in delivered_rows {
            let (device_id, delivered_at) = row?;
            receipts.insert(
                device_id.clone(),
                MessageReceiptState {
                    principal_commitment: ramflux_protocol::parse_qualified_device_id(&device_id)?
                        .map(|(root, _)| root),
                    device_id: ramflux_protocol::parse_qualified_device_id(&device_id)?
                        .map_or(device_id, |(_, name)| name),
                    state: "delivered".to_owned(),
                    delivered_at: Some(delivered_at),
                    read_at: None,
                },
            );
        }
        let mut read = self.connection.prepare(
            "SELECT reader_id, read_at
               FROM conversation_read_state AS read_state
               JOIN direct_message_projection AS marker
                 ON marker.conversation_id = read_state.conversation_id
                AND marker.message_id = read_state.read_through_message_id
              WHERE read_state.conversation_id = ?1
                AND marker.created_at >= ?2",
        )?;
        let read_rows = read.query_map(params![conversation_id, message_created_at], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in read_rows {
            let (device_id, read_at) = row?;
            receipts
                .entry(device_id.clone())
                .and_modify(|receipt| {
                    "read".clone_into(&mut receipt.state);
                    receipt.read_at = Some(read_at);
                })
                .or_insert(MessageReceiptState {
                    principal_commitment: ramflux_protocol::parse_qualified_device_id(&device_id)?
                        .map(|(root, _)| root),
                    device_id: ramflux_protocol::parse_qualified_device_id(&device_id)?
                        .map_or(device_id, |(_, name)| name),
                    state: "read".to_owned(),
                    delivered_at: None,
                    read_at: Some(read_at),
                });
        }
        Ok(receipts.into_values().collect())
    }

    pub(crate) fn message_created_at(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<i64, StorageError> {
        Ok(self.connection.query_row(
            "SELECT created_at
               FROM direct_message_projection
              WHERE conversation_id = ?1 AND message_id = ?2",
            params![conversation_id, message_id],
            |row| row.get(0),
        )?)
    }

    /// # Errors
    pub fn delete_direct_message(
        &self,
        conversation_id: &str,
        message_id: &str,
        delete_scope: &str,
        tombstone_id: &str,
    ) -> Result<MessageTombstoneRecord, StorageError> {
        let tombstone = self.write_transaction(|| {
            let changed = self.scrub_message_for_deletion(conversation_id, message_id, None)?;
            if !changed {
                return Err(StorageError::MessageNotFound(message_id.to_owned()));
            }
            self.connection.execute(
                "INSERT OR REPLACE INTO message_tombstone_projection
                    (tombstone_id, conversation_id, message_id, delete_scope, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![tombstone_id, conversation_id, message_id, delete_scope, self.now_unix()],
            )?;
            Ok(MessageTombstoneRecord {
                tombstone_id: tombstone_id.to_owned(),
                conversation_id: conversation_id.to_owned(),
                message_id: message_id.to_owned(),
                delete_scope: delete_scope.to_owned(),
            })
        })?;
        Ok(tombstone)
    }

    /// Return the recorded scope and id for a message's narrow tombstone projection.
    /// # Errors
    /// Returns storage errors.
    pub fn message_tombstone_for_message(
        &self,
        conversation: &str,
        message: &str,
    ) -> Result<Option<MessageTombstoneRecord>, StorageError> {
        Ok(self.connection.query_row(
            "SELECT tombstone_id,conversation_id,message_id,delete_scope FROM message_tombstone_projection WHERE conversation_id=?1 AND message_id=?2 ORDER BY created_at DESC,tombstone_id DESC LIMIT 1",
            params![conversation,message], |row| Ok(MessageTombstoneRecord {
                tombstone_id:row.get(0)?,conversation_id:row.get(1)?,message_id:row.get(2)?,delete_scope:row.get(3)?
            })).optional()?)
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn message_tombstone(
        &self,
        tombstone_id: &str,
    ) -> Result<MessageTombstoneRecord, StorageError> {
        Ok(self.connection.query_row(
            "SELECT tombstone_id, conversation_id, message_id, delete_scope
               FROM message_tombstone_projection
              WHERE tombstone_id = ?1",
            params![tombstone_id],
            |row| {
                Ok(MessageTombstoneRecord {
                    tombstone_id: row.get(0)?,
                    conversation_id: row.get(1)?,
                    message_id: row.get(2)?,
                    delete_scope: row.get(3)?,
                })
            },
        )?)
    }

    /// Remove a live service projection the accepted log no longer contains.
    ///
    /// No tombstone is written. A user-deleted row is left in place. The call joins the
    /// current write so a later failure rolls the replacement back with the group commit.
    ///
    /// # Errors
    /// Returns storage errors, including a row that disappears inside the transaction.
    pub fn drop_replaced_service_projection(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<(), StorageError> {
        self.join_write(|| self.remove_replaced_service_row(conversation_id, message_id))
    }

    fn remove_replaced_service_row(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<(), StorageError> {
        let deleted: Option<i64> = self
            .connection
            .query_row(
                "SELECT deleted FROM direct_message_projection WHERE conversation_id=?1 AND message_id=?2",
                params![conversation_id, message_id],
                |row| row.get(0),
            )
            .optional()?;
        if deleted != Some(0) {
            return Ok(());
        }
        self.delete_replaced_service_copies(message_id)?;
        let removed = self.connection.execute(
            "DELETE FROM direct_message_projection WHERE conversation_id=?1 AND message_id=?2 AND deleted=0",
            params![conversation_id, message_id],
        )?;
        if removed != 1 {
            return Err(StorageError::MessageNotFound(message_id.to_owned()));
        }
        // The event-id body fence stays. A later rewrite of this id is still ReplayMismatch.
        let identity = format!("routed/generated-identity/{message_id}");
        self.remove_actor_state(&identity)?;
        self.connection.execute(
            "DELETE FROM runtime_journal WHERE source_key=?1",
            params![format!("generated/receive/{message_id}/{message_id}")],
        )?;
        self.connection.execute(
            "DELETE FROM runtime_outbox WHERE table_name='direct_message_projection' AND json_extract(keys_json,'$.message_id')=?1",
            params![message_id],
        )?;
        self.connection.execute(
            "DELETE FROM runtime_outbox WHERE table_name='runtime_actor_state' AND json_extract(keys_json,'$.state_kind')=?1",
            params![identity],
        )?;
        Ok(())
    }

    fn delete_replaced_service_copies(&self, message_id: &str) -> Result<(), StorageError> {
        if self.table_present("message_footprint")? {
            self.connection.execute(
                "DELETE FROM message_footprint WHERE message_id=?1",
                params![message_id],
            )?;
        }
        if self.table_present("local_search_doc")? {
            self.connection
                .execute("DELETE FROM local_search_doc WHERE message_id=?1", params![message_id])?;
        }
        Ok(())
    }

    fn table_present(&self, name: &str) -> Result<bool, StorageError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            params![name],
            |row| row.get(0),
        )?)
    }
}
