// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use super::*;
use rusqlite::OptionalExtension;

impl AccountDb {
    pub fn set_conversation_archived(
        &self,
        conversation_id: &str,
        archived: bool,
    ) -> Result<(), StorageError> {
        self.ensure_conversation_list_state(conversation_id)?;
        self.connection.execute(
            "UPDATE conversation_list_state
                SET archived = ?2, updated_at = ?3
              WHERE conversation_id = ?1",
            params![conversation_id, i64::from(archived), self.now_unix()],
        )?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn pin_conversation(
        &self,
        conversation_id: &str,
        pin_order: i64,
    ) -> Result<(), StorageError> {
        self.ensure_conversation_list_state(conversation_id)?;
        self.connection.execute(
            "UPDATE conversation_list_state
                SET pin_order = ?2, updated_at = ?3
              WHERE conversation_id = ?1",
            params![conversation_id, pin_order, self.now_unix()],
        )?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn unpin_conversation(&self, conversation_id: &str) -> Result<(), StorageError> {
        self.ensure_conversation_list_state(conversation_id)?;
        self.connection.execute(
            "UPDATE conversation_list_state
                SET pin_order = NULL, updated_at = ?2
              WHERE conversation_id = ?1",
            params![conversation_id, self.now_unix()],
        )?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn mute_conversation(
        &self,
        conversation_id: &str,
        mute_until: i64,
    ) -> Result<(), StorageError> {
        // A value above the I-JSON safe maximum cannot be returned. The
        // turned-off sentinel (equal to that maximum) is allowed.
        if mute_until.unsigned_abs() > ramflux_protocol::MAX_SAFE_JSON_INTEGER {
            return Err(StorageError::MuteUntilOutOfRange);
        }
        self.ensure_conversation_list_state(conversation_id)?;
        self.connection.execute(
            "UPDATE conversation_list_state
                SET mute_until = ?2, updated_at = ?3
              WHERE conversation_id = ?1",
            params![conversation_id, mute_until, self.now_unix()],
        )?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn unmute_conversation(&self, conversation_id: &str) -> Result<(), StorageError> {
        self.ensure_conversation_list_state(conversation_id)?;
        self.connection.execute(
            "UPDATE conversation_list_state
                SET mute_until = NULL, updated_at = ?2
              WHERE conversation_id = ?1",
            params![conversation_id, self.now_unix()],
        )?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn hide_conversation_at(
        &self,
        conversation_id: &str,
        hidden_at: i64,
    ) -> Result<(), StorageError> {
        self.ensure_conversation_list_state(conversation_id)?;
        self.connection.execute(
            "UPDATE conversation_list_state
                SET hidden_at = ?2, updated_at = ?2
              WHERE conversation_id = ?1",
            params![conversation_id, hidden_at],
        )?;
        Ok(())
    }

    /// Reads `conversation_list_state` without inserting a default row, suitable for read-only
    /// reader connections and notification filters.
    ///
    /// # Errors
    /// Returns an error when the SQL query fails.
    pub fn peek_conversation_list_state(
        &self,
        conversation_id: &str,
    ) -> Result<ConversationListState, StorageError> {
        self.read_conversation_list_state(conversation_id)
    }

    /// Clears `hidden_at` only when the conversation is currently hidden, leaving `archived`
    /// and all other list flags untouched and avoiding redundant outbox writes when already visible.
    ///
    /// # Errors
    /// Returns an error when storage fails.
    pub fn unhide_conversation(&self, conversation_id: &str) -> Result<bool, StorageError> {
        let changed = self.connection.execute(
            "UPDATE conversation_list_state
                SET hidden_at = NULL, updated_at = ?2
              WHERE conversation_id = ?1 AND hidden_at IS NOT NULL",
            params![conversation_id, self.now_unix()],
        )?;
        Ok(changed > 0)
    }

    /// Advances `cleared_at` and removes the conversation from both main and archived lists
    /// (`hidden = true, archived = false`) after a whole-conversation history purge.
    ///
    /// # Errors
    /// Returns an error when storage fails.
    pub fn purge_conversation_list_state(
        &self,
        conversation_id: &str,
        cleared_at: i64,
    ) -> Result<(), StorageError> {
        self.ensure_conversation_list_state(conversation_id)?;
        self.connection.execute(
            "UPDATE conversation_list_state
                SET cleared_at = ?2, hidden_at = ?2, archived = 0, updated_at = ?2
              WHERE conversation_id = ?1",
            params![conversation_id, cleared_at],
        )?;
        Ok(())
    }

    /// Atomically scrubs and removes every local message, media reference, search document,
    /// read/unread cursor, and conversation-bound surface/task view for a 1:1 conversation
    /// while preserving contact trust and cryptographic pair/ratchet state.
    ///
    /// # Errors
    /// Returns an error when transactional erasure fails.
    pub fn purge_direct_conversation_history(
        &self,
        conversation_id: &str,
        cleared_at: i64,
    ) -> Result<usize, StorageError> {
        self.join_write(|| {
            let rows = {
                let mut stmt = self.connection.prepare(
                    "SELECT message_id, deleted
                       FROM direct_message_projection
                      WHERE conversation_id = ?1",
                )?;
                stmt.query_map(params![conversation_id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? != 0))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            let live_erased = rows.iter().filter(|(_, deleted)| !*deleted).count();
            for (message_id, _) in &rows {
                let _ = self.scrub_message_for_deletion(conversation_id, message_id, None)?;
                for prefix in [
                    "routed/generated-identity/",
                    "routed/generated-order/",
                    "routed/generated-display-hlc/",
                    "routed/unsupported/",
                    "routed/edit-revision/",
                    "routed/report-opening-retired/",
                ] {
                    self.remove_actor_state(&format!("{prefix}{message_id}"))?;
                }
                if self.table_present("local_search_doc")? {
                    self.connection.execute(
                        "DELETE FROM local_search_doc WHERE message_id = ?1",
                        params![message_id],
                    )?;
                }
                if self.table_present("message_footprint")? {
                    self.connection.execute(
                        "DELETE FROM message_footprint WHERE message_id = ?1",
                        params![message_id],
                    )?;
                }
            }
            self.connection.execute(
                "DELETE FROM runtime_message_content WHERE conversation_id = ?1",
                params![conversation_id],
            )?;
            self.connection.execute(
                "DELETE FROM message_tombstone_projection WHERE conversation_id = ?1",
                params![conversation_id],
            )?;
            self.connection.execute(
                "DELETE FROM direct_message_projection WHERE conversation_id = ?1",
                params![conversation_id],
            )?;
            self.connection.execute(
                "DELETE FROM conversation_read_state WHERE conversation_id = ?1",
                params![conversation_id],
            )?;
            self.connection.execute(
                "DELETE FROM conversation_delivery_state WHERE conversation_id = ?1",
                params![conversation_id],
            )?;
            self.connection.execute(
                "DELETE FROM conversation_unread_marker WHERE conversation_id = ?1",
                params![conversation_id],
            )?;
            let matching_actor_keys = {
                let mut stmt = self.connection.prepare(
                    "SELECT state_kind
                       FROM runtime_actor_state
                      WHERE (state_kind GLOB 'directory/surface/*'
                          OR state_kind GLOB 'directory/surface_error/*'
                          OR state_kind GLOB 'surface/state/*'
                          OR state_kind GLOB 'task/view/*')
                        AND json_valid(CAST(state_json AS TEXT))
                        AND (json_extract(CAST(state_json AS TEXT), '$.conversation_id') = ?1
                          OR json_extract(CAST(state_json AS TEXT), '$.conversationId') = ?1)",
                )?;
                stmt.query_map(params![conversation_id], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            for key in matching_actor_keys {
                self.remove_actor_state(&key)?;
            }
            self.purge_conversation_list_state(conversation_id, cleared_at)?;
            Ok(live_erased)
        })
    }

    /// Atomically erases Notepad notes (either all notes when `max_hlc` is `None`, or notes
    /// with HLC `<= cutoff` on inbound sibling `NotepadClear` sync) while keeping the built-in
    /// Notepad conversation visible and immediately usable for new notes (even within the same
    /// Unix second, with zero `created_at <= cleared_at` masking).
    ///
    /// Returns `(live_messages_erased, erased_message_ids)`.
    ///
    /// # Errors
    /// Returns an error when transactional erasure fails.
    pub fn purge_notepad_history_through_hlc(
        &self,
        conversation_id: &str,
        max_hlc: Option<u64>,
    ) -> Result<(usize, Vec<String>), StorageError> {
        self.join_write(|| {
            let rows = {
                let mut stmt = self.connection.prepare(
                    "SELECT message_id, deleted
                       FROM direct_message_projection
                      WHERE conversation_id = ?1",
                )?;
                stmt.query_map(params![conversation_id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? != 0))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut live_erased = 0usize;
            let mut erased_ids = Vec::new();
            for (message_id, deleted) in rows {
                if let Some(cutoff) = max_hlc
                    && self.notepad_row_hlc(&message_id)?.is_some_and(|hlc| hlc > cutoff)
                {
                    continue;
                }
                if !deleted {
                    live_erased = live_erased.saturating_add(1);
                }
                self.erase_notepad_message_row(conversation_id, &message_id)?;
                erased_ids.push(message_id);
            }
            self.finalize_notepad_purge_state(conversation_id, max_hlc.is_none())?;
            Ok((live_erased, erased_ids))
        })
    }

    fn notepad_row_hlc(&self, message_id: &str) -> Result<Option<u64>, StorageError> {
        Ok(self.load_actor_state::<u64>(&format!("routed/generated-order/{message_id}"))?.or_else(
            || {
                self.load_actor_state::<serde_json::Value>(&format!(
                    "routed/generated-identity/{message_id}"
                ))
                .ok()
                .flatten()
                .and_then(|v| v.get("hlc").and_then(serde_json::Value::as_u64))
            },
        ))
    }

    fn erase_notepad_message_row(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<(), StorageError> {
        let _ = self.scrub_message_for_deletion(conversation_id, message_id, None)?;
        for prefix in [
            "routed/generated-identity/",
            "routed/generated-order/",
            "routed/generated-display-hlc/",
            "routed/unsupported/",
            "routed/edit-revision/",
            "routed/report-opening-retired/",
        ] {
            self.remove_actor_state(&format!("{prefix}{message_id}"))?;
        }
        if self.table_present("local_search_doc")? {
            self.connection.execute(
                "DELETE FROM local_search_doc WHERE message_id = ?1",
                params![message_id],
            )?;
        }
        if self.table_present("message_footprint")? {
            self.connection.execute(
                "DELETE FROM message_footprint WHERE message_id = ?1",
                params![message_id],
            )?;
        }
        self.connection.execute(
            "DELETE FROM runtime_message_content WHERE message_id = ?1",
            params![message_id],
        )?;
        self.connection.execute(
            "DELETE FROM message_tombstone_projection WHERE message_id = ?1",
            params![message_id],
        )?;
        self.connection.execute(
            "DELETE FROM direct_message_projection WHERE message_id = ?1",
            params![message_id],
        )?;
        Ok(())
    }

    fn finalize_notepad_purge_state(
        &self,
        conversation_id: &str,
        clear_hidden: bool,
    ) -> Result<(), StorageError> {
        let remaining: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM direct_message_projection WHERE conversation_id = ?1",
            params![conversation_id],
            |row| row.get(0),
        )?;
        if remaining == 0 {
            self.connection.execute(
                "DELETE FROM conversation_read_state WHERE conversation_id = ?1",
                params![conversation_id],
            )?;
            self.connection.execute(
                "DELETE FROM conversation_delivery_state WHERE conversation_id = ?1",
                params![conversation_id],
            )?;
        }
        self.connection.execute(
            "DELETE FROM conversation_unread_marker WHERE conversation_id = ?1",
            params![conversation_id],
        )?;
        self.ensure_conversation_list_state(conversation_id)?;
        let sql = if clear_hidden {
            "UPDATE conversation_list_state
                SET cleared_at = NULL, hidden_at = NULL, updated_at = ?2
              WHERE conversation_id = ?1"
        } else {
            "UPDATE conversation_list_state
                SET cleared_at = NULL, updated_at = ?2
              WHERE conversation_id = ?1"
        };
        self.connection.execute(sql, params![conversation_id, self.now_unix()])?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn clear_conversation_at(
        &self,
        conversation_id: &str,
        cleared_at: i64,
        _scope: &str,
    ) -> Result<(), StorageError> {
        self.ensure_conversation_list_state(conversation_id)?;
        self.connection.execute(
            "UPDATE conversation_list_state
                SET cleared_at = ?2, hidden_at = NULL, updated_at = ?2
              WHERE conversation_id = ?1",
            params![conversation_id, cleared_at],
        )?;
        Ok(())
    }

    /// # Errors
    /// Returns an error when validation, serialization, storage, or state checks fail.
    pub fn conversation_list_state(
        &self,
        conversation_id: &str,
    ) -> Result<ConversationListState, StorageError> {
        self.ensure_conversation_list_state(conversation_id)?;
        self.read_conversation_list_state(conversation_id)
    }

    /// Lists every conversation known to this account, newest activity first.
    ///
    /// The set is the union of conversations that have at least one message
    /// (`direct_message_projection`) and conversations that carry list state
    /// (`conversation_list_state`, e.g. archived/pinned with no messages yet).
    ///
    /// # Errors
    /// Returns an error when the underlying query fails.
    pub fn conversation_summaries(&self) -> Result<Vec<ConversationSummaryRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT ids.conversation_id AS conversation_id,
                    (SELECT COUNT(*)
                       FROM direct_message_projection m
                      WHERE m.conversation_id = ids.conversation_id AND m.deleted = 0)
                        AS message_count,
                    ls.archived AS archived,
                    ls.pin_order AS pin_order
               FROM (
                    SELECT conversation_id FROM direct_message_projection
                    UNION
                    SELECT conversation_id FROM conversation_list_state
                     WHERE conversation_id NOT GLOB 'mls:*'
               ) AS ids
               LEFT JOIN conversation_list_state ls
                      ON ls.conversation_id = ids.conversation_id",
        )?;
        let base_rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, u64>(1)?,
                    row.get::<_, Option<i64>>(2)?.unwrap_or(0) != 0,
                    row.get::<_, Option<i64>>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut summaries = Vec::with_capacity(base_rows.len());
        for (conversation_id, message_count, is_archived, pin_order) in base_rows {
            let last_message_id = crate::conversation_helpers::latest_visible_projection(
                &self.connection,
                &conversation_id,
                i64::MIN,
            )?
            .map(|(id, _)| id);
            let last_activity_at = crate::conversation_helpers::latest_any_projection(
                &self.connection,
                &conversation_id,
                i64::MIN,
            )?
            .map(|(_, at)| at);
            summaries.push(ConversationSummaryRecord {
                conversation_id,
                message_count,
                last_message_id,
                last_activity_at,
                is_archived,
                pin_order,
            });
        }
        summaries.sort_by(|a, b| {
            b.last_activity_at
                .cmp(&a.last_activity_at)
                .then_with(|| a.conversation_id.cmp(&b.conversation_id))
        });
        Ok(summaries)
    }

    /// Ensures a default `conversation_list_state` row exists for `conversation_id`.
    ///
    /// # Errors
    /// Returns an error when the SQLite insert fails.
    pub fn ensure_conversation_list_state(
        &self,
        conversation_id: &str,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "INSERT OR IGNORE INTO conversation_list_state
                (conversation_id, archived, pin_order, mute_until, hidden_at, cleared_at, updated_at)
             VALUES (?1, 0, NULL, NULL, NULL, NULL, ?2)",
            params![conversation_id, self.now_unix()],
        )?;
        Ok(())
    }

    /// JSON mute fields for one stored instant.
    ///
    /// The bool is `muted`. The option is `mute_until`: `None` serializes as
    /// null both when the conversation is not muted and when it is muted until
    /// turned off.
    #[must_use]
    pub fn conversation_mute_fields(&self, mute_until: Option<i64>) -> (bool, Option<i64>) {
        (
            mute_until.is_some_and(|until| until > self.now_unix()),
            crate::mute_until_for_json(mute_until),
        )
    }

    pub(crate) fn read_conversation_list_state(
        &self,
        conversation_id: &str,
    ) -> Result<ConversationListState, StorageError> {
        Ok(self
            .connection
            .query_row(
                "SELECT conversation_id, archived, pin_order, mute_until, hidden_at, cleared_at
                   FROM conversation_list_state
                  WHERE conversation_id = ?1",
                params![conversation_id],
                |row| {
                    Ok(ConversationListState {
                        conversation_id: row.get(0)?,
                        archived: row.get::<_, i64>(1)? != 0,
                        pin_order: row.get(2)?,
                        mute_until: row.get(3)?,
                        hidden_at: row.get(4)?,
                        cleared_at: row.get(5)?,
                    })
                },
            )
            .optional()?
            .unwrap_or_else(|| ConversationListState {
                conversation_id: conversation_id.to_owned(),
                ..ConversationListState::default()
            }))
    }
}
