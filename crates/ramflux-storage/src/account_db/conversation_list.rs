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

    pub(crate) fn ensure_conversation_list_state(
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
