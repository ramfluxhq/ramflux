// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Idempotent runtime schema and transaction-local domain-change triggers.

use super::super::AccountDb;
use crate::StorageError;
use rusqlite::params;

impl AccountDb {
    pub(super) fn install_runtime_schema(&self) -> Result<(), StorageError> {
        let transaction = self.connection.immediate_transaction()?;
        self.connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS runtime_outbox (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                table_name TEXT NOT NULL,
                change_kind TEXT NOT NULL,
                row_id INTEGER NOT NULL,
                published INTEGER NOT NULL DEFAULT 0,
                keys_json TEXT,
                actor_state_kind TEXT GENERATED ALWAYS AS (
                    CASE WHEN table_name='runtime_actor_state'
                         THEN json_extract(keys_json,'$.state_kind') END) VIRTUAL
             );
             CREATE INDEX IF NOT EXISTS runtime_outbox_pending ON runtime_outbox(sequence) WHERE published=0;
             CREATE TABLE IF NOT EXISTS runtime_ack (envelope_id TEXT PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS runtime_scoped_ack (receiver TEXT NOT NULL,target TEXT NOT NULL,inbox_seq INTEGER NOT NULL,PRIMARY KEY(receiver,target,inbox_seq));
             CREATE TABLE IF NOT EXISTS runtime_actor_state (state_kind TEXT PRIMARY KEY, state_json BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS runtime_privacy_maintenance (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                erasure_pending INTEGER NOT NULL DEFAULT 0
             );
             INSERT OR IGNORE INTO runtime_privacy_maintenance VALUES(1,0);
             CREATE INDEX IF NOT EXISTS runtime_actor_deleted_message ON runtime_actor_state(
                 CASE WHEN json_valid(CAST(state_json AS TEXT)) THEN json_extract(CAST(state_json AS TEXT),'$.routing.message_id') END
             ) WHERE state_kind >= 'routed/committed/' AND state_kind < 'routed/committed0';
             DROP INDEX IF EXISTS runtime_actor_receipt_message;
             CREATE TABLE IF NOT EXISTS runtime_account_identity (
                 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                 principal_commitment TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS runtime_operation (
                operation_id TEXT PRIMARY KEY,
                fingerprint TEXT NOT NULL,
                response_json TEXT,
                operation_kind TEXT
             );",
        )?;
        let operation_kind: i64 = self.connection.query_row(
            "SELECT count(*) FROM pragma_table_info('runtime_operation') WHERE name='operation_kind'",
            [],
            |row| row.get(0),
        )?;
        if operation_kind == 0 {
            self.connection
                .execute_batch("ALTER TABLE runtime_operation ADD COLUMN operation_kind TEXT")?;
        }
        self.install_pending_operation_index()?;
        // This value comes from the supervisor account record, never from a contact directory.
        self.connection.execute(
            "INSERT INTO runtime_account_identity VALUES(1,?1) ON CONFLICT(singleton) DO UPDATE SET principal_commitment=excluded.principal_commitment WHERE principal_commitment<>excluded.principal_commitment",
            params![self.principal_commitment],
        )?;
        self.install_event_counter_schema()?;
        let columns: i64 = self.connection.query_row(
            "SELECT count(*) FROM pragma_table_info('runtime_outbox') WHERE name='keys_json'",
            [],
            |row| row.get(0),
        )?;
        if columns == 0 {
            self.connection
                .execute_batch("ALTER TABLE runtime_outbox ADD COLUMN keys_json TEXT")?;
        }
        let actor_columns: i64 = self.connection.query_row(
            "SELECT count(*) FROM pragma_table_xinfo('runtime_outbox')
             WHERE name='actor_state_kind'",
            [],
            |row| row.get(0),
        )?;
        if actor_columns == 0 {
            self.connection.execute_batch(
                "ALTER TABLE runtime_outbox ADD COLUMN actor_state_kind TEXT
                 GENERATED ALWAYS AS (
                    CASE WHEN table_name='runtime_actor_state'
                         THEN json_extract(keys_json,'$.state_kind') END) VIRTUAL",
            )?;
        }
        self.connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS runtime_outbox_source
                 ON runtime_outbox(table_name,row_id);
             CREATE INDEX IF NOT EXISTS runtime_outbox_actor_kind
                 ON runtime_outbox(actor_state_kind,table_name,change_kind);",
        )?;
        self.connection.execute_batch(crate::schema_large_segments::RETIREMENT_SCHEMA)?;
        self.install_attachment_retirement_schema()?;
        self.connection.execute_batch("INSERT OR IGNORE INTO object_segment_reference_veto SELECT reference_id FROM runtime_attachment_reference WHERE sealed=1;
CREATE TRIGGER IF NOT EXISTS segment_reference_sealed AFTER UPDATE OF sealed ON runtime_attachment_reference WHEN NEW.sealed=1 BEGIN INSERT OR IGNORE INTO object_segment_reference_veto VALUES(NEW.reference_id); END;
CREATE TRIGGER IF NOT EXISTS segment_reference_restored_sealed AFTER INSERT ON runtime_attachment_reference WHEN NEW.sealed=1 BEGIN INSERT OR IGNORE INTO object_segment_reference_veto VALUES(NEW.reference_id); END;")?;
        self.install_home_migration_schema()?;
        self.install_receipt_retention_schema()?;
        self.remove_consent_bookkeeping_triggers()?;
        self.install_domain_change_triggers()?;
        self.install_inbox_recovery_schema()?;
        self.connection.call(|db| super::super::message_footprint::install(db))?;
        self.install_own_copy_schema()?;
        self.install_relationship_reporting()?;
        self.reconcile_own_sibling_message_projections()?;
        self.reconcile_nonchat_unsupported_projections()?;
        transaction.commit()?;
        Ok(())
    }

    fn remove_local_bookkeeping_triggers(&self) -> Result<(), StorageError> {
        // Ledger transitions publish through their own W paths. These composite-key
        // tables have no rowid and must never acquire generic domain triggers.
        for table in [
            "gateway_receive_receipt",
            "gateway_receive_work",
            "gateway_ack_intent",
            "gateway_inbox_loss",
            "gateway_receive_epoch",
            // Footprint migration bookkeeping must never publish domain invalidations.
            "message_footprint_migration",
            "receive_erased_input",
            "pairing_floor",
            "pairing_live",
            "pairing_head",
            "pairing_terminal",
            "pairing_adoption",
            "pairing_full_tail",
            "pairing_source_cleanup",
            "pairing_full_tail_apply",
            "pairing_full_tail_dependency",
            "pairing_full_completion",
            "pairing_own_sync",
            // Data-only source-qualified MAC verifiers have no domain rowid.
            "full_imported_mac_bundle",
            // MLS state is a rowid-less device-local table; no domain event is published for it.
            "mls_kv",
        ] {
            for operation in ["insert", "update", "delete"] {
                self.connection.execute_batch(&format!(
                    "DROP TRIGGER IF EXISTS runtime_{table}_{operation}"
                ))?;
            }
        }
        Ok(())
    }

    fn install_domain_change_triggers(&self) -> Result<(), StorageError> {
        self.remove_local_bookkeeping_triggers()?;
        let mut statement = self.connection.prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'
             AND name NOT IN ('gateway_receive_receipt','gateway_receive_work','gateway_ack_intent','gateway_inbox_loss','gateway_receive_epoch','message_footprint_migration','receive_erased_input','raw_inner_owner','raw_inner_copy','raw_inner_evidence','pairing_floor','pairing_live','pairing_head','pairing_terminal','pairing_adoption','pairing_full_tail','pairing_source_cleanup','pairing_full_tail_apply','pairing_full_tail_dependency','pairing_full_completion','pairing_own_sync','full_imported_mac_bundle','mls_kv') AND lower(name) NOT GLOB 'local_search_*' AND name NOT LIKE 'account_mac_%' AND name NOT LIKE 'object_segment_%' AND name NOT LIKE 'object_retention_%' AND name NOT LIKE 'object_erasure_%' AND name NOT LIKE 'object_reference_%' AND name NOT LIKE 'object_legacy_%' AND name NOT LIKE 'object_identity_%' AND name NOT LIKE 'object_payload_%' AND name NOT LIKE 'object_transport_%' AND name NOT IN ('object_message_reference','object_runtime_response','account_erasure_generation') AND name NOT LIKE 'backup_archived_%' AND name NOT LIKE 'runtime_attachment_%' AND name NOT LIKE 'runtime_home_migration_%' AND name NOT LIKE 'runtime_own_copy_%' AND name NOT IN ('local_event_counter','message_footprint','message_copy_binding','message_footprint_actor_stage','message_footprint_outbox_stage','message_footprint_journal_stage','runtime_account_identity','runtime_privacy_maintenance','runtime_outbox','runtime_receipt_retention','runtime_operation','schema_migration','account_key_check','runtime_journal','runtime_journal_bounds','runtime_unrouted','runtime_message_content','runtime_inbox_dead_letter','runtime_inbox_retry','runtime_inbox_recovery','runtime_inbox_policy','runtime_inbox_changes','contact_request_decision','contact_link_decision','contact_message_fence_retention')"
        )?;
        let tables = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // AFTER triggers execute in the domain statement's transaction, including all rollback paths.
        // Events contain invalidation keys only; no encrypted business payload or key is published.
        for table in tables {
            let quoted = table.replace('"', "\"\"");
            let literal = table.replace('\'', "''");
            let mut columns = self.connection.prepare("SELECT name FROM pragma_table_info(?1)")?;
            let names = columns
                .query_map(params![table], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let changed = names
                .iter()
                .map(|column| {
                    let column = column.replace('"', "\"\"");
                    format!("OLD.\"{column}\" IS NOT NEW.\"{column}\"")
                })
                .collect::<Vec<_>>()
                .join(" OR ");
            for (operation, source) in [("insert", "NEW"), ("update", "NEW"), ("delete", "OLD")] {
                // A privacy fence can erase an inserted/updated copy in an earlier AFTER
                // trigger. Do not publish its original identity-bearing keys afterward.
                let present = format!("EXISTS(SELECT 1 FROM \"{quoted}\" WHERE rowid=NEW.rowid)");
                // Private pair crypto state is never a product update. In particular,
                // Typing may persist only the ratchet/allowance, without an outbox trail.
                let private_pair = if table == "runtime_actor_state" {
                    format!(
                        "{source}.state_kind NOT LIKE 'dm-pair/session/%' AND {source}.state_kind NOT LIKE 'dm-pair/ephemeral-seals/%' AND {source}.state_kind NOT IN ('relationship/dirty','relationship/ack')"
                    )
                } else {
                    "1".to_owned()
                };
                let guard = match operation {
                    "insert" => format!("WHEN {present} AND ({private_pair})"),
                    "update" => format!("WHEN {present} AND ({changed}) AND ({private_pair})"),
                    _ => format!("WHEN {private_pair}"),
                };
                let fields = names
                    .iter()
                    .filter(|name| {
                        matches!(
                            name.as_str(),
                            "conversation_id"
                                | "message_id"
                                | "sender_id"
                                | "object_id"
                                | "group_id"
                                | "member_principal_id"
                                | "link_id"
                                | "requester_id"
                                | "target_id"
                                | "state_kind"
                                | "contact_identity_commitment"
                                | "identity_commitment"
                                | "transfer_id"
                                | "envelope_id"
                                | "receiver_device_id"
                                | "receipt_id"
                                | "server_id"
                        )
                    })
                    .map(|name| format!("'{name}',{source}.\"{name}\""))
                    .collect::<Vec<_>>()
                    .join(",");
                let keys = if fields.is_empty() {
                    "'{}'".to_owned()
                } else {
                    format!("json_object({fields})")
                };
                self.connection.execute_batch(&format!(
                    "DROP TRIGGER IF EXISTS \"runtime_{quoted}_{operation}\""
                ))?;
                self.connection.execute_batch(&format!(
                    "CREATE TRIGGER IF NOT EXISTS \"runtime_{quoted}_{operation}\" AFTER {operation} ON \"{quoted}\" {guard}
                     BEGIN INSERT INTO runtime_outbox(table_name,change_kind,row_id,keys_json)
                     VALUES('{literal}','{operation}',{source}.rowid,{keys}); END;"
                ))?;
            }
        }
        Ok(())
    }

    fn remove_consent_bookkeeping_triggers(&self) -> Result<(), StorageError> {
        // Decision clocks and expiry bookkeeping are not domain projections. Existing domain
        // rows still generate their ordinary invalidations in the same transaction.
        for table in
            ["contact_request_decision", "contact_link_decision", "contact_message_fence_retention"]
        {
            for operation in ["insert", "update", "delete"] {
                self.connection.execute_batch(&format!(
                    "DROP TRIGGER IF EXISTS runtime_{table}_{operation}"
                ))?;
            }
        }
        Ok(())
    }
}

impl AccountDb {
    fn install_relationship_reporting(&self) -> Result<(), StorageError> {
        for table in ["friend_link_projection", "contact_link_decision", "contact_request_decision"]
        {
            for event in ["INSERT", "UPDATE", "DELETE"] {
                self.connection.execute_batch(&format!(
                    "CREATE TRIGGER IF NOT EXISTS relationship_dirty_{table}_{event} AFTER {event} ON {table} BEGIN
                     INSERT INTO runtime_actor_state(state_kind,state_json) VALUES('relationship/dirty',CAST('1' AS BLOB))
                     ON CONFLICT(state_kind) DO UPDATE SET state_json=CAST(CAST(state_json AS INTEGER)+1 AS BLOB);
                     END;"
                ))?;
            }
        }
        // Every reopened/restored account reconciles even if a backup carried an old ACK.
        self.connection
            .execute("DELETE FROM runtime_actor_state WHERE state_kind='relationship/ack'", [])?;
        Ok(())
    }

    /// Reconciles historical own-account sibling message projections whose authenticated
    /// `routed/generated-identity/<message_id>` (`$.author.accountAnchor` / `$.author.account_anchor`)
    /// or — strictly when no `routed/generated-identity/<message_id>` exists — identity-less
    /// `raw_inner_owner` (`source_anchor`) / self-owned `routed/own-sent-attestation/<id>/<id>`
    /// belongs to this account (`runtime_account_identity`), healing stale `is_own = 0` rows on
    /// warm databases without ever touching peer projections (including peer messages carrying
    /// sibling reaction attestations `routed/own-sent-attestation/<peer_msg>/<reaction_event>`).
    fn reconcile_own_sibling_message_projections(&self) -> Result<(), StorageError> {
        if self.principal_commitment.is_empty() {
            return Ok(());
        }
        self.connection.execute(
            "UPDATE direct_message_projection
                SET is_own = 1
              WHERE is_own = 0
                AND deleted = 0
                AND EXISTS (
                    SELECT 1
                      FROM runtime_account_identity
                     WHERE singleton = 1
                       AND principal_commitment = ?1
                       AND length(principal_commitment) > 0
                )
                AND (
                    EXISTS (
                        SELECT 1
                          FROM runtime_actor_state a
                         WHERE a.state_kind = 'routed/generated-identity/' || direct_message_projection.message_id
                           AND json_valid(CAST(a.state_json AS TEXT))
                           AND COALESCE(
                                   json_extract(CAST(a.state_json AS TEXT), '$.author.accountAnchor'),
                                   json_extract(CAST(a.state_json AS TEXT), '$.author.account_anchor')
                               ) = ?1
                    )
                    OR (
                        NOT EXISTS (
                            SELECT 1
                              FROM runtime_actor_state a
                             WHERE a.state_kind = 'routed/generated-identity/' || direct_message_projection.message_id
                        )
                        AND (
                            EXISTS (
                                SELECT 1
                                  FROM raw_inner_owner o
                                 WHERE o.owner_id = direct_message_projection.message_id
                                   AND o.source_anchor = ?1
                            )
                            OR EXISTS (
                                SELECT 1
                                  FROM raw_inner_copy c
                                 WHERE c.owner_id = direct_message_projection.message_id
                                   AND c.copy_id IN (
                                           'routed/own-sent-attestation/' || direct_message_projection.message_id || '/' || direct_message_projection.message_id,
                                           'routed/own-sent-attestation/' || direct_message_projection.message_id || '/' || direct_message_projection.message_id || '/inner'
                                       )
                            )
                        )
                    )
                )",
            params![self.principal_commitment],
        )?;
        Ok(())
    }

    /// Removes historical non-chat `routed/unsupported/` ghost rows (`KIND_RECEIPT = 6`,
    /// `KIND_TYPING = 7`, `KIND_CONTROL = 8` such as `CONTROL_A2I = 11`, `KIND_SELF_SYNC = 12`)
    /// that entered `direct_message_projection` without `runtime_message_content` (including warm-DB
    /// rows where `prepare_generated_identity` pre-populated `routed/generated-identity/`), while
    /// keeping retained `raw_inner_copy` rows and upgradeable chat/service unsupported candidates
    /// (`kind` 1..=5, 9..=11, >12) intact.
    fn reconcile_nonchat_unsupported_projections(&self) -> Result<(), StorageError> {
        let mut query = self.connection.prepare(
            "SELECT m.conversation_id, m.message_id, u.state_json
               FROM runtime_actor_state u
               JOIN direct_message_projection m
                 ON m.message_id = substr(u.state_kind, 20)
              WHERE u.state_kind >= 'routed/unsupported/'
                AND u.state_kind < 'routed/unsupported0'
                AND json_valid(CAST(u.state_json AS TEXT))
                AND json_extract(CAST(u.state_json AS TEXT), '$.kind') IN (6, 7, 8, 12)
                AND NOT EXISTS (
                    SELECT 1 FROM runtime_message_content c
                     WHERE c.message_id = m.message_id
                )",
        )?;
        let stale: Vec<(String, String, Vec<u8>)> = query
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut purged_cursors = Vec::new();
        for (conversation_id, message_id, state_bytes) in stale {
            let Ok(view) =
                serde_json::from_slice::<ramflux_protocol::message::UnsupportedView>(&state_bytes)
            else {
                continue;
            };
            if !matches!(view.kind, 6 | 7 | 8 | 12) {
                continue;
            }
            let marker = crate::conversation_helpers::load_stored_marker(
                &self.connection,
                &conversation_id,
                &message_id,
            )?;
            if !view.raw_handle.is_empty() {
                let handle_key = format!(
                    "routed/raw-handle/{}",
                    ramflux_protocol::encode_base64url(&view.raw_handle)
                );
                self.delete_ghost_actor_state_key(&handle_key)?;
            }
            for prefix in [
                "routed/unsupported/",
                "routed/generated-identity/",
                "routed/generated-order/",
                "routed/generated-display-hlc/",
            ] {
                self.delete_ghost_actor_state_key(&format!("{prefix}{message_id}"))?;
            }
            self.connection.execute(
                "DELETE FROM direct_message_projection WHERE message_id = ?1",
                params![message_id],
            )?;
            purged_cursors.push((conversation_id, message_id, marker));
        }
        for (conversation_id, message_id, marker) in purged_cursors {
            self.rewind_purged_ghost_cursor(&conversation_id, &message_id, marker.as_ref())?;
        }
        Ok(())
    }

    fn delete_ghost_actor_state_key(&self, state_key: &str) -> Result<(), StorageError> {
        self.connection.execute(
            "DELETE FROM message_copy_binding WHERE copy_id = ?1",
            params![format!("actor:{state_key}")],
        )?;
        self.connection.execute(
            "DELETE FROM message_footprint WHERE kind = 'actor' AND locator = ?1",
            params![state_key],
        )?;
        self.connection
            .execute("DELETE FROM runtime_actor_state WHERE state_kind = ?1", params![state_key])?;
        Ok(())
    }

    fn rewind_purged_ghost_cursor(
        &self,
        conversation_id: &str,
        message_id: &str,
        marker: Option<&crate::conversation_helpers::StoredMarker>,
    ) -> Result<(), StorageError> {
        let referenced_by_cursor: bool = self.connection.query_row(
            "SELECT EXISTS(
                        SELECT 1 FROM conversation_read_state
                         WHERE conversation_id = ?1 AND read_through_message_id = ?2
                    )
                    OR EXISTS(
                        SELECT 1 FROM conversation_delivery_state
                         WHERE conversation_id = ?1 AND delivered_through_message_id = ?2
                    )",
            params![conversation_id, message_id],
            |row| row.get(0),
        )?;
        if referenced_by_cursor {
            let replacement = match marker {
                Some(ghost_marker) => crate::conversation_helpers::load_visible_rows_descending(
                    &self.connection,
                    conversation_id,
                    i64::MIN,
                )?
                .into_iter()
                .find(|row| {
                    crate::conversation_helpers::row_is_at_or_before_marker(row, ghost_marker)
                })
                .map_or_else(String::new, |row| row.message_id),
                None => String::new(),
            };
            self.connection.execute(
                "UPDATE conversation_read_state
                    SET read_through_message_id = ?1
                  WHERE conversation_id = ?2 AND read_through_message_id = ?3",
                params![replacement, conversation_id, message_id],
            )?;
            self.connection.execute(
                "UPDATE conversation_delivery_state
                    SET delivered_through_message_id = ?1
                  WHERE conversation_id = ?2 AND delivered_through_message_id = ?3",
                params![replacement, conversation_id, message_id],
            )?;
        }
        self.connection.execute(
            "DELETE FROM conversation_unread_marker
              WHERE conversation_id = ?1 AND message_id = ?2",
            params![conversation_id, message_id],
        )?;
        self.connection.execute(
            "DELETE FROM message_footprint
              WHERE message_id = ?1 AND kind != 'raw_inner'",
            params![message_id],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        AccountDb, AccountDbKey, AccountIndex, DirectMessageWrite, MessageMetadata,
        RawInnerCopyKind, RawInnerCopyWrite, StorageError,
    };
    use ramflux_protocol::message::{EventIdentity, QualifiedDevice, identity};

    fn test_event_identity(
        conversation_id: &str,
        account_anchor: &str,
        device_id: &str,
        device_sequence: u64,
        hlc_ms: u64,
    ) -> Result<(String, EventIdentity), Box<dyn std::error::Error>> {
        let author = QualifiedDevice {
            account_anchor: account_anchor.to_owned(),
            device_id: device_id.to_owned(),
            device_epoch: 1,
        };
        let raw_id = identity::derive(&author, conversation_id, device_sequence)?;
        let message_id = ramflux_protocol::encode_base64url(raw_id);
        let event = EventIdentity {
            id: raw_id.to_vec(),
            conversation_id: conversation_id.to_owned(),
            author: Some(author),
            device_sequence,
            hlc: hlc_ms << 16,
        };
        Ok((message_id, event))
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn reopen_self_heals_own_sibling_projections_without_touching_peer_or_spoofed_rows()
    -> Result<(), Box<dyn std::error::Error>> {
        let root_dir = crate::tests::temp_root("reopen-self-heal-own-sibling-projections");
        let index = AccountIndex::open(&root_dir)?;
        let own_identity = ramflux_crypto::create_identity_root("human-8dev", [0x51; 32]);
        let peer_identity = ramflux_crypto::create_identity_root("qa-bot-r4", [0x62; 32]);
        let reader = ramflux_crypto::RootQualifiedDeviceRef::for_owned_account_device(
            &own_identity,
            "oppo-cph2701",
        )?;
        let peer_device = ramflux_crypto::RootQualifiedDeviceRef::for_owned_account_device(
            &peer_identity,
            "bot-host-1",
        )?;
        let own_anchor = reader.root_commitment().to_owned();
        let peer_anchor = peer_device.root_commitment().to_owned();

        index.create_account("acct", &own_anchor)?;
        let key = AccountDbKey::derive("acct", b"warm-db-reconcile-secret");
        let conversation_id = "dm-qa-bot-r4";
        let (peer_msg_1, peer_event_1) =
            test_event_identity(conversation_id, &peer_anchor, "bot-host-1", 1, 10)?;
        let (peer_spoofed_msg, peer_spoofed_event) =
            test_event_identity(conversation_id, &peer_anchor, "bot-host-1", 2, 20)?;
        let (own_task_msg, own_task_event) =
            test_event_identity(conversation_id, &own_anchor, "qa-desktop-5", 3, 30)?;

        {
            let db = AccountDb::open(&index, "acct", &key)?;
            // 1. Peer message at t=10 (legitimate unread before read cursor).
            db.import_direct_message_projection(DirectMessageWrite {
                conversation_id,
                message_id: &peer_msg_1,
                sender_id: "principal-qa-bot-r4",
                encrypted_body: b"",
                metadata: &MessageMetadata::default(),
                created_at: 10,
            })?;
            db.persist_message_actor_state(
                &peer_msg_1,
                &format!("routed/generated-identity/{peer_msg_1}"),
                &peer_event_1,
            )?;
            // Negative control: own sibling device reacted to `peer_msg_1`,
            // binding an `OwnSentAttestation` raw copy with `owner_id = peer_msg_1` and
            // `verified_source_anchor = own_anchor` (`copy_id = routed/own-sent-attestation/<peer>/<reaction>`).
            // Reopening `AccountDb` must NEVER flip `peer_msg_1` to `is_own = 1`!
            db.write_transaction(|| {
                db.put_unsupported_raw_copy(RawInnerCopyWrite {
                    owner_id: &peer_msg_1,
                    verified_source_anchor: &own_anchor,
                    copy_id: &format!("routed/own-sent-attestation/{peer_msg_1}/reaction-event-1"),
                    kind: RawInnerCopyKind::SupportedOwnAttestation,
                    bytes: b"{\"reaction\":\"thumbs_up\"}",
                    bounded_metadata: b"{}",
                })
            })?;

            // 2. Negative control: peer message at t=20 whose outer sender_id string matches
            // own_anchor, while authenticated generated identity author belongs to peer_anchor.
            db.import_direct_message_projection(DirectMessageWrite {
                conversation_id,
                message_id: &peer_spoofed_msg,
                sender_id: &own_anchor,
                encrypted_body: b"",
                metadata: &MessageMetadata::default(),
                created_at: 20,
            })?;
            db.persist_message_actor_state(
                &peer_spoofed_msg,
                &format!("routed/generated-identity/{peer_spoofed_msg}"),
                &peer_spoofed_event,
            )?;

            // Mark conversation read through t=20 (all peer messages read).
            db.mark_read(conversation_id, &reader, &peer_spoofed_msg)?;

            // 3. Historical pre-fix sibling future-layer chat unsupported frame at t=30:
            // sender_id is principal_id (!= own_anchor), is_own was left at 0, generated identity
            // has own_anchor, and routed/unsupported carries chat kind=1 so it inflates unread
            // until warm-DB self-healing marks it `is_own = 1`.
            db.import_direct_message_projection(DirectMessageWrite {
                conversation_id,
                message_id: &own_task_msg,
                sender_id: "principal-human-8dev",
                encrypted_body: b"",
                metadata: &MessageMetadata::default(),
                created_at: 30,
            })?;
            db.persist_message_actor_state(
                &own_task_msg,
                &format!("routed/generated-identity/{own_task_msg}"),
                &own_task_event,
            )?;
            db.persist_message_actor_state(
                &own_task_msg,
                &format!("routed/unsupported/{own_task_msg}"),
                &ramflux_protocol::message::UnsupportedView {
                    layer: 99,
                    kind: 1,
                    raw_digest: vec![0x33; 32],
                    raw_length: 12,
                    raw_handle: Vec::new(),
                    reason: "higher_layer".into(),
                },
            )?;

            // 4. Historical pre-fix identity-less sibling unsupported raw copy at t=40:
            // raw_inner_owner records verified_source_anchor = own_anchor, is_own was left at 0.
            db.write_transaction(|| {
                db.put_unsupported_raw_copy(RawInnerCopyWrite {
                    owner_id: "msg-own-sibling-raw-only",
                    verified_source_anchor: &own_anchor,
                    copy_id: "copy-own-sibling-raw-only",
                    kind: RawInnerCopyKind::OuterInner,
                    bytes: b"\x08\x01",
                    bounded_metadata: b"{}",
                })?;
                db.import_direct_message_projection(DirectMessageWrite {
                    conversation_id,
                    message_id: "msg-own-sibling-raw-only",
                    sender_id: "principal-human-8dev",
                    encrypted_body: b"",
                    metadata: &MessageMetadata::default(),
                    created_at: 40,
                })
            })?;

            // 5. Negative control: identity-less peer unsupported raw copy at t=50.
            db.write_transaction(|| {
                db.put_unsupported_raw_copy(RawInnerCopyWrite {
                    owner_id: "msg-peer-raw-only",
                    verified_source_anchor: &peer_anchor,
                    copy_id: "copy-peer-raw-only",
                    kind: RawInnerCopyKind::OuterInner,
                    bytes: b"\x08\x02",
                    bounded_metadata: b"{}",
                })?;
                db.import_direct_message_projection(DirectMessageWrite {
                    conversation_id,
                    message_id: "msg-peer-raw-only",
                    sender_id: "principal-qa-bot-r4",
                    encrypted_body: b"",
                    metadata: &MessageMetadata::default(),
                    created_at: 50,
                })
            })?;

            // Precondition before reopen: both unhealed own-sibling rows + the t=50 peer row
            // appear unread after the t=20 cursor (total = 3).
            assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 3);
        }

        // Reopen the encrypted AccountDb in a fresh handle: self-heal runs automatically.
        let reopened = AccountDb::open(&index, "acct", &key)?;
        assert!(
            reopened.direct_message_by_id(&own_task_msg)?.ok_or("missing own task row")?.is_own,
            "own sibling unsupported task row with generated identity must heal to is_own = true"
        );
        assert!(
            reopened
                .direct_message_by_id("msg-own-sibling-raw-only")?
                .ok_or("missing own raw-only row")?
                .is_own,
            "own sibling identity-less unsupported row with raw_inner_owner must heal to is_own = true"
        );
        assert!(
            !reopened.direct_message_by_id(&peer_msg_1)?.ok_or("missing peer-1 row")?.is_own,
            "negative control: peer row must remain is_own = false"
        );
        assert!(
            !reopened
                .direct_message_by_id(&peer_spoofed_msg)?
                .ok_or("missing spoofed peer row")?
                .is_own,
            "negative control: peer row with spoofed sender_id == own_anchor must remain is_own = false"
        );
        assert!(
            !reopened
                .direct_message_by_id("msg-peer-raw-only")?
                .ok_or("missing peer raw-only row")?
                .is_own,
            "negative control: peer raw-only row must remain is_own = false"
        );

        // Only the genuine t=50 peer row remains unread; both t=30 and t=40 own-sibling rows
        // no longer contribute to unread!
        assert_eq!(reopened.client_conversation_totals(Some(&reader))?.unread, 1);
        assert!(
            matches!(
                reopened.mark_generated_message_owned("msg-peer-raw-only", &reader),
                Err(StorageError::AuthorizationRejected)
            ),
            "negative control: mark_generated_message_owned must reject peer raw_inner_owner"
        );
        assert!(
            matches!(
                reopened.mark_generated_message_owned("msg-own-sibling-raw-only", &peer_device),
                Err(StorageError::AuthorizationRejected)
            ),
            "negative control: mark_generated_message_owned must reject foreign caller identity"
        );

        // Also verify live mark_generated_message_owned on a fresh identity-less own raw copy.
        reopened.write_transaction(|| {
            reopened.put_unsupported_raw_copy(RawInnerCopyWrite {
                owner_id: "msg-live-own-raw",
                verified_source_anchor: &own_anchor,
                copy_id: "copy-live-own-raw",
                kind: RawInnerCopyKind::OuterInner,
                bytes: b"\x08\x03",
                bounded_metadata: b"{}",
            })?;
            reopened.import_direct_message_projection(DirectMessageWrite {
                conversation_id,
                message_id: "msg-live-own-raw",
                sender_id: "principal-human-8dev",
                encrypted_body: b"",
                metadata: &MessageMetadata::default(),
                created_at: 60,
            })?;
            reopened.mark_generated_message_owned("msg-live-own-raw", &reader)
        })?;
        assert!(
            reopened
                .direct_message_by_id("msg-live-own-raw")?
                .ok_or("missing live own raw row")?
                .is_own
        );
        // Remove the t=50 peer raw-only row via local delete; now the read cursor remains at
        // t=20 (`peer_spoofed_msg`), while `own_task_msg` (t=30), `msg-own-sibling-raw-only`
        // (t=40), and `msg-live-own-raw` (t=60) are ALL after t=20 and ALL own-account -> unread=0!
        reopened.delete_direct_message(
            conversation_id,
            "msg-peer-raw-only",
            "local",
            &ramflux_protocol::encode_base64url([0x99; 32]),
        )?;
        assert_eq!(
            reopened.client_conversation_totals(Some(&reader))?.unread,
            0,
            "own sibling rows after read cursor must contribute 0 unread"
        );
        assert_eq!(
            reopened.client_conversation_metadata(conversation_id, Some(&reader))?["unread_count"],
            0
        );
        assert!(
            !reopened.conversation_projection(conversation_id, Some(&reader))?.is_unread,
            "conversation_projection.is_unread must also be false when only own-sibling rows follow read cursor"
        );
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn reopen_purges_identityless_peer_control_unsupported_projection_while_keeping_raw_copy_and_real_chat()
    -> Result<(), Box<dyn std::error::Error>> {
        let root_dir = crate::tests::temp_root("reopen-purges-peer-control-unsupported");
        let index = AccountIndex::open(&root_dir)?;
        let own_identity = ramflux_crypto::create_identity_root("human-oppo", [0x71; 32]);
        let peer_identity = ramflux_crypto::create_identity_root("qa-bot-r4", [0x82; 32]);
        let reader = ramflux_crypto::RootQualifiedDeviceRef::for_owned_account_device(
            &own_identity,
            "oppo-cph2701",
        )?;
        let peer_device = ramflux_crypto::RootQualifiedDeviceRef::for_owned_account_device(
            &peer_identity,
            "bot-host-1",
        )?;
        let own_anchor = reader.root_commitment().to_owned();
        let peer_anchor = peer_device.root_commitment().to_owned();

        index.create_account("acct", &own_anchor)?;
        let key = AccountDbKey::derive("acct", b"warm-db-peer-control-secret");
        let conversation_id = "dm-qa-bot-r4";
        let (chat_msg_id, chat_identity) =
            test_event_identity(conversation_id, &peer_anchor, "bot-host-1", 1, 100)?;
        let (future_chat_id, future_chat_identity) =
            test_event_identity(conversation_id, &peer_anchor, "bot-host-1", 2, 300)?;

        {
            let db = AccountDb::open(&index, "acct", &key)?;
            // 1. Real peer chat message at t=100, already read by OPPO.
            db.import_direct_message_projection(DirectMessageWrite {
                conversation_id,
                message_id: &chat_msg_id,
                sender_id: "principal-qa-bot-r4",
                encrypted_body: b"",
                metadata: &MessageMetadata::default(),
                created_at: 100,
            })?;
            db.persist_message_actor_state(
                &chat_msg_id,
                &format!("routed/generated-identity/{chat_msg_id}"),
                &chat_identity,
            )?;
            db.mark_read(conversation_id, &reader, &chat_msg_id)?;

            // 2. Historical ghost row from peer KIND_CONTROL=8 (CONTROL_A2I=11) at t=200:
            // empty encrypted_body, no generated-identity, no runtime_message_content, has routed/unsupported/.
            let (ghost_id, ghost_identity) = test_event_identity(
                conversation_id,
                &peer_anchor,
                "qa-bot-r4-host",
                0x8000_0000_0000_01d7,
                200_000,
            )?;
            db.write_transaction(|| {
                db.put_unsupported_raw_copy(RawInnerCopyWrite {
                    owner_id: &ghost_id,
                    verified_source_anchor: &peer_anchor,
                    copy_id: "copy-ghost-peer-control-a2i",
                    kind: RawInnerCopyKind::OuterInner,
                    bytes: b"\x08\x0b",
                    bounded_metadata: b"{}",
                })
            })?;
            let raw_handle = vec![0x42_u8; 16];
            let ghost_view = ramflux_protocol::message::UnsupportedView {
                layer: 1,
                kind: 8,
                raw_digest: vec![0x11; 32],
                raw_length: 2,
                raw_handle: raw_handle.clone(),
                reason: "unsupported".into(),
            };
            db.persist_message_actor_state(
                &ghost_id,
                &format!("routed/generated-identity/{ghost_id}"),
                &ghost_identity,
            )?;
            db.persist_message_actor_state(
                &ghost_id,
                &format!("routed/raw-handle/{}", ramflux_protocol::encode_base64url(&raw_handle)),
                &"copy-ghost-peer-control-a2i",
            )?;
            db.persist_message_actor_state(
                &ghost_id,
                &format!("routed/unsupported/{ghost_id}"),
                &ghost_view,
            )?;
            db.import_direct_message_projection(DirectMessageWrite {
                conversation_id,
                message_id: &ghost_id,
                sender_id: "principal-qa-bot-r4",
                encrypted_body: b"wire-control-ciphertext",
                metadata: &MessageMetadata::default(),
                created_at: 200,
            })?;

            // Query-layer defense-in-depth must ALREADY hide the control ghost row (even with
            // pre-populated generated-identity & non-empty encrypted_body) before reopen!
            assert_eq!(db.client_conversation_totals(Some(&reader))?.unread, 0);
            assert_eq!(
                db.client_conversation_metadata(conversation_id, Some(&reader))?["unread_count"],
                0
            );
            assert!(!db.conversation_projection(conversation_id, Some(&reader))?.is_unread);
            assert_eq!(
                db.latest_visible_message(conversation_id)?,
                Some((chat_msg_id.clone(), 100)),
                "control ghost row must not clobber last chat preview"
            );
            // Simulate warm-DB state where an earlier client had advanced read_through onto ghost_id.
            db.mark_read(conversation_id, &reader, &ghost_id)?;
        }

        let (ghost_check_id, _) = test_event_identity(
            conversation_id,
            &peer_anchor,
            "qa-bot-r4-host",
            0x8000_0000_0000_01d7,
            200_000,
        )?;
        // Reopen warm DB: ghost projection + unsupported view + generated-identity + raw-handle
        // are purged, read_through_message_id rewinds cleanly onto chat_msg_id (never wedging
        // mark_read or exploding historical chat rows back to unread), and raw_inner_copy remains!
        let reopened = AccountDb::open(&index, "acct", &key)?;
        assert!(reopened.direct_message_by_id(&ghost_check_id)?.is_none());
        assert!(!reopened.actor_state_exists(&format!("routed/unsupported/{ghost_check_id}"))?);
        assert!(
            !reopened.actor_state_exists(&format!("routed/generated-identity/{ghost_check_id}"))?
        );
        assert_eq!(
            reopened
                .conversation_projection(conversation_id, Some(&reader))?
                .read_through_message_id,
            Some(chat_msg_id.clone()),
            "purging identity-bearing ghost row must rewind read_through_message_id onto latest <= marker"
        );
        assert!(
            reopened.raw_inner_copy("copy-ghost-peer-control-a2i")?.is_some(),
            "retained raw_inner_copy evidence must remain intact"
        );
        assert!(reopened.direct_message_by_id(&chat_msg_id)?.is_some());
        assert_eq!(reopened.client_conversation_totals(Some(&reader))?.unread, 0);
        assert_eq!(
            reopened.latest_visible_message(conversation_id)?,
            Some((chat_msg_id.clone(), 100))
        );

        // Negative control: a genuine future unsupported chat message WITH `routed/generated-identity/`
        // at t=300 MUST remain visible, increment unread to 1, and be clearable via mark_read!
        let future_view = ramflux_protocol::message::UnsupportedView {
            layer: 99,
            kind: 1,
            raw_digest: vec![0x22; 32],
            raw_length: 4,
            raw_handle: vec![0x33; 16],
            reason: "higher_layer".into(),
        };
        reopened.persist_message_actor_state(
            &future_chat_id,
            &format!("routed/generated-identity/{future_chat_id}"),
            &future_chat_identity,
        )?;
        reopened.persist_message_actor_state(
            &future_chat_id,
            &format!("routed/unsupported/{future_chat_id}"),
            &future_view,
        )?;
        reopened.import_direct_message_projection(DirectMessageWrite {
            conversation_id,
            message_id: &future_chat_id,
            sender_id: "principal-qa-bot-r4",
            encrypted_body: b"",
            metadata: &MessageMetadata::default(),
            created_at: 300,
        })?;
        assert_eq!(reopened.client_conversation_totals(Some(&reader))?.unread, 1);
        assert_eq!(reopened.generated_message_identities(conversation_id)?.len(), 2);
        drop(reopened);

        let reopened_again = AccountDb::open(&index, "acct", &key)?;
        assert!(
            reopened_again.direct_message_by_id(&future_chat_id)?.is_some(),
            "negative control: identity-bearing unsupported chat message must survive reopen"
        );
        assert_eq!(reopened_again.client_conversation_totals(Some(&reader))?.unread, 1);
        reopened_again.mark_read(conversation_id, &reader, &future_chat_id)?;
        assert_eq!(reopened_again.client_conversation_totals(Some(&reader))?.unread, 0);
        Ok(())
    }
}
