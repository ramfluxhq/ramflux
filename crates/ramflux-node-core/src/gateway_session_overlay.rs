// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Current-format session/token rows and bounded expiry cleanup, independent of admission.
use super::{GatewayRedbStore, GatewayState};
use crate::{
    GatewayFrame, GatewayResumeTokenMetadata, GatewaySession, NodeCoreError,
    serialize_snapshot_value,
};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const GATEWAY_PURGE_SESSIONS_PATH: &str = "/internal/account-delete/purge-sessions";
pub const MAX_GATEWAY_PURGE_SESSIONS_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayPurgeSessionsRequest {
    #[serde(default)]
    pub anchors: Vec<String>,
    #[serde(default)]
    pub device_delivery_ids: Vec<String>,
    pub reason: String,
    #[serde(default)]
    pub forwarded: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayPurgeSessionsResponse {
    pub closed_sessions: usize,
    pub purged_sessions: usize,
}

fn gateway_target_matches(
    target: &str,
    anchors: &BTreeSet<&str>,
    devices: &BTreeSet<&str>,
) -> bool {
    if devices.contains(target) || anchors.contains(target) {
        return true;
    }
    ramflux_protocol::parse_qualified_device_id(target)
        .ok()
        .flatten()
        .is_some_and(|(root, _)| anchors.contains(root.as_str()))
}

const SESSIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("gateway_sessions_v2");
const TOKENS: TableDefinition<&str, &[u8]> = TableDefinition::new("gateway_resume_tokens_v2");
const FRAMES: TableDefinition<&str, &[u8]> = TableDefinition::new("gateway_frames_v2");
const SESSION_EXPIRY: TableDefinition<(u64, &str), u8> =
    TableDefinition::new("gateway_session_expiry_v2");
const TOKEN_EXPIRY: TableDefinition<(u64, &str), u8> =
    TableDefinition::new("gateway_resume_expiry_v2");

/// One bounded session and optional resume-token publication.
#[derive(Clone)]
pub struct GatewaySessionCheckpoint {
    session: GatewaySession,
    token: Option<GatewayResumeTokenMetadata>,
}

impl GatewayState {
    /// Copy one session and token under the state lock, after acquiring the store writer gate.
    /// # Errors
    /// Rejects missing session/token bindings.
    pub fn session_checkpoint(
        &self,
        session: &str,
        token_hash: Option<&str>,
    ) -> Result<GatewaySessionCheckpoint, NodeCoreError> {
        let session = self
            .sessions_by_id
            .get(session)
            .ok_or_else(|| NodeCoreError::ItestHttp("missing auth session".into()))?
            .clone();
        let token = token_hash
            .map(|hash| {
                self.resume_token_index_by_hash
                    .get(hash)
                    .cloned()
                    .ok_or_else(|| NodeCoreError::ItestHttp("missing auth resume token".into()))
            })
            .transpose()?;
        Ok(GatewaySessionCheckpoint { session, token })
    }

    /// Purge all in-memory sessions, resume tokens, and buffered frames matching `anchors` or
    /// `device_delivery_ids`.
    pub fn purge_targets(&mut self, anchors: &[String], device_delivery_ids: &[String]) -> usize {
        let anchor_set: BTreeSet<&str> = anchors.iter().map(String::as_str).collect();
        let device_set: BTreeSet<&str> = device_delivery_ids.iter().map(String::as_str).collect();
        if anchor_set.is_empty() && device_set.is_empty() {
            return 0;
        }
        let mut removed_sessions = BTreeSet::new();
        self.sessions_by_id.retain(|session_id, session| {
            let matched =
                gateway_target_matches(&session.target_delivery_id, &anchor_set, &device_set);
            if matched {
                removed_sessions.insert(session_id.clone());
            }
            !matched
        });
        for session_id in &removed_sessions {
            self.frames_by_session.remove(session_id);
        }
        self.resume_token_index_by_hash.retain(|_, token| {
            !removed_sessions.contains(&token.session_id)
                && !gateway_target_matches(&token.target_delivery_id, &anchor_set, &device_set)
        });
        removed_sessions.len()
    }
}

impl GatewayRedbStore {
    /// Persist one selected session/token pair. Gateway callers use a writer guard before capture.
    /// # Errors
    /// Returns binding, serialization or storage errors.
    pub fn save_authenticated_session(
        &self,
        state: &GatewayState,
        session: &str,
        token_hash: &str,
    ) -> Result<(), NodeCoreError> {
        let writer = self.write_guard()?;
        let checkpoint = state.session_checkpoint(session, Some(token_hash))?;
        writer.save_session_checkpoint(&checkpoint)
    }

    pub(super) fn save_session_checkpoint_unlocked(
        &self,
        checkpoint: &GatewaySessionCheckpoint,
    ) -> Result<(), NodeCoreError> {
        let session_bytes = serialize_snapshot_value(&checkpoint.session)?;
        let token_bytes = checkpoint.token.as_ref().map(serialize_snapshot_value).transpose()?;
        let write = self.db.begin_write().map_err(redb_error)?;
        {
            let mut sessions = write.open_table(SESSIONS).map_err(redb_error)?;
            let mut index = write.open_table(SESSION_EXPIRY).map_err(redb_error)?;
            if let Some(old) =
                sessions.get(checkpoint.session.session_id.as_str()).map_err(redb_error)?
            {
                let old: GatewaySession = decode(old.value())?;
                index
                    .remove((old.last_heartbeat_at, old.session_id.as_str()))
                    .map_err(redb_error)?;
            }
            sessions
                .insert(checkpoint.session.session_id.as_str(), session_bytes.as_slice())
                .map_err(redb_error)?;
            index
                .insert(
                    (checkpoint.session.last_heartbeat_at, checkpoint.session.session_id.as_str()),
                    0,
                )
                .map_err(redb_error)?;
            if let (Some(token), Some(bytes)) = (&checkpoint.token, &token_bytes) {
                write
                    .open_table(TOKENS)
                    .map_err(redb_error)?
                    .insert(token.resume_token_hash.as_str(), bytes.as_slice())
                    .map_err(redb_error)?;
                write
                    .open_table(TOKEN_EXPIRY)
                    .map_err(redb_error)?
                    .insert((token.issued_at, token.resume_token_hash.as_str()), 0)
                    .map_err(redb_error)?;
            }
        }
        write.commit().map_err(redb_error)?;
        #[cfg(any(test, feature = "durability-test-hooks"))]
        self.record_incremental_commit();
        Ok(())
    }

    pub(super) fn save_full_gateway_entries(
        &self,
        entries: &[(&str, Vec<u8>)],
        state: &GatewayState,
    ) -> Result<(), NodeCoreError> {
        let sessions = state
            .sessions_by_id
            .iter()
            .map(|(key, value)| Ok((key.as_str(), serialize_snapshot_value(value)?)))
            .collect::<Result<Vec<_>, NodeCoreError>>()?;
        let tokens = state
            .resume_token_index_by_hash
            .iter()
            .map(|(key, value)| Ok((key.as_str(), serialize_snapshot_value(value)?)))
            .collect::<Result<Vec<_>, NodeCoreError>>()?;
        let frames = state
            .frames_by_session
            .iter()
            .map(|(key, value)| Ok((key.as_str(), serialize_snapshot_value(value)?)))
            .collect::<Result<Vec<_>, NodeCoreError>>()?;
        let write = self.db.begin_write().map_err(redb_error)?;
        {
            let mut table = write.open_table(crate::GATEWAY_STATE_TABLE).map_err(redb_error)?;
            for (key, bytes) in entries {
                table.insert(*key, bytes.as_slice()).map_err(redb_error)?;
            }
        }
        replace_rows(&write, SESSIONS, &sessions)?;
        replace_rows(&write, TOKENS, &tokens)?;
        replace_rows(&write, FRAMES, &frames)?;
        {
            let mut session_index = write.open_table(SESSION_EXPIRY).map_err(redb_error)?;
            session_index.retain(|_, _| false).map_err(redb_error)?;
            for session in state.sessions_by_id.values() {
                session_index
                    .insert((session.last_heartbeat_at, session.session_id.as_str()), 0)
                    .map_err(redb_error)?;
            }
            let mut token_index = write.open_table(TOKEN_EXPIRY).map_err(redb_error)?;
            token_index.retain(|_, _| false).map_err(redb_error)?;
            for token in state.resume_token_index_by_hash.values() {
                token_index
                    .insert((token.issued_at, token.resume_token_hash.as_str()), 0)
                    .map_err(redb_error)?;
            }
        }
        #[cfg(any(test, feature = "durability-test-hooks"))]
        self.before_admission_commit()?;
        write.commit().map_err(redb_error)?;
        #[cfg(any(test, feature = "durability-test-hooks"))]
        self.record_incremental_commit();
        Ok(())
    }

    pub(super) fn load_sessions(&self) -> Result<BTreeMap<String, GatewaySession>, NodeCoreError> {
        self.load_session_rows(SESSIONS)
    }
    pub(super) fn load_tokens(
        &self,
    ) -> Result<BTreeMap<String, GatewayResumeTokenMetadata>, NodeCoreError> {
        self.load_session_rows(TOKENS)
    }
    pub(super) fn load_frames(&self) -> Result<BTreeMap<String, Vec<GatewayFrame>>, NodeCoreError> {
        self.load_session_rows(FRAMES)
    }
    fn load_session_rows<T: serde::de::DeserializeOwned>(
        &self,
        definition: TableDefinition<&str, &[u8]>,
    ) -> Result<BTreeMap<String, T>, NodeCoreError> {
        let read = self.db.begin_read().map_err(redb_error)?;
        let table = read.open_table(definition).map_err(redb_error)?;
        table
            .iter()
            .map_err(redb_error)?
            .map(|row| {
                let (key, value) = row.map_err(redb_error)?;
                Ok((key.value().to_owned(), decode(value.value())?))
            })
            .collect()
    }

    pub(super) fn prune_session_rows_unlocked(
        &self,
        now: u64,
        window: u64,
    ) -> Result<(), NodeCoreError> {
        let write = self.db.begin_write().map_err(redb_error)?;
        for (definition, index_definition, session_rows) in
            [(SESSIONS, SESSION_EXPIRY, true), (TOKENS, TOKEN_EXPIRY, false)]
        {
            let mut rows = write.open_table(definition).map_err(redb_error)?;
            let mut index = write.open_table(index_definition).map_err(redb_error)?;
            let expired = index
                .iter()
                .map_err(redb_error)?
                .take(64)
                .map(|row| {
                    row.map(|(key, _)| {
                        let (at, key) = key.value();
                        (at, key.to_owned())
                    })
                    .map_err(redb_error)
                })
                .collect::<Result<Vec<_>, _>>()?;
            for (at, key) in expired {
                if now.saturating_sub(at) <= window {
                    break;
                }
                rows.remove(key.as_str()).map_err(redb_error)?;
                index.remove((at, key.as_str())).map_err(redb_error)?;
                if session_rows {
                    write
                        .open_table(FRAMES)
                        .map_err(redb_error)?
                        .remove(key.as_str())
                        .map_err(redb_error)?;
                }
            }
        }
        write.commit().map_err(redb_error)?;
        Ok(())
    }

    /// Durably delete all persisted gateway sessions, resume tokens, buffered frames, expiry
    /// indexes, and call-intent rows matching `anchors` or `device_delivery_ids`.
    ///
    /// # Errors
    /// Returns writer-admission, decode, or redb transaction errors.
    pub fn purge_targets(
        &self,
        anchors: &[String],
        device_delivery_ids: &[String],
    ) -> Result<usize, NodeCoreError> {
        if anchors.len() > 256 || device_delivery_ids.len() > 256 {
            return Err(NodeCoreError::PayloadTooLarge);
        }
        let anchor_set: BTreeSet<&str> = anchors.iter().map(String::as_str).collect();
        let device_set: BTreeSet<&str> = device_delivery_ids.iter().map(String::as_str).collect();
        if anchor_set.is_empty() && device_set.is_empty() {
            return Ok(0);
        }
        let _writer = self.write_guard()?;
        let write = self.db.begin_write().map_err(redb_error)?;
        let mut removed_sessions = BTreeSet::new();
        {
            if let Ok(mut sessions) = write.open_table(SESSIONS) {
                let mut to_remove = Vec::new();
                for entry in sessions.iter().map_err(redb_error)? {
                    let (key, value) = entry.map_err(redb_error)?;
                    let session: GatewaySession = decode(value.value())?;
                    if gateway_target_matches(&session.target_delivery_id, &anchor_set, &device_set)
                    {
                        to_remove.push((key.value().to_owned(), session.last_heartbeat_at));
                    }
                }
                let mut expiry = write.open_table(SESSION_EXPIRY).map_err(redb_error)?;
                for (session_id, heartbeat) in to_remove {
                    sessions.remove(session_id.as_str()).map_err(redb_error)?;
                    expiry.remove((heartbeat, session_id.as_str())).map_err(redb_error)?;
                    removed_sessions.insert(session_id);
                }
            }
            if let Ok(mut frames) = write.open_table(FRAMES) {
                for session_id in &removed_sessions {
                    frames.remove(session_id.as_str()).map_err(redb_error)?;
                }
            }
            if let Ok(mut tokens) = write.open_table(TOKENS) {
                let mut to_remove = Vec::new();
                for entry in tokens.iter().map_err(redb_error)? {
                    let (key, value) = entry.map_err(redb_error)?;
                    let token: GatewayResumeTokenMetadata = decode(value.value())?;
                    if removed_sessions.contains(&token.session_id)
                        || gateway_target_matches(
                            &token.target_delivery_id,
                            &anchor_set,
                            &device_set,
                        )
                    {
                        to_remove.push((key.value().to_owned(), token.issued_at));
                    }
                }
                let mut expiry = write.open_table(TOKEN_EXPIRY).map_err(redb_error)?;
                for (hash, issued_at) in to_remove {
                    tokens.remove(hash.as_str()).map_err(redb_error)?;
                    expiry.remove((issued_at, hash.as_str())).map_err(redb_error)?;
                }
            }
        }
        self.purge_call_intents_in_tx(&write, &anchor_set, &device_set)?;
        write.commit().map_err(redb_error)?;
        Ok(removed_sessions.len())
    }
}

pub(super) fn initialize_tables(write: &redb::WriteTransaction) -> Result<(), NodeCoreError> {
    for table in [SESSIONS, TOKENS, FRAMES] {
        write.open_table(table).map_err(redb_error)?;
    }
    write.open_table(SESSION_EXPIRY).map_err(redb_error)?;
    write.open_table(TOKEN_EXPIRY).map_err(redb_error)?;
    Ok(())
}
fn replace_rows(
    write: &redb::WriteTransaction,
    definition: TableDefinition<&str, &[u8]>,
    entries: &[(&str, Vec<u8>)],
) -> Result<(), NodeCoreError> {
    let mut table = write.open_table(definition).map_err(redb_error)?;
    table.retain(|_, _| false).map_err(redb_error)?;
    for (key, value) in entries {
        table.insert(*key, value.as_slice()).map_err(redb_error)?;
    }
    Ok(())
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, NodeCoreError> {
    serde_json::from_slice(bytes).map_err(|error| NodeCoreError::ItestJson(error.to_string()))
}
fn redb_error(error: impl std::fmt::Display) -> NodeCoreError {
    NodeCoreError::Redb(error.to_string())
}
