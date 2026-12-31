// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Device-local group rows in `mls_kv`. Seeds stay in the account database.

use ramflux_storage::{MlsKvParam, MlsKvStore, MlsKvWrite};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cell::RefCell;

use super::host::{fail, storage_err};
use crate::SdkError;

const GROUP: &str = "rf/lg/group";
const INVITE: &str = "rf/lg/invite";
const OUTBOX: &str = "rf/lg/outbox";
const HISTORY: &str = "rf/lg/history";
const HISTORY_MAX_SEQ: &str = "rf/lg/history-max-seq";
const PURGED_SEQ: &str = "rf/lg/purged-seq";
const PENDING: &str = "rf/lg/pending";
const JOIN_SK: &str = "rf/lg/join_sk";
const TOKENS: &str = "rf/lg/tokens";
const OPEN_GRANT: &str = "rf/lg/open_grant";
const PRIVACY_U: &str = "rf/lg/privacy_u";
pub(crate) const INDEX: &str = "rf/lg/index";
pub(crate) const ROSTER: &str = "rf/lg/roster";
pub(crate) const ROUTE: &str = "rf/lg/route";
pub(crate) const PUSH: &str = "rf/lg/push";
pub(crate) const FAN: &str = "rf/lg/fan";
pub(crate) const SEND_OP: &str = "rf/lg/send_op";

const UPSERT: &str = "INSERT INTO mls_kv(label,key,value) VALUES(?1,?2,?3) \
    ON CONFLICT(label,key) DO UPDATE SET value=excluded.value";

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct GroupRow {
    pub group_id: [u8; 32],
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub host_node_id: String,
    pub approval: bool,
    pub created_at_ms: u64,
    pub joined_at_ms: u64,
    pub owner_seed: [u8; 32],
    pub owner_p: [u8; 32],
    pub authority_hash: [u8; 32],
    pub ban_set_hash: [u8; 32],
    pub dissolved_seq: Option<u64>,
    /// Current join key (HPKE public key of the group suite); `join_sk` is its 32-byte seed, or
    /// zero while this device does not hold it.
    pub join_pk: Vec<u8>,
    pub join_sk: [u8; 32],
    pub mention_key: [u8; 32],
    pub epoch: u64,
    pub log_seq: u64,
    pub applied_seq: u64,
    pub te: u32,
    pub floor_seq: u64,
    pub leaf_count: u32,
    pub own_leaf: u32,
    pub admin: bool,
    pub read_log_seq: u64,
    pub genesis: Vec<u8>,
    pub token_root_pk: [u8; 32],
    pub warnings: Vec<super::presentation::WarningRow>,
    #[serde(default)]
    pub open_per_day: u32,
    pub open_spent: u32,
    pub member: bool,
    pub removed: bool,
    pub last_commit_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct InviteRow {
    pub group_id: [u8; 32],
    pub invite_id: [u8; 16],
    pub invite_sk: [u8; 32],
    pub invite_pk: [u8; 32],
    pub max_uses: u32,
    pub expires_at: u64,
    pub link: String,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct OutboxRow {
    pub prepared_at_ms: u64,
    pub group_id: [u8; 32],
    pub epoch: u64,
    pub bytes: Vec<u8>,
    pub kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct HistoryRow {
    pub log_seq: Option<u64>,
    pub appended_at: Option<u64>,
    pub post_id: String,
    pub kind: String,
    pub body: String,
    pub author_p: String,
    pub author_anchor: String,
    pub is_me: bool,
    pub state: String,
    pub send: Option<Value>,
    pub attachments: Vec<GroupFileRef>,
    pub mentions: Vec<String>,
    #[serde(default)]
    pub reply_to: Option<String>,
    pub revision: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    pub edited_at: Option<u64>,
    pub reactions: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupFileRef {
    pub state: String,
    pub attachment_id: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub expires_at: u64,
    pub thumb: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub animated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_note: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waveform: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PendingRow {
    pub request_id: String,
    pub join_operations: Vec<String>,
    pub cancel_operations: Vec<String>,
    pub group_id: [u8; 32],
    pub host_node_id: String,
    pub reason: String,
    pub requested_at: u64,
    pub expires_at: u64,
    pub p: [u8; 32],
    pub seed: [u8; 32],
    pub key_package: Vec<u8>,
    pub link: String,
    pub mention_key: [u8; 32],
    pub request_nonce: [u8; 16],
    pub reply_hpke_sk: [u8; 32],
    pub request_hash: [u8; 32],
    pub submission: Vec<u8>,
    pub last_submit_ms: u64,
    pub phase: JoinPhase,
    pub cancel_id: Option<[u8; 16]>,
    pub cancel_bytes: Vec<u8>,
    pub desired_reason: Option<String>,
    pub verified_note_hash: Option<[u8; 32]>,
    pub verified_set_hash: Option<[u8; 32]>,
    pub verified_head_seq: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum JoinPhase {
    AwaitingResult,
    NoteVerified,
    CancelRequested,
    Reconciling,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RetiredJoinSk {
    pub join_pk: Vec<u8>,
    pub join_sk: [u8; 32],
    pub retired_at_ms: u64,
}

mod bytes64 {
    use serde::de::{self, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub(super) fn serialize<S: Serializer>(
        value: &[u8; 64],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(64)?;
        for byte in value {
            tuple.serialize_element(byte)?;
        }
        tuple.end()
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 64], D::Error> {
        struct Bytes;
        impl<'de> Visitor<'de> for Bytes {
            type Value = [u8; 64];

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("64 bytes")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 64];
                for (index, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(index, &self))?;
                }
                Ok(out)
            }
        }
        deserializer.deserialize_tuple(64, Bytes)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct TokenPart {
    pub te: u32,
    pub bucket: u8,
    pub input: [u8; 32],
    #[serde(with = "bytes64")]
    pub output: [u8; 64],
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct Wallet {
    pub te: u32,
    pub post: Vec<TokenPart>,
    pub commit: Vec<TokenPart>,
    pub open: Vec<TokenPart>,
    pub spent_post: u32,
    pub spent_commit: u32,
    pub day_start_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct PrivacyU {
    pub u_ms: u64,
    pub roll_appended_at_ms: u64,
    pub te: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RosterEntry {
    pub p: [u8; 32],
    pub anchor: String,
    #[serde(default)]
    pub self_name: Option<String>,
    pub role: u8,
    pub ai_flag: u8,
    pub mention_key: [u8; 32],
    #[serde(default)]
    pub devices: Vec<String>,
    #[serde(default)]
    pub leaf: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct LocalRoute {
    pub rt: [u8; 16],
    pub del_secret: [u8; 32],
    pub mode: u8,
    pub registered_day: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct FanStamp {
    pub last_post_ms: u64,
    pub pending: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct OpenGrant {
    pub leaf: [u8; 32],
    pub open_token: String,
    pub nonce: String,
}

impl OpenGrant {
    pub(super) fn frame(&self, group: &[u8; 32]) -> crate::gateway::GatewayClientFrame {
        crate::gateway::GatewayClientFrame::GroupOpen {
            group_id: super::host::b64(group),
            open_token: self.open_token.clone(),
            nonce: self.nonce.clone(),
        }
    }
}

pub(crate) struct Store {
    kv: MlsKvStore,
    overlay: Option<RefCell<Vec<MlsKvWrite>>>,
    owner: Option<String>,
}

impl Store {
    pub(crate) fn open(kv: MlsKvStore) -> Self {
        Self { kv, overlay: None, owner: None }
    }

    pub(crate) fn with_owner(kv: MlsKvStore, owner: String) -> Self {
        Self { kv, overlay: None, owner: Some(owner) }
    }

    pub(super) fn session_owner(&self) -> Result<&str, SdkError> {
        self.owner.as_deref().ok_or_else(|| fail("internal", "group session owner is missing"))
    }

    pub(crate) fn staging(&self) -> Self {
        Self {
            kv: self.kv.clone(),
            overlay: Some(RefCell::new(Vec::new())),
            owner: self.owner.clone(),
        }
    }

    /// Join an existing projection overlay, or commit these writes as one projection.
    pub(super) fn project<T>(
        &self,
        write: impl FnOnce(&Self) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        if self.overlay.is_some() {
            return write(self);
        }
        let pending = self.staging();
        let output = write(&pending)?;
        pending.commit_projection()?;
        Ok(output)
    }

    pub(super) fn commit_projection(&self) -> Result<(), SdkError> {
        self.kv
            .commit_batch(self.take_writes(), false, |_| Ok::<(), ramflux_mls::MlsKvError>(()))
            .map_err(|error| match error {
                ramflux_storage::MlsKvCommitError::Storage(error) => storage_err(error),
                ramflux_storage::MlsKvCommitError::Caller(error) => super::host::kv_err(error),
            })
    }

    pub(crate) fn take_writes(&self) -> Vec<MlsKvWrite> {
        self.overlay.as_ref().map_or_else(Vec::new, |rows| rows.borrow_mut().drain(..).collect())
    }

    pub(crate) fn commit_staged<T>(
        &self,
        mls: &ramflux_mls::Mls<crate::mls::SqlMlsKv>,
        group_id: &[u8; 32],
        staged: ramflux_mls::Staged<'_, crate::mls::SqlMlsKv, T>,
    ) -> Result<T, SdkError> {
        let writes = self.take_writes();
        let output = staged
            .commit(move |tx| {
                for write in writes {
                    let (sql, params) = match write {
                        MlsKvWrite::Put { label, key, value } => (
                            UPSERT,
                            vec![
                                MlsKvParam::Text(label),
                                MlsKvParam::Blob(key),
                                MlsKvParam::Blob(value.to_vec()),
                            ],
                        ),
                        MlsKvWrite::Delete { label, key } => (
                            "DELETE FROM mls_kv WHERE label=?1 AND key=?2",
                            vec![MlsKvParam::Text(label), MlsKvParam::Blob(key)],
                        ),
                    };
                    tx.execute(sql, &params)
                        .map_err(|e| ramflux_mls::MlsKvError::Backend(e.to_string()))?;
                }
                Ok(())
            })
            .map_err(super::host::kv_err)?;
        crate::mls::epoch_event::emit(group_id, mls);
        Ok(output)
    }

    pub(crate) fn note_accepted(
        &self,
        group: &[u8; 32],
        seq: u64,
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        let mut key = group.to_vec();
        key.extend_from_slice(&seq.to_be_bytes());
        let envelope = ramflux_crypto::large_group::Envelope::decode(bytes)
            .map_err(|error| fail("bad_request", error.to_string()))?;
        if envelope.header.kind == ramflux_crypto::large_group::EnvKind::Commit {
            self.write("rf/lg/accepted-roster", &key, &self.roster(group)?)?;
        }
        let previous: u64 = self.read("rf/lg/accepted-seq", group)?.unwrap_or(0);
        if seq > previous {
            self.write("rf/lg/accepted-seq", group, &seq)?;
        }
        self.write("rf/lg/accepted", &key, blake3::hash(bytes).as_bytes())
    }

    pub(crate) fn observed_log_seq(&self, group: &GroupRow) -> Result<u64, SdkError> {
        if super::commit::departure_state(group).is_some() {
            return Ok(group.log_seq);
        }
        let accepted = self.read::<u64>("rf/lg/accepted-seq", &group.group_id)?.unwrap_or(0);
        let history_max = match self.read::<u64>(HISTORY_MAX_SEQ, &group.group_id)? {
            Some(max_seq) => max_seq,
            None => self
                .history(&group.group_id)?
                .iter()
                .filter_map(|item| item.log_seq)
                .max()
                .unwrap_or(0),
        };
        Ok(group.log_seq.max(accepted).max(history_max))
    }

    pub(crate) fn accepted(
        &self,
        group: &[u8; 32],
        seq: u64,
    ) -> Result<Option<[u8; 32]>, SdkError> {
        let mut key = group.to_vec();
        key.extend_from_slice(&seq.to_be_bytes());
        self.read("rf/lg/accepted", &key)
    }

    pub(crate) fn group(&self, id: &[u8; 32]) -> Result<Option<GroupRow>, SdkError> {
        self.read(GROUP, id)
    }

    pub(crate) fn put_group(&self, row: &GroupRow) -> Result<(), SdkError> {
        if let Some(fresh) = self.group(&row.group_id)?
            && fresh.dissolved_seq.is_some()
            && fresh.dissolved_seq != row.dissolved_seq
        {
            super::ownership::require_active(&fresh)?;
        }
        self.write(GROUP, &row.group_id, row)?;
        self.note_index(&row.group_id)
    }

    /// Write `row`, then tell call subscribers about the group before returning.
    pub(crate) fn put_group_merged(
        &self,
        mls: &ramflux_mls::Mls<crate::mls::SqlMlsKv>,
        row: &GroupRow,
    ) -> Result<(), SdkError> {
        self.put_group_progress(row)?;
        crate::mls::epoch_event::emit(&row.group_id, mls);
        Ok(())
    }

    /// Persist projections while preserving token spending. Staged writes notify after commit.
    pub(crate) fn put_group_progress(&self, row: &GroupRow) -> Result<(), SdkError> {
        if self.overlay.is_none() {
            let staged = self.staging();
            staged.put_group_progress(row)?;
            return staged.commit_projection();
        }
        let mut row = row.clone();
        let read_position: u64 = self.read(super::read_sync::POSITION, &row.group_id)?.unwrap_or(0);
        row.read_log_seq = row.read_log_seq.max(read_position);
        if row.removed || !row.member {
            row.warnings.retain(|warning| {
                !matches!(
                    warning.code.as_str(),
                    "host_ip_visible"
                        | "admission_needs_online"
                        | "host_unusual"
                        | super::unconfirmed::WARNING_CODE
                )
            });
            self.remove(super::presentation::HOST_UNUSUAL_AT, &row.group_id)?;
            self.remove(super::unconfirmed::REFUSALS_LABEL, &row.group_id)?;
            self.remove(SEND_OP, &row.group_id)?;
            self.remove("rf/lg/tree-anchors", &row.group_id)?;
        }
        if let Some(fresh) = self.group(&row.group_id)? {
            if fresh.dissolved_seq.is_some() && row.dissolved_seq != fresh.dissolved_seq {
                return Err(fail("group_dissolved", "stale group completion after dissolution"));
            }
            row.open_spent = row.open_spent.max(fresh.open_spent);
            row.read_log_seq = row.read_log_seq.max(fresh.read_log_seq);
            super::presentation::warning_changes(self, &fresh, &row)?;
        }
        let ceiling = self.observed_log_seq(&row)?;
        row.read_log_seq = row.read_log_seq.min(ceiling);
        super::presentation::catch_up(self, &row)?;
        self.put_group(&row)
    }

    pub(crate) fn kv_handle(&self) -> &MlsKvStore {
        &self.kv
    }

    pub(crate) fn invites(&self, group: &[u8; 32]) -> Result<Vec<InviteRow>, SdkError> {
        Ok(self.read(INVITE, group)?.unwrap_or_default())
    }

    pub(crate) fn put_invites(&self, group: &[u8; 32], rows: &[InviteRow]) -> Result<(), SdkError> {
        self.write(INVITE, group, &rows)
    }

    pub(crate) fn outbox(&self, group: &[u8; 32]) -> Result<Option<OutboxRow>, SdkError> {
        self.read(OUTBOX, group)
    }

    pub(crate) fn put_outbox(&self, row: &OutboxRow) -> Result<(), SdkError> {
        self.write(OUTBOX, &row.group_id, row)
    }

    pub(crate) fn clear_outbox(&self, group: &[u8; 32]) -> Result<(), SdkError> {
        self.remove(OUTBOX, group)
    }

    /// Retiring a membership must not carry encrypted or delayed sends into its successor.
    pub(crate) fn clear_membership_outbox(&self, group: &[u8; 32]) -> Result<(), SdkError> {
        self.clear_outbox(group)?;
        super::mutation_privacy::clear(self, group)?;
        super::admit::clear(self, group)?;
        self.remove(super::leave::INTENT, group)?;
        let mut rows = self.history(group)?;
        for row in rows.iter_mut().filter(|row| row.is_me && row.log_seq.is_none()) {
            "failed".clone_into(&mut row.state);
            row.send = Some(serde_json::json!({"state":"failed","reason":"not_member"}));
            row.attachments.clear();
        }
        self.put_history(group, &rows)
    }

    pub(crate) fn history(&self, group: &[u8; 32]) -> Result<Vec<HistoryRow>, SdkError> {
        Ok(self.read(HISTORY, group)?.unwrap_or_default())
    }

    /// Presentation-only tombstones never alter canonical ordered replay state.
    pub(crate) fn visible_history(&self, group: &[u8; 32]) -> Result<Vec<HistoryRow>, SdkError> {
        let mut rows = self.history(group)?;
        for row in &mut rows {
            if super::media::deleted_seq(self, group, &row.post_id)?.is_some() {
                "deleted".clone_into(&mut row.state);
                row.body.clear();
                row.attachments.clear();
                row.reactions.clear();
                row.send = None;
            }
        }
        Ok(rows)
    }

    pub(crate) fn put_history(
        &self,
        group: &[u8; 32],
        rows: &[HistoryRow],
    ) -> Result<(), SdkError> {
        let max_seq = rows
            .iter()
            .filter_map(|item| item.log_seq)
            .max()
            .unwrap_or_else(|| self.purged_seq(group).unwrap_or(0));
        self.write(HISTORY_MAX_SEQ, group, &max_seq)?;
        self.write(HISTORY, group, &rows)?;
        crate::client::voice_played::promote_early_group_posts(self, group, rows)
    }

    pub(crate) fn purged_seq(&self, group: &[u8; 32]) -> Result<u64, SdkError> {
        Ok(self.read(PURGED_SEQ, group)?.unwrap_or(0))
    }

    pub(crate) fn put_purged_seq(&self, group: &[u8; 32], seq: u64) -> Result<(), SdkError> {
        let prev = self.purged_seq(group)?;
        self.write(PURGED_SEQ, group, &seq.max(prev))
    }

    pub(crate) fn pending(&self) -> Result<Vec<PendingRow>, SdkError> {
        Ok(self.read(PENDING, b"all")?.unwrap_or_default())
    }

    pub(crate) fn put_pending(&self, rows: &[PendingRow]) -> Result<(), SdkError> {
        self.write(PENDING, b"all", &rows)
    }

    pub(crate) fn retired(&self, group: &[u8; 32]) -> Result<Vec<RetiredJoinSk>, SdkError> {
        Ok(self.read(JOIN_SK, group)?.unwrap_or_default())
    }

    pub(crate) fn put_retired(
        &self,
        group: &[u8; 32],
        rows: &[RetiredJoinSk],
    ) -> Result<(), SdkError> {
        self.write(JOIN_SK, group, &rows)
    }

    pub(crate) fn wallet(&self, group: &[u8; 32]) -> Result<Wallet, SdkError> {
        Ok(self.read(TOKENS, group)?.unwrap_or_default())
    }

    pub(crate) fn put_wallet(&self, group: &[u8; 32], wallet: &Wallet) -> Result<(), SdkError> {
        self.write(TOKENS, group, wallet)
    }

    pub(super) fn open_grant(&self, group: &[u8; 32]) -> Result<Option<OpenGrant>, SdkError> {
        self.read(OPEN_GRANT, group)
    }

    pub(super) fn put_open_grant(
        &self,
        group: &[u8; 32],
        grant: &OpenGrant,
    ) -> Result<(), SdkError> {
        self.write(OPEN_GRANT, group, grant)
    }

    pub(super) fn forget_open_grant(&self, group: &[u8; 32]) -> Result<(), SdkError> {
        self.remove(OPEN_GRANT, group)
    }

    pub(crate) fn privacy(&self, group: &[u8; 32]) -> Result<PrivacyU, SdkError> {
        Ok(self.read(PRIVACY_U, group)?.unwrap_or_default())
    }

    pub(crate) fn put_privacy(&self, group: &[u8; 32], row: &PrivacyU) -> Result<(), SdkError> {
        self.write(PRIVACY_U, group, row)
    }

    fn bytes(&self, label: &str, key: &[u8]) -> Result<Option<Vec<u8>>, SdkError> {
        let raw = if let Some(overlay) = &self.overlay {
            let rows = overlay.borrow();
            let pending = rows.iter().rev().find_map(|row| match row {
                MlsKvWrite::Put { label: l, key: k, value } if l == label && k == key => {
                    Some(Some(value.to_vec()))
                }
                MlsKvWrite::Delete { label: l, key: k } if l == label && k == key => Some(None),
                _ => None,
            });
            pending.unwrap_or(self.kv.get(label, key).map_err(storage_err)?.map(|v| v.to_vec()))
        } else {
            self.kv.get(label, key).map_err(storage_err)?.map(|v| v.to_vec())
        };
        Ok(raw)
    }

    pub(super) fn read_bytes(
        &self,
        label: &str,
        key: &[u8],
        max: usize,
    ) -> Result<Option<Vec<u8>>, SdkError> {
        let value = self.bytes(label, key)?;
        if value.as_ref().is_some_and(|bytes| bytes.len() > max) {
            return Err(fail("internal", "stored binary row exceeds bound"));
        }
        Ok(value)
    }

    pub(crate) fn read<T: for<'de> Deserialize<'de>>(
        &self,
        label: &str,
        key: &[u8],
    ) -> Result<Option<T>, crate::SdkError> {
        let raw = self.bytes(label, key)?;
        match raw {
            None => Ok(None),
            Some(bytes) => {
                let value = serde_json::from_slice(&bytes)
                    .map_err(|error| fail("internal", error.to_string()))?;
                Ok(Some(value))
            }
        }
    }

    pub(crate) fn write<T: Serialize>(
        &self,
        label: &str,
        key: &[u8],
        value: &T,
    ) -> Result<(), crate::SdkError> {
        let bytes =
            serde_json::to_vec(value).map_err(|error| fail("internal", error.to_string()))?;
        self.write_bytes(label, key, bytes)
    }

    pub(super) fn write_bytes(
        &self,
        label: &str,
        key: &[u8],
        bytes: Vec<u8>,
    ) -> Result<(), SdkError> {
        if let Some(overlay) = &self.overlay {
            overlay.borrow_mut().push(MlsKvWrite::Put {
                label: label.to_owned(),
                key: key.to_vec(),
                value: zeroize::Zeroizing::new(bytes),
            });
            return Ok(());
        }
        self.kv
            .commit_batch(
                vec![MlsKvWrite::Put {
                    label: label.to_owned(),
                    key: key.to_vec(),
                    value: zeroize::Zeroizing::new(bytes),
                }],
                false,
                |_| Ok::<(), ramflux_mls::MlsKvError>(()),
            )
            .map_err(|error| match error {
                ramflux_storage::MlsKvCommitError::Storage(error) => storage_err(error),
                ramflux_storage::MlsKvCommitError::Caller(error) => super::host::kv_err(error),
            })
    }

    pub(crate) fn index_ids(&self) -> Result<Vec<[u8; 32]>, SdkError> {
        Ok(self.read(INDEX, b"all")?.unwrap_or_default())
    }

    fn note_index(&self, id: &[u8; 32]) -> Result<(), SdkError> {
        let mut ids = self.index_ids()?;
        if !ids.contains(id) {
            ids.push(*id);
            self.write(INDEX, b"all", &ids)?;
        }
        Ok(())
    }

    pub(crate) fn roster(&self, group: &[u8; 32]) -> Result<Vec<RosterEntry>, SdkError> {
        Ok(self.read(ROSTER, group)?.unwrap_or_default())
    }

    pub(crate) fn put_roster(
        &self,
        group: &[u8; 32],
        rows: &[RosterEntry],
    ) -> Result<(), SdkError> {
        self.write(ROSTER, group, &rows)
    }

    pub(crate) fn route_of(&self, group: &[u8; 32]) -> Result<Option<LocalRoute>, SdkError> {
        self.read(ROUTE, group)
    }

    pub(crate) fn put_route(&self, group: &[u8; 32], row: &LocalRoute) -> Result<(), SdkError> {
        self.write(ROUTE, group, row)
    }

    pub(crate) fn clear_route(&self, group: &[u8; 32]) -> Result<(), SdkError> {
        self.remove(ROUTE, group)
    }

    pub(crate) fn push_mode(&self, group: &[u8; 32]) -> Result<u8, SdkError> {
        Ok(self.read::<u8>(PUSH, group)?.unwrap_or(1))
    }

    pub(crate) fn put_push_mode(&self, group: &[u8; 32], mode: u8) -> Result<(), SdkError> {
        self.write(PUSH, group, &mode)
    }

    pub(crate) fn fan(&self, group: &[u8; 32]) -> Result<FanStamp, SdkError> {
        Ok(self.read(FAN, group)?.unwrap_or_default())
    }

    pub(crate) fn put_fan(&self, group: &[u8; 32], row: &FanStamp) -> Result<(), SdkError> {
        self.write(FAN, group, row)
    }

    pub(crate) fn lookup_or_bind_send_op(
        &self,
        group: &[u8; 32],
        op_hash: &str,
        fingerprint: &str,
        draw: impl FnOnce() -> Result<[u8; 16], SdkError>,
    ) -> Result<[u8; 16], SdkError> {
        const MAX_SEND_OPS: usize = 128;
        let mut rows: Vec<(String, [u8; 16], String)> =
            self.read(SEND_OP, group)?.unwrap_or_default();
        if let Some((_, post_id, saved_fp)) = rows.iter().find(|(k, _, _)| k == op_hash) {
            if saved_fp != fingerprint {
                return Err(SdkError::OperationReconciliationRequired(
                    "group.send operation_id reused with different request".into(),
                ));
            }
            return Ok(*post_id);
        }
        let drawn = draw()?;
        if rows.len() >= MAX_SEND_OPS {
            rows.drain(..rows.len().saturating_sub(MAX_SEND_OPS - 1));
        }
        rows.push((op_hash.to_owned(), drawn, fingerprint.to_owned()));
        self.write(SEND_OP, group, &rows)?;
        Ok(drawn)
    }

    pub(crate) fn remove(&self, label: &str, key: &[u8]) -> Result<(), crate::SdkError> {
        if let Some(overlay) = &self.overlay {
            overlay
                .borrow_mut()
                .push(MlsKvWrite::Delete { label: label.to_owned(), key: key.to_vec() });
            return Ok(());
        }
        self.kv
            .commit_batch(
                vec![MlsKvWrite::Delete { label: label.to_owned(), key: key.to_vec() }],
                false,
                |_| Ok::<(), ramflux_mls::MlsKvError>(()),
            )
            .map_err(|error| match error {
                ramflux_storage::MlsKvCommitError::Storage(error) => storage_err(error),
                ramflux_storage::MlsKvCommitError::Caller(error) => super::host::kv_err(error),
            })
    }
}
