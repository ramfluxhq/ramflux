// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `dm_order`: the one total order of commits of a DM or self group (MLS-SPEC r1.1 3.1).
//!
//! The orderer is the home of the smaller anchor (dm) or the own home (self). Three operations,
//! `submit`, `since` and `status`, run on the `dm_order` tables of the router database. The node
//! sees only the outer `PrivateMessage` header of a commit (`mls_header`); it never reads a clock
//! to decide whether a commit is valid (`now` only feeds limits and log retention).
//!
//! The caller authenticates the requester before it gets here: a local session whose device
//! passed the custody check (Active, not revoked, lease valid, branch key = custody record) or a
//! `dm.order` call from a mesh-authenticated pinned peer naming the anchor (no origin-is-home
//! check, spec M2).
use crate::mls_header::{MlsContentType, parse_outer_header};
use crate::router_store::dm_order::{
    ANCHORS_MAX, DmHead, DmLogEntry, DmScopeRow, DmWrite, GroupId, RE_ESTABLISH_KEEP,
    SCOPE_ID_MAX_BYTES,
};
use crate::{NodeCoreError, RouterRedbStore};
use ramflux_protocol::message::dm_scope::{self, MLS_KIND_DM, MLS_KIND_SELF};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// `submit` per anchor per minute at the orderer (anti-DoS ceiling only).
pub const SUBMIT_PER_MINUTE: usize = 60_000;
/// Aggregate submissions per authenticated foreign node, regardless of claimed anchor.
const PEER_SUBMIT_PER_MINUTE: usize = 60_000;
/// Node-wide admission work bound, including local owner sessions.
const GLOBAL_SUBMIT_PER_MINUTE: usize = 60_000;
/// `since` per anchor per minute (anti-DoS ceiling only).
pub const SINCE_PER_MINUTE: usize = 60_000;
/// `status` per anchor per minute (anti-DoS ceiling only).
pub const STATUS_PER_MINUTE: usize = 60_000;
/// Most commits in one `since` answer.
pub const SINCE_MAX_ENTRIES: usize = 64;
/// Soft byte cap of one `since` answer (at least one entry is always returned). 512 KiB of commits
/// is ~683 KiB in base64url, keeping multi-entry `DmOrderReply::Commits` pages comfortably inside
/// the 1 MiB client gateway session frame bound (`MAX_GATEWAY_FRAME_BYTES`).
pub const SINCE_MAX_BYTES: usize = 512 * 1024;
/// Largest single commit admitted by `submit` (764 KiB raw = 1,043,115 base64url bytes, leaving
/// over 5 KiB for JSON framing so both `DmOrder(Submit)` and single-entry `DmOrder(Commits)` fit
/// inside the 1 MiB `MAX_GATEWAY_FRAME_BYTES` session bound).
pub const SUBMIT_COMMIT_MAX_BYTES: usize = 764 * 1024;
/// Nonce length of a derived group id.
pub const GROUP_NONCE_BYTES: usize = 16;
/// Anchors and node ids longer than this are refused.
const CALLER_ID_MAX: usize = 128;
/// Rate-limit keys tracked at once.
const LIMIT_KEYS_MAX: usize = 16_384;
const LIMIT_WINDOW_SECS: u64 = 60;

/// Base64url form of binary fields in the JSON frames.
pub(crate) mod b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&ramflux_protocol::encode_base64url(value))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        ramflux_protocol::decode_base64url(&text).map_err(serde::de::Error::custom)
    }
}

/// A list of binary fields in the JSON frames.
pub(crate) mod b64_list {
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        values: &[Vec<u8>],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(values.len()))?;
        for value in values {
            seq.serialize_element(&ramflux_protocol::encode_base64url(value))?;
        }
        seq.end()
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .iter()
            .map(|text| ramflux_protocol::decode_base64url(text).map_err(serde::de::Error::custom))
            .collect()
    }
}

/// Kind of an ordered group.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DmGroupKind {
    /// A one-to-one DM between two anchors.
    Dm,
    /// The own-device group of one anchor.
    #[serde(rename = "self")]
    SelfGroup,
}

impl DmGroupKind {
    const fn byte(self) -> u8 {
        match self {
            Self::Dm => MLS_KIND_DM,
            Self::SelfGroup => MLS_KIND_SELF,
        }
    }
}

/// Which special submit this is.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DmSubmitFlag {
    /// First commit of a scope.
    Create,
    /// A new group replaces the scope's current one (lost state, fork).
    ReEstablish,
}

/// `submit`: one commit to order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DmSubmit {
    /// The group the commit belongs to.
    #[serde(with = "b64")]
    pub group_id: Vec<u8>,
    /// Kind of the group.
    pub kind: DmGroupKind,
    /// Conversation scope (`dm:` id as UTF-8, or the 32 byte self scope).
    #[serde(with = "b64")]
    pub scope_id: Vec<u8>,
    /// Epoch the commit was made in.
    pub epoch: u64,
    /// The commit, an MLS `PrivateMessage` (at most 764 KiB).
    #[serde(with = "b64")]
    pub commit: Vec<u8>,
    /// `create` or `re_establish`; absent for an ordinary commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag: Option<DmSubmitFlag>,
    /// Group id nonce (16 bytes) of a `create` or `re_establish`.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "b64")]
    pub nonce: Vec<u8>,
    /// Anchors of the group (two for a dm, one for self); needed by `create` and
    /// `re_establish`, which bind them to `scope_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<String>,
}

/// `since`: commits after `log_seq`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DmSince {
    /// The group.
    #[serde(with = "b64")]
    pub group_id: Vec<u8>,
    /// The highest `log_seq` the requester already has (0: none).
    pub log_seq: u64,
}

/// `status`: the current group of a scope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DmStatus {
    /// Kind of the scope.
    pub kind: DmGroupKind,
    /// The scope id.
    #[serde(with = "b64")]
    pub scope_id: Vec<u8>,
}

/// One `dm_order` request body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DmOrderOp {
    /// Order a commit.
    Submit(DmSubmit),
    /// Fetch commits.
    Since(DmSince),
    /// Ask for the current group of a scope.
    Status(DmStatus),
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DmRefusal {
    /// Malformed field or missing flag input.
    BadRequest,
    /// The commit is empty or over [`SUBMIT_COMMIT_MAX_BYTES`].
    TooLarge,
    /// The outer header is not a commit of the named group and epoch.
    HeaderMismatch,
    /// `group_id` is not `BLAKE3(MLS_GROUP_ID_V1 || kind || scope_id || nonce)`.
    GroupDerivation,
    /// The kind, scope or anchors do not bind together.
    ScopeMismatch,
    /// The requester's anchor is not one of the group's anchors.
    NotMember,
    /// No such group on this node.
    UnknownGroup,
    /// Retained ordering rows or bytes reached an owner, peer or node capacity.
    StorageCapacity,
    /// This node is not the home of the group's orderer anchor, so it does not order the group.
    NotOrderer,
    /// The claimed anchor is not homed on the node that signed the call.
    NotMemberHome,
}

/// One commit of a `since` answer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DmCommitEntry {
    /// Position in the group's log.
    pub log_seq: u64,
    /// Epoch the commit was made in.
    pub epoch: u64,
    /// Node that submitted it.
    pub origin_node: String,
    /// The commit.
    #[serde(with = "b64")]
    pub commit: Vec<u8>,
}

/// One `dm_order` answer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum DmOrderReply {
    /// The commit is ordered; `epoch` and `log_seq` are the new head.
    Accepted {
        /// Head epoch after the commit.
        epoch: u64,
        /// Log position of the commit.
        log_seq: u64,
    },
    /// The commit's epoch is not the head's: apply what is missing, redo.
    Stale {
        /// Head epoch.
        epoch: u64,
        /// Head log position.
        log_seq: u64,
    },
    /// The scope already has a group.
    ScopeTaken {
        /// Its current group.
        #[serde(with = "b64")]
        group_id: Vec<u8>,
    },
    /// The group id was used before.
    GroupTaken,
    /// The group was replaced; use this one.
    Replaced {
        /// The replacing group.
        #[serde(with = "b64")]
        group_id: Vec<u8>,
    },
    /// Refused.
    Refused {
        /// Why.
        code: DmRefusal,
    },
    /// Over a limit.
    RateLimited {
        /// Seconds until the next try may succeed.
        retry_after: u64,
    },
    /// Commits after the requested position.
    Commits {
        /// At most 64 entries.
        entries: Vec<DmCommitEntry>,
        /// More follow.
        more: bool,
    },
    /// The requested position is older than the retained log; re-establish.
    Pruned,
    /// The current group of a scope.
    Status {
        /// Current group.
        #[serde(with = "b64")]
        group_id: Vec<u8>,
        /// Head epoch.
        epoch: u64,
        /// Head log position.
        log_seq: u64,
    },
    /// No group for the scope on this node.
    UnknownScope,
}

fn refused(code: DmRefusal) -> DmOrderReply {
    DmOrderReply::Refused { code }
}

/// The authenticated requester.
#[derive(Clone, Copy, Debug)]
pub struct DmCaller<'a> {
    /// Account anchor the request acts for.
    pub anchor: &'a str,
    /// Node the request entered through (this node, or the pinned peer that signed the call).
    pub origin_node: &'a str,
    /// Set only by the authenticated local gateway route, never from a wire request.
    pub local: bool,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum LimitOp {
    PeerSubmit,
    GlobalSubmit,
    Submit,
    Since,
    Status,
}

#[derive(Default)]
struct Limits {
    windows: HashMap<(LimitOp, String), VecDeque<u64>>,
}

impl Limits {
    fn operation(&mut self, caller: &DmCaller<'_>, op: &DmOrderOp, now: u64) -> Result<(), u64> {
        let (kind, cap) = match op {
            DmOrderOp::Submit(_) => {
                if !caller.local {
                    self.admit(
                        LimitOp::PeerSubmit,
                        caller.origin_node,
                        now,
                        PEER_SUBMIT_PER_MINUTE,
                    )?;
                }
                self.admit(LimitOp::GlobalSubmit, "", now, GLOBAL_SUBMIT_PER_MINUTE)?;
                (LimitOp::Submit, SUBMIT_PER_MINUTE)
            }
            DmOrderOp::Since(_) => (LimitOp::Since, SINCE_PER_MINUTE),
            DmOrderOp::Status(_) => (LimitOp::Status, STATUS_PER_MINUTE),
        };
        self.admit(kind, caller.anchor, now, cap)
    }

    /// Count one request; `Err` carries the seconds to wait.
    fn admit(&mut self, op: LimitOp, anchor: &str, now: u64, per_minute: usize) -> Result<(), u64> {
        if self.windows.len() >= LIMIT_KEYS_MAX
            && !self.windows.contains_key(&(op, anchor.to_owned()))
        {
            self.windows.retain(|_, hits| {
                while hits.front().is_some_and(|at| at.saturating_add(LIMIT_WINDOW_SECS) <= now) {
                    hits.pop_front();
                }
                !hits.is_empty()
            });
            if self.windows.len() >= LIMIT_KEYS_MAX {
                return Err(LIMIT_WINDOW_SECS);
            }
        }
        let hits = self.windows.entry((op, anchor.to_owned())).or_default();
        while hits.front().is_some_and(|at| at.saturating_add(LIMIT_WINDOW_SECS) <= now) {
            hits.pop_front();
        }
        if hits.len() >= per_minute {
            let first = hits.front().copied().unwrap_or(now);
            return Err(first.saturating_add(LIMIT_WINDOW_SECS).saturating_sub(now).max(1));
        }
        hits.push_back(now);
        Ok(())
    }
}

/// The orderer: limits plus the three operations.
#[derive(Default)]
pub struct DmOrderService {
    limits: Mutex<Limits>,
}

/// The id of the own-device scope of `anchor`: `blake3(MLS_SELF_SCOPE_V1 || anchor)`.
fn self_scope_id(anchor: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ramflux_protocol::domain::MLS_SELF_SCOPE_V1.as_bytes());
    hasher.update(anchor.as_bytes());
    *hasher.finalize().as_bytes()
}

fn group_array(bytes: &[u8]) -> Option<GroupId> {
    GroupId::try_from(bytes).ok()
}

fn scope_ok(scope_id: &[u8]) -> bool {
    !scope_id.is_empty() && scope_id.len() <= SCOPE_ID_MAX_BYTES
}

impl DmOrderService {
    /// An orderer with empty limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Run one request.
    ///
    /// # Errors
    /// Database failures; every refusal is a [`DmOrderReply`].
    pub fn handle(
        &self,
        store: &RouterRedbStore,
        caller: &DmCaller<'_>,
        op: &DmOrderOp,
        now: u64,
    ) -> Result<DmOrderReply, NodeCoreError> {
        if caller.anchor.is_empty()
            || caller.anchor.len() > CALLER_ID_MAX
            || caller.origin_node.is_empty()
            || caller.origin_node.len() > CALLER_ID_MAX
        {
            return Ok(refused(DmRefusal::BadRequest));
        }
        let admitted = self
            .limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .operation(caller, op, now);
        if let Err(retry_after) = admitted {
            return Ok(DmOrderReply::RateLimited { retry_after });
        }
        match op {
            DmOrderOp::Submit(request) => submit(store, caller, request, now),
            DmOrderOp::Since(request) => since(store, caller, request),
            DmOrderOp::Status(request) => status(store, caller, request),
        }
    }
}

fn submit(
    store: &RouterRedbStore,
    caller: &DmCaller<'_>,
    request: &DmSubmit,
    now: u64,
) -> Result<DmOrderReply, NodeCoreError> {
    if request.commit.is_empty() || request.commit.len() > SUBMIT_COMMIT_MAX_BYTES {
        return Ok(refused(DmRefusal::TooLarge));
    }
    let (Some(group), true) = (group_array(&request.group_id), scope_ok(&request.scope_id)) else {
        return Ok(refused(DmRefusal::BadRequest));
    };
    let Ok(header) = parse_outer_header(&request.commit) else {
        return Ok(refused(DmRefusal::HeaderMismatch));
    };
    if header.content_type != MlsContentType::Commit
        || header.group_id != group
        || header.epoch != request.epoch
    {
        return Ok(refused(DmRefusal::HeaderMismatch));
    }
    match request.flag {
        None => ordinary(store, caller, request, &group, now),
        Some(flag) => establish(store, caller, request, flag, group, now),
    }
}

fn ordinary(
    store: &RouterRedbStore,
    caller: &DmCaller<'_>,
    request: &DmSubmit,
    group: &GroupId,
    now: u64,
) -> Result<DmOrderReply, NodeCoreError> {
    store.dm_order_write(|tx| {
        let Some(mut head) = tx.head(group)? else {
            return Ok(DmWrite::Abort(refused(DmRefusal::UnknownGroup)));
        };
        if head.kind != request.kind.byte() || head.scope_id != request.scope_id {
            return Ok(DmWrite::Abort(refused(DmRefusal::ScopeMismatch)));
        }
        if !head.anchors.iter().any(|anchor| anchor == caller.anchor) {
            return Ok(DmWrite::Abort(refused(DmRefusal::NotMember)));
        }
        match check_home(&head, caller) {
            Err(code) => return Ok(DmWrite::Abort(refused(code))),
            Ok(Some(index)) => bind_home(&mut head, index, caller),
            Ok(None) => {}
        }
        if let Some(replacement) = head.replaced_by {
            return Ok(DmWrite::Abort(DmOrderReply::Replaced { group_id: replacement.to_vec() }));
        }
        if request.epoch != head.epoch {
            return Ok(DmWrite::Abort(DmOrderReply::Stale {
                epoch: head.epoch,
                log_seq: head.log_seq,
            }));
        }
        let (Some(epoch), Some(log_seq)) = (head.epoch.checked_add(1), head.log_seq.checked_add(1))
        else {
            return Ok(DmWrite::Abort(refused(DmRefusal::BadRequest)));
        };
        tx.append(
            group,
            &DmLogEntry {
                log_seq,
                epoch: request.epoch,
                accepted_at: now,
                origin_node: caller.origin_node.to_owned(),
                commit: request.commit.clone(),
            },
            now,
        )?;
        head.epoch = epoch;
        head.log_seq = log_seq;
        tx.put_head(group, &head)?;
        if !storage_admitted(tx, &head.anchors, caller)? {
            return Ok(DmWrite::Abort(refused(DmRefusal::StorageCapacity)));
        }
        Ok(DmWrite::Commit(DmOrderReply::Accepted { epoch, log_seq }))
    })
}

/// Check the id derivation and the scope binding of a `create` / `re_establish`.
fn check_binding(
    caller: &DmCaller<'_>,
    request: &DmSubmit,
    group: &GroupId,
) -> Result<(), DmRefusal> {
    let nonce: &[u8; GROUP_NONCE_BYTES] =
        request.nonce.as_slice().try_into().map_err(|_| DmRefusal::BadRequest)?;
    if request.epoch != 0 {
        return Err(DmRefusal::BadRequest);
    }
    if dm_scope::mls_group_id(request.kind.byte(), &request.scope_id, nonce) != *group {
        return Err(DmRefusal::GroupDerivation);
    }
    if request.anchors.is_empty()
        || request.anchors.len() > ANCHORS_MAX
        || !request.anchors.iter().any(|anchor| anchor == caller.anchor)
    {
        return Err(DmRefusal::NotMember);
    }
    match (request.kind, request.anchors.as_slice()) {
        (DmGroupKind::Dm, [first, second]) => {
            let derived = dm_scope::derive(first, second).map_err(|_| DmRefusal::ScopeMismatch)?;
            if derived.as_bytes() == request.scope_id.as_slice() {
                Ok(())
            } else {
                Err(DmRefusal::ScopeMismatch)
            }
        }
        (DmGroupKind::SelfGroup, [anchor]) => {
            if self_scope_id(anchor).as_slice() == request.scope_id.as_slice() {
                Ok(())
            } else {
                Err(DmRefusal::ScopeMismatch)
            }
        }
        _ => Err(DmRefusal::ScopeMismatch),
    }
}

/// The home check of a foreign caller against the group's recorded anchor homes: `Ok(None)` when
/// it passes (or the caller is local), `Ok(Some(index))` when the caller's anchor is not yet bound
/// and its first signed source must be recorded, `Err` when another node is recorded.
fn check_home(head: &DmHead, caller: &DmCaller<'_>) -> Result<Option<usize>, DmRefusal> {
    if caller.local {
        return Ok(None);
    }
    let Some(index) = head.anchors.iter().position(|anchor| anchor == caller.anchor) else {
        return Err(DmRefusal::NotMember);
    };
    match head.homes.get(index).map(String::as_str) {
        Some("") => Ok(Some(index)),
        Some(home) if home == caller.origin_node => Ok(None),
        _ => {
            tracing::warn!("dm_order call refused: anchor is not homed on the calling node");
            Err(DmRefusal::NotMemberHome)
        }
    }
}

fn bind_home(head: &mut DmHead, index: usize, caller: &DmCaller<'_>) {
    if let Some(home) = head.homes.get_mut(index) {
        caller.origin_node.clone_into(home);
    }
}

/// Homes of a new head: carried over from the group it replaces, plus the caller's own anchor
/// bound to the node that signed the call. A local caller binds nothing.
fn fresh_homes(anchors: &[String], caller: &DmCaller<'_>, old: Option<&DmHead>) -> Vec<String> {
    anchors
        .iter()
        .map(|anchor| {
            if !caller.local && anchor == caller.anchor {
                return caller.origin_node.to_owned();
            }
            old.and_then(|head| {
                let index = head.anchors.iter().position(|known| known == anchor)?;
                head.homes.get(index).cloned()
            })
            .unwrap_or_default()
        })
        .collect()
}

/// Record the first signed source of a foreign caller's anchor before a read-only operation, or
/// return the refusal when another node is recorded.
fn bind_foreign_home(
    store: &RouterRedbStore,
    caller: &DmCaller<'_>,
    group: &GroupId,
) -> Result<Option<DmRefusal>, NodeCoreError> {
    if caller.local {
        return Ok(None);
    }
    store.dm_order_write(|tx| {
        let Some(mut head) = tx.head(group)? else {
            return Ok(DmWrite::Abort(None));
        };
        match check_home(&head, caller) {
            Err(code) => Ok(DmWrite::Abort(Some(code))),
            Ok(None) => Ok(DmWrite::Abort(None)),
            Ok(Some(index)) => {
                bind_home(&mut head, index, caller);
                tx.put_head(group, &head)?;
                Ok(DmWrite::Commit(None))
            }
        }
    })
}

fn same_anchors(left: &[String], right: &[String]) -> bool {
    left.len() == right.len() && left.iter().all(|anchor| right.contains(anchor))
}

fn establish(
    store: &RouterRedbStore,
    caller: &DmCaller<'_>,
    request: &DmSubmit,
    flag: DmSubmitFlag,
    group: GroupId,
    now: u64,
) -> Result<DmOrderReply, NodeCoreError> {
    if let Err(code) = check_binding(caller, request, &group) {
        return Ok(refused(code));
    }
    let kind = request.kind.byte();
    store.dm_order_write(|tx| {
        if tx.id_used(&group)? {
            return Ok(DmWrite::Abort(DmOrderReply::GroupTaken));
        }
        let mut row = DmScopeRow { group_id: group, re_established: Vec::new() };
        let mut carried: Option<DmHead> = None;
        match (flag, tx.scope(kind, &request.scope_id)?) {
            (DmSubmitFlag::Create, Some(taken)) => {
                return Ok(DmWrite::Abort(DmOrderReply::ScopeTaken {
                    group_id: taken.group_id.to_vec(),
                }));
            }
            (DmSubmitFlag::Create, None) => {}
            (DmSubmitFlag::ReEstablish, None) => row.re_established.push(now),
            (DmSubmitFlag::ReEstablish, Some(current)) => {
                let Some(mut old) = tx.head(&current.group_id)? else {
                    return Ok(DmWrite::Abort(refused(DmRefusal::UnknownGroup)));
                };
                if !old.anchors.iter().any(|anchor| anchor == caller.anchor) {
                    return Ok(DmWrite::Abort(refused(DmRefusal::NotMember)));
                }
                if let Err(code) = check_home(&old, caller) {
                    return Ok(DmWrite::Abort(refused(code)));
                }
                carried = Some(old.clone());
                if !same_anchors(&old.anchors, &request.anchors) {
                    return Ok(DmWrite::Abort(refused(DmRefusal::ScopeMismatch)));
                }
                row.re_established = current.re_established;
                row.re_established.push(now);
                let keep_from = row.re_established.len().saturating_sub(RE_ESTABLISH_KEEP);
                row.re_established.drain(..keep_from);
                old.replaced_by = Some(group);
                tx.put_head(&current.group_id, &old)?;
            }
        }
        tx.append(
            &group,
            &DmLogEntry {
                log_seq: 1,
                epoch: 0,
                accepted_at: now,
                origin_node: caller.origin_node.to_owned(),
                commit: request.commit.clone(),
            },
            now,
        )?;
        tx.put_head(
            &group,
            &DmHead {
                kind,
                scope_id: request.scope_id.clone(),
                anchors: request.anchors.clone(),
                homes: fresh_homes(&request.anchors, caller, carried.as_ref()),
                epoch: 1,
                log_seq: 1,
                replaced_by: None,
            },
        )?;
        tx.mark_id(&group, kind)?;
        tx.put_scope(kind, &request.scope_id, &row)?;
        if !storage_admitted(tx, &request.anchors, caller)? {
            return Ok(DmWrite::Abort(refused(DmRefusal::StorageCapacity)));
        }
        Ok(DmWrite::Commit(DmOrderReply::Accepted { epoch: 1, log_seq: 1 }))
    })
}

fn storage_admitted(
    tx: &crate::router_store::dm_order::DmTx<'_>,
    anchors: &[String],
    caller: &DmCaller<'_>,
) -> Result<bool, NodeCoreError> {
    let owner = anchors
        .iter()
        .min()
        .ok_or(NodeCoreError::UnsupportedPersistedFormat("dm_order owner anchors"))?;
    tx.within_storage_limits(owner, (!caller.local).then_some(caller.origin_node))
}

fn since(
    store: &RouterRedbStore,
    caller: &DmCaller<'_>,
    request: &DmSince,
) -> Result<DmOrderReply, NodeCoreError> {
    let Some(group) = group_array(&request.group_id) else {
        return Ok(refused(DmRefusal::BadRequest));
    };
    if let Some(code) = bind_foreign_home(store, caller, &group)? {
        return Ok(refused(code));
    }
    store.dm_order_read(|view| {
        let Some(head) = view.head(&group)? else {
            return Ok(refused(DmRefusal::UnknownGroup));
        };
        if !head.anchors.iter().any(|anchor| anchor == caller.anchor) {
            return Ok(refused(DmRefusal::NotMember));
        }
        if let Some(replacement) = head.replaced_by {
            return Ok(DmOrderReply::Replaced { group_id: replacement.to_vec() });
        }
        if let Some(oldest) = view.oldest(&group)?
            && request.log_seq.saturating_add(1) < oldest
        {
            return Ok(DmOrderReply::Pruned);
        }
        let (rows, more) =
            view.after(&group, request.log_seq, SINCE_MAX_ENTRIES, SINCE_MAX_BYTES)?;
        let entries = rows
            .into_iter()
            .map(|row| DmCommitEntry {
                log_seq: row.log_seq,
                epoch: row.epoch,
                origin_node: row.origin_node,
                commit: row.commit,
            })
            .collect();
        Ok(DmOrderReply::Commits { entries, more })
    })
}

fn status(
    store: &RouterRedbStore,
    caller: &DmCaller<'_>,
    request: &DmStatus,
) -> Result<DmOrderReply, NodeCoreError> {
    if !scope_ok(&request.scope_id) {
        return Ok(refused(DmRefusal::BadRequest));
    }
    let current = store.dm_order_read(|view| {
        Ok(view.scope(request.kind.byte(), &request.scope_id)?.map(|row| row.group_id))
    })?;
    if let Some(group) = current
        && let Some(code) = bind_foreign_home(store, caller, &group)?
    {
        return Ok(refused(code));
    }
    store.dm_order_read(|view| {
        let Some(row) = view.scope(request.kind.byte(), &request.scope_id)? else {
            return Ok(DmOrderReply::UnknownScope);
        };
        let Some(head) = view.head(&row.group_id)? else {
            return Ok(DmOrderReply::UnknownScope);
        };
        if !head.anchors.iter().any(|anchor| anchor == caller.anchor) {
            return Ok(refused(DmRefusal::NotMember));
        }
        Ok(DmOrderReply::Status {
            group_id: row.group_id.to_vec(),
            epoch: head.epoch,
            log_seq: head.log_seq,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GATEWAY_SESSION_FRAME_MAX_BYTES: usize = 1024 * 1024;

    fn synthetic_mls_commit(group_id: &[u8; 32], epoch: u64, total_len: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(total_len);
        bytes.extend_from_slice(&[0, 1, 0, 2, 32]);
        bytes.extend_from_slice(group_id);
        bytes.extend_from_slice(&epoch.to_be_bytes());
        bytes.push(3);
        if bytes.len() < total_len {
            bytes.resize(total_len, 0x5a);
        }
        bytes
    }

    #[test]
    fn submit_caps_commit_so_since_reply_fits_gateway_frame_and_rejects_oversized()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store = RouterRedbStore::open_without_wal(dir.path().join("router.redb"))?;
        let service = DmOrderService::new();
        let anchor = "A".repeat(43);
        let origin = "N".repeat(CALLER_ID_MAX);
        let caller = DmCaller { anchor: &anchor, origin_node: &origin, local: false };
        let scope_id = self_scope_id(&anchor).to_vec();
        let nonce = [7_u8; GROUP_NONCE_BYTES];
        let group_id = dm_scope::mls_group_id(MLS_KIND_SELF, &scope_id, &nonce);

        let max_commit = synthetic_mls_commit(&group_id, 0, SUBMIT_COMMIT_MAX_BYTES);
        let accepted = service.handle(
            &store,
            &caller,
            &DmOrderOp::Submit(DmSubmit {
                group_id: group_id.to_vec(),
                kind: DmGroupKind::SelfGroup,
                scope_id: scope_id.clone(),
                epoch: 0,
                commit: max_commit,
                flag: Some(DmSubmitFlag::Create),
                nonce: nonce.to_vec(),
                anchors: vec![anchor.clone()],
            }),
            1_000,
        )?;
        assert_eq!(accepted, DmOrderReply::Accepted { epoch: 1, log_seq: 1 });

        let oversized = synthetic_mls_commit(&group_id, 1, SUBMIT_COMMIT_MAX_BYTES + 1);
        let refused_reply = service.handle(
            &store,
            &caller,
            &DmOrderOp::Submit(DmSubmit {
                group_id: group_id.to_vec(),
                kind: DmGroupKind::SelfGroup,
                scope_id: scope_id.clone(),
                epoch: 1,
                commit: oversized,
                flag: None,
                nonce: Vec::new(),
                anchors: Vec::new(),
            }),
            1_001,
        )?;
        assert_eq!(refused_reply, DmOrderReply::Refused { code: DmRefusal::TooLarge });

        let status_reply = service.handle(
            &store,
            &caller,
            &DmOrderOp::Status(DmStatus { kind: DmGroupKind::SelfGroup, scope_id }),
            1_002,
        )?;
        assert_eq!(
            status_reply,
            DmOrderReply::Status { group_id: group_id.to_vec(), epoch: 1, log_seq: 1 }
        );

        let since_reply = service.handle(
            &store,
            &caller,
            &DmOrderOp::Since(DmSince { group_id: group_id.to_vec(), log_seq: 0 }),
            1_003,
        )?;
        let server_frame =
            serde_json::to_vec(&crate::GatewayServerFrame::DmOrder { reply: since_reply })?;
        assert!(
            server_frame.len() <= GATEWAY_SESSION_FRAME_MAX_BYTES,
            "single max commit server frame {} exceeds 1 MiB cap",
            server_frame.len()
        );
        Ok(())
    }

    #[test]
    fn since_splits_large_born_pq_commits_across_pages_under_one_mib_wire_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store = RouterRedbStore::open_without_wal(dir.path().join("router.redb"))?;
        let service = DmOrderService::new();
        let anchor = "B".repeat(43);
        let caller = DmCaller { anchor: &anchor, origin_node: "node.vd2", local: true };
        let scope_id = self_scope_id(&anchor).to_vec();
        let nonce = [3_u8; GROUP_NONCE_BYTES];
        let group_id = dm_scope::mls_group_id(MLS_KIND_SELF, &scope_id, &nonce);

        let first = synthetic_mls_commit(&group_id, 0, 400 * 1024);
        assert_eq!(
            service.handle(
                &store,
                &caller,
                &DmOrderOp::Submit(DmSubmit {
                    group_id: group_id.to_vec(),
                    kind: DmGroupKind::SelfGroup,
                    scope_id: scope_id.clone(),
                    epoch: 0,
                    commit: first,
                    flag: Some(DmSubmitFlag::Create),
                    nonce: nonce.to_vec(),
                    anchors: vec![anchor.clone()],
                }),
                2_000,
            )?,
            DmOrderReply::Accepted { epoch: 1, log_seq: 1 }
        );

        let second = synthetic_mls_commit(&group_id, 1, 400 * 1024);
        assert_eq!(
            service.handle(
                &store,
                &caller,
                &DmOrderOp::Submit(DmSubmit {
                    group_id: group_id.to_vec(),
                    kind: DmGroupKind::SelfGroup,
                    scope_id,
                    epoch: 1,
                    commit: second,
                    flag: None,
                    nonce: Vec::new(),
                    anchors: Vec::new(),
                }),
                2_001,
            )?,
            DmOrderReply::Accepted { epoch: 2, log_seq: 2 }
        );

        let page1 = service.handle(
            &store,
            &caller,
            &DmOrderOp::Since(DmSince { group_id: group_id.to_vec(), log_seq: 0 }),
            2_002,
        )?;
        let page1_frame =
            serde_json::to_vec(&crate::GatewayServerFrame::DmOrder { reply: page1.clone() })?;
        assert!(page1_frame.len() <= GATEWAY_SESSION_FRAME_MAX_BYTES);
        match page1 {
            DmOrderReply::Commits { entries, more } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].log_seq, 1);
                assert!(more, "second 400 KiB commit must spill to next page");
            }
            other => return Err(format!("expected Commits page 1, got {other:?}").into()),
        }

        let page2 = service.handle(
            &store,
            &caller,
            &DmOrderOp::Since(DmSince { group_id: group_id.to_vec(), log_seq: 1 }),
            2_003,
        )?;
        let page2_frame =
            serde_json::to_vec(&crate::GatewayServerFrame::DmOrder { reply: page2.clone() })?;
        assert!(page2_frame.len() <= GATEWAY_SESSION_FRAME_MAX_BYTES);
        match page2 {
            DmOrderReply::Commits { entries, more } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].log_seq, 2);
                assert!(!more);
            }
            other => return Err(format!("expected Commits page 2, got {other:?}").into()),
        }
        Ok(())
    }
}
