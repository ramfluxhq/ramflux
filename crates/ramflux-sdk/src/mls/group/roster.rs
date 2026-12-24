// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated in-log roster additions and the MLS policy hooks.

use ramflux_crypto::large_group::{EnvHeader, Envelope, JoinKind, RemoveGround, join_proof_verify};
use ramflux_mls::{CommitCtx, CommitPolicy, MemberIdentity, MlsError, RosterPolicy, WelcomeCtx};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    Parts, commit, host, join,
    store::{GroupRow, Store},
};
use crate::SdkError;

pub(super) const ADMISSIONS: &str = "rf/lg/admissions";
const HEADERS: &str = "rf/lg/policy-header";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Admission {
    pub kind: u8,
    pub join_pk_id: [u8; 32],
    pub raw: Vec<u8>,
}

pub(super) fn reset(store: &Store, id: &[u8; 32]) -> Result<(), SdkError> {
    store.put_roster(id, &[])?;
    store.write(ADMISSIONS, id, &Vec::<Admission>::new())
}

pub(super) fn raw(entry: &join::OpenedRoster) -> Vec<u8> {
    host::roster_plain(
        &entry.p,
        &entry.credential,
        &entry.device_chain,
        entry.ai_flag,
        entry.role,
        &entry.mention_key,
        entry.self_name.as_deref().unwrap_or("").as_bytes(),
        &entry.member_proof,
        &entry.key_ack,
    )
}

pub(super) fn state(entry: &Admission) -> Result<Vec<u8>, SdkError> {
    super::admission::encode(&[super::admission::Entry {
        admission: entry.clone(),
        nonce: [0; 16],
        package_ref: Vec::new(),
    }])
}

pub(super) fn remember(
    store: &Store,
    group_id: &[u8; 32],
    admission: &Admission,
) -> Result<(), SdkError> {
    let opened = join::parse_opened(&admission.raw)?;
    let mut rows: Vec<Admission> = store.read(ADMISSIONS, group_id)?.unwrap_or_default();
    rows.retain(|row| join::parse_opened(&row.raw).is_ok_and(|entry| entry.p != opened.p));
    if rows.len() >= 3100 {
        return Err(host::fail("group_full", "3000"));
    }
    rows.push(admission.clone());
    store.write(ADMISSIONS, group_id, &rows)
}

pub(super) fn verify_void(
    store: &Store,
    group: &GroupRow,
    envelope: &Envelope,
) -> Result<(), SdkError> {
    let ramflux_crypto::large_group::EnvAuth::AdminSig(signature) = &envelope.header.auth else {
        return Err(host::fail("policy_rejected", "void requires an admin signature"));
    };
    if envelope.header.group_id != group.group_id
        || envelope.header.kind != ramflux_crypto::large_group::EnvKind::Void
    {
        return Err(host::fail("policy_rejected", "void scope"));
    }
    let chain: Vec<Vec<u8>> = store.read("rf/lg/admin-chain", &group.group_id)?.unwrap_or_default();
    if verify_admin_chain(group, &chain)?.iter().any(|p| {
        ramflux_crypto::large_group::verify_envelope_sig(
            p,
            &envelope.header,
            &envelope.payload,
            signature,
        )
        .is_ok()
    }) {
        Ok(())
    } else {
        Err(host::fail("policy_rejected", "void authority"))
    }
}

pub(super) fn record_leave(
    store: &Store,
    group: &GroupRow,
    envelope: &Envelope,
) -> Result<(), SdkError> {
    let p: [u8; 32] = envelope
        .payload
        .as_slice()
        .try_into()
        .map_err(|_| host::fail("policy_rejected", "leave payload"))?;
    let ramflux_crypto::large_group::EnvAuth::PSig(signature) = &envelope.header.auth else {
        return Err(host::fail("policy_rejected", "leave signature"));
    };
    if p == group.owner_p || !store.roster(&group.group_id)?.iter().any(|row| row.p == p) {
        return Err(host::fail("policy_rejected", "leave member"));
    }
    ramflux_crypto::large_group::verify_envelope_sig(
        &p,
        &envelope.header,
        &envelope.payload,
        signature,
    )
    .map_err(|error| host::fail("policy_rejected", error.to_string()))?;
    let mut rows: Vec<[u8; 32]> = store.read("rf/lg/leaves", &group.group_id)?.unwrap_or_default();
    if !rows.contains(&p) {
        rows.push(p);
    }
    store.write("rf/lg/leaves", &group.group_id, &rows)
}

pub(super) fn prune(
    store: &Store,
    id: &[u8; 32],
    removed: &[ramflux_crypto::large_group::Removal],
) -> Result<(), SdkError> {
    if removed.is_empty() {
        return Ok(());
    }
    let mut rows: Vec<Admission> = store.read(ADMISSIONS, id)?.unwrap_or_default();
    rows.retain(|row| {
        join::parse_opened(&row.raw)
            .is_ok_and(|entry| !removed.iter().any(|removal| removal.p == entry.p))
    });
    store.write(ADMISSIONS, id, &rows)
}

pub(super) fn admission(store: &Store, id: &[u8; 32], p: &[u8; 32]) -> Result<Admission, SdkError> {
    let rows: Vec<Admission> = store.read(ADMISSIONS, id)?.unwrap_or_default();
    rows.into_iter()
        .find(|row| join::parse_opened(&row.raw).is_ok_and(|entry| &entry.p == p))
        .ok_or_else(|| host::fail("policy_rejected", "missing in-log roster entry"))
}

pub(super) fn source(
    store: &Store,
    group: &GroupRow,
    opened: &join::OpenedRoster,
) -> Result<[u8; 32], SdkError> {
    let anchor = join::credential_anchor(&opened.credential)?;
    let signature: [u8; 64] = opened
        .member_proof
        .as_slice()
        .try_into()
        .map_err(|_| host::fail("policy_rejected", "member proof length"))?;
    store
        .roster(&group.group_id)?
        .iter()
        .filter(|entry| entry.anchor == anchor)
        .find(|entry| join_proof_verify(&entry.p, &opened.p, &signature).is_ok())
        .map(|entry| entry.p)
        .ok_or_else(|| host::fail("policy_rejected", "member proof signer"))
}

pub(super) fn verify(
    store: &Store,
    group: &GroupRow,
    entry: &Admission,
) -> Result<join::OpenedRoster, SdkError> {
    let opened = join::parse_opened(&entry.raw)?;
    join::roster_checks(&group.group_id, &opened, &entry.join_pk_id)?;
    let kind = JoinKind::from_code(entry.kind)
        .map_err(|e| host::fail("policy_rejected", e.to_string()))?;
    let existing = store.roster(&group.group_id)?.iter().any(|row| row.p == opened.p);
    // Original credential bindings survive ownership changes. Existing roles come from the
    // ordered authority prefix; only a new leaf is forbidden to choose an initial admin role.
    if !existing && opened.p != group.owner_p && opened.role != host::ROLE_MEMBER {
        return Err(host::fail("policy_rejected", "new leaves cannot choose an admin role"));
    }
    if kind != JoinKind::Invite {
        source(store, group, &opened)?;
    }
    Ok(opened)
}

pub(super) fn replacement(
    store: &Store,
    group: &GroupRow,
    entry: &Admission,
) -> Result<Option<([u8; 32], u32, RemoveGround)>, SdkError> {
    let opened = verify(store, group, entry)?;
    let rows = store.roster(&group.group_id)?;
    let candidate = if entry.kind == JoinKind::Rejoin.code() {
        let old = source(store, group, &opened)?;
        rows.iter().find(|row| row.p == old).map(|row| (row, RemoveGround::Rejoin))
    } else if entry.kind == JoinKind::OwnDevice.code() {
        let anchor = join::credential_anchor(&opened.credential)?;
        let device = join::credential_device(&opened.credential)?;
        rows.iter()
            .find(|row| row.anchor == anchor && row.devices.contains(&device))
            .map(|row| (row, RemoveGround::OwnSibling))
    } else {
        None
    };
    candidate
        .map(|(row, ground)| {
            let leaf = row.leaf.ok_or_else(|| host::fail("policy_rejected", "replacement leaf"))?;
            Ok((row.p, leaf, ground))
        })
        .transpose()
}

pub(super) fn apply_state(store: &Store, group: &GroupRow, value: &Value) -> Result<(), SdkError> {
    super::admission::install(store, group, value)
}

pub(super) fn prepare(store: &Store, header: &EnvHeader) -> Result<(), SdkError> {
    store.write(
        HEADERS,
        &header.group_id,
        &Envelope { header: header.clone(), payload: Vec::new() }.encode(),
    )
}

pub(super) fn activate(store: &Store, id: &[u8; 32], added: &[[u8; 32]]) -> Result<(), SdkError> {
    for p in added {
        let entry = admission(store, id, p)?;
        let opened = join::parse_opened(&entry.raw)?;
        join::remember_roster(store, id, &opened)?;
    }
    Ok(())
}

pub(super) fn cache_tree(parts: &Parts<'_>, id: &[u8; 32]) -> Result<(), SdkError> {
    let status = parts.mls.status(id)?;
    let anchors: Vec<(u32, Option<[u8; 32]>, Option<String>)> = status
        .members
        .iter()
        .map(|row| (row.leaf, row.pseudonym_pk, row.root_commitment.clone()))
        .collect();
    let tree: Vec<([u8; 32], u32)> = status
        .members
        .into_iter()
        .filter_map(|row| row.pseudonym_pk.map(|p| (p, row.leaf)))
        .collect();
    parts.store.write("rf/lg/tree-anchors", id, &anchors)?;
    parts.store.write("rf/lg/tree", id, &tree)
}

pub(super) async fn publish_snapshot(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    now_ms: u64,
) -> Result<(), SdkError> {
    if !group.member || group.removed || group.dissolved_seq.is_some() {
        return Ok(());
    }
    // Own Add historically merges before projection. Catch it up before naming the snapshot's
    // accepted cursor, so its proof set, roster and authority all describe one applied prefix.
    super::apply::apply(parts, &group.group_id, now_ms).await?;
    *group = commit::load_group(parts.store, &group.group_id)?;
    if !group.member
        || group.removed
        || group.dissolved_seq.is_some()
        || group.applied_seq < group.log_seq
        || parts.store.outbox(&group.group_id)?.is_some()
    {
        return Ok(());
    }
    // A received removal can precede its encrypted join-key State. Keep this work due while
    // that key is unavailable; ordinary current-member sends may continue.
    if super::join_key::public_of(&group.join_sk)? != group.join_pk {
        return Ok(());
    }
    let body = snapshot_body(parts.store, group)?;
    let seq = commit::publish_state(parts, group, &body, now_ms).await?;
    tracing::debug!(
        log_seq = seq,
        commit_tokens_after_snapshot = parts.store.wallet(&group.group_id)?.spent_commit,
        group_id = %host::b64(&group.group_id),
        wallet_p = %host::b64(&super::display::our_p(&group.owner_seed)),
        "group policy snapshot published"
    );
    parts.store.write("rf/lg/snapshot-seq", &group.group_id, &seq)?;
    parts.store.remove("rf/lg/snapshot-due", &group.group_id)
}

pub(super) fn snapshot_body(store: &Store, group: &GroupRow) -> Result<Vec<u8>, SdkError> {
    super::policy_snapshot::encode(store, group)
}

pub(super) fn apply_snapshot(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    value: &Value,
    now_ms: u64,
    expected_ban_hash: &[u8; 32],
) -> Result<(), SdkError> {
    super::ban_policy::install(parts.store, group, value, expected_ban_hash)?;
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .filter(|rows| rows.len() <= 3000)
        .ok_or_else(|| host::fail("bad_request", "snapshot roster"))?;
    let tree: Vec<([u8; 32], u32)> =
        parts.store.read("rf/lg/tree", &group.group_id)?.unwrap_or_default();
    if tree.len() != entries.len() {
        return Err(host::fail("policy_rejected", "snapshot does not cover current MLS tree"));
    }
    let mut roster = Vec::new();
    let mut admissions = Vec::new();
    let admins = snapshot_admins(group, value)?;
    for value in entries {
        let field = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| host::fail("bad_request", "snapshot entry"))
        };
        let entry = Admission {
            kind: value
                .get("join_kind")
                .and_then(Value::as_u64)
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| host::fail("bad_request", "snapshot join kind"))?,
            join_pk_id: host::b64_fixed(field("join_pk_id")?)?,
            raw: host::b64_bytes(field("roster")?)?,
        };
        let opened = join::parse_opened(&entry.raw)?;
        join::roster_checks(&group.group_id, &opened, &entry.join_pk_id)?;
        if roster.iter().any(|row: &super::store::RosterEntry| row.p == opened.p) {
            return Err(host::fail("policy_rejected", "duplicate snapshot leaf"));
        }
        let leaf =
            tree.iter().find(|(p, _)| p == &opened.p).map(|(_, leaf)| *leaf).ok_or_else(|| {
                host::fail("policy_rejected", "snapshot pseudonym is not in the MLS tree")
            })?;
        super::ban_policy::admit(parts.store, group, &opened)?;
        let mut row = join::roster_entry(&opened)?;
        row.leaf = Some(leaf);
        row.role = if row.p == group.owner_p {
            host::ROLE_OWNER
        } else if admins.contains(&row.p) {
            host::ROLE_ADMIN
        } else {
            host::ROLE_MEMBER
        };
        roster.push(row);
        admissions.push(entry);
    }
    group.admin = admins.contains(&super::display::our_p(&group.owner_seed));
    parts.store.write(ADMISSIONS, &group.group_id, &admissions)?;
    parts.store.put_roster(&group.group_id, &roster)?;
    let public = host::b64_bytes(
        value
            .get("join_pk")
            .and_then(Value::as_str)
            .ok_or_else(|| host::fail("bad_request", "snapshot join key"))?,
    )?;
    if public.is_empty() || public.len() > ramflux_crypto::large_group::MAX_JOIN_PK_BYTES {
        return Err(host::fail("bad_request", "snapshot join key length"));
    }
    let own_p = super::display::our_p(&group.owner_seed);
    let own_entry = admissions
        .iter()
        .find(|entry| join::parse_opened(&entry.raw).is_ok_and(|row| row.p == own_p));
    if public != group.join_pk
        && own_entry.is_none_or(|entry| entry.join_pk_id != *blake3::hash(&public).as_bytes())
    {
        return Err(host::fail(
            "policy_rejected",
            "snapshot join key is not bound by own admission or a removal",
        ));
    }
    group.join_pk = public;
    super::rotation::receive(parts, group, value, now_ms)?;
    super::settings::receive_snapshot(parts, group, value)
}

fn snapshot_admins(group: &GroupRow, value: &Value) -> Result<Vec<[u8; 32]>, SdkError> {
    let chain = value
        .get("admin_chain")
        .and_then(Value::as_array)
        .filter(|rows| rows.len() <= 64)
        .ok_or_else(|| host::fail("bad_request", "snapshot admin chain"))?;
    let chain = chain
        .iter()
        .map(|row| {
            row.as_str()
                .ok_or_else(|| host::fail("bad_request", "admin chain entry"))
                .and_then(host::b64_bytes)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let authority = super::authority::state(group, &chain, Some(group.authority_hash))?;
    let basis = value
        .get("policy_seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| host::fail("policy_rejected", "snapshot cursor"))?;
    if authority.log_seq > basis {
        return Err(host::fail(
            "policy_rejected",
            "snapshot authority is newer than its accepted cursor",
        ));
    }
    Ok(authority.roles.into_keys().collect())
}

pub(super) fn verify_admin_chain(
    group: &GroupRow,
    chain: &[Vec<u8>],
) -> Result<Vec<[u8; 32]>, SdkError> {
    let authority = super::authority::state(group, chain, Some(group.authority_hash))?;
    Ok(authority.roles.into_keys().collect())
}

fn bound_entry(
    store: &Store,
    group: &GroupRow,
    header: &EnvHeader,
    p: &[u8; 32],
    entries: &[super::admission::Entry],
) -> Result<Admission, SdkError> {
    if !header.added_p.contains(p) {
        return admission(store, &group.group_id, p);
    }
    entries
        .iter()
        .find(|entry| join::parse_opened(&entry.admission.raw).is_ok_and(|row| row.p == *p))
        .map(|entry| entry.admission.clone())
        .ok_or_else(|| host::fail("policy_rejected", "Add lacks its batch entry"))
}

type PolicyContext = (Store, GroupRow, EnvHeader, std::sync::Arc<Vec<super::admission::Entry>>);

struct EvidenceCache {
    key: [u8; 32],
    entries: std::sync::Arc<Vec<super::admission::Entry>>,
}

pub(crate) struct GroupPolicy {
    kv: ramflux_storage::MlsKvStore,
    evidence: std::sync::Mutex<Option<EvidenceCache>>,
}

impl GroupPolicy {
    pub(crate) fn new(kv: ramflux_storage::MlsKvStore) -> Self {
        Self { kv, evidence: std::sync::Mutex::new(None) }
    }

    fn context(&self, ctx: &CommitCtx<'_>) -> Result<PolicyContext, MlsError> {
        let id: [u8; 32] = ctx.group_id.try_into().map_err(|_| denied("group id"))?;
        let store = Store::open(self.kv.clone());
        let group = store
            .group(&id)
            .map_err(|error| sdk(&error))?
            .ok_or_else(|| denied("group context"))?;
        let bytes: Vec<u8> = store
            .read(HEADERS, &id)
            .map_err(|error| sdk(&error))?
            .ok_or_else(|| denied("envelope context"))?;
        let envelope = Envelope::decode(&bytes).map_err(|_| denied("envelope header"))?;
        if envelope.header.aad_bytes() != ctx.meta || envelope.header.epoch != ctx.epoch {
            return Err(denied("commit AAD does not match its envelope"));
        }
        let mut hash = blake3::Hasher::new();
        hash.update(&bytes)
            .update(&group.epoch.to_be_bytes())
            .update(&group.authority_hash)
            .update(&group.ban_set_hash);
        let key = *hash.finalize().as_bytes();
        let mut cache =
            self.evidence.lock().map_err(|_| denied("admission evidence cache poisoned"))?;
        let entries = if let Some(hit) = cache.as_ref().filter(|hit| hit.key == key) {
            std::sync::Arc::clone(&hit.entries)
        } else {
            let entries = std::sync::Arc::new(
                super::admission::covering(&store, &group, &envelope.header)
                    .map_err(|error| sdk(&error))?,
            );
            *cache = Some(EvidenceCache { key, entries: std::sync::Arc::clone(&entries) });
            entries
        };
        Ok((store, group, envelope.header, entries))
    }
}

fn sdk(error: &SdkError) -> MlsError {
    MlsError::PolicyRejected(error.to_string())
}
fn denied(reason: &str) -> MlsError {
    MlsError::PolicyRejected(reason.to_owned())
}
fn pseudonym(identity: &MemberIdentity) -> Result<[u8; 32], MlsError> {
    match identity {
        MemberIdentity::Pseudonym { pseudonym_pk } => Ok(*pseudonym_pk),
        _ => Err(denied("group pseudonym required")),
    }
}

impl CommitPolicy for GroupPolicy {
    fn may_add_package(
        &self,
        ctx: &CommitCtx<'_>,
        committer: &MemberIdentity,
        added: &MemberIdentity,
        package_ref: &[u8],
    ) -> Result<(), MlsError> {
        self.may_add(ctx, committer, added)?;
        if !matches!(added, MemberIdentity::Pseudonym { .. }) {
            return Ok(());
        }
        let (_, _, _, entries) = self.context(ctx)?;
        let p = pseudonym(added)?;
        if entries.iter().any(|entry| {
            entry.package_ref == package_ref
                && join::parse_opened(&entry.admission.raw).is_ok_and(|row| row.p == p)
        }) {
            Ok(())
        } else {
            Err(denied("Add KeyPackage differs from its batch entry"))
        }
    }

    fn may_add(
        &self,
        ctx: &CommitCtx<'_>,
        committer: &MemberIdentity,
        added: &MemberIdentity,
    ) -> Result<(), MlsError> {
        if !matches!(added, MemberIdentity::Pseudonym { .. }) {
            return Ok(());
        }
        let (store, group, header, entries) = self.context(ctx)?;
        let p = pseudonym(added)?;
        if !header.added_p.contains(&p) {
            return Err(denied("unlisted Add"));
        }
        let entry =
            bound_entry(&store, &group, &header, &p, &entries).map_err(|error| sdk(&error))?;
        let opened = verify(&store, &group, &entry).map_err(|error| sdk(&error))?;
        super::ban_policy::admit(&store, &group, &opened).map_err(|error| sdk(&error))?;
        if entry.kind == JoinKind::Invite.code() && group.approval {
            let author = pseudonym(committer)?;
            if author != group.owner_p
                && !store
                    .roster(&group.group_id)
                    .map_err(|error| sdk(&error))?
                    .iter()
                    .any(|row| row.p == author && row.role == host::ROLE_ADMIN)
            {
                return Err(denied("invite requires an admin commit"));
            }
        }
        Ok(())
    }

    fn may_remove(
        &self,
        ctx: &CommitCtx<'_>,
        committer: &MemberIdentity,
        _proposer: &MemberIdentity,
        removed: &MemberIdentity,
    ) -> Result<(), MlsError> {
        if !matches!(removed, MemberIdentity::Pseudonym { .. }) {
            return Ok(());
        }
        let (store, group, header, entries) = self.context(ctx)?;
        let target = pseudonym(removed)?;
        let author = pseudonym(committer)?;
        if target == group.owner_p {
            return Err(denied("owner protected"));
        }
        let removal = header
            .removed
            .iter()
            .find(|row| row.p == target)
            .ok_or_else(|| denied("unlisted Remove"))?;
        let rows = store.roster(&group.group_id).map_err(|error| sdk(&error))?;
        match removal.ground {
            RemoveGround::Admin | RemoveGround::Ban
                if author == group.owner_p
                    || rows.iter().any(|row| row.p == author && row.role == host::ROLE_ADMIN) =>
            {
                Ok(())
            }
            RemoveGround::Leave
                if store
                    .read::<Vec<[u8; 32]>>("rf/lg/leaves", &group.group_id)
                    .map_err(|error| sdk(&error))?
                    .unwrap_or_default()
                    .contains(&target) =>
            {
                Ok(())
            }
            RemoveGround::OwnSibling => {
                let own = rows
                    .iter()
                    .find(|row| row.p == author)
                    .ok_or_else(|| denied("committer roster"))?;
                if rows.iter().any(|row| row.p == target && row.anchor == own.anchor) {
                    Ok(())
                } else {
                    Err(denied("own sibling anchor"))
                }
            }
            RemoveGround::Rejoin => {
                for p in &header.added_p {
                    let entry = bound_entry(&store, &group, &header, p, &entries)
                        .map_err(|error| sdk(&error))?;
                    let opened = verify(&store, &group, &entry).map_err(|error| sdk(&error))?;
                    if entry.kind == JoinKind::Rejoin.code()
                        && source(&store, &group, &opened).map_err(|error| sdk(&error))? == target
                    {
                        return Ok(());
                    }
                }
                Err(denied("rejoin replacement proof"))
            }
            _ => Err(denied("removal ground")),
        }
    }

    fn check_delta(
        &self,
        ctx: &CommitCtx<'_>,
        committer: &MemberIdentity,
        added: &[MemberIdentity],
        removed: &[MemberIdentity],
    ) -> Result<(), MlsError> {
        if !matches!(committer, MemberIdentity::Pseudonym { .. }) {
            return Ok(());
        }
        let (store, group, header, entries) = self.context(ctx)?;
        let actual_adds = added.iter().map(pseudonym).collect::<Result<Vec<_>, _>>()?;
        let mut actual_removes = removed.iter().map(pseudonym).collect::<Result<Vec<_>, _>>()?;
        if header.authority_hash != group.authority_hash {
            return Err(denied("commit authority prefix"));
        }
        if let ramflux_crypto::large_group::Lifecycle::Transfer(record) = &header.lifecycle {
            record.verify(&group.group_id).map_err(|_| denied("transfer signature"))?;
            let authority =
                super::authority::current(&store, &group).map_err(|error| sdk(&error))?;
            let target = store.roster(&group.group_id).map_err(|error| sdk(&error))?;
            let leaves: Vec<[u8; 32]> = store
                .read("rf/lg/leaves", &group.group_id)
                .map_err(|error| sdk(&error))?
                .unwrap_or_default();
            if pseudonym(committer)? != authority.owner_p
                || record.body.old_owner_p != authority.owner_p
                || record.body.previous_hash != authority.hash
                || record.body.expected_epoch != ctx.epoch
                || record.body.authority_seq
                    != u64::try_from(authority.count)
                        .map_err(|_| denied("authority count"))?
                        .checked_add(1)
                        .ok_or_else(|| denied("authority count"))?
                || !added.is_empty()
                || !removed.is_empty()
                || !target.iter().any(|row| row.p == record.body.new_owner_p && row.leaf.is_some())
                || leaves.contains(&record.body.new_owner_p)
            {
                return Err(denied("transfer authority or membership"));
            }
        }
        if header.removed.iter().any(|r| r.ground == RemoveGround::Ban) {
            let rows = store.roster(&group.group_id).map_err(|e| sdk(&e))?;
            super::ban_policy::verify_batch(&group, &rows, &header).map_err(|e| sdk(&e))?;
        }
        let expected_adds = &header.added_p;
        let mut expected_removes: Vec<_> = header.removed.iter().map(|row| row.p).collect();
        actual_removes.sort_unstable();
        expected_removes.sort_unstable();
        if actual_adds.as_slice() != expected_adds.as_slice() || actual_removes != expected_removes
        {
            return Err(denied("header delta"));
        }
        for p in &actual_adds {
            let entry =
                bound_entry(&store, &group, &header, p, &entries).map_err(|error| sdk(&error))?;
            if entry.kind == JoinKind::Rejoin.code() {
                let opened = verify(&store, &group, &entry).map_err(|error| sdk(&error))?;
                if !actual_removes
                    .contains(&source(&store, &group, &opened).map_err(|error| sdk(&error))?)
                {
                    return Err(denied("rejoin must remove old leaf in the same commit"));
                }
            }
        }
        Ok(())
    }
}

impl RosterPolicy for GroupPolicy {
    fn accept_member(&self, ctx: &CommitCtx<'_>, member: &MemberIdentity) -> Result<(), MlsError> {
        if !matches!(member, MemberIdentity::Pseudonym { .. }) {
            return Ok(());
        }
        let (store, group, header, entries) = self.context(ctx)?;
        let entry = bound_entry(&store, &group, &header, &pseudonym(member)?, &entries)
            .map_err(|error| sdk(&error))?;
        let opened = verify(&store, &group, &entry).map_err(|error| sdk(&error))?;
        super::ban_policy::admit(&store, &group, &opened).map_err(|error| sdk(&error))?;
        Ok(())
    }

    fn accept_successor(
        &self,
        _ctx: &CommitCtx<'_>,
        old: &MemberIdentity,
        new: &MemberIdentity,
    ) -> Result<(), MlsError> {
        if !matches!(old, MemberIdentity::Pseudonym { .. })
            && !matches!(new, MemberIdentity::Pseudonym { .. })
        {
            return Ok(());
        }
        if pseudonym(old)? == pseudonym(new)? {
            Ok(())
        } else {
            Err(denied("group leaf key changes require rejoin"))
        }
    }

    fn accept_welcome(
        &self,
        ctx: &WelcomeCtx<'_>,
        members: &[MemberIdentity],
    ) -> Result<(), MlsError> {
        if members.iter().all(|member| !matches!(member, MemberIdentity::Pseudonym { .. })) {
            return Ok(());
        }
        let id: [u8; 32] = ctx.group_id.try_into().map_err(|_| denied("Welcome group id"))?;
        let store = Store::open(self.kv.clone());
        let pending = store
            .pending()
            .map_err(|error| sdk(&error))?
            .into_iter()
            .find(|row| row.group_id == id)
            .ok_or_else(|| denied("unsolicited Welcome"))?;
        let group = store
            .group(&id)
            .map_err(|error| sdk(&error))?
            .ok_or_else(|| denied("Welcome genesis"))?;
        let keys = members.iter().map(pseudonym).collect::<Result<Vec<_>, _>>()?;
        if !keys.contains(&pending.p) || !keys.contains(&group.owner_p) {
            return Err(denied("Welcome lacks joiner or owner"));
        }
        // Device names are not trusted from this tree. The following encrypted snapshot
        // supplies independently verified device chains for display.
        Ok(())
    }
}
