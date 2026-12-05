// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded private anchor index and per-identifier evidence, staged with MLS projection.

use super::{
    ban_evidence::{Proof, reject},
    host, join,
    store::{GroupRow, RosterEntry, Store},
};
use crate::SdkError;
use ramflux_crypto::large_group::{
    BanId, LogView, MAX_ACTIVE_BAN_PROOF_BYTES, MAX_ACTIVE_BANS, active_ban_set_hash,
};
use serde::{
    Deserialize, Serialize, Serializer,
    ser::{Error as _, SerializeMap},
};
use serde_json::Value;
use std::collections::BTreeMap;

const INDEX: &str = "rf/lg/ban-index";
const PROOF: &str = "rf/lg/ban-proof";
const INDEX_BYTES: usize = 1024 * 1024;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    ready: bool,
    anchors: BTreeMap<String, AnchorBan>,
    proof_bytes: usize,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorBan {
    ids: Vec<BanId>,
    ban_log_seq: u64,
    banned_by_p: String,
}

fn include(index: &mut Index, anchor: String, id: BanId, seq: u64, by_p: &[u8; 32]) {
    let row = index.anchors.entry(anchor).or_default();
    row.ids.push(id);
    if seq >= row.ban_log_seq {
        row.ban_log_seq = seq;
        row.banned_by_p = host::b64(by_p);
    }
}

fn key(gid: &[u8; 32], id: &BanId) -> Vec<u8> {
    [gid.as_slice(), id.as_slice()].concat()
}
fn load(store: &Store, gid: &[u8; 32]) -> Result<Index, SdkError> {
    Ok(store.read(INDEX, gid)?.unwrap_or_default())
}
fn ids(index: &Index) -> Vec<BanId> {
    let mut ids: Vec<_> = index.anchors.values().flat_map(|row| row.ids.iter()).copied().collect();
    ids.sort_unstable();
    ids
}
fn put(store: &Store, gid: &[u8; 32], index: &Index) -> Result<[u8; 32], SdkError> {
    let ids = ids(index);
    if ids.len() > MAX_ACTIVE_BANS
        || index.anchors.len() > MAX_ACTIVE_BANS
        || index.proof_bytes > MAX_ACTIVE_BAN_PROOF_BYTES
        || serde_json::to_vec(index).map_err(reject)?.len() > INDEX_BYTES
    {
        return Err(host::fail("ban_capacity", "active policy capacity"));
    }
    let hash = active_ban_set_hash(gid, &ids).map_err(reject)?;
    store.write(INDEX, gid, index)?;
    Ok(hash)
}

pub(super) fn initialize(store: &Store, gid: &[u8; 32]) -> Result<(), SdkError> {
    put(store, gid, &Index { ready: true, ..Index::default() })?;
    Ok(())
}
pub(super) fn require_ready(store: &Store, gid: &[u8; 32]) -> Result<(), SdkError> {
    if load(store, gid)?.ready {
        Ok(())
    } else {
        Err(host::fail("policy_not_ready", "complete group policy required"))
    }
}
pub(super) fn banned(store: &Store, gid: &[u8; 32], anchor: &str) -> Result<bool, SdkError> {
    require_ready(store, gid)?;
    Ok(load(store, gid)?.anchors.contains_key(anchor))
}
/// One active ban as the local index holds it (no host call).
pub(super) struct ListedBan {
    pub anchor: String,
    pub ban_log_seq: u64,
    pub banned_by_p: String,
}

/// Active bans, newest first (ban log sequence descending, then anchor).
pub(super) fn listing(store: &Store, gid: &[u8; 32]) -> Result<Vec<ListedBan>, SdkError> {
    require_ready(store, gid)?;
    let mut rows: Vec<ListedBan> = load(store, gid)?
        .anchors
        .into_iter()
        .map(|(anchor, row)| ListedBan {
            anchor,
            ban_log_seq: row.ban_log_seq,
            banned_by_p: row.banned_by_p,
        })
        .collect();
    rows.sort_by(|a, b| b.ban_log_seq.cmp(&a.ban_log_seq).then_with(|| a.anchor.cmp(&b.anchor)));
    Ok(rows)
}

pub(super) fn admit(
    store: &Store,
    group: &GroupRow,
    opened: &join::OpenedRoster,
) -> Result<(), SdkError> {
    if banned(store, &group.group_id, &join::credential_anchor(&opened.credential)?)? {
        return Err(host::fail("banned", "verified anchor is banned"));
    }
    Ok(())
}
pub(super) fn active_for(
    store: &Store,
    gid: &[u8; 32],
    anchor: &str,
) -> Result<Vec<BanId>, SdkError> {
    require_ready(store, gid)?;
    Ok(load(store, gid)?.anchors.remove(anchor).map_or_else(Vec::new, |row| row.ids))
}
pub(super) fn proof(store: &Store, gid: &[u8; 32], id: &BanId) -> Result<Proof, SdkError> {
    store.read(PROOF, &key(gid, id))?.ok_or_else(|| reject("missing active ban proof"))
}

pub(super) fn preflight(
    store: &Store,
    group: &GroupRow,
    anchor: &str,
    binding_bytes: usize,
    receipt_bytes: usize,
    snapshot_bytes: usize,
) -> Result<(), SdkError> {
    require_ready(store, &group.group_id)?;
    let index = load(store, &group.group_id)?;
    // Charge the exact fixed-width receipt and a bounded witness before removing any leaf.
    if ids(&index).len() >= MAX_ACTIVE_BANS
        || (!index.anchors.contains_key(anchor) && index.anchors.len() >= MAX_ACTIVE_BANS)
        || index.proof_bytes.saturating_add(binding_bytes).saturating_add(receipt_bytes)
            > MAX_ACTIVE_BAN_PROOF_BYTES
        || serde_json::to_vec(&index).map_err(reject)?.len().saturating_add(anchor.len() + 512)
            > INDEX_BYTES
        || snapshot_bytes.saturating_add((binding_bytes + receipt_bytes).div_ceil(3) * 4 + 1024)
            > 15 * 1024 * 1024
    {
        return Err(host::fail("ban_capacity", "complete policy snapshot capacity"));
    }
    Ok(())
}

pub(super) fn accept(
    store: &Store,
    group: &mut GroupRow,
    entry: &LogView,
    before: &[RosterEntry],
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    if !header
        .removed
        .iter()
        .any(|row| row.ground == ramflux_crypto::large_group::RemoveGround::Ban)
    {
        return Ok(());
    }
    let mut index = load(store, &group.group_id)?;
    if ids(&index).contains(&header.post_id) {
        return Ok(());
    }
    require_ready(store, &group.group_id)?;
    super::ban::remember_undo(store, group, entry, before)?;
    super::ban::clear_prepared_blob(store, &group.group_id)?;
    clear_candidate(store, &group.group_id)?;
    let proof = Proof::capture(store, group, entry, before)?;
    let verified = proof.verify(store, group)?;
    if verified.receipt.body.ban_log_seq != entry.seq
        || verified.receipt.body.accepted_entry_hash != entry.entry_hash()
    {
        return Err(reject("ban log receipt"));
    }
    let anchor = verify_batch(group, before, header)?;
    if anchor != verified.subject.anchor {
        return Err(reject("ban credential anchor binding"));
    }
    include(&mut index, anchor, header.post_id, entry.seq, &verified.by_p);
    index.proof_bytes =
        index.proof_bytes.checked_add(verified.bytes).ok_or_else(|| reject("ban proof budget"))?;
    group.ban_set_hash = put(store, &group.group_id, &index)?;
    store.write(PROOF, &key(&group.group_id, &header.post_id), &proof)
}

pub(super) fn revoke(
    store: &Store,
    group: &mut GroupRow,
    revoked: &[BanId],
) -> Result<Vec<RosterEntry>, SdkError> {
    require_ready(store, &group.group_id)?;
    let mut index = load(store, &group.group_id)?;
    let mut subjects = BTreeMap::new();
    for id in revoked {
        let verified = proof(store, &group.group_id, id)?.verify(store, group)?;
        let row = index
            .anchors
            .get_mut(&verified.subject.anchor)
            .ok_or_else(|| reject("revoked inactive ban"))?;
        if !row.ids.contains(id) {
            return Err(reject("revoked inactive identifier"));
        }
        row.ids.retain(|value| value != id);
        index.proof_bytes = index
            .proof_bytes
            .checked_sub(verified.bytes)
            .ok_or_else(|| reject("proof budget underflow"))?;
        subjects.insert(verified.subject.anchor.clone(), verified.subject);
        // The host retains the receipt and service history is untouched; only active proof rows count here.
        store.remove(PROOF, &key(&group.group_id, id))?;
    }
    index.anchors.retain(|_, row| !row.ids.is_empty());
    for row in index.anchors.values_mut() {
        row.ban_log_seq = 0;
        for id in &row.ids {
            let verified = proof(store, &group.group_id, id)?.verify(store, group)?;
            if verified.receipt.body.ban_log_seq >= row.ban_log_seq {
                row.ban_log_seq = verified.receipt.body.ban_log_seq;
                row.banned_by_p = host::b64(&verified.by_p);
            }
        }
    }
    group.ban_set_hash = put(store, &group.group_id, &index)?;
    Ok(subjects.into_values().collect())
}

#[derive(Serialize)]
pub(super) struct Snapshot<'a> {
    set_hash: String,
    proofs: SnapshotProofs<'a>,
}
struct SnapshotProofs<'a> {
    store: &'a Store,
    group_id: [u8; 32],
    ids: Vec<BanId>,
}
impl Serialize for SnapshotProofs<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.ids.len()))?;
        for id in &self.ids {
            let record = proof(self.store, &self.group_id, id).map_err(S::Error::custom)?;
            map.serialize_entry(&host::b64(id), &record)?;
        }
        map.end()
    }
}

pub(super) fn snapshot<'a>(store: &'a Store, group: &GroupRow) -> Result<Snapshot<'a>, SdkError> {
    require_ready(store, &group.group_id)?;
    let index = load(store, &group.group_id)?;
    let ids = ids(&index);
    if active_ban_set_hash(&group.group_id, &ids).map_err(reject)? != group.ban_set_hash {
        return Err(reject("snapshot policy index commitment"));
    }
    Ok(Snapshot {
        set_hash: host::b64(&group.ban_set_hash),
        proofs: SnapshotProofs { store, group_id: group.group_id, ids },
    })
}

pub(super) fn install(
    store: &Store,
    group: &mut GroupRow,
    value: &Value,
    expected_hash: &[u8; 32],
) -> Result<(), SdkError> {
    let basis = value
        .get("policy_seq")
        .and_then(Value::as_u64)
        .filter(|seq| *seq <= group.applied_seq)
        .ok_or_else(|| reject("snapshot accepted cursor"))?;
    if value.get("policy_epoch").and_then(Value::as_u64) != Some(group.epoch) {
        return Err(reject("snapshot MLS epoch"));
    }
    let policy = value.get("ban_policy").ok_or_else(|| reject("missing complete ban policy"))?;
    let hash: [u8; 32] = host::b64_fixed(
        policy.get("set_hash").and_then(Value::as_str).ok_or_else(|| reject("policy hash"))?,
    )?;
    let proofs = policy
        .get("proofs")
        .and_then(Value::as_object)
        .filter(|v| v.len() <= MAX_ACTIVE_BANS)
        .ok_or_else(|| reject("policy proof count"))?;
    let mut index = Index { ready: true, ..Index::default() };
    for (id, value) in proofs {
        let id: BanId = host::b64_fixed(id)?;
        let text =
            |name| value.get(name).and_then(Value::as_str).ok_or_else(|| reject("policy evidence"));
        let record = Proof {
            receipt: text("receipt")?.to_owned(),
            credential_binding: text("credential_binding")?.to_owned(),
        };
        let verified = record.verify(store, group)?;
        if verified.receipt.body.ban_id != id || verified.receipt.body.ban_log_seq > basis {
            return Err(reject("policy proof identifier"));
        }
        index.proof_bytes = index
            .proof_bytes
            .checked_add(verified.bytes)
            .ok_or_else(|| reject("proof size overflow"))?;
        include(
            &mut index,
            verified.subject.anchor,
            id,
            verified.receipt.body.ban_log_seq,
            &verified.by_p,
        );
        if index.proof_bytes > MAX_ACTIVE_BAN_PROOF_BYTES {
            return Err(reject("snapshot proof byte bound"));
        }
        store.write(PROOF, &key(&group.group_id, &id), &record)?;
    }
    if active_ban_set_hash(&group.group_id, &ids(&index)).map_err(reject)? != hash
        || hash != *expected_hash
    {
        return Err(reject("snapshot must cover complete preceding active set"));
    }
    for old in ids(&load(store, &group.group_id)?) {
        if !proofs.contains_key(&host::b64(&old)) {
            store.remove(PROOF, &key(&group.group_id, &old))?;
        }
    }
    group.ban_set_hash = put(store, &group.group_id, &index)?;
    Ok(())
}

pub(super) fn check_prefix(
    store: &Store,
    group: &GroupRow,
    entry: &LogView,
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    if header.ban_set_hash == group.ban_set_hash {
        return Ok(());
    }
    if header.kind == ramflux_crypto::large_group::EnvKind::Void {
        let target = ramflux_crypto::large_group::parse_void_payload(&entry.envelope.payload)
            .map_err(reject)?;
        if matches_corrective_void(store, group, target, entry)? {
            return Ok(());
        }
    } else if intermediate(header) {
        let candidate: Option<Candidate> = store.read(CANDIDATE, &group.group_id)?;
        if candidate.is_some_and(|c| {
            group.applied_seq >= c.seq && c.applies(group) && header.ban_set_hash == c.after_hash
        }) {
            return Ok(());
        }
    }
    Err(reject("entry ban-set prefix"))
}

/// A retained closure may name a newer policy. Keep evidence without claiming it is current.
pub(super) fn freeze(store: &Store, gid: &[u8; 32]) -> Result<(), SdkError> {
    let mut index = load(store, gid)?;
    index.ready = false;
    clear_candidate(store, gid)?;
    store.write(INDEX, gid, &index)
}

pub(super) fn barrier(store: &Store, gid: &[u8; 32]) -> Result<(), SdkError> {
    for id in ids(&load(store, gid)?) {
        store.remove(PROOF, &key(gid, &id))?;
    }
    clear_candidate(store, gid)?;
    store.write(INDEX, gid, &Index::default())
}

/// Called only after the queued roster's existing pure credential checks. The transport sends
/// this inside the same fixed-width generic HPKE note used for ordinary eligibility hints.
pub(super) fn evidence_for(
    store: &Store,
    group: &GroupRow,
    opened: &join::OpenedRoster,
) -> Result<Option<ramflux_crypto::large_group::BanEvidence>, SdkError> {
    let anchor = join::credential_anchor(&opened.credential)?;
    let Some(id) = active_for(store, &group.group_id, &anchor)?.into_iter().next() else {
        return Ok(None);
    };
    let record = proof(store, &group.group_id, &id)?;
    let verified = record.verify(store, group)?;
    Ok(Some(ramflux_crypto::large_group::BanEvidence {
        receipt: verified.receipt,
        credential_binding: host::b64_bytes(&record.credential_binding)?,
    }))
}

/// Advisory only: this result never consumes a pending request or deletes a `KeyPackage`. The
/// shared join state machine must durably reconcile its signed cancellation with Add's CAS.
pub(super) fn verify_evidence(
    genesis: &[u8],
    authority: &[Vec<u8>],
    evidence: &ramflux_crypto::large_group::BanEvidence,
    set: &ramflux_crypto::large_group::ActiveBanSet,
    poll_nonce: &[u8; 16],
    own_anchor: &str,
) -> Result<bool, SdkError> {
    let installed = ramflux_crypto::large_group::Genesis::decode(genesis).map_err(reject)?;
    set.verify(&installed.host_head_pk, &installed.group_id(), poll_nonce).map_err(reject)?;
    let record = Proof {
        receipt: host::b64(&evidence.receipt.encode().map_err(reject)?),
        credential_binding: host::b64(&evidence.credential_binding),
    };
    let verified = record.verify_prefix(genesis, authority)?;
    Ok(verified.subject.anchor == own_anchor
        && verified.receipt.body.ban_log_seq <= set.head_seq
        && set.ids.binary_search(&verified.receipt.body.ban_id).is_ok())
}

pub(super) fn verify_batch(
    group: &GroupRow,
    before: &[RosterEntry],
    header: &ramflux_crypto::large_group::EnvHeader,
) -> Result<String, SdkError> {
    let first = header.removed.first().ok_or_else(|| reject("empty ban batch"))?;
    let subject =
        before.iter().find(|r| r.p == first.p).ok_or_else(|| reject("unknown banned anchor"))?;
    let mut all: Vec<_> = before
        .iter()
        .filter(|r| r.anchor == subject.anchor && r.leaf.is_some())
        .map(|r| r.p)
        .collect();
    let mut named: Vec<_> = header.removed.iter().map(|r| r.p).collect();
    all.sort_unstable();
    named.sort_unstable();
    if all != named || before.iter().any(|r| r.anchor == subject.anchor && r.p == group.owner_p) {
        return Err(reject("ban must cover every leaf of one non-owner anchor"));
    }
    Ok(subject.anchor.clone())
}

const CANDIDATE: &str = "rf/lg/ban-candidate";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    seq: u64,
    epoch_after: u64,
    previous_hash: [u8; 32],
    after_hash: [u8; 32],
    authority_hash: [u8; 32],
}

impl Candidate {
    fn applies(&self, group: &GroupRow) -> bool {
        self.previous_hash == group.ban_set_hash
            && self.authority_hash == group.authority_hash
            && group.epoch.checked_add(1) == Some(self.epoch_after)
    }
}

pub(super) fn remember_candidate(
    store: &Store,
    group: &GroupRow,
    entry: &LogView,
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    if !header.removed.iter().any(|r| r.ground == ramflux_crypto::large_group::RemoveGround::Ban) {
        return Ok(());
    }
    let index = load(store, &group.group_id)?;
    if !index.ready {
        return Ok(());
    }
    let receipt =
        ramflux_crypto::large_group::BanReceipt::decode(&entry.ban_receipt).map_err(reject)?;
    let genesis = ramflux_crypto::large_group::Genesis::decode(&group.genesis).map_err(reject)?;
    receipt.verify(&genesis.host_head_pk, &group.group_id).map_err(reject)?;
    if receipt.body.ban_id != header.post_id
        || receipt.body.ban_log_seq != entry.seq
        || receipt.body.accepted_entry_hash != entry.entry_hash()
        || receipt.body.authority_hash != header.authority_hash
    {
        return Err(reject("corrective ban receipt binding"));
    }
    let mut ids = ids(&index);
    if active_ban_set_hash(&group.group_id, &ids).map_err(reject)? != group.ban_set_hash {
        return Err(reject("corrective ban prefix"));
    }
    ids.push(header.post_id);
    ids.sort_unstable();
    store.write(
        CANDIDATE,
        &group.group_id,
        &Candidate {
            seq: entry.seq,
            epoch_after: header
                .epoch
                .checked_add(1)
                .ok_or_else(|| reject("corrective epoch overflow"))?,
            previous_hash: group.ban_set_hash,
            authority_hash: group.authority_hash,
            after_hash: active_ban_set_hash(&group.group_id, &ids).map_err(reject)?,
        },
    )
}

pub(super) fn corrective_void_prefix(
    store: &Store,
    group: &GroupRow,
    target: u64,
) -> Result<Option<([u8; 32], u64)>, SdkError> {
    let candidate: Option<Candidate> = store.read(CANDIDATE, &group.group_id)?;
    Ok(candidate
        .filter(|c| c.seq == target && c.applies(group))
        .map(|c| (c.after_hash, c.epoch_after)))
}

fn intermediate(header: &ramflux_crypto::large_group::EnvHeader) -> bool {
    use ramflux_crypto::large_group::{EnvKind, Lifecycle};
    matches!(
        header.kind,
        EnvKind::Post
            | EnvKind::Tombstone
            | EnvKind::Proposal
            | EnvKind::State
            | EnvKind::Leave
            | EnvKind::Roll
    ) && matches!(header.lifecycle, Lifecycle::None)
        && header.revoke_ban_ids.is_empty()
}

pub(super) fn corrective_target(
    store: &Store,
    group: &GroupRow,
    entry: &LogView,
) -> Result<Option<u64>, SdkError> {
    let candidate: Option<Candidate> = store.read(CANDIDATE, &group.group_id)?;
    Ok(candidate
        .filter(|c| {
            c.applies(group)
                && (entry.seq == c.seq
                    || (group.applied_seq >= c.seq
                        && entry.envelope.header.epoch == c.epoch_after
                        && entry.envelope.header.ban_set_hash == c.after_hash
                        && intermediate(&entry.envelope.header)))
        })
        .map(|c| c.seq))
}

pub(super) fn matches_corrective_void(
    store: &Store,
    group: &GroupRow,
    target: u64,
    entry: &LogView,
) -> Result<bool, SdkError> {
    Ok(corrective_void_prefix(store, group, target)?.is_some_and(|(hash, epoch)| {
        entry.envelope.header.ban_set_hash == hash
            && entry.envelope.header.epoch == epoch
            && entry.envelope.header.authority_hash == group.authority_hash
    }))
}

pub(super) fn clear_candidate(store: &Store, gid: &[u8; 32]) -> Result<(), SdkError> {
    store.remove(CANDIDATE, gid)
}
