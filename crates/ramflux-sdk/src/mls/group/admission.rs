// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Encrypted admission batches and exact pre-Commit evidence binding.

use ramflux_crypto::large_group::EnvHeader;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    host, join, roster,
    store::{GroupRow, Store},
};
use crate::SdkError;

pub(super) const MAX_ENTRIES: usize = 32;
pub(super) const MAX_BYTES: usize = 1024 * 1024;
const BATCHES: &str = "rf/lg/admission-evidence";
const INDEX: &str = "rf/lg/admission-evidence-index";
const MAX_BATCHES: usize = 32;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Entry {
    pub admission: roster::Admission,
    pub nonce: [u8; 16],
    pub package_ref: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Slot {
    id: [u8; 16],
    epoch: u64,
    authority: [u8; 32],
    bans: [u8; 32],
}

#[derive(Clone, Serialize, Deserialize)]
struct Batch {
    epoch: u64,
    authority: [u8; 32],
    bans: [u8; 32],
    entries: Vec<Entry>,
}

pub(super) fn commit_id(
    group_id: &[u8; 32],
    epoch: u64,
    authority: &[u8; 32],
    bans: &[u8; 32],
    entries: &[Entry],
) -> Result<[u8; 16], SdkError> {
    // Fixed scope fields and length-delimited binary entries avoid JSON serialization ambiguity.
    let mut hash = blake3::Hasher::new_derive_key("ramflux encrypted admission batch commit id");
    hash.update(group_id).update(&epoch.to_be_bytes()).update(authority).update(bans);
    hash.update(
        &u32::try_from(entries.len())
            .map_err(|_| host::fail("too_large", "admission entries"))?
            .to_be_bytes(),
    );
    for entry in entries {
        hash.update(&[entry.admission.kind])
            .update(&entry.admission.join_pk_id)
            .update(&entry.nonce);
        hash.update(
            &u32::try_from(entry.package_ref.len())
                .map_err(|_| host::fail("too_large", "package reference"))?
                .to_be_bytes(),
        );
        hash.update(&entry.package_ref);
        hash.update(
            &u32::try_from(entry.admission.raw.len())
                .map_err(|_| host::fail("too_large", "admission entry"))?
                .to_be_bytes(),
        );
        hash.update(&entry.admission.raw);
    }
    hash.finalize()
        .as_bytes()
        .get(..16)
        .ok_or_else(|| host::fail("internal", "batch hash width"))?
        .try_into()
        .map_err(|_| host::fail("internal", "batch id width"))
}

pub(super) fn encode(entries: &[Entry]) -> Result<Vec<u8>, SdkError> {
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(host::fail("bad_request", "admission batch count"));
    }
    let values: Vec<Value> = entries
        .iter()
        .map(|entry| {
            json!({
                "join_kind": entry.admission.kind,
                "join_pk_id": host::b64(&entry.admission.join_pk_id),
                "roster": host::b64(&entry.admission.raw),
                "request_nonce": host::b64(&entry.nonce),
                "key_package_ref": host::b64(&entry.package_ref),
            })
        })
        .collect();
    let bytes = json!({"kind":"roster", "entries": values}).to_string().into_bytes();
    if bytes.len() > MAX_BYTES {
        return Err(host::fail("too_large", "admission batch exceeds 1 MiB"));
    }
    Ok(bytes)
}

fn require_fields(value: &Value, names: &[&str]) -> Result<(), SdkError> {
    if !value.as_object().is_some_and(|object| {
        object.len() == names.len() && object.keys().all(|key| names.contains(&key.as_str()))
    }) {
        return Err(host::fail("policy_rejected", "unknown or missing admission field"));
    }
    Ok(())
}

fn evidence_key(group: &[u8; 32], id: &[u8; 16]) -> Vec<u8> {
    let mut key = group.to_vec();
    key.extend_from_slice(id);
    key
}

pub(super) fn decode(value: &Value) -> Result<Vec<Entry>, SdkError> {
    if !value.as_object().is_some_and(|object| {
        object.contains_key("kind")
            && object.contains_key("entries")
            && object.keys().all(|key| {
                ["kind", "entries", "name", "description", "approval"].contains(&key.as_str())
            })
    }) {
        return Err(host::fail("policy_rejected", "unknown or missing admission field"));
    }
    if value.get("kind").and_then(Value::as_str) != Some("roster") {
        return Err(host::fail("policy_rejected", "admission State kind"));
    }
    let values = value
        .get("entries")
        .and_then(Value::as_array)
        .filter(|entries| !entries.is_empty() && entries.len() <= MAX_ENTRIES)
        .ok_or_else(|| host::fail("policy_rejected", "admission batch count"))?;
    values
        .iter()
        .map(|value| {
            require_fields(
                value,
                &["join_kind", "join_pk_id", "roster", "request_nonce", "key_package_ref"],
            )?;
            let field = |name| {
                value
                    .get(name)
                    .and_then(Value::as_str)
                    .ok_or_else(|| host::fail("policy_rejected", "admission entry field"))
            };
            Ok(Entry {
                admission: roster::Admission {
                    kind: value
                        .get("join_kind")
                        .and_then(Value::as_u64)
                        .and_then(|kind| u8::try_from(kind).ok())
                        .ok_or_else(|| host::fail("policy_rejected", "admission join kind"))?,
                    join_pk_id: host::b64_fixed(field("join_pk_id")?)?,
                    raw: host::b64_bytes(field("roster")?)?,
                },
                nonce: host::b64_fixed(field("request_nonce")?)?,
                package_ref: host::b64_bytes(field("key_package_ref")?)?,
            })
        })
        .collect()
}

pub(super) fn install(store: &Store, group: &GroupRow, value: &Value) -> Result<(), SdkError> {
    let entries = decode(value)?;
    let mut pseudonyms = Vec::new();
    let mut packages = Vec::new();
    let mut nonces = Vec::new();
    for entry in &entries {
        let opened = roster::verify(store, group, &entry.admission)?;
        let owner_seed = opened.p == group.owner_p
            && group.leaf_count == 1
            && entry.package_ref.is_empty()
            && entry.nonce == [0; 16];
        if !owner_seed {
            super::ban_policy::admit(store, group, &opened)?;
            // A KeyPackageRef is one hash of the group suite (48 bytes for SHA-384).
            if entry.package_ref.len() != ramflux_mls::DEFAULT_SUITE.hash_length()
                || entry.nonce == [0; 16]
            {
                return Err(host::fail("policy_rejected", "admission package/nonce binding"));
            }
        }
        if pseudonyms.contains(&opened.p)
            || packages.contains(&entry.package_ref)
            || nonces.contains(&entry.nonce)
        {
            return Err(host::fail("policy_rejected", "duplicate admission entry"));
        }
        if entries.len() > 1 && roster::replacement(store, group, &entry.admission)?.is_some() {
            return Err(host::fail("policy_rejected", "replacement in Add-only batch"));
        }
        pseudonyms.push(opened.p);
        packages.push(entry.package_ref.clone());
        nonces.push(entry.nonce);
    }
    store.project(|pending| {
        for entry in &entries {
            roster::remember(pending, &group.group_id, &entry.admission)?;
        }
        let id = commit_id(
            &group.group_id,
            group.epoch,
            &group.authority_hash,
            &group.ban_set_hash,
            &entries,
        )?;
        let slots: Vec<Slot> = pending.read(INDEX, &group.group_id)?.unwrap_or_default();
        let mut live = Vec::new();
        for slot in slots {
            if slot.epoch == group.epoch
                && slot.authority == group.authority_hash
                && slot.bans == group.ban_set_hash
                && slot.id != id
            {
                live.push(slot);
            } else {
                pending.remove(BATCHES, &evidence_key(&group.group_id, &slot.id))?;
            }
        }
        if live.len() >= MAX_BATCHES {
            for old in live.drain(..live.len().saturating_sub(MAX_BATCHES - 1)) {
                pending.remove(BATCHES, &evidence_key(&group.group_id, &old.id))?;
            }
        }
        live.push(Slot {
            id,
            epoch: group.epoch,
            authority: group.authority_hash,
            bans: group.ban_set_hash,
        });
        pending.write(
            BATCHES,
            &evidence_key(&group.group_id, &id),
            &Batch {
                epoch: group.epoch,
                authority: group.authority_hash,
                bans: group.ban_set_hash,
                entries,
            },
        )?;
        pending.write(INDEX, &group.group_id, &live)
    })
}

pub(super) fn clear(store: &Store, id: &[u8; 32]) -> Result<(), SdkError> {
    let slots: Vec<Slot> = store.read(INDEX, id)?.unwrap_or_default();
    for slot in slots {
        store.remove(BATCHES, &evidence_key(id, &slot.id))?;
    }
    store.remove(INDEX, id)
}

pub(super) fn covering(
    store: &Store,
    group: &GroupRow,
    header: &EnvHeader,
) -> Result<Vec<Entry>, SdkError> {
    if header.added_p.is_empty() {
        return Ok(Vec::new());
    }
    let raw = store
        .read_bytes(BATCHES, &evidence_key(&group.group_id, &header.post_id), 8 * MAX_BYTES)?
        .ok_or_else(|| host::fail("policy_rejected", "Commit lacks batch evidence"))?;
    let batch: Batch = serde_json::from_slice(&raw).map_err(host::storage_err)?;
    if batch.epoch != header.epoch
        || batch.authority != header.authority_hash
        || batch.bans != header.ban_set_hash
        || batch.entries.len() != header.added_p.len()
        || batch.entries.len() != header.added_nonces.len()
    {
        return Err(host::fail("policy_rejected", "Commit batch scope or count"));
    }
    for ((entry, p), nonce) in batch.entries.iter().zip(&header.added_p).zip(&header.added_nonces) {
        if join::parse_opened(&entry.admission.raw)?.p != *p || entry.nonce != *nonce {
            return Err(host::fail("policy_rejected", "Commit batch order or binding"));
        }
    }
    Ok(batch.entries)
}
