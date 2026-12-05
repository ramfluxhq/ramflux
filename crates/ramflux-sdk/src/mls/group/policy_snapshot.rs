// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Stream one complete roster/policy snapshot into the existing bounded State body.

use super::{
    ban_evidence::reject,
    ban_policy, host, join, roster,
    store::{GroupRow, RosterEntry, Store},
};
use crate::SdkError;
use serde::{
    Serialize, Serializer,
    ser::{Error as _, SerializeSeq},
};
use serde_json::Value;
use std::{collections::BTreeMap, io};

const PLAIN_MAX: usize = 15 * 1024 * 1024;

struct BoundedBody {
    bytes: Vec<u8>,
    overflow: bool,
}
impl io::Write for BoundedBody {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > PLAIN_MAX.saturating_sub(self.bytes.len()) {
            self.overflow = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "complete policy snapshot capacity",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Serialize)]
struct RosterRow {
    join_kind: u8,
    join_pk_id: String,
    roster: String,
    leaf: Option<u32>,
    role: u8,
}

struct Roster<'a> {
    rows: &'a [RosterEntry],
    admissions: BTreeMap<[u8; 32], &'a roster::Admission>,
}
impl Serialize for Roster<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.rows.len()))?;
        for member in self.rows {
            let entry = self
                .admissions
                .get(&member.p)
                .ok_or_else(|| S::Error::custom("snapshot missing verified roster binding"))?;
            let mut opened = join::parse_opened(&entry.raw).map_err(S::Error::custom)?;
            opened.self_name.clone_from(&member.self_name);
            seq.serialize_element(&RosterRow {
                join_kind: entry.kind,
                join_pk_id: host::b64(&entry.join_pk_id),
                roster: host::b64(&roster::raw(&opened)),
                leaf: member.leaf,
                role: member.role,
            })?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct Snapshot<'a> {
    kind: &'static str,
    settings: Option<Value>,
    policy_seq: u64,
    policy_epoch: u64,
    admin_chain: Vec<String>,
    join_pk: String,
    join_sk: String,
    entries: Roster<'a>,
    ban_policy: ban_policy::Snapshot<'a>,
}

pub(super) fn encode(store: &Store, group: &GroupRow) -> Result<Vec<u8>, SdkError> {
    if ramflux_crypto::X25519KeyPair::from_seed(group.join_sk).public != group.join_pk {
        return Err(host::fail(
            "policy_not_ready",
            "verified private join key required for a complete snapshot",
        ));
    }
    let admissions: Vec<roster::Admission> =
        store.read(roster::ADMISSIONS, &group.group_id)?.unwrap_or_default();
    let rows = store.roster(&group.group_id)?;
    if rows.len() > 3000 || admissions.len() > 3100 {
        return Err(reject("snapshot roster capacity"));
    }
    let mut bindings = BTreeMap::new();
    for entry in &admissions {
        let opened = join::parse_opened(&entry.raw)?;
        if bindings.insert(opened.p, entry).is_some() {
            return Err(reject("duplicate roster binding"));
        }
    }
    let chain: Vec<Vec<u8>> = store.read("rf/lg/admin-chain", &group.group_id)?.unwrap_or_default();
    if chain.len() > ramflux_crypto::large_group::AUTHORITY_LIMIT {
        return Err(reject("snapshot authority capacity"));
    }
    let snapshot = Snapshot {
        kind: "snapshot",
        settings: store.read("rf/lg/settings-proof", &group.group_id)?,
        policy_seq: group.applied_seq,
        policy_epoch: group.epoch,
        admin_chain: chain.iter().map(|row| host::b64(row)).collect(),
        join_pk: host::b64(&group.join_pk),
        join_sk: host::b64(&group.join_sk),
        entries: Roster { rows: &rows, admissions: bindings },
        ban_policy: ban_policy::snapshot(store, group)?,
    };
    let mut sink = BoundedBody { bytes: Vec::new(), overflow: false };
    if let Err(error) = serde_json::to_writer(&mut sink, &snapshot) {
        return Err(if sink.overflow {
            host::fail("ban_capacity", "complete policy snapshot capacity")
        } else {
            reject(error)
        });
    }
    Ok(sink.bytes)
}
