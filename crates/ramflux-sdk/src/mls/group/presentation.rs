// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Durable service rows and their pending journal publications.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    GroupEngine, Parts,
    events::{self, GroupEvent},
    host,
    store::{GroupRow, RosterEntry, Store},
};
use crate::SdkError;

const SERVICES: &str = "rf/lg/service-history";
const PUBLICATIONS: &str = "rf/lg/event-publications";
const VIEW: &str = "rf/lg/presentation";
// Match the protocol retention window without imposing a lifetime row quota.
const SERVICE_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const MAX_PUBLICATIONS: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(crate) struct WarningRow {
    pub code: String,
    pub params: Value,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Publication {
    pub id: u64,
    pub event: GroupEvent,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ServiceRow {
    pub log_seq: u64,
    pub appended_at: u64,
    pub kind: String,
    pub body: Value,
}

impl ServiceRow {
    pub(super) fn json(&self) -> Result<Value, SdkError> {
        let mut object = self
            .body
            .as_object()
            .cloned()
            .ok_or_else(|| host::fail("internal", "service history body is not an object"))?;
        object.insert("kind".to_owned(), json!(self.kind));
        object.insert("log_seq".to_owned(), json!(self.log_seq));
        object.insert("appended_at".to_owned(), json!(self.appended_at));
        Ok(Value::Object(object))
    }
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct GroupView {
    pub pending: Option<Vec<Value>>,
    pub head_commit_log_seq: Option<u64>,
    pub catch_up: Option<Value>,
    pub join_waiting: bool,
}

impl Store {
    pub(super) fn view(&self, group: &[u8; 32]) -> Result<GroupView, SdkError> {
        Ok(self.read(VIEW, group)?.unwrap_or_default())
    }

    pub(super) fn put_view(&self, group: &[u8; 32], view: &GroupView) -> Result<(), SdkError> {
        self.write(VIEW, group, view)
    }

    pub(super) fn services(&self, group: &[u8; 32]) -> Result<Vec<ServiceRow>, SdkError> {
        Ok(self.read(SERVICES, group)?.unwrap_or_default())
    }

    pub(super) fn publications(&self, group: &[u8; 32]) -> Result<Vec<Publication>, SdkError> {
        Ok(self.read(PUBLICATIONS, group)?.unwrap_or_default())
    }

    pub(super) fn publication_groups(&self) -> Result<Vec<[u8; 32]>, SdkError> {
        Ok(self.read("rf/lg/publication-groups", b"all")?.unwrap_or_default())
    }

    pub(super) fn clear_publications(&self, group: &[u8; 32]) -> Result<(), SdkError> {
        self.remove(PUBLICATIONS, group)?;
        let mut groups = self.publication_groups()?;
        groups.retain(|id| id != group);
        self.write("rf/lg/publication-groups", b"all", &groups)
    }

    pub(super) fn queue_event(&self, group: &[u8; 32], event: GroupEvent) -> Result<(), SdkError> {
        let mut groups = self.publication_groups()?;
        if !groups.contains(group) {
            groups.push(*group);
            self.write("rf/lg/publication-groups", b"all", &groups)?;
        }
        let mut rows = self.publications(group)?;
        if rows.len() >= MAX_PUBLICATIONS {
            return Err(host::fail("rate_limited", "group event publication queue"));
        }
        let id = self
            .read::<u64>("rf/lg/event-sequence", group)?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| host::fail("internal", "group event sequence exhausted"))?;
        rows.push(Publication { id, event });
        self.write("rf/lg/event-sequence", group, &id)?;
        self.write(PUBLICATIONS, group, &rows)
    }

    pub(super) fn service(&self, group: &GroupRow, row: ServiceRow) -> Result<(), SdkError> {
        let mut rows = self.services(&group.group_id)?;
        if rows.iter().any(|old| old.log_seq == row.log_seq && old.kind == row.kind) {
            return Ok(());
        }
        let oldest = row.appended_at.saturating_sub(SERVICE_RETENTION_MS);
        rows.retain(|old| old.log_seq >= group.floor_seq && old.appended_at >= oldest);
        let mut event = events::body_event(&row.kind, &group.group_id, row.body.clone());
        event.log_seq = Some(row.log_seq);
        self.queue_event(&group.group_id, event)?;
        rows.push(row);
        self.write(SERVICES, &group.group_id, &rows)
    }
}

pub(super) fn warning(group: &mut GroupRow, code: &str, params: Value) {
    if let Some(row) = group.warnings.iter_mut().find(|row| row.code == code) {
        row.params = params;
    } else {
        group.warnings.push(WarningRow { code: code.to_owned(), params });
    }
}

pub(super) fn clear_warning(group: &mut GroupRow, code: &str) {
    group.warnings.retain(|row| row.code != code);
}

pub(super) fn warning_changes(
    store: &Store,
    old: &GroupRow,
    new: &GroupRow,
) -> Result<(), SdkError> {
    for row in &old.warnings {
        if !new.warnings.iter().any(|next| next.code == row.code) {
            store.queue_event(
                &new.group_id,
                events::body_event(
                    "warning",
                    &new.group_id,
                    json!({"code":row.code,"params":row.params,"cleared":true}),
                ),
            )?;
        }
    }
    for row in &new.warnings {
        if !old.warnings.contains(row) {
            store.queue_event(
                &new.group_id,
                events::body_event(
                    "warning",
                    &new.group_id,
                    json!({"code":row.code,"params":row.params,"cleared":false}),
                ),
            )?;
        }
    }
    Ok(())
}

pub(super) fn catch_up(store: &Store, group: &GroupRow) -> Result<(), SdkError> {
    let mut view = store.view(&group.group_id)?;
    let rejoining = store.pending()?.iter().any(|row| row.group_id == group.group_id);
    let state = if rejoining {
        "rejoining"
    } else if group.applied_seq < group.log_seq {
        "running"
    } else {
        "idle"
    };
    let body = json!({"state":state,"done":group.applied_seq,"total":group.log_seq});
    if view.catch_up.as_ref() != Some(&body) {
        store.queue_event(
            &group.group_id,
            events::body_event("catch_up", &group.group_id, body.clone()),
        )?;
        view.catch_up = Some(body);
        store.put_view(&group.group_id, &view)?;
    }
    Ok(())
}

fn author_fields(row: &RosterEntry, group: &GroupRow) -> serde_json::Map<String, Value> {
    let is_me = row.p == super::display::our_p(&group.owner_seed);
    let display = super::display::resolve_display(None, row.self_name.as_deref(), is_me);
    serde_json::Map::from_iter([
        ("anchor".to_owned(), json!(row.anchor)),
        ("display".to_owned(), json!(display.display)),
        ("display_source".to_owned(), json!(display.display_source)),
        ("ai_flag".to_owned(), json!(row.ai_flag != 0)),
        ("is_me".to_owned(), json!(is_me)),
    ])
}

pub(super) fn member(row: &RosterEntry, group: &GroupRow) -> Value {
    Value::Object(author_fields(row, group))
}

pub(super) fn subject(
    store: &Store,
    group: &GroupRow,
    p: &[u8; 32],
) -> Result<RosterEntry, SdkError> {
    store.roster(&group.group_id)?.into_iter().find(|row| &row.p == p).ok_or_else(|| {
        host::fail("policy_rejected", "service subject missing from verified roster")
    })
}

pub(super) fn change(row: &RosterEntry, group: &GroupRow, kind: &str) -> Value {
    let mut object = author_fields(row, group);
    object.insert("change".to_owned(), json!(kind));
    Value::Object(object)
}

pub(super) fn membership(
    store: &Store,
    group: &GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    changes: &[Value],
    by: Option<&Value>,
) -> Result<(), SdkError> {
    if changes.is_empty() {
        return Ok(());
    }
    let body = events::membership_event(&group.group_id, &json!(changes), by)
        .body
        .ok_or_else(|| host::fail("internal", "membership body"))?;
    store.service(
        group,
        ServiceRow {
            log_seq: entry.seq,
            appended_at: entry.appended_at_ms,
            kind: "membership".to_owned(),
            body,
        },
    )
}

impl GroupEngine<'_> {
    pub(super) async fn poll_requests(
        &self,
        parts: &Parts<'_>,
        group: &GroupRow,
        now_ms: u64,
    ) -> Result<(), SdkError> {
        let mut view = parts.store.view(&group.group_id)?;
        if !group.admin || group.removed || !group.member {
            view.pending = None;
            return parts.store.put_view(&group.group_id, &view);
        }
        let rows = tokio::time::timeout(
            std::time::Duration::from_secs(90),
            super::admin::requests(parts, &group.group_id, now_ms),
        )
        .await
        .map_err(|_| host::fail("host_unreachable", "pending request deadline"))??;
        let pending = parts.store.staging();
        let rows =
            rows.iter().map(|row| super::json_out::enrich_request(self, row)).collect::<Vec<_>>();
        let old = view.pending.as_deref().unwrap_or(&[]);
        for row in &rows {
            if !old.iter().any(|previous| previous.get("request_id") == row.get("request_id")) {
                pending.queue_event(
                    &group.group_id,
                    events::body_event("pending_join", &group.group_id, row.clone()),
                )?;
            }
        }
        let mut fresh = super::commit::load_group(&pending, &group.group_id)?;
        if rows.is_empty() {
            clear_warning(&mut fresh, "admission_needs_online");
        } else {
            warning(&mut fresh, "admission_needs_online", json!({}));
        }
        pending.put_group_progress(&fresh)?;
        let mut view = pending.view(&group.group_id)?;
        view.pending = Some(rows);
        pending.put_view(&group.group_id, &view)?;
        pending.commit_projection()
    }
}

/// Retain only verified host heads; a gate refusal is not equivocation evidence.
pub(super) fn observe_heads(
    store: &Store,
    group: &mut GroupRow,
    entries: &[ramflux_crypto::large_group::LogView],
) -> Result<(), SdkError> {
    use ramflux_crypto::large_group::{Genesis, Seen, host_head_verify};
    let genesis = Genesis::decode(&group.genesis)
        .map_err(|error| host::fail("policy_rejected", error.to_string()))?;
    let mut heads: Vec<Vec<u8>> =
        store.read("rf/lg/verified-heads", &group.group_id)?.unwrap_or_default();
    for entry in entries {
        if host_head_verify(
            &genesis.host_head_pk,
            &group.group_id,
            entry.seq,
            &entry.head,
            &entry.host_sig,
        )
        .is_err()
        {
            continue;
        }
        let incoming = Seen { log_seq: entry.seq, head: entry.head, host_sig: entry.host_sig };
        for bytes in &heads {
            let own =
                Seen::decode(bytes).map_err(|error| host::fail("internal", error.to_string()))?;
            if own.log_seq == incoming.log_seq && own.head != incoming.head {
                warning(group, "fork_alarm", json!({"head_n":entry.seq}));
                store.write(
                    "rf/lg/fork-proof",
                    &group.group_id,
                    &vec![bytes.clone(), incoming.encode()],
                )?;
                store.put_group_progress(group)?;
                return Err(host::fail("host_unusual", "verified host equivocation"));
            }
        }
        if !heads.iter().any(|bytes| Seen::decode(bytes).is_ok_and(|old| old.log_seq == entry.seq))
        {
            if heads.len() >= 512 {
                heads = heads.into_iter().skip(1).collect();
            }
            heads.push(incoming.encode());
        }
    }
    store.write("rf/lg/verified-heads", &group.group_id, &heads)
}

/// The signed admin chain has its own order, independent of the group log cursor.
pub(super) fn role_events(
    store: &Store,
    group: &GroupRow,
    chain: &[Vec<u8>],
) -> Result<(), SdkError> {
    let previous: Vec<Vec<u8>> =
        store.read("rf/lg/admin-chain", &group.group_id)?.unwrap_or_default();
    if !chain.starts_with(&previous) {
        return Err(host::fail("policy_rejected", "admin chain rollback or replacement"));
    }
    let roster = store.roster(&group.group_id)?;
    for bytes in chain.iter().skip(previous.len()) {
        let mut dec = ramflux_crypto::large_group::LgReader::new(bytes);
        let _previous = host::read_fixed::<32>(&mut dec)?;
        let signed =
            ramflux_crypto::large_group::SignedReq::decode(host::read_var(&mut dec, 16 * 1024)?)
                .map_err(|error| host::fail("policy_rejected", error.to_string()))?;
        host::finish_dec(&dec)?;
        let mut body = ramflux_crypto::large_group::LgReader::new(&signed.body);
        let action = body.u8().map_err(|error| host::fail("policy_rejected", error.to_string()))?;
        let target = host::read_fixed::<32>(&mut body)?;
        host::finish_dec(&body)?;
        // Pre-Welcome changes can concern leaves not in this device's retained roster.
        let Some(subject) = roster.iter().find(|row| row.p == target) else { continue };
        let Some(author) = roster.iter().find(|row| row.p == signed.p) else { continue };
        let mut changed = change(subject, group, "role_changed");
        changed
            .as_object_mut()
            .ok_or_else(|| host::fail("internal", "membership change object"))?
            .insert("role".to_owned(), json!(if action == 1 { "admin" } else { "member" }));
        let by = member(author, group);
        store.queue_event(
            &group.group_id,
            events::membership_event(&group.group_id, &json!([changed]), Some(&by)),
        )?;
    }
    Ok(())
}

pub(super) fn join_waiting(store: &Store, group: &[u8; 32], waiting: bool) -> Result<(), SdkError> {
    let mut view = store.view(group)?;
    if view.join_waiting != waiting {
        store.queue_event(
            group,
            events::body_event(
                "warning",
                group,
                json!({"code":"admission_needs_online","params":{},"cleared":!waiting}),
            ),
        )?;
        view.join_waiting = waiting;
        store.put_view(group, &view)?;
    }
    Ok(())
}

pub(super) fn commit_membership(
    store: &Store,
    group: &GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    before: &[RosterEntry],
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    let mut changes = Vec::new();
    let mut needs_by = false;
    for removal in &header.removed {
        let row = before
            .iter()
            .find(|row| row.p == removal.p)
            .ok_or_else(|| host::fail("policy_rejected", "removed service subject"))?;
        let kind = match removal.ground {
            ramflux_crypto::large_group::RemoveGround::Leave => continue,
            ramflux_crypto::large_group::RemoveGround::OwnSibling
            | ramflux_crypto::large_group::RemoveGround::Rejoin => "device_removed",
            ramflux_crypto::large_group::RemoveGround::Admin => {
                needs_by = true;
                "removed"
            }
        };
        changes.push(change(row, group, kind));
    }
    for p in &header.added_p {
        let admission = super::roster::admission(store, &group.group_id, p)?;
        let row = subject(store, group, p)?;
        let device = admission.kind == ramflux_crypto::large_group::JoinKind::OwnDevice.code()
            && before.iter().any(|old| old.anchor == row.anchor);
        changes.push(change(&row, group, if device { "device_added" } else { "joined" }));
        needs_by |= group.approval
            && admission.kind == ramflux_crypto::large_group::JoinKind::Invite.code();
    }
    let by = if needs_by { Some(super::apply::signed_admin(group, entry, before)?) } else { None };
    membership(store, group, entry, &changes, by.as_ref())?;
    Ok(())
}
