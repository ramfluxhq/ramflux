// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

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
pub(super) const HOST_UNUSUAL_AT: &str = "rf/lg/host-unusual-at";
/// Idle head-sync observation window before clearing a newly raised `host_unusual` warning when
/// no fresh timely traffic or submission has occurred (`60 s`).
pub(super) const HOST_UNUSUAL_IDLE_CLEAR_MS: u64 = 60_000;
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
    pub identity: Option<String>,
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

    pub(crate) fn clear_services(&self, group: &[u8; 32]) -> Result<(), SdkError> {
        self.remove(SERVICES, group)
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
        self.queue_event_identity(group, event, None)
    }

    pub(super) fn queue_event_named(
        &self,
        group: &[u8; 32],
        event: GroupEvent,
        identity: String,
    ) -> Result<(), SdkError> {
        self.queue_event_identity(group, event, Some(identity))
    }

    fn queue_event_identity(
        &self,
        group: &[u8; 32],
        event: GroupEvent,
        identity: Option<String>,
    ) -> Result<(), SdkError> {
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
        rows.push(Publication { id, event, identity });
        self.write("rf/lg/event-sequence", group, &id)?;
        self.write(PUBLICATIONS, group, &rows)
    }

    pub(super) fn service(&self, group: &GroupRow, row: ServiceRow) -> Result<(), SdkError> {
        let mut rows = self.services(&group.group_id)?;
        if service_duplicate(&rows, row.log_seq, &row.kind) {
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

#[must_use]
pub(super) fn has_host_unusual(group: &GroupRow) -> bool {
    group.warnings.iter().any(|row| row.code == "host_unusual")
}

pub(super) fn raise_host_unusual(
    store: &Store,
    group: &mut GroupRow,
    kind: &str,
    now_ms: u64,
) -> Result<(), SdkError> {
    warning(group, "host_unusual", json!({ "kind": kind }));
    store.write(HOST_UNUSUAL_AT, &group.group_id, &now_ms)
}

pub(super) fn clear_host_unusual(store: &Store, group: &mut GroupRow) -> Result<bool, SdkError> {
    let had = has_host_unusual(group);
    clear_warning(group, "host_unusual");
    store.remove(HOST_UNUSUAL_AT, &group.group_id)?;
    Ok(had)
}

pub(super) fn maybe_heal_host_unusual(
    store: &Store,
    group: &mut GroupRow,
    now_ms: u64,
    active_traffic: bool,
) -> Result<bool, SdkError> {
    if !has_host_unusual(group) {
        return Ok(false);
    }
    let warned_at: Option<u64> = store.read(HOST_UNUSUAL_AT, &group.group_id)?;
    if active_traffic && warned_at.is_none_or(|since| now_ms > since) {
        return clear_host_unusual(store, group);
    }
    if warned_at.is_none_or(|since| now_ms >= since.saturating_add(HOST_UNUSUAL_IDLE_CLEAR_MS)) {
        return clear_host_unusual(store, group);
    }
    Ok(false)
}

pub(super) fn sync_stored_warnings(store: &Store, group: &mut GroupRow) -> Result<(), SdkError> {
    if let Some(fresh) = store.group(&group.group_id)? {
        group.te = group.te.max(fresh.te);
        group.open_spent = group.open_spent.max(fresh.open_spent);
        group.warnings = fresh.warnings;
    }
    Ok(())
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

/// Retryable: a fresh joiner has no verified roster until its first snapshot installs.
pub(super) fn not_ready() -> SdkError {
    host::fail("not_ready", "group roster not ready: awaiting the verified snapshot")
}

pub(super) fn subject(
    store: &Store,
    group: &GroupRow,
    p: &[u8; 32],
) -> Result<RosterEntry, SdkError> {
    let roster = store.roster(&group.group_id)?;
    if roster.is_empty() && group.dissolved_seq.is_none() {
        return Err(not_ready());
    }
    roster.into_iter().find(|row| &row.p == p).ok_or_else(|| {
        host::fail("policy_rejected", "service subject missing from verified roster")
    })
}

pub(super) fn change(row: &RosterEntry, group: &GroupRow, kind: &str) -> Value {
    let mut object = author_fields(row, group);
    object.insert("change".to_owned(), json!(kind));
    Value::Object(object)
}

/// An own-device join is `device_added` only when that anchor is already on the roster.
#[must_use]
pub(super) fn admit_label(own_device: bool, shares_anchor: bool) -> &'static str {
    if own_device && shares_anchor { "device_added" } else { "joined" }
}

/// Journal one membership row for a commit this device just merged.
/// A later log apply with the same `log_seq` and kind is a no-op.
pub(super) fn own_membership(
    store: &Store,
    group: &GroupRow,
    log_seq: u64,
    appended_at: u64,
    changes: &[Value],
    by: Option<&Value>,
) -> Result<(), SdkError> {
    if changes.is_empty() {
        return Ok(());
    }
    let body = events::membership_event(&group.group_id, &json!(changes), by)
        .body
        .ok_or_else(|| host::fail("internal", "membership body"))?;
    store.service(group, ServiceRow { log_seq, appended_at, kind: "membership".to_owned(), body })
}

fn service_duplicate(rows: &[ServiceRow], log_seq: u64, kind: &str) -> bool {
    rows.iter().any(|old| old.log_seq == log_seq && old.kind == kind)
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
        // Log notices and foreground commands must not turn the pending desk into a
        // fresh signed connection for every local read or replayed group entry.
        let last: u64 = parts.store.read("rf/lg/requests-polled-at", &group.group_id)?.unwrap_or(0);
        if now_ms >= last && now_ms - last < super::lifecycle::PENDING_POLL_MS {
            return Ok(());
        }
        parts.store.write("rf/lg/requests-polled-at", &group.group_id, &now_ms)?;
        let rows = tokio::time::timeout(
            std::time::Duration::from_secs(10),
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
    let mut banned_subjects = std::collections::BTreeSet::new();
    for removal in &header.removed {
        let row = before
            .iter()
            .find(|row| row.p == removal.p)
            .ok_or_else(|| host::fail("policy_rejected", "removed service subject"))?;
        if removal.ground == ramflux_crypto::large_group::RemoveGround::Ban
            && !banned_subjects.insert(row.anchor.as_str())
        {
            continue;
        }
        let kind = match removal.ground {
            ramflux_crypto::large_group::RemoveGround::Leave => continue,
            ramflux_crypto::large_group::RemoveGround::OwnSibling
            | ramflux_crypto::large_group::RemoveGround::Rejoin => "device_removed",
            ramflux_crypto::large_group::RemoveGround::Admin => {
                needs_by = true;
                "removed"
            }
            ramflux_crypto::large_group::RemoveGround::Ban => {
                needs_by = true;
                "banned"
            }
        };
        let row = if removal.ground == ramflux_crypto::large_group::RemoveGround::Ban {
            before
                .iter()
                .find(|candidate| {
                    candidate.anchor == row.anchor
                        && candidate.p == super::display::our_p(&group.owner_seed)
                })
                .unwrap_or(row)
        } else {
            row
        };
        changes.push(change(row, group, kind));
    }
    for p in &header.added_p {
        let admission = super::roster::admission(store, &group.group_id, p)?;
        let row = subject(store, group, p)?;
        let own_device = admission.kind == ramflux_crypto::large_group::JoinKind::OwnDevice.code();
        let shares_anchor = before.iter().any(|old| old.anchor == row.anchor);
        changes.push(change(&row, group, admit_label(own_device, shares_anchor)));
        needs_by |= group.approval
            && admission.kind == ramflux_crypto::large_group::JoinKind::Invite.code();
    }
    let by = if needs_by { Some(super::apply::signed_admin(group, entry, before)?) } else { None };
    membership(store, group, entry, &changes, by.as_ref())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ServiceRow, service_duplicate};
    use serde_json::json;

    #[test]
    fn a_second_membership_row_at_the_same_log_seq_is_not_published() {
        let first = ServiceRow {
            log_seq: 9,
            appended_at: 1,
            kind: "membership".to_owned(),
            body: json!({ "changes": [{ "change": "removed" }] }),
        };
        assert!(
            !service_duplicate(&[], 9, "membership"),
            "test: the commit's own row is the first publication"
        );
        assert!(
            service_duplicate(std::slice::from_ref(&first), 9, "membership"),
            "test: applying that log entry later must not emit again"
        );
        assert!(
            !service_duplicate(std::slice::from_ref(&first), 9, "settings"),
            "test: a different kind is still published"
        );
        assert!(
            !service_duplicate(std::slice::from_ref(&first), 10, "membership"),
            "test: a later log position is a new event"
        );
    }

    #[test]
    fn an_own_device_is_device_added_only_when_the_anchor_is_already_present() {
        assert_eq!(super::admit_label(true, true), "device_added");
        assert_eq!(super::admit_label(true, false), "joined", "test: the first device joins");
        assert_eq!(super::admit_label(false, true), "joined");
    }

    #[test]
    fn the_membership_event_keeps_the_commit_log_seq() {
        let mut event = super::super::events::membership_event(
            &[7; 32],
            &json!([{ "change": "removed", "is_me": false }]),
            None,
        );
        event.log_seq = Some(9);
        assert_eq!(event.kind, "membership");
        assert_eq!(event.log_seq, Some(9));
    }

    fn seeded_warning_group(group_id: [u8; 32]) -> super::GroupRow {
        super::GroupRow {
            group_id,
            name: "Warning Lifecycle Group".to_owned(),
            description: String::new(),
            host_node_id: "node.test".to_owned(),
            approval: false,
            created_at_ms: 1_700_000_000_000,
            joined_at_ms: 1_700_000_000_000,
            owner_seed: [21_u8; 32],
            owner_p: [22_u8; 32],
            authority_hash: group_id,
            ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
            dissolved_seq: None,
            join_pk: vec![23_u8; 32],
            join_sk: [24_u8; 32],
            mention_key: [25_u8; 32],
            epoch: 1,
            log_seq: 12,
            applied_seq: 12,
            te: 2,
            floor_seq: 1,
            leaf_count: 2,
            own_leaf: 0,
            admin: true,
            read_log_seq: 12,
            genesis: Vec::new(),
            token_root_pk: [26_u8; 32],
            warnings: Vec::new(),
            open_per_day: 0,
            open_spent: 0,
            member: true,
            removed: false,
            last_commit_ms: 0,
        }
    }

    #[test]
    fn host_unusual_heals_legacy_rows_and_active_traffic_without_clearing_fork_alarm()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = crate::client::native_test_support::account::blocking(
            "group-host-unusual-active",
            "local",
        )?;
        let client = &fixture.client;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        let engine = super::GroupEngine::new(client, runtime);
        let store = engine.store_handle()?;
        let group_id = [71_u8; 32];
        let mut group = seeded_warning_group(group_id);

        super::warning(&mut group, "host_unusual", json!({ "kind": "late_roll" }));
        super::warning(&mut group, "fork_alarm", json!({ "head_n": 12 }));
        store.put_group(&group)?;
        assert!(
            super::maybe_heal_host_unusual(&store, &mut group, 1_700_000_010_000, false)?,
            "legacy persisted host_unusual without timestamp must heal on first healthy sync"
        );
        store.put_group_progress(&group)?;
        let after_legacy = store.group(&group_id)?.expect("test: group row");
        assert!(!super::has_host_unusual(&after_legacy), "host_unusual must clear on legacy heal");
        assert!(
            after_legacy.warnings.iter().any(|w| w.code == "fork_alarm"),
            "fork_alarm equivocation warning must never be cleared by host_unusual self-heal"
        );
        store.clear_publications(&group_id)?;

        let warned_at = 1_700_000_100_000;
        super::raise_host_unusual(&store, &mut group, "late_reply", warned_at)?;
        store.put_group_progress(&group)?;
        store.clear_publications(&group_id)?;

        assert!(
            !super::maybe_heal_host_unusual(&store, &mut group, warned_at, true)?,
            "an operation must never erase a host_unusual warning raised in the same turn"
        );
        assert!(
            !super::maybe_heal_host_unusual(&store, &mut group, warned_at + 10_000, false)?,
            "a 10 s idle background sweep must not flash-hide a newly raised host_unusual"
        );
        assert!(
            super::maybe_heal_host_unusual(&store, &mut group, warned_at + 5_000, true)?,
            "subsequent healthy active send/receive must immediately clear host_unusual"
        );
        store.put_group_progress(&group)?;
        let after_active = store.group(&group_id)?.expect("test: group row");
        assert!(!super::has_host_unusual(&after_active), "active traffic must clear host_unusual");
        assert!(
            after_active.warnings.iter().any(|w| w.code == "fork_alarm"),
            "fork_alarm must remain intact after active-traffic self-heal"
        );
        Ok(())
    }

    #[test]
    fn host_unusual_heals_after_idle_window_and_on_member_departure()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = crate::client::native_test_support::account::blocking(
            "group-host-unusual-idle",
            "local",
        )?;
        let client = &fixture.client;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        let engine = super::GroupEngine::new(client, runtime);
        let store = engine.store_handle()?;
        let group_id = [72_u8; 32];
        let mut group = seeded_warning_group(group_id);
        super::warning(&mut group, "fork_alarm", json!({ "head_n": 9 }));
        store.put_group(&group)?;

        let quiet_warned_at = 1_700_000_200_000;
        super::raise_host_unusual(&store, &mut group, "late_roll", quiet_warned_at)?;
        store.put_group_progress(&group)?;
        store.clear_publications(&group_id)?;

        assert!(
            !super::maybe_heal_host_unusual(
                &store,
                &mut group,
                quiet_warned_at + super::HOST_UNUSUAL_IDLE_CLEAR_MS - 1,
                false,
            )?,
            "idle sync 1 ms before the 60 s hold window must retain host_unusual"
        );
        assert!(
            super::maybe_heal_host_unusual(
                &store,
                &mut group,
                quiet_warned_at + super::HOST_UNUSUAL_IDLE_CLEAR_MS,
                false,
            )?,
            "idle sync at the 60 s hold boundary must self-heal host_unusual"
        );
        store.put_group_progress(&group)?;
        let pubs: Vec<_> = store
            .publications(&group_id)?
            .into_iter()
            .filter(|p| p.event.kind == "warning")
            .collect();
        assert_eq!(pubs.len(), 1, "expected one cleared warning publication");
        assert_eq!(
            pubs[0].event.body,
            Some(json!({
                "code": "host_unusual",
                "params": { "kind": "late_roll" },
                "cleared": true
            })),
            "idle self-heal must queue warning cleared=true"
        );

        super::raise_host_unusual(&store, &mut group, "late_reply", quiet_warned_at + 90_000)?;
        store.put_group_progress(&group)?;
        group.member = false;
        store.put_group_progress(&group)?;
        let departed = store.group(&group_id)?.expect("test: departed group row");
        assert!(!super::has_host_unusual(&departed), "leaving or removal must clear host_unusual");
        assert!(
            store.read::<u64>(super::HOST_UNUSUAL_AT, &group_id)?.is_none(),
            "leaving or removal must purge the host_unusual timestamp marker"
        );
        assert!(
            departed.warnings.iter().any(|w| w.code == "fork_alarm"),
            "leaving or removal must never clear fork_alarm"
        );
        Ok(())
    }

    #[test]
    fn rotation_receive_preserves_stored_warnings_on_stale_in_memory_group_row()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = crate::client::native_test_support::account::blocking(
            "group-rotation-warning-sync",
            "local",
        )?;
        let client = &fixture.client;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        let engine = super::GroupEngine::new(client, runtime);
        let store = engine.store_handle()?;
        let parts = super::super::Parts {
            mls: runtime.mls(),
            store: &store,
            root: super::super::join::data_root(client)?,
        };
        let group_id = [73_u8; 32];
        let (join_public, join_secret) = super::super::join::fresh_join_key()?;
        let mut stale_caller_row = seeded_warning_group(group_id);
        stale_caller_row.join_pk.clone_from(&join_public);
        store.put_group(&stale_caller_row)?;

        // Simulate `tokens::take` persisting `late_reply` in SQLite while caller still holds `stale_caller_row`.
        let mut stored = store.group(&group_id)?.expect("test: stored group");
        super::raise_host_unusual(&store, &mut stored, "late_reply", 1_700_000_500_000)?;
        store.put_group_progress(&stored)?;
        assert!(!super::has_host_unusual(&stale_caller_row));

        let payload = json!({
            "kind": "join_key",
            "join_pk": super::super::host::b64(&join_public),
            "join_sk": super::super::host::b64(&join_secret),
        });
        super::super::rotation::receive(
            &parts,
            &mut stale_caller_row,
            &payload,
            1_700_000_500_100,
        )?;
        let after = store.group(&group_id)?.expect("test: group after rotation");
        assert!(
            super::has_host_unusual(&after),
            "join-key install must preserve stored host_unusual warning instead of clobbering it"
        );
        Ok(())
    }
}
