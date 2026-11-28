// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Paged roster, group list, refresh and catch-up. The background loop is G7.

use serde_json::{Value, json};

use super::Parts;
use super::commit::{self, require_member};
use super::display::our_p;
use super::host::{b64, b64_bytes, b64_fixed, fail};
use super::store::{GroupRow, HistoryRow, RosterEntry};
use crate::SdkError;

pub(crate) fn page_limit(limit: Option<u32>) -> Result<usize, SdkError> {
    let value = limit.unwrap_or(50);
    if value == 0 || value > 200 {
        return Err(fail("bad_request", "limit must be 1..=200"));
    }
    usize::try_from(value).map_err(|_| fail("bad_request", "limit"))
}

pub(crate) struct MemberPage {
    pub rows: Vec<RosterEntry>,
    pub cursor: Option<String>,
}

pub(crate) fn members(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    cursor: Option<&str>,
    limit: Option<u32>,
) -> Result<MemberPage, SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    let limit = page_limit(limit)?;
    let mut rows = parts.store.roster(group_id)?;
    rows.sort_by(|left, right| left.anchor.cmp(&right.anchor).then(left.p.cmp(&right.p)));
    let start = cursor_index(cursor, &rows)?;
    let end = start.saturating_add(limit).min(rows.len());
    let page = rows.get(start..end).map(ToOwned::to_owned).unwrap_or_default();
    let next = if end < rows.len() { page.last().map(|row| b64(&row.p)) } else { None };
    Ok(MemberPage { rows: page, cursor: next })
}

fn cursor_index(cursor: Option<&str>, rows: &[RosterEntry]) -> Result<usize, SdkError> {
    let Some(cursor) = cursor.filter(|text| !text.is_empty()) else {
        return Ok(0);
    };
    let p = b64_fixed::<32>(cursor)?;
    Ok(rows.iter().position(|row| row.p == p).map_or(0, |index| index.saturating_add(1)))
}

pub(crate) struct ListedGroup {
    pub row: GroupRow,
    pub activity: u64,
}

pub(crate) fn list_groups(
    parts: &Parts<'_>,
    cursor: Option<&str>,
    limit: Option<u32>,
) -> Result<(Vec<ListedGroup>, Option<String>), SdkError> {
    let limit = page_limit(limit)?;
    let mut groups = Vec::new();
    for id in parts.store.index_ids()? {
        let Some(row) = parts.store.group(&id)? else { continue };
        if !row.member || row.removed {
            continue;
        }
        let activity = activity_of(parts, &row)?;
        groups.push(ListedGroup { row, activity });
    }
    groups.sort_by(|left, right| {
        right.activity.cmp(&left.activity).then(left.row.group_id.cmp(&right.row.group_id))
    });
    let start = list_cursor(cursor, &groups)?;
    let end = start.saturating_add(limit).min(groups.len());
    let next =
        if end < groups.len() { groups.get(end.saturating_sub(1)).map(list_token) } else { None };
    Ok((groups.drain(start..end).collect(), next))
}

fn activity_of(parts: &Parts<'_>, group: &GroupRow) -> Result<u64, SdkError> {
    let hist = parts
        .store
        .history(&group.group_id)?
        .into_iter()
        .filter_map(|row| row.appended_at)
        .max()
        .unwrap_or(0);
    Ok(group.last_commit_ms.max(group.created_at_ms).max(hist))
}

fn list_token(item: &ListedGroup) -> String {
    let mut raw = item.activity.to_be_bytes().to_vec();
    raw.extend_from_slice(&item.row.group_id);
    b64(&raw)
}

fn list_cursor(cursor: Option<&str>, groups: &[ListedGroup]) -> Result<usize, SdkError> {
    let Some(cursor) = cursor.filter(|text| !text.is_empty()) else {
        return Ok(0);
    };
    let raw = b64_bytes(cursor)?;
    let activity = raw.get(..8).ok_or_else(|| fail("bad_request", "cursor"))?;
    let activity = u64::from_be_bytes(
        <[u8; 8]>::try_from(activity).map_err(|_| fail("bad_request", "cursor"))?,
    );
    let id = raw.get(8..40).ok_or_else(|| fail("bad_request", "cursor"))?;
    let id = <[u8; 32]>::try_from(id).map_err(|_| fail("bad_request", "cursor"))?;
    Ok(groups
        .iter()
        .position(|item| {
            item.activity < activity || (item.activity == activity && item.row.group_id > id)
        })
        .unwrap_or(groups.len()))
}

pub(crate) async fn refresh(
    parts: &Parts<'_>,
    group_id: Option<[u8; 32]>,
    now_ms: u64,
) -> Result<(Vec<Value>, Vec<super::events::GroupEvent>), SdkError> {
    let ids = match group_id {
        Some(id) => vec![id],
        None => parts.store.index_ids()?,
    };
    let mut out = Vec::new();
    let mut events = Vec::new();
    for id in ids {
        let Some(group) = parts.store.group(&id)? else {
            if group_id.is_some() {
                return Err(fail("not_member", b64(&id)));
            }
            continue;
        };
        if !group.member || group.removed {
            if group_id.is_some() {
                return Err(fail("not_member", b64(&id)));
            }
            continue;
        }
        events.extend(super::apply::apply(parts, &id, now_ms).await?);
        let fresh = commit::load_group(parts.store, &id)?;
        let new_posts = fresh.log_seq.saturating_sub(fresh.read_log_seq);
        out.push(json!({
            "group_id": b64(&fresh.group_id),
            "last_log_seq": fresh.log_seq,
            "new_posts": new_posts,
        }));
    }
    Ok((out, events))
}

pub(crate) async fn catch_up(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    skip: bool,
    now_ms: u64,
) -> Result<(Value, Vec<super::events::GroupEvent>), SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    if skip {
        let _ = super::join::join_member_kind(
            client,
            parts.mls,
            parts.store,
            group_id,
            ramflux_crypto::large_group::JoinKind::Rejoin,
            now_ms,
        )
        .await;
        return Ok((json!({ "state": "rejoining" }), Vec::new()));
    }
    let events = super::apply::apply(parts, group_id, now_ms).await?;
    let fresh = commit::load_group(parts.store, group_id)?;
    let state = if fresh.applied_seq == fresh.log_seq { "idle" } else { "running" };
    Ok((
        json!({
            "state": state,
            "done": fresh.applied_seq,
            "total": fresh.log_seq,
        }),
        events,
    ))
}

pub(crate) fn history_page(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    after: Option<u64>,
    before: Option<u64>,
    limit: Option<u32>,
) -> Result<(Vec<HistoryRow>, u64, u64, bool), SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    let limit = page_limit(limit)?;
    let mut rows = parts.store.history(group_id)?;
    if let Some(after) = after {
        rows.retain(|row| row.log_seq.is_some_and(|seq| seq > after));
    }
    if let Some(before) = before {
        rows.retain(|row| row.log_seq.is_some_and(|seq| seq < before));
    }
    rows.sort_by_key(|left| left.log_seq);
    let more = rows.len() > limit;
    rows.truncate(limit);
    Ok((rows, group.floor_seq, group.log_seq, more))
}

pub(crate) fn my_role(group: &GroupRow) -> &'static str {
    if our_p(&group.owner_seed) == group.owner_p {
        "owner"
    } else if group.admin {
        "admin"
    } else {
        "member"
    }
}
