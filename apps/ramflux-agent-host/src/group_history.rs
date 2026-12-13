// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded reads through the group's public visibility and roster projections.
use crate::{AgentBus, Error, Result, participant};
use serde_json::{Value, json};

const PAGE_SIZE: usize = 200;
const MAX_PAGES: usize = 10;
const MAX_PAGE_BYTES: usize = 32 * 1024 * 1024;

pub(crate) async fn at(
    bus: &mut impl AgentBus,
    group: &str,
    target: &str,
    sequence: u64,
) -> Result<Option<Value>> {
    let Some(after) = sequence.checked_sub(1) else { return Ok(None) };
    let page = bus
        .request(
            "group.history",
            json!({
                "group_id":group,"after_log_seq":after,"limit":1,
            }),
            None,
        )
        .await?;
    let rows = page["posts"].as_array().ok_or(Error::State)?;
    if rows.len() > 1 || serde_json::to_vec(&page).map_err(|_| Error::State)?.len() > MAX_PAGE_BYTES
    {
        return Err(Error::Limit);
    }
    let floor = page["floor_log_seq"].as_u64().ok_or(Error::State)?;
    Ok((page.get("state").is_none() && sequence >= floor)
        .then(|| {
            rows.iter().find(|row| row["post_id"] == target && row["log_seq"] == sequence).cloned()
        })
        .flatten())
}

pub(crate) async fn find(
    bus: &mut impl AgentBus,
    group: &str,
    target: &str,
    before: Option<u64>,
) -> Result<Option<Value>> {
    let mut cursor = before;
    for _ in 0..MAX_PAGES {
        let page = bus
            .request(
                "group.history",
                json!({
                    "group_id":group,"before_log_seq":cursor,"limit":PAGE_SIZE,
                }),
                None,
            )
            .await?;
        let rows = page["posts"].as_array().ok_or(Error::State)?;
        if rows.len() > PAGE_SIZE
            || serde_json::to_vec(&page).map_err(|_| Error::State)?.len() > MAX_PAGE_BYTES
        {
            return Err(Error::Limit);
        }
        if page.get("state").is_some() {
            return Ok(None);
        }
        let floor = page["floor_log_seq"].as_u64().ok_or(Error::State)?;
        if let Some(row) = rows.iter().find(|row| {
            row["post_id"] == target && row["log_seq"].as_u64().is_some_and(|seq| seq >= floor)
        }) {
            return Ok(Some(row.clone()));
        }
        let next = rows.iter().filter_map(|row| row["log_seq"].as_u64()).min();
        let Some(next) = next else { return Ok(None) };
        if page["more"] != true || next <= floor || cursor.is_some_and(|old| next >= old) {
            return Ok(None);
        }
        cursor = Some(next);
    }
    Ok(None)
}

/// Match the reset command using the peer's whitespace and mention rules.
pub(crate) fn is_reset(text: &str) -> bool {
    let mut segments = text.split_whitespace().filter(|segment| !segment.starts_with('@'));
    segments.next().is_some_and(|segment| segment.eq_ignore_ascii_case("/new"))
        && segments.next().is_none()
}

pub(crate) async fn reset_allowed(
    bus: &mut impl AgentBus,
    group: &str,
    author: &str,
    owner: Option<&str>,
) -> Result<bool> {
    // Refresh before deciding; incomplete verified roster retries without advancing the cursor.
    bus.request("group.refresh", json!({"group_id":group}), None).await?;
    let mut cursor = Value::Null;
    let mut found = None;
    for _ in 0..MAX_PAGES {
        let page = bus
            .request(
                "group.members",
                json!({
                    "group_id":group,"cursor":cursor,"limit":PAGE_SIZE,
                }),
                None,
            )
            .await?;
        let rows = page["rows"].as_array().ok_or(Error::State)?;
        if rows.len() > PAGE_SIZE {
            return Err(Error::Limit);
        }
        if let Some(row) = rows.iter().find(|row| row["anchor"] == author) {
            found = Some(participant::field(row, "role")?.to_owned());
            break;
        }
        let next = page["cursor"].clone();
        if next.is_null() {
            break;
        }
        participant::field(&json!({"cursor":next}), "cursor")?;
        if next == cursor {
            return Err(Error::State);
        }
        cursor = next;
    }
    let Some(role) = found else { return Ok(false) };
    if matches!(role.as_str(), "owner" | "admin") {
        return Ok(true);
    }
    let Some(owner) = owner else { return Ok(false) };
    let accounts = bus.request("account.list", json!({}), None).await?;
    let rows = accounts["account_details"].as_array().ok_or(Error::State)?;
    if rows.len() > 4096 {
        return Err(Error::Limit);
    }
    let Some(row) = rows.iter().find(|row| row["id"] == owner) else { return Ok(false) };
    Ok(participant::field(row, "account_anchor")? == author)
}

pub(crate) fn edit_id(group: &str, post: &str, revision: u64) -> String {
    let bytes = format!("{}:{group}{}:{post}:{revision}", group.len(), post.len());
    format!(
        "edit.{}",
        ramflux_protocol::hash_base64url("ramflux.agent.group.edit.v1", bytes.as_bytes())
    )
}
