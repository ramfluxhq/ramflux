// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Parent link of an agent (`agent_hierarchy_v1`). The stored field is the rf agent id.
//! `children` is derived from those links. Two levels: a parent has no parent of its own.

use super::{LIFECYCLE_ACTIVE, StoredAgentRecord};
use crate::SdkError;
use serde_json::{Value, json};

/// A parent write. `None` is top-level. `create` rejects a retired parent; an update may
/// repeat the parent the agent already stores.
pub(crate) struct LinkCheck<'a> {
    /// The agent being written. Absent on create, before the new anchor exists.
    pub(crate) agent: Option<&'a str>,
    pub(crate) parent: Option<&'a str>,
    pub(crate) create: bool,
}

/// `Some` is a parent id. Empty is refused. Absent is top-level.
///
/// # Errors
/// `agent_parent_invalid` when the text is empty or not an rf id.
pub(crate) fn normalize_parent(raw: Option<&str>) -> Result<Option<String>, SdkError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    if text.is_empty()
        || crate::custody::valid_id(text).is_err()
        || crate::prx_owner::name_from_anchor(text).is_err()
    {
        return Err(parent_invalid());
    }
    Ok(Some(text.to_owned()))
}

/// Refuses a parent that is missing, is itself a child, is this agent, or would put a
/// parent under an agent that already has children.
///
/// # Errors
/// `agent_parent_invalid`, or `agent_not_found` / `agent_retired` for the agent being updated.
pub(crate) fn check_link(
    records: &[StoredAgentRecord],
    check: &LinkCheck<'_>,
) -> Result<(), SdkError> {
    let Some(parent_id) = check.parent else {
        return Ok(());
    };
    if check.agent == Some(parent_id) {
        return Err(parent_invalid());
    }
    let Some(parent) = records.iter().find(|record| record.agent_anchor == parent_id) else {
        return Err(parent_invalid());
    };
    if parent.parent.is_some() {
        return Err(parent_invalid());
    }
    if check.create {
        if parent.lifecycle != LIFECYCLE_ACTIVE {
            return Err(parent_invalid());
        }
        return Ok(());
    }
    let Some(agent_id) = check.agent else {
        return Err(parent_invalid());
    };
    let Some(agent) = records.iter().find(|record| record.agent_anchor == agent_id) else {
        return Err(SdkError::AgentCreationRefused("agent_not_found"));
    };
    if agent.lifecycle != LIFECYCLE_ACTIVE {
        return Err(SdkError::AgentCreationRefused("agent_retired"));
    }
    let same = agent.parent.as_deref() == Some(parent_id);
    if parent.lifecycle != LIFECYCLE_ACTIVE && !same {
        return Err(parent_invalid());
    }
    if !children_of(records, agent_id).is_empty() {
        return Err(parent_invalid());
    }
    Ok(())
}

/// Rf ids of records that name `parent`, retired included, sorted.
pub(crate) fn children_of(records: &[StoredAgentRecord], parent: &str) -> Vec<String> {
    let mut ids: Vec<String> = records
        .iter()
        .filter(|record| record.parent.as_deref() == Some(parent))
        .map(|record| record.agent_anchor.clone())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// When the token is advertised, every record object carries `parent` and `children`.
pub(crate) fn stamp(value: &mut Value, records: &[StoredAgentRecord]) {
    match value {
        Value::Array(items) => {
            for item in items {
                stamp(item, records);
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                stamp(child, records);
            }
            let marks_record =
                map.contains_key("agentAnchor") && map.contains_key("custodianAnchor");
            if !marks_record {
                return;
            }
            let id = map.get("agentAnchor").and_then(Value::as_str).unwrap_or("").to_owned();
            let parent = records
                .iter()
                .find(|record| record.agent_anchor == id)
                .and_then(|record| record.parent.clone());
            let children = children_of(records, &id);
            map.insert(
                "parent".to_owned(),
                match parent {
                    Some(parent) => json!(parent),
                    None => Value::Null,
                },
            );
            map.insert("children".to_owned(), json!(children));
        }
        _ => {}
    }
}

pub(crate) fn referenced(children: &[String]) -> SdkError {
    SdkError::LocalBusRefused {
        code: "agent_referenced".to_owned(),
        message: "agent_referenced".to_owned(),
        body: Box::new(json!({ "details": { "children": children } })),
    }
}

pub(crate) fn unavailable() -> SdkError {
    SdkError::LocalBusRefused {
        code: "agent_hierarchy_unavailable".to_owned(),
        message: "agent_hierarchy_unavailable".to_owned(),
        body: Box::new(json!({})),
    }
}

pub(crate) fn parent_invalid() -> SdkError {
    SdkError::LocalBusRefused {
        code: "agent_parent_invalid".to_owned(),
        message: "agent_parent_invalid".to_owned(),
        body: Box::new(json!({})),
    }
}
