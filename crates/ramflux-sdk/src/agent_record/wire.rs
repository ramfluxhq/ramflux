// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The wire view of a stored agent record (AGENT-IDENTITY-01 E4, contract 1 `AgentRecord`). The
//! fields that belong to later modules (`host`, `observation`, `cleanup`) are present in the message
//! and always absent or empty here. `config` and `revision` are the desktop's mirror of the PRX
//! config (agent management). `base` is the stored event identity.
use super::StoredAgentRecord;
use ramflux_protocol::message as g;

/// The `AgentRecord` message of one stored record.
pub(crate) fn to_wire(record: &StoredAgentRecord) -> g::AgentRecord {
    g::AgentRecord {
        agent_anchor: record.agent_anchor.clone(),
        custodian_anchor: record.custodian_anchor.clone(),
        persona: Some(record.persona.clone()),
        host: None,
        config: config_of(record),
        revision: record.revision.clone(),
        lifecycle: record.lifecycle.clone(),
        observation: String::new(),
        cleanup: String::new(),
        access: Some(record.access.clone()),
        role: record.role.clone(),
        base: Some(record.identity.clone()),
        parent: None,
        children: Vec::new(),
        voice_call_capable: Some(record.voice_call_capable()),
    }
}

/// The `AgentRecord` of a list page: the prompt is left out to keep a page bounded.
pub(crate) fn to_wire_listed(record: &StoredAgentRecord) -> g::AgentRecord {
    let mut wire = to_wire(record);
    if let Some(config) = wire.config.as_mut() {
        config.prompt = None;
    }
    wire
}

fn config_of(record: &StoredAgentRecord) -> Option<g::AgentConfigData> {
    let bounded = record.max_concurrent_turns.is_some() || record.max_cost_per_day_cents.is_some();
    let has_voice = record.voice_enabled.is_some() || record.voice_preset.is_some();
    if record.provider.is_none() && record.model.is_none() && !bounded && !has_voice {
        return None;
    }
    Some(g::AgentConfigData {
        provider: record.provider.clone().unwrap_or_default(),
        model: record.model.clone().unwrap_or_default(),
        prompt: record.prompt.clone(),
        autonomy: record.autonomy.clone().unwrap_or_default(),
        tools: record.tools.clone().unwrap_or_default(),
        enabled: record.enabled,
        limits: bounded.then_some(g::AgentLimits {
            max_concurrent_turns: record.max_concurrent_turns,
            max_cost_per_day_cents: record.max_cost_per_day_cents,
        }),
        voice_enabled: record.voice_enabled,
        voice_preset: record.voice_preset.clone(),
    })
}
