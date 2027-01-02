// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Destination admission for an open account, before any inbox row is allocated.
use ramflux_protocol::account_reach::ReachMode;
use ramflux_protocol::send_cost::{
    REACH_CLOSED, RECIPIENT_BLOCKED, SEND_COST_REJECTED, SEND_COST_REQUIRED,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// One account's destination view. Built from the home mirror, not from a second block table.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenAccountPolicy {
    pub revision: u64,
    pub mode: Option<ReachMode>,
    pub reach: Option<ramflux_protocol::account_reach::ReachRecord>,
    pub accepted: BTreeSet<String>,
    pub blocked: BTreeSet<String>,
    pub reply: BTreeSet<String>,
}

/// Federation pushes this to the router after a home commit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenAccountPush {
    pub owner: String,
    pub policy: OpenAccountPolicy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenAdmit {
    Pass,
    Refuse(&'static str),
}

/// `custodian_agent_admitted` is true only when the authenticated sender root and
/// recipient root form a verified live human-custodian <-> hosted-agent pair.
/// Blocks still refuse such a sender.
#[must_use]
pub fn decide(
    policy: &OpenAccountPolicy,
    sender_ids: &[&str],
    recipient_root: &str,
    custodian_agent_admitted: bool,
    work_ok: Option<bool>,
    envelope_bytes: usize,
) -> OpenAdmit {
    if sender_ids.iter().any(|id| policy.blocked.contains(*id)) {
        return OpenAdmit::Refuse(RECIPIENT_BLOCKED);
    }
    if custodian_agent_admitted
        || sender_ids.contains(&recipient_root)
        || sender_ids.iter().any(|id| policy.accepted.contains(*id) || policy.reply.contains(*id))
    {
        return OpenAdmit::Pass;
    }
    if policy.mode.is_none() {
        return OpenAdmit::Refuse("recipient_policy_unavailable");
    }
    match work_ok {
        None => return OpenAdmit::Refuse(SEND_COST_REQUIRED),
        Some(false) => return OpenAdmit::Refuse(SEND_COST_REJECTED),
        Some(true) => {}
    }
    if policy.mode == Some(ReachMode::ContactsOnly)
        && envelope_bytes > ramflux_protocol::send_cost::CLOSED_STRANGER_MAX_BYTES
    {
        return OpenAdmit::Refuse(REACH_CLOSED);
    }
    OpenAdmit::Pass
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: &str = "agent-root";
    const CUSTODIAN: &str = "custodian-root";
    const STRANGER: &str = "stranger-root";
    const ENVELOPE_BYTES: usize = 256;

    fn agent_policy() -> OpenAccountPolicy {
        OpenAccountPolicy { mode: Some(ReachMode::ContactsOnly), ..Default::default() }
    }

    #[test]
    fn admits_agent_custodian_without_accepted_entry() {
        let policy = agent_policy();
        assert_eq!(
            decide(&policy, &[CUSTODIAN], AGENT, true, None, ENVELOPE_BYTES),
            OpenAdmit::Pass,
            "the verified custodian must reach its agent without an accepted entry or work"
        );
    }

    #[test]
    fn refuses_blocked_agent_custodian() {
        let mut policy = agent_policy();
        policy.blocked.insert(CUSTODIAN.to_owned());
        assert_eq!(
            decide(&policy, &[CUSTODIAN], AGENT, true, None, ENVELOPE_BYTES),
            OpenAdmit::Refuse(RECIPIENT_BLOCKED),
            "a block must win over the custodian exemption"
        );
    }

    #[test]
    fn refuses_stranger_to_agent_without_work() {
        let policy = agent_policy();
        assert_eq!(
            decide(&policy, &[STRANGER], AGENT, false, None, ENVELOPE_BYTES),
            OpenAdmit::Refuse(SEND_COST_REQUIRED),
            "the exemption is custodian-only; a stranger still needs work"
        );
    }

    #[test]
    fn admits_hosted_agent_to_custodian_without_accepted_entry() {
        let policy = agent_policy();
        assert_eq!(
            decide(&policy, &[AGENT], CUSTODIAN, true, None, ENVELOPE_BYTES),
            OpenAdmit::Pass,
            "a verified live hosted agent must reach its human custodian without send_cost"
        );
    }

    #[test]
    fn refuses_blocked_hosted_agent_to_custodian() {
        let mut policy = agent_policy();
        policy.blocked.insert(AGENT.to_owned());
        assert_eq!(
            decide(&policy, &[AGENT], CUSTODIAN, true, None, ENVELOPE_BYTES),
            OpenAdmit::Refuse(RECIPIENT_BLOCKED),
            "a custodian block must win over hosted-agent reverse admission"
        );
    }
}
