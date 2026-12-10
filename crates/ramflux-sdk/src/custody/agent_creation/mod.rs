// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Agent creation on the desktop: the request state machine and its durable record. Transport,
//! node admission and publication are separate stages; this module takes and returns bytes.
mod advance;
mod capability;
mod commit;
mod delete;
mod host_revoked;
mod machine;
mod operable;
mod publish;
mod reassociate;
mod rebind;
mod rebind_commit;
mod rebind_observe;
mod rebind_plan;
mod rebind_send;
mod receive_checks;
mod receive_decision;
mod state;
mod store;

#[cfg(test)]
pub(crate) mod e2e_tests;
#[cfg(test)]
mod rebind_commit_tests;
#[cfg(test)]
mod rebind_plan_tests;
#[cfg(test)]
mod rebind_tests;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod test_agent;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
pub(crate) mod tests;

pub use advance::{AgentStep, AgentSteps, advance_all, advance_one};
pub use capability::require_agent_custody_authorization;
pub use commit::commit_approved;
pub(crate) use commit::desktop_is_enrolled;
pub(crate) use delete::{agent_account_id, is_retired_agent_account, retire_agent_material};
pub(crate) use host_revoked::{
    host_branch_marked, marked_account_anchor, note_host_branch_revoked, note_if_verified_revokes,
    suspend_hosted_agents,
};
pub use machine::{
    BeginInput, BeginOutcome, PrimarySigning, apply_decision, begin, cancel, overdue_creations,
    primary_sign_decision, receive_plan, resume_request,
};
pub(crate) use operable::require_agent_operable;
pub(crate) use publish::complete_with_receipt;
pub(crate) use publish::{AgentPublishing, first_action, load_publishing};
pub(crate) use reassociate::{
    advance_primary, advance_reassociation, fresh_plan_ready, plan_reassociation,
    rebind_awaits_owner, release_completed_sources,
};
pub use rebind::{RebindBinding, RebindEntry, paused_agent_binding};
pub use rebind_commit::commit_rebind;
pub use rebind_observe::observe_primary;
pub(crate) use rebind_plan::check_decision_context;
pub use rebind_plan::{RebindInput, begin_rebind, stored_profile};
pub use rebind_send::{PreparedRebind, prepare_rebind_request};
pub use receive_checks::{
    check_plan_endpoints, check_received_request, check_scope, check_sender, expected_scope,
};
pub use receive_decision::{check_received_decision, primary_branch_public_key, receive_decision};
pub use state::{AgentCreationState, AgentFailure};
pub(crate) use store::write_json_atomic;
pub use store::{AgentCreationRecord, AgentCreationStore};
