// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

pub mod a2i;
pub mod account;
pub(crate) mod agent_activity;
pub(crate) mod agent_approval;
pub(crate) mod agent_jobs;
pub(crate) mod agent_manage;
mod agent_prx;
pub(crate) mod agent_turn;
pub(in crate::bus) mod attachment_prepare;
pub(crate) mod call;
pub mod call_bot;
pub(crate) mod card_session;
pub mod contact;
pub(in crate::bus) mod contact_resolution;
pub(crate) mod conversation_controls;
pub(crate) mod conversation_delivery;
pub(crate) mod conversation_flight;
pub(crate) mod conversation_journal;
pub(crate) mod conversation_mutation;
mod conversation_pending;
pub(crate) mod conversation_security;
pub(in crate::bus) mod conversation_send;
pub(in crate::bus) mod conversation_send_pending;
mod conversation_send_status;
pub mod daemon;
pub(crate) mod debug_mls;
pub(crate) mod deferred_attachment;
pub mod device;
pub mod grant_mcp;
pub(crate) mod group;
mod group_media;
#[cfg(all(
    feature = "itest-memory-vault",
    ramflux_itest,
    not(ramflux_release_profile),
    not(ramflux_production)
))]
pub(crate) mod itest_agent;
#[cfg(all(
    feature = "itest-memory-vault",
    ramflux_itest,
    not(ramflux_release_profile),
    not(ramflux_production)
))]
pub(crate) mod itest_migration;
pub mod message;
mod message_delete;
pub mod node;
pub(crate) mod notepad;
pub(crate) mod notification_class;
pub mod object;
pub(crate) mod object_erasure;
mod object_revoke;
pub(in crate::bus) mod object_status;
pub(crate) mod residue;
pub(crate) mod surface;

pub(crate) use a2i::*;
pub(crate) use account::*;
pub(crate) use call_bot::*;
pub(crate) use contact::*;
pub(crate) use daemon::*;
pub(crate) use device::*;
pub(crate) use grant_mcp::*;
pub(crate) use message::*;
pub(crate) use object::*;

mod contact_requests;
mod identity_authority;
pub(crate) mod surface_transport;
pub(crate) mod task;
pub(crate) mod task_approval;
pub(crate) mod task_approval_transport;
pub(crate) mod task_transport;
