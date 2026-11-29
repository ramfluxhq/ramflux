// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

mod control;
pub(crate) mod handoff;
pub(crate) mod history;
pub(crate) mod ice;
pub(crate) mod intent;
mod lease;
pub(crate) mod media_contract;
pub(crate) mod media_owner;
pub(crate) mod pcm_bridge;
pub(crate) mod state;
pub(crate) mod video_signaling;

pub use handoff::InProcessMediaReceipt;
pub use media_owner::InProcessMediaStatus;

pub(crate) use control::{bytes, is_call_body, resolution_terminal, signing_bytes};
#[allow(
    unused_imports,
    reason = "W-VOICE calls client::call::ice_servers; no caller on this branch"
)]
pub(crate) use ice::{
    IceAccount, IceServers, IceServersError, ice_account, ice_servers, ice_servers_from_turn,
};

#[cfg(test)]
pub(crate) use control::transition_key;
