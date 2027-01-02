// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

pub mod access;
mod auto_dial;
pub(crate) mod call_resolution;
pub mod device_policy;
pub mod engine;
mod ephemeral;
pub(crate) mod request_pool;
pub(crate) mod transport_opener;
pub(crate) use access::GatewayPushAccess;
pub use access::{GatewayCallFuture, GatewaySessionAccess};
pub(crate) mod frame_dispatch;
pub mod helpers;
pub(crate) mod host_frames;
pub mod protocol;
pub(crate) mod push_point;
pub(crate) mod push_resume;
pub mod push_route;
pub(crate) mod push_submit;
pub(crate) mod session_push;

pub use engine::*;
pub(crate) use helpers::*;
pub use protocol::*;
pub use push_route::*;

pub(crate) mod custody;
#[cfg(test)]
#[path = "submit_tests.rs"]
mod submit_tests;
pub use custody::GatewayCustodyConfig;
pub(crate) use custody::{
    connect_proof, discover_node, proof_network_config, publish_branch_renewal,
};

#[cfg(all(test, feature = "http-connect-proxy", not(windows)))]
mod proxy_tests;
