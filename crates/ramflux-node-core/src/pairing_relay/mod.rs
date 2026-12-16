// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Dormant pairing relay allocator: caps, expiry, boot retirement and account isolation.
//! HTTP dispatch and native Issue/Create stay behind the default-off pairing capability.

mod allocations;
pub use allocations::{PairingAllocation, PairingAllocations};
mod bytes;
mod full_auth;
pub use full_auth::FullAuthorization;
mod full_native;
pub use full_native::FullNativeRelay;
mod full_claim;
pub use full_claim::apply_full_claim;
mod full_budget;
pub use full_budget::{
    ChargedFullBody, FullBodyBudget, FullBodyBudgetStats, FullBodyPermit, FullBodySlot,
    FullDirection, FullMetadataPermit,
};
mod full_resume;
pub use full_resume::{
    FULL_MESH_ADMIT_PATH, FULL_MESH_FRAME_BYTES, FullAdmittedReply, FullArm, FullControlFrame,
    FullDataAccepted, FullDataFrame, FullForwardClaim, FullMeshAdmit, FullMeshPermit,
    FullNativeAdmission, FullResumeChallenge, FullResumeOffer, FullResumeProgress, FullResumeStats,
    FullResumeToken, FullRoute, FullSendPermit, SecretAuthorization,
};
mod http;
mod limits;
mod rendezvous;
mod store;
mod tls;

pub use http::{
    PAIRING_CLAIM_PATH, PAIRING_CLOSE_PATH, PAIRING_HTTP_PREFIX, PAIRING_MAX_BODY_BYTES,
    PAIRING_MAX_HEADER_BYTES, PAIRING_POLL_PATH, PAIRING_RENDEZVOUS_CLOSE_PATH,
    PAIRING_RENDEZVOUS_DELIVER_PATH, PAIRING_RENDEZVOUS_OPEN_PATH, PAIRING_RENDEZVOUS_POLL_PATH,
    PAIRING_REQUEST_TIMEOUT, PAIRING_SEND_PATH, PairingHttpResponse, PairingMeshForward,
    PairingMeshReply, decode_forward_body, encode_pairing_mesh_body, handle_pairing_http,
    handle_pairing_mesh, is_pairing_path, is_pairing_rendezvous_path, pairing_http_limits,
    pairing_status_line,
};
pub use limits::{
    AllocatorStats, CLAIM_GRACE_MS, ENTRY_OVERHEAD, HOUR_MS, INVITATION_LIFETIME_SECS,
    ISSUED_RESERVE, LIVE_RESERVE, MAX_BACKING, MAX_CLAIMS, MAX_CLAIMS_PER_PREFIX, MAX_CLOSED,
    MAX_FRAME_BYTES, MAX_FRAMES_PER_DIRECTION, MAX_HOUR_ENTRIES, MAX_ISSUES_PER_HOUR,
    MAX_QUEUE_BYTES, MAX_SLOT_METADATA, MAX_SLOTS, MAX_SLOTS_PER_ACCOUNT, NodePairingClock,
    PairingClock, PairingRelayError, SLACK_BYTES, TestPairingClock, claim_source_prefixes,
};
pub use rendezvous::{
    MAX_RENDEZVOUS_PER_PREFIX, MAX_RENDEZVOUS_POLLS_PER_SEC, MAX_RENDEZVOUS_SLOTS,
    RENDEZVOUS_LIFETIME_SECS,
};
pub use store::{PairingRelayConfig, PairingRelayStore};
pub use tls::{
    pairing_client_addr, pairing_request_is_tls, parse_trusted_proxies, trusted_proxies_from_env,
};

#[cfg(test)]
mod tests;
