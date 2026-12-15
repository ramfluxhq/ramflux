// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Version 2: bounded asynchronous requests through the process supervisor.
//! See docs/design/c-abi-v2.md for ownership, cancellation and wire contracts.

#[cfg(panic = "abort")]
compile_error!("C ABI v2 requires panic=unwind; build with --profile ffi-release");

#[cfg(test)]
mod agent_tests;
mod app_lock;
mod buffer;
mod card;
#[cfg(test)]
#[path = "cas_tests.rs"]
mod cas_tests;
mod credential;
mod custody;
#[cfg(test)]
mod custody_tests;
mod data_root;
mod diag;
mod exports;
mod host_key;
mod input;
mod input_config;
mod media;
mod method_policy;
mod native_error;
mod network;
mod projection;
#[cfg(test)]
mod review_tests;
mod runtime;
mod session_events;
mod snapshot;
mod state;
mod suspend;
#[cfg(test)]
mod tests;
mod username;
mod video;
mod wake_fetch;

pub use custody::{RamfluxV2CustodyOperation, RamfluxV2CustodyProvider, RamfluxV2CustodyRequest};
pub use diag::{
    ramflux_v2_diag_flush, ramflux_v2_diag_init, ramflux_v2_diag_set_level, ramflux_v2_diag_write,
};
pub use exports::ramflux_v2_client_open_with_custody;
pub use exports::{
    RamfluxV2Status, ramflux_v2_buffer_free, ramflux_v2_card_trust_package,
    ramflux_v2_client_close, ramflux_v2_client_open, ramflux_v2_client_release,
};
use exports::{error_code, failure};
pub use exports::{
    ramflux_v2_conversation_project, ramflux_v2_event_poll, ramflux_v2_event_reset,
    ramflux_v2_execute, ramflux_v2_negotiate, ramflux_v2_operation_cancel,
    ramflux_v2_operation_poll, ramflux_v2_operation_release, ramflux_v2_receipt_present,
    ramflux_v2_set_credential_provider, ramflux_v2_set_host_credential_provider,
    ramflux_v2_username_authorize,
};
pub use network::{
    RAMFLUX_V2_NETWORK_AVAILABLE, RAMFLUX_V2_NETWORK_CHANGED, RAMFLUX_V2_NETWORK_LOST,
    RAMFLUX_V2_NETWORK_MAX_LABEL_BYTES, ramflux_v2_network_changed,
};
pub use snapshot::ramflux_v2_shared_snapshot;
pub use suspend::{ramflux_v2_client_resume, ramflux_v2_client_suspend};
pub use wake_fetch::ramflux_v2_wake_fetch;

pub use exports::ramflux_v2_diag_support_key;
pub use video::{
    RAMFLUX_V2_VIDEO_FLAG_CONFIG, RAMFLUX_V2_VIDEO_FLAG_IDR, RAMFLUX_V2_VIDEO_FRAME_VERSION,
    RAMFLUX_V2_VIDEO_MAX_AU_BYTES, RamfluxV2VideoFrame, RamfluxV2VideoResult, RamfluxV2VideoStatus,
    ramflux_v2_video_status, ramflux_v2_video_submit, ramflux_v2_video_take,
};
