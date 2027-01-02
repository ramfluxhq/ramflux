// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Startup validation for public and private HTTP request budgets.
use ramflux_node_core::{HttpRequestLimits, NodeCoreError};
use std::time::Duration;

pub(crate) fn defaults(public: bool) -> HttpRequestLimits {
    HttpRequestLimits {
        max_header_bytes: if public { 8192 } else { 65536 },
        max_body_bytes: if public {
            65536
        } else if migration_enabled() {
            ramflux_node_core::username_directory::MAX_LOCAL_USERNAME_FRAME_BYTES
        } else {
            1024 * 1024
        },
        read_timeout: Duration::from_secs(if public { 2 } else { 5 }),
        header_timeout: if public { Some(Duration::from_secs(7)) } else { None },
        request_timeout: Duration::from_secs(if public || migration_enabled() { 10 } else { 30 }),
    }
}
pub(crate) fn configured(public: bool) -> Result<HttpRequestLimits, NodeCoreError> {
    ramflux_node_core::home_migration_enabled()?;
    ramflux_node_core::device_pairing_enabled()?;
    let mut limits = defaults(public);
    let prefix = if public { "RAMFLUX_FEDERATION_PUBLIC" } else { "RAMFLUX_FEDERATION_ADMIN" };
    limits.max_header_bytes =
        setting(&format!("{prefix}_MAX_HEADER_BYTES"), limits.max_header_bytes, 65536)?;
    limits.max_body_bytes =
        setting(&format!("{prefix}_MAX_BODY_BYTES"), limits.max_body_bytes, 64 * 1024 * 1024)?;
    limits.request_timeout = Duration::from_secs(
        u64::try_from(setting(
            &format!("{prefix}_REQUEST_TIMEOUT_SECONDS"),
            usize::try_from(limits.request_timeout.as_secs()).unwrap_or(30),
            3600,
        )?)
        .unwrap_or(30),
    );
    if !public && migration_enabled() {
        if limits.max_body_bytes < ramflux_protocol::home_migration::MAX_FRAME_BYTES {
            return Err(NodeCoreError::ItestHttp(
                "RAMFLUX_FEDERATION_ADMIN_MAX_BODY_BYTES is below the migration frame budget"
                    .into(),
            ));
        }
        limits.max_body_bytes = limits
            .max_body_bytes
            .max(ramflux_node_core::username_directory::MAX_LOCAL_USERNAME_FRAME_BYTES);
        limits.request_timeout = limits.request_timeout.min(Duration::from_secs(10));
    }
    Ok(limits)
}
fn migration_enabled() -> bool {
    ramflux_node_core::home_migration_enabled().unwrap_or(false)
}
fn setting(key: &str, default: usize, maximum: usize) -> Result<usize, NodeCoreError> {
    let Some(value) = ramflux_node_core::environment::var_os(key) else { return Ok(default) };
    value
        .to_str()
        .and_then(|value| value.parse().ok())
        .filter(|value| (1..=maximum).contains(value))
        .ok_or_else(|| NodeCoreError::ItestHttp(format!("{key} must be 1..{maximum}")))
}
pub(crate) fn rejection(error: &NodeCoreError) -> Option<&'static str> {
    if let NodeCoreError::HttpRequestRejected { status } = error { Some(status) } else { None }
}
