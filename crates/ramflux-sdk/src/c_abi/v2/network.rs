// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Host operating-system default-network notifications for the v2 C ABI.

use super::super::{CAbiError, RamfluxErrorCode};
use super::RamfluxV2Status;
use super::exports::{call, client};
use crate::{NetworkChangeKind, NetworkKey};
use std::sync::atomic::Ordering;

/// A usable default network appeared after start or after `RAMFLUX_V2_NETWORK_LOST`.
pub const RAMFLUX_V2_NETWORK_AVAILABLE: u32 = 0;
/// The default interface, address or prefix changed while a network stayed available.
pub const RAMFLUX_V2_NETWORK_CHANGED: u32 = 1;
/// There is no default network.
pub const RAMFLUX_V2_NETWORK_LOST: u32 = 2;
/// Maximum byte length of an opaque host network label.
pub const RAMFLUX_V2_NETWORK_MAX_LABEL_BYTES: usize = 256;

/// Notify the client that the host operating system's default network changed.
///
/// Non-blocking and safe to call from any OS network callback thread (`NWPathMonitor`,
/// `ConnectivityManager.NetworkCallback`, Desktop reachability).
/// `kind`: `RAMFLUX_V2_NETWORK_AVAILABLE` (0), `RAMFLUX_V2_NETWORK_CHANGED` (1),
/// or `RAMFLUX_V2_NETWORK_LOST` (2).
/// `label_ptr` / `label_len`: optional opaque interface/network label bytes (`0..=256`);
/// hashed in memory and never logged or written to disk. Pass `NULL` and `0` when unknown.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn ramflux_v2_network_changed(
    handle: u64,
    kind: u32,
    label_ptr: *const u8,
    label_len: usize,
) -> i32 {
    call(|| {
        let client = client(handle)?;
        if client.closing.load(Ordering::Acquire) || client.shared.closed.load(Ordering::Acquire) {
            return Err(CAbiError::with_status(RamfluxV2Status::Closed as i32, "client closed"));
        }
        if label_len > RAMFLUX_V2_NETWORK_MAX_LABEL_BYTES || (label_len > 0 && label_ptr.is_null())
        {
            return Err(CAbiError::new(RamfluxErrorCode::InvalidArgument, "invalid network label"));
        }
        let key = if label_len == 0 {
            NetworkKey::unknown()
        } else {
            // SAFETY: `label_ptr` is non-null and the host lends `label_len` readable bytes
            // (`1..=RAMFLUX_V2_NETWORK_MAX_LABEL_BYTES`) for the duration of this call.
            let bytes = unsafe { std::slice::from_raw_parts(label_ptr, label_len) };
            NetworkKey::from_host_label(bytes)
        };
        let change = match kind {
            RAMFLUX_V2_NETWORK_AVAILABLE => NetworkChangeKind::Available(key),
            RAMFLUX_V2_NETWORK_CHANGED => NetworkChangeKind::Changed(key),
            RAMFLUX_V2_NETWORK_LOST => NetworkChangeKind::Lost,
            _ => {
                return Err(CAbiError::new(
                    RamfluxErrorCode::InvalidArgument,
                    "invalid network change kind",
                ));
            }
        };
        client.network_monitor.on_network_changed(change);
        Ok(())
    })
}
