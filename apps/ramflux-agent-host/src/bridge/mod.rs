// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One supervised, account-scoped PRX dialogue connection and its durable reply journal.
mod approval;
mod conn;
mod context;
mod diagnostics;
mod engine;
mod hash;
pub(crate) mod map_in;
mod mentions;
mod object_lifecycle;
mod objects;
mod outbox;
mod peers;
mod progress;
mod reactions;
mod surface;
#[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
mod tap;
#[cfg(test)]
mod tests;
mod unsolicited;
mod wire;
mod wire_drain;
pub use engine::BridgeEngine;
pub(crate) use objects::validate_location as validate_object_location;

pub(crate) fn bridge_surface_id(
    snapshot: &ramflux_protocol::SurfaceSnapshot,
    fallback: &str,
) -> String {
    surface::prx_surface_id(snapshot, fallback)
}
