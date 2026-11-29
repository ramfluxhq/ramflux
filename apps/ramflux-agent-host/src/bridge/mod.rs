// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! One supervised, account-scoped PRX dialogue connection and its durable reply journal.
mod approval;
mod conn;
mod diagnostics;
mod engine;
mod hash;
mod objects;
mod outbox;
#[cfg(all(feature = "itest-bridge-tap", ramflux_itest, not(ramflux_production)))]
mod tap;
#[cfg(test)]
mod tests;
mod wire;
mod wire_drain;
pub use engine::BridgeEngine;
