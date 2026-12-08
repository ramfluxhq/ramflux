// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Diagnostics that report locations, never cell or file contents.

mod files;
mod residue;

pub use residue::{ResidueDiagnostic, ResidueDirectory, diagnose_plaintext_residue};

pub(crate) mod events;
pub(crate) mod export;
pub(crate) mod logging;
#[cfg(feature = "c-abi")]
pub(crate) use logging::Session;
pub(crate) use logging::start;
pub use logging::{DiagnosticConfig, DiagnosticLayer};
