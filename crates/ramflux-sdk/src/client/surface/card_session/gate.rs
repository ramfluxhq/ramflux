// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated publication gate. A snapshot alone is not authorization.
use super::super::{StoredSurface, invalid};
use crate::{RamfluxClient, SdkError};
use ramflux_protocol::SurfaceState;

pub(super) enum Admission {
    Missing,
    Closed { fallback: String },
    Ready { stored: StoredSurface, state: Box<SurfaceState> },
}

pub(super) fn admit(client: &RamfluxClient, surface_ref: &str) -> Result<Admission, SdkError> {
    let Some((stored, state)) = client.surface_state_ref(surface_ref)? else {
        return Ok(Admission::Missing);
    };
    let fallback = state.content().map(|content| content.fallback_text.clone()).unwrap_or_default();
    // A closed snapshot with content stays renderable. Version 0 and a missing
    // hash or body still have nothing to show.
    if state.version() == 0 || state.hash().is_none() || state.content().is_none() {
        return Ok(Admission::Closed { fallback });
    }
    Ok(Admission::Ready { stored, state: Box::new(state) })
}

pub(super) fn refused(reason: &str, fallback: &str) -> serde_json::Value {
    super::respond::refused(reason, fallback)
}

/// Map an open or resume failure: the resident-VM cap is the typed `card_limit_exceeded`.
#[cfg(feature = "card-runtime")]
pub(super) fn open_err(error: ramflux_card::CardError) -> SdkError {
    match error {
        ramflux_card::CardError::Limit("resident VMs") => {
            super::codes::typed(super::codes::LIMIT_EXCEEDED)
        }
        other => card_err(other),
    }
}

pub(super) fn card_err(error: impl std::fmt::Display) -> SdkError {
    invalid(&error.to_string())
}
