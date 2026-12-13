// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! CLI wrapper for the SDK SAS comparison entry point.
use super::{RfError, invalid};
use ramflux_protocol::custody::pairing::local_dto::Update;

pub(super) fn encode(update: &Update, role: &str) -> Result<Vec<u8>, RfError> {
    ramflux_sdk::custody::pairing::sas_comparison::encode(update, role).map_err(|_| invalid())
}

pub(super) fn peer_matches(update: &Update, own_role: &str, bytes: &[u8]) -> Result<bool, RfError> {
    ramflux_sdk::custody::pairing::sas_comparison::peer_matches(update, own_role, bytes)
        .map_err(|_| invalid())
}
