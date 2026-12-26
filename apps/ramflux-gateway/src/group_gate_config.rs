// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Operator limits parsed before any group listener starts.
use std::ffi::{OsStr, OsString};

use ramflux_node_core::NodeCoreError;

pub(crate) const DEFAULT_OPENS_PER_WINDOW: u32 = 60_000;
pub(crate) const DEFAULT_OPS_PER_WINDOW: u32 = 600_000;
pub(crate) const DEFAULT_LIVE_MAX: u32 = 4_096;
const OPENS: &str = "RAMFLUX_GATEWAY_GROUP_OPENS_PER_SOURCE_PER_MINUTE";
const OPERATIONS: &str = "RAMFLUX_GATEWAY_GROUP_OPERATIONS_PER_SOURCE_PER_MINUTE";
const SESSIONS: &str = "RAMFLUX_GATEWAY_GROUP_MAX_SESSIONS_PER_SOURCE";

#[derive(Clone, Copy, Debug)]
pub(crate) struct Config {
    pub(crate) opens_per_window: u32,
    pub(crate) ops_per_window: u32,
    pub(crate) live_max: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            opens_per_window: DEFAULT_OPENS_PER_WINDOW,
            ops_per_window: DEFAULT_OPS_PER_WINDOW,
            live_max: DEFAULT_LIVE_MAX,
        }
    }
}

impl Config {
    pub(crate) fn configured() -> Result<Self, NodeCoreError> {
        Self::from_lookup(ramflux_node_core::environment::var_os)
    }

    pub(crate) fn from_lookup(
        get: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, NodeCoreError> {
        Ok(Self {
            opens_per_window: setting(
                OPENS,
                get(OPENS).as_deref(),
                DEFAULT_OPENS_PER_WINDOW,
                1_000_000,
            )?,
            ops_per_window: setting(
                OPERATIONS,
                get(OPERATIONS).as_deref(),
                DEFAULT_OPS_PER_WINDOW,
                1_000_000,
            )?,
            // Per-source settings cannot bypass the aggregate memory bound.
            live_max: setting(
                SESSIONS,
                get(SESSIONS).as_deref(),
                DEFAULT_LIVE_MAX,
                super::group_gate::TOTAL_LIVE_MAX,
            )?,
        })
    }
}

fn setting(
    key: &str,
    value: Option<&OsStr>,
    default: u32,
    maximum: u32,
) -> Result<u32, NodeCoreError> {
    let Some(value) = value else { return Ok(default) };
    value
        .to_str()
        .and_then(|value| value.parse().ok())
        .filter(|value| (1..=maximum).contains(value))
        .ok_or_else(|| NodeCoreError::ItestHttp(format!("{key} must be 1..{maximum}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_invalid_operator_settings_are_explicit() {
        let config = Config::from_lookup(|_| None).expect("test: missing settings use defaults");
        assert_eq!(
            (config.opens_per_window, config.ops_per_window, config.live_max),
            (60_000, 600_000, 4_096),
            "shipped defaults must fund shared sources"
        );
        for key in [OPENS, OPERATIONS, SESSIONS] {
            for value in ["", "0", "-1", "bad", "1000001", "4294967296"] {
                let error =
                    Config::from_lookup(|name| (name == key).then(|| OsString::from(value)))
                        .expect_err(
                            "test: malformed or out-of-range operator setting must refuse startup",
                        );
                assert!(
                    error.to_string().contains(key),
                    "startup diagnostic must name the invalid variable"
                );
            }
        }
        assert!(
            setting(
                SESSIONS,
                Some(OsStr::new("4097")),
                DEFAULT_LIVE_MAX,
                super::super::group_gate::TOTAL_LIVE_MAX
            )
            .is_err(),
            "source settings cannot raise the global memory bound"
        );
    }
}
