// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Explicit prefix quotas and the backwards-compatible unset fair-share policy.
use crate::NodeCoreError;

const PREFIX_ENV: &str = "RAMFLUX_CUSTODY_NEW_PRINCIPALS_PER_PREFIX_PER_DAY";

pub(super) fn prefix_budget_env(global: u64) -> Result<Option<u64>, NodeCoreError> {
    let value = match std::env::var(PREFIX_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(NodeCoreError::InvalidConfiguration(format!(
                "{PREFIX_ENV} must be valid UTF-8"
            )));
        }
    };
    prefix_budget_value(value.as_deref(), global)
}

fn prefix_budget_value(value: Option<&str>, global: u64) -> Result<Option<u64>, NodeCoreError> {
    value
        .map(|value| {
            super::custody_budget_value(PREFIX_ENV, Some(value), 65_536, 1, 65_536)
                .map(|configured| configured.min(global))
        })
        .transpose()
}

pub(super) fn prefix_daily_limit(global: u64, configured: Option<u64>, wider: bool) -> u64 {
    if let Some(configured) = configured {
        let limit = if wider { configured.saturating_mul(4).max(32) } else { configured };
        limit.min(global)
    } else {
        global
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_uses_full_global_daily_budget() -> Result<(), NodeCoreError> {
        assert_eq!(prefix_budget_value(None, 65_536)?, None);
        assert_eq!(prefix_daily_limit(65_536, None, false), 65_536);
        assert_eq!(prefix_daily_limit(65_536, None, true), 65_536);
        assert_eq!(prefix_daily_limit(256, None, false), 256);
        assert_eq!(prefix_daily_limit(1024, None, true), 1024);
        Ok(())
    }

    #[test]
    fn explicit_prefix_scales_wider_prefix_and_never_exceeds_global() -> Result<(), NodeCoreError> {
        let configured = prefix_budget_value(Some("128"), 1024)?;
        assert_eq!(prefix_daily_limit(1024, configured, false), 128);
        assert_eq!(prefix_daily_limit(1024, configured, true), 512);
        let clamped = prefix_budget_value(Some("4096"), 256)?;
        assert_eq!(clamped, Some(256));
        assert_eq!(prefix_daily_limit(256, clamped, false), 256);
        assert_eq!(prefix_daily_limit(256, clamped, true), 256);
        assert_eq!(prefix_daily_limit(256, Some(1), true), 32);
        Ok(())
    }

    #[test]
    fn invalid_prefix_environment_prevents_store_startup() -> Result<(), Box<dyn std::error::Error>>
    {
        const CHILD: &str = "RAMFLUX_PREFIX_CONFIG_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let path = ramflux_test_support::TestPath::new()
                .expect("test: allocate fixture directory")
                .child(format!("rf-invalid-prefix-{}.redb", std::process::id()));
            assert!(matches!(
                crate::RouterRedbStore::open_without_wal(&path),
                Err(NodeCoreError::InvalidConfiguration(_))
            ));
            std::fs::remove_file(path)?;
            return Ok(());
        }
        for invalid in ["0", "65537", "many", ""] {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "router_store::custody_budget_policy::tests::invalid_prefix_environment_prevents_store_startup"])
                .env(CHILD, "1").env(PREFIX_ENV, invalid).output()?;
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
        }
        Ok(())
    }

    #[test]
    fn invalid_prefix_values_fail_the_startup_parser() {
        for invalid in ["", "0", "65537", "-1", "many", " 16", "18446744073709551616"] {
            assert!(prefix_budget_value(Some(invalid), 1024).is_err(), "accepted {invalid}");
        }
    }
}
