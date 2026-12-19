// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Mobile-only primary authority predicate, L1 refusal, and account-deletion capability probing.

use crate::{LocalBusConfig, SdkError, custody::BornAccount};
use ramflux_protocol::{
    DeviceSetStatus, PrincipalKind,
    custody::{CAPABILITY_MOBILE_ACCOUNT_DELETE, CustodyKind, DeviceSet, Envelope, MigrationState},
};

/// True on mobile targets (`ios`, `android`), and on non-production, non-release
/// debug/test builds (`test` or `debug_assertions`, without `ramflux_release_profile`
/// or `ramflux_production`). Compiles unconditionally to `false` on every shipped
/// or release non-mobile build (`--release`, `--profile ffi-release`, or
/// `RAMFLUX_PRODUCTION_BUILD=1`).
pub(crate) const MOBILE_PRIMARY_BUILD: bool = cfg!(any(
    target_os = "ios",
    target_os = "android",
    all(
        any(test, debug_assertions),
        not(ramflux_release_profile),
        not(ramflux_production),
    )
));

/// Build-level check used where no [`LocalBusConfig`] is in scope.
/// Compiles unconditionally to `false` on production/release non-mobile targets.
#[must_use]
pub(crate) fn mobile_primary_build_allowed() -> bool {
    if !MOBILE_PRIMARY_BUILD {
        return false;
    }
    #[cfg(all(
        any(test, debug_assertions),
        not(ramflux_release_profile),
        not(ramflux_production),
    ))]
    if std::env::var("RAMFLUX_ITEST_SIMULATE_DESKTOP_L1").as_deref() == Ok("1") {
        return false;
    }
    MOBILE_PRIMARY_BUILD
}

/// Config-aware mobile primary gate.
/// Compiles unconditionally to `false` on production/release non-mobile targets.
#[must_use]
pub(crate) fn mobile_primary_allowed(config: &LocalBusConfig) -> bool {
    #[cfg(not(all(
        any(test, debug_assertions),
        not(ramflux_release_profile),
        not(ramflux_production),
    )))]
    let _ = config;
    #[cfg(all(
        any(test, debug_assertions),
        not(ramflux_release_profile),
        not(ramflux_production),
    ))]
    if config.simulate_desktop_l1 {
        return false;
    }
    mobile_primary_build_allowed()
}

/// Sealed L1 refusal (`12 PermissionDenied` / `"mobile_client_required"`, `retryable: false`).
#[must_use]
pub(crate) fn mobile_client_required() -> SdkError {
    SdkError::LocalBusRefused {
        code: "PermissionDenied".into(),
        message: "mobile client required".into(),
        body: Box::new(serde_json::json!({
            "reason_code": "mobile_client_required",
            "details": { "retryable": false },
        })),
    }
}

/// True when `account` holds the active local human primary self-signing vault reference
/// and its local device matches `master_certificate.primary_device_ref`.
#[must_use]
pub(crate) fn is_local_human_primary(account: &BornAccount) -> bool {
    let body = &account.record().body;
    if body.principal_kind != PrincipalKind::Human
        || body.master_certificate.body.custody_kind != CustodyKind::LocalHuman
        || account.primary_vault_ref().is_empty()
    {
        return false;
    }
    let Ok(local_id) = account.local_device_id() else {
        return false;
    };
    let primary_ref = &body.master_certificate.body.primary_device_ref;
    primary_ref.account_anchor == body.account_anchor && primary_ref.device_id == local_id
}

/// True when the active local human primary device on `record` lacks `"mobile_account_delete"`.
#[must_use]
pub(crate) fn primary_lacks_mobile_delete_capability(record: &Envelope<DeviceSet>) -> bool {
    if record.body.principal_kind != PrincipalKind::Human
        || record.body.master_certificate.body.custody_kind != CustodyKind::LocalHuman
    {
        return false;
    }
    let primary_ref = &record.body.master_certificate.body.primary_device_ref;
    record
        .body
        .devices
        .iter()
        .find(|device| {
            device.device_id == primary_ref.device_id
                && device.device_epoch == primary_ref.device_epoch
                && device.status == DeviceSetStatus::Active
                && device.migration_state == MigrationState::Native
        })
        .and_then(|device| device.branch_certificate.as_ref())
        .is_some_and(|cert| {
            !cert.body.capabilities.iter().any(|cap| cap == CAPABILITY_MOBILE_ACCOUNT_DELETE)
        })
}

/// Capability probe fields exposed on `account.status` and `account.list` (RFC §6.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AccountDeleteCapabilities {
    pub local_device_is_primary: bool,
    pub can_delete_account: bool,
    pub account_delete_mode: &'static str,
    pub account_delete_unavailable_reason: Option<&'static str>,
}

impl AccountDeleteCapabilities {
    #[must_use]
    pub(crate) const fn desktop() -> Self {
        Self {
            local_device_is_primary: false,
            can_delete_account: false,
            account_delete_mode: "unavailable",
            account_delete_unavailable_reason: Some("mobile_client_required"),
        }
    }

    #[must_use]
    pub(crate) fn for_account(account: &BornAccount, mobile_allowed: bool) -> Self {
        let local_primary = is_local_human_primary(account);
        if !mobile_allowed {
            return Self::desktop();
        }
        if account.record().body.principal_kind != PrincipalKind::Human
            || account.record().body.master_certificate.body.custody_kind != CustodyKind::LocalHuman
        {
            return Self {
                local_device_is_primary: false,
                can_delete_account: false,
                account_delete_mode: "unavailable",
                account_delete_unavailable_reason: Some("agent_account_requires_owner"),
            };
        }
        if local_primary {
            Self {
                local_device_is_primary: true,
                can_delete_account: true,
                account_delete_mode: "primary_reauth",
                account_delete_unavailable_reason: None,
            }
        } else {
            Self {
                local_device_is_primary: false,
                can_delete_account: true,
                account_delete_mode: "recovery_phrase_only",
                account_delete_unavailable_reason: Some(
                    "secondary_mobile_requires_recovery_phrase",
                ),
            }
        }
    }

    pub(crate) fn write_into(self, target: &mut serde_json::Value) {
        let Some(object) = target.as_object_mut() else {
            return;
        };
        object.insert(
            "local_device_is_primary".to_owned(),
            serde_json::Value::Bool(self.local_device_is_primary),
        );
        object.insert(
            "can_delete_account".to_owned(),
            serde_json::Value::Bool(self.can_delete_account),
        );
        object.insert(
            "account_delete_mode".to_owned(),
            serde_json::Value::String(self.account_delete_mode.to_owned()),
        );
        object.insert(
            "account_delete_unavailable_reason".to_owned(),
            match self.account_delete_unavailable_reason {
                Some(reason) => serde_json::Value::String(reason.to_owned()),
                None => serde_json::Value::Null,
            },
        );
    }
}
