// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local hold of a first send whose group the orderer names but whose Welcome has not arrived.
//!
//! Without it every send attempt asks the orderer for the scope's `status`, and a caller that
//! retries quickly spends the account's `status` quota; the orderer then answers `rate_limited`
//! for every later attempt, including the one after the Welcome arrived. While the hold lasts a
//! send waits without a network call, unless the named group has been joined meanwhile. A
//! `rate_limited` answer holds for the wait the orderer gave.

use super::{Scope, SdkError, hex, later, now_u64, now_unix_timestamp, order};
use crate::client::RamfluxClient;
use crate::mls::SqlMlsKv;
use serde::{Deserialize, Serialize};

const WAIT_PREFIX: &str = "mls-welcome-wait/";
/// Seconds between two `status` lookups while a Welcome is awaited.
const WELCOME_WAIT_SECS: u64 = 2;
/// Seconds the primary device waits on an unjoined `SelfGroup` before ordered `ReEstablish`.
const SELF_GROUP_PRIMARY_RECOVER_SECS: u64 = 6;
/// Seconds a secondary sibling waits on an unjoined `SelfGroup` when the primary has not replaced it.
const SELF_GROUP_SIBLING_RECOVER_SECS: u64 = 20;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WelcomeWait {
    /// Base64url id of the awaited group; `None` after a `rate_limited` answer.
    group_id: Option<String>,
    #[serde(default)]
    first_seen_at: u64,
    not_before: u64,
    expires_at: i64,
}

fn key(scope: &Scope) -> String {
    format!("{WAIT_PREFIX}{}", hex(&scope.conversation_id))
}

/// What a held send answers now; `None` when the send may ask the orderer.
///
/// # Errors
/// Storage failure.
pub(super) fn held(
    client: &RamfluxClient,
    mls: &ramflux_mls::Mls<SqlMlsKv>,
    scope: &Scope,
) -> Result<Option<SdkError>, SdkError> {
    let db = client.account_db()?;
    let Some(row) = db.load_actor_state::<WelcomeWait>(&key(scope))? else { return Ok(None) };
    let now = now_u64();
    if now >= row.not_before {
        return Ok(None);
    }
    let Some(group) = row.group_id else {
        return Ok(Some(order::status_rate_limited(row.not_before.saturating_sub(now))));
    };
    let joined = ramflux_protocol::decode_base64url(&group)
        .is_ok_and(|group_id| mls.status(&group_id).is_ok());
    if joined {
        db.remove_actor_state(&key(scope))?;
        return Ok(None);
    }
    Ok(Some(SdkError::NetworkingPending))
}

/// Hold the scope: for a Welcome of `group_id`, or after a `rate_limited` answer for `secs`.
///
/// # Errors
/// Storage failure.
pub(super) fn hold(
    client: &RamfluxClient,
    scope: &Scope,
    group_id: Option<&[u8]>,
    secs: Option<u64>,
) -> Result<(), SdkError> {
    let now = now_u64();
    let not_before = now.saturating_add(secs.unwrap_or(WELCOME_WAIT_SECS));
    let next_group = group_id.map(ramflux_protocol::encode_base64url);
    let db = client.account_db()?;
    db.expire_actor_states(WAIT_PREFIX, now_unix_timestamp())?;
    let row_key = key(scope);
    let first_seen_at = match (&next_group, db.load_actor_state::<WelcomeWait>(&row_key)?) {
        (Some(id), Some(existing))
            if existing.group_id.as_deref() == Some(id.as_str()) && existing.first_seen_at > 0 =>
        {
            existing.first_seen_at
        }
        (Some(_), _) => now,
        (None, _) => 0,
    };
    let ttl = if scope.kind == order::DmGroupKind::SelfGroup && next_group.is_some() {
        SELF_GROUP_SIBLING_RECOVER_SECS.saturating_add(60)
    } else {
        0
    };
    db.persist_actor_state(
        &row_key,
        &WelcomeWait {
            group_id: next_group,
            first_seen_at,
            not_before,
            expires_at: later(not_before, ttl),
        },
    )?;
    Ok(())
}

/// Whether an unjoined `SelfGroup` named by the orderer has exceeded its bounded Welcome wait and
/// may be replaced via ordered `ReEstablish` (staggered: primary first, siblings as fallback).
pub(super) fn self_group_replaceable(
    client: &RamfluxClient,
    scope: &Scope,
    group_id: &[u8],
) -> Result<bool, SdkError> {
    if scope.kind != order::DmGroupKind::SelfGroup {
        return Ok(false);
    }
    let db = client.account_db()?;
    let row_key = key(scope);
    let Some(row) = db.load_actor_state::<WelcomeWait>(&row_key)? else {
        return Ok(false);
    };
    let encoded = ramflux_protocol::encode_base64url(group_id);
    if row.group_id.as_deref() != Some(encoded.as_str()) || row.first_seen_at == 0 {
        return Ok(false);
    }
    let is_primary = is_own_primary(client).unwrap_or(false);
    let threshold =
        if is_primary { SELF_GROUP_PRIMARY_RECOVER_SECS } else { SELF_GROUP_SIBLING_RECOVER_SECS };
    if now_u64().saturating_sub(row.first_seen_at) < threshold {
        return Ok(false);
    }
    db.remove_actor_state(&row_key)?;
    Ok(true)
}

fn is_own_primary(client: &RamfluxClient) -> Result<bool, SdkError> {
    let own = client.owned_device_identity()?;
    let Some(authority) =
        client.current_custody_authority(own.root_commitment(), crate::custody::network_now()?)?
    else {
        return Ok(false);
    };
    Ok(authority.envelope().body.master_certificate.body.primary_device_ref.device_id
        == own.device_id())
}

/// True when `device_id` currently holds a live, unrevoked `"message"` branch lease in `authority`.
pub(super) fn message_device_live(
    authority: &ramflux_crypto::custody::VerifiedRecord,
    anchor: &str,
    device_id: &str,
    device_epoch: u64,
    now: u64,
) -> bool {
    authority
        .authorize(
            &ramflux_protocol::custody::DeviceRef {
                account_anchor: anchor.into(),
                device_id: device_id.into(),
                device_epoch,
            },
            "message",
            now,
        )
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::native_test_support::people::{
        install_native_directories, native_person, native_sibling,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn self_group_replaceable_staggers_primary_before_sibling_and_never_replaces_dm() -> TestResult
    {
        const START: i64 = 1_797_890_000;
        let _clock = crate::time::FixedClock::set(START);
        let mut phone = native_person("self-wait-owner", "phone")?;
        let desktop = native_sibling(&mut phone, "self-wait-desk", "desktop")?;
        install_native_directories(&[&phone, &desktop])?;

        let own = phone.client.own_account_anchor()?;
        let self_scope = Scope::own(&own);
        let dm_scope = Scope::dm(&own, &ramflux_protocol::encode_base64url([0x55_u8; 32]))?;
        let orphaned_a = [0xaa_u8; 32];
        let orphaned_b = [0xbb_u8; 32];

        hold(&phone.client, &self_scope, Some(&orphaned_a), None)?;
        hold(&desktop.client, &self_scope, Some(&orphaned_a), None)?;
        hold(&phone.client, &dm_scope, Some(&orphaned_a), None)?;

        // Negative control 1: within the initial in-flight Welcome window (< 6s), neither replaces.
        crate::time::FixedClock::advance_to(START + 5);
        assert!(!self_group_replaceable(&phone.client, &self_scope, &orphaned_a)?);
        assert!(!self_group_replaceable(&desktop.client, &self_scope, &orphaned_a)?);
        hold(&phone.client, &self_scope, Some(&orphaned_a), None)?;
        hold(&desktop.client, &self_scope, Some(&orphaned_a), None)?;

        // Positive control 1: at +6s, primary recovers SelfGroup while sibling waits to avoid race.
        crate::time::FixedClock::advance_to(START + 6);
        assert!(
            self_group_replaceable(&phone.client, &self_scope, &orphaned_a)?,
            "primary must recover orphaned SelfGroup after 6s"
        );
        assert!(
            !self_group_replaceable(&desktop.client, &self_scope, &orphaned_a)?,
            "secondary sibling must wait past primary recovery window"
        );

        // Negative control 2: a newly observed group_id resets the sibling's wait timer.
        hold(&desktop.client, &self_scope, Some(&orphaned_b), None)?;
        crate::time::FixedClock::advance_to(START + 20);
        assert!(
            !self_group_replaceable(&desktop.client, &self_scope, &orphaned_b)?,
            "switched group_id must get a fresh sibling wait window"
        );

        // Positive control 2: if primary stays offline past +20s on the new group, sibling recovers.
        crate::time::FixedClock::advance_to(START + 26);
        assert!(
            self_group_replaceable(&desktop.client, &self_scope, &orphaned_b)?,
            "sibling must recover orphaned SelfGroup when primary is offline"
        );

        // Negative control 3: ordinary peer DM scopes never auto-replace via self_group_replaceable.
        assert!(!self_group_replaceable(&phone.client, &dm_scope, &orphaned_a)?);
        Ok(())
    }

    #[test]
    fn message_device_live_filters_lapsed_branch_leases_without_dropping_live_siblings()
    -> TestResult {
        let mut phone = native_person("lease-filter-owner", "phone")?;
        let desktop = native_sibling(&mut phone, "lease-filter-desk", "desktop")?;
        install_native_directories(&[&phone, &desktop])?;
        let now = crate::custody::network_now()?;
        let own = phone.client.own_account_anchor()?;
        let authority =
            phone.client.current_custody_authority(&own, now)?.ok_or("verified authority")?;
        let desk_id = desktop.client.owned_device_identity()?;
        let desk_entry = authority
            .envelope()
            .body
            .devices
            .iter()
            .find(|d| d.device_id == desk_id.device_id())
            .ok_or("desktop entry")?;
        let desk_ref = ramflux_protocol::custody::DeviceRef {
            account_anchor: own.clone(),
            device_id: desk_entry.device_id.clone(),
            device_epoch: desk_entry.device_epoch,
        };
        let deadline = authority.authorization_deadline(&desk_ref, "message", now)?;

        assert!(message_device_live(
            &authority,
            &own,
            &desk_entry.device_id,
            desk_entry.device_epoch,
            deadline
        ));
        assert!(
            !message_device_live(
                &authority,
                &own,
                &desk_entry.device_id,
                desk_entry.device_epoch,
                deadline.saturating_add(1)
            ),
            "expired sibling lease must be skipped so Welcome delivery to live siblings proceeds"
        );
        Ok(())
    }
}
