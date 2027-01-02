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
/// Seconds a hosted `HeadlessAi` agent waits on an unjoined custodian DM before ordered `ReEstablish`.
const AGENT_CUSTODIAN_RECOVER_SECS: u64 = 4;
/// Seconds the human primary device waits on an unjoined own-Agent DM before ordered `ReEstablish`.
const OWNER_PRIMARY_AGENT_RECOVER_SECS: u64 = 6;
/// Seconds a paired human secondary device waits on an unjoined own-Agent DM before ordered `ReEstablish`.
const OWNER_SIBLING_AGENT_RECOVER_SECS: u64 = 10;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WelcomeWait {
    /// Base64url id of the awaited group; `None` after a `rate_limited` answer.
    group_id: Option<String>,
    #[serde(default)]
    first_seen_at: u64,
    #[serde(default)]
    reestablish_not_before: u64,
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
        .is_ok_and(|group_id| mls.has_group(&group_id).unwrap_or(false));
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
    let previous = db.load_actor_state::<WelcomeWait>(&row_key)?;
    let reestablish_not_before = previous
        .as_ref()
        .map(|row| row.reestablish_not_before)
        .filter(|until| *until > now)
        .unwrap_or(0);
    let first_seen_at = match (&next_group, previous) {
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
    } else if scope.kind == order::DmGroupKind::Dm
        && next_group.is_some()
        && is_accepted_custodian_agent_scope(client, scope)
    {
        OWNER_SIBLING_AGENT_RECOVER_SECS.saturating_add(120)
    } else {
        0
    };
    let hold_until = not_before.max(reestablish_not_before);
    db.persist_actor_state(
        &row_key,
        &WelcomeWait {
            group_id: next_group,
            first_seen_at,
            reestablish_not_before,
            not_before,
            expires_at: later(hold_until, ttl),
        },
    )?;
    Ok(())
}

/// Record a `ReEstablish` orderer rate-limit cooldown without freezing `status` reconciliation if
/// a sibling adds this device and delivers a `Welcome` meanwhile.
pub(super) fn hold_reestablish_rate_limited(
    client: &RamfluxClient,
    scope: &Scope,
    retry_after: u64,
) -> Result<(), SdkError> {
    let now = now_u64();
    let reestablish_not_before = now.saturating_add(retry_after.max(WELCOME_WAIT_SECS));
    let not_before = now.saturating_add(WELCOME_WAIT_SECS);
    let db = client.account_db()?;
    db.expire_actor_states(WAIT_PREFIX, now_unix_timestamp())?;
    let row_key = key(scope);
    let existing = db.load_actor_state::<WelcomeWait>(&row_key)?;
    let group_id = existing.as_ref().and_then(|row| row.group_id.clone());
    let first_seen_at = existing.as_ref().map_or(0, |row| row.first_seen_at);
    db.persist_actor_state(
        &row_key,
        &WelcomeWait {
            group_id,
            first_seen_at,
            reestablish_not_before,
            not_before,
            expires_at: later(reestablish_not_before, SELF_GROUP_SIBLING_RECOVER_SECS),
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
    let now = now_u64();
    if now < row.reestablish_not_before {
        return Ok(false);
    }
    let encoded = ramflux_protocol::encode_base64url(group_id);
    if row.group_id.as_deref() != Some(encoded.as_str()) || row.first_seen_at == 0 {
        return Ok(false);
    }
    let is_primary = is_own_primary(client).unwrap_or(false);
    let threshold =
        if is_primary { SELF_GROUP_PRIMARY_RECOVER_SECS } else { SELF_GROUP_SIBLING_RECOVER_SECS };
    if now.saturating_sub(row.first_seen_at) < threshold {
        return Ok(false);
    }
    db.remove_actor_state(&row_key)?;
    Ok(true)
}

fn scope_peer<'a>(client: &RamfluxClient, scope: &'a Scope) -> Option<&'a str> {
    let own = client.own_account_anchor().ok()?;
    scope.anchors.iter().map(String::as_str).find(|anchor| *anchor != own)
}

fn is_accepted_custodian_agent_scope(client: &RamfluxClient, scope: &Scope) -> bool {
    let Some(peer) = scope_peer(client, scope) else {
        return false;
    };
    if !client.friend_link_peer_is_accepted(peer).unwrap_or(false) {
        return false;
    }
    let Ok(now) = crate::custody::network_now() else {
        return false;
    };
    client.verified_custodian_or_own_agent(peer, now).unwrap_or(false)
}

/// Whether an unjoined custodian <-> own-Agent `Dm` group named by the orderer has exceeded its
/// bounded Welcome wait and may be replaced via ordered `ReEstablish` (staggered across agent,
/// human primary, and human secondary sibling devices).
pub(super) fn custodian_agent_dm_replaceable(
    client: &RamfluxClient,
    scope: &Scope,
    peer_anchor: &str,
    group_id: &[u8],
) -> Result<bool, SdkError> {
    if scope.kind != order::DmGroupKind::Dm
        || scope_peer(client, scope) != Some(peer_anchor)
        || !client.friend_link_peer_is_accepted(peer_anchor)?
    {
        return Ok(false);
    }
    let net_now = crate::custody::network_now()?;
    if !client.verified_custodian_or_own_agent(peer_anchor, net_now)? {
        return Ok(false);
    }
    let db = client.account_db()?;
    let row_key = key(scope);
    let Some(row) = db.load_actor_state::<WelcomeWait>(&row_key)? else {
        return Ok(false);
    };
    let now = now_u64();
    if now < row.reestablish_not_before {
        return Ok(false);
    }
    let encoded = ramflux_protocol::encode_base64url(group_id);
    if row.group_id.as_deref() != Some(encoded.as_str()) || row.first_seen_at == 0 {
        return Ok(false);
    }
    let is_agent = client.born_v3_account.as_ref().is_some_and(|born| {
        born.record().body.principal_kind == ramflux_protocol::PrincipalKind::HeadlessAi
    });
    let threshold = if is_agent {
        AGENT_CUSTODIAN_RECOVER_SECS
    } else if client.local_device_is_owner_primary() {
        OWNER_PRIMARY_AGENT_RECOVER_SECS
    } else {
        OWNER_SIBLING_AGENT_RECOVER_SECS
    };
    if now.saturating_sub(row.first_seen_at) < threshold {
        return Ok(false);
    }
    db.remove_actor_state(&row_key)?;
    Ok(true)
}

/// Reconciles an uninitialized DM scope before `prepare_dm` falls back to `EstablishKind::Create`.
/// Returns `Some(PreparedSend)` when the scope is now ready, replaced, or held; `None` on `UnknownScope`.
pub(super) async fn reconcile_before_prepare(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    scope: &Scope,
    anchor: &str,
    conversation: &str,
    operation: &str,
) -> Result<Option<super::PreparedSend>, SdkError> {
    let runtime = crate::mls::MlsRuntime::open_for(client, &[anchor])?;
    if let Some(error) = held(client, runtime.mls(), scope)? {
        if matches!(error, SdkError::NetworkingPending) {
            super::enqueue(client, conversation, operation, "awaiting_welcome")?;
            return Ok(Some(super::PreparedSend::Held { reason: "awaiting_welcome" }));
        }
        return Err(error);
    }
    let kv = super::open_kv(client)?;
    let reconciled =
        order::reconcile(engine, runtime.mls(), &super::ConvStore::new(&kv), scope, now_u64())
            .await;
    if let Err(error) = &reconciled
        && let Some(secs) = order::status_retry_after(error)
    {
        hold(client, scope, None, Some(secs))?;
    }
    match reconciled? {
        order::ReconcileOutcome::InSync { .. } | order::ReconcileOutcome::Switched { .. } => {
            super::remember_scope(client, scope, now_u64())?;
            super::release_awaiting_welcome(client, conversation)?;
            client.rotate_revoked_contact_channel(engine, scope).await?;
            Ok(Some(super::PreparedSend::Ready))
        }
        order::ReconcileOutcome::WaitingForWelcome { group_id }
            if super::quiet::replaceable(client, scope, anchor, &group_id)?
                || custodian_agent_dm_replaceable(client, scope, anchor, &group_id)? =>
        {
            let send = super::EstablishSend {
                scope,
                anchor,
                conversation,
                operation,
                kind: order::EstablishKind::ReEstablish,
            };
            match super::recovery::replace_forgotten(client, engine, send).await {
                Ok(()) => {
                    super::release_awaiting_welcome(client, conversation)?;
                    Ok(Some(super::PreparedSend::Ready))
                }
                Err(SdkError::NetworkingPending) => {
                    super::enqueue(client, conversation, operation, "awaiting_welcome")?;
                    Ok(Some(super::PreparedSend::Held { reason: "awaiting_welcome" }))
                }
                Err(error) => Err(error),
            }
        }
        order::ReconcileOutcome::WaitingForWelcome { group_id } => {
            hold(client, scope, Some(&group_id), None)?;
            super::enqueue(client, conversation, operation, "awaiting_welcome")?;
            Ok(Some(super::PreparedSend::Held { reason: "awaiting_welcome" }))
        }
        order::ReconcileOutcome::NotYetAvailable => {
            super::enqueue(client, conversation, operation, "orderer_unreachable")?;
            Ok(Some(super::PreparedSend::Held { reason: "orderer_unreachable" }))
        }
        order::ReconcileOutcome::UnknownScope => Ok(None),
    }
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

/// Filter fetched `KeyPackages` to distinct, live `"message"` devices whose embedded MLS
/// credential passes current directory authority so a stale or superseded sibling package left on
/// the home node never aborts `SelfGroup` or multi-device DM establishment.
pub(super) fn filter_live_packages(
    client: &RamfluxClient,
    anchor: &str,
    authority: &ramflux_crypto::custody::VerifiedRecord,
    roster_devices: &std::collections::BTreeSet<String>,
    packages: Vec<crate::mls::key_packages::FetchedKeyPackage>,
    now: u64,
) -> Result<Vec<crate::mls::key_packages::FetchedKeyPackage>, SdkError> {
    let runtime = crate::mls::MlsRuntime::open_for(client, &[anchor])?;
    let mls_kind = if client.own_account_anchor()? == anchor {
        ramflux_mls::GroupKind::Own
    } else {
        ramflux_mls::GroupKind::Dm
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut live = Vec::with_capacity(packages.len());
    for package in packages {
        if !roster_devices.contains(&package.device_id) {
            continue;
        }
        let lease_live = authority.envelope().body.devices.iter().any(|device| {
            device.device_id == package.device_id
                && message_device_live(
                    authority,
                    anchor,
                    &device.device_id,
                    device.device_epoch,
                    now,
                )
        });
        if !lease_live {
            continue;
        }
        let Ok(qualified) = client.device_identity_for_root(anchor, &package.device_id) else {
            continue;
        };
        if seen.contains(&qualified) {
            continue;
        }
        if let Err(error) = runtime.mls().check_device_key_package(
            mls_kind,
            anchor,
            &package.device_id,
            &package.key_package,
        ) {
            tracing::debug!(
                device_id = %package.device_id,
                %error,
                "skipping stale or superseded device KeyPackage during MLS fetch"
            );
            continue;
        }
        seen.insert(qualified);
        live.push(package);
    }
    Ok(live)
}

/// True for expected background `SelfGroup` waits that have already scheduled their retry hold.
pub(super) fn is_transient_self_group_wait(error: &SdkError) -> bool {
    order::is_not_yet_available(error)
        || matches!(
            error,
            SdkError::NetworkingPending
                | SdkError::InboundPending(_)
                | SdkError::GatewayWriterBusy
                | SdkError::FreshHeadRequired { .. }
                | SdkError::SenderManifestRequired { .. }
        )
        || matches!(
            error,
            SdkError::GeneratedApi(adapter)
                if crate::bindings::GeneratedErrorCode::try_from(adapter.code)
                    == Ok(crate::bindings::GeneratedErrorCode::RateLimited)
        )
        || order::status_retry_after(error).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::native_test_support::people::{
        install_native_directories, manifest_of, native_person, native_sibling,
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

    #[test]
    fn filter_live_packages_drops_stale_or_mismatched_packages_and_keeps_valid_siblings()
    -> TestResult {
        let mut phone = native_person("kp-filter-owner", "phone")?;
        let d1 = native_sibling(&mut phone, "kp-filter-d1", "d1")?;
        let d2 = native_sibling(&mut phone, "kp-filter-d2", "d2")?;
        let latest = manifest_of(&phone)?;
        for holder in [&phone, &d1, &d2] {
            holder.client.persist_observed_identity_directory_now(&latest)?;
        }

        let now = crate::custody::network_now()?;
        let own = phone.client.own_account_anchor()?;
        let authority =
            phone.client.current_custody_authority(&own, now)?.ok_or("verified authority")?;
        let roster = phone
            .client
            .custody_message_roster(&own, &authority.envelope().body.principal_id)?
            .ok_or("message roster")?;

        let phone_mls = crate::mls::MlsRuntime::open_for(&phone.client, &[&own])?;
        let d1_mls = crate::mls::MlsRuntime::open_for(&d1.client, &[&own])?;
        let phone_kp =
            phone_mls.mls().key_package(ramflux_mls::GroupKind::Own, false)?.commit_plain()?.bytes;
        let d1_kp =
            d1_mls.mls().key_package(ramflux_mls::GroupKind::Own, false)?.commit_plain()?.bytes;

        // Negative control 1: slot-swapping phone's KeyPackage under d2's device_id must fail closed.
        assert!(
            matches!(
                phone_mls.mls().check_device_key_package(
                    ramflux_mls::GroupKind::Own,
                    &own,
                    "d2",
                    &phone_kp,
                ),
                Err(ramflux_mls::MlsError::CredentialRejected(_))
            ),
            "mismatched device_id slot must be rejected by check_device_key_package"
        );
        // Negative control 2: malformed KeyPackage bytes must fail closed.
        assert!(
            phone_mls
                .mls()
                .check_device_key_package(ramflux_mls::GroupKind::Own, &own, "d2", b"corrupt-kp")
                .is_err()
        );

        // Positive control: a stale/mismatched d1 package before a valid d1 package + duplicate d1
        // + mismatched d2 + unlisted ghost yields [d1] cleanly without poisoning d1's valid slot.
        let packages = vec![
            crate::mls::key_packages::FetchedKeyPackage {
                device_id: "ghost".into(),
                key_package: d1_kp.clone(),
                last_resort: false,
            },
            crate::mls::key_packages::FetchedKeyPackage {
                device_id: "d1".into(),
                key_package: phone_kp.clone(),
                last_resort: false,
            },
            crate::mls::key_packages::FetchedKeyPackage {
                device_id: "d2".into(),
                key_package: phone_kp,
                last_resort: false,
            },
            crate::mls::key_packages::FetchedKeyPackage {
                device_id: "d1".into(),
                key_package: d1_kp.clone(),
                last_resort: false,
            },
            crate::mls::key_packages::FetchedKeyPackage {
                device_id: "d1".into(),
                key_package: d1_kp,
                last_resort: true,
            },
        ];
        let filtered =
            filter_live_packages(&phone.client, &own, &authority, &roster.devices, packages, now)?;
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].device_id, "d1");
        Ok(())
    }

    #[test]
    fn reestablish_rate_limit_hold_suppresses_replace_without_blocking_welcome_reconcile()
    -> TestResult {
        const START: i64 = 1_797_910_000;
        let _clock = crate::time::FixedClock::set(START);
        let phone = native_person("reestablish-hold-owner", "phone")?;
        let own = phone.client.own_account_anchor()?;
        let self_scope = Scope::own(&own);
        let orphaned = [0xcc_u8; 32];

        hold(&phone.client, &self_scope, Some(&orphaned), None)?;
        hold_reestablish_rate_limited(&phone.client, &self_scope, 300)?;
        hold(&phone.client, &self_scope, Some(&orphaned), None)?;

        let runtime = crate::mls::MlsRuntime::open_for(&phone.client, &[&own])?;
        crate::time::FixedClock::advance_to(START + 10);
        assert!(
            held(&phone.client, runtime.mls(), &self_scope)?.is_none(),
            "status reconcile must remain unblocked after 2s so an incoming sibling Welcome switches at once"
        );
        assert!(
            !self_group_replaceable(&phone.client, &self_scope, &orphaned)?,
            "doomed ReEstablish must stay suppressed during the orderer rate-limit cooldown"
        );

        crate::time::FixedClock::advance_to(START + 301);
        assert!(
            self_group_replaceable(&phone.client, &self_scope, &orphaned)?,
            "primary must recover once the ReEstablish cooldown elapses"
        );

        let rate_err: SdkError = crate::bindings::AdapterError::new(
            crate::bindings::GeneratedErrorCode::RateLimited,
            "scope recovery is rate limited; retry after 300s",
        )
        .into();
        assert!(is_transient_self_group_wait(&rate_err));
        assert!(is_transient_self_group_wait(&order::status_rate_limited(15)));
        assert!(!is_transient_self_group_wait(&SdkError::Mls {
            code: "credential_rejected",
            detail: "bad leaf".into(),
        }));
        Ok(())
    }

    #[tokio::test]
    async fn custodian_agent_dm_reconciles_refused_request_and_settles_after_queue_drains()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            const START: i64 = 1_797_920_000;
            let _clock = crate::time::FixedClock::set(START);
            let root = ramflux_test_support::TestPath::new()?
                .child(format!("rf-bug29-req-{}", std::process::id()));
            let (mut human, mut agent) =
                crate::client::surface::test_support::owned_pair(&root, "owner-h1", "bot-r4")
                    .await?;
            let human_anchor = human.own_account_anchor()?;
            let agent_anchor = agent.own_account_anchor()?;
            human.establish_friend_link("link:owner-bot", &human_anchor, &agent_anchor)?;
            agent.establish_friend_link("link:owner-bot", &agent_anchor, &human_anchor)?;

            let req_record = ramflux_storage::ContactRequestRecord {
                contact_identity_commitment: human_anchor.clone(),
                direction: "outbound".into(),
                request_id: "req-r4-stale".into(),
                principal_id: "owner-h1".into(),
                link_id: "link:owner-bot".into(),
                state: "pending".into(),
                request_json: serde_json::to_vec(&serde_json::json!({
                    "nonce": "nonce-r4",
                    "issued_at": START - 120
                }))?,
                expires_at: START + 86_400,
                updated_at: START - 120,
            };
            agent.account_db()?.persist_contact_request(&req_record)?;
            agent.account_db()?.persist_actor_state(
                &format!("contact-control-refused/request/{human_anchor}"),
                &(START + 86_400),
            )?;
            assert!(!agent.has_queued_outbound_request_intent(&human_anchor)?);
            assert!(agent.reconcile_accepted_custodian_agent_peer(&human_anchor)?);
            assert!(agent.has_queued_outbound_request_intent(&human_anchor)?);
            let dm_conv =
                ramflux_protocol::message::dm_scope::derive(&human_anchor, &agent_anchor)?;
            assert!(agent.account_db()?.client_record("conversation", &dm_conv)?.is_some());

            // Negative control: while request intent is still queued, traffic does not cancel it.
            agent.settle_custodian_outbound_on_authenticated_traffic(&human_anchor)?;
            assert_eq!(
                agent.account_db()?.contact_request(&human_anchor, "outbound")?.map(|r| r.state),
                Some("pending".into())
            );
            for key in agent.account_db()?.actor_state_keys("contact-request/send/")? {
                agent.account_db()?.remove_actor_state(&key)?;
            }
            agent.settle_custodian_outbound_on_authenticated_traffic(&human_anchor)?;
            assert_eq!(
                agent.account_db()?.contact_request(&human_anchor, "outbound")?.map(|r| r.state),
                Some("accepted".into())
            );
            human = RamfluxClient::new();
            agent = RamfluxClient::new();
            let _ = (human, agent);
            Ok::<(), Box<dyn std::error::Error>>(())
        })
        .await?
    }

    #[tokio::test]
    async fn custodian_agent_dm_staggers_orphaned_welcome_replace_and_refuses_outsider_or_retired_agent()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            const START: i64 = 1_797_930_000;
            let _clock = crate::time::FixedClock::set(START);
            let root = ramflux_test_support::TestPath::new()?
                .child(format!("rf-bug29-mls-{}", std::process::id()));
            let (mut human, mut agent) =
                crate::client::surface::test_support::owned_pair(&root, "owner-h1", "bot-r4")
                    .await?;
            let outsider = Box::pin(crate::client::native_test_support::Fixture::with_principal(
                "outsider-h2",
                "outsider-dev",
                "outsider-h2",
            ))
            .await?;
            human.persist_observed_identity_directory_now(&outsider.manifest)?;
            agent.persist_observed_identity_directory_now(&outsider.manifest)?;

            let human_anchor = human.own_account_anchor()?;
            let agent_anchor = agent.own_account_anchor()?;
            let outsider_anchor = outsider.manifest.principal_commitment.clone();
            let net_now = crate::custody::network_now()?;
            let dm_scope = Scope::dm(&human_anchor, &agent_anchor)?;
            let outsider_scope = Scope::dm(&human_anchor, &outsider_anchor)?;
            let orphaned = [0x5a_u8; 32];

            // Negative control 1: unaccepted friend_link fails verified_custodian_or_own_agent and replace.
            assert!(!human.verified_custodian_or_own_agent(&agent_anchor, net_now)?);
            assert!(!agent.verified_custodian_or_own_agent(&human_anchor, net_now)?);
            hold(&agent, &dm_scope, Some(&orphaned), None)?;
            crate::time::FixedClock::advance_to(START + 30);
            assert!(!custodian_agent_dm_replaceable(&agent, &dm_scope, &human_anchor, &orphaned)?);

            crate::time::FixedClock::advance_to(START);
            human.establish_friend_link("link:owner-bot", &human_anchor, &agent_anchor)?;
            agent.establish_friend_link("link:owner-bot", &agent_anchor, &human_anchor)?;
            human.establish_friend_link("link:owner-out", &human_anchor, &outsider_anchor)?;
            assert!(human.verified_custodian_or_own_agent(&agent_anchor, net_now)?);
            assert!(agent.verified_custodian_or_own_agent(&human_anchor, net_now)?);
            assert!(!human.verified_custodian_or_own_agent(&outsider_anchor, net_now)?);

            hold(&agent, &dm_scope, Some(&orphaned), None)?;
            hold(&human, &dm_scope, Some(&orphaned), None)?;
            hold(&human, &outsider_scope, Some(&orphaned), None)?;

            crate::time::FixedClock::advance_to(START + 3);
            agent.account_db()?.expire_actor_states(WAIT_PREFIX, START + 3)?;
            human.account_db()?.expire_actor_states(WAIT_PREFIX, START + 3)?;
            assert!(!custodian_agent_dm_replaceable(&agent, &dm_scope, &human_anchor, &orphaned)?);
            assert!(!custodian_agent_dm_replaceable(&human, &dm_scope, &agent_anchor, &orphaned)?);

            crate::time::FixedClock::advance_to(START + 4);
            assert!(custodian_agent_dm_replaceable(&agent, &dm_scope, &human_anchor, &orphaned)?);
            assert!(!custodian_agent_dm_replaceable(&human, &dm_scope, &agent_anchor, &orphaned)?);

            crate::time::FixedClock::advance_to(START + 6);
            assert!(custodian_agent_dm_replaceable(&human, &dm_scope, &agent_anchor, &orphaned)?);

            // Negative control 2: outsider human peer never auto-replaces.
            crate::time::FixedClock::advance_to(START + 600);
            assert!(!custodian_agent_dm_replaceable(
                &human,
                &outsider_scope,
                &outsider_anchor,
                &orphaned
            )?);

            // Negative control 3 (BLOCKING-3): retiring the own-agent fails closed on both sides.
            let record_dir = human
                .born_v3_account
                .as_ref()
                .ok_or("born owner")?
                .agent_creation_store()?
                .agent_record_dir();
            let record_store = crate::agent_record::AgentRecordStore::at(record_dir);
            let mut record = record_store.load(&agent_anchor)?.ok_or("agent record")?;
            record.lifecycle = crate::agent_record::LIFECYCLE_RETIRED.into();
            record_store.save(&mut record)?;
            hold(&human, &dm_scope, Some(&orphaned), None)?;
            hold(&agent, &dm_scope, Some(&orphaned), None)?;
            crate::time::FixedClock::advance_to(START + 700);
            let retired_now = crate::custody::network_now()?;
            assert!(!human.verified_custodian_or_own_agent(&agent_anchor, retired_now)?);
            assert!(!agent.verified_custodian_or_own_agent(&human_anchor, retired_now)?);
            assert!(!custodian_agent_dm_replaceable(&human, &dm_scope, &agent_anchor, &orphaned)?);
            assert!(!custodian_agent_dm_replaceable(&agent, &dm_scope, &human_anchor, &orphaned)?);

            human = RamfluxClient::new();
            agent = RamfluxClient::new();
            let _ = (human, agent);
            Ok::<(), Box<dyn std::error::Error>>(())
        })
        .await?
    }
}
