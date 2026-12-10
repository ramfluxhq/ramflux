// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The unlock / wake / daily scope tick and the device-Add queue it drains.
//!
//! A scope the primary joined before consent (see `conversation_security_quiet.rs`) takes only
//! the receive-side steps here: reconcile and catch-up. It sends no commit, no Update and no
//! Add until the friend link is accepted.

use super::{
    CommitOutcome, ConvStore, DEVICE_ADD_PREFIX, DeviceAdd, DeviceAdder, FetchOutcome,
    LocalBusAccountState, RamfluxClient, ReconcileOutcome, Scope, SdkError, UpdateContext,
    clear_custody, custody_changed, doomed_old, drain_pin_sync, evict_forgotten, fan_welcome,
    fetch_packages, hex, json, lifecycle, local_scope_lost, mark_daily, member_json, membership,
    note_error, now_u64, now_unix_timestamp, open_kv, order, quiet, reestablish_known_scope,
    scope_of_row, scopes, store_event, store_fork,
};

pub(super) async fn tick_scopes(
    account: &mut LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    daily: bool,
) -> Result<(), SdkError> {
    let now = now_u64();
    quiet::sweep(&account.client, now)?;
    let context = UpdateContext {
        membership_changed_by_us: false,
        custody_head_changed: custody_changed(&account.client)?,
    };
    let rows = scopes(&account.client)?;
    let mut skipped = false;
    for row in &rows {
        let Some(scope) = scope_of_row(&account.client, row) else { continue };
        let quiet = quiet::is_quiet(&account.client, row)?;
        // One scope's refusal (rate limit, orderer error, fork) never stops the others.
        let step = ScopeTick { scope: &scope, quiet, daily, now, context };
        if let Err(error) = tick_scope(account, engine, &step).await {
            skipped = true;
            if order::is_not_yet_available(&error) {
                tracing::debug!("MLS scope tick skipped one scope: orderer not yet available");
            } else {
                tracing::warn!(%error, quiet, "MLS scope tick skipped one scope");
            }
        }
    }
    drain_device_adds(account, engine).await?;
    clear_custody(&account.client)?;
    if daily && !skipped {
        mark_daily(&account.client, now_unix_timestamp())?;
        drain_pin_sync(account)?;
    }
    Ok(())
}

/// Inputs of one scope of the tick. `quiet` stops after the receive-side reconcile and catch-up.
struct ScopeTick<'a> {
    scope: &'a Scope,
    quiet: bool,
    daily: bool,
    now: u64,
    context: UpdateContext,
}

async fn tick_scope(
    account: &mut LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    step: &ScopeTick<'_>,
) -> Result<(), SdkError> {
    let ScopeTick { scope, quiet, daily, now, context } = *step;
    if local_scope_lost(&account.client, scope)? {
        if !quiet {
            reestablish_known_scope(&account.client, engine, scope).await?;
        }
        return Ok(());
    }
    {
        let peers: Vec<&str> = scope.anchors.iter().map(String::as_str).collect();
        let runtime = crate::mls::MlsRuntime::open_for(&account.client, &peers)?;
        let store = ConvStore::new(runtime.mls().kv());
        if !matches!(
            order::reconcile(engine, runtime.mls(), &store, scope, now).await?,
            ReconcileOutcome::InSync { .. } | ReconcileOutcome::Switched { .. }
        ) {
            return Ok(());
        }
        match order::catch_up(engine, runtime.mls(), &store, scope).await? {
            order::CatchUpOutcome::Pruned => {
                if !quiet {
                    reestablish_known_scope(&account.client, engine, scope).await?;
                }
                return Ok(());
            }
            order::CatchUpOutcome::Forked => {
                store_fork(&account.client, scope, now)?;
                if !quiet {
                    reestablish_known_scope(&account.client, engine, scope).await?;
                }
                return Ok(());
            }
            _ => {}
        }
    }
    if quiet {
        return Ok(());
    }
    Box::pin(membership::remove_known_revoked(&account.client, engine, scope)).await?;
    let outcome = {
        let kv = open_kv(&account.client)?;
        let mut slot = None;
        let runtime = account.client.mls_runtime(&mut slot)?;
        let store = ConvStore::new(&kv);
        lifecycle::update_if_due(engine, runtime.mls(), &store, scope, now, context).await?
    };
    if matches!(outcome, Some(CommitOutcome::Forked)) {
        store_fork(&account.client, scope, now)?;
    }
    if !daily {
        return Ok(());
    }
    match order::status(engine, scope).await {
        Ok(_) => {}
        Err(error) if order::is_not_yet_available(&error) => {}
        Err(error) => tracing::warn!(%error, "mls daily status"),
    }
    let doomed = doomed_old(&account.client, scope, now)?;
    let welcome_out = {
        let kv = open_kv(&account.client)?;
        let mut slot = None;
        let runtime = account.client.mls_runtime(&mut slot)?;
        let store = ConvStore::new(&kv);
        order::expire_old_group(runtime.mls(), &store, scope, now)?;
        let pending =
            store.get(&scope.conversation_id)?.is_some_and(|state| state.pending_lookup_due(now));
        if pending {
            match order::retry_pending(engine, runtime.mls(), &store, scope, now).await {
                Ok(Some(CommitOutcome::Accepted { extra: Some(welcome), .. })) => Some(welcome),
                Ok(Some(CommitOutcome::Forked)) => {
                    store_fork(&account.client, scope, now)?;
                    None
                }
                _ => None,
            }
        } else {
            None
        }
    };
    if let Some(welcome) = welcome_out {
        let anchor = scope.anchors.first().map_or("", String::as_str);
        if !anchor.is_empty() {
            note_error(
                fan_welcome(&account.client, engine, anchor, &welcome).await,
                "mls welcome fan-out",
            );
        }
    }
    evict_forgotten(&account.client, &doomed)
}

fn add_role(add: &DeviceAdd) -> Result<DeviceAdder, SdkError> {
    match add.role.as_str() {
        "approver" => Ok(DeviceAdder::PairingPrimary),
        "sibling" => Ok(DeviceAdder::OwnSibling),
        "peer" => Ok(DeviceAdder::PeerDevice),
        _ => Err(SdkError::InboundRejected("invalid MLS device Add role".into())),
    }
}

/// A self-group sibling keeps the short jittered fallback; only the primary is immediate.
fn self_group_adder(role: DeviceAdder) -> DeviceAdder {
    match role {
        DeviceAdder::OwnSibling => DeviceAdder::OwnGroupSibling,
        other => other,
    }
}

async fn drain_device_adds(
    account: &mut LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
) -> Result<(), SdkError> {
    let now = now_u64();
    let db = account.client.account_db()?;
    let mut due = Vec::new();
    for key in db.actor_state_keys(DEVICE_ADD_PREFIX)? {
        if let Some(row) = db.load_actor_state::<DeviceAdd>(&key)? {
            let role = add_role(&row)?;
            // The own-device group is the one scope where a sibling does not wait out the long
            // backup delay: a member of it adds a missing own device on the approver's schedule.
            // Otherwise a device that created the group before its siblings connected, or that
            // joined it after approving a sibling, leaves that sibling out for the whole delay.
            if lifecycle::add_due(role, row.missing_since, now, row.jitter)
                || lifecycle::add_due(self_group_adder(role), row.missing_since, now, row.jitter)
            {
                due.push((key, row));
            }
        }
    }
    let mut scope_rows = scopes(&account.client)?;
    scope_rows.sort_by_key(|row| !lifecycle::add_eagerly(row.last_used, now));
    for (key, add) in due {
        let mut complete = true;
        for row in &scope_rows {
            let Some(scope) = scope_of_row(&account.client, row) else { continue };
            if !scope.anchors.contains(&add.anchor) {
                continue;
            }
            let role = add_role(&add)?;
            let adder = if scope.kind == order::DmGroupKind::SelfGroup {
                self_group_adder(role)
            } else {
                role
            };
            if !lifecycle::add_due(adder, add.missing_since, now, add.jitter) {
                complete = false;
                continue;
            }
            // No Add before consent: the row stays queued until the friend link is accepted.
            if quiet::is_quiet(&account.client, row)? {
                complete = false;
                continue;
            }
            match add_device_to_scope(&account.client, engine, &scope, &add, now).await {
                Ok(done) => complete &= done,
                Err(error) => {
                    tracing::warn!(%error, kind = ?scope.kind, "MLS device Add deferred");
                    complete = false;
                }
            }
        }
        if complete {
            account.client.account_db()?.remove_actor_state(&key)?;
        }
    }
    Ok(())
}

async fn add_device_to_scope(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    scope: &Scope,
    add: &DeviceAdd,
    now: u64,
) -> Result<bool, SdkError> {
    let peers: Vec<&str> = scope.anchors.iter().map(String::as_str).collect();
    let runtime = crate::mls::MlsRuntime::open_for(client, &peers)?;
    let store = ConvStore::new(runtime.mls().kv());
    let Some(state) = store.get(&scope.conversation_id)? else { return Ok(true) };
    if state.removed {
        return Ok(true);
    }
    if runtime.mls().status(&state.group_id)?.members.iter().any(|member| {
        member.root_commitment.as_deref() == Some(add.anchor.as_str())
            && member.device_id.as_deref() == Some(add.device_id.as_str())
    }) {
        return Ok(true);
    }
    // Each scope consumes a distinct one-time KeyPackage.
    let FetchOutcome::Fetched(packages) = fetch_packages(client, engine, &add.anchor).await? else {
        return Ok(false);
    };
    let one: Vec<_> =
        packages.into_iter().filter(|package| package.device_id == add.device_id).collect();
    if one.is_empty() {
        return Ok(false);
    }
    match lifecycle::add_devices(engine, runtime.mls(), &store, scope, &one, now).await? {
        CommitOutcome::Accepted { extra: welcome, .. } => {
            fan_welcome(client, engine, &add.anchor, &welcome).await?;
            let added = runtime
                .mls()
                .status(&state.group_id)?
                .members
                .iter()
                .filter(|member| {
                    member.root_commitment.as_deref() == Some(add.anchor.as_str())
                        && member.device_id.as_deref() == Some(add.device_id.as_str())
                })
                .map(member_json)
                .collect::<Vec<_>>();
            store_event(
                client,
                "devices-changed",
                &hex(&scope.conversation_id),
                json!({
                    "conversation_id": hex(&scope.conversation_id),
                    "added": added,
                    "removed": [],
                }),
            )?;
            Ok(true)
        }
        CommitOutcome::Forked => {
            store_fork(client, scope, now)?;
            Ok(false)
        }
        _ => Ok(false),
    }
}
