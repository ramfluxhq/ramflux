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
    WELCOME_OUTBOX, clear_custody, custody_changed, doomed_old, drain_pin_sync,
    drain_welcomes_cooperative, evict_forgotten, fan_welcome, fetch_packages, hex, json, lifecycle,
    local_scope_lost, mark_daily, member_json, membership, note_error, now_u64, now_unix_timestamp,
    open_kv, order, quiet, reestablish_known_scope, scope_of_row, scopes, store_event, store_fork,
};
use crate::bus::connection_manager::CooperativeYield;

use std::collections::BTreeMap;

const MIN_SCOPE_SWEEP_SECONDS: u64 = 15;
const MAX_SCOPE_SWEEP_SECONDS: u64 = 60;
const SCOPE_SWEEP_SECONDS_PER_SCOPE: u64 = 3;
const TOP_UP_STEADY_SWEEP_SECONDS: u64 = 60;
const SELF_GROUP_STEADY_SWEEP_SECONDS: u64 = 60;
const DEVICE_ADD_BASE_BACKOFF_SECONDS: u64 = 5;
const SELF_GROUP_PENDING_BACKOFF_SECONDS: u64 = 2;
const DEVICE_ADD_MAX_BACKOFF_SECONDS: u64 = 60;
const DEVICE_ADD_BACKOFF_CAP: usize = 256;

type ScopeEpoch = (Vec<u8>, Option<u64>);
type SelfGroupSettled = (Option<u64>, Vec<ScopeEpoch>, u64);

/// In-memory pacing and rate-limit backoff for periodic MLS scope ticks and device-Add retries.
#[derive(Default)]
pub(crate) struct TickThrottle {
    status_not_before: u64,
    last_scope_sweep: u64,
    top_up_sufficient_at: u64,
    self_group_settled: Option<SelfGroupSettled>,
    device_add_backoff: BTreeMap<(String, Vec<u8>), (u32, u64)>,
    uninitialized_backoff: BTreeMap<Vec<u8>, u64>,
}

impl TickThrottle {
    pub(crate) fn reset_session(&mut self) {
        self.top_up_sufficient_at = 0;
        self.self_group_settled = None;
    }

    pub(super) fn top_up_due(&self, now: u64) -> bool {
        self.top_up_sufficient_at == 0
            || now < self.top_up_sufficient_at
            || now.saturating_sub(self.top_up_sufficient_at) >= TOP_UP_STEADY_SWEEP_SECONDS
    }

    pub(super) fn note_top_up_sufficient(&mut self, now: u64) {
        self.top_up_sufficient_at = now;
    }

    pub(super) fn clear_top_up_sufficient(&mut self) {
        self.top_up_sufficient_at = 0;
    }

    pub(super) fn self_group_settled_for(
        &self,
        own_epoch: Option<u64>,
        targets: &[ScopeEpoch],
        now: u64,
    ) -> bool {
        let Some((settled_epoch, settled_targets, settled_at)) = &self.self_group_settled else {
            return false;
        };
        *settled_epoch == own_epoch
            && settled_targets.as_slice() == targets
            && now >= *settled_at
            && now.saturating_sub(*settled_at) < SELF_GROUP_STEADY_SWEEP_SECONDS
    }

    pub(super) fn note_self_group_settled(
        &mut self,
        own_epoch: Option<u64>,
        targets: Vec<ScopeEpoch>,
        now: u64,
    ) {
        self.self_group_settled = Some((own_epoch, targets, now));
    }

    pub(super) fn clear_self_group_settled(&mut self) {
        self.self_group_settled = None;
    }

    fn status_allowed(&self, now: u64) -> bool {
        now >= self.status_not_before
    }

    fn note_status_rate_limited(&mut self, now: u64, retry_after: u64) {
        let wait = retry_after.clamp(1, 300);
        self.status_not_before = self.status_not_before.max(now.saturating_add(wait));
    }

    fn scope_sweep_due(&self, now: u64, scope_count: usize) -> bool {
        if self.last_scope_sweep == 0 || now < self.last_scope_sweep {
            return true;
        }
        let interval = (scope_count as u64)
            .saturating_mul(SCOPE_SWEEP_SECONDS_PER_SCOPE)
            .clamp(MIN_SCOPE_SWEEP_SECONDS, MAX_SCOPE_SWEEP_SECONDS);
        now.saturating_sub(self.last_scope_sweep) >= interval
    }

    pub(super) fn note_scope_sweep(&mut self, now: u64) {
        self.last_scope_sweep = now;
    }

    fn device_add_due(&self, key: &str, conversation_id: &[u8], now: u64) -> bool {
        self.device_add_backoff
            .get(&(key.to_owned(), conversation_id.to_vec()))
            .is_none_or(|&(_, not_before)| now >= not_before)
    }

    fn note_device_add_deferred(
        &mut self,
        key: &str,
        conversation_id: &[u8],
        now: u64,
        base_seconds: u64,
    ) {
        let entry_key = (key.to_owned(), conversation_id.to_vec());
        if !self.device_add_backoff.contains_key(&entry_key)
            && self.device_add_backoff.len() >= DEVICE_ADD_BACKOFF_CAP
        {
            self.device_add_backoff.clear();
        }
        let entry = self.device_add_backoff.entry(entry_key).or_insert((0, 0));
        let shift = entry.0.min(4);
        let wait = base_seconds.saturating_mul(1u64 << shift).min(DEVICE_ADD_MAX_BACKOFF_SECONDS);
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now.saturating_add(wait);
    }

    fn clear_device_add(&mut self, key: &str, conversation_id: &[u8]) {
        self.device_add_backoff.remove(&(key.to_owned(), conversation_id.to_vec()));
    }

    fn clear_device_add_key(&mut self, key: &str) {
        self.device_add_backoff.retain(|(entry_key, _), _| entry_key != key);
    }

    fn uninitialized_due(&self, conversation_id: &[u8], now: u64) -> bool {
        self.uninitialized_backoff.get(conversation_id).is_none_or(|&not_before| now >= not_before)
    }

    fn note_uninitialized_deferred(&mut self, conversation_id: &[u8], now: u64) {
        if !self.uninitialized_backoff.contains_key(conversation_id)
            && self.uninitialized_backoff.len() >= DEVICE_ADD_BACKOFF_CAP
        {
            self.uninitialized_backoff.clear();
        }
        self.uninitialized_backoff
            .insert(conversation_id.to_vec(), now.saturating_add(MIN_SCOPE_SWEEP_SECONDS));
    }

    fn clear_uninitialized(&mut self, conversation_id: &[u8]) {
        self.uninitialized_backoff.remove(conversation_id);
    }
}

fn waiting_on_yield(yield_signal: Option<CooperativeYield<'_>>) -> bool {
    yield_signal.is_some_and(CooperativeYield::requested)
}

pub(super) fn tick_scopes_needs_session(
    account: &mut LocalBusAccountState,
    daily: bool,
) -> Result<bool, SdkError> {
    let now = now_u64();
    quiet::sweep(&account.client, now)?;
    if daily || custody_changed(&account.client)? {
        return Ok(true);
    }
    let db = account.client.account_db()?;
    if !db.actor_state_key_page(WELCOME_OUTBOX, 1)?.is_empty()
        || !db.actor_state_keys(DEVICE_ADD_PREFIX)?.is_empty()
    {
        return Ok(true);
    }
    if !account.mls_tick.status_allowed(now) {
        return Ok(false);
    }
    let rows = scopes(&account.client)?;
    if rows.is_empty() {
        return Ok(false);
    }
    if account.mls_tick.scope_sweep_due(now, rows.len()) {
        return Ok(true);
    }
    let kv = open_kv(&account.client)?;
    let store = ConvStore::new(&kv);
    for row in &rows {
        let Some(scope) = scope_of_row(&account.client, row) else { continue };
        if local_scope_lost(&account.client, &scope)? {
            return Ok(true);
        }
        if account.mls_tick.uninitialized_due(&scope.conversation_id, now)
            && store.get(&scope.conversation_id)?.is_none()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn tick_scopes(
    account: &mut LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    daily: bool,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<(), SdkError> {
    let now = now_u64();
    quiet::sweep(&account.client, now)?;
    let context = UpdateContext {
        membership_changed_by_us: false,
        custody_head_changed: custody_changed(&account.client)?,
    };
    let rows = scopes(&account.client)?;
    let mut skipped = false;
    if account.mls_tick.status_allowed(now) {
        if waiting_on_yield(yield_signal) {
            return Ok(());
        }
        note_error(
            drain_welcomes_cooperative(&account.client, engine, yield_signal).await,
            "mls welcome fan-out",
        );
        let kv = open_kv(&account.client)?;
        let store = ConvStore::new(&kv);
        let any_lost = rows.iter().any(|row| {
            scope_of_row(&account.client, row)
                .is_some_and(|scope| local_scope_lost(&account.client, &scope).unwrap_or(false))
        });
        let any_uninitialized = rows.iter().any(|row| {
            scope_of_row(&account.client, row).is_some_and(|scope| {
                account.mls_tick.uninitialized_due(&scope.conversation_id, now)
                    && matches!(store.get(&scope.conversation_id), Ok(None))
            })
        });
        let sweep_due = daily
            || context.custody_head_changed
            || any_lost
            || any_uninitialized
            || account.mls_tick.scope_sweep_due(now, rows.len());
        if sweep_due && !rows.is_empty() {
            let mut yielded_early = false;
            for row in &rows {
                if waiting_on_yield(yield_signal) {
                    skipped = true;
                    yielded_early = true;
                    break;
                }
                let Some(scope) = scope_of_row(&account.client, row) else { continue };
                let quiet = quiet::is_quiet(&account.client, row)?;
                // One scope's refusal (orderer error, fork) never stops the others,
                // except an anchor-wide status rate limit which stops the remaining scopes.
                let step = ScopeTick { scope: &scope, quiet, daily, now, context };
                let tick_result = tick_scope(account, engine, &step).await;
                if store.get(&scope.conversation_id)?.is_some() {
                    account.mls_tick.clear_uninitialized(&scope.conversation_id);
                } else {
                    account.mls_tick.note_uninitialized_deferred(&scope.conversation_id, now);
                }
                if let Err(error) = tick_result {
                    skipped = true;
                    if let Some(secs) = order::status_retry_after(&error) {
                        account.mls_tick.note_status_rate_limited(now, secs);
                        tracing::warn!(%error, retry_after = secs, quiet, "MLS scope tick backed off after status rate limit");
                        break;
                    } else if order::is_not_yet_available(&error) {
                        tracing::debug!(
                            "MLS scope tick skipped one scope: orderer not yet available"
                        );
                    } else {
                        tracing::warn!(%error, quiet, "MLS scope tick skipped one scope");
                    }
                }
            }
            if !yielded_early {
                account.mls_tick.note_scope_sweep(now);
            }
        }
    } else {
        skipped = true;
    }
    if waiting_on_yield(yield_signal) {
        skipped = true;
    } else {
        drain_device_adds(account, engine, yield_signal).await?;
    }
    if context.custody_head_changed && !skipped {
        clear_custody(&account.client)?;
    }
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
        let outcome = order::reconcile(engine, runtime.mls(), &store, scope, now).await?;
        match outcome {
            ReconcileOutcome::InSync { .. } | ReconcileOutcome::Switched { .. } => {}
            ReconcileOutcome::WaitingForWelcome { group_id } => {
                drop(runtime);
                if !quiet {
                    tick_waiting_for_welcome(&account.client, engine, scope, &group_id).await?;
                }
                return Ok(());
            }
            ReconcileOutcome::UnknownScope | ReconcileOutcome::NotYetAvailable => {
                return Ok(());
            }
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

async fn tick_waiting_for_welcome(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    scope: &Scope,
    group_id: &[u8],
) -> Result<(), SdkError> {
    let own = client.own_account_anchor()?;
    let peer = scope
        .anchors
        .iter()
        .map(String::as_str)
        .find(|anchor| *anchor != own.as_str())
        .unwrap_or(own.as_str());
    let replaceable = super::welcome_wait::self_group_replaceable(client, scope, group_id)?
        || super::welcome_wait::custodian_agent_dm_replaceable(client, scope, peer, group_id)?;
    if !replaceable {
        return super::welcome_wait::hold(client, scope, Some(group_id), None);
    }
    let conversation = if scope.kind == order::DmGroupKind::SelfGroup {
        format!("self:{}", ramflux_protocol::encode_base64url(&scope.conversation_id))
    } else {
        String::from_utf8(scope.conversation_id.clone())
            .map_err(|_| SdkError::InboundRejected("invalid MLS tick scope".into()))?
    };
    super::recovery::replace_forgotten(
        client,
        engine,
        super::EstablishSend {
            scope,
            anchor: peer,
            conversation: &conversation,
            operation: "scope-tick-recovery",
            kind: order::EstablishKind::ReEstablish,
        },
    )
    .await?;
    if scope.kind == order::DmGroupKind::Dm {
        super::release_awaiting_welcome(client, &conversation)?;
    }
    Ok(())
}

fn add_role(add: &DeviceAdd) -> Result<DeviceAdder, SdkError> {
    match add.role.as_str() {
        "approver" => Ok(DeviceAdder::PairingPrimary),
        "sibling" => Ok(DeviceAdder::OwnSibling),
        "peer" => Ok(DeviceAdder::PeerDevice),
        _ => Err(SdkError::InboundRejected("invalid MLS device Add role".into())),
    }
}

/// A self-group sibling keeps the short jittered fallback when other members are already
/// present; if this device is the sole member of the self-group, no other device can race it.
fn self_group_adder(role: DeviceAdder, sole_member: bool) -> DeviceAdder {
    match role {
        DeviceAdder::OwnSibling if sole_member => DeviceAdder::PairingPrimary,
        DeviceAdder::OwnSibling => DeviceAdder::OwnGroupSibling,
        other => other,
    }
}

fn self_group_sole_member(client: &RamfluxClient, scope: &Scope) -> bool {
    if scope.kind != order::DmGroupKind::SelfGroup {
        return false;
    }
    let peers: Vec<&str> = scope.anchors.iter().map(String::as_str).collect();
    let Ok(runtime) = crate::mls::MlsRuntime::open_for(client, &peers) else {
        return false;
    };
    let store = ConvStore::new(runtime.mls().kv());
    let Ok(Some(state)) = store.get(&scope.conversation_id) else {
        return false;
    };
    runtime.mls().status(&state.group_id).is_ok_and(|status| status.members.len() <= 1)
}

fn collect_due_device_adds(
    client: &crate::RamfluxClient,
    add_keys: Vec<String>,
    scope_rows: &[super::ScopeRow],
    now: u64,
    sole_self_group: &mut Option<bool>,
) -> Result<Vec<(String, DeviceAdd)>, SdkError> {
    let db = client.account_db()?;
    let mut due = Vec::new();
    for key in add_keys {
        if let Some(row) = db.load_actor_state::<DeviceAdd>(&key)? {
            let role = add_role(&row)?;
            // The own-device group is the one scope where a sibling does not wait out the long
            // backup delay: a member of it adds a missing own device on the approver's schedule.
            let is_due = if lifecycle::add_due(role, row.missing_since, now, row.jitter) {
                true
            } else if role == DeviceAdder::OwnSibling {
                let sole = *sole_self_group.get_or_insert_with(|| {
                    scope_rows.iter().any(|scope_row| {
                        scope_of_row(client, scope_row)
                            .is_some_and(|scope| self_group_sole_member(client, &scope))
                    })
                });
                lifecycle::add_due(self_group_adder(role, sole), row.missing_since, now, row.jitter)
            } else {
                false
            };
            if is_due {
                due.push((key, row));
            }
        }
    }
    Ok(due)
}

async fn drain_device_adds(
    account: &mut LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<(), SdkError> {
    let add_keys = account.client.account_db()?.actor_state_keys(DEVICE_ADD_PREFIX)?;
    if add_keys.is_empty() {
        return Ok(());
    }
    let now = now_u64();
    let mut scope_rows = scopes(&account.client)?;
    scope_rows.sort_by_key(|row| !lifecycle::add_eagerly(row.last_used, now));
    let mut sole_self_group: Option<bool> = None;
    let due =
        collect_due_device_adds(&account.client, add_keys, &scope_rows, now, &mut sole_self_group)?;
    for (key, add) in due {
        if waiting_on_yield(yield_signal) {
            break;
        }
        let mut complete = true;
        for row in &scope_rows {
            if waiting_on_yield(yield_signal) {
                complete = false;
                break;
            }
            let Some(scope) = scope_of_row(&account.client, row) else { continue };
            if !scope.anchors.contains(&add.anchor) {
                continue;
            }
            let role = add_role(&add)?;
            let adder = if scope.kind == order::DmGroupKind::SelfGroup {
                self_group_adder(role, self_group_sole_member(&account.client, &scope))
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
            if !account.mls_tick.device_add_due(&key, &scope.conversation_id, now) {
                complete = false;
                continue;
            }
            match add_device_to_scope(&account.client, engine, &scope, &add, now).await {
                Ok(true) => {
                    account.mls_tick.clear_device_add(&key, &scope.conversation_id);
                }
                Ok(false) => {
                    let base = if scope.kind == order::DmGroupKind::SelfGroup {
                        SELF_GROUP_PENDING_BACKOFF_SECONDS
                    } else {
                        DEVICE_ADD_BASE_BACKOFF_SECONDS
                    };
                    account.mls_tick.note_device_add_deferred(
                        &key,
                        &scope.conversation_id,
                        now,
                        base,
                    );
                    complete = false;
                }
                Err(error) => {
                    tracing::warn!(%error, kind = ?scope.kind, "MLS device Add deferred");
                    account.mls_tick.note_device_add_deferred(
                        &key,
                        &scope.conversation_id,
                        now,
                        DEVICE_ADD_BASE_BACKOFF_SECONDS,
                    );
                    complete = false;
                }
            }
        }
        if complete {
            account.mls_tick.clear_device_add_key(&key);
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
    let Some(state) = store.get(&scope.conversation_id)? else { return Ok(false) };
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
