// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Demand and periodic writer Prepare / off-actor fetch / writer Apply for current heads.

use crate::bus::connection_manager::{AccountWork, ConnectionPhase, SessionContext};
use crate::bus::state::LocalBusAccountState;
use crate::{GatewaySessionConfig, SdkDeviceManifestResponse, SdkError};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

pub(crate) mod inbound;

const MAX_PENDING: usize = 512;
const PASS_ROOTS: usize = 32;
const MAX_CYCLE_PASSES: usize = 4;
const PASS_PAUSE: Duration = Duration::from_millis(25);
const REFRESH_DUE: Duration = Duration::from_secs(120);
const RETRY_DEMAND_SHARE: usize = PASS_ROOTS;
const REFRESH_INTERVAL: Duration = Duration::from_secs(150);

#[derive(Default)]
pub(crate) struct RefreshState {
    pending: BTreeSet<String>,
    cursor: Option<(bool, String)>,
    sweep_cursor: Option<(bool, String)>,
    failures: BTreeMap<String, (tokio::time::Instant, u8)>,
    /// A foreign fetch or pin failure, stamped when the writer recorded it.
    /// A command takes only a stamp at or after its own preparation.
    foreign_errors: BTreeMap<String, (Instant, Arc<SdkError>)>,
    inbound: inbound::Inbound,
    wake: Arc<tokio::sync::Notify>,
    /// Fires only when a root is inserted while a pass holds the lease. The in-flight
    /// fetch then drops that lease so the new demand is not stuck behind it.
    preempt: Arc<tokio::sync::Notify>,
    // A dropped/cancelled pass releases ownership without needing an actor message.
    active: Weak<()>,
}
impl RefreshState {
    fn retry_ready(&self, root: &str) -> bool {
        self.failures.get(root).is_none_or(|(until, _)| *until <= tokio::time::Instant::now())
    }

    /// The session suspend just stopped no longer owns the pass. A lease, backoff or
    /// preempt permit from those sockets must not block the session resume starts.
    #[cfg(feature = "c-abi")]
    pub(crate) fn release_after_suspend(&mut self) {
        if let Some(work) = super::directory::take_paused()
            && !matches!(work, super::directory::DirectoryWork::HeadRefresh(_))
        {
            super::directory::stash_paused(work);
        }
        self.active = Weak::new();
        self.failures.clear();
        self.preempt = Arc::new(tokio::sync::Notify::new());
    }

    /// Returns false at capacity so activation can return a retryable result.
    pub(crate) fn enqueue(&mut self, root: String) -> bool {
        if self.pending.contains(&root) {
            if self.active.upgrade().is_none() && self.retry_ready(&root) {
                self.wake.notify_one();
            }
            return true;
        }
        if self.pending.len() == MAX_PENDING {
            return false;
        }
        self.pending.insert(root);
        if self.active.upgrade().is_some() {
            self.preempt.notify_one();
        }
        self.wake.notify_one();
        true
    }

    fn note_foreign(&mut self, root: &str, error: SdkError) -> Arc<SdkError> {
        let shared = Arc::new(error);
        self.foreign_errors.insert(root.to_owned(), (Instant::now(), Arc::clone(&shared)));
        shared
    }

    /// The typed refusal for a demanded root whose foreign fetch failed after `since`.
    pub(crate) fn take_demanded_foreign(
        &mut self,
        roots: &BTreeSet<String>,
        since: Instant,
    ) -> Option<SdkError> {
        let root = roots
            .iter()
            .find(|root| {
                self.foreign_errors.get(root.as_str()).is_some_and(|(at, _)| *at >= since)
            })?
            .clone();
        let (_, error) = self.foreign_errors.remove(&root)?;
        let source = match Arc::try_unwrap(error) {
            Ok(error) => error,
            Err(error) => SdkError::LifecycleShared(error),
        };
        Some(SdkError::DirectoryAuthorityUnavailable { root, source: Box::new(source) })
    }
}

#[derive(Clone)]
pub(crate) struct Fence {
    generation: u64,
    session_id: String,
}
impl Fence {
    fn current(&self, account: &LocalBusAccountState) -> bool {
        account.connection.as_ref().is_some_and(|connection| {
            let snapshot = connection.snapshot();
            snapshot.generation == self.generation
                && snapshot.phase == ConnectionPhase::Live
                && snapshot.session_id.as_deref() == Some(self.session_id.as_str())
        })
    }
}

pub(crate) struct Plan {
    fence: Fence,
    lease: Arc<()>,
    roots: Vec<String>,
    remaining_passes: usize,
    retried_demands: usize,
    config: GatewaySessionConfig,
    origins: BTreeMap<String, crate::client::foreign_manifest::SenderManifestOrigin>,
    preempt: Arc<tokio::sync::Notify>,
}
pub(crate) enum Work {
    Subscribe {
        reply: oneshot::Sender<Arc<tokio::sync::Notify>>,
    },
    Prepare {
        fence: Fence,
        periodic: bool,
        retry_budget: usize,
        attempted: BTreeSet<String>,
        reply: oneshot::Sender<Result<Option<Plan>, SdkError>>,
    },
    Apply {
        plan: Arc<Plan>,
        root: String,
        fetched_after: Instant,
        outcome: Box<Result<SdkDeviceManifestResponse, SdkError>>,
        reply: oneshot::Sender<Result<bool, SdkError>>,
    },
}

pub(crate) fn eligible_roots(account: &LocalBusAccountState) -> Result<BTreeSet<String>, SdkError> {
    let mut roots = BTreeSet::from([account.principal_commitment.clone()]);
    for link in account.client.friend_links()? {
        if link.state == "accepted" {
            roots.insert(link.requester_id);
            roots.insert(link.target_id);
        }
    }
    Ok(roots)
}

#[cfg(test)]
fn prepare(account: &mut LocalBusAccountState, fence: Fence) -> Result<Option<Plan>, SdkError> {
    prepare_due(account, fence, false, &BTreeSet::new())
}

#[cfg(test)]
fn prepare_due(
    account: &mut LocalBusAccountState,
    fence: Fence,
    periodic: bool,
    attempted: &BTreeSet<String>,
) -> Result<Option<Plan>, SdkError> {
    prepare_due_limit(account, fence, periodic, attempted, PASS_ROOTS, usize::MAX)
}

fn prepare_due_limit(
    account: &mut LocalBusAccountState,
    fence: Fence,
    periodic: bool,
    attempted: &BTreeSet<String>,
    limit: usize,
    retry_budget: usize,
) -> Result<Option<Plan>, SdkError> {
    if !fence.current(account) || account.head_refresh.active.upgrade().is_some() {
        return Ok(None);
    }
    for root in account.client.manifest_demand.take() {
        let _ = account.head_refresh.enqueue(root);
    }
    if !periodic && account.head_refresh.pending.is_empty() {
        return Ok(None);
    }
    let eligible = eligible_roots(account)?;
    account.head_refresh.pending.retain(|root| eligible.contains(root));
    account.head_refresh.failures.retain(|root, _| eligible.contains(root));
    account.head_refresh.foreign_errors.retain(|root, _| eligible.contains(root));
    let now = Instant::now();
    let freshness = account.client.native_head_freshness.borrow();
    let candidates: BTreeSet<_> = eligible
        .into_iter()
        .filter(|root| !attempted.contains(root) && account.head_refresh.retry_ready(root))
        .filter_map(|root| {
            let observed = freshness.observation(&root);
            let due = observed.is_none_or(|at| {
                now.checked_duration_since(at).is_none_or(|age| age >= REFRESH_DUE)
            });
            (account.head_refresh.pending.contains(&root) || (periodic && due))
                .then_some((observed.is_some(), root))
        })
        .collect();
    drop(freshness);
    // Demand precedes sweep work. Each class rotates through never-observed and
    // observed roots with a persistent cursor, including after failed fetches.
    let reserve_sweep = periodic && retry_budget == 0;
    let cursor = if reserve_sweep {
        account.head_refresh.sweep_cursor.as_ref()
    } else {
        account.head_refresh.cursor.as_ref()
    };
    let after = candidates.iter().filter(|key| cursor.is_none_or(|last| *key > last));
    let before = candidates.iter().filter(|key| cursor.is_some_and(|last| *key <= last));
    let ordered: Vec<_> = after.chain(before).collect();
    let demand = ordered.iter().filter(|(_, root)| {
        account.head_refresh.pending.contains(root)
            && !(reserve_sweep && account.head_refresh.failures.contains_key(root))
    });
    let sweep = ordered.iter().filter(|(_, root)| !account.head_refresh.pending.contains(root));
    let selected: Vec<_> = demand.chain(sweep).take(limit).map(|key| (*key).clone()).collect();
    if selected.is_empty() {
        return Ok(None);
    }
    if reserve_sweep {
        account.head_refresh.sweep_cursor = selected.last().cloned();
    } else {
        account.head_refresh.cursor = selected.last().cloned();
    }
    let retried_demands = selected
        .iter()
        .filter(|(_, root)| {
            account.head_refresh.pending.contains(root)
                && account.head_refresh.failures.contains_key(root)
        })
        .count();
    let remaining_passes = candidates.len().saturating_sub(selected.len()).div_ceil(PASS_ROOTS);
    let roots: Vec<String> = selected.into_iter().map(|(_, root)| root).collect();
    let origins = planned_origins(account, &roots);
    let roots: Vec<String> = roots.into_iter().filter(|root| origins.contains_key(root)).collect();
    if roots.is_empty() {
        return Ok(None);
    }
    let lease = Arc::new(());
    account.head_refresh.active = Arc::downgrade(&lease);
    Ok(Some(Plan {
        fence,
        lease,
        roots,
        remaining_passes,
        retried_demands,
        config: account.gateway_config.clone(),
        origins,
        preempt: Arc::clone(&account.head_refresh.preempt),
    }))
}

fn planned_origins(
    account: &mut LocalBusAccountState,
    roots: &[String],
) -> BTreeMap<String, crate::client::foreign_manifest::SenderManifestOrigin> {
    let mut origins = BTreeMap::new();
    for root in roots {
        match account.client.pinned_manifest_origin(root) {
            Ok(origin) => {
                origins.insert(root.clone(), origin);
            }
            Err(error) => {
                let _ = account.head_refresh.note_foreign(root, error);
            }
        }
    }
    origins
}

fn pass_current(account: &LocalBusAccountState, plan: &Plan, root: &str) -> bool {
    plan.fence.current(account)
        && account.head_refresh.active.ptr_eq(&Arc::downgrade(&plan.lease))
        && plan.roots.iter().any(|candidate| candidate == root)
}

fn record_failure(account: &mut LocalBusAccountState, root: &str) {
    let previous = account.head_refresh.failures.get(root).map_or(0, |(_, count)| *count);
    let count = previous.saturating_add(1).min(6);
    let delay = Duration::from_secs((5_u64 << (count - 1)).min(150));
    account
        .head_refresh
        .failures
        .insert(root.to_owned(), (tokio::time::Instant::now() + delay, count));
}

fn apply(
    account: &mut LocalBusAccountState,
    plan: &Plan,
    root: &str,
    fetched_after: Instant,
    outcome: Result<SdkDeviceManifestResponse, SdkError>,
) -> Result<bool, SdkError> {
    let own_before = account.client.born_v3_account.as_ref().map(|native| native.record().clone());
    let result = apply_verified(account, plan, root, fetched_after, outcome);
    // A pause is not a failed fetch. Counting it would back off a root that was not applied.
    if matches!(&result, Err(SdkError::WriterPause)) {
        return result;
    }
    if !pass_current(account, plan, root) {
        return result;
    }
    match result {
        Ok(true) => {
            account.head_refresh.failures.remove(root);
            account.head_refresh.foreign_errors.remove(root);
            // A fresh observation is not a changed own head. Foreign or unchanged refreshes
            // must not rotate every MLS scope and evict epochs still needed by offline traffic.
            let own_after = account.client.born_v3_account.as_ref().map(|native| native.record());
            if root == account.principal_commitment && own_before.as_ref() != own_after {
                crate::bus::dispatch::conversation_security::mark_custody_head_changed(
                    &account.client,
                )?;
            }
            Ok(true)
        }
        Ok(false) => {
            record_failure(account, root);
            Ok(false)
        }
        Err(error) => record_apply_error(account, plan, root, error),
    }
}

fn record_apply_error(
    account: &mut LocalBusAccountState,
    plan: &Plan,
    root: &str,
    error: SdkError,
) -> Result<bool, SdkError> {
    record_failure(account, root);
    if matches!(
        plan.origins.get(root),
        Some(crate::client::foreign_manifest::SenderManifestOrigin::Remote { .. })
    ) {
        Err(SdkError::LifecycleShared(account.head_refresh.note_foreign(root, error)))
    } else {
        Err(error)
    }
}

fn apply_failed_work(
    account: &mut LocalBusAccountState,
    plan: Arc<Plan>,
    root: String,
    fetched_after: Instant,
    error: SdkError,
    reply: oneshot::Sender<Result<bool, SdkError>>,
) -> Result<(), SdkError> {
    if !pass_current(account, &plan, &root) {
        let _ = reply.send(Ok(false));
        return Ok(());
    }
    match eligible_roots(account) {
        Err(SdkError::WriterPause) => {
            super::directory::stash_paused(super::directory::DirectoryWork::HeadRefresh(
                Work::Apply { plan, root, fetched_after, outcome: Box::new(Err(error)), reply },
            ));
            Err(SdkError::WriterPause)
        }
        Err(elig_error) => {
            record_failure(account, &root);
            let _ = reply.send(Err(elig_error));
            Ok(())
        }
        Ok(eligible) if !eligible.contains(&root) => {
            record_failure(account, &root);
            let _ = reply.send(Ok(false));
            Ok(())
        }
        Ok(_) => {
            let result = record_apply_error(account, &plan, &root, error);
            let _ = reply.send(result);
            Ok(())
        }
    }
}

fn apply_verified(
    account: &mut LocalBusAccountState,
    plan: &Plan,
    root: &str,
    fetched_after: Instant,
    outcome: Result<SdkDeviceManifestResponse, SdkError>,
) -> Result<bool, SdkError> {
    if !plan.fence.current(account)
        || !account.head_refresh.active.ptr_eq(&Arc::downgrade(&plan.lease))
        || !plan.roots.iter().any(|candidate| candidate == root)
    {
        return Ok(false);
    }
    // Rebuild once for this writer turn; membership may have changed since Prepare.
    if !eligible_roots(account)?.contains(root) {
        return Ok(false);
    }
    let manifest = outcome?;
    crate::client::identity_authority::verify_manifest_authority(&manifest, root)?;
    let persisted_hash =
        account.client.persist_fetched_identity_directory_at_with_hash(&manifest, fetched_after)?;
    let ready = if let Some(native) = &manifest.custody {
        match persisted_hash.as_deref() {
            Some(hash) => account
                .client
                .require_fresh_custody_head_hash(
                    crate::client::identity_authority::HeadUse::NewAuthorization,
                    root,
                    hash,
                )
                .is_ok(),
            None => account
                .client
                .require_fresh_custody_head(
                    crate::client::identity_authority::HeadUse::NewAuthorization,
                    root,
                    &native.publication.record,
                )
                .is_ok(),
        }
    } else {
        // Verified legacy authority has no native observation clock to satisfy.
        true
    };
    if ready {
        account.head_refresh.pending.remove(root);
        keep_for_send(account, plan, root, &manifest, fetched_after);
        if root == account.principal_commitment {
            adopt_own_authority(account, &manifest)?;
        }
        inbound::refreshed(account, root)?;
        // A due pair reset waits here instead of treating a cold head as failure.
        if let Some(connection) = &account.connection {
            connection.wake_courier("pair-reset");
        }
    }
    Ok(ready)
}

/// The applied head also serves the send path for the reuse window, in the same verified and
/// ready shape a send-path fetch returns.
fn keep_for_send(
    account: &LocalBusAccountState,
    plan: &Plan,
    root: &str,
    manifest: &SdkDeviceManifestResponse,
    fetched_after: Instant,
) {
    let Some(origin) = plan.origins.get(root) else { return };
    if let Err(error) = crate::client::contact::verify_device_manifest(manifest, root) {
        tracing::debug!(%error, step = "manifest_reuse", "refreshed head not kept for sends");
        return;
    }
    let ready = crate::client::identity_authority::ready_manifest(
        manifest.clone().fetched_from(fetched_after),
        crate::time::now_unix_timestamp(),
    );
    account.client.keep_verified_manifest(root, origin.clone(), &ready);
}

/// The own directory head is verified and fresh: accept it into the local account so a secondary
/// sees its endorsed declaration without waiting for an unrelated event. Unchanged or fenced
/// publications are no-ops inside `accept_publication`.
fn adopt_own_authority(
    account: &mut LocalBusAccountState,
    manifest: &SdkDeviceManifestResponse,
) -> Result<(), SdkError> {
    let Some(native) = &manifest.custody else { return Ok(()) };
    let authority = ramflux_protocol::custody::CustodyAuthority {
        publication: native.publication.clone(),
        custodian_publication: native.custodian_publication.clone(),
    };
    let id = account.client.account_db()?.local_account_id.clone();
    let root = account.client.account_index()?.root().to_path_buf();
    let now = crate::custody::network_now()?;
    if let Some(own) = account.client.born_v3_account.as_deref()
        && !own.branch_pending()
        && !own.authority_blocked()
        && own.record() == &authority.publication.record
        && own.custodian_publication(&root, now)?.as_ref()
            == authority.custodian_publication.as_ref()
    {
        return Ok(());
    }
    crate::custody::accept_publication(&root, &id, &authority, now)?;
    let current = crate::custody::load_data_account(&root, &id, now)?;
    account.client.born_v3_account = Some(Box::new(current));
    Ok(())
}

/// Invoked only on the account writer. All network inputs are owned values.
/// `WriterPause` is returned with the same work stashed, and the reply is not sent.
pub(crate) fn apply_work(account: &mut LocalBusAccountState, work: Work) -> Result<(), SdkError> {
    match work {
        Work::Subscribe { reply } => {
            // Client-side demand and the queue's own enqueues wake the same refresh task.
            account.head_refresh.wake = account.client.manifest_demand.wake.clone();
            let _ = reply.send(account.head_refresh.wake.clone());
            Ok(())
        }
        Work::Prepare { fence, periodic, retry_budget, attempted, reply } => {
            if reply.is_closed() {
                return Ok(());
            }
            let result =
                prepare_due_limit(account, fence.clone(), periodic, &attempted, 1, retry_budget);
            if matches!(&result, Err(SdkError::WriterPause)) {
                super::directory::stash_paused(super::directory::DirectoryWork::HeadRefresh(
                    Work::Prepare { fence, periodic, retry_budget, attempted, reply },
                ));
                return Err(SdkError::WriterPause);
            }
            let _ = reply.send(result);
            Ok(())
        }
        Work::Apply { plan, root, fetched_after, outcome, reply } => {
            if reply.is_closed() {
                return Ok(());
            }
            let manifest = match *outcome {
                Err(error) => {
                    return apply_failed_work(account, plan, root, fetched_after, error, reply);
                }
                Ok(manifest) => manifest,
            };
            // The clone is this attempt. The original stays so a pause retries the same apply.
            let result = apply(account, &plan, &root, fetched_after, Ok(manifest.clone()));
            if matches!(&result, Err(SdkError::WriterPause)) {
                super::directory::stash_paused(super::directory::DirectoryWork::HeadRefresh(
                    Work::Apply {
                        plan,
                        root,
                        fetched_after,
                        outcome: Box::new(Ok(manifest)),
                        reply,
                    },
                ));
                return Err(SdkError::WriterPause);
            }
            let _ = reply.send(result);
            Ok(())
        }
    }
}

/// Test entry for cancellation of a single demand pass.
#[cfg(test)]
pub(crate) async fn pass(
    context: SessionContext,
    writer: crate::bus::connection_manager::WorkSender,
) -> Result<(), SdkError> {
    if *context.cancel.borrow() {
        return Ok(());
    }
    let mut cancel = context.cancel.clone();
    let mut attempted = BTreeSet::new();
    let mut retry_budget = RETRY_DEMAND_SHARE;
    let fetch = fetch_pass(&context, &writer, &writer, false, &mut attempted, &mut retry_budget);
    tokio::select! {
        biased;
        _ = cancel.changed() => Ok(()),
        result = fetch => result.map(|_| ()),
    }
}
/// `None` when a root was inserted while this pass held the lease. The caller drops
/// the plan so the next Prepare can fetch that root after the command began.
async fn fetch_unless_preempted(
    plan: &Plan,
    root: &str,
) -> Option<Result<SdkDeviceManifestResponse, SdkError>> {
    let fetch = fetch_planned(plan, root);
    tokio::pin!(fetch);
    tokio::select! {
        biased;
        () = plan.preempt.notified() => None,
        outcome = &mut fetch => Some(outcome),
    }
}

async fn fetch_pass(
    context: &SessionContext,
    writer: &crate::bus::connection_manager::WorkSender,
    completion: &crate::bus::connection_manager::WorkSender,
    periodic: bool,
    attempted: &mut BTreeSet<String>,
    retry_budget: &mut usize,
) -> Result<usize, SdkError> {
    let mut remaining = 0;
    for _ in 0..PASS_ROOTS {
        let (reply, response) = oneshot::channel();
        send(
            writer,
            Work::Prepare {
                fence: Fence {
                    generation: context.generation,
                    session_id: context.session_id.clone(),
                },
                periodic,
                retry_budget: *retry_budget,
                attempted: attempted.clone(),
                reply,
            },
        )
        .await?;
        let Some(plan) = response.await.map_err(|_| stopped())?? else { return Ok(0) };
        let plan = Arc::new(plan);
        remaining = plan.remaining_passes;
        *retry_budget = retry_budget.saturating_sub(plan.retried_demands);
        let mut yielded = false;
        for root in &plan.roots {
            let fetched_after = Instant::now();
            let Some(outcome) = fetch_unless_preempted(&plan, root).await else {
                // A root inserted while this lease was held is not this pass. Drop it
                // and Prepare again so that fetch begins after the command did.
                yielded = true;
                break;
            };
            attempted.insert(root.clone());
            let (reply, response) = oneshot::channel();
            send(
                completion,
                Work::Apply {
                    plan: Arc::clone(&plan),
                    root: root.clone(),
                    fetched_after,
                    outcome: Box::new(outcome),
                    reply,
                },
            )
            .await?;
            let applied = response.await.map_err(|_| stopped())?;
            foreign_fetch_status(&plan, root, applied)?;
        }
        // Release the pass lease and re-read demands before the next network fetch.
        drop(plan);
        if yielded {
            continue;
        }
        if remaining == 0 {
            break;
        }
    }
    Ok(remaining)
}

const FETCH_ATTEMPT: Duration = Duration::from_secs(5);

async fn fetch_planned(plan: &Plan, root: &str) -> Result<SdkDeviceManifestResponse, SdkError> {
    use crate::client::foreign_manifest::SenderManifestOrigin;
    let Some(origin) = plan.origins.get(root) else {
        return Err(SdkError::LocalBus("manifest origin was not prepared".into()));
    };
    match origin {
        SenderManifestOrigin::Local => super::directory::fetch(&plan.config, root).await,
        SenderManifestOrigin::Remote { .. } => tokio::time::timeout(
            FETCH_ATTEMPT,
            crate::client::foreign_manifest::fetch_sender_manifest(
                &plan.config,
                origin.clone(),
                root,
            ),
        )
        .await
        .map_err(|_| SdkError::NodeTimeout { retry_after_ms: 5_000 })?,
    }
}

fn foreign_fetch_status(
    plan: &Plan,
    root: &str,
    applied: Result<bool, SdkError>,
) -> Result<(), SdkError> {
    if let Err(error) = applied
        && matches!(
            plan.origins.get(root),
            Some(crate::client::foreign_manifest::SenderManifestOrigin::Remote { .. })
        )
    {
        return Err(SdkError::DirectoryAuthorityUnavailable {
            root: root.to_owned(),
            source: Box::new(error),
        });
    }
    Ok(())
}

async fn send(
    writer: &crate::bus::connection_manager::WorkSender,
    work: Work,
) -> Result<(), SdkError> {
    writer
        .send(AccountWork::Directory(Box::new(super::directory::DirectoryWork::HeadRefresh(work))))
        .await
        .map_err(|_| stopped())
}
fn stopped() -> SdkError {
    ramflux_transport::TransportError::ShutdownDraining.into()
}

/// The registered session child refreshes on connect, demand and the half-bound timer.
pub(crate) async fn run(
    context: SessionContext,
    writer: crate::bus::connection_manager::WorkSender,
    completion: crate::bus::connection_manager::WorkSender,
) {
    run_with_triggers(context, writer, completion, true, true).await;
}

async fn cycle(
    context: &SessionContext,
    writer: &crate::bus::connection_manager::WorkSender,
    completion: &crate::bus::connection_manager::WorkSender,
    periodic: bool,
) -> Result<(), SdkError> {
    let mut attempted = BTreeSet::new();
    let mut retry_budget = RETRY_DEMAND_SHARE;
    for pass in 0..MAX_CYCLE_PASSES {
        if pass > 0 {
            tokio::time::sleep(PASS_PAUSE).await;
        }
        if fetch_pass(context, writer, completion, periodic, &mut attempted, &mut retry_budget)
            .await?
            == 0
        {
            break;
        }
    }
    Ok(())
}

// Advance on the original interval grid, independent of wake delivery latency.
fn advance_sweep(next: &mut tokio::time::Instant, now: tokio::time::Instant) -> bool {
    if now < *next {
        return false;
    }
    let elapsed = now.duration_since(*next);
    let remainder = Duration::from_secs(elapsed.as_secs() % REFRESH_INTERVAL.as_secs())
        + Duration::from_nanos(u64::from(elapsed.subsec_nanos()));
    *next = now + REFRESH_INTERVAL.saturating_sub(remainder);
    true
}

async fn run_with_triggers(
    context: SessionContext,
    writer: crate::bus::connection_manager::WorkSender,
    completion: crate::bus::connection_manager::WorkSender,
    connect: bool,
    periodic: bool,
) {
    let mut cancel = context.cancel.clone();
    if *cancel.borrow() {
        return;
    }
    let run = async {
        let (reply, response) = oneshot::channel();
        send(&writer, Work::Subscribe { reply }).await?;
        let wake = response.await.map_err(|_| stopped())?;
        let mut next_sweep = tokio::time::Instant::now() + REFRESH_INTERVAL;
        let mut timer = tokio::time::interval_at(next_sweep, REFRESH_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        if connect && let Err(error) = cycle(&context, &writer, &completion, true).await {
            tracing::debug!(%error, "connect head refresh deferred");
        }
        loop {
            tokio::select! {
                biased;
                _ = timer.tick(), if periodic => {},
                () = wake.notified() => {},
            }
            let periodic = periodic && advance_sweep(&mut next_sweep, tokio::time::Instant::now());
            if let Err(error) = cycle(&context, &writer, &completion, periodic).await {
                tracing::debug!(%error, "head refresh cycle deferred");
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), SdkError>(())
    };
    tokio::select! {
        biased;
        _ = cancel.changed() => {},
        result = run => {
            if let Err(error) = result {
                tracing::debug!(%error, "head refresh stopped");
            }
        }
    }
}

#[cfg(test)]
pub(crate) async fn run_without_timer(
    context: SessionContext,
    writer: crate::bus::connection_manager::WorkSender,
    completion: crate::bus::connection_manager::WorkSender,
) {
    run_with_triggers(context, writer, completion, true, false).await;
}

#[cfg(test)]
mod tests;
