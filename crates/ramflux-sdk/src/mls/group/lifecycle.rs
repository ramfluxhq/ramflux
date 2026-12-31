// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Group-only reads and pairing work. DM wakes never enter this scheduler.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{oneshot, watch};

use super::{GroupEngine, JoinOutcome, Parts, events, host, join, session, store::Store};
use crate::bus::connection_manager::{AccountWork, CooperativeYield};
use crate::bus::state::LocalBusAccountState;
use crate::{RamfluxClient, SdkError};

const READ_DUE: &str = "rf/lg/read-due";
/// A failed read is retried at most this many times, one per `READ_RETRY_MS`; after that the group
/// is left to the sweep.
const READ_TRIES: u32 = 3;
const READ_RETRY_MS: u64 = 30_000;

/// Retry marker of a group whose notified read failed with a retryable error.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy)]
struct ReadDue {
    tries: u32,
    next_at: u64,
}
pub(super) const DEVICE_JOBS: &str = "rf/lg/device-jobs";
const POLL_SECONDS: u64 = 10;
pub(super) const PENDING_POLL_MS: u64 = POLL_SECONDS * 1000;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct DeviceJob {
    pub group_id: [u8; 32],
    pub device_id: String,
    pub replace: bool,
}

pub(crate) fn schedule_own_device_add(
    client: &RamfluxClient,
    account: &str,
    new_device: &str,
) -> Result<(), SdkError> {
    schedule_device(client, account, new_device, false)
}

pub(crate) fn schedule_own_sibling_replacement(
    client: &RamfluxClient,
    account: &str,
    lost_device: &str,
) -> Result<(), SdkError> {
    schedule_device(client, account, lost_device, true)
}

fn schedule_device(
    client: &RamfluxClient,
    account: &str,
    device: &str,
    replace: bool,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    if account != db.local_account_id || device.is_empty() || device.len() > 256 {
        return Err(host::fail("bad_request", "group device-add account or device"));
    }
    let store = Store::open(db.mls_kv());
    let mut jobs: Vec<DeviceJob> = store.read(DEVICE_JOBS, b"all")?.unwrap_or_default();
    let mut backlog = 0usize;
    for id in store.index_ids()? {
        let Some(group) = store.group(&id)? else { continue };
        if !group.member || group.removed || group.dissolved_seq.is_some() {
            continue;
        }
        if let Some(job) = jobs.iter_mut().find(|job| job.group_id == id && job.device_id == device)
        {
            job.replace |= replace;
        } else {
            if jobs.len() >= 1000 {
                if replace {
                    return Err(host::fail("rate_limited", "group device replacement queue"));
                }
                backlog = backlog.saturating_add(1);
                continue;
            }
            jobs.push(DeviceJob { group_id: id, device_id: device.to_owned(), replace });
        }
    }
    store.write(DEVICE_JOBS, b"all", &jobs)?;
    if backlog > 0 {
        tracing::warn!(backlog, "own-device group scheduling backlog");
    }
    Ok(())
}

static GENERATION: AtomicU64 = AtomicU64::new(1);

pub(crate) struct Background {
    pub(crate) generation: u64,
    stopping: watch::Sender<bool>,
    foreground: std::sync::Arc<tokio::sync::Notify>,
    task: Option<tokio::task::JoinHandle<()>>,
    root: std::path::PathBuf,
    account: String,
}

impl Background {
    pub(crate) fn start(
        root: std::path::PathBuf,
        account: String,
        sender: crate::bus::connection_manager::WorkSender,
    ) -> Result<Self, SdkError> {
        let generation = GENERATION
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| value.checked_add(1))
            .map_err(|_| host::fail("internal", "group lifecycle generation exhausted"))?;
        let (stopping, cancel) = watch::channel(false);
        let foreground = std::sync::Arc::new(tokio::sync::Notify::new());
        let task = tokio::spawn(background(
            root.clone(),
            account.clone(),
            generation,
            std::sync::Arc::clone(&foreground),
            cancel,
            sender,
        ));
        Ok(Self { generation, stopping, foreground, task: Some(task), root, account })
    }

    pub(crate) fn request_read(&self) {
        self.foreground.notify_one();
    }

    pub(crate) async fn stop(mut self) {
        let _ = self.stopping.send(true);
        if let Some(task) = self.task.take()
            && let Err(error) = task.await
        {
            tracing::debug!(%error, "group lifecycle task stopped");
        }
        session::close(&self.root, &self.account).await;
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        let _ = self.stopping.send(true);
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

async fn background(
    root: std::path::PathBuf,
    account: String,
    generation: u64,
    demand: std::sync::Arc<tokio::sync::Notify>,
    mut cancel: watch::Receiver<bool>,
    sender: crate::bus::connection_manager::WorkSender,
) {
    // The first turn after start or unlock reads every group once, so notices missed while the
    // account was suspended are recovered and the group sockets are subscribed again.
    let mut foreground = true;
    let mut notices = Vec::new();
    loop {
        let buffered = tokio::select! { biased; _ = cancel.changed() => break, result = session::notices(&root, &account) => result };
        notices.extend(buffered);
        let (reply, done) = oneshot::channel();
        let work = AccountWork::GroupPoll {
            generation,
            notices: std::mem::take(&mut notices),
            foreground,
            reply,
        };
        tokio::select! { biased; _ = cancel.changed() => break, result = sender.send(work) => if result.is_err() { break; } }
        tokio::select! { biased; _ = cancel.changed() => break, _ = done => {} }
        let wait_mono = std::time::Instant::now();
        let wait_wall = now_ms().ok();
        foreground = tokio::select! {
            biased;
            _ = cancel.changed() => break,
            () = demand.notified() => true,
            () = tokio::time::sleep(std::time::Duration::from_secs(POLL_SECONDS)) => false,
            id = session::wait_for_notice(&root, &account) => {
                notices.push(id);
                false
            }
        };
        let mono_ms = u64::try_from(wait_mono.elapsed().as_millis()).unwrap_or(u64::MAX);
        let skew_ms = ramflux_crypto::large_group::SKEW_MS;
        let wall_slept = wait_wall.zip(now_ms().ok()).is_some_and(|(before, after)| {
            after.saturating_sub(before) > mono_ms.saturating_add(skew_ms)
        });
        if mono_ms > POLL_SECONDS.saturating_mul(1000).saturating_add(skew_ms) || wall_slept {
            session::mark_resumed(&root, &account).await;
        }
    }
}

pub(crate) async fn poll_account(
    account: &mut LocalBusAccountState,
    notices: Vec<[u8; 32]>,
    foreground: bool,
    command_waiting: Option<CooperativeYield<'_>>,
) -> Result<(), SdkError> {
    Box::pin(super::pacing::background(poll_background(
        account,
        notices,
        foreground,
        command_waiting,
    )))
    .await
}

fn interactive_waiting(command_waiting: Option<CooperativeYield<'_>>) -> bool {
    command_waiting.is_some_and(CooperativeYield::requested)
}

async fn poll_background(
    account: &mut LocalBusAccountState,
    notices: Vec<[u8; 32]>,
    foreground: bool,
    command_waiting: Option<CooperativeYield<'_>>,
) -> Result<(), SdkError> {
    if let Err(error) = super::revocation::require_not_revoked(&account.client) {
        let db = account.client.account_db()?;
        session::close(&join::data_root(&account.client)?, &db.local_account_id).await;
        session::forget_all_grants(&Store::with_owner(db.mls_kv(), db.local_account_id.clone()))?;
        return Err(error);
    }
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(&account.client, runtime);
    let now = now_ms()?;
    engine.drain_owner_controls(now).await?;
    if !interactive_waiting(command_waiting)
        && let Err(error) = engine.poll_device_exchanges(now).await
    {
        super::device_exchange::warn_failure(&error, 0, now);
    }
    let outcome =
        Box::pin(engine.poll_cooperative(notices, foreground, now, command_waiting)).await;
    journal_events(&account.client, &engine.take_events())?;
    let media_due = std::mem::take(&mut *engine.media_due.borrow_mut());
    for group in media_due {
        if interactive_waiting(command_waiting) {
            break;
        }
        match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            crate::attachment_send::group_import::hydrate(account, &group, now_ms()?),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::debug!(%error, "group metadata fetch deferred"),
            Err(_) => tracing::debug!("group metadata fetch timed out; deferred"),
        }
    }
    if !interactive_waiting(command_waiting) {
        match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            crate::attachment_send::group_cleanup::sweep(account),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::debug!(%error, "group attachment cleanup deferred"),
            Err(_) => tracing::debug!("group attachment cleanup timed out; deferred"),
        }
    }
    outcome
}

fn now_ms() -> Result<u64, SdkError> {
    crate::push_keyset::unix_millis_now().ok_or_else(|| host::fail("internal", "clock"))
}

struct ReplayTurn<'a> {
    ids: Vec<[u8; 32]>,
    due: &'a [[u8; 32]],
    foreground: bool,
    now_ms: u64,
    command_waiting: Option<CooperativeYield<'a>>,
}

#[derive(Serialize, Deserialize)]
struct JournaledEvent {
    event: events::GroupEvent,
    at_ms: u64,
}

pub(crate) fn load_event(
    client: &RamfluxClient,
    key: &str,
) -> Result<Option<serde_json::Value>, SdkError> {
    Ok(client.account_db()?.load_actor_state::<JournaledEvent>(key)?.map(|stored| {
        let mut value = crate::bus::stamp_group_event(&stored.event, stored.at_ms);
        let archived = client
            .account_db()
            .ok()
            .and_then(|db| {
                db.peek_conversation_list_state(&format!("mls:{}", stored.event.group_id)).ok()
            })
            .is_some_and(|state| state.archived);
        if archived && let Some(obj) = value.as_object_mut() {
            obj.insert("archived".to_owned(), serde_json::Value::Bool(true));
            obj.insert("notification_suppressed".to_owned(), serde_json::Value::Bool(true));
        }
        value
    }))
}

pub(crate) fn journal_events(
    client: &RamfluxClient,
    events: &[events::GroupEvent],
) -> Result<(), SdkError> {
    for event in events {
        persist_event(client, event, None)?;
    }
    let store = Store::open(client.account_db()?.mls_kv());
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(client, runtime);
    for id in store.publication_groups()? {
        for publication in store.publications(&id)? {
            let mut event = publication.event;
            if let Some(body) = event.body.take() {
                event.body = Some(super::json_out::enrich_service(&engine, body, &event.kind)?);
            }
            persist_event(
                client,
                &event,
                Some(publication.identity.unwrap_or_else(|| publication.id.to_string())),
            )?;
        }
        store.clear_publications(&id)?;
    }
    Ok(())
}

fn strip_voice_transcript_from_post(post: &mut Option<serde_json::Value>) {
    let Some(obj) = post.as_mut().and_then(serde_json::Value::as_object_mut) else {
        return;
    };
    obj.remove("voice_transcript");
    if let Some(attachments) = obj.get_mut("attachments").and_then(serde_json::Value::as_array_mut)
    {
        for item in attachments {
            if let Some(att_obj) = item.as_object_mut() {
                att_obj.remove("voice_transcript");
            }
        }
    }
}

pub(super) fn persist_event(
    client: &RamfluxClient,
    event: &events::GroupEvent,
    publication: Option<String>,
) -> Result<(), SdkError> {
    let mut sanitized = event.clone();
    strip_voice_transcript_from_post(&mut sanitized.post);
    let encoded = serde_json::to_vec(&sanitized)?;
    let identity = publication.unwrap_or_else(|| blake3::hash(&encoded).to_hex().to_string());
    let key = format!("mls-group-event/{}/{}", sanitized.group_id, identity);
    if client.account_db()?.load_actor_state::<JournaledEvent>(&key)?.is_some() {
        return Ok(());
    }
    if sanitized.kind == "post" {
        let _ = client.account_db()?.unhide_conversation(&format!("mls:{}", sanitized.group_id))?;
    }
    client
        .account_db()?
        .persist_actor_state(&key, &JournaledEvent { event: sanitized, at_ms: now_ms()? })?;
    Ok(())
}

impl GroupEngine<'_> {
    async fn poll_welcomes(
        &self,
        store: &Store,
        ids: &mut Vec<[u8; 32]>,
        now_ms: u64,
        command_waiting: Option<CooperativeYield<'_>>,
    ) -> Result<(), SdkError> {
        for row in store.pending()? {
            if interactive_waiting(command_waiting) {
                break;
            }
            let outcome = match self.welcome_poll(&row.group_id, now_ms).await {
                Ok(outcome) => outcome,
                Err(error) => {
                    tracing::debug!(group_id = %host::b64(&row.group_id), %error, "group Welcome polling deferred");
                    continue;
                }
            };
            match outcome {
                JoinOutcome::Pending { .. } => {
                    let staged = store.staging();
                    super::presentation::join_waiting(&staged, &row.group_id, true)?;
                    staged.commit_projection()?;
                }
                JoinOutcome::Joined { group_id } => {
                    let staged = store.staging();
                    super::presentation::join_waiting(&staged, &group_id, false)?;
                    staged.commit_projection()?;
                    if let Some(mut group) = store.group(&group_id)? {
                        for code in ["rejoin_needed", "undecryptable", "head_commit_rejected"] {
                            super::presentation::clear_warning(&mut group, code);
                        }
                        let _ = super::presentation::maybe_heal_host_unusual(
                            store, &mut group, now_ms, true,
                        )?;
                        super::unconfirmed::clear(store, &mut group)?;
                        store.put_group_progress(&group)?;
                    }
                    ids.push(group_id);
                }
                JoinOutcome::Refused { .. } => {}
            }
        }
        Ok(())
    }

    pub(crate) async fn poll(
        &self,
        ids: Vec<[u8; 32]>,
        foreground: bool,
        now_ms: u64,
    ) -> Result<(), SdkError> {
        self.poll_cooperative(ids, foreground, now_ms, None).await
    }

    pub(crate) async fn poll_cooperative(
        &self,
        mut ids: Vec<[u8; 32]>,
        foreground: bool,
        now_ms: u64,
        command_waiting: Option<CooperativeYield<'_>>,
    ) -> Result<(), SdkError> {
        let store = self.store_handle()?;
        let caught_up_before = caught_up_groups(&store)?;
        let scanned = super::revocation::scan(self.client, &store, now_ms)?;
        ids.extend(scanned.iter().copied());
        self.poll_welcomes(&store, &mut ids, now_ms, command_waiting).await?;
        // A turn reads only groups that were notified, are behind, have local work waiting, or
        // belong to the current sweep slice (`sweep.rs`). It never reads every held group.
        let mut maintain: Vec<[u8; 32]> = scanned;
        let mut active = Vec::new();
        let mut due = Vec::new();
        for id in store.index_ids()? {
            let Some(group) = store.group(&id)? else { continue };
            let archived = super::routes::is_group_archived(self.client, &id);
            if group.removed || archived {
                let parts = Parts {
                    mls: self.runtime.mls(),
                    store: &store,
                    root: join::data_root(self.client)?,
                };
                super::routes::retire_pending(&parts, &group, now_ms).await;
            }
            if !group.member || group.removed || group.dissolved_seq.is_some() {
                continue;
            }
            active.push(id);
            if store.read::<ReadDue>(READ_DUE, &id)?.is_some_and(|mark| now_ms >= mark.next_at) {
                due.push(id);
            }
            let work = local_work(&store, &id, now_ms)? || due.last() == Some(&id);
            if work {
                maintain.push(id);
            }
            if work || group.applied_seq < group.log_seq {
                ids.push(id);
            }
        }
        active.sort_unstable();
        let root = join::data_root(self.client)?;
        let now = std::time::Instant::now();
        let mut full = Vec::new();
        if foreground {
            full = super::sweep::full_read(&root, store.session_owner()?, &active, now);
        }
        // A full read only reads; maintenance (status, election, admission) stays on the slice.
        let slice = if full.is_empty() {
            super::sweep::next_slice(&root, store.session_owner()?, &active, now)
        } else {
            full.iter().copied().take(super::sweep::slice_len(active.len())).collect()
        };
        ids.extend(full.iter().copied());
        ids.extend(slice.iter().copied());
        due.sort_unstable();
        maintain.extend(slice.iter().copied());
        maintain.sort_unstable();
        maintain.dedup();
        ids.sort_unstable();
        ids.dedup();
        tracing::debug!(
            foreground,
            ids = ids.len(),
            swept = slice.len(),
            caught_up = caught_up_before.len(),
            "group poll turn"
        );
        self.apply_ids(
            &store,
            ReplayTurn { ids: ids.clone(), due: &due, foreground, now_ms, command_waiting },
        )
        .await?;
        if !interactive_waiting(command_waiting) {
            self.poll_request_desks(&store, &ids, now_ms, command_waiting).await?;
        }
        if interactive_waiting(command_waiting) {
            return Ok(());
        }
        let caught_up_before: Vec<_> = caught_up_before
            .into_iter()
            .filter(|(id, _)| maintain.binary_search(id).is_ok())
            .collect();
        Box::pin(self.maintain_groups(&store, caught_up_before, now_ms, command_waiting)).await
    }

    /// Replays every group read this turn; a read refused by the gateway backoff stays due.
    async fn apply_ids(&self, store: &Store, turn: ReplayTurn<'_>) -> Result<(), SdkError> {
        let ReplayTurn { ids, due, foreground, now_ms, command_waiting } = turn;
        for (idx, id) in ids.into_iter().enumerate() {
            if (idx > 0 || !foreground) && interactive_waiting(command_waiting) {
                break;
            }
            match self.apply(&id, now_ms).await {
                Ok(events) => {
                    if due.binary_search(&id).is_ok() {
                        store.remove(READ_DUE, &id)?;
                    }
                    self.events.borrow_mut().extend(events);
                }
                Err(SdkError::Mls { code: "pruned", .. }) => {
                    match self.rejoin(&id, now_ms).await? {
                        JoinOutcome::Pending { .. } => {
                            self.events.borrow_mut().push(events::body_event(
                                "catch_up",
                                &id,
                                self.info_json(&id, now_ms)?
                                    .get("catch_up")
                                    .cloned()
                                    .ok_or_else(|| host::fail("internal", "catch-up view"))?,
                            ));
                        }
                        JoinOutcome::Refused { reason, .. } => {
                            return Err(host::fail("rejoin_needed", reason));
                        }
                        JoinOutcome::Joined { .. } => {}
                    }
                }
                Err(error) => {
                    // A retryable failure (gateway backoff, unreachable host) keeps the group due:
                    // one retry per 30 s, three at most, then the sweep reaches it. A terminal error
                    // (not a member, removed, dissolved, unsupported) clears the marker.
                    let retryable = super::pacing::is_gateway_refusal(&error)
                        || super::session::is_host_unreachable(&error);
                    let tries = store.read::<ReadDue>(READ_DUE, &id)?.map_or(0, |mark| mark.tries);
                    if retryable && tries.saturating_add(1) < READ_TRIES {
                        let mark = ReadDue {
                            tries: tries.saturating_add(1),
                            next_at: now_ms.saturating_add(READ_RETRY_MS),
                        };
                        store.write(READ_DUE, &id, &mark)?;
                    } else {
                        store.remove(READ_DUE, &id)?;
                    }
                    tracing::debug!(group_id = %host::b64(&id), %error, "group replay deferred");
                }
            }
        }
        Ok(())
    }

    /// Refreshes the pending-join desk of every group read this turn (10 s guard per group).
    async fn poll_request_desks(
        &self,
        store: &Store,
        ids: &[[u8; 32]],
        now_ms: u64,
        command_waiting: Option<CooperativeYield<'_>>,
    ) -> Result<(), SdkError> {
        for id in ids {
            if interactive_waiting(command_waiting) {
                break;
            }
            let Some(group) = store.group(id)? else { continue };
            if !group.member || group.removed || group.dissolved_seq.is_some() {
                continue;
            }
            let parts =
                Parts { mls: self.runtime.mls(), store, root: join::data_root(self.client)? };
            if let Err(error) = self.poll_requests(&parts, &group, now_ms).await {
                let mut view = store.view(id)?;
                view.pending = None;
                store.put_view(id, &view)?;
                tracing::debug!(%error, "group request snapshot deferred");
            }
        }
        Ok(())
    }

    async fn maintain_groups(
        &self,
        store: &Store,
        caught_up_before: Vec<([u8; 32], u64)>,
        now_ms: u64,
        command_waiting: Option<CooperativeYield<'_>>,
    ) -> Result<(), SdkError> {
        // Admission is distinct from replay: it runs on any turn (timer, push or client-demanded),
        // but only on groups whose replay cursor was already at the head before this turn.
        // A client that keeps issuing group commands makes every turn a foreground turn, so
        // gating on `!foreground` would starve admission while the UI is in use.
        session::close_departed(&join::data_root(self.client)?, store).await?;
        self.maintain_caught_up(store, caught_up_before, now_ms, command_waiting).await?;
        if !interactive_waiting(command_waiting) {
            super::leave::poll(self, store, now_ms, command_waiting).await?;
        }
        session::close_departed(&join::data_root(self.client)?, store).await?;
        Ok(())
    }
    async fn maintain_caught_up(
        &self,
        store: &Store,
        caught_up_before: Vec<([u8; 32], u64)>,
        now_ms: u64,
        command_waiting: Option<CooperativeYield<'_>>,
    ) -> Result<(), SdkError> {
        let active =
            session::held_groups(&join::data_root(self.client)?, store.session_owner()?).await;
        for (id, before) in caught_up_before {
            if interactive_waiting(command_waiting) {
                break;
            }
            if !active.contains(&id) {
                continue;
            }
            let Some(group) = store.group(&id)? else { continue };
            if !group.member
                || group.removed
                || group.dissolved_seq.is_some()
                || group.applied_seq != group.log_seq
                || group.applied_seq != before
                || store.pending()?.iter().any(|row| row.group_id == id)
            {
                continue;
            }
            let parts =
                Parts { mls: self.runtime.mls(), store, root: join::data_root(self.client)? };
            let mut events = Vec::new();
            tracing::debug!("group maintenance turn");
            let result =
                super::apply::maintain(self.client, &parts, &id, now_ms, &mut events).await;
            self.events.borrow_mut().extend(events);
            if let Err(error) = result {
                tracing::debug!(%error, "group maintenance deferred");
            }
        }
        Ok(())
    }
}

/// Work this device owes the host for a group: a retained submission, a queued or delayed post,
/// a leave or admission in flight, or a snapshot due. Such a group is read and maintained on every
/// turn (its operations stay behind the gateway backoff), not only when the sweep reaches it.
fn local_work(store: &Store, id: &[u8; 32], now_ms: u64) -> Result<bool, SdkError> {
    Ok(store.outbox(id)?.is_some()
        || super::leave::pending(store, id)?
        || super::admit::work_pending(store, id)?
        || store.read::<bool>("rf/lg/snapshot-due", id)?.unwrap_or(false)
        || super::post::queued_due(store, id, now_ms)?
        || super::election::hot(store, id)?
        || store
            .read::<Vec<[u8; 32]>>("rf/lg/leaves", id)?
            .is_some_and(|leaves| !leaves.is_empty()))
}

fn caught_up_groups(store: &Store) -> Result<Vec<([u8; 32], u64)>, SdkError> {
    let mut caught_up_before = Vec::new();
    for id in store.index_ids()? {
        if let Some(group) = store.group(&id)?
            && group.member
            && !group.removed
            && group.dissolved_seq.is_none()
            && group.applied_seq == group.log_seq
        {
            caught_up_before.push((id, group.applied_seq));
        }
    }
    Ok(caught_up_before)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mls::group::store::GroupRow;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn admin_group(group_id: [u8; 32]) -> GroupRow {
        GroupRow {
            group_id,
            name: "Cooperative Poll Group".to_owned(),
            description: String::new(),
            host_node_id: "127.0.0.1:9".to_owned(),
            approval: true,
            created_at_ms: 1_700_000_000_000,
            joined_at_ms: 1_700_000_000_000,
            owner_seed: [1_u8; 32],
            owner_p: [2_u8; 32],
            authority_hash: group_id,
            ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
            dissolved_seq: None,
            join_pk: vec![3_u8; 32],
            join_sk: [4_u8; 32],
            mention_key: [5_u8; 32],
            epoch: 1,
            log_seq: 1,
            applied_seq: 1,
            te: 1,
            floor_seq: 1,
            leaf_count: 1,
            own_leaf: 0,
            admin: true,
            read_log_seq: 1,
            genesis: Vec::new(),
            token_root_pk: [6_u8; 32],
            warnings: Vec::new(),
            open_per_day: 0,
            open_spent: 0,
            member: true,
            removed: false,
            last_commit_ms: 0,
        }
    }

    #[tokio::test]
    async fn poll_request_desks_yields_immediately_when_interactive_command_is_waiting()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = crate::client::native_test_support::Fixture::with_device(
            "group-cooperative-poll",
            "local",
        )
        .await?;
        let client = &fixture.client;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        let engine = GroupEngine::new(client, runtime);
        let store = engine.store_handle()?;
        let gid = [91_u8; 32];
        store.put_group(&admin_group(gid))?;
        let now = 1_700_000_050_000_u64;

        let waiting = AtomicUsize::new(1);
        let urgent = AtomicUsize::new(0);
        engine
            .poll_request_desks(&store, &[gid], now, Some(CooperativeYield::new(&waiting, &urgent)))
            .await?;
        assert_eq!(
            store.read::<u64>("rf/lg/requests-polled-at", &gid)?,
            None,
            "background request-desk poll must yield before starting RPC when interactive command waits"
        );

        waiting.store(0, Ordering::Release);
        urgent.store(1, Ordering::Release);
        engine
            .poll_request_desks(&store, &[gid], now, Some(CooperativeYield::new(&waiting, &urgent)))
            .await?;
        assert_eq!(
            store.read::<u64>("rf/lg/requests-polled-at", &gid)?,
            None,
            "background request-desk poll must yield when urgent receive work waits even with command_waiting == 0"
        );

        urgent.store(0, Ordering::Release);
        engine
            .poll_request_desks(&store, &[gid], now, Some(CooperativeYield::new(&waiting, &urgent)))
            .await?;
        assert_eq!(
            store.read::<u64>("rf/lg/requests-polled-at", &gid)?,
            Some(now),
            "when idle, poll_request_desks must proceed to poll_requests"
        );
        drop(fixture);
        Ok(())
    }
}
