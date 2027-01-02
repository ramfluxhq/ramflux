// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Seals queued conversation sends and submits sealed ones off the account actor, in send order
//! within each conversation.
//!
//! A send's command returns once its queued row is durable. This runtime part keeps one lane
//! per conversation: the lane seals its queued sends one at a time on the actor, then runs their
//! submit flights one at a time on a task, and lands each flight on the actor between commands.
//! Lanes of different conversations do not wait for each other, so a send waiting for an
//! unreachable node holds back only its own conversation, and only until its receipt expires.
//! An attachment send waits for the earlier sends of its conversation, and a lane waits while
//! an attachment send of its conversation uploads. Rows of a stopped process are adopted once
//! per actor lifetime, before new sends.
use super::AccountRuntime;
use crate::SdkError;
use crate::bus::actor::{AccountCommand, ActorResponse};
use crate::bus::dispatch::conversation_flight::{self as flight, Landed, Outbox, Queued, Sealed};
use crate::prelude::LocalBusFrame;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{Duration, Instant},
};

type Reply = oneshot::Sender<Result<ActorResponse, SdkError>>;

/// Wait before a flight retries a session that is not live.
const SESSION_RETRY: Duration = Duration::from_millis(500);
/// Wait before a flight whose outcome could not be recorded is adopted and submitted again.
const LAND_RETRY: Duration = Duration::from_secs(5);
/// Landings a send may fail to record before it is completed `failed` (`landing_failed`). A
/// transient writer error (busy, briefly full disk) clears within the two retries this allows,
/// about 10 s; a fault that survives them is treated as permanent, and the same envelope is
/// submitted at most this many times (receivers drop repeats by envelope id).
const LAND_ATTEMPTS: u32 = 3;
/// Least spacing of the receipt expiry passes that accepts leave for after their reply.
const SWEEP_SPACING: Duration = Duration::from_secs(1);
/// First wait before a queued send whose seal waits for the network is tried again.
const SEAL_RETRY: Duration = Duration::from_millis(500);
/// Longest wait between seal attempts of one queued send.
const SEAL_RETRY_MAX: Duration = Duration::from_secs(30);
/// Longest wait between seal attempts when refreshing a demanded head or sender manifest.
const HEAD_DEMAND_SEAL_RETRY_MAX: Duration = Duration::from_secs(2);
/// Flights of different conversations that run at once.
const MAX_FLIGHTS: usize = 8;

/// The sends of one conversation that are not complete yet, in send order.
#[derive(Default)]
struct Lane {
    /// Accepted sends whose seal is owed.
    intents: VecDeque<Queued>,
    /// When the head intent's seal is tried again, and the wait that led there.
    retry: Option<(Instant, Duration)>,
    /// Sealed sends whose flight has not started.
    outbox: VecDeque<Outbox>,
    /// The operation whose flight of this conversation is running.
    flying: Option<String>,
    /// Set when the head send's landing or start could not be recorded: this lane's next
    /// flight waits until then, other lanes do not.
    held_until: Option<Instant>,
}

impl Lane {
    fn idle(&self) -> bool {
        self.intents.is_empty() && self.outbox.is_empty() && self.flying.is_none()
    }

    fn operations(&self) -> impl Iterator<Item = &str> {
        self.intents
            .iter()
            .map(|row| row.operation.as_str())
            .chain(self.outbox.iter().map(|row| row.operation.as_str()))
            .chain(self.flying.as_deref())
    }

    /// True when the head sealed send may start a flight at `now`.
    fn flight_due(&self, now: Instant) -> bool {
        self.flying.is_none()
            && !self.outbox.is_empty()
            && self.held_until.is_none_or(|until| until <= now)
    }

    /// When the head send's seal is due; `now` when it has no retry wait.
    fn seal_at(&self, now: Instant) -> Option<Instant> {
        self.intents.front()?;
        Some(self.retry.map_or(now, |(at, _)| at))
    }
}

pub(super) struct Flights {
    lanes: BTreeMap<String, Lane>,
    /// Running flights: conversation, operation and task.
    running: VecDeque<(String, String, JoinHandle<Landed>)>,
    /// Operations queued or running in this process.
    held: BTreeSet<String>,
    /// Account-wide wait before any flight starts: no account or no live session.
    retry_at: Option<Instant>,
    /// Landings of an operation that could not be recorded, see [`LAND_ATTEMPTS`].
    land_failures: BTreeMap<String, u32>,
    resumed: bool,
    /// Operations of accepted sends whose seal is owed.
    intent_ops: BTreeSet<String>,
    intents_resumed: bool,
    /// Send order of every operation above, numbered when first seen.
    numbers: BTreeMap<String, u64>,
    last_number: u64,
    /// Attachment sends waiting for earlier sends: operation → conversation, the last number
    /// sent before it, and its deadline. Later sends of that conversation wait for it in turn.
    barriers: BTreeMap<String, (String, u64, Instant)>,
    /// Bumped whenever a lane's send completes; an attachment send waiting for it watches it.
    order: watch::Sender<u64>,
    /// When the last receipt expiry pass left by an accept ran.
    swept_at: Option<Instant>,
}

impl Default for Flights {
    fn default() -> Self {
        Self {
            lanes: BTreeMap::new(),
            running: VecDeque::new(),
            held: BTreeSet::new(),
            retry_at: None,
            land_failures: BTreeMap::new(),
            resumed: false,
            intent_ops: BTreeSet::new(),
            intents_resumed: false,
            numbers: BTreeMap::new(),
            last_number: 0,
            barriers: BTreeMap::new(),
            order: watch::channel(0).0,
            swept_at: None,
        }
    }
}

impl Drop for Flights {
    fn drop(&mut self) {
        for (_, _, task) in self.running.drain(..) {
            task.abort();
        }
    }
}

impl Flights {
    /// True while a flight runs or a sealed send waits for its flight.
    pub(super) fn waiting(&self) -> bool {
        !self.running.is_empty() || self.startable()
    }

    fn startable(&self) -> bool {
        self.running.len() < MAX_FLIGHTS
            && self.lanes.values().any(|lane| lane.flying.is_none() && !lane.outbox.is_empty())
    }

    /// The next finished flight; `None` when a waiting flight's retry is due or a flight task
    /// stopped without an outcome.
    pub(super) async fn next(&mut self) -> Option<Landed> {
        let retry = self.due();
        if self.running.is_empty() {
            tokio::time::sleep_until(retry.unwrap_or_else(Instant::now)).await;
            return None;
        }
        match retry {
            Some(at) => tokio::select! {
                landed = self.landed() => landed,
                () = tokio::time::sleep_until(at) => None,
            },
            None => self.landed().await,
        }
    }

    /// When the next waiting flight may start: the earliest lane hold, not before the
    /// account-wide wait. `None` when no flight waits.
    fn due(&self) -> Option<Instant> {
        if !self.startable() {
            return None;
        }
        let now = Instant::now();
        let lane = self
            .lanes
            .values()
            .filter(|lane| lane.flying.is_none() && !lane.outbox.is_empty())
            .map(|lane| lane.held_until.unwrap_or(now))
            .min()?;
        Some(self.retry_at.map_or(lane, |at| at.max(lane)))
    }

    async fn landed(&mut self) -> Option<Landed> {
        let (index, result) = std::future::poll_fn(|context| {
            for (index, (_, _, task)) in self.running.iter_mut().enumerate() {
                if let Poll::Ready(result) = Pin::new(task).poll(context) {
                    return Poll::Ready((index, result));
                }
            }
            Poll::Pending
        })
        .await;
        let (conversation, operation, _) = self.running.remove(index)?;
        if let Some(lane) = self.lanes.get_mut(&conversation) {
            lane.flying = None;
        }
        match result {
            Ok(landed) => Some(landed),
            Err(join_error) => {
                tracing::warn!(
                    %join_error,
                    operation = %operation,
                    cancelled = join_error.is_cancelled(),
                    panicked = join_error.is_panic(),
                    "conversation send flight task stopped without landing"
                );
                self.held.remove(&operation);
                if self.landing_failed(&operation) {
                    tracing::warn!(operation = %operation, "conversation send flight task exhausted retries");
                }
                if let Some(lane) = self.lanes.get_mut(&conversation) {
                    lane.held_until = Some(Instant::now() + LAND_RETRY);
                }
                self.tidy(&conversation);
                self.resumed = false;
                None
            }
        }
    }

    /// Aborts in-flight submit tasks during account lock, sign-out, or C-ABI suspend so durable
    /// `Outbox` rows stay intact in SQLite for post-resume/unlock adoption rather than landing
    /// interrupted sockets as permanent send failures.
    pub(super) fn abort_for_lifecycle(&mut self) {
        for (conversation, operation, task) in self.running.drain(..) {
            task.abort();
            self.held.remove(&operation);
            if let Some(lane) = self.lanes.get_mut(&conversation) {
                lane.flying = None;
            }
        }
        for lane in self.lanes.values_mut() {
            lane.outbox.clear();
            lane.flying = None;
        }
        self.held.clear();
        self.resumed = false;
    }

    /// A landed send is complete: it leaves its lane's bookkeeping.
    fn finish(&mut self, outbox: &Outbox) {
        self.held.remove(&outbox.operation);
        self.land_failures.remove(&outbox.operation);
        self.tidy(&outbox.conversation_id);
    }

    /// Counts a landing that could not be recorded; true when the send has used its
    /// [`LAND_ATTEMPTS`].
    fn landing_failed(&mut self, operation: &str) -> bool {
        let failures = self.land_failures.entry(operation.to_owned()).or_default();
        *failures = failures.saturating_add(1);
        *failures >= LAND_ATTEMPTS
    }

    /// A send whose outcome could not be recorded goes back to the head of its lane with its
    /// number, so later sends of its conversation still wait for it, and is submitted again with
    /// the same bytes after [`LAND_RETRY`]. Only its own lane waits.
    fn unland(&mut self, outbox: Outbox) {
        let lane = self.lanes.entry(outbox.conversation_id.clone()).or_default();
        lane.held_until = Some(Instant::now() + LAND_RETRY);
        lane.outbox.push_front(outbox);
    }

    fn number(&mut self, operation: &str) {
        if !self.numbers.contains_key(operation) {
            self.last_number = self.last_number.wrapping_add(1);
            self.numbers.insert(operation.to_owned(), self.last_number);
        }
    }

    /// Whether `conversation` has a send numbered `through` or earlier that is not complete.
    fn busy_through(&self, conversation: &str, through: u64) -> bool {
        self.lanes.get(conversation).is_some_and(|lane| {
            lane.operations().any(|operation| {
                self.numbers.get(operation).is_some_and(|number| *number <= through)
            })
        })
    }

    /// Whether `conversation` still has an accepted-but-unsealed text intent numbered `through`
    /// or earlier (`Lane::intents`). Mutations (`reply`/`edit`/`react`/`delete`) wait for
    /// earlier unsealed accepts so they never overtake a fast-accepted send's `device_sequence`.
    fn intents_busy_through(&self, conversation: &str, through: u64) -> bool {
        self.lanes.get(conversation).is_some_and(|lane| {
            lane.intents.iter().any(|queued| {
                self.numbers.get(&queued.operation).is_some_and(|number| *number <= through)
            })
        })
    }

    /// Whether the head send of `conversation` may be sealed: no attachment send of that
    /// conversation that came before it is still waiting.
    fn head_free(&self, conversation: &str, lane: &Lane) -> bool {
        let Some(head) = lane.intents.front() else { return false };
        let Some(number) = self.numbers.get(&head.operation) else { return true };
        let now = Instant::now();
        !self.barriers.values().any(|(waiting, through, deadline)| {
            waiting == conversation && *deadline > now && *through < *number
        })
    }

    fn accept(&mut self, queued: Queued) {
        if self.intent_ops.insert(queued.operation.clone()) {
            self.number(&queued.operation);
            self.lanes.entry(queued.conversation_id.clone()).or_default().intents.push_back(queued);
        }
    }

    /// Holds a sealed send in its lane in seal order, so a resumed row never queues behind a
    /// later send of its conversation.
    fn hold(&mut self, outbox: Outbox) {
        if self.held.insert(outbox.operation.clone()) {
            self.number(&outbox.operation);
            let lane = self.lanes.entry(outbox.conversation_id.clone()).or_default();
            let at = lane.outbox.partition_point(|row| row.sealed_at <= outbox.sealed_at);
            lane.outbox.insert(at, outbox);
        }
    }

    /// Clears pending session and seal-retry timers when a session becomes live or a demanded
    /// authority head becomes fresh, while preserving `held_until` landing-error backoffs.
    pub(super) fn wake_retries(&mut self) {
        self.retry_at = None;
        for lane in self.lanes.values_mut() {
            lane.retry = None;
        }
    }

    /// Drops an empty lane, forgets the numbers of completed sends and wakes the attachment
    /// sends that wait for earlier ones.
    fn tidy(&mut self, conversation: &str) {
        if self.lanes.get(conversation).is_some_and(Lane::idle) {
            self.lanes.remove(conversation);
        }
        let (intents, held) = (&self.intent_ops, &self.held);
        self.numbers.retain(|operation, _| intents.contains(operation) || held.contains(operation));
        let now = Instant::now();
        self.barriers.retain(|_, (_, _, deadline)| *deadline > now);
        self.order.send_modify(|turn| *turn = turn.wrapping_add(1));
    }
}

/// Completes immediately when `at` is already due so Tokio's 1 ms timer wheel cannot defer
/// a ready seal behind lower-priority background work; sleeps until future `at` otherwise.
pub(super) async fn wait_until(at: Option<Instant>) {
    match at {
        Some(at) if at <= Instant::now() => {}
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

fn demand_head_for_seal_error(
    account: Option<&crate::bus::state::LocalBusAccountState>,
    error: &SdkError,
) -> bool {
    if let SdkError::FreshHeadRequired { root } | SdkError::SenderManifestRequired { root } = error
    {
        if let Some(account) = account {
            account.client.manifest_demand.request(root);
        }
        true
    } else {
        false
    }
}

fn seal_retry_wait(previous: Option<(Instant, Duration)>, head_demanded: bool) -> Duration {
    let max_wait = if head_demanded { HEAD_DEMAND_SEAL_RETRY_MAX } else { SEAL_RETRY_MAX };
    previous.map_or(SEAL_RETRY, |(_, wait)| (wait * 2).min(max_wait))
}

impl AccountRuntime {
    /// When the next queued send's seal is due: the earliest lane whose conversation has no
    /// attachment send uploading.
    pub(super) fn intent_wake(&self) -> Option<Instant> {
        let now = Instant::now();
        self.send_flights
            .lanes
            .iter()
            .filter(|(conversation, _)| !self.attachment_sends.uploading(conversation))
            .filter(|(conversation, lane)| self.send_flights.head_free(conversation, lane))
            .filter_map(|(_, lane)| lane.seal_at(now))
            .min()
    }

    /// The due lane whose head send was accepted first.
    fn due_lane(&self) -> Option<String> {
        let now = Instant::now();
        self.send_flights
            .lanes
            .iter()
            .filter(|(conversation, _)| !self.attachment_sends.uploading(conversation))
            .filter(|(conversation, lane)| self.send_flights.head_free(conversation, lane))
            .filter(|(_, lane)| lane.seal_at(now).is_some_and(|at| at <= now))
            .filter_map(|(conversation, lane)| {
                lane.intents.front().map(|head| (head.accepted_at, conversation.clone()))
            })
            .min()
            .map(|(_, conversation)| conversation)
    }

    /// Parks an attachment send while earlier sends of its conversation are not complete, so
    /// the conversation's sends reach the peer in order; sends accepted after it wait for it.
    /// At its deadline it is refused with `NetworkingPending`; the caller sends again under the
    /// same operation.
    pub(super) fn defer_send_order(
        &mut self,
        command: AccountCommand,
        reply: Reply,
    ) -> Option<(AccountCommand, Reply)> {
        let request = &command.request;
        let body = &request.body;
        let attachment = request.method == "conversation.send"
            && body
                .get("prepares")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|prepares| !prepares.is_empty());
        let ordered_mutation = matches!(
            request.method.as_str(),
            "conversation.reply" | "conversation.edit" | "conversation.react"
        );
        let conversation = body.get("conversation_id").and_then(serde_json::Value::as_str);
        let operation =
            request.operation_id.clone().unwrap_or_else(|| format!("req:{}", request.request_id));
        let deadline = command.admission.as_ref().map(|admission| admission.command_deadline);
        let (Some(conversation), Some(deadline), true) =
            (conversation, deadline, attachment || ordered_mutation)
        else {
            return Some((command, reply));
        };
        let flights = &mut self.send_flights;
        let through = flights
            .barriers
            .get(&operation)
            .map_or(flights.last_number, |(_, through, _)| *through);
        let busy = if attachment {
            flights.busy_through(conversation, through)
        } else {
            flights.intents_busy_through(conversation, through)
        };
        if !busy
            || self.attachment_sends.contains(&operation)
            || self.attachment_sends.resuming(&operation)
        {
            flights.barriers.remove(&operation);
            return Some((command, reply));
        }
        if Instant::now() >= deadline {
            flights.barriers.remove(&operation);
            let _ = reply.send(Err(SdkError::NetworkingPending));
            return None;
        }
        tracing::debug!(step = "send_order_wait", "attachment send waits for earlier sends");
        flights.barriers.insert(operation, (conversation.to_owned(), through, deadline));
        let wait = super::network_prepare::NetworkWait {
            deadline,
            changed: flights.order.subscribe(),
            _demand: None,
            #[cfg(test)]
            _live_waiter: None,
        };
        super::command_park::park_network(&self.id, command, reply, wait);
        None
    }

    /// Adopts rows left by a stopped process once, then the sends staged by the last command,
    /// and starts the flights that can run. Rows of the last command wait until the resume has
    /// read every stored row, so they never overtake one.
    pub(super) fn adopt_send_flights(&mut self) {
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return;
        };
        account.send_flight.enabled = true;
        if account.send_flight.journal.is_none() {
            account.send_flight.journal = Some(self.events.clone());
        }
        if !self.send_flights.resumed && account.client.account_db().is_ok() {
            match flight::stored(&account.client) {
                Ok(rows) => {
                    self.send_flights.resumed = true;
                    for mut outbox in rows {
                        if let Err(error) = flight::settle_resumed(&account.client, &mut outbox) {
                            tracing::debug!(%error, "conversation send resume deferred");
                            self.send_flights.resumed = false;
                            continue;
                        }
                        self.send_flights.hold(outbox);
                    }
                }
                Err(error) => tracing::warn!(%error, "conversation send resume deferred"),
            }
        }
        if !self.send_flights.intents_resumed && account.client.account_db().is_ok() {
            match flight::stored_queued(&account.client) {
                Ok(rows) => {
                    self.send_flights.intents_resumed = true;
                    if !rows.is_empty() {
                        tracing::debug!(count = rows.len(), "conversation send intents resumed");
                    }
                    for queued in rows {
                        self.send_flights.accept(queued);
                    }
                }
                Err(error) => tracing::warn!(%error, "conversation send intent resume deferred"),
            }
        }
        if self.send_flights.intents_resumed {
            for queued in std::mem::take(&mut account.send_flight.queued) {
                self.send_flights.accept(queued);
            }
        }
        if self.send_flights.resumed {
            for outbox in std::mem::take(&mut account.send_flight.staged) {
                self.send_flights.hold(outbox);
            }
        }
        self.start_send_flight();
        self.sweep_after_accepts();
    }

    /// Runs the receipt expiry pass that accepts left for after their reply, once flights are
    /// started and at most once per [`SWEEP_SPACING`]. A failed pass stays due.
    fn sweep_after_accepts(&mut self) {
        let Some(account) = self.state.accounts.get_mut(&self.id) else { return };
        if !account.send_flight.accepted.sweep_due
            || self.send_flights.swept_at.is_some_and(|at| at.elapsed() < SWEEP_SPACING)
        {
            return;
        }
        self.send_flights.swept_at = Some(Instant::now());
        let swept = account.client.account_db().and_then(|db| {
            db.write_transaction(|| {
                crate::bus::dispatch::conversation_journal::prune(
                    &account.client,
                    crate::prelude::now_unix_timestamp(),
                )
            })
        });
        match swept {
            Ok(()) => account.send_flight.accepted.sweep_due = false,
            Err(error) => tracing::warn!(%error, "conversation receipt expiry deferred"),
        }
    }

    /// Seals the head send of the due lane on the actor, between commands. A seal that waits
    /// for the network keeps its place and is tried again later, no later than its expiry; any
    /// other refusal completes it failed. A failure that cannot be recorded leaves the row for
    /// the next start.
    pub(super) async fn seal_next_intent(&mut self) -> Result<bool, SdkError> {
        let Some(conversation) = self.due_lane() else { return Ok(false) };
        let Some(lane) = self.send_flights.lanes.get_mut(&conversation) else { return Ok(false) };
        let Some(queued) = lane.intents.pop_front() else { return Ok(false) };
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            // No account to seal for now: wait a retry step, so the due seal does not spin.
            lane.intents.push_front(queued);
            let wait = lane.retry.map_or(SEAL_RETRY, |(_, wait)| wait);
            lane.retry = Some((Instant::now() + SEAL_RETRY, wait));
            return Ok(false);
        };
        let started = Instant::now();
        let sealed = flight::seal_queued(account, &queued).await;
        let flights = &mut self.send_flights;
        let Some(lane) = flights.lanes.get_mut(&conversation) else { return Ok(false) };
        let mut wake_head_refresh = false;
        match sealed {
            Ok(outcome) => {
                tracing::debug!(
                    step = "intent_seal",
                    gone = matches!(outcome, Sealed::Gone),
                    elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                    "conversation send part"
                );
                lane.retry = None;
                flights.intent_ops.remove(&queued.operation);
            }
            Err(SdkError::WriterPause) => lane.intents.push_front(queued),
            Err(error) if crate::bus::io::local_bus_error_code(&error) == "NetworkingPending" => {
                let head_demanded =
                    demand_head_for_seal_error(self.state.accounts.get(&self.id), &error);
                if head_demanded {
                    wake_head_refresh = true;
                }
                let wait = seal_retry_wait(lane.retry, head_demanded);
                let left = queued.expires_at.saturating_sub(crate::prelude::now_unix_timestamp());
                let left = Duration::from_secs(u64::try_from(left).unwrap_or(0));
                tracing::debug!(%error, "conversation send seal deferred");
                lane.retry = Some((Instant::now() + wait.min(left), wait));
                lane.intents.push_front(queued);
            }
            Err(error) => {
                tracing::warn!(%error, "conversation send seal refused");
                lane.retry = None;
                flights.intent_ops.remove(&queued.operation);
                let code = crate::bus::io::local_bus_error_code(&error);
                if let Some(account) = self.state.accounts.get(&self.id)
                    && let Err(error) = flight::fail_queued(&account.client, &queued, code)
                {
                    tracing::warn!(%error, "conversation send failure kept for the next start");
                }
            }
        }
        if wake_head_refresh {
            self.start_connection_or_defer();
            self.start_courier();
        }
        // The staged row keeps the send's number: adopt it before the lane is tidied.
        self.adopt_send_flights();
        self.send_flights.tidy(&conversation);
        self.journal_background_rows().await;
        Ok(false)
    }

    /// Journals the outbox rows a seal or a landing wrote, in pages of one transaction each, so a
    /// later command's reply waits only for its own rows. Skipped while a command reply is
    /// parked: that reply journals its prefix under its own request.
    pub(super) async fn journal_background_rows(&mut self) {
        if !self.publications.is_empty() {
            return;
        }
        let request = LocalBusFrame::request(
            "sync",
            Some(self.id.clone()),
            "runtime",
            "sync.run",
            serde_json::json!({}),
        );
        if let Err(error) = self.publish_queued_yielding(&request).await {
            tracing::debug!(%error, "conversation send rows left for the next drain");
        }
    }

    /// Starts the flights that can run: the head sealed send of every lane without a running
    /// flight, oldest seal first, up to [`MAX_FLIGHTS`]. A send whose receipt expired is
    /// completed instead.
    pub(super) fn start_send_flight(&mut self) {
        let flights = &mut self.send_flights;
        while flights.running.len() < MAX_FLIGHTS {
            if flights.retry_at.is_some_and(|at| Instant::now() < at) {
                return;
            }
            let now = Instant::now();
            let Some(conversation) = flights
                .lanes
                .iter()
                .filter(|(_, lane)| lane.flight_due(now))
                .filter_map(|(conversation, lane)| {
                    lane.outbox.front().map(|row| (row.sealed_at, conversation.clone()))
                })
                .min()
                .map(|(_, conversation)| conversation)
            else {
                return;
            };
            let Some(account) = self.state.accounts.get(&self.id) else {
                flights.retry_at = Some(Instant::now() + SESSION_RETRY);
                return;
            };
            let Some(lane) = flights.lanes.get_mut(&conversation) else { return };
            let Some(mut outbox) = lane.outbox.pop_front() else { return };
            match flight::submittable(&account.client, &mut outbox) {
                Ok(true) => {}
                Ok(false) => {
                    flights.held.remove(&outbox.operation);
                    flights.land_failures.remove(&outbox.operation);
                    flights.tidy(&conversation);
                    continue;
                }
                Err(error) => {
                    tracing::debug!(%error, "conversation send flight deferred");
                    lane.outbox.push_front(outbox);
                    lane.held_until = Some(Instant::now() + LAND_RETRY);
                    continue;
                }
            }
            let wanted = outbox.copies.len().saturating_add(outbox.siblings.len());
            let mut engines = Vec::with_capacity(wanted);
            for _ in 0..wanted {
                let Ok(engine) = account.live_session_client() else {
                    lane.outbox.push_front(outbox);
                    flights.retry_at = Some(Instant::now() + SESSION_RETRY);
                    return;
                };
                engines.push(engine);
            }
            flights.retry_at = None;
            lane.held_until = None;
            let operation = outbox.operation.clone();
            lane.flying = Some(operation.clone());
            let task = tokio::spawn(flight::submit(outbox, engines));
            flights.running.push_back((conversation, operation, task));
        }
    }

    /// The writer step of one finished flight, then the next flights, then the journal of the
    /// rows the landing wrote.
    pub(super) async fn land_send_flight(&mut self, landed: Option<Landed>) {
        if let Some(Landed { outbox, peers, engines }) = landed {
            if let Some(account) = self.state.accounts.get_mut(&self.id) {
                match flight::land(account, &outbox, peers, engines) {
                    Ok(flight::LandOutcome::Completed) => self.send_flights.finish(&outbox),
                    Ok(flight::LandOutcome::RetryNetworking) => {
                        tracing::debug!(
                            operation = %outbox.operation,
                            "conversation send flight hit transient NetworkingPending; keeping outbox for retry"
                        );
                        self.send_flights.unland(outbox);
                    }
                    Err(error) if self.send_flights.landing_failed(&outbox.operation) => {
                        tracing::warn!(%error, "conversation send outcome unrecorded; failed");
                        match flight::fail_landing(&account.client, &outbox) {
                            Ok(()) => self.send_flights.finish(&outbox),
                            Err(error) => {
                                tracing::warn!(%error, "conversation send failure deferred");
                                self.send_flights.unland(outbox);
                            }
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "conversation send outcome deferred");
                        self.send_flights.unland(outbox);
                    }
                }
            } else {
                self.send_flights.finish(&outbox);
                self.send_flights.resumed = false;
            }
        }
        self.start_send_flight();
        self.journal_background_rows().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::state::LocalBusAccountState;
    use crate::gateway::{GatewayQuicEndpointConfig, GatewaySessionConfig};
    use crate::prelude::RamfluxClient;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::PathBuf;

    fn test_account() -> LocalBusAccountState {
        let gateway = GatewaySessionConfig::quic(GatewayQuicEndpointConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            gateway_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            server_name: "ramflux-gateway".to_owned(),
            ca_cert: PathBuf::from("ca.pem"),
            principal_id: "principal_seal_test".to_owned(),
            device_id: "device_seal_test".to_owned(),
            target_delivery_id: "target_seal_test".to_owned(),
            prekey_http_url: None,
        });
        LocalBusAccountState::disconnected(
            RamfluxClient::new(),
            gateway,
            "principal_seal_test".to_owned(),
        )
    }

    #[test]
    fn head_demand_seal_errors_enqueue_manifest_demand_and_cap_retry_at_2s() {
        let account = test_account();
        let now = Instant::now();

        assert!(demand_head_for_seal_error(
            Some(&account),
            &SdkError::FreshHeadRequired { root: "root-fresh".to_owned() },
        ));
        assert!(
            account.client.manifest_demand.take().contains("root-fresh"),
            "FreshHeadRequired must enqueue its root into manifest_demand"
        );

        assert!(demand_head_for_seal_error(
            Some(&account),
            &SdkError::SenderManifestRequired { root: "root-manifest".to_owned() },
        ));
        assert!(
            account.client.manifest_demand.take().contains("root-manifest"),
            "SenderManifestRequired must enqueue its root into manifest_demand"
        );

        assert!(!demand_head_for_seal_error(Some(&account), &SdkError::NetworkingPending));
        assert!(
            account.client.manifest_demand.take().is_empty(),
            "generic NetworkingPending must not enqueue manifest_demand"
        );

        let mut wait = seal_retry_wait(None, true);
        assert_eq!(wait, SEAL_RETRY);
        for expected_ms in [1_000, 2_000, 2_000] {
            wait = seal_retry_wait(Some((now, wait)), true);
            assert_eq!(
                wait,
                Duration::from_millis(expected_ms),
                "head-demanded seal retry must cap at HEAD_DEMAND_SEAL_RETRY_MAX"
            );
        }

        let mut generic_wait = seal_retry_wait(None, false);
        assert_eq!(generic_wait, SEAL_RETRY);
        for expected_ms in [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000] {
            generic_wait = seal_retry_wait(Some((now, generic_wait)), false);
            assert_eq!(
                generic_wait,
                Duration::from_millis(expected_ms),
                "generic NetworkingPending seal retry must scale up to SEAL_RETRY_MAX"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn wait_until_due_instant_is_ready_on_first_poll_and_wake_retries_preserves_land_hold() {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);

        let now = Instant::now();
        let mut due_fut = Box::pin(wait_until(Some(now)));
        assert!(
            matches!(due_fut.as_mut().poll(&mut cx), Poll::Ready(())),
            "due seal wake must resolve on the first poll without timer-wheel deferral"
        );

        // Negative control: a future deadline must remain Pending on first poll.
        let mut future_fut = Box::pin(wait_until(Some(now + Duration::from_secs(10))));
        assert!(
            matches!(future_fut.as_mut().poll(&mut cx), Poll::Pending),
            "future seal wake must not resolve early"
        );

        let mut flights = Flights::default();
        flights.retry_at = Some(now + SESSION_RETRY);
        let land_hold = now + LAND_RETRY;
        flights.lanes.insert(
            "dm:conv-1".to_owned(),
            Lane {
                intents: VecDeque::from([Queued {
                    account_id: "acct-1".to_owned(),
                    operation: "op-1".to_owned(),
                    conversation_id: "dm:conv-1".to_owned(),
                    body: "{}".to_owned(),
                    accept_seq: 1,
                    accepted_at: 1,
                    expires_at: 999_999,
                    response: "{}".to_owned(),
                }]),
                retry: Some((now + SEAL_RETRY, SEAL_RETRY)),
                outbox: VecDeque::new(),
                flying: None,
                held_until: Some(land_hold),
            },
        );
        flights.wake_retries();
        assert!(flights.retry_at.is_none(), "session retry wait must clear on wake");
        let lane = flights.lanes.get("dm:conv-1").expect("test: inserted lane");
        assert!(lane.retry.is_none(), "seal retry wait must clear on fresh-head/session wake");
        assert_eq!(
            lane.held_until,
            Some(land_hold),
            "negative control: storage landing-failure hold must not be bypassed by network wake"
        );
    }
}
