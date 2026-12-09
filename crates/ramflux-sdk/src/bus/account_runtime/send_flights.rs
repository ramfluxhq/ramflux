// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Submits sealed conversation sends off the account actor, one send at a time in send order.
//!
//! A send's command returns once its outbox row is durable. This runtime part takes the staged
//! rows, runs one submit flight at a time on a task, and lands each flight on the actor between
//! commands. A row of a stopped process is adopted once per actor lifetime, before new sends.
use super::AccountRuntime;
use crate::SdkError;
use crate::bus::dispatch::conversation_flight::{self as flight, Landed, Outbox, Queued};
use crate::prelude::LocalBusFrame;
use std::collections::{BTreeSet, VecDeque};
use tokio::{
    task::JoinHandle,
    time::{Duration, Instant},
};

/// Wait before a flight retries a session that is not live.
const SESSION_RETRY: Duration = Duration::from_millis(500);
/// Wait before a flight whose outcome could not be recorded is adopted and submitted again.
const LAND_RETRY: Duration = Duration::from_secs(5);
/// First wait before a queued send whose seal waits for the network is tried again.
const SEAL_RETRY: Duration = Duration::from_millis(500);
/// Longest wait between seal attempts of one queued send.
const SEAL_RETRY_MAX: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Flights {
    queue: VecDeque<Outbox>,
    running: Option<(String, JoinHandle<Landed>)>,
    /// Operations queued or running in this process.
    held: BTreeSet<String>,
    retry_at: Option<Instant>,
    resumed: bool,
    /// Accepted sends whose seal is owed, in arrival order, and their operations.
    intents: VecDeque<Queued>,
    intent_ops: BTreeSet<String>,
    intent_retry: Option<(Instant, Duration)>,
    intents_resumed: bool,
}

impl Drop for Flights {
    fn drop(&mut self) {
        if let Some((_, task)) = self.running.take() {
            task.abort();
        }
    }
}

impl Flights {
    /// True while a flight runs or a queued one waits for its retry.
    pub(super) fn waiting(&self) -> bool {
        self.running.is_some() || !self.queue.is_empty()
    }

    /// The next finished flight; `None` when a queued flight's retry is due or a flight task
    /// stopped without an outcome.
    pub(super) async fn next(&mut self) -> Option<Landed> {
        if self.running.is_none() {
            tokio::time::sleep_until(self.retry_at.unwrap_or_else(Instant::now)).await;
            return None;
        }
        self.landed().await
    }

    async fn landed(&mut self) -> Option<Landed> {
        let result = match self.running.as_mut() {
            Some((_, task)) => task.await,
            None => return std::future::pending().await,
        };
        let (operation, _) = self.running.take()?;
        self.held.remove(&operation);
        // A task that stopped without an outcome leaves its row durable for the next resume.
        let landed = result.ok();
        self.resumed &= landed.is_some();
        landed
    }

    /// True when a queued send's seal is due.
    pub(super) fn intent_due(&self) -> bool {
        !self.intents.is_empty() && self.intent_retry.is_none_or(|(at, _)| Instant::now() >= at)
    }

    fn accept(&mut self, queued: Queued) {
        if self.intent_ops.insert(queued.operation.clone()) {
            self.intents.push_back(queued);
        }
    }

    fn hold(&mut self, outbox: Outbox) {
        if self.held.insert(outbox.operation.clone()) {
            self.queue.push_back(outbox);
        }
    }
}

impl AccountRuntime {
    /// Adopts rows left by a stopped process once, then the sends staged by the last command,
    /// and starts the next flight when none runs.
    pub(super) fn adopt_send_flights(&mut self) {
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return;
        };
        account.send_flight.enabled = true;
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
                Err(error) => tracing::debug!(%error, "conversation send resume deferred"),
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
                Err(error) => tracing::debug!(%error, "conversation send intent resume deferred"),
            }
        }
        for queued in std::mem::take(&mut account.send_flight.queued) {
            self.send_flights.accept(queued);
        }
        for outbox in std::mem::take(&mut account.send_flight.staged) {
            self.send_flights.hold(outbox);
        }
        self.start_send_flight();
    }

    /// Seals the oldest queued send on the actor, between commands. A seal that waits for the
    /// network keeps its place and is tried again later; any other refusal completes it failed.
    pub(super) async fn seal_next_intent(&mut self) -> Result<bool, SdkError> {
        let Some(queued) = self.send_flights.intents.pop_front() else { return Ok(false) };
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            self.send_flights.intents.push_front(queued);
            return Ok(false);
        };
        let started = Instant::now();
        match flight::seal_queued(account, &queued).await {
            Ok(()) => {
                tracing::debug!(
                    step = "intent_seal",
                    elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                    "conversation send part"
                );
                self.send_flights.intent_retry = None;
                self.send_flights.intent_ops.remove(&queued.operation);
            }
            Err(SdkError::WriterPause) => self.send_flights.intents.push_front(queued),
            Err(error) if crate::bus::io::local_bus_error_code(&error) == "NetworkingPending" => {
                let wait = self
                    .send_flights
                    .intent_retry
                    .map_or(SEAL_RETRY, |(_, wait)| (wait * 2).min(SEAL_RETRY_MAX));
                tracing::debug!(%error, "conversation send seal deferred");
                self.send_flights.intent_retry = Some((Instant::now() + wait, wait));
                self.send_flights.intents.push_front(queued);
            }
            Err(error) => {
                tracing::warn!(%error, "conversation send seal refused");
                self.send_flights.intent_retry = None;
                self.send_flights.intent_ops.remove(&queued.operation);
                flight::fail_queued(&account.client, &queued, &error)?;
            }
        }
        self.adopt_send_flights();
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

    fn start_send_flight(&mut self) {
        let flights = &mut self.send_flights;
        if flights.running.is_some()
            || flights.retry_at.is_some_and(|at| Instant::now() < at)
            || flights.queue.is_empty()
        {
            return;
        }
        let Some(account) = self.state.accounts.get(&self.id) else {
            flights.retry_at = Some(Instant::now() + SESSION_RETRY);
            return;
        };
        let Some(outbox) = flights.queue.pop_front() else {
            return;
        };
        let wanted = outbox.copies.len().saturating_add(outbox.siblings.len());
        let mut engines = Vec::with_capacity(wanted);
        for _ in 0..wanted {
            let Ok(engine) = account.live_session_client() else {
                flights.queue.push_front(outbox);
                flights.retry_at = Some(Instant::now() + SESSION_RETRY);
                return;
            };
            engines.push(engine);
        }
        flights.retry_at = None;
        let operation = outbox.operation.clone();
        flights.running = Some((operation, tokio::spawn(flight::submit(outbox, engines))));
    }

    /// The writer step of one finished flight, then the next flight, then the journal of the
    /// rows the landing wrote.
    pub(super) async fn land_send_flight(&mut self, landed: Option<Landed>) {
        if let Some(landed) = landed {
            match self.state.accounts.get_mut(&self.id) {
                Some(account) => {
                    if let Err(error) = flight::land(account, landed) {
                        tracing::warn!(%error, "conversation send outcome deferred");
                        self.send_flights.resumed = false;
                        self.send_flights.retry_at = Some(Instant::now() + LAND_RETRY);
                    }
                }
                None => self.send_flights.resumed = false,
            }
        }
        self.start_send_flight();
        self.journal_background_rows().await;
    }
}
