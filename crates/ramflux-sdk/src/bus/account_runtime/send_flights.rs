// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Submits sealed conversation sends off the account actor, one send at a time in send order.
//!
//! A send's command returns once its outbox row is durable. This runtime part takes the staged
//! rows, runs one submit flight at a time on a task, and lands each flight on the actor between
//! commands. A row of a stopped process is adopted once per actor lifetime, before new sends.
use super::AccountRuntime;
use crate::bus::dispatch::conversation_flight::{self as flight, Landed, Outbox};
use std::collections::{BTreeSet, VecDeque};
use tokio::{
    task::JoinHandle,
    time::{Duration, Instant},
};

/// Wait before a flight retries a session that is not live.
const SESSION_RETRY: Duration = Duration::from_millis(500);
/// Wait before a flight whose outcome could not be recorded is adopted and submitted again.
const LAND_RETRY: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct Flights {
    queue: VecDeque<Outbox>,
    running: Option<(String, JoinHandle<Landed>)>,
    /// Operations queued or running in this process.
    held: BTreeSet<String>,
    retry_at: Option<Instant>,
    resumed: bool,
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
        for outbox in std::mem::take(&mut account.send_flight.staged) {
            self.send_flights.hold(outbox);
        }
        self.start_send_flight();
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

    /// The writer step of one finished flight, then the next flight.
    pub(super) fn land_send_flight(&mut self, landed: Option<Landed>) {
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
    }
}
