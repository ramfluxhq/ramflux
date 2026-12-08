// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One cancellable sender-work flight per account; only writer completions mutate durable state.
use super::AccountRuntime;
use crate::{
    SdkError,
    bus::username_directory::open_messages::{self, Flight},
};
use tokio::{
    task::JoinHandle,
    time::{Duration, Instant},
};
pub(super) struct Completion {
    flight: Flight,
    result: Result<Option<ramflux_protocol::send_cost::SendCost>, SdkError>,
}
pub(super) struct Calls {
    task: Option<JoinHandle<Completion>>,
    cursor: String,
    next: Instant,
}
impl Default for Calls {
    fn default() -> Self {
        Self { task: None, cursor: String::new(), next: Instant::now() + Duration::from_secs(1) }
    }
}
impl Drop for Calls {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}
impl Calls {
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.task.is_none().then_some(self.next)
    }
    pub(super) async fn receive(&mut self) -> Option<Completion> {
        let result = match self.task.as_mut() {
            Some(task) => task.await,
            None => return std::future::pending().await,
        };
        self.task.take();
        self.next = Instant::now() + Duration::from_secs(1);
        result.ok()
    }
    pub(super) async fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}
impl AccountRuntime {
    pub(super) async fn start_open_cost(&mut self) {
        self.open_cost.next = Instant::now() + Duration::from_secs(2);
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return;
        };
        let result = tokio::time::timeout(
            Duration::from_secs(20),
            open_messages::prepare_next(account, &mut self.open_cost.cursor),
        )
        .await;
        match result {
            Ok(Ok(Some(flight))) => {
                self.open_cost.task = Some(tokio::spawn(async move {
                    let result = if let Some(job) = &flight.job {
                        tokio::time::timeout(
                            Duration::from_secs(35),
                            crate::send_cost_job::solve(&flight.envelope, job),
                        )
                        .await
                        .map_err(|_| SdkError::NetworkingPending)
                        .and_then(std::convert::identity)
                        .map(Some)
                    } else {
                        Ok(None)
                    };
                    Completion { flight, result }
                }));
            }
            Ok(Ok(None)) => {}
            Ok(Err(error)) => tracing::debug!(
                error_code = crate::prelude::local_bus_error_code(&error),
                %error,
                "open account send preparation deferred"
            ),
            Err(_) => tracing::debug!("open account send preparation timed out"),
        }
    }
    pub(super) async fn finish_open_cost(&mut self, completion: Completion) {
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return;
        };
        let result = match completion.result {
            Ok(cost) => tokio::time::timeout(
                Duration::from_secs(20),
                open_messages::complete(account, completion.flight, cost),
            )
            .await
            .map_err(|_| SdkError::NetworkingPending)
            .and_then(std::convert::identity),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            tracing::debug!(
                error_code = crate::prelude::local_bus_error_code(&error),
                "open account send remains pending"
            );
        }
    }
}
