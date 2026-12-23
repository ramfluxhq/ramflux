// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One-way command claims and absolute deadlines measured from mailbox admission.

use super::actor::ActorResponse;
use super::runtime_limits::RuntimeTimeouts;
use crate::SdkError;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use tokio::{
    sync::oneshot,
    time::{Instant, timeout_at},
};

const QUEUED: u8 = 0;
const CLAIMED: u8 = 1;
const EXPIRED: u8 = 2;

pub(super) struct CommandAdmission {
    pub admitted_at: Instant,
    pub command_deadline: Instant,
    residence_deadline: Instant,
    post_claim_deadline: Instant,
    state: AtomicU8,
    readiness_pending: AtomicBool,
    network_started: std::sync::OnceLock<(std::time::Instant, Instant)>,
    pub(super) retain_completion: bool,
    #[cfg(test)]
    pub expired_replies: Option<std::sync::Arc<ExpiredReplies>>,
}

impl CommandAdmission {
    pub(super) fn new(admitted_at: Instant, timeouts: &RuntimeTimeouts) -> Self {
        Self {
            admitted_at,
            command_deadline: admitted_at + timeouts.command,
            residence_deadline: admitted_at + timeouts.network_wait,
            post_claim_deadline: admitted_at + timeouts.post_claim,
            state: AtomicU8::new(QUEUED),
            readiness_pending: AtomicBool::new(false),
            network_started: std::sync::OnceLock::new(),
            retain_completion: RETAIN_COMPLETION.try_with(|()| ()).is_ok(),
            #[cfg(test)]
            expired_replies: None,
        }
    }

    pub(super) fn network_started(&self) -> std::time::Instant {
        self.network_start().0
    }

    pub(super) fn network_deadline(&self, wait: std::time::Duration) -> Instant {
        (self.network_start().1 + wait * 2).min(self.command_deadline)
    }

    fn network_start(&self) -> &(std::time::Instant, Instant) {
        self.network_started.get_or_init(|| (std::time::Instant::now(), Instant::now()))
    }

    pub(super) fn is_claimed(&self) -> bool {
        self.state.load(Ordering::Acquire) == CLAIMED
    }

    pub(super) fn set_readiness_pending(&self, pending: bool) {
        self.readiness_pending.store(pending, Ordering::Release);
    }

    pub(super) fn claim(&self) -> bool {
        if Instant::now() >= self.residence_deadline {
            let _ =
                self.state.compare_exchange(QUEUED, EXPIRED, Ordering::AcqRel, Ordering::Acquire);
            return false;
        }
        self.state.compare_exchange(QUEUED, CLAIMED, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    pub(super) async fn response(
        &self,
        response: oneshot::Receiver<Result<ActorResponse, SdkError>>,
    ) -> Result<ActorResponse, SdkError> {
        self.wait_response(
            response,
            |expired| {
                #[cfg(test)]
                if let Some(retained) = &self.expired_replies {
                    retained.retain(expired);
                }
                #[cfg(not(test))]
                drop(expired);
            },
            || unavailable("account command cancelled"),
        )
        .await
    }

    pub(super) async fn private_response<T>(
        &self,
        response: oneshot::Receiver<Result<T, SdkError>>,
        on_closed: fn() -> SdkError,
    ) -> Result<T, SdkError> {
        self.wait_response(response, |_| {}, on_closed).await
    }

    async fn wait_response<T>(
        &self,
        mut response: oneshot::Receiver<Result<T, SdkError>>,
        on_expired: impl FnOnce(oneshot::Receiver<Result<T, SdkError>>),
        on_closed: fn() -> SdkError,
    ) -> Result<T, SdkError> {
        match timeout_at(self.residence_deadline, &mut response).await {
            Ok(result) => return result.map_err(|_| on_closed())?,
            Err(_)
                if self
                    .state
                    .compare_exchange(QUEUED, EXPIRED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok() =>
            {
                on_expired(response);
                // Still queued when the residence budget ends. This is queue
                // backpressure, including when the connection itself is live.
                return Err(SdkError::AccountCommandBackpressure);
            }
            Err(_) => {}
        }
        // A supervisor-owned receipt must observe the actual result after claim.
        // The queue residence fence above still rejects work that never started.
        if self.retain_completion {
            return response.await.map_err(|_| on_closed())?;
        }
        timeout_at(self.post_claim_deadline, response)
            .await
            .map_err(|_| {
                if self.readiness_pending.load(Ordering::Acquire) {
                    SdkError::NetworkingPending
                } else {
                    unavailable("account command deadline expired")
                }
            })?
            .map_err(|_| on_closed())?
    }
}

pub(super) fn unavailable(message: &'static str) -> SdkError {
    ramflux_transport::TransportError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        message,
    ))
    .into()
}

tokio::task_local! {
    pub(super) static COMMAND_CONTEXT: Instant;
    pub(super) static RETAIN_COMPLETION: ();
}
pub(super) fn current_deadline() -> Option<Instant> {
    COMMAND_CONTEXT.try_with(|deadline| *deadline).ok()
}

#[cfg(test)]
type ExpiredReply = oneshot::Receiver<Result<ActorResponse, SdkError>>;

/// Retaining expired result receivers isolates the actor claim fence from receiver closure.
#[cfg(test)]
#[derive(Default)]
pub(super) struct ExpiredReplies(std::sync::Mutex<Vec<ExpiredReply>>);
#[cfg(test)]
impl ExpiredReplies {
    fn retain(&self, reply: ExpiredReply) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(reply);
    }
    pub(super) fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()
    }
    pub(super) fn all_closed(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter_mut()
            .all(|reply| matches!(reply.try_recv(), Err(oneshot::error::TryRecvError::Closed)))
    }
}
