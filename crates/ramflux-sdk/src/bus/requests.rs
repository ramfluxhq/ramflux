// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Per-request deadlines, responses and legacy response-before-event ordering.

use super::actor::ActorResponse;
use super::supervisor::Supervisor;
use crate::prelude::*;

pub(super) fn deadline(request: &LocalBusFrame) -> Result<Option<tokio::time::Instant>, SdkError> {
    let Some(deadline) = request.deadline_ms else {
        return Ok(None);
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_millis());
    let remaining = u128::from(deadline).saturating_sub(now);
    if remaining == 0 {
        return Err(expired_for(&request.method));
    }
    let millis = u64::try_from(remaining).map_err(|_| expired_for(&request.method))?;
    tokio::time::Instant::now()
        .checked_add(std::time::Duration::from_millis(millis))
        .map(Some)
        .ok_or_else(|| expired_for(&request.method))
}

pub(super) async fn respond(
    request: LocalBusFrame,
    supervisor: Rc<Supervisor>,
    context: LocalBusConnectionState,
) -> (String, Result<(), SdkError>) {
    let request = OwnedRequest(request);
    let open = supervisor
        .app_fences
        .open_for(&request.method, request.account_id.as_deref())
        .unwrap_or(false);
    let access = if open {
        None
    } else {
        supervisor
            .app_fences
            .token(super::app_lock_fence::scope(&request.method, request.account_id.as_deref()))
            .ok()
    };
    let mut stop_response = (request.method == "daemon.stop").then(|| StopResponse {
        supervisor: Rc::clone(&supervisor),
        connection: context.connection_id,
        request: request.request_id.clone(),
        armed: true,
    });
    let result = dispatch(&request, &supervisor, &context).await;
    let (response, events) = match result {
        Ok(result) => (local_bus_response(&request, result.body), result.events),
        Err(error) => (local_bus_error(&request, &error), Vec::new()),
    };
    #[cfg(feature = "itest-bus-fault")]
    if response.ok == Some(true) {
        match crate::itest_bus_fault::should_drop_response(&request.method) {
            Ok(true) => {
                return (
                    request.request_id.clone(),
                    Err(SdkError::LocalBus("local bus response dropped".to_owned())),
                );
            }
            Err(error) => return (request.request_id.clone(), Err(error)),
            Ok(false) => {}
        }
    }
    let sent =
        context.outbound.send(response).await.map_err(|_| {
            SdkError::LocalBus("local bus outbound response channel closed".to_owned())
        });
    if sent.is_ok() {
        if let Some(guard) = stop_response.as_mut() {
            guard.armed = false;
        }
        if access.as_ref().is_none_or(|access| access.check().is_ok()) {
            supervisor.broadcast(&events);
        }
    }
    (request.request_id.clone(), sent)
}

async fn dispatch(
    request: &LocalBusFrame,
    supervisor: &Supervisor,
    context: &LocalBusConnectionState,
) -> Result<ActorResponse, SdkError> {
    if let Some(deadline) = deadline(request)? {
        tokio::time::timeout_at(deadline, supervisor.request(request.clone(), context))
            .await
            .map_err(|_| expired_for(&request.method))?
    } else {
        supervisor.request(request.clone(), context).await
    }
}
fn expired_for(method: &str) -> SdkError {
    if matches!(method, "account.delete" | "account.delete_with_recovery" | "device.unlink_self") {
        return super::supervisor::home_node_timeout();
    }
    expired()
}
fn expired() -> SdkError {
    SdkError::LocalBus("request deadline exceeded or outside supported clock range".to_owned())
}

struct StopResponse {
    supervisor: Rc<Supervisor>,
    connection: u64,
    request: String,
    armed: bool,
}
impl Drop for StopResponse {
    fn drop(&mut self) {
        if self.armed {
            self.supervisor.finish_stop_response(self.connection, &self.request);
        }
    }
}

// Own the original decoded body as well as the dispatch copy; cancellation also erases it.
struct OwnedRequest(LocalBusFrame);
impl std::ops::Deref for OwnedRequest {
    type Target = LocalBusFrame;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for OwnedRequest {
    fn drop(&mut self) {
        super::secrets::wipe(&mut self.0.body);
    }
}
