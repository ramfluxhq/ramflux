// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Erase native queued plaintext before the daemon acknowledges app lock.
use super::state::{Event, Events, MAX_EVENTS, ResultSlot, Shared};
use crate::SdkError;
use crate::bus::app_lock_fence::Observer;
use zeroize::Zeroizing;
impl Observer for Shared {
    fn locked(&self, account: &str) {
        if let Ok(mut operations) = self.operations.lock() {
            let mut detached_ids = Vec::new();
            for (id, operation) in &*operations {
                if let Ok(mut state) = operation.state.lock()
                    && state.access.as_ref().is_some_and(|access| access.affects(account))
                {
                    state.slot = ResultSlot::Frozen;
                    state.result = Some(locked_bytes());
                    if state.detached {
                        detached_ids.push(*id);
                    }
                }
            }
            for id in detached_ids {
                operations.remove(&id);
                self.credentials.forget(id);
            }
        }
        if let Ok(mut subscription) = self.subscription.lock()
            && let Ok(mut events) = self.events.lock()
            && events.account_id.as_deref().is_none_or(|id| id == account)
        {
            if events.active
                && events.generation != 0
                && let Err(error) = self.queue_subscription_notice(&events, account)
            {
                tracing::warn!(%error, "app-lock subscription close could not be queued");
            }
            if subscription.take().is_some() {
                self.close_bus_subscription();
            }
            events.active = false;
            events.queue.clear();
            events.bytes = 0;
            events.resync = false;
        }
    }
}
impl Shared {
    fn queue_subscription_notice(&self, events: &Events, account: &str) -> Result<(), SdkError> {
        let request = crate::LocalBusFrame::request(
            "subscription-closed",
            events.account_id.clone(),
            "stream",
            "subscription.close",
            serde_json::json!({}),
        );
        let mut close = crate::bus::subscription_access_revoked(&request);
        close.body["locked_account_id"] = serde_json::json!(account);
        let mut frame = serde_json::to_value(close)?;
        frame["subscription_generation"] = serde_json::json!(events.generation.to_string());
        super::native_error::frame(&mut frame);
        self.push_control_generation(serde_json::to_vec(&frame)?, events.generation)
    }

    pub(super) fn push_control(&self, bytes: Vec<u8>) -> Result<(), SdkError> {
        self.push_control_generation(bytes, 0)
    }

    fn push_control_generation(&self, bytes: Vec<u8>, generation: u64) -> Result<(), SdkError> {
        let mut controls = self
            .controls
            .lock()
            .map_err(|_| SdkError::LocalBus("control queue lock poisoned".into()))?;
        if controls.len() >= MAX_EVENTS {
            controls.clear();
        }
        controls.push_back(Event { generation, bytes: Zeroizing::new(bytes) });
        Ok(())
    }

    pub(super) fn push_subscription_close(
        &self,
        bytes: Vec<u8>,
        generation: u64,
    ) -> Result<(), SdkError> {
        // Same order as activation/cancellation: subscription, then event generation.
        let mut subscription = self
            .subscription
            .lock()
            .map_err(|_| SdkError::LocalBus("subscription lock poisoned".into()))?;
        let mut events = self
            .events
            .lock()
            .map_err(|_| SdkError::LocalBus("event queue lock poisoned".into()))?;
        if !events.active || generation == 0 || generation != events.generation {
            return Ok(());
        }
        if subscription.take().is_some() {
            self.close_bus_subscription();
        }
        events.active = false;
        events.queue.clear();
        events.bytes = 0;
        events.resync = false;
        self.push_control_generation(bytes, generation)
    }

    /// Pop global `account.app_lock.changed` notices (`generation == 0`) while leaving an active
    /// subscription's terminal `stream.lagged` notice queued behind `account.session.changed`.
    pub(super) fn pop_global_control(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SdkError> {
        let current = self
            .events
            .lock()
            .map_err(|_| SdkError::LocalBus("event queue lock poisoned".into()))?
            .generation;
        let mut controls = self
            .controls
            .lock()
            .map_err(|_| SdkError::LocalBus("control queue lock poisoned".into()))?;
        controls.retain(|control| control.generation == 0 || control.generation == current);
        if let Some(index) = controls.iter().position(|control| control.generation == 0) {
            return Ok(controls.remove(index).map(|control| control.bytes));
        }
        Ok(None)
    }

    pub(super) fn pop_control(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SdkError> {
        // Bound work even if a producer concurrently supplies stale notices.
        for _ in 0..MAX_EVENTS {
            let control = self
                .controls
                .lock()
                .map_err(|_| SdkError::LocalBus("control queue lock poisoned".into()))?
                .pop_front();
            let Some(control) = control else { return Ok(None) };
            let current = self
                .events
                .lock()
                .map_err(|_| SdkError::LocalBus("event queue lock poisoned".into()))?
                .generation;
            if control.generation == 0 || control.generation == current {
                return Ok(Some(control.bytes));
            }
        }
        Ok(None)
    }
}

pub(super) fn locked_bytes() -> Zeroizing<Vec<u8>> {
    let status = super::super::RamfluxErrorCode::AuthFailed as i32;
    Zeroizing::new(format!(r#"{{"code":{status},"name":"AuthFailed","reason":"app_locked","reason_code":"app_locked","effects":"unknown"}}"#).into_bytes())
}

pub(super) fn capture_access(
    shared: &Shared,
    method: &str,
    account: Option<&str>,
) -> Result<Option<crate::bus::app_lock_fence::Token>, crate::SdkError> {
    let Some(fences) = shared.app_fences.get() else {
        return Ok(None);
    };
    if fences.open_for(method, account)? {
        return Ok(None);
    }
    fences.for_method(method, account).map(Some)
}
