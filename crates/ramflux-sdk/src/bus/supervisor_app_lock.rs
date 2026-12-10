// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! App-lock policy on the supervisor. An open session of the named account authorizes a change.

use super::super::lifecycle;
use super::Supervisor;
use crate::bus::io::request_account_id;
use crate::client::device_unlock::CodeThrottle;
use crate::prelude::*;
use ramflux_storage::{AppLockPolicy, StorageError, WrappedAccountDbKey};
use std::sync::Arc;

impl Supervisor {
    pub(super) async fn app_control_guard(
        &self,
        method: &str,
    ) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        if matches!(
            method,
            "account.app_lock.configure"
                | "account.app_lock.lifecycle"
                | "account.app_lock.state"
                | "account.app_lock.lock"
                | "account.unlock"
                | "account.lock"
                | "account.sign_out"
        ) {
            Some(self.app_control.lock().await)
        } else {
            None
        }
    }
    pub(super) fn close_locked_account(
        &self,
        id: &str,
        signing_out: bool,
        actor_open: bool,
    ) -> Result<(), SdkError> {
        if signing_out {
            self.app_fences.sign_out(id)?;
            return Ok(());
        }
        if actor_open {
            self.app_fences.note_opened(id)?;
        }
        self.app_fences.transition(id, true, true, "manual")?;
        Ok(())
    }

    pub(super) async fn finish_hard_app_lock(&self, id: &str) -> Result<(), SdkError> {
        let _drained = Arc::clone(&self.app_fences.delivery).write_owned().await;
        let request = LocalBusFrame::request(
            "",
            Some(id.into()),
            "account",
            "account.lock",
            serde_json::json!({}),
        );
        self.emit_app_lock_change(&request, id)
    }

    pub(in crate::bus) fn admit_app_access(&self, request: &LocalBusFrame) -> Result<(), SdkError> {
        if self.app_fences.open_for(&request.method, request.account_id.as_deref())? {
            return Ok(());
        }
        self.app_fences.for_method(&request.method, request.account_id.as_deref())?.check()
    }
    pub(in crate::bus) fn app_unlocked(&self, id: &str) -> Result<(), SdkError> {
        let policy = self.index.app_lock_policy(id)?;
        if policy.enabled {
            self.app_fences.transition(id, true, false, "authenticated")?;
            let request = LocalBusFrame::request(
                "",
                Some(id.into()),
                "account",
                "account.unlock",
                serde_json::json!({}),
            );
            self.emit_app_lock_change(&request, id)?;
        }
        Ok(())
    }
    pub(super) fn app_lock_body(
        &self,
        policy: &AppLockPolicy,
        id: &str,
    ) -> Result<serde_json::Value, SdkError> {
        let open = self.accounts.borrow().get(id).is_some_and(super::AccountActor::is_open);
        let epoch = self.app_fences.epoch(id)?;
        let (state, reason, remaining_ms, engaged) = epoch.snapshot();
        let mut body = state_body(policy, open && !epoch.locked);
        let fields = body.as_object_mut().ok_or(SdkError::CustodySetupInvalid)?;
        fields.insert("generation".into(), epoch.generation.into());
        fields.insert("engaged".into(), serde_json::Value::Bool(engaged));
        match reason {
            None => {
                fields.insert("reason".into(), serde_json::Value::Null);
            }
            Some(reason) if !reason.is_empty() => {
                fields.insert("reason".into(), reason.into());
            }
            Some(_) => {}
        }
        if open && !epoch.locked {
            fields.insert("state".into(), state.into());
            fields.insert("remaining_ms".into(), remaining_ms.into());
        }
        Ok(body)
    }
    pub(super) fn emit_app_lock_change(
        &self,
        request: &LocalBusFrame,
        id: &str,
    ) -> Result<(), SdkError> {
        let epoch = self.app_fences.epoch(id)?;
        let (state, reason, remaining_ms, engaged) = epoch.snapshot();
        let frame = local_bus_event(
            request,
            id,
            "account",
            "account.app_lock.changed",
            serde_json::json!({
                "state": state, "reason": reason, "generation": epoch.generation,
                "remaining_ms": remaining_ms, "engaged": engaged,
            }),
        );
        self.controls.borrow_mut().retain(|connection, outbound| {
            if self
                .control_accounts
                .borrow()
                .get(connection)
                .is_some_and(|accounts| accounts.contains(id))
            {
                outbound.try_send(frame.clone()).is_ok()
            } else {
                true
            }
        });
        Ok(())
    }
    pub(super) async fn lock_app_access(
        &self,
        request: &LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<super::ActorResponse, SdkError> {
        let id = request_account_id(request)?.to_owned();
        refuse_attended(connection, &id)?;
        let policy = self.index.app_lock_policy(&id)?;
        if !policy.enabled {
            return Err(SdkError::LocalBusRefused {
                code: "app_lock_disabled".into(),
                message: "app lock is disabled".into(),
                body: Box::new(serde_json::json!({"reason_code":"app_lock_disabled"})),
            });
        }
        self.attach_app_control(connection.connection_id, &id);
        self.close_app_access(request, &id, "manual").await?;
        Ok(super::reply(self.app_lock_body(&policy, &id)?))
    }
    pub(super) async fn close_app_access(
        &self,
        request: &LocalBusFrame,
        id: &str,
        reason: &'static str,
    ) -> Result<(), SdkError> {
        // A close of a session that is open now authenticated this run, even when the
        // fence never recorded a separate unlock (device wrap, activation).
        if self.accounts.borrow().get(id).is_some_and(super::AccountActor::is_open) {
            self.app_fences.note_opened(id)?;
        }
        self.app_fences.transition(id, true, true, reason)?;
        self.stop_agent_hosts_for(id).await?;
        self.close_app_subscriptions(id);
        self.backup_jobs.app_lock_account(id).await?;
        if self.config.background.load(std::sync::atomic::Ordering::Acquire) {
            // A parked actor cannot run account.lock without reopening files. Stop it to
            // erase its retained keys; ON cold-open authority is already persistently gated.
            let actor = self.accounts.borrow().get(id).cloned();
            if let Some(actor) = actor {
                actor.stop().await?;
                self.accounts.borrow_mut().remove(id);
            }
            self.attended.borrow_mut().retain(|_, account| account != id);
        } else {
            self.end_account_session(id, false).await?;
        }
        // Every transport write admitted before the epoch change must finish before acknowledgement.
        let _drained = Arc::clone(&self.app_fences.delivery).write_owned().await;
        self.emit_app_lock_change(request, id)?;
        self.emit_session_changed(
            id,
            crate::bus::session_event::SessionState::Locked,
            crate::bus::session_event::SessionReason::AppLock,
        );
        Ok(())
    }
    pub(super) fn close_app_subscriptions(&self, id: &str) {
        let mut ids = self
            .subscribers
            .borrow()
            .iter()
            .filter_map(|(key, subscriber)| (subscriber.account_id == id).then_some(*key))
            .collect::<std::collections::BTreeSet<_>>();
        // Journal tails and unified streams may not have an ephemeral subscriber.
        ids.extend(self.stream_accounts.borrow().iter().filter_map(|(key, account)| {
            account.as_deref().is_none_or(|account| account == id).then_some(*key)
        }));
        for key in ids {
            if let Some(outbound) = self.controls.borrow().get(&key)
                && let Err(error) = outbound.close_subscription(id)
            {
                tracing::warn!(%error, "app-locked subscription close could not be queued");
            }
            self.clear_stream(key);
            self.stream_accounts.borrow_mut().remove(&key);
            self.subscribers.borrow_mut().remove(&key);
        }
    }

    /// Clears leftover silent wraps before any account can open. A failure is logged;
    /// the open path still refuses an account whose stored policy is on.
    pub(super) fn reconcile_app_lock_wraps(&self) {
        if let Err(error) = self.index.strip_enabled_app_lock_wraps() {
            tracing::warn!(%error, "app lock wrap reconcile did not finish");
        }
    }

    pub(super) async fn configure_app_lock(
        &self,
        request: &LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<super::ActorResponse, SdkError> {
        let account_id = self.authorize_app_lock_change(request, connection)?;
        self.attach_app_control(connection.connection_id, &account_id);
        let armed = self.app_fences.epoch(&account_id)?.deadline;
        let enabled = required_bool(&request.body)?;
        let timeout_ms = required_timeout(&request.body)?;
        let stored = self.index.app_lock_policy(&account_id)?;
        if stored.enabled && (!enabled || timeout_ms > stored.timeout_ms) {
            self.reauthenticate_app_lock(request, connection, &account_id).await?;
        }
        let policy = if enabled {
            self.write_app_lock(account_id.clone(), true, timeout_ms, None).await?
        } else {
            let actor =
                self.accounts.borrow().get(&account_id).cloned().ok_or_else(unauthorized)?;
            let wrap = actor.silent_device_wrap().await?;
            self.write_app_lock(account_id.clone(), false, timeout_ms, Some(wrap)).await?
        };
        self.app_fences.transition(&account_id, policy.enabled, false, "configured")?;
        if policy.enabled
            && let Some(armed) = armed
        {
            self.app_fences.deadline(&account_id, Some(armed.reconfigure(timeout_ms)?))?;
            self.expire_app_deadlines().await?;
            self.app_timer_wake.notify_one();
        }
        self.emit_app_lock_change(request, &account_id)?;
        Ok(super::reply(self.app_lock_body(&policy, &account_id)?))
    }
    /// Weakening the lock needs the account code, asked through the connection's private
    /// credential callback and checked by the ordinary unlock verification, so wrong codes
    /// share the unlock attempt counter. The code never enters a JSON frame.
    async fn reauthenticate_app_lock(
        &self,
        request: &LocalBusFrame,
        connection: &LocalBusConnectionState,
        account_id: &str,
    ) -> Result<(), SdkError> {
        if !connection.credential_prompts
            && !self.config.credential_callback.load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(reauth_required());
        }
        let Some(call) =
            super::super::credentials::reauth_call(&self.config.data_root, request, connection)?
        else {
            return Err(reauth_required());
        };
        let secret = match super::super::credentials::unlock_secret(
            self.config.data_root.clone(),
            account_id.to_owned(),
        )
        .await
        {
            Ok(secret) => secret,
            Err(SdkError::PairingCode("VaultUnavailable")) => return Err(reauth_required()),
            Err(error) => return Err(error),
        };
        call.require_live()?;
        let actor = self.accounts.borrow().get(account_id).cloned().ok_or_else(unauthorized)?;
        actor
            .unlock_native(super::super::native_account::NativeUnlockSecret::Code(secret), None)
            .await
            .map(|_| ())
    }
    pub(in crate::bus) fn attach_app_control(&self, connection: u64, id: &str) {
        if !self.accounts.borrow().contains_key(id) && self.index.account(id).is_err() {
            return;
        }
        self.control_accounts.borrow_mut().entry(connection).or_default().insert(id.into());
    }

    pub(super) fn redact_app_accounts(
        &self,
        rows: &mut [serde_json::Value],
        detailed: bool,
        header_account: Option<&str>,
    ) -> Result<(), SdkError> {
        for row in rows {
            let id = super::super::account_local::row_id(row).to_owned();
            let epoch = self.app_fences.epoch(&id)?;
            if epoch.blocks_access() {
                // The request header names one account. Only that locked row keeps the
                // picker name. Every other locked row stays id, lock state, and engaged.
                let name = (header_account == Some(id.as_str()))
                    .then(|| super::super::account_local::picker_display_name(row))
                    .filter(|name| !name.is_empty());
                *row = locked_account_row(&id, detailed, name.as_deref(), epoch.engaged());
            }
        }
        Ok(())
    }

    pub(super) async fn app_lock_state(
        &self,
        request: &LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<super::ActorResponse, SdkError> {
        let account_id = request_account_id(request)?.to_owned();
        refuse_attended(connection, &account_id)?;
        let index = self.index.clone();
        let id = account_id.clone();
        let policy = lifecycle::spawn_blocking(move || read_policy(&index, &id))
            .await
            .map_err(|error| SdkError::LocalBus(format!("index reader failed: {error}")))??;
        Ok(super::reply(match policy {
            PolicyRead::Ready(policy, throttle) => {
                let mut body = self.app_lock_body(&policy, &account_id)?;
                let fields = body.as_object_mut().ok_or(SdkError::CustodySetupInvalid)?;
                fields.insert("code_retry_after_ms".into(), throttle.retry_after_ms().into());
                fields.insert("code_retry_after_secs".into(), throttle.retry_after_secs.into());
                fields.insert("code_attempts_exhausted".into(), throttle.exhausted.into());
                fields.insert(
                    "code_attempts_before_wait".into(),
                    serde_json::Value::from(u64::from(throttle.attempts_before_wait)),
                );
                fields.insert(
                    "code_attempts_before_exhausted".into(),
                    serde_json::Value::from(u64::from(throttle.attempts_before_exhausted)),
                );
                body
            }
            PolicyRead::Unreadable => unavailable_body(),
        }))
    }

    fn authorize_app_lock_change(
        &self,
        request: &LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<String, SdkError> {
        let account_id = request_account_id(request)?.to_owned();
        refuse_body_account(&request.body, &account_id)?;
        refuse_attended(connection, &account_id)?;
        let open =
            self.accounts.borrow().get(&account_id).is_some_and(super::AccountActor::is_open);
        if !open {
            return Err(unauthorized());
        }
        Ok(account_id)
    }

    async fn write_app_lock(
        &self,
        account_id: String,
        enabled: bool,
        timeout_ms: u64,
        wrap: Option<WrappedAccountDbKey>,
    ) -> Result<AppLockPolicy, SdkError> {
        let index = self.index.clone();
        lifecycle::spawn_blocking(move || commit(&index, &account_id, enabled, timeout_ms, wrap))
            .await
            .map_err(|error| SdkError::LocalBus(format!("index writer failed: {error}")))?
    }
}

fn locked_account_row(
    id: &str,
    detailed: bool,
    display_name: Option<&str>,
    engaged: bool,
) -> serde_json::Value {
    let mut row = if detailed {
        serde_json::json!({"id": id, "state": "locked", "locked": true, "engaged": engaged})
    } else {
        serde_json::json!({"id": id, "locked": true, "engaged": engaged})
    };
    if let Some(name) = display_name
        && let Some(map) = row.as_object_mut()
    {
        map.insert("display_name".to_owned(), serde_json::Value::String(name.to_owned()));
    }
    row
}

enum PolicyRead {
    Ready(AppLockPolicy, CodeThrottle),
    Unreadable,
}

fn commit(
    index: &ramflux_storage::AccountIndex,
    account_id: &str,
    enabled: bool,
    timeout_ms: u64,
    wrap: Option<WrappedAccountDbKey>,
) -> Result<AppLockPolicy, SdkError> {
    if enabled {
        Ok(index.enable_app_lock(account_id, timeout_ms)?)
    } else {
        let wrap =
            wrap.ok_or(StorageError::Integrity("app lock disable requires a device wrap"))?;
        Ok(index.disable_app_lock(account_id, timeout_ms, &wrap)?)
    }
}

fn read_policy(
    index: &ramflux_storage::AccountIndex,
    account_id: &str,
) -> Result<PolicyRead, SdkError> {
    index.account(account_id)?;
    match index.app_lock_policy(account_id) {
        Ok(policy) => {
            let throttle = crate::client::device_unlock::code_throttle(index, account_id)?;
            Ok(PolicyRead::Ready(policy, throttle))
        }
        Err(StorageError::AccountNotFound(missing)) => {
            Err(SdkError::Storage(StorageError::AccountNotFound(missing)))
        }
        Err(_) => Ok(PolicyRead::Unreadable),
    }
}

fn state_body(policy: &AppLockPolicy, open: bool) -> serde_json::Value {
    // An OFF account never reports app-lock `locked`, opened or not (no code is ever asked).
    let (state, reason) = if open || !policy.enabled {
        ("unlocked", "authenticated")
    } else {
        ("locked", "cold_start")
    };
    serde_json::json!({
        "enabled": policy.enabled,
        "timeout_ms": policy.timeout_ms,
        "state": state,
        "reason": reason,
        "remaining_ms": 0,
        "presence_available": false,
        "generation": policy.generation,
        "engaged": false,
    })
}

fn unavailable_body() -> serde_json::Value {
    serde_json::json!({
        "enabled": false,
        "timeout_ms": 0,
        "state": "unavailable",
        "reason": "custody_unavailable",
        "remaining_ms": 0,
        "presence_available": false,
        "generation": 0,
        "engaged": false,
    })
}

fn required_bool(body: &serde_json::Value) -> Result<bool, SdkError> {
    body.get("enabled").and_then(serde_json::Value::as_bool).ok_or_else(invalid_argument)
}

fn required_timeout(body: &serde_json::Value) -> Result<u64, SdkError> {
    let timeout_ms =
        body.get("timeout_ms").and_then(serde_json::Value::as_u64).ok_or_else(invalid_argument)?;
    if timeout_ms > ramflux_storage::APP_LOCK_MAX_TIMEOUT_MS {
        return Err(invalid_argument());
    }
    Ok(timeout_ms)
}

fn refuse_body_account(body: &serde_json::Value, account_id: &str) -> Result<(), SdkError> {
    for key in ["account_id", "local_account_id"] {
        if body
            .get(key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|named| named != account_id)
        {
            return Err(unauthorized());
        }
    }
    Ok(())
}

pub(super) fn refuse_attended(
    connection: &LocalBusConnectionState,
    account_id: &str,
) -> Result<(), SdkError> {
    if connection.attended_account_id.as_deref().is_some_and(|attended| attended != account_id) {
        return Err(unauthorized());
    }
    Ok(())
}

fn unauthorized() -> SdkError {
    SdkError::LocalBusRefused {
        code: "app_lock_unauthorized".to_owned(),
        message: "app lock policy requires the unlocked account".to_owned(),
        body: Box::new(serde_json::json!({"reason_code": "app_lock_unauthorized"})),
    }
}

fn reauth_required() -> SdkError {
    SdkError::LocalBusRefused {
        code: "reauth_required".to_owned(),
        message: "weakening the app lock needs the account code".to_owned(),
        body: Box::new(serde_json::json!({"reason_code": "reauth_required"})),
    }
}

fn invalid_argument() -> SdkError {
    SdkError::LocalBusRefused {
        code: "invalid_argument".to_owned(),
        message: "app lock timeout must be from 0 through 86400000 milliseconds".to_owned(),
        body: Box::new(serde_json::json!({"reason_code": "invalid_argument"})),
    }
}
