// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC
use crate::{Error, Result};
use ramflux_sdk::{LocalBusClient, LocalBusFrame};
use serde_json::Value;
use std::{
    future::Future,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// Outcome of a non-blocking inbox receive poll from `AgentHost`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PollInboxOutcome {
    /// Inbox poll completed normally against `rfd`.
    Ready,
    /// `rfd` reported a transient offline or queue-backpressure condition; caller must back off.
    Backoff(&'static str),
}

const POLL_RECEIVE_DEADLINE_MS: u64 = 4_000;

pub trait AgentBus {
    /// # Errors
    /// Reports an rfd failure without exposing response bodies or secrets.
    fn request(
        &mut self,
        method: &str,
        body: Value,
        operation: Option<&str>,
    ) -> impl Future<Output = Result<Value>>;
    /// Polls `message.receive` without blocking `AccountActor` when offline or under backpressure.
    ///
    /// # Errors
    /// Reports fatal identity/storage loss or stream resync/disconnect errors.
    fn poll_inbox_receive(&mut self) -> impl Future<Output = Result<PollInboxOutcome>> {
        async move {
            self.request(
                "message.receive",
                serde_json::json!({"limit": 32, "auto_fetch_attachments": false}),
                None,
            )
            .await
            .map(|_| PollInboxOutcome::Ready)
        }
    }
    /// # Errors
    /// Reports disconnected or lagged streams.
    fn next_event(&mut self) -> impl Future<Output = Result<LocalBusFrame>>;
    /// Reads the live `AgentRecord` for `agent_anchor` from the custodian owner account.
    ///
    /// # Errors
    /// Rejects missing custodian accounts, socket errors, or malformed `agent.get` replies.
    fn owner_agent_record<'a>(
        &'a mut self,
        owner_account: Option<&'a str>,
        agent_anchor: &'a str,
        rfd_socket: &'a Path,
    ) -> impl Future<Output = Result<ramflux_protocol::message::AgentRecord>> + 'a {
        async move {
            let owner = owner_account.ok_or(Error::Unauthorized)?;
            if !rfd_socket.exists() {
                return Err(Error::Bus);
            }
            let mut owner_bus = RfdBus::connect_owner(rfd_socket, owner).await?;
            let value = owner_bus
                .request("agent.get", serde_json::json!({"agent_anchor": agent_anchor}), None)
                .await?;
            let parsed: ramflux_protocol::message::AgentConfigResult =
                serde_json::from_value(value).map_err(|_| Error::Config)?;
            let Some(ramflux_protocol::message::agent_config_result::Value::Record(record)) =
                parsed.value
            else {
                return Err(Error::Config);
            };
            Ok(record)
        }
    }
}
pub struct RfdBus {
    client: LocalBusClient,
    subscription: Option<LocalBusClient>,
    socket: PathBuf,
    account: String,
    next: u64,
    /// A human owner account must not be checked with the headless identity call.
    confirm_identity: bool,
}
impl RfdBus {
    /// # Errors
    /// Rejects unavailable local sockets (including operator-managed remote socket forwards).
    pub async fn connect(socket: &Path, account: &str) -> Result<Self> {
        Ok(Self {
            client: LocalBusClient::connect(socket).await.map_err(|_| Error::Bus)?,
            subscription: None,
            socket: socket.to_owned(),
            account: account.into(),
            next: 0,
            confirm_identity: true,
        })
    }

    /// Connects as the human custodian. An authentication race reconnects; it does not
    /// treat that account as a headless participant.
    ///
    /// # Errors
    /// Rejects an unavailable local socket.
    pub async fn connect_owner(socket: &Path, account: &str) -> Result<Self> {
        let mut bus = Self::connect(socket, account).await?;
        bus.confirm_identity = false;
        Ok(bus)
    }
}
impl AgentBus for RfdBus {
    async fn request(
        &mut self,
        method: &str,
        body: Value,
        operation: Option<&str>,
    ) -> Result<Value> {
        self.next = self.next.checked_add(1).ok_or(Error::Limit)?;
        let mut frame = LocalBusFrame::request(
            format!("agent-{}", self.next),
            Some(self.account.clone()),
            "agent",
            method,
            body,
        );
        frame.operation_id = operation.map(str::to_owned);
        let budget_ms = if method == "message.receive" { POLL_RECEIVE_DEADLINE_MS } else { 30_000 };
        frame.deadline_ms = Some(now_ms().saturating_add(budget_ms));
        let response = match self.request_frame(method, frame).await {
            Ok(response) => response,
            Err(error) => {
                eprintln!("prx bus {method} failed: {error}");
                return Err(Error::Bus);
            }
        };
        if response.kind == ramflux_sdk::LocalBusFrameKind::Error {
            let error = response
                .error
                .ok_or(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::InvalidRequest))?;
            eprintln!("prx bus {method} refused: {}", error.code);
            if error.code == "resync_required" {
                return Err(Error::Resync);
            }
            if method == "message.receive"
                && matches!(
                    error.code.as_str(),
                    "NetworkingPending"
                        | "InboundPending"
                        | "Busy"
                        | "queued"
                        | "catch_up"
                        | "catch_up_running"
                        | "account_command_backpressure"
                )
            {
                return Ok(serde_json::json!({"messages": []}));
            }
            if method.starts_with("attachment.prepare.")
                && matches!(error.code.as_str(), "queued" | "catch_up_running")
            {
                return Err(Error::Bus);
            }
            if matches!(method, "group.refresh" | "group.members")
                && (error.code == "catch_up_running"
                    || (error.code == "policy_rejected"
                        && error.details.as_deref().and_then(|body| body["detail"].as_str())
                            == Some("service subject missing from verified roster")))
            {
                return Err(Error::Bus);
            }
            if method.starts_with("surface.")
                && let Ok(reason) = serde_json::from_value(serde_json::json!(error.code))
            {
                return Err(Error::SurfaceRefused(reason));
            }
            if self.confirm_identity
                && matches!(error.code.as_str(), "Unauthenticated" | "NotAuthenticated")
                && !matches!(method, "account.status" | "device.list" | "identity.directory")
            {
                // A gateway authentication race is retryable while the local account is valid.
                // Do not resend the original operation here; its caller owns retry/idempotency.
                let mut identity = crate::Checkpoint::default();
                let account = self.account.clone();
                return match Box::pin(crate::participant::identity(self, &mut identity, &account))
                    .await
                {
                    Err(error) if error.stops_host() => Err(error),
                    Ok(_) | Err(_) => Err(Error::Bus),
                };
            }
            return Err(match error.code.as_str() {
                "Unavailable"
                | "Busy"
                | "DeadlineExceeded"
                | "Unauthenticated"
                | "NotAuthenticated"
                | "NetworkingPending"
                | "NoNodeSelected"
                | "InboundPending"
                | "OperationReconciliationRequired"
                | "stale"
                | "queued"
                | "catch_up"
                | "catch_up_running"
                | "host_unreachable"
                | "upload_parked"
                | "account_command_backpressure" => Error::Bus,
                "AccountNotOpen" | "AccountLocked" | "AccountNotFound" => Error::IdentityLost,
                "AccountRestorePending" => Error::AccountRestorePending,
                "Unauthorized" if matches!(method, "account.status" | "device.list") => {
                    Error::IdentityLost
                }
                _ => Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotPermitted),
            });
        }
        Ok(response.body)
    }
    async fn poll_inbox_receive(&mut self) -> Result<PollInboxOutcome> {
        self.next = self.next.checked_add(1).ok_or(Error::Limit)?;
        let mut frame = LocalBusFrame::request(
            format!("agent-{}", self.next),
            Some(self.account.clone()),
            "agent",
            "message.receive",
            serde_json::json!({
                "limit": 32,
                "auto_fetch_attachments": false,
                "non_blocking": true,
            }),
        );
        frame.deadline_ms = Some(now_ms().saturating_add(POLL_RECEIVE_DEADLINE_MS));
        let response = match self.request_frame("message.receive", frame).await {
            Ok(response) => response,
            Err(ramflux_sdk::SdkError::AccountCommandBackpressure) => {
                return Ok(PollInboxOutcome::Backoff("account_command_backpressure"));
            }
            Err(ramflux_sdk::SdkError::LocalBus(msg)) if msg.contains("deadline") => {
                return Ok(PollInboxOutcome::Backoff("DeadlineExceeded"));
            }
            Err(error) => {
                eprintln!("prx bus message.receive failed: {error}");
                return Err(Error::Bus);
            }
        };
        if response.kind == ramflux_sdk::LocalBusFrameKind::Error {
            let error = response
                .error
                .ok_or(Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::InvalidRequest))?;
            if error.code == "resync_required" {
                return Err(Error::Resync);
            }
            if let Some(reason) = classify_transient_poll_code(&error.code) {
                return Ok(PollInboxOutcome::Backoff(reason));
            }
            eprintln!("prx bus message.receive refused: {}", error.code);
            if self.confirm_identity
                && matches!(error.code.as_str(), "Unauthenticated" | "NotAuthenticated")
            {
                let mut identity = crate::Checkpoint::default();
                let account = self.account.clone();
                return match Box::pin(crate::participant::identity(self, &mut identity, &account))
                    .await
                {
                    Err(err) if err.stops_host() => Err(err),
                    Ok(_) | Err(_) => Err(Error::Bus),
                };
            }
            return Err(match error.code.as_str() {
                "AccountNotOpen" | "AccountLocked" | "AccountNotFound" => Error::IdentityLost,
                "AccountRestorePending" => Error::AccountRestorePending,
                "Unauthenticated" | "NotAuthenticated" => Error::Bus,
                _ => Error::SurfaceRefused(ramflux_sdk::SurfaceRefusalCode::NotPermitted),
            });
        }
        Ok(PollInboxOutcome::Ready)
    }
    async fn next_event(&mut self) -> Result<LocalBusFrame> {
        self.subscription.as_mut().ok_or(Error::Bus)?.next_event().await.map_err(|_| Error::Bus)
    }
}
impl RfdBus {
    async fn request_frame(
        &mut self,
        method: &str,
        frame: LocalBusFrame,
    ) -> std::result::Result<LocalBusFrame, ramflux_sdk::SdkError> {
        // A lagged subscription must not cancel the RPCs needed to apply its queued prefix.
        // Both SDK connections retain their bounded queues; the applied cursor owns replay.
        if method == "bus.subscribe" {
            if self.subscription.is_none() {
                self.subscription = Some(LocalBusClient::connect(&self.socket).await?);
            }
            return self
                .subscription
                .as_ref()
                .ok_or_else(|| ramflux_sdk::SdkError::LocalBus("subscription unavailable".into()))?
                .request_frame_response(frame)
                .await;
        }
        self.client.request_frame_response(frame).await
    }
}
pub(crate) fn classify_transient_poll_code(code: &str) -> Option<&'static str> {
    match code {
        "NetworkingPending" => Some("NetworkingPending"),
        "NoNodeSelected" => Some("NoNodeSelected"),
        "account_command_backpressure" => Some("account_command_backpressure"),
        "InboundPending" => Some("InboundPending"),
        "Busy" => Some("Busy"),
        "Unavailable" => Some("Unavailable"),
        "DeadlineExceeded" => Some("DeadlineExceeded"),
        "queued" => Some("queued"),
        "catch_up" => Some("catch_up"),
        "catch_up_running" => Some("catch_up_running"),
        "host_unreachable" => Some("host_unreachable"),
        _ => None,
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
