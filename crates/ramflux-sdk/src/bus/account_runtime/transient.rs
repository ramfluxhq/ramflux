// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The account actor consumes the host's single bounded transient inbox directly.
#[cfg(test)]
mod tests;
use super::AccountRuntime;
use crate::bus::state::LocalBusDaemonState;
use crate::client::identity_authority::HeadUse;
use crate::gateway::access::GatewaySessionAccess;
use crate::{EphemeralConsumer, EphemeralSource, GatewayInboxEntry, GatewayServerFrame};

fn wall_ms() -> u64 {
    #[cfg(test)]
    if let Some(now) = crate::time::test_clock::frozen() {
        return u64::try_from(now).unwrap_or(0).saturating_mul(1000);
    }
    crate::ephemeral::session::wall_ms()
}

#[derive(Default)]
pub(in crate::bus) struct TransientHost {
    generation: Option<u64>,
    consumer: Option<EphemeralConsumer>,
}

impl TransientHost {
    pub(super) async fn next(&mut self, state: &LocalBusDaemonState, id: &str) -> Option<Vec<u8>> {
        let Some(consumer) = self.consumer.as_mut() else {
            return std::future::pending().await;
        };
        let account = state.accounts.get(id)?;
        consumer
            .next(|envelope| {
                let entry = GatewayInboxEntry {
                    envelope: envelope.clone(),
                    forwarded: false,
                    inbox_seq: 0,
                    target_delivery_id: envelope.target_delivery_id.clone(),
                };
                let device = account
                    .client
                    .authenticated_device_identity(HeadUse::NewAuthorization, &entry)
                    .ok()?;
                let record = account
                    .client
                    .authenticated_sender_record(HeadUse::NewAuthorization, &entry)
                    .ok()?;
                Some(EphemeralSource {
                    device,
                    principal_id: record["principal_id"].as_str()?.into(),
                    signing_public_key: record["signing_public_key"].as_str()?.into(),
                })
            })
            .await
            .map(|(bytes, _gateway_expiry)| bytes)
    }
}

const TRANSIENT_CONSUMER_BUDGET: std::time::Duration = std::time::Duration::from_millis(500);

impl AccountRuntime {
    pub(super) async fn refresh_transient_host(&mut self) {
        let session = self
            .state
            .accounts
            .get(&self.id)
            .and_then(|account| account.live_session_client().ok());
        let generation =
            session.as_ref().map(crate::bus::connection_manager::SessionClient::generation);
        if generation == self.transient.generation {
            return;
        }
        if self.has_waiting_foreground_command() {
            return;
        }
        self.clear_transient_host();
        if let Some(account) = self.state.accounts.get(&self.id) {
            account.client.reset_transient_content();
        }
        let Some(session) = session else {
            self.transient = TransientHost { generation: None, consumer: None };
            return;
        };
        if !session.ephemeral_negotiated() {
            self.transient = TransientHost { generation, consumer: None };
            return;
        }
        let call_deadline = tokio::time::Instant::now() + TRANSIENT_CONSUMER_BUDGET;
        let backstop = call_deadline + std::time::Duration::from_millis(250);
        let mut session = session
            .with_class(crate::bus::connection_manager::CallClass::Priority)
            .with_deadline(call_deadline);
        match tokio::time::timeout_at(backstop, session.take_ephemeral_consumer()).await {
            Ok(Ok(consumer)) => {
                self.transient = TransientHost {
                    generation,
                    consumer: consumer.map(crate::EphemeralConsumer::adopt),
                };
            }
            Ok(Err(_)) | Err(_) => {
                // Leave generation unrecorded so the next idle turn retries without blocking
                // queued foreground commands behind a busy session exchange.
                self.transient = TransientHost { generation: None, consumer: None };
            }
        }
    }

    pub(super) fn apply_transient_frame(&mut self, frame: Option<Vec<u8>>) {
        if let Some(bytes) = frame {
            if let Ok(GatewayServerFrame::Ephemeral { envelope, .. }) =
                ramflux_protocol::parse_i_json(&bytes)
                && let Some(account) = self.state.accounts.get(&self.id)
                && account.connection.as_ref().is_some_and(|handle| {
                    Some(handle.generation()) == self.transient.generation
                        && handle.snapshot().state
                            == crate::bus::connection_manager::NetworkingState::Live
                })
            {
                // The content receiver rechecks current native authority and computes its
                // own lifetime. Peer refusals drop this item and never stop the actor.
                let _ = account.client.receive_transient_content(
                    &envelope,
                    &account.gateway_config.device_id,
                    wall_ms(),
                    tokio::time::Instant::now().into_std(),
                );
            }
            if let Some(consumer) = self.transient.consumer.as_mut() {
                consumer.complete();
            }
        } else {
            self.transient.consumer = None;
            self.clear_transient_host();
        }
        self.publish_transient_updates();
    }

    pub(super) fn clear_transient_host(&self) {
        if let Some(account) = self.state.accounts.get(&self.id) {
            account.client.clear_transient_indicators();
        }
        self.publish_transient_updates();
        if let Some(account) = self.state.accounts.get(&self.id) {
            account.client.reset_transient_content();
        }
    }

    pub(super) fn transient_deadline(&self) -> Option<tokio::time::Instant> {
        self.state
            .accounts
            .get(&self.id)?
            .client
            .next_transient_deadline(wall_ms(), tokio::time::Instant::now().into_std())
            .map(tokio::time::Instant::from_std)
    }

    /// Publishes `device.notifications.cleared` for each in-band clear that reached this account's
    /// session (K12). Transient: a full router slot drops the notice, never the durable events.
    pub(super) fn publish_cleared_updates(&mut self) {
        if self.events.capacity() <= 1 {
            return;
        }
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return;
        };
        if account.notifications_cleared_pending == 0 {
            return;
        }
        let Ok(permit) = self.events.try_reserve() else {
            return;
        };
        let Ok(access) = crate::bus::app_lock_fence::Fences::for_root(&self.state.config.data_root)
            .and_then(|fences| fences.token(Some(&self.id)))
        else {
            return;
        };
        let pending = account.notifications_cleared_pending;
        account.notifications_cleared_pending = 0;
        let events = (0..pending.min(16))
            .map(|_| {
                let mut event = crate::LocalBusFrame::request(
                    "",
                    Some(self.id.clone()),
                    "ramflux.sdk.v1",
                    "device.notifications.cleared",
                    serde_json::json!({}),
                );
                event.kind = crate::LocalBusFrameKind::Event;
                event
            })
            .collect::<Vec<_>>();
        let (accepted, _done) = tokio::sync::oneshot::channel();
        permit.send(crate::bus::events::EventBatch {
            events,
            access: Some(access),
            accepted,
            remote_deleted: None,
        });
    }

    pub(super) fn publish_transient_updates(&self) {
        let Some(account) = self.state.accounts.get(&self.id) else {
            return;
        };
        // Leave one router slot for durable publication. A refused reserve does not
        // drain: the queued update stays and the next loop publishes it.
        if self.events.capacity() <= 1 {
            return;
        }
        let Ok(permit) = self.events.try_reserve() else {
            return;
        };
        let Ok(access) = crate::bus::app_lock_fence::Fences::for_root(&self.state.config.data_root)
            .and_then(|fences| fences.token(Some(&self.id)))
        else {
            return;
        };
        let Ok(updates) = account.client.drain_transient_updates(
            &self.id,
            wall_ms(),
            tokio::time::Instant::now().into_std(),
        ) else {
            return;
        };
        let events = updates
            .into_iter()
            .filter_map(|update| {
                let body = crate::bindings::encode_message_update(&update).ok()?;
                let mut event = crate::LocalBusFrame::request(
                    "",
                    Some(self.id.clone()),
                    "ramflux.sdk.v1",
                    ramflux_protocol::message::TRANSIENT_TOPIC,
                    body,
                );
                event.kind = crate::LocalBusFrameKind::Event;
                event.seq = Some(0);
                Some(event)
            })
            .collect::<Vec<_>>();
        if events.is_empty() {
            return;
        }
        let (accepted, _done) = tokio::sync::oneshot::channel();
        permit.send(crate::bus::events::EventBatch {
            events,
            access: Some(access),
            accepted,
            remote_deleted: None,
        });
    }
}
