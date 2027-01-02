// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! A generation-fenced client capability; it never owns or reads a gateway stream.

use super::{CallClass, ConnectionHandle, SessionMetadata};
use crate::gateway::access::{GatewayCallFuture, GatewayPushAccess, GatewaySessionAccess};
use crate::gateway::protocol::GatewayDeviceClass;
use crate::prelude::*;
use tokio::time::Instant;

pub(crate) struct SessionClient {
    ephemeral_negotiated: bool,
    pub config: GatewaySessionConfig,
    session: GatewaySessionState,
    handle: ConnectionHandle,
    generation: u64,
    deadline: Instant,
    class: CallClass,
}

impl SessionClient {
    pub(crate) fn new(
        handle: ConnectionHandle,
        metadata: SessionMetadata,
        deadline: Instant,
    ) -> Self {
        Self {
            ephemeral_negotiated: metadata.ephemeral_negotiated,
            config: metadata.config,
            session: metadata.session,
            generation: metadata.generation,
            handle,
            deadline,
            class: CallClass::Bulk,
        }
    }
    /// Run every call of this capability in `class`. A client is bulk unless its owner says
    /// the work cannot wait behind bulk traffic (a receipt that needs group material).
    #[must_use]
    pub(crate) fn with_class(mut self, class: CallClass) -> Self {
        self.class = class;
        self
    }
    /// Override the caller deadline carried on subsequent host exchanges.
    #[must_use]
    pub(crate) fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = deadline;
        self
    }
    fn call_generation<T, F>(
        &self,
        operation: F,
        deadline: Instant,
        generation: u64,
    ) -> impl std::future::Future<Output = Result<T, SdkError>> + '_
    where
        T: Send + 'static,
        F: for<'a> FnOnce(
                &'a mut crate::gateway::GatewaySessionEngine,
            ) -> super::SessionFuture<'a, T>
            + Send
            + 'static,
    {
        self.handle.call_class_generation(operation, deadline, generation, self.class, None)
    }
    #[cfg(test)]
    pub(crate) async fn test_update_resume(
        &mut self,
        session: &str,
        token: &str,
    ) -> Result<(), SdkError> {
        let session = session.to_owned();
        let token = token.to_owned();
        self.config = self
            .handle
            .call_generation(
                move |engine| {
                    Box::pin(async move {
                        engine.config.previous_session_id = Some(session);
                        engine.config.resume_token = Some(token);
                        Ok(engine.config.clone())
                    })
                },
                self.deadline,
                self.generation,
            )
            .await?;
        Ok(())
    }
    /// Submits through the host and separates a certain gateway refusal (inner `Err`) from
    /// every uncertain failure (outer `Err`).
    pub(crate) fn submit_envelope_classified(
        &mut self,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, Result<GatewayInboxEntry, crate::gateway::session_push::SubmitRefusal>>
    {
        Box::pin(self.call_generation(
            move |engine| {
                Box::pin(async move { engine.submit_envelope_classified(envelope).await })
            },
            self.deadline,
            self.generation,
        ))
    }
    /// Submits an envelope using a fresh per-attempt deadline and frame budget.
    pub(crate) fn submit_envelope_with_budget(
        &mut self,
        envelope: ramflux_protocol::Envelope,
        target_node: Option<String>,
        budget: std::time::Duration,
    ) -> GatewayCallFuture<'_, GatewayInboxEntry> {
        struct FrameBudgetGuard<'a> {
            engine: &'a mut crate::gateway::GatewaySessionEngine,
            saved: std::time::Duration,
        }
        impl Drop for FrameBudgetGuard<'_> {
            fn drop(&mut self) {
                self.engine.frame_timeout = self.saved;
            }
        }
        let deadline = Instant::now() + budget;
        Box::pin(self.handle.call_class_generation(
            move |engine| {
                Box::pin(async move {
                    let saved = engine.frame_timeout;
                    if budget > saved {
                        engine.frame_timeout = budget;
                    }
                    let guard = FrameBudgetGuard { engine, saved };
                    let mut extras = crate::gateway::engine::CallSubmitExtras::from_intent(None);
                    extras.target_node = target_node;
                    match guard
                        .engine
                        .submit_envelope_classified_with_intent(envelope, extras)
                        .await?
                    {
                        Ok(entry) => Ok(entry),
                        Err(refusal) => Err(crate::SdkError::GatewaySessionRejected(
                            refusal.reason().to_owned(),
                        )),
                    }
                })
            },
            deadline,
            self.generation,
            self.class,
            Some(budget),
        ))
    }
    #[cfg(test)]
    pub(crate) fn submit_correlated_call(
        &mut self,
        envelope: ramflux_protocol::Envelope,
        extras: crate::gateway::engine::CallSubmitExtras,
    ) -> GatewayCallFuture<'_, crate::gateway::call_resolution::CallSubmitOutcome> {
        let deadline = self.deadline;
        Box::pin(self.call_generation(
            move |engine| {
                Box::pin(
                    async move { engine.submit_correlated_call(envelope, extras, deadline).await },
                )
            },
            self.deadline,
            self.generation,
        ))
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// One attachment-plane call through the host. The reply echoes the request id.
    pub(crate) fn attachment_call(
        &mut self,
        request: ramflux_protocol::attachment_wire::AttachmentFrame,
    ) -> GatewayCallFuture<'_, ramflux_protocol::attachment_wire::AttachmentReplyFrame> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.attachment_call(request).await }),
            self.deadline,
            self.generation,
        ))
    }
}

impl crate::gateway::access::ClassifiedSubmit for SessionClient {
    fn submit_classified(
        &mut self,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, Result<GatewayInboxEntry, crate::gateway::session_push::SubmitRefusal>>
    {
        self.submit_envelope_classified(envelope)
    }

    fn submit_classified_to(
        &mut self,
        envelope: ramflux_protocol::Envelope,
        target_node: Option<String>,
    ) -> GatewayCallFuture<'_, Result<GatewayInboxEntry, crate::gateway::session_push::SubmitRefusal>>
    {
        Box::pin(self.call_generation(
            move |engine| {
                Box::pin(async move {
                    engine.submit_envelope_classified_to(envelope, target_node).await
                })
            },
            self.deadline,
            self.generation,
        ))
    }
}

#[allow(private_interfaces)]
impl GatewaySessionAccess for SessionClient {
    fn config(&self) -> &GatewaySessionConfig {
        &self.config
    }
    fn session(&self) -> &GatewaySessionState {
        &self.session
    }
    fn ephemeral_negotiated(&self) -> bool {
        self.ephemeral_negotiated
    }
    fn heartbeat(&mut self) -> GatewayCallFuture<'_, ()> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.heartbeat().await }),
            self.deadline,
            self.generation,
        ))
    }
    fn submit_envelope(
        &mut self,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, GatewayInboxEntry> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.submit_envelope(envelope).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn submit_envelope_with_cost(
        &mut self,
        envelope: ramflux_protocol::Envelope,
        send_cost: Option<ramflux_protocol::send_cost::SendCost>,
        target_node: Option<String>,
    ) -> GatewayCallFuture<'_, GatewayInboxEntry> {
        Box::pin(self.call_generation(
            move |engine| {
                Box::pin(async move {
                    let mut extras = crate::gateway::engine::CallSubmitExtras::from_intent(None);
                    extras.send_cost = send_cost;
                    extras.target_node = target_node;
                    match engine.submit_envelope_classified_with_intent(envelope, extras).await? {
                        Ok(entry) => Ok(entry),
                        Err(refusal) => Err(crate::SdkError::GatewaySessionRejected(
                            refusal.reason().to_owned(),
                        )),
                    }
                })
            },
            self.deadline,
            self.generation,
        ))
    }
    fn submit_ephemeral(
        &mut self,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, crate::ephemeral::EphemeralSendOutcome> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.submit_ephemeral(envelope).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn take_ephemeral_consumer(
        &mut self,
    ) -> GatewayCallFuture<'_, Option<crate::ephemeral::EphemeralConsumer>> {
        const EPHEMERAL_CONSUMER_BUDGET: std::time::Duration =
            std::time::Duration::from_millis(500);
        const EPHEMERAL_CONSUMER_BACKSTOP: std::time::Duration =
            std::time::Duration::from_millis(250);
        let call_deadline = (Instant::now() + EPHEMERAL_CONSUMER_BUDGET).min(self.deadline);
        let backstop = call_deadline + EPHEMERAL_CONSUMER_BACKSTOP;
        let generation = self.generation;
        let handle = self.handle.clone();
        Box::pin(async move {
            let call = handle.call_class_generation(
                move |engine| Box::pin(async move { Ok(engine.take_ephemeral_consumer()) }),
                call_deadline,
                generation,
                CallClass::Priority,
                None,
            );
            match tokio::time::timeout_at(backstop, call).await {
                Ok(Ok(consumer)) => Ok(consumer.map(crate::EphemeralConsumer::adopt)),
                Ok(Err(error)) => Err(error),
                Err(_) => Err(SdkError::NetworkingPending),
            }
        })
    }
    fn own_device_fanout(
        &mut self,
        principal_id: impl Into<String>,
        source_device_id: impl Into<String>,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, GatewayOwnDeviceFanoutResponse> {
        let principal_id = principal_id.into();
        let source_device_id = source_device_id.into();
        Box::pin(self.call_generation(
            move |engine| {
                Box::pin(async move {
                    engine.own_device_fanout(principal_id, source_device_id, envelope).await
                })
            },
            self.deadline,
            self.generation,
        ))
    }
    fn ack(&mut self, ack: ramflux_protocol::Ack) -> GatewayCallFuture<'_, GatewayCursor> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.ack(ack).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn cursor(&mut self) -> GatewayCallFuture<'_, Option<GatewayCursor>> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.cursor().await }),
            self.deadline,
            self.generation,
        ))
    }
    fn resume_after(
        &mut self,
        after_inbox_seq: u64,
        limit: usize,
    ) -> GatewayCallFuture<'_, Vec<GatewayInboxEntry>> {
        Box::pin(self.call_generation(
            move |engine| {
                Box::pin(
                    async move { engine.resume_authoritative_after(after_inbox_seq, limit).await },
                )
            },
            self.deadline,
            self.generation,
        ))
    }
    fn register_identity(
        &mut self,
        request: SdkIdentityRegisterRequest,
    ) -> GatewayCallFuture<'_, SdkIdentityRegistrationResponse> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.register_identity(request).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn publish_prekey_bundle<'a>(
        &'a mut self,
        device_id: &'a str,
        bundle: &'a ramflux_crypto::PrekeyBundle,
    ) -> GatewayCallFuture<'a, SdkPrekeyResponse> {
        let device_id = device_id.to_owned();
        let bundle = bundle.clone();
        Box::pin(self.call_generation(
            move |engine| {
                Box::pin(async move { engine.publish_prekey_bundle(&device_id, &bundle).await })
            },
            self.deadline,
            self.generation,
        ))
    }
    fn fetch_principal_manifest<'a>(
        &'a mut self,
        principal: &'a str,
    ) -> GatewayCallFuture<'a, Option<SdkDeviceManifestResponse>> {
        let principal = principal.to_owned();
        Box::pin(self.call_generation(
            move |engine| {
                Box::pin(async move { engine.fetch_principal_manifest(&principal).await })
            },
            self.deadline,
            self.generation,
        ))
    }
    fn fetch_prekey_bundle<'a>(
        &'a mut self,
        device_id: &'a str,
    ) -> GatewayCallFuture<'a, SdkPrekeyResponse> {
        let device_id = device_id.to_owned();
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.fetch_prekey_bundle(&device_id).await }),
            self.deadline,
            self.generation,
        ))
    }

    fn issue_relay_token_v3(
        &mut self,
        body: SdkRelayTokenV3IssueBody,
    ) -> GatewayCallFuture<'_, ramflux_protocol::RelayTokenV3> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.issue_relay_token_v3(body).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn voice_lease(
        &mut self,
        body: ramflux_protocol::VoiceLeaseRequest,
    ) -> GatewayCallFuture<'_, ramflux_protocol::VoiceLeaseResponse> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.voice_lease(body).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn turn_credentials(&mut self) -> GatewayCallFuture<'_, ramflux_protocol::TurnCredentials> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.turn_credentials().await }),
            self.deadline,
            self.generation,
        ))
    }
    fn set_push_route(
        &mut self,
        route: Option<GatewayPushRouteRegistration>,
    ) -> GatewayCallFuture<'_, Option<u64>> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.set_push_route(route).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn test_push_route(&mut self, route_tag: String) -> GatewayCallFuture<'_, ()> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.test_push_route(route_tag).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn send_device_policy(
        &mut self,
        device_class: GatewayDeviceClass,
        muted: bool,
    ) -> GatewayCallFuture<'_, ()> {
        Box::pin(self.call_generation(
            move |engine| {
                Box::pin(async move { engine.send_device_policy(device_class, muted).await })
            },
            self.deadline,
            self.generation,
        ))
    }
    fn send_activity(&mut self) -> GatewayCallFuture<'_, ()> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.send_activity().await }),
            self.deadline,
            self.generation,
        ))
    }
    fn send_notifications_cleared(&mut self) -> GatewayCallFuture<'_, ()> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.send_notifications_cleared().await }),
            self.deadline,
            self.generation,
        ))
    }
    fn register_push_route(&mut self) -> GatewayCallFuture<'_, Option<String>> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.register_push_route().await }),
            self.deadline,
            self.generation,
        ))
    }
    fn close<'a>(&'a mut self, reason: &'a str) -> GatewayCallFuture<'a, ()> {
        let reason = reason.to_owned();
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.close(&reason).await }),
            self.deadline,
            self.generation,
        ))
    }
}

impl crate::gateway::access::MlsFrameAccess for SessionClient {
    fn publish_key_packages(
        &mut self,
        request: crate::mls::key_packages::KeyPackagePublishRequest,
    ) -> GatewayCallFuture<'_, crate::mls::key_packages::KeyPackagePublishOutcome> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.publish_key_packages(request).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn key_package_status(
        &mut self,
    ) -> GatewayCallFuture<'_, crate::mls::key_packages::KeyPackageStatusResponse> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.key_package_status().await }),
            self.deadline,
            self.generation,
        ))
    }
    fn fetch_key_packages<'a>(
        &'a mut self,
        anchor: &'a str,
    ) -> GatewayCallFuture<'a, crate::mls::key_packages::KeyPackageFetchResponse> {
        let anchor = anchor.to_owned();
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.fetch_key_packages(&anchor).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn dm_order(
        &mut self,
        request: crate::mls::order::DmOrderOp,
        orderer_node: Option<String>,
    ) -> GatewayCallFuture<'_, crate::mls::order::DmOrderReply> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.dm_order(request, orderer_node).await }),
            self.deadline,
            self.generation,
        ))
    }
}

impl GatewayPushAccess for SessionClient {
    fn resume_page(
        &mut self,
        after_inbox_seq: u64,
        limit: usize,
    ) -> GatewayCallFuture<'_, crate::gateway::push_resume::PageReply> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.resume_page(after_inbox_seq, limit).await }),
            self.deadline,
            self.generation,
        ))
    }
    fn fetch_entry(
        &mut self,
        seq: u64,
    ) -> GatewayCallFuture<'_, crate::gateway::push_point::PointReply> {
        Box::pin(self.call_generation(
            move |engine| Box::pin(async move { engine.fetch_entry(seq).await }),
            self.deadline,
            self.generation,
        ))
    }
}
