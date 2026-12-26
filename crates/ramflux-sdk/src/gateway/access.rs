// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Session capabilities shared by direct SDK engines and daemon-managed clients.

use crate::gateway::protocol::GatewayDeviceClass;
use crate::prelude::*;
use std::{future::Future, pin::Pin};

/// One bounded session exchange, whose storage effects remain owned by its caller.
pub type GatewayCallFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SdkError>> + Send + 'a>>;

mod sealed {
    use super::{GatewayCallFuture, GatewayInboxEntry};
    use crate::gateway::session_push::SubmitRefusal;

    /// Submit that separates a certain gateway refusal (inner `Err`) from every uncertain failure
    /// (outer `Err`). Sealed: only the engine and the account's session client implement it.
    // The refusal type is crate-private; the trait is sealed and unreachable outside the crate.
    #[allow(private_interfaces)]
    pub trait ClassifiedSubmit: Send {
        /// # Errors
        /// Returns an error when the exchange fails after or while writing (uncertain).
        fn submit_classified(
            &mut self,
            envelope: ramflux_protocol::Envelope,
        ) -> GatewayCallFuture<'_, Result<GatewayInboxEntry, SubmitRefusal>>;

        /// Like [`Self::submit_classified`], with the recipient home on the submit.
        ///
        /// # Errors
        /// Returns an error when the exchange fails after or while writing (uncertain).
        fn submit_classified_to(
            &mut self,
            envelope: ramflux_protocol::Envelope,
            target_node: Option<String>,
        ) -> GatewayCallFuture<'_, Result<GatewayInboxEntry, SubmitRefusal>>;
    }
}
pub(crate) use sealed::ClassifiedSubmit;

#[allow(private_interfaces)]
impl ClassifiedSubmit for GatewaySessionEngine {
    fn submit_classified(
        &mut self,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, Result<GatewayInboxEntry, crate::gateway::session_push::SubmitRefusal>>
    {
        Box::pin(self.submit_envelope_classified(envelope))
    }

    fn submit_classified_to(
        &mut self,
        envelope: ramflux_protocol::Envelope,
        target_node: Option<String>,
    ) -> GatewayCallFuture<'_, Result<GatewayInboxEntry, crate::gateway::session_push::SubmitRefusal>>
    {
        Box::pin(self.submit_envelope_classified_to(envelope, target_node))
    }
}

/// Gateway capabilities usable with a direct engine or an account's resident session host.
// The sealed `ClassifiedSubmit` supertrait is crate-private by design: every implementor is
// already classified, so callers that need it add no bound of their own.
#[allow(private_bounds, private_interfaces)]
pub trait GatewaySessionAccess: Send + sealed::ClassifiedSubmit + MlsFrameAccess {
    /// Returns the caller's immutable connection coordinates and signing context.
    fn config(&self) -> &GatewaySessionConfig;
    /// Complete config for sealing. A live session already carries the device branch
    /// and source identity; this does not refill a stored account config.
    ///
    /// # Errors
    /// The session config has no device branch or no source identity.
    fn sealing_config(&self) -> Result<crate::SealingConfig, SdkError> {
        crate::SealingConfig::from_live_session(self.config())
    }
    /// Returns the authenticated session metadata captured for this caller's generation.
    fn session(&self) -> &GatewaySessionState;
    /// True only when this session generation received the required transient echo.
    /// Implementations without a negotiated transient port refuse before sealing.
    fn ephemeral_negotiated(&self) -> bool {
        false
    }

    /// Returns the authenticated mailbox target.
    fn target_delivery_id(&self) -> &str {
        &self.config().target_delivery_id
    }
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn heartbeat(&mut self) -> GatewayCallFuture<'_, ()>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn submit_envelope(
        &mut self,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, GatewayInboxEntry>;
    /// Submits an envelope with optional sender work beside it.
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn submit_envelope_with_cost(
        &mut self,
        envelope: ramflux_protocol::Envelope,
        send_cost: Option<ramflux_protocol::send_cost::SendCost>,
        target_node: Option<String>,
    ) -> GatewayCallFuture<'_, GatewayInboxEntry> {
        if send_cost.is_some() || target_node.is_some() {
            return Box::pin(async {
                Err(SdkError::LocalBusRefused {
                    code: "send_cost_transport_unsupported".into(),
                    message: "session cannot carry addressed sender work".into(),
                    body: Box::new(
                        serde_json::json!({"reason_code":"send_cost_transport_unsupported"}),
                    ),
                })
            });
        }
        self.submit_envelope(envelope)
    }
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn submit_ephemeral(
        &mut self,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, crate::ephemeral::EphemeralSendOutcome>;
    /// Take the generation-owned transient consumer once.
    /// # Errors
    /// Returns an error if the generation retired before admission.
    fn take_ephemeral_consumer(
        &mut self,
    ) -> GatewayCallFuture<'_, Option<crate::ephemeral::EphemeralConsumer>>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn own_device_fanout(
        &mut self,
        principal_id: impl Into<String>,
        source_device_id: impl Into<String>,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, GatewayOwnDeviceFanoutResponse>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn ack(&mut self, ack: ramflux_protocol::Ack) -> GatewayCallFuture<'_, GatewayCursor>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn cursor(&mut self) -> GatewayCallFuture<'_, Option<GatewayCursor>>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn resume_after(
        &mut self,
        after_inbox_seq: u64,
        limit: usize,
    ) -> GatewayCallFuture<'_, Vec<GatewayInboxEntry>>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn register_identity(
        &mut self,
        request: SdkIdentityRegisterRequest,
    ) -> GatewayCallFuture<'_, SdkIdentityRegistrationResponse>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn publish_prekey_bundle<'a>(
        &'a mut self,
        device_id: &'a str,
        bundle: &'a ramflux_crypto::PrekeyBundle,
    ) -> GatewayCallFuture<'a, SdkPrekeyResponse>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn fetch_principal_manifest<'a>(
        &'a mut self,
        principal: &'a str,
    ) -> GatewayCallFuture<'a, Option<SdkDeviceManifestResponse>>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn fetch_prekey_bundle<'a>(
        &'a mut self,
        device_id: &'a str,
    ) -> GatewayCallFuture<'a, SdkPrekeyResponse>;

    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn issue_relay_token_v3(
        &mut self,
        body: SdkRelayTokenV3IssueBody,
    ) -> GatewayCallFuture<'_, ramflux_protocol::RelayTokenV3>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn voice_lease(
        &mut self,
        body: ramflux_protocol::VoiceLeaseRequest,
    ) -> GatewayCallFuture<'_, ramflux_protocol::VoiceLeaseResponse>;
    /// Fetches reusable TURN REST credentials. The account comes from the live session.
    ///
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn turn_credentials(&mut self) -> GatewayCallFuture<'_, ramflux_protocol::TurnCredentials>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn set_push_route(
        &mut self,
        route: Option<GatewayPushRouteRegistration>,
    ) -> GatewayCallFuture<'_, Option<u64>>;
    /// # Errors
    /// Returns an error if the session exchange fails or the node refuses the test.
    fn test_push_route(&mut self, route_tag: String) -> GatewayCallFuture<'_, ()>;
    /// # Errors
    /// Returns an error if the frame cannot be written.
    fn send_device_policy(
        &mut self,
        device_class: GatewayDeviceClass,
        muted: bool,
    ) -> GatewayCallFuture<'_, ()>;
    /// # Errors
    /// Returns an error if the frame cannot be written.
    fn send_activity(&mut self) -> GatewayCallFuture<'_, ()>;
    /// # Errors
    /// Returns an error if the frame cannot be written.
    fn send_notifications_cleared(&mut self) -> GatewayCallFuture<'_, ()>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn register_push_route(&mut self) -> GatewayCallFuture<'_, Option<String>>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn close<'a>(&'a mut self, reason: &'a str) -> GatewayCallFuture<'a, ()>;
}

/// Crate-private MLS DM frames (`KeyPackage` publication and fetch, `dm_order`). Kept off the
/// public session trait: the daemon-managed session client gets them when a caller needs them.
pub(crate) trait MlsFrameAccess {
    /// # Errors
    /// The exchange fails; an unwired node answers with the typed not-yet-available error.
    fn publish_key_packages(
        &mut self,
        request: crate::mls::key_packages::KeyPackagePublishRequest,
    ) -> GatewayCallFuture<'_, crate::mls::key_packages::KeyPackagePublishOutcome>;
    /// # Errors
    /// The exchange fails; an unwired node answers with the typed not-yet-available error.
    fn key_package_status(
        &mut self,
    ) -> GatewayCallFuture<'_, crate::mls::key_packages::KeyPackageStatusResponse>;
    /// # Errors
    /// The exchange fails; an unwired node answers with the typed not-yet-available error.
    fn fetch_key_packages<'a>(
        &'a mut self,
        anchor: &'a str,
    ) -> GatewayCallFuture<'a, crate::mls::key_packages::KeyPackageFetchResponse>;
    /// # Errors
    /// The exchange fails; an unwired node answers with the typed not-yet-available error.
    /// `orderer_node` is the home of the group's orderer anchor; `None` is the own node.
    fn dm_order(
        &mut self,
        request: crate::mls::order::DmOrderOp,
        orderer_node: Option<String>,
    ) -> GatewayCallFuture<'_, crate::mls::order::DmOrderReply>;
}

#[allow(private_interfaces)]
impl MlsFrameAccess for GatewaySessionEngine {
    fn publish_key_packages(
        &mut self,
        request: crate::mls::key_packages::KeyPackagePublishRequest,
    ) -> GatewayCallFuture<'_, crate::mls::key_packages::KeyPackagePublishOutcome> {
        Box::pin(GatewaySessionEngine::publish_key_packages(self, request))
    }
    fn key_package_status(
        &mut self,
    ) -> GatewayCallFuture<'_, crate::mls::key_packages::KeyPackageStatusResponse> {
        Box::pin(GatewaySessionEngine::key_package_status(self))
    }
    fn fetch_key_packages<'a>(
        &'a mut self,
        anchor: &'a str,
    ) -> GatewayCallFuture<'a, crate::mls::key_packages::KeyPackageFetchResponse> {
        Box::pin(GatewaySessionEngine::fetch_key_packages(self, anchor))
    }
    fn dm_order(
        &mut self,
        request: crate::mls::order::DmOrderOp,
        orderer_node: Option<String>,
    ) -> GatewayCallFuture<'_, crate::mls::order::DmOrderReply> {
        Box::pin(GatewaySessionEngine::dm_order(self, request, orderer_node))
    }
}

/// Crate-private Push catch-up: `resume_page` / `fetch_entry` stay off the public trait.
pub(crate) trait GatewayPushAccess: GatewaySessionAccess {
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn resume_page(
        &mut self,
        after_inbox_seq: u64,
        limit: usize,
    ) -> GatewayCallFuture<'_, crate::gateway::push_resume::PageReply>;
    /// # Errors
    /// Returns an error if the session exchange is refused, cancelled, or expires.
    fn fetch_entry(
        &mut self,
        seq: u64,
    ) -> GatewayCallFuture<'_, crate::gateway::push_point::PointReply>;
}

#[allow(private_interfaces)]
impl GatewaySessionAccess for GatewaySessionEngine {
    fn config(&self) -> &GatewaySessionConfig {
        &self.config
    }
    fn session(&self) -> &GatewaySessionState {
        self.session()
    }
    fn ephemeral_negotiated(&self) -> bool {
        self.ephemeral_negotiated
    }
    fn heartbeat(&mut self) -> GatewayCallFuture<'_, ()> {
        Box::pin(GatewaySessionEngine::heartbeat(self))
    }
    fn submit_envelope(
        &mut self,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, GatewayInboxEntry> {
        Box::pin(GatewaySessionEngine::submit_envelope(self, envelope))
    }
    fn submit_envelope_with_cost(
        &mut self,
        envelope: ramflux_protocol::Envelope,
        send_cost: Option<ramflux_protocol::send_cost::SendCost>,
        target_node: Option<String>,
    ) -> GatewayCallFuture<'_, GatewayInboxEntry> {
        Box::pin(async move {
            let mut extras = super::engine::CallSubmitExtras::from_intent(None);
            extras.send_cost = send_cost;
            extras.target_node = target_node;
            match self.submit_envelope_classified_with_intent(envelope, extras).await? {
                Ok(entry) => Ok(entry),
                Err(refusal) => Err(SdkError::GatewaySessionRejected(refusal.reason().to_owned())),
            }
        })
    }
    fn submit_ephemeral(
        &mut self,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, crate::ephemeral::EphemeralSendOutcome> {
        Box::pin(GatewaySessionEngine::submit_ephemeral(self, envelope))
    }
    fn take_ephemeral_consumer(
        &mut self,
    ) -> GatewayCallFuture<'_, Option<crate::ephemeral::EphemeralConsumer>> {
        Box::pin(async move { Ok(GatewaySessionEngine::take_ephemeral_consumer(self)) })
    }
    fn own_device_fanout(
        &mut self,
        principal_id: impl Into<String>,
        source_device_id: impl Into<String>,
        envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, GatewayOwnDeviceFanoutResponse> {
        let principal_id = principal_id.into();
        let source_device_id = source_device_id.into();
        Box::pin(GatewaySessionEngine::own_device_fanout(
            self,
            principal_id,
            source_device_id,
            envelope,
        ))
    }
    fn ack(&mut self, ack: ramflux_protocol::Ack) -> GatewayCallFuture<'_, GatewayCursor> {
        Box::pin(GatewaySessionEngine::ack(self, ack))
    }
    fn cursor(&mut self) -> GatewayCallFuture<'_, Option<GatewayCursor>> {
        Box::pin(GatewaySessionEngine::cursor(self))
    }
    fn resume_after(
        &mut self,
        after_inbox_seq: u64,
        limit: usize,
    ) -> GatewayCallFuture<'_, Vec<GatewayInboxEntry>> {
        Box::pin(GatewaySessionEngine::resume_after(self, after_inbox_seq, limit))
    }
    fn register_identity(
        &mut self,
        request: SdkIdentityRegisterRequest,
    ) -> GatewayCallFuture<'_, SdkIdentityRegistrationResponse> {
        Box::pin(GatewaySessionEngine::register_identity(self, request))
    }
    fn publish_prekey_bundle<'a>(
        &'a mut self,
        device_id: &'a str,
        bundle: &'a ramflux_crypto::PrekeyBundle,
    ) -> GatewayCallFuture<'a, SdkPrekeyResponse> {
        Box::pin(GatewaySessionEngine::publish_prekey_bundle(self, device_id, bundle))
    }
    fn fetch_principal_manifest<'a>(
        &'a mut self,
        principal: &'a str,
    ) -> GatewayCallFuture<'a, Option<SdkDeviceManifestResponse>> {
        Box::pin(GatewaySessionEngine::fetch_principal_manifest(self, principal))
    }
    fn fetch_prekey_bundle<'a>(
        &'a mut self,
        device_id: &'a str,
    ) -> GatewayCallFuture<'a, SdkPrekeyResponse> {
        Box::pin(GatewaySessionEngine::fetch_prekey_bundle(self, device_id))
    }

    fn issue_relay_token_v3(
        &mut self,
        body: SdkRelayTokenV3IssueBody,
    ) -> GatewayCallFuture<'_, ramflux_protocol::RelayTokenV3> {
        Box::pin(GatewaySessionEngine::issue_relay_token_v3(self, body))
    }
    fn voice_lease(
        &mut self,
        body: ramflux_protocol::VoiceLeaseRequest,
    ) -> GatewayCallFuture<'_, ramflux_protocol::VoiceLeaseResponse> {
        Box::pin(GatewaySessionEngine::voice_lease(self, body))
    }
    fn turn_credentials(&mut self) -> GatewayCallFuture<'_, ramflux_protocol::TurnCredentials> {
        Box::pin(GatewaySessionEngine::turn_credentials(self))
    }
    fn set_push_route(
        &mut self,
        route: Option<GatewayPushRouteRegistration>,
    ) -> GatewayCallFuture<'_, Option<u64>> {
        Box::pin(GatewaySessionEngine::set_push_route(self, route))
    }
    fn test_push_route(&mut self, route_tag: String) -> GatewayCallFuture<'_, ()> {
        Box::pin(GatewaySessionEngine::test_push_route(self, route_tag))
    }
    fn send_device_policy(
        &mut self,
        device_class: GatewayDeviceClass,
        muted: bool,
    ) -> GatewayCallFuture<'_, ()> {
        Box::pin(GatewaySessionEngine::send_device_policy(self, device_class, muted))
    }
    fn send_activity(&mut self) -> GatewayCallFuture<'_, ()> {
        Box::pin(GatewaySessionEngine::send_activity(self))
    }
    fn send_notifications_cleared(&mut self) -> GatewayCallFuture<'_, ()> {
        Box::pin(GatewaySessionEngine::send_notifications_cleared(self))
    }
    fn register_push_route(&mut self) -> GatewayCallFuture<'_, Option<String>> {
        Box::pin(GatewaySessionEngine::register_push_route(self))
    }
    fn close<'a>(&'a mut self, reason: &'a str) -> GatewayCallFuture<'a, ()> {
        Box::pin(GatewaySessionEngine::close(self, reason))
    }
}

impl GatewayPushAccess for GatewaySessionEngine {
    fn resume_page(
        &mut self,
        after_inbox_seq: u64,
        limit: usize,
    ) -> GatewayCallFuture<'_, crate::gateway::push_resume::PageReply> {
        Box::pin(GatewaySessionEngine::resume_page(self, after_inbox_seq, limit))
    }
    fn fetch_entry(
        &mut self,
        seq: u64,
    ) -> GatewayCallFuture<'_, crate::gateway::push_point::PointReply> {
        Box::pin(GatewaySessionEngine::fetch_entry(self, seq))
    }
}

#[cfg(test)]
fn unused<'a, T: Send + 'a>(name: &'static str) -> GatewayCallFuture<'a, T> {
    Box::pin(async move { Err(SdkError::LocalBus(name.into())) })
}

/// Counts `resume_after` and `ack` so an Activated legacy path can prove it never touched the wire.
#[cfg(test)]
pub(crate) struct CountingGateway {
    config: GatewaySessionConfig,
    session: GatewaySessionState,
    pub resumes: u32,
    pub acks: u32,
    pub page_entries: Vec<crate::gateway::session_push::PageEntryRecord>,
    pub page_losses: Vec<crate::gateway::session_push::KnownLoss>,
    pub dm_order_reply: Option<crate::mls::order::DmOrderReply>,
}

#[cfg(test)]
impl CountingGateway {
    pub(crate) fn new(config: GatewaySessionConfig) -> Self {
        Self {
            config,
            session: GatewaySessionState {
                call_session_generation: None,
                session_id: "counting".into(),
                gateway_id: "counting".into(),
                resume_token: "counting".into(),
                resume_window_seconds: 1,
                accepted_inbox_seq: 0,
            },
            resumes: 0,
            acks: 0,
            page_entries: Vec::new(),
            page_losses: Vec::new(),
            dm_order_reply: None,
        }
    }
}

#[cfg(test)]
impl ClassifiedSubmit for CountingGateway {
    fn submit_classified(
        &mut self,
        _envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, Result<GatewayInboxEntry, crate::gateway::session_push::SubmitRefusal>>
    {
        unused("submit_classified")
    }

    fn submit_classified_to(
        &mut self,
        _envelope: ramflux_protocol::Envelope,
        _target_node: Option<String>,
    ) -> GatewayCallFuture<'_, Result<GatewayInboxEntry, crate::gateway::session_push::SubmitRefusal>>
    {
        unused("submit_classified_to")
    }
}

#[cfg(test)]
impl MlsFrameAccess for CountingGateway {
    fn publish_key_packages(
        &mut self,
        _: crate::mls::key_packages::KeyPackagePublishRequest,
    ) -> GatewayCallFuture<'_, crate::mls::key_packages::KeyPackagePublishOutcome> {
        unused("publish_key_packages")
    }
    fn key_package_status(
        &mut self,
    ) -> GatewayCallFuture<'_, crate::mls::key_packages::KeyPackageStatusResponse> {
        unused("key_package_status")
    }
    fn fetch_key_packages<'a>(
        &'a mut self,
        _: &'a str,
    ) -> GatewayCallFuture<'a, crate::mls::key_packages::KeyPackageFetchResponse> {
        unused("fetch_key_packages")
    }
    fn dm_order(
        &mut self,
        _: crate::mls::order::DmOrderOp,
        _: Option<String>,
    ) -> GatewayCallFuture<'_, crate::mls::order::DmOrderReply> {
        if let Some(reply) = self.dm_order_reply.clone() {
            return Box::pin(async move { Ok(reply) });
        }
        unused("dm_order")
    }
}

#[cfg(test)]
#[allow(private_interfaces)]
impl GatewaySessionAccess for CountingGateway {
    fn config(&self) -> &GatewaySessionConfig {
        &self.config
    }
    fn session(&self) -> &GatewaySessionState {
        &self.session
    }
    fn heartbeat(&mut self) -> GatewayCallFuture<'_, ()> {
        unused("heartbeat")
    }
    fn submit_envelope(
        &mut self,
        _envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, GatewayInboxEntry> {
        unused("submit_envelope")
    }
    fn submit_ephemeral(
        &mut self,
        _envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, crate::ephemeral::EphemeralSendOutcome> {
        unused("submit_ephemeral")
    }
    fn take_ephemeral_consumer(
        &mut self,
    ) -> GatewayCallFuture<'_, Option<crate::ephemeral::EphemeralConsumer>> {
        unused("take_ephemeral_consumer")
    }
    fn own_device_fanout(
        &mut self,
        _principal_id: impl Into<String>,
        _source_device_id: impl Into<String>,
        _envelope: ramflux_protocol::Envelope,
    ) -> GatewayCallFuture<'_, GatewayOwnDeviceFanoutResponse> {
        unused("own_device_fanout")
    }
    fn ack(&mut self, _ack: ramflux_protocol::Ack) -> GatewayCallFuture<'_, GatewayCursor> {
        self.acks += 1;
        let target = self.config.target_delivery_id.clone();
        Box::pin(async move {
            Ok(GatewayCursor {
                target_delivery_id: target,
                inbox_seq: 1,
                last_envelope_id: None,
                acked_envelope_ids: Vec::new(),
                nacked_envelope_ids: std::collections::BTreeMap::new(),
            })
        })
    }
    fn cursor(&mut self) -> GatewayCallFuture<'_, Option<GatewayCursor>> {
        unused("cursor")
    }
    fn resume_after(
        &mut self,
        _after_inbox_seq: u64,
        _limit: usize,
    ) -> GatewayCallFuture<'_, Vec<GatewayInboxEntry>> {
        self.resumes += 1;
        Box::pin(async move { Ok(Vec::new()) })
    }
    fn register_identity(
        &mut self,
        _request: SdkIdentityRegisterRequest,
    ) -> GatewayCallFuture<'_, SdkIdentityRegistrationResponse> {
        unused("register_identity")
    }
    fn publish_prekey_bundle<'a>(
        &'a mut self,
        _device_id: &'a str,
        _bundle: &'a ramflux_crypto::PrekeyBundle,
    ) -> GatewayCallFuture<'a, SdkPrekeyResponse> {
        unused("publish_prekey_bundle")
    }
    fn fetch_principal_manifest<'a>(
        &'a mut self,
        _principal: &'a str,
    ) -> GatewayCallFuture<'a, Option<SdkDeviceManifestResponse>> {
        unused("fetch_principal_manifest")
    }
    fn fetch_prekey_bundle<'a>(
        &'a mut self,
        _device_id: &'a str,
    ) -> GatewayCallFuture<'a, SdkPrekeyResponse> {
        unused("fetch_prekey_bundle")
    }

    fn issue_relay_token_v3(
        &mut self,
        _body: SdkRelayTokenV3IssueBody,
    ) -> GatewayCallFuture<'_, ramflux_protocol::RelayTokenV3> {
        unused("issue_relay_token_v3")
    }
    fn voice_lease(
        &mut self,
        _body: ramflux_protocol::VoiceLeaseRequest,
    ) -> GatewayCallFuture<'_, ramflux_protocol::VoiceLeaseResponse> {
        unused("voice_lease")
    }
    fn turn_credentials(&mut self) -> GatewayCallFuture<'_, ramflux_protocol::TurnCredentials> {
        unused("turn_credentials")
    }
    fn set_push_route(
        &mut self,
        _route: Option<GatewayPushRouteRegistration>,
    ) -> GatewayCallFuture<'_, Option<u64>> {
        unused("set_push_route")
    }
    fn test_push_route(&mut self, _route_tag: String) -> GatewayCallFuture<'_, ()> {
        unused("test_push_route")
    }
    fn send_device_policy(
        &mut self,
        _device_class: GatewayDeviceClass,
        _muted: bool,
    ) -> GatewayCallFuture<'_, ()> {
        unused("send_device_policy")
    }
    fn send_activity(&mut self) -> GatewayCallFuture<'_, ()> {
        unused("send_activity")
    }
    fn send_notifications_cleared(&mut self) -> GatewayCallFuture<'_, ()> {
        unused("send_notifications_cleared")
    }
    fn register_push_route(&mut self) -> GatewayCallFuture<'_, Option<String>> {
        unused("register_push_route")
    }
    fn close<'a>(&'a mut self, _reason: &'a str) -> GatewayCallFuture<'a, ()> {
        unused("close")
    }
}

#[cfg(test)]
impl GatewayPushAccess for CountingGateway {
    fn resume_page(
        &mut self,
        after_inbox_seq: u64,
        _limit: usize,
    ) -> GatewayCallFuture<'_, crate::gateway::push_resume::PageReply> {
        self.resumes += 1;
        let entries = self.page_entries.clone();
        let known_losses = self.page_losses.clone();
        let covered = entries
            .iter()
            .map(|row| row.entry.inbox_seq)
            .chain(known_losses.iter().map(|loss| loss.to_seq))
            .max()
            .unwrap_or(after_inbox_seq);
        Box::pin(async move {
            Ok(crate::gateway::push_resume::PageReply::Page(Box::new(
                crate::gateway::push_resume::ResumePage {
                    after_inbox_seq,
                    covered_through_seq: covered,
                    issued_inbox_seq: covered,
                    settled_through_seq: 0,
                    entries,
                    known_losses,
                    oversize_next: None,
                    more: false,
                },
            )))
        })
    }
    fn fetch_entry(
        &mut self,
        _seq: u64,
    ) -> GatewayCallFuture<'_, crate::gateway::push_point::PointReply> {
        unused("fetch_entry")
    }
}
