// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Ordinary gateway submission and bounded executor-confirmation retries.
use crate::gateway::access::ClassifiedSubmit;
use crate::prelude::*;
pub(super) const SUBMIT_ALLOWANCE: Duration = Duration::from_secs(15);
pub(super) const INTERACTIVE_SUBMIT_HANDOFF_BUDGET: Duration = Duration::from_millis(2_000);
const PER_TARGET_SUBMIT_CAP: Duration = Duration::from_secs(3);
const PER_TARGET_SUBMIT_FLOOR: Duration = Duration::from_millis(750);

pub(super) struct Destination {
    pub route: LocalBusFederationRoute,

    pub device_id: String,
    pub recipient_root: String,
}
pub(super) struct Delivery {
    pub envelope: ramflux_protocol::Envelope,
    pub federation: Option<Destination>,
    pub own: bool,
}
pub(super) struct TrackedSubmitOutcome {
    #[cfg(test)]
    pub submitted: usize,
    pub delivered_counts: BTreeMap<String, usize>,
}

enum AttemptFailure {
    TargetTimeout(SdkError),
    Other(SdkError),
}

pub(super) fn per_target_deadline(
    now: tokio::time::Instant,
    overall_deadline: tokio::time::Instant,
    remaining_targets: usize,
) -> tokio::time::Instant {
    if remaining_targets <= 1 {
        return overall_deadline;
    }
    let remaining_budget = overall_deadline.saturating_duration_since(now);
    let divisor = u32::try_from(remaining_targets).unwrap_or(u32::MAX).max(1);
    let fair_share = remaining_budget / divisor;
    let slice =
        fair_share.clamp(PER_TARGET_SUBMIT_FLOOR, PER_TARGET_SUBMIT_CAP).min(remaining_budget);
    now + slice
}

#[derive(Clone, Copy, Default)]
pub(super) struct PriorDelivery {
    pub peer_expected_total: usize,
    pub peer_satisfied: bool,
    pub any_satisfied: bool,
}

#[cfg(test)]
pub(super) async fn submit_all(
    account: &mut LocalBusAccountState,
    deliveries: Vec<Delivery>,
) -> Result<usize, SdkError> {
    submit_until(account, deliveries, tokio::time::Instant::now() + SUBMIT_ALLOWANCE).await
}
pub(super) async fn submit_interactive_tracked(
    account: &mut LocalBusAccountState,
    deliveries: Vec<(String, Delivery)>,
    timed_out_targets: &mut BTreeSet<String>,
) -> Result<TrackedSubmitOutcome, SdkError> {
    submit_interactive_tracked_with_prior(
        account,
        deliveries,
        PriorDelivery::default(),
        timed_out_targets,
    )
    .await
}
pub(super) async fn submit_interactive_tracked_with_prior(
    account: &mut LocalBusAccountState,
    deliveries: Vec<(String, Delivery)>,
    prior: PriorDelivery,
    timed_out_targets: &mut BTreeSet<String>,
) -> Result<TrackedSubmitOutcome, SdkError> {
    submit_tracked_with_policy(
        account,
        deliveries,
        tokio::time::Instant::now() + SUBMIT_ALLOWANCE,
        prior,
        Some(timed_out_targets),
    )
    .await
}
#[cfg(test)]
pub(super) async fn submit_until(
    account: &mut LocalBusAccountState,
    deliveries: Vec<Delivery>,
    deadline: tokio::time::Instant,
) -> Result<usize, SdkError> {
    let tracked = deliveries.into_iter().map(|delivery| (String::new(), delivery)).collect();
    submit_tracked_until(account, tracked, deadline).await.map(|outcome| outcome.submitted)
}
#[cfg(test)]
pub(super) async fn submit_tracked_until(
    account: &mut LocalBusAccountState,
    deliveries: Vec<(String, Delivery)>,
    deadline: tokio::time::Instant,
) -> Result<TrackedSubmitOutcome, SdkError> {
    submit_tracked_with_policy(account, deliveries, deadline, PriorDelivery::default(), None).await
}

async fn submit_tracked_with_policy(
    account: &mut LocalBusAccountState,
    deliveries: Vec<(String, Delivery)>,
    deadline: tokio::time::Instant,
    prior: PriorDelivery,
    mut interactive_timeouts: Option<&mut BTreeSet<String>>,
) -> Result<TrackedSubmitOutcome, SdkError> {
    if deliveries.is_empty() {
        return Ok(TrackedSubmitOutcome {
            #[cfg(test)]
            submitted: 0,
            delivered_counts: BTreeMap::new(),
        });
    }
    let started = tokio::time::Instant::now();
    let total = deliveries.len();
    let peer_in_batch = deliveries.iter().filter(|(_, delivery)| !delivery.own).count();
    let peer_expected = prior.peer_expected_total.max(peer_in_batch);
    let mut submitted = 0usize;
    let mut peer_submitted = 0usize;
    let mut saw_timeout = false;
    let mut delivered_counts = BTreeMap::new();
    let mut first_error = None;
    let mut first_peer_error = None;
    for (idx, (target_key, delivery)) in deliveries.into_iter().enumerate() {
        let now = tokio::time::Instant::now();
        if idx > 0 && now >= deadline {
            let error = timeout_error(delivery.federation.is_some());
            record_target_error(delivery.own, error, &mut first_error, &mut first_peer_error);
            break;
        }
        let peer_ok = prior.peer_satisfied || peer_submitted > 0;
        let any_ok = prior.any_satisfied || submitted > 0;
        let satisfied_primary = if peer_expected > 0 { peer_ok } else { any_ok };
        if let Some(ref timed_out) = interactive_timeouts
            && satisfied_primary
            && ((!target_key.is_empty() && timed_out.contains(&target_key))
                || saw_timeout
                || now.saturating_duration_since(started) >= INTERACTIVE_SUBMIT_HANDOFF_BUDGET)
        {
            tracing::debug!(
                target_delivery_id = %delivery.envelope.target_delivery_id,
                own = delivery.own,
                "deferring remaining sibling task delivery to background courier"
            );
            continue;
        }
        let target_deadline = per_target_deadline(now, deadline, total.saturating_sub(idx));
        match submit(account, &delivery, target_deadline).await {
            Ok(()) => {
                submitted += 1;
                if !delivery.own {
                    peer_submitted += 1;
                }
                if !target_key.is_empty() {
                    let entry = delivered_counts.entry(target_key).or_insert(0usize);
                    *entry = entry.saturating_add(1);
                }
            }
            Err(AttemptFailure::TargetTimeout(error)) => {
                saw_timeout = true;
                if let Some(ref mut timed_out) = interactive_timeouts
                    && !target_key.is_empty()
                {
                    timed_out.insert(target_key);
                }
                tracing::debug!(
                    target_delivery_id = %delivery.envelope.target_delivery_id,
                    own = delivery.own,
                    %error,
                    "task delivery target timed out; continuing remaining targets"
                );
                record_target_error(delivery.own, error, &mut first_error, &mut first_peer_error);
            }
            Err(AttemptFailure::Other(error)) => {
                if is_gateway_or_session_stop(&error, delivery.federation.is_some()) {
                    return Err(error);
                }
                tracing::debug!(
                    target_delivery_id = %delivery.envelope.target_delivery_id,
                    own = delivery.own,
                    %error,
                    "task delivery skipped unreachable target endpoint"
                );
                record_target_error(delivery.own, error, &mut first_error, &mut first_peer_error);
            }
        }
    }
    let peer_ok = prior.peer_satisfied || peer_submitted > 0;
    let any_ok = prior.any_satisfied || submitted > 0;
    let failed = (peer_expected > 0 && !peer_ok) || !any_ok;
    if failed && let Some(error) = first_peer_error.or(first_error) {
        return Err(error);
    }
    Ok(TrackedSubmitOutcome {
        #[cfg(test)]
        submitted,
        delivered_counts,
    })
}

fn timeout_error(federated: bool) -> SdkError {
    if federated {
        SdkError::TaskDeliveryTimeout
    } else {
        SdkError::InboundPending("task delivery tick budget exhausted".into())
    }
}

fn record_target_error(
    own: bool,
    error: SdkError,
    first_error: &mut Option<SdkError>,
    first_peer_error: &mut Option<SdkError>,
) {
    if own {
        first_error.get_or_insert(error);
    } else {
        first_peer_error.get_or_insert(error);
    }
}

fn is_gateway_or_session_stop(error: &SdkError, federated: bool) -> bool {
    match error {
        SdkError::GatewaySessionRejected(reason) => {
            crate::gateway::session_push::SubmitRefusal::from_reason(reason).is_some()
        }
        SdkError::InboundPending(_) | SdkError::InboundRejected(_) => !federated,
        _ => false,
    }
}
async fn submit(
    account: &mut LocalBusAccountState,
    delivery: &Delivery,
    deadline: tokio::time::Instant,
) -> Result<(), AttemptFailure> {
    let mut engine = if let Ok(result) =
        tokio::time::timeout_at(deadline, account.session_client()).await
    {
        let session_budget = deadline.max(tokio::time::Instant::now() + account.timeouts.call);
        result
            .map_err(AttemptFailure::Other)?
            .with_class(super::connection_manager::CallClass::Priority)
            .with_deadline(session_budget)
    } else {
        account
            .checkpoint_gateway_resume_from(&account.gateway_config)
            .map_err(AttemptFailure::Other)?;
        if let Some(handle) = &account.connection {
            handle.request_retirement(
                handle.generation(),
                super::connection_manager::DisconnectReason::CallTimeout,
            );
        }
        return Err(AttemptFailure::TargetTimeout(timeout_error(delivery.federation.is_some())));
    };
    let result = if let Some(destination) = &delivery.federation {
        match federated_envelope(&engine.config, delivery, destination) {
            Ok(envelope) => {
                tracing::info!(
                    route_decision = "remote_federation_forward",
                    source_node_id = %destination.route.source_node_id,
                    target_node_id = %destination.route.target_node_id,
                    "forwarding task control to federation"
                );
                let target = (!destination.route.target_node_id.is_empty())
                    .then(|| destination.route.target_node_id.clone());
                match tokio::time::timeout_at(
                    deadline,
                    engine.submit_classified_to(envelope, target),
                )
                .await
                {
                    Ok(Ok(Ok(_))) => Ok(()),
                    Ok(Ok(Err(refusal))) => Err(AttemptFailure::Other(
                        SdkError::GatewaySessionRejected(refusal.reason().to_owned()),
                    )),
                    Ok(Err(error)) => Err(AttemptFailure::Other(error)),
                    Err(_) => {
                        account.retire_session(&engine).map_err(AttemptFailure::Other)?;
                        return Err(AttemptFailure::TargetTimeout(SdkError::TaskDeliveryTimeout));
                    }
                }
            }
            Err(error) => Err(AttemptFailure::Other(error)),
        }
    } else if let Ok(result) = tokio::time::timeout_at(
        deadline,
        engine.submit_envelope_classified(delivery.envelope.clone()),
    )
    .await
    {
        // Interactive path with no durable job: every refusal, a conflict included, is
        // returned to the caller, which takes its existing terminal branch
        // (`failed / task_transport_error`). Nothing here resubmits.
        match result {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(refusal)) => Err(AttemptFailure::Other(SdkError::GatewaySessionRejected(
                refusal.reason().to_owned(),
            ))),
            Err(error) => Err(AttemptFailure::Other(error)),
        }
    } else {
        account.retire_session(&engine).map_err(AttemptFailure::Other)?;
        return Err(AttemptFailure::TargetTimeout(SdkError::InboundPending(
            "task delivery tick budget exhausted".into(),
        )));
    };
    account.apply_session_metadata(engine);
    result
}

fn federated_envelope(
    config: &GatewaySessionConfig,
    delivery: &Delivery,
    destination: &Destination,
) -> Result<ramflux_protocol::Envelope, SdkError> {
    let envelope = &delivery.envelope;
    if envelope.source_device_id != config.device_id
        || destination.recipient_root.is_empty()
        || destination.device_id.is_empty()
    {
        return Err(SdkError::InboundRejected(
            "retained Task destination or signer mismatch".into(),
        ));
    }
    ramflux_protocol::message::outer::refuse_live_bridge(envelope)
        .map_err(|error| SdkError::InboundRejected(error.to_string()))?;
    Ok(envelope.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ramflux_transport::{GatewaySessionFrameSink, GatewaySessionFrameSource, TransportError};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    type FrameFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

    struct HeldAdmission;
    impl super::super::connection_manager::SessionConnector for HeldAdmission {
        fn connect(
            &self,
            _: GatewaySessionConfig,
            _: tokio::time::Instant,
        ) -> super::super::connection_manager::SessionFuture<'_, GatewaySessionEngine> {
            Box::pin(std::future::pending())
        }
    }
    struct HangingLegacyGateway {
        last: Option<GatewayClientFrame>,
        stall_heartbeat: bool,
        submit_arrived: Option<Arc<tokio::sync::Notify>>,
    }

    impl GatewaySessionFrameSink for HangingLegacyGateway {
        fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> FrameFuture<'a, ()> {
            Box::pin(async move {
                self.last = Some(
                    serde_json::from_slice(frame)
                        .map_err(|error| TransportError::Quic(error.to_string()))?,
                );
                if let Some(GatewayClientFrame::Submit { submit }) = &self.last
                    && let Some(arrived) = &self.submit_arrived
                {
                    assert_eq!(submit.target_node.as_deref(), Some("b"), "federated target lost");
                    arrived.notify_one();
                }
                Ok(())
            })
        }

        fn finish(&mut self) -> Result<(), TransportError> {
            Ok(())
        }
    }

    impl GatewaySessionFrameSource for HangingLegacyGateway {
        fn recv_frame(&mut self) -> FrameFuture<'_, Vec<u8>> {
            let last = self.last.take();
            let stall = self.stall_heartbeat;
            Box::pin(async move {
                if let Some(GatewayClientFrame::Heartbeat { now }) = last
                    && !stall
                {
                    return serde_json::to_vec(&GatewayServerFrame::Heartbeat { now })
                        .map_err(|error| TransportError::Quic(error.to_string()));
                }
                std::future::pending().await
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn federated_submit_respects_the_shared_deadline_and_returns_the_actor_engine()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut account = Box::pin(crate::client::native_test_support::Fixture::with_principal(
            "federated-submit-deadline",
            "device-sender",
            "sender",
        ))
        .await?
        .into_bus();
        let arrived = Arc::new(tokio::sync::Notify::new());
        account.install_test_session(GatewaySessionEngine::with_test_transport(
            account.gateway_config.clone(),
            Box::new(HangingLegacyGateway {
                last: None,
                stall_heartbeat: false,
                submit_arrived: Some(Arc::clone(&arrived)),
            }),
        ));
        let message = GatewayDirectMessage {
            conversation_id: "task".into(),
            message_id: "deadline-message".into(),
            envelope_id: "deadline-envelope".into(),
            source_principal_id: "sender".into(),
            sender_id: "device-sender".into(),
            recipient_device_id: Some("remote-device".into()),
            recipient_principal_commitment: None,
            target_delivery_id: "remote-target".into(),
            encrypted_body: b"opaque retained control".to_vec(),
            created_at: now_unix_timestamp(),
            ttl: 600,
        };
        let envelope = crate::bus::delivery_receipts::background::retained_receipt_fixture(
            &account, &message,
        )?;
        let destination = Destination {
            route: LocalBusFederationRoute {
                source_node_id: "a".into(),
                target_node_id: "b".into(),
                required_capability: "task".into(),
            },

            device_id: "remote-device".into(),
            recipient_root: "remote-root".into(),
        };
        let started = tokio::time::Instant::now();
        let envelope = Delivery { envelope, federation: Some(destination), own: false };
        let (result, account) = LocalSet::new()
            .run_until(Box::pin(async move {
                let mut task = tokio::task::spawn_local(async move {
                    let result = submit_until(
                        &mut account,
                        vec![envelope],
                        started + Duration::from_secs(1),
                    )
                    .await;
                    (result, account)
                });
                tokio::select! {
                    () = arrived.notified() => {},
                    outcome = &mut task => return Err(format!("submit ended before the gateway barrier: {}", outcome.is_ok()).into()),
                }
                assert_eq!(started.elapsed(), Duration::ZERO);
                tokio::time::advance(Duration::from_secs(1)).await;
                Ok::<_, Box<dyn std::error::Error>>(task.await?)
            }))
            .await?;
        assert!(matches!(result, Err(SdkError::TaskDeliveryTimeout)), "{result:?}");
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert!(
            !account.has_pooled_engine(),
            "a timed-out gateway exchange must return the actor without reusing its uncertain session"
        );
        account.connection.as_ref().ok_or("test: returned connection")?.stop().await;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn federated_deadline_also_covers_gateway_acquisition_and_preserves_resume()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = super::super::runtime_tests::root("federated-acquire-deadline");
        let mut account = super::super::runtime_tests::account(
            &root,
            "sender",
            None,
            Arc::new(AtomicBool::new(false)),
        )?;
        super::super::runtime_tests::graft_explicit_native_root(&mut account.client, "sender")?;
        let mut config = account.session_client().await?.config.clone();
        config.previous_session_id = Some("acquire-session".into());
        config.resume_token = Some("acquire-resume".into());
        config.last_seen_inbox_seq = 41;
        account.install_test_session(GatewaySessionEngine::with_test_transport(
            config,
            Box::new(HangingLegacyGateway {
                last: None,
                stall_heartbeat: true,
                submit_arrived: None,
            }),
        ));
        // D1: acquisition waits for admission, rather than issuing a heartbeat
        // on a borrowed engine. Hold that actual admission boundary.
        account.engine = None;
        account.test_connector = Some(Arc::new(HeldAdmission));
        let envelope = serde_json::from_value(serde_json::json!({
            "schema":"ramflux.envelope.v2","version":2,"domain":"ramflux.envelope.v2",
            "signing_key_id":"device-sender","signature_alg":"ed25519","signature":"fixture",
            "envelope_id":"acquire-deadline","source_principal_id":"sender",
            "source_device_id":"device-sender","target_delivery_id":"remote-target",
            "delivery_class":"opaque_event","priority":"normal","ttl":600,
            "created_at":1,"encrypted_payload":"b3BhcXVl","payload_hash":"opaque-hash"
        }))?;
        let destination = Destination {
            route: LocalBusFederationRoute {
                source_node_id: "a".into(),
                target_node_id: "b".into(),
                required_capability: "task".into(),
            },

            device_id: "remote".into(),
            recipient_root: "remote-root".into(),
        };
        let started = tokio::time::Instant::now();
        let result = submit_until(
            &mut account,
            vec![Delivery { envelope, federation: Some(destination), own: false }],
            started + Duration::from_millis(100),
        )
        .await;
        assert!(matches!(result, Err(SdkError::TaskDeliveryTimeout)), "{result:?}");
        assert_eq!(started.elapsed(), Duration::from_millis(100));
        assert!(!account.has_pooled_engine());
        let saved = account
            .client
            .projection_checkpoint(LocalBusAccountState::GATEWAY_RESUME_CHECKPOINT)?
            .ok_or("checkpoint")?;
        let saved: serde_json::Value = serde_json::from_str(&saved)?;
        assert_eq!(saved["previous_session_id"], "acquire-session");
        assert_eq!(saved["resume_token"], "acquire-resume");
        assert_eq!(saved["last_seen_inbox_seq"], 41);
        Ok(())
    }

    #[tokio::test]
    async fn timed_out_submit_discards_engine_before_a_legacy_nack_can_be_reused()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = super::super::runtime_tests::root("submit-timeout-discards-engine");
        let mut account = super::super::runtime_tests::account(
            &root,
            "sender",
            None,
            Arc::new(AtomicBool::new(false)),
        )?;
        super::super::runtime_tests::graft_explicit_native_root(&mut account.client, "sender")?;
        let live = account.session_client().await?;
        let mut config = live.config.clone();
        config.previous_session_id = Some("resume-session-before-timeout".to_owned());
        config.resume_token = Some("resume-token-before-timeout".to_owned());
        config.last_seen_inbox_seq = 41;
        account.install_test_session(GatewaySessionEngine::with_test_transport(
            config,
            Box::new(HangingLegacyGateway {
                last: None,
                stall_heartbeat: false,
                submit_arrived: None,
            }),
        ));
        let envelope: ramflux_protocol::Envelope = serde_json::from_value(serde_json::json!({
            "schema":"ramflux.envelope.v2","version":2,"domain":"ramflux.envelope.v2",
            "signing_key_id":"device-sender","signature_alg":"ed25519","signature":"fixture",
            "envelope_id":"timed-out-envelope","source_principal_id":"sender",
            "source_device_id":"device-sender","target_delivery_id":"remote-target",
            "delivery_class":"opaque_event","priority":"normal","ttl":600,
            "created_at":now_unix_timestamp(),"encrypted_payload":"opaque",
            "payload_hash":"opaque-hash"
        }))?;
        let error = submit_until(
            &mut account,
            vec![Delivery { envelope, federation: None, own: false }],
            tokio::time::Instant::now() + Duration::from_millis(1),
        )
        .await
        .err()
        .ok_or("expected submit timeout")?;
        assert!(
            matches!(
                error,
                SdkError::InboundPending(_)
                    | SdkError::SenderManifestRequired { .. }
                    | SdkError::FreshHeadRequired { .. }
            ),
            "unexpected error: {error:?}"
        );
        assert!(!account.has_pooled_engine());
        let persisted = account
            .client
            .projection_checkpoint(LocalBusAccountState::GATEWAY_RESUME_CHECKPOINT)?
            .ok_or("missing gateway resume checkpoint")?;
        let persisted: serde_json::Value = serde_json::from_str(&persisted)?;
        assert_eq!(persisted["previous_session_id"], "resume-session-before-timeout");
        assert_eq!(persisted["resume_token"], "resume-token-before-timeout");
        assert_eq!(persisted["last_seen_inbox_seq"], 41);
        drop(account);
        Ok(())
    }

    struct SelectiveSubmitGateway {
        responses: std::collections::VecDeque<GatewayServerFrame>,
        refuse_targets: std::collections::BTreeSet<String>,
    }

    impl GatewaySessionFrameSink for SelectiveSubmitGateway {
        fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> FrameFuture<'a, ()> {
            Box::pin(async move {
                let parsed: GatewayClientFrame = serde_json::from_slice(frame)
                    .map_err(|error| TransportError::Quic(error.to_string()))?;
                let reply = match parsed {
                    GatewayClientFrame::Heartbeat { now } => GatewayServerFrame::Heartbeat { now },
                    GatewayClientFrame::Submit { submit } => {
                        if self.refuse_targets.contains(&submit.envelope.target_delivery_id) {
                            GatewayServerFrame::Nack { reason: "target_offline".into() }
                        } else {
                            GatewayServerFrame::Deliver {
                                entry: GatewayInboxEntry {
                                    forwarded: false,
                                    inbox_seq: 1,
                                    target_delivery_id: submit.envelope.target_delivery_id.clone(),
                                    envelope: submit.envelope,
                                },
                            }
                        }
                    }
                    other => {
                        return Err(TransportError::Quic(format!(
                            "unexpected frame in SelectiveSubmitGateway: {other:?}"
                        )));
                    }
                };
                self.responses.push_back(reply);
                Ok(())
            })
        }

        fn finish(&mut self) -> Result<(), TransportError> {
            Ok(())
        }
    }

    impl GatewaySessionFrameSource for SelectiveSubmitGateway {
        fn recv_idle_frame(&mut self) -> ramflux_transport::GatewaySessionFrameFuture<'_, Vec<u8>> {
            Box::pin(std::future::pending())
        }

        fn recv_frame(&mut self) -> FrameFuture<'_, Vec<u8>> {
            let next = self.responses.pop_front();
            Box::pin(async move {
                let frame = next.ok_or_else(|| TransportError::Quic("empty response".into()))?;
                serde_json::to_vec(&frame).map_err(|error| TransportError::Quic(error.to_string()))
            })
        }
    }

    fn synthetic_envelope(
        id: &str,
        target_delivery_id: &str,
    ) -> Result<ramflux_protocol::Envelope, serde_json::Error> {
        serde_json::from_value(serde_json::json!({
            "schema":"ramflux.envelope.v2","version":2,"domain":"ramflux.envelope.v2",
            "signing_key_id":"device-sender","signature_alg":"ed25519","signature":"fixture",
            "envelope_id":id,"source_principal_id":"sender",
            "source_device_id":"device-sender","target_delivery_id":target_delivery_id,
            "delivery_class":"opaque_event","priority":"normal","ttl":600,
            "created_at":now_unix_timestamp(),"encrypted_payload":"b3BhcXVl",
            "payload_hash":"opaque-hash"
        }))
    }

    #[tokio::test]
    async fn own_sibling_success_does_not_mask_failed_peer_delivery_while_partial_peer_delivery_succeeds()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut account = Box::pin(crate::client::native_test_support::Fixture::with_principal(
            "peer-vs-own-submit",
            "device-sender",
            "sender",
        ))
        .await?
        .into_bus();
        let mut refuse_targets = std::collections::BTreeSet::new();
        refuse_targets.insert("peer-offline".to_owned());
        refuse_targets.insert("own-offline".to_owned());
        account.install_test_session(GatewaySessionEngine::with_test_transport(
            account.gateway_config.clone(),
            Box::new(SelectiveSubmitGateway {
                responses: std::collections::VecDeque::new(),
                refuse_targets: refuse_targets.clone(),
            }),
        ));

        // Negative control: own sibling succeeds, sole peer fails -> MUST fail closed!
        let all_peers_failed = submit_until(
            &mut account,
            vec![
                Delivery {
                    envelope: synthetic_envelope("own-ok-1", "own-online")?,
                    federation: None,
                    own: true,
                },
                Delivery {
                    envelope: synthetic_envelope("peer-fail-1", "peer-offline")?,
                    federation: None,
                    own: false,
                },
            ],
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await;
        assert!(
            all_peers_failed.is_err(),
            "negative control: own-sibling delivery must never mask zero successful peer deliveries"
        );

        // Positive proof: offline own sibling + offline peer sibling fail, online peer succeeds -> Ok!
        account.install_test_session(GatewaySessionEngine::with_test_transport(
            account.gateway_config.clone(),
            Box::new(SelectiveSubmitGateway {
                responses: std::collections::VecDeque::new(),
                refuse_targets,
            }),
        ));
        let partial_peer_ok = submit_until(
            &mut account,
            vec![
                Delivery {
                    envelope: synthetic_envelope("own-fail-2", "own-offline")?,
                    federation: None,
                    own: true,
                },
                Delivery {
                    envelope: synthetic_envelope("peer-fail-2", "peer-offline")?,
                    federation: None,
                    own: false,
                },
                Delivery {
                    envelope: synthetic_envelope("peer-ok-2", "peer-online")?,
                    federation: None,
                    own: false,
                },
            ],
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await?;
        assert_eq!(partial_peer_ok, 1);
        account.connection.as_ref().ok_or("test: returned connection")?.stop().await;
        Ok(())
    }

    struct SelectiveStallGateway {
        responses: std::collections::VecDeque<Option<GatewayServerFrame>>,
        stall_targets: std::collections::BTreeSet<String>,
        refuse_targets: std::collections::BTreeSet<String>,
    }

    impl GatewaySessionFrameSink for SelectiveStallGateway {
        fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> FrameFuture<'a, ()> {
            Box::pin(async move {
                let parsed: GatewayClientFrame = serde_json::from_slice(frame)
                    .map_err(|error| TransportError::Quic(error.to_string()))?;
                let reply = match parsed {
                    GatewayClientFrame::Heartbeat { now } => {
                        Some(GatewayServerFrame::Heartbeat { now })
                    }
                    GatewayClientFrame::Submit { submit } => {
                        if self.stall_targets.contains(&submit.envelope.target_delivery_id) {
                            None
                        } else if self.refuse_targets.contains(&submit.envelope.target_delivery_id)
                        {
                            Some(GatewayServerFrame::Nack { reason: "target_offline".into() })
                        } else {
                            Some(GatewayServerFrame::Deliver {
                                entry: GatewayInboxEntry {
                                    forwarded: false,
                                    inbox_seq: 1,
                                    target_delivery_id: submit.envelope.target_delivery_id.clone(),
                                    envelope: submit.envelope,
                                },
                            })
                        }
                    }
                    other => {
                        return Err(TransportError::Quic(format!(
                            "unexpected frame in SelectiveStallGateway: {other:?}"
                        )));
                    }
                };
                self.responses.push_back(reply);
                Ok(())
            })
        }

        fn finish(&mut self) -> Result<(), TransportError> {
            Ok(())
        }
    }

    impl GatewaySessionFrameSource for SelectiveStallGateway {
        fn recv_idle_frame(&mut self) -> ramflux_transport::GatewaySessionFrameFuture<'_, Vec<u8>> {
            Box::pin(std::future::pending())
        }

        fn recv_frame(&mut self) -> FrameFuture<'_, Vec<u8>> {
            let next = self.responses.pop_front();
            Box::pin(async move {
                match next {
                    Some(Some(frame)) => serde_json::to_vec(&frame)
                        .map_err(|error| TransportError::Quic(error.to_string())),
                    Some(None) => std::future::pending().await,
                    None => Err(TransportError::Quic("empty response".into())),
                }
            })
        }
    }

    struct ReconnectingStallConnector {
        stall_targets: std::collections::BTreeSet<String>,
        refuse_targets: std::collections::BTreeSet<String>,
    }

    impl super::super::connection_manager::SessionConnector for ReconnectingStallConnector {
        fn connect(
            &self,
            config: GatewaySessionConfig,
            _: tokio::time::Instant,
        ) -> super::super::connection_manager::SessionFuture<'_, GatewaySessionEngine> {
            let stall_targets = self.stall_targets.clone();
            let refuse_targets = self.refuse_targets.clone();
            Box::pin(async move {
                Ok(GatewaySessionEngine::with_test_transport(
                    config,
                    Box::new(SelectiveStallGateway {
                        responses: std::collections::VecDeque::new(),
                        stall_targets,
                        refuse_targets,
                    }),
                ))
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_offline_target_timeout_does_not_starve_subsequent_online_peer_while_all_stalled_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut account = Box::pin(crate::client::native_test_support::Fixture::with_principal(
            "per-target-timeout-isolation",
            "device-sender",
            "sender",
        ))
        .await?
        .into_bus();
        let mut stall_targets = std::collections::BTreeSet::new();
        stall_targets.insert("peer-stalled-1".to_owned());
        let mut refuse_targets = std::collections::BTreeSet::new();
        refuse_targets.insert("peer-nack-2".to_owned());
        account.test_connector = Some(Arc::new(ReconnectingStallConnector {
            stall_targets: stall_targets.clone(),
            refuse_targets: refuse_targets.clone(),
        }));
        account.install_test_session(GatewaySessionEngine::with_test_transport(
            account.gateway_config.clone(),
            Box::new(SelectiveStallGateway {
                responses: std::collections::VecDeque::new(),
                stall_targets: stall_targets.clone(),
                refuse_targets: refuse_targets.clone(),
            }),
        ));

        // Positive proof: first offline peer stalls until per-target slice timeout (<= 3s),
        // second offline peer Nacks, third online peer still receives the envelope inside the
        // 15s SUBMIT_ALLOWANCE without early loop abort!
        let started = tokio::time::Instant::now();
        let outcome = submit_tracked_until(
            &mut account,
            vec![
                (
                    "root-peer:00_offline_1".to_owned(),
                    Delivery {
                        envelope: synthetic_envelope("stalled-1", "peer-stalled-1")?,
                        federation: None,
                        own: false,
                    },
                ),
                (
                    "root-peer:00_offline_2".to_owned(),
                    Delivery {
                        envelope: synthetic_envelope("nack-2", "peer-nack-2")?,
                        federation: None,
                        own: false,
                    },
                ),
                (
                    "root-peer:a_online_8".to_owned(),
                    Delivery {
                        envelope: synthetic_envelope("online-8", "peer-online-8")?,
                        federation: None,
                        own: false,
                    },
                ),
            ],
            started + SUBMIT_ALLOWANCE,
        )
        .await?;
        assert_eq!(outcome.submitted, 1);
        assert_eq!(outcome.delivered_counts.get("root-peer:a_online_8"), Some(&1));
        assert!(!outcome.delivered_counts.contains_key("root-peer:00_offline_1"));
        assert!(!outcome.delivered_counts.contains_key("root-peer:00_offline_2"));
        assert!(
            started.elapsed() <= Duration::from_secs(4),
            "single stalled target must be capped to <= 3s slice rather than consuming 15s budget"
        );

        // Negative control: when ALL peer targets stall/fail (even if an own sibling succeeds),
        // submit_tracked_until MUST fail closed!
        let all_peers_stalled = submit_tracked_until(
            &mut account,
            vec![
                (
                    "root-own:sibling".to_owned(),
                    Delivery {
                        envelope: synthetic_envelope("own-ok", "own-online")?,
                        federation: None,
                        own: true,
                    },
                ),
                (
                    "root-peer:00_offline_1".to_owned(),
                    Delivery {
                        envelope: synthetic_envelope("stalled-only", "peer-stalled-1")?,
                        federation: None,
                        own: false,
                    },
                ),
            ],
            tokio::time::Instant::now() + Duration::from_secs(4),
        )
        .await;
        assert!(
            all_peers_stalled.is_err(),
            "negative control: zero delivered peers must fail closed even when own sibling succeeds"
        );
        if let Some(conn) = account.connection.as_ref() {
            conn.stop().await;
        }
        Ok(())
    }
}
