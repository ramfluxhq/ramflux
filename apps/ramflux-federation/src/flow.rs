// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use crate::{
    FederationDiscoverySurface, FederationMeshObservability, RouterMeshClient,
    S12DiscoveryResolveRequest, now_unix_seconds, router_post_json,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_OUTBOUND_SPOOL_TTL_SECONDS: u64 = 7 * 24 * 60 * 60;
const DEFAULT_OUTBOUND_SPOOL_RETRY_INTERVAL_SECONDS: u64 = 5;
const DEFAULT_OUTBOUND_SPOOL_RETRY_BATCH: usize = 256;

pub(crate) fn handle_s12_discovery_resolve(
    request: S12DiscoveryResolveRequest,
    state: &crate::SharedFederationTrustState,
    store: &ramflux_node_core::FederationRedbStore,
) -> Result<ramflux_node_core::FederationDiscoveryResult, ramflux_node_core::NodeCoreError> {
    let now = now_unix_seconds()?;
    let mut discovery_request = request.request.clone();
    discovery_request.now = now;
    let record = match request.well_known_record {
        Some(record) => Some(record),
        None => match discovery_request.well_known_url.as_deref() {
            Some(url) => {
                tracing::info!(
                    requested_node_id = %discovery_request.node_id,
                    well_known_url_len = url.len(),
                    "federation discovery fetching remote well-known"
                );
                let record = ramflux_node_core::itest_http_get_json(url)?;
                tracing::info!(
                    requested_node_id = %discovery_request.node_id,
                    well_known_url_len = url.len(),
                    "federation discovery fetched remote well-known"
                );
                Some(record)
            }
            None => None,
        },
    };
    let result = state.update_and_save(store, |state| {
        state.resolve_discovery_result(
            &discovery_request,
            record.as_ref(),
            request.rotation.as_ref(),
        )
    })?;
    if let Some(record) = record.as_ref() {
        // Availability follows the durable pin history and the *negotiated* capability set;
        // a refusal only makes the pin unavailable and never fails discovery.
        let snapshot = state.snapshot()?;
        if let Err(error) = state.attachment_authority().adopt_record(store, &snapshot, record, now)
        {
            tracing::warn!(node_id = %result.node_id, %error, "attachment authority pin unavailable");
        }
    }
    tracing::info!(
        requested_node_id = %discovery_request.node_id,
        result_node_id = %result.node_id,
        endpoint_len = result.node_endpoint.len(),
        pin_state = ?result.pin_state,
        source = ?result.source,
        "federation discovery resolved and pinned"
    );
    Ok(result)
}

pub(crate) fn handle_s8_forward_envelope(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    state: &crate::SharedFederationTrustState,
    store: &ramflux_node_core::FederationRedbStore,
    router: &RouterMeshClient,
    discovery: &FederationDiscoverySurface,
) -> Result<ramflux_node_core::FederatedEnvelopeForwardResponse, ramflux_node_core::NodeCoreError> {
    if ramflux_protocol::ephemeral::require_durable(&request.envelope).is_err() {
        return Ok(crate::durable_mode::refused_forward(request));
    }
    let route_decision = if request.target_node_id == discovery.node_id {
        "local_target_rejected"
    } else {
        "remote_federation_forward"
    };
    tracing::info!(route_decision, "evaluating federated envelope route");
    tracing::debug!(
        local_node_id = %discovery.node_id,
        source_node_id = %request.source_node_id,
        target_node_id = %request.target_node_id,
        envelope_id = %request.envelope.envelope_id,
        target_delivery_id = %request.envelope.target_delivery_id,
        "evaluating federated envelope route ids"
    );
    if request.target_node_id == discovery.node_id {
        return Err(ramflux_node_core::NodeCoreError::ItestHttp(format!(
            "federation forward target {} is local node {}",
            request.target_node_id, discovery.node_id
        )));
    }
    crate::peer_pin::ensure_forward_pin(
        &request.target_node_id,
        state,
        store,
        &crate::peer_pin::LocalNode {
            node_id: discovery.node_id.clone(),
            capabilities: discovery.node_capabilities.clone(),
        },
    )?;
    let peer = resolve_forward_peer(request, state)?;
    tracing::info!(
        target_node_id = %request.target_node_id,
        peer_federation_endpoint_len = peer.endpoint.len(),
        peer_ca_len = peer.peer_ca_cert_pem.len(),
        "federation forward route and peer CA resolved"
    );
    let mut signed_request = request.clone();
    attach_forward_source_authority(&mut signed_request.envelope, router)?;
    signed_request.source_node_id.clone_from(&discovery.node_id);
    tracing::info!(
        source_node_id = %signed_request.source_node_id,
        target_node_id = %signed_request.target_node_id,
        "federation forward signing request with local node key"
    );
    ramflux_node_core::sign_federated_envelope_forward(
        &mut signed_request,
        discovery.node_signing_seed,
    )?;
    tracing::info!(
        source_node_id = %signed_request.source_node_id,
        target_node_id = %signed_request.target_node_id,
        signing_key_id = %signed_request.signed.signing_key_id,
        signature_len = signed_request.signed.signature.len(),
        "federation forward request signed"
    );
    match send_signed_forward_to_peer(router, &peer, &signed_request) {
        Ok(response) if response.delivery.outcome == "rejected_limit" => spool_failed_forward(
            store,
            &signed_request,
            &ramflux_node_core::NodeCoreError::ItestHttp(
                "peer rate-limited: rejected_limit".to_owned(),
            ),
        ),
        Ok(response) => Ok(response),
        Err(error) => match crate::ingress_policy::permanent_outcome(&error) {
            Some(outcome) => Ok(permanent_forward_response(&signed_request, outcome)),
            None => spool_failed_forward(store, &signed_request, &error),
        },
    }
}

pub(super) fn attach_forward_source_authority(
    envelope: &mut ramflux_protocol::Envelope,
    router: &RouterMeshClient,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    *envelope = router_post_json(router, "/mvp1/envelope-authority", envelope)?;
    Ok(())
}

struct ForwardPeer {
    endpoint: String,
    peer_ca_cert_pem: String,
}

fn resolve_forward_peer(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    state: &crate::SharedFederationTrustState,
) -> Result<ForwardPeer, ramflux_node_core::NodeCoreError> {
    tracing::info!(
        source_node_id = %request.source_node_id,
        target_node_id = %request.target_node_id,
        "federation forward checking route and pinned peer CA"
    );
    tracing::info!(
        source_node_id = %request.source_node_id,
        target_node_id = %request.target_node_id,
        "federation forward taking state snapshot"
    );
    let state = state.snapshot()?;
    tracing::info!(
        source_node_id = %request.source_node_id,
        target_node_id = %request.target_node_id,
        "federation forward validating trust and capability"
    );
    let now = now_unix_seconds()?;
    state.ensure_federated_envelope_allowed(request, &request.target_node_id, now)?;
    tracing::info!(
        source_node_id = %request.source_node_id,
        target_node_id = %request.target_node_id,
        "federation forward trust and capability accepted"
    );
    let route = state.route(&request.target_node_id).ok_or_else(|| {
        ramflux_node_core::NodeCoreError::ItestHttp(format!(
            "missing federation route for {}",
            request.target_node_id
        ))
    })?;
    tracing::info!(
        target_node_id = %request.target_node_id,
        peer_federation_endpoint_len = route.endpoint.len(),
        "federation forward route found"
    );
    let peer_ca_cert_pem =
        state.pinned_peer_ca_cert_pem(&request.target_node_id).ok_or_else(|| {
            ramflux_node_core::NodeCoreError::ItestHttp(format!(
                "missing federation CA pin for {}",
                request.target_node_id
            ))
        })?;
    tracing::info!(
        target_node_id = %request.target_node_id,
        peer_ca_len = peer_ca_cert_pem.len(),
        "federation forward pinned peer CA found"
    );
    let endpoint =
        crate::peer_pin::checked_forward_endpoint(&request.target_node_id, &route.endpoint)?;
    Ok(ForwardPeer { endpoint, peer_ca_cert_pem })
}

fn send_signed_forward_to_peer(
    router: &RouterMeshClient,
    peer: &ForwardPeer,
    signed_request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
) -> Result<ramflux_node_core::FederatedEnvelopeForwardResponse, ramflux_node_core::NodeCoreError> {
    tracing::info!(
        peer_federation_endpoint_len = peer.endpoint.len(),
        path = "/s8/federation/envelope",
        "forwarding federated envelope to peer federation endpoint"
    );
    tracing::debug!(
        source_node_id = %signed_request.source_node_id,
        target_node_id = %signed_request.target_node_id,
        peer_endpoint = %peer.endpoint,
        envelope_id = %signed_request.envelope.envelope_id,
        target_delivery_id = %signed_request.envelope.target_delivery_id,
        "forwarding federated envelope to peer federation endpoint ids"
    );
    let peer_ca_pems = std::slice::from_ref(&peer.peer_ca_cert_pem);
    let force_tcp = ramflux_node_core::environment::var("RAMFLUX_FEDERATION_FORCE_TCP_MESH")
        .as_deref()
        == Ok("1");
    let response: ramflux_node_core::FederatedEnvelopeForwardResponse = if force_tcp {
        send_signed_forward_to_peer_over_tcp(router, peer, peer_ca_pems, signed_request)?
    } else {
        match ramflux_transport::mesh_quic_post_signed_envelope(
            &peer.endpoint,
            &router.tls,
            peer_ca_pems,
            &signed_request,
        ) {
            Ok(response) => response,
            Err(quic_error) => {
                if ramflux_node_core::environment::var("RAMFLUX_FEDERATION_DISABLE_TCP_FALLBACK")
                    .as_deref()
                    == Ok("1")
                {
                    return Err(ramflux_node_core::NodeCoreError::ItestHttp(
                        quic_error.to_string(),
                    ));
                }
                tracing::warn!(
                    source_node_id = %signed_request.source_node_id,
                    target_node_id = %signed_request.target_node_id,
                    peer_endpoint = %peer.endpoint,
                    error = %quic_error,
                    "federation forward QUIC request failed; falling back to TCP-TLS mesh"
                );
                send_signed_forward_to_peer_over_tcp(router, peer, peer_ca_pems, signed_request)?
            }
        }
    };
    tracing::info!(outcome = %response.delivery.outcome, "federation forward peer response received");
    tracing::debug!(
        source_node_id = %response.source_node_id,
        target_node_id = %response.target_node_id,
        target_delivery_id = %response.delivery.target_delivery_id,
        "federation forward peer response ids"
    );
    Ok(response)
}

pub(crate) fn start_outbound_spool_retry_loop(
    store: Arc<ramflux_node_core::FederationRedbStore>,
    state: Arc<crate::SharedFederationTrustState>,
    router: Arc<RouterMeshClient>,
    node_signing_seed: [u8; 32],
    discovery: &FederationDiscoverySurface,
) {
    let local = crate::peer_pin::LocalNode {
        node_id: discovery.node_id.clone(),
        capabilities: discovery.node_capabilities.clone(),
    };
    let interval = Duration::from_secs(outbound_spool_retry_interval_seconds().max(1));
    if let Err(error) =
        ramflux_node_core::spawn_service_worker("federation-spool-retry", move |_| {
            while ramflux_node_core::service_shutdown_sleep(interval) {
                if let Err(error) =
                    retry_outbound_spool_once(&store, &state, &router, node_signing_seed, &local)
                {
                    tracing::warn!(%error, "federation outbound spool retry pass failed");
                }
            }
        })
    {
        tracing::error!(%error, "federation spool retry worker unavailable");
    }
}

pub(crate) fn retry_outbound_spool_once(
    store: &ramflux_node_core::FederationRedbStore,
    state: &crate::SharedFederationTrustState,
    router: &RouterMeshClient,
    node_signing_seed: [u8; 32],
    local: &crate::peer_pin::LocalNode,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    let now = now_unix_seconds()?;
    let shutdown = ramflux_node_core::service_shutdown_token();
    retry_outbound_spool_with(store, now, outbound_spool_retry_batch(), &shutdown, |entry| {
        crate::peer_pin::ensure_forward_pin(&entry.forward.target_node_id, state, store, local)?;
        let peer = resolve_forward_peer(&entry.forward, state)?;
        let forward = refresh_spooled_forward(&entry.forward, node_signing_seed, |envelope| {
            attach_forward_source_authority(envelope, router)
        })?;
        send_signed_forward_to_peer(router, &peer, &forward)
            .map(|response| response.delivery.outcome)
    })
}

fn retry_outbound_spool_with(
    store: &ramflux_node_core::FederationRedbStore,
    now: u64,
    batch: usize,
    shutdown: &tokio_util::sync::CancellationToken,
    mut send: impl FnMut(
        &ramflux_node_core::FederationOutboundSpoolEntry,
    ) -> Result<String, ramflux_node_core::NodeCoreError>,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    let expired = store.sweep_delivery_retention(now, false)?;
    if expired > 0 {
        tracing::info!(expired, "expired federation outbound spool entries");
    }
    let mut blocked_peers = BTreeSet::new();
    for entry in store.list_pending_outbound(batch)? {
        if shutdown.is_cancelled() {
            break;
        }
        if blocked_peers.contains(&entry.peer_node_id) {
            continue;
        }
        match send(&entry) {
            Ok(outcome) if crate::ingress_policy::is_permanent_outcome(&outcome) => {
                dead_letter_permanent(store, &entry.peer_node_id, entry.seq, &outcome, now)?;
            }
            Ok(outcome) if outcome == "rejected_limit" => {
                store.record_outbound_attempt(&entry.peer_node_id, entry.seq)?;
                tracing::warn!(
                    peer_node_id = %entry.peer_node_id,
                    seq = entry.seq,
                    %outcome,
                    "federation outbound spool retry rate-limited; deferred"
                );
                blocked_peers.insert(entry.peer_node_id);
            }
            Ok(outcome) => {
                store.mark_outbound_delivered(&entry.peer_node_id, entry.seq)?;
                tracing::info!(peer_node_id = %entry.peer_node_id, seq = entry.seq, %outcome, "delivered federation outbound spool entry");
            }
            Err(ramflux_node_core::NodeCoreError::SourceAuthorityRefused { reason_code }) => {
                store.dead_letter_outbound(&entry.peer_node_id, entry.seq, reason_code, now)?;
                let dead_letters = store.outbound_dead_letter_count()?;
                tracing::warn!(peer_node_id = %entry.peer_node_id, seq = entry.seq, ?reason_code, dead_letters, "dead-lettered federation outbound spool entry");
            }
            Err(error) => {
                if let Some(outcome) = crate::ingress_policy::permanent_outcome(&error) {
                    dead_letter_permanent(store, &entry.peer_node_id, entry.seq, outcome, now)?;
                } else {
                    store.record_outbound_attempt(&entry.peer_node_id, entry.seq)?;
                    tracing::warn!(peer_node_id = %entry.peer_node_id, seq = entry.seq, %error, "federation outbound spool retry deferred");
                    blocked_peers.insert(entry.peer_node_id);
                }
            }
        }
    }
    Ok(())
}

/// Resign with the mounted node key a direct forward uses. Trust state does not store that seed:
/// startup keeps it on the discovery surface, and `save_state` removes any legacy copy.
fn refresh_spooled_forward(
    retained: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    node_signing_seed: [u8; 32],
    refresh: impl FnOnce(
        &mut ramflux_protocol::Envelope,
    ) -> Result<(), ramflux_node_core::NodeCoreError>,
) -> Result<ramflux_node_core::FederatedEnvelopeForwardRequest, ramflux_node_core::NodeCoreError> {
    let mut current = retained.clone();
    refresh(&mut current.envelope)?;
    ramflux_node_core::sign_federated_envelope_forward(&mut current, node_signing_seed)?;
    Ok(current)
}

fn spool_failed_forward(
    store: &ramflux_node_core::FederationRedbStore,
    signed_request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    send_error: &ramflux_node_core::NodeCoreError,
) -> Result<ramflux_node_core::FederatedEnvelopeForwardResponse, ramflux_node_core::NodeCoreError> {
    let entry = store.spool_outbound_forward(
        &signed_request.target_node_id,
        signed_request,
        now_unix_seconds()?,
        outbound_spool_ttl_seconds(),
    )?;
    tracing::warn!(
        spool_seq = entry.seq,
        error = %send_error,
        "federation peer unavailable; persisted outbound forward to spool"
    );
    tracing::debug!(
        source_node_id = %signed_request.source_node_id,
        target_node_id = %signed_request.target_node_id,
        envelope_id = %signed_request.envelope.envelope_id,
        target_delivery_id = %signed_request.envelope.target_delivery_id,
        "federation peer unavailable; spooled outbound forward ids"
    );
    Ok(spooled_forward_response(signed_request))
}

fn spooled_forward_response(
    signed_request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
) -> ramflux_node_core::FederatedEnvelopeForwardResponse {
    ramflux_node_core::FederatedEnvelopeForwardResponse {
        accepted: true,
        source_node_id: signed_request.source_node_id.clone(),
        target_node_id: signed_request.target_node_id.clone(),
        delivery: ramflux_node_core::EnvelopeSubmitResponse {
            migration_refusal: None,
            outcome: "federation_spooled_offline_peer".to_owned(),
            target_delivery_id: signed_request.envelope.target_delivery_id.clone(),
            inbox_seq: None,
            cursor: None,
            nack: None,
        },
    }
}

fn permanent_forward_response(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    outcome: &str,
) -> ramflux_node_core::FederatedEnvelopeForwardResponse {
    ramflux_node_core::FederatedEnvelopeForwardResponse {
        accepted: false,
        source_node_id: request.source_node_id.clone(),
        target_node_id: request.target_node_id.clone(),
        delivery: refused_submit(&request.envelope.target_delivery_id, outcome),
    }
}

fn refused_submit(
    target_delivery_id: &str,
    outcome: &str,
) -> ramflux_node_core::EnvelopeSubmitResponse {
    ramflux_node_core::EnvelopeSubmitResponse {
        migration_refusal: None,
        outcome: outcome.to_owned(),
        target_delivery_id: target_delivery_id.to_owned(),
        inbox_seq: None,
        cursor: None,
        nack: None,
    }
}

fn dead_letter_reason(outcome: &str) -> ramflux_node_core::EnvelopeAuthorityReason {
    match outcome {
        "rejected_limit" => ramflux_node_core::EnvelopeAuthorityReason::Limit,
        "rejected_blocked" => ramflux_node_core::EnvelopeAuthorityReason::Blocked,
        "rejected_malformed" => ramflux_node_core::EnvelopeAuthorityReason::Malformed,
        _ => ramflux_node_core::EnvelopeAuthorityReason::AuthorityMismatch,
    }
}

fn dead_letter_permanent(
    store: &ramflux_node_core::FederationRedbStore,
    peer_node_id: &str,
    seq: u64,
    outcome: &str,
    now: u64,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    store.dead_letter_outbound(peer_node_id, seq, dead_letter_reason(outcome), now)?;
    let dead_letters = store.outbound_dead_letter_count()?;
    tracing::warn!(
        peer_node_id,
        seq,
        outcome,
        dead_letters,
        "dead-lettered federation outbound spool entry after a permanent refusal"
    );
    Ok(())
}

fn inbound_json_len(envelope: &ramflux_protocol::Envelope) -> Result<u64, &'static str> {
    let bytes = serde_json::to_vec(envelope).map_err(|_| "rejected_malformed")?;
    u64::try_from(bytes.len()).map_err(|_| "rejected_malformed")
}

/// Policy and proof failures on an inbound forward are permanent. A poisoned lock is not.
fn receive_verify_refusal(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    error: ramflux_node_core::NodeCoreError,
) -> Result<ramflux_node_core::FederatedEnvelopeForwardResponse, ramflux_node_core::NodeCoreError> {
    let text = error.to_string();
    if text.contains("lock poisoned") {
        return Err(error);
    }
    if text.contains("federation delivery paused") {
        return Ok(permanent_forward_response(request, "rejected_blocked"));
    }
    match crate::ingress_policy::permanent_outcome(&error) {
        Some(outcome) => Ok(permanent_forward_response(request, outcome)),
        None => Ok(permanent_forward_response(request, "rejected_authority")),
    }
}

fn classify_router_delivery(
    target_delivery_id: &str,
    delivery: Result<ramflux_node_core::EnvelopeSubmitResponse, ramflux_node_core::NodeCoreError>,
) -> Result<ramflux_node_core::EnvelopeSubmitResponse, ramflux_node_core::NodeCoreError> {
    match delivery {
        Ok(delivery) => Ok(delivery),
        Err(error) => match crate::ingress_policy::permanent_outcome(&error) {
            Some(outcome) => Ok(refused_submit(target_delivery_id, outcome)),
            None => Err(error),
        },
    }
}

fn outbound_spool_ttl_seconds() -> u64 {
    env_u64("RAMFLUX_FEDERATION_SPOOL_TTL_SECONDS", DEFAULT_OUTBOUND_SPOOL_TTL_SECONDS)
}

fn outbound_spool_retry_interval_seconds() -> u64 {
    env_u64(
        "RAMFLUX_FEDERATION_SPOOL_RETRY_INTERVAL_SECS",
        DEFAULT_OUTBOUND_SPOOL_RETRY_INTERVAL_SECONDS,
    )
}

fn outbound_spool_retry_batch() -> usize {
    usize::try_from(env_u64(
        "RAMFLUX_FEDERATION_SPOOL_RETRY_BATCH",
        DEFAULT_OUTBOUND_SPOOL_RETRY_BATCH as u64,
    ))
    .unwrap_or(DEFAULT_OUTBOUND_SPOOL_RETRY_BATCH)
    .max(1)
}

fn env_u64(name: &str, default_value: u64) -> u64 {
    ramflux_node_core::environment::parsed::<u64>(name).unwrap_or(default_value)
}

fn send_signed_forward_to_peer_over_tcp(
    router: &RouterMeshClient,
    peer: &ForwardPeer,
    peer_ca_pems: &[String],
    signed_request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
) -> Result<ramflux_node_core::FederatedEnvelopeForwardResponse, ramflux_node_core::NodeCoreError> {
    router
        .client
        .post_signed_federation_envelope(&peer.endpoint, &router.tls, peer_ca_pems, signed_request)
        .map_err(|source| {
            tracing::error!(
                source_node_id = %signed_request.source_node_id,
                target_node_id = %signed_request.target_node_id,
                peer_endpoint = %peer.endpoint,
                peer_ca_len = peer.peer_ca_cert_pem.len(),
                error = %source,
                "federation forward peer mesh request failed"
            );
            ramflux_node_core::NodeCoreError::ItestHttp(source.to_string())
        })
}

pub(crate) fn handle_s8_receive_envelope(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    state: &crate::SharedFederationTrustState,
    store: &ramflux_node_core::FederationRedbStore,
    router: &RouterMeshClient,
    discovery: &FederationDiscoverySurface,
    observability: Option<&FederationMeshObservability>,
) -> Result<ramflux_node_core::FederatedEnvelopeForwardResponse, ramflux_node_core::NodeCoreError> {
    if ramflux_protocol::ephemeral::require_durable(&request.envelope).is_err() {
        return Ok(crate::durable_mode::refused_forward(request));
    }
    let total_started = std::time::Instant::now();
    let step_started = std::time::Instant::now();
    ensure_receive_target_node(request, &discovery.node_id)?;
    if let Some(observability) = observability {
        observability.record_receive_target_check(step_started.elapsed());
    }
    let now = now_unix_seconds()?;
    if let Err(error) = verify_inbound_federated_forward(request, state, now, observability) {
        return receive_verify_refusal(request, error);
    }
    let home = crate::source_home::from_pin(state, &request.source_node_id)?;
    admit_authenticated_receive(
        request,
        store,
        router,
        observability,
        AuthenticatedReceive { now, total_started, home },
    )
}

struct AuthenticatedReceive {
    now: u64,
    total_started: std::time::Instant,
    home: Option<crate::source_home::VerifiedSourceHome>,
}

fn admit_authenticated_receive(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    store: &ramflux_node_core::FederationRedbStore,
    router: &RouterMeshClient,
    observability: Option<&FederationMeshObservability>,
    delivery: AuthenticatedReceive,
) -> Result<ramflux_node_core::FederatedEnvelopeForwardResponse, ramflux_node_core::NodeCoreError> {
    let bytes = match inbound_json_len(&request.envelope) {
        Ok(bytes) => bytes,
        Err(outcome) => return Ok(permanent_forward_response(request, outcome)),
    };
    let (authority, source) =
        match ramflux_node_core::DeviceAuthKeyResponse::forwarded_envelope_source(&request.envelope)
        {
            Ok(pair) => pair,
            Err(error) => return receive_verify_refusal(request, error),
        };
    // A committed receipt returns before either counter. Device authentication has to
    // precede this peek, because the replay key is the authenticated device. The
    // attempt and delivery charges run in `deliver_reserved`, after the seen-table
    // lease, so an in-flight duplicate is not charged either.
    let AuthenticatedReceive { now, total_started, home } = delivery;
    if request.migration_evidence.is_none()
        && store.inbound_forward_committed(&source, request, now)?
    {
        return Ok(duplicate_forward_response(request));
    }
    let tuple = ramflux_node_core::FederationRedbStore::inbound_replay_tuple(&source, request);
    let attempt_lease_seconds =
        ramflux_transport::router_post_worst_case_timeout().as_secs().saturating_mul(2).max(1);
    let response = handle_verified_s8_receive_envelope(
        request,
        store,
        observability,
        InboundForwardTiming { now, total_started, attempt_lease_seconds },
        || deliver_reserved(request, router, &tuple, bytes, now, home.as_ref()),
    )?;
    if response.accepted
        && matches!(response.delivery.outcome.as_str(), "online" | "offline_queued")
        && let Some(gateway_endpoint) = router.gateway_endpoint.as_deref()
    {
        let mut delivered_envelope = request.envelope.clone();
        crate::source_home::apply(&mut delivered_envelope, home.as_ref());
        let notify_request = ramflux_node_core::GatewayFederatedDeliverRequest {
            source_identity: source.storage_key().to_owned(),
            source_epoch: authority.device_epoch,
            source_branch_public_key: authority.branch_public_key.clone(),
            outcome: response.delivery.outcome.clone(),
            target_delivery_id: response.delivery.target_delivery_id.clone(),
            inbox_seq: response.delivery.inbox_seq,
            envelope: delivered_envelope,
            call: request.call.clone().filter(|c| !c.is_empty()),
        };
        crate::notify_gateway_federated_deliver(router, gateway_endpoint, &notify_request);
    }
    Ok(response)
}

fn deliver_reserved(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    router: &RouterMeshClient,
    tuple: &str,
    bytes: u64,
    now: u64,
    home: Option<&crate::source_home::VerifiedSourceHome>,
) -> Result<ramflux_node_core::EnvelopeSubmitResponse, ramflux_node_core::NodeCoreError> {
    // A tuple reserved this hour is a retry of a charge that already succeeded.
    // Do not spend another attempt, and do not turn that retry into `rejected_limit`.
    if !crate::ingress_policy::delivery_reserved(tuple, now)
        && let Err(outcome) = crate::ingress_policy::note_attempt(&request.source_node_id, now)
    {
        return Ok(refused_submit(&request.envelope.target_delivery_id, outcome));
    }
    if let Err(outcome) = crate::ingress_policy::reserve_delivery(
        tuple,
        &request.source_node_id,
        &request.envelope.target_delivery_id,
        bytes,
        now,
    ) {
        return Ok(refused_submit(&request.envelope.target_delivery_id, outcome));
    }
    let mut posted = request.clone();
    crate::source_home::apply(&mut posted.envelope, home);
    classify_router_delivery(
        &request.envelope.target_delivery_id,
        post_inbound_to_router(
            &posted,
            ramflux_node_core::home_migration_enabled()?,
            |path, body| router_post_json(router, path, body),
        ),
    )
}

// The trusted federation service supplies the peer identity from the verified request.
pub(crate) fn post_inbound_to_router<F>(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    migration_enabled: bool,
    post: F,
) -> Result<ramflux_node_core::EnvelopeSubmitResponse, ramflux_node_core::NodeCoreError>
where
    F: FnOnce(
        &str,
        &serde_json::Value,
    ) -> Result<serde_json::Value, ramflux_node_core::NodeCoreError>,
{
    if ramflux_protocol::ephemeral::require_durable(&request.envelope).is_err() {
        return Ok(crate::durable_mode::rejected_security(&request.envelope));
    }
    if request.migration_evidence.is_none() {
        // Node-internal context. The envelope bytes are unchanged; the verified source
        // node travels beside them so pin quota is not a shared bucket.
        let response = post(
            "/mvp0/envelope",
            &serde_json::json!({
                "verified_source_node_id": request.source_node_id,
                "envelope": request.envelope,
                "send_cost": request.send_cost,
            }),
        )?;
        return serde_json::from_value(response)
            .map_err(|e| ramflux_node_core::NodeCoreError::ItestJson(e.to_string()));
    }
    if !migration_enabled {
        return Ok(ramflux_node_core::EnvelopeSubmitResponse {
            migration_refusal: None,
            outcome: "forward_retryable".into(),
            target_delivery_id: request.envelope.target_delivery_id.clone(),
            inbox_seq: None,
            cursor: None,
            nack: None,
        });
    }
    post_forwarded_to_router(request, |path, body| {
        let body = serde_json::to_value(body)
            .map_err(|e| ramflux_node_core::NodeCoreError::ItestJson(e.to_string()))?;
        serde_json::from_value(post(path, &body)?)
            .map_err(|e| ramflux_node_core::NodeCoreError::ItestJson(e.to_string()))
    })
}

#[derive(serde::Deserialize)]
pub(crate) struct ForwardedRouterResponse {
    accepted: bool,
    retryable: bool,
    delivery: Option<ramflux_node_core::EnvelopeSubmitResponse>,
}

pub(crate) fn post_forwarded_to_router<F>(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    post: F,
) -> Result<ramflux_node_core::EnvelopeSubmitResponse, ramflux_node_core::NodeCoreError>
where
    F: FnOnce(
        &str,
        &ramflux_node_core::ForwardedEnvelopeRequest,
    ) -> Result<ForwardedRouterResponse, ramflux_node_core::NodeCoreError>,
{
    if ramflux_protocol::ephemeral::require_durable(&request.envelope).is_err() {
        return Ok(crate::durable_mode::rejected_security(&request.envelope));
    }
    let response = post(
        "/mvp0/envelope/forwarded",
        &ramflux_node_core::ForwardedEnvelopeRequest {
            peer_node_id: request.source_node_id.clone(),
            envelope: request.envelope.clone(),
            migration_evidence: request.migration_evidence.clone(),
            send_cost: request.send_cost.clone(),
        },
    )?;
    if response.accepted && !response.retryable {
        return response
            .delivery
            .filter(|delivery| {
                matches!(
                    delivery.outcome.as_str(),
                    "online" | "offline_queued" | "duplicate_federated_forward"
                )
            })
            .ok_or_else(|| {
                ramflux_node_core::NodeCoreError::ItestHttp(
                    "forwarded router acceptance missing durable delivery".into(),
                )
            });
    }
    Ok(ramflux_node_core::EnvelopeSubmitResponse {
        migration_refusal: None,
        outcome: if response.retryable { "forward_retryable" } else { "forward_rejected" }.into(),
        target_delivery_id: request.envelope.target_delivery_id.clone(),
        inbox_seq: None,
        cursor: None,
        nack: None,
    })
}

#[derive(Clone, Copy)]
struct InboundForwardTiming {
    now: u64,
    total_started: std::time::Instant,
    attempt_lease_seconds: u64,
}

fn handle_verified_s8_receive_envelope<F>(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    store: &ramflux_node_core::FederationRedbStore,
    observability: Option<&FederationMeshObservability>,
    timing: InboundForwardTiming,
    deliver: F,
) -> Result<ramflux_node_core::FederatedEnvelopeForwardResponse, ramflux_node_core::NodeCoreError>
where
    F: FnOnce() -> Result<
        ramflux_node_core::EnvelopeSubmitResponse,
        ramflux_node_core::NodeCoreError,
    >,
{
    let (_, source) =
        ramflux_node_core::DeviceAuthKeyResponse::forwarded_envelope_source(&request.envelope)?;
    tracing::info!(
        path = "/mvp0/envelope/forwarded",
        "accepted federated envelope proof and delivering to local router"
    );
    tracing::debug!(
        source_node_id = request.source_node_id,
        target_node_id = request.target_node_id,
        envelope_id = request.envelope.envelope_id,
        target_delivery_id = request.envelope.target_delivery_id,
        "accepted federated envelope proof ids"
    );
    let step_started = std::time::Instant::now();
    // Migration retries must reach the router's durable tuple receipt. A federation
    // seen record cannot establish inbox activation or durable acceptance at B.
    let delivery = if request.migration_evidence.is_some() {
        Some(deliver()?)
    } else {
        store.deliver_inbound_forward_once_with_lease(
            &source,
            request,
            timing.now,
            timing.attempt_lease_seconds,
            deliver,
        )?
    };
    let Some(delivery) = delivery else {
        tracing::info!("deduplicated replayed federated envelope before local router delivery");
        return Ok(duplicate_forward_response(request));
    };
    if let Some(observability) = observability {
        observability.record_receive_router_post(step_started.elapsed());
    }
    tracing::info!(outcome = %delivery.outcome, "delivered inbound federated envelope to local router");
    tracing::debug!(
        source_node_id = %request.source_node_id,
        target_node_id = %request.target_node_id,
        envelope_id = %request.envelope.envelope_id,
        target_delivery_id = %request.envelope.target_delivery_id,
        "delivered inbound federated envelope ids"
    );
    let response = ramflux_node_core::FederatedEnvelopeForwardResponse {
        accepted: matches!(
            delivery.outcome.as_str(),
            "online" | "offline_queued" | "duplicate_federated_forward"
        ),
        source_node_id: request.source_node_id.clone(),
        target_node_id: request.target_node_id.clone(),
        delivery,
    };
    if let Some(observability) = observability {
        observability.record_receive_total(timing.total_started.elapsed());
    }
    Ok(response)
}

fn verify_inbound_federated_forward(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    state: &crate::SharedFederationTrustState,
    now: u64,
    observability: Option<&FederationMeshObservability>,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    let step_started = std::time::Instant::now();
    let state = state.snapshot()?;
    if let Some(observability) = observability {
        observability.record_receive_trust_snapshot(step_started.elapsed());
    }
    let step_started = std::time::Instant::now();
    state.ensure_federated_envelope_allowed(request, &request.source_node_id, now)?;
    if let Some(observability) = observability {
        observability.record_receive_policy_check(step_started.elapsed());
    }
    let step_started = std::time::Instant::now();
    let pinned_public_key =
        state.pinned_node_public_key(&request.source_node_id).ok_or_else(|| {
            ramflux_node_core::NodeCoreError::ItestHttp(format!(
                "missing federation pin for {}",
                request.source_node_id
            ))
        })?;
    if let Some(observability) = observability {
        observability.record_receive_pin_lookup(step_started.elapsed());
    }
    let step_started = std::time::Instant::now();
    let verify_timings = ramflux_node_core::verify_federated_envelope_forward_with_timings(
        request,
        &pinned_public_key,
    )?;
    if let Some(observability) = observability {
        observability.record_receive_signature_verify(step_started.elapsed());
        observability.record_receive_signature_segments(verify_timings);
    }
    tracing::debug!(
        source_node_id = %request.source_node_id,
        target_node_id = %request.target_node_id,
        envelope_id = %request.envelope.envelope_id,
        target_delivery_id = %request.envelope.target_delivery_id,
        "verified federated envelope against pinned source node key"
    );
    Ok(())
}

fn duplicate_forward_response(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
) -> ramflux_node_core::FederatedEnvelopeForwardResponse {
    ramflux_node_core::FederatedEnvelopeForwardResponse {
        accepted: false,
        source_node_id: request.source_node_id.clone(),
        target_node_id: request.target_node_id.clone(),
        delivery: ramflux_node_core::EnvelopeSubmitResponse {
            migration_refusal: None,
            outcome: "duplicate_federated_forward".to_owned(),
            target_delivery_id: request.envelope.target_delivery_id.clone(),
            inbox_seq: None,
            cursor: None,
            nack: None,
        },
    }
}

pub(crate) fn ensure_receive_target_node(
    request: &ramflux_node_core::FederatedEnvelopeForwardRequest,
    local_node_id: &str,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    if request.target_node_id != local_node_id {
        return Err(ramflux_node_core::NodeCoreError::ItestHttp(format!(
            "federation inbound target {} is not local node {}",
            request.target_node_id, local_node_id
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    mod outbound_migration;

    fn inbound_timing(now: u64) -> InboundForwardTiming {
        InboundForwardTiming {
            now,
            total_started: std::time::Instant::now(),
            attempt_lease_seconds: 20,
        }
    }

    fn inbound_handler_request()
    -> Result<ramflux_node_core::FederatedEnvelopeForwardRequest, Box<dyn std::error::Error>> {
        let mut request = retained_forward()?;
        let root = ramflux_crypto::create_identity_root("alice", [0x91; 32]);
        let agreement = ramflux_crypto::X25519KeyPair::from_seed([0x92; 32]);
        let (signing_key_commitment, agreement_key_commitment) =
            ramflux_crypto::device_key_commitments(
                &ramflux_crypto::fixture_public_key_base64url(),
                &ramflux_protocol::encode_base64url(agreement.public),
            )?;
        let signed_device_set = ramflux_crypto::sign_device_set(
            &root,
            ramflux_crypto::DeviceSetSigningInput {
                principal_kind: ramflux_protocol::PrincipalKind::Human,
                device_set_epoch: 1,
                devices: vec![ramflux_protocol::SignedDeviceSetEntry {
                    device_id: "first".to_owned(),
                    device_epoch: 1,
                    signing_key_commitment,
                    agreement_key_commitment,
                    status: ramflux_protocol::DeviceSetStatus::Active,
                    revoked_at: None,
                }],
            },
        )?;
        let authority = ramflux_node_core::DeviceAuthKeyResponse {
            custody_authority: None,
            root_public_key: Some(ramflux_protocol::encode_base64url(
                root.signing_key.verifying_key().to_bytes(),
            )),
            signed_device_set: Some(signed_device_set),
            principal_id: "alice".to_owned(),
            device_id: "first".to_owned(),
            device_epoch: 1,
            branch_public_key: ramflux_crypto::fixture_public_key_base64url(),
            target_delivery_id: "peer".to_owned(),
            revoked: false,
        };
        let source = authority.authenticated_device_identity()?;
        request.envelope.source_principal_id = "alice".to_owned();
        request.envelope.source_device_id = "first".to_owned();
        request.envelope.ext.ext.remove("source_device_authority");
        request.envelope.ext.ext.insert(
            "source_root_commitment".to_owned(),
            serde_json::json!(source.root_commitment()),
        );
        request.envelope.signed.signature =
            ramflux_crypto::sign_protocol_object(&request.envelope)?;
        request
            .envelope
            .ext
            .ext
            .insert("source_device_authority".to_owned(), serde_json::to_value(authority)?);
        Ok(request)
    }

    fn retained_forward()
    -> Result<ramflux_node_core::FederatedEnvelopeForwardRequest, Box<dyn std::error::Error>> {
        let request: ramflux_node_core::FederatedEnvelopeForwardRequest = serde_json::from_value(
            serde_json::json!({
                "admin_token":"", "source_node_id":"node-a.example", "target_node_id":"node-b.example",
                "delivery_class":"opaque_event", "required_capability":"opaque_delivery",
                "signing_key_id":"node-a.example","signature_alg":"ed25519","signature":"",
                "envelope": {
                    "schema":"ramflux.envelope.v2","version":2,"domain":"ramflux.envelope.v2",
                    "ext":{"source_device_authority":{"epoch":1}},
                    "signing_key_id":"device","signature_alg":"ed25519","signature":"retained-device-signature",
                    "envelope_id":"retained","source_principal_id":"alice","source_device_id":"first",
                    "target_delivery_id":"peer","routing_set_id":null,"delivery_class":"message",
                    "priority":"normal","ttl":600,"created_at":1_760_000_000,"encrypted_payload":"UkYxQwEAAAAQBwcHBwcHBwcHBwcHBwcHBwAAAAA","payload_hash": ramflux_crypto::blake3_256_base64url(ramflux_protocol::domain::ENVELOPE, b"UkYxQwEAAAAQBwcHBwcHBwcHBwcHBwcHBwAAAAA"),"delivery_mode":"durable","collapse_tag": ramflux_protocol::encode_base64url([0x22_u8; 32]),"report_commitment": ramflux_protocol::encode_base64url([0x33_u8; 32])
                }
            }),
        )?;
        Ok(request)
    }
    #[test]
    fn shutdown_during_spool_batch_stops_before_next_send() -> Result<(), Box<dyn std::error::Error>>
    {
        let path = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "rf-spool-cancel-{}",
                ramflux_protocol::encode_base64url(&ramflux_crypto::random_32()?[..8])
            ));
        let store = ramflux_node_core::FederationRedbStore::open(&path)?;
        let forward = retained_forward()?;
        for _ in 0..64 {
            store.spool_outbound_forward(&forward.target_node_id, &forward, 100, 1000)?;
        }
        let shutdown = tokio_util::sync::CancellationToken::new();
        let (started, receive) = std::sync::mpsc::channel();
        std::thread::scope(|scope| -> Result<(), Box<dyn std::error::Error>> {
            let worker = scope.spawn(|| {
                retry_outbound_spool_with(&store, 101, 64, &shutdown, |_| {
                    assert!(started.send(()).is_ok());
                    while !shutdown.is_cancelled() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    // Model one in-flight send: it still completes after the cancellation.
                    Ok("delivered".into())
                })
            });
            let entered = receive.recv_timeout(Duration::from_secs(1));
            let cancelled_at = std::time::Instant::now();
            shutdown.cancel();
            assert!(entered.is_ok());
            worker.join().map_err(|_| "retry worker panicked")??;
            assert!(cancelled_at.elapsed() < Duration::from_secs(1));
            Ok(())
        })?;
        assert_eq!(store.list_pending_outbound(64)?.len(), 63);
        drop(store);
        Ok(())
    }
    #[test]
    fn revoked_spool_head_is_dead_lettered_durably_and_other_sender_to_same_peer_delivers()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "rf-spool-r9-{}",
                ramflux_protocol::encode_base64url(&ramflux_crypto::random_32()?[..8])
            ));
        let store = ramflux_node_core::FederationRedbStore::open(&path)?;
        let first = retained_forward()?;
        let mut second = first.clone();
        second.envelope.envelope_id = "later-bob".into();
        second.envelope.source_principal_id = "bob".into();
        second.envelope.source_device_id = "bob-device".into();
        store.spool_outbound_forward(&first.target_node_id, &first, 100, 1000)?;
        store.spool_outbound_forward(&first.target_node_id, &second, 100, 1000)?;
        let mut attempted = Vec::new();
        retry_outbound_spool_with(
            &store,
            101,
            64,
            &tokio_util::sync::CancellationToken::new(),
            |entry| {
                attempted.push(entry.forward.envelope.envelope_id.clone());
                Err(ramflux_node_core::NodeCoreError::ItestHttp("peer unreachable".into()))
            },
        )?;
        assert_eq!(attempted, vec!["retained"]);
        assert_eq!(store.list_pending_outbound(64)?.len(), 2);
        attempted.clear();
        // The peer returns after the first sender was revoked. Only its entry is terminal.
        retry_outbound_spool_with(
            &store,
            102,
            64,
            &tokio_util::sync::CancellationToken::new(),
            |entry| {
                attempted.push(entry.forward.envelope.envelope_id.clone());
                if entry.forward.envelope.source_principal_id == "alice" {
                    Err(ramflux_node_core::NodeCoreError::SourceAuthorityRefused {
                        reason_code: ramflux_node_core::EnvelopeAuthorityReason::Revoked,
                    })
                } else {
                    Ok("delivered".into())
                }
            },
        )?;
        assert_eq!(attempted, vec!["retained", "later-bob"]);
        assert_eq!(store.list_pending_outbound(64)?.len(), 0);
        assert_eq!(store.outbound_dead_letter_count()?, 1);
        store.dead_letter_outbound(
            &first.target_node_id,
            1,
            ramflux_node_core::EnvelopeAuthorityReason::Revoked,
            103,
        )?;
        assert_eq!(store.outbound_dead_letter_count()?, 1);
        drop(store);
        let store = ramflux_node_core::FederationRedbStore::open(&path)?;
        let dead = store.outbound_dead_letters(64)?;
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].envelope_id, "retained");
        assert_eq!(dead[0].reason_code, ramflux_node_core::EnvelopeAuthorityReason::Revoked);
        assert_eq!(store.outbound_dead_letter_count()?, 1);
        assert_eq!(store.list_pending_outbound(64)?.len(), 0);
        drop(store);
        Ok(())
    }

    #[test]
    fn spool_retry_refreshes_authority_before_resigning_and_refuses_revoked_sources()
    -> Result<(), Box<dyn std::error::Error>> {
        let request = retained_forward()?;
        let refreshed = refresh_spooled_forward(&request, [9; 32], |envelope| {
            envelope
                .ext
                .ext
                .insert("source_device_authority".into(), serde_json::json!({"epoch":2}));
            Ok(())
        })?;
        assert_eq!(refreshed.envelope.ext.ext["source_device_authority"]["epoch"], 2);
        assert_eq!(refreshed.envelope.signed, request.envelope.signed);
        ramflux_node_core::verify_federated_envelope_forward(
            &refreshed,
            &ramflux_crypto::public_key_base64url_from_seed(&[9; 32]),
        )?;
        assert!(
            refresh_spooled_forward(&request, [9; 32], |_| Err(
                ramflux_node_core::NodeCoreError::Unauthorized("revoked".into())
            ))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn receive_target_node_must_match_local_node() {
        let request = ramflux_node_core::FederatedEnvelopeForwardRequest {
            migration_evidence: None,
            signed: ramflux_node_core::default_federation_forward_signed_fields(),
            admin_token: String::new(),
            source_node_id: "node_a.example".to_owned(),
            target_node_id: "node_c.example".to_owned(),
            delivery_class: "opaque_event".to_owned(),
            required_capability: "opaque_delivery".to_owned(),
            envelope: ramflux_protocol::Envelope {
                schema: "ramflux.envelope.v2".to_owned(),
                version: 2,
                domain: "ramflux.envelope.v2".to_owned(),
                ext: ramflux_protocol::Ext::default(),
                signed: ramflux_protocol::SignedFields {
                    signature_alg: ramflux_protocol::SignatureAlg::Ed25519,
                    signing_key_id: "signing_key".to_owned(),
                    signature: "signature".to_owned(),
                },
                envelope_id: "env_wrong_target".to_owned(),
                source_principal_id: "alice".to_owned(),
                source_device_id: "alice_device".to_owned(),
                target_delivery_id: "target_b".to_owned(),
                routing_set_id: None,
                delivery_class: ramflux_protocol::DeliveryClass::Message,
                priority: ramflux_protocol::Priority::Normal,
                ttl: 3_600,
                created_at: 1_760_000_000,
                encrypted_payload: "ciphertext".to_owned(),
                payload_hash: "payload_hash".to_owned(),
                delivery_mode: Some("durable".to_owned()),
                collapse_tag: Some("IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI".to_owned()),
                report_commitment: Some("MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM".to_owned()),
            },
            send_cost: None,
            call: None,
        };

        let rejected = ensure_receive_target_node(&request, "node_b.example");

        assert!(matches!(rejected, Err(ramflux_node_core::NodeCoreError::ItestHttp(_))));
    }

    #[test]
    fn federation_handler_never_reports_concurrent_pending_retry_as_delivered()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "rf-forward-handler-{}",
                ramflux_protocol::encode_base64url(&ramflux_crypto::random_32()?[..8])
            ));
        let store = Arc::new(ramflux_node_core::FederationRedbStore::open(&path)?);
        let router = Arc::new(ramflux_node_core::RouterCore::new());
        let request = Arc::new(inbound_handler_request()?);
        let (_, source) =
            ramflux_node_core::DeviceAuthKeyResponse::forwarded_envelope_source(&request.envelope)?;
        let now = 1_760_000_010;
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder_store = Arc::clone(&store);
        let holder_router = Arc::clone(&router);
        let holder_request = Arc::clone(&request);
        let holder_source = source.clone();
        let holder = std::thread::spawn(move || {
            handle_verified_s8_receive_envelope(
                &holder_request,
                &holder_store,
                None,
                inbound_timing(now),
                || {
                    entered_tx.send(()).map_err(|error| {
                        ramflux_node_core::NodeCoreError::ItestHttp(error.to_string())
                    })?;
                    release_rx.recv().map_err(|error| {
                        ramflux_node_core::NodeCoreError::ItestHttp(error.to_string())
                    })?;
                    match holder_router.submit_envelope_at(
                        &holder_source,
                        holder_request.envelope.clone(),
                        i64::try_from(now).unwrap_or(i64::MAX),
                    ) {
                        ramflux_node_core::RouterSubmitOutcome::OfflineQueued(queued) => {
                            Ok(ramflux_node_core::EnvelopeSubmitResponse {
                                migration_refusal: None,
                                outcome: "offline_queued".to_owned(),
                                target_delivery_id: queued.entry.target_delivery_id,
                                inbox_seq: Some(queued.entry.inbox_seq),
                                cursor: None,
                                nack: None,
                            })
                        }
                        outcome => Err(ramflux_node_core::NodeCoreError::ItestHttp(format!(
                            "unexpected router outcome: {outcome:?}"
                        ))),
                    }
                },
            )
        });
        entered_rx.recv()?;

        let retries = (0..2)
            .map(|_| {
                let retry_store = Arc::clone(&store);
                let retry_request = Arc::clone(&request);
                std::thread::spawn(move || {
                    handle_verified_s8_receive_envelope(
                        &retry_request,
                        &retry_store,
                        None,
                        inbound_timing(now + 1),
                        || {
                            Err(ramflux_node_core::NodeCoreError::ItestHttp(
                                "pending retry reached router".to_owned(),
                            ))
                        },
                    )
                })
            })
            .collect::<Vec<_>>();
        for retry in retries {
            let pending = retry.join().map_err(|_| "retry panicked")??;
            assert!(!pending.accepted);
            assert_eq!(pending.delivery.outcome, "forward_in_progress");
        }

        release_tx.send(())?;
        let committed = holder.join().map_err(|_| "holder panicked")??;
        assert!(committed.accepted);
        assert_eq!(committed.delivery.outcome, "offline_queued");
        let duplicate = handle_verified_s8_receive_envelope(
            &request,
            &store,
            None,
            inbound_timing(now + 2),
            || {
                Err(ramflux_node_core::NodeCoreError::ItestHttp(
                    "committed retry reached router".to_owned(),
                ))
            },
        )?;
        assert!(!duplicate.accepted);
        assert_eq!(duplicate.delivery.outcome, "duplicate_federated_forward");
        assert_eq!(router.resume("peer", 0, 10).len(), 1);
        drop(store);
        Ok(())
    }
    #[test]
    fn inbound_forward_passes_signed_migration_evidence_and_never_reports_dormant_as_accepted()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "rf-migration-carry-{}",
                ramflux_protocol::encode_base64url(&ramflux_crypto::random_32()?[..8])
            ));
        let store = ramflux_node_core::FederationRedbStore::open(&path)?;
        let mut request = inbound_handler_request()?;
        request.migration_evidence = Some(ramflux_node_core::ForwardedMigrationEvidence {
            commit_proof: None,
            retain_until: 1_760_000_500,
            floors: vec![],
        });
        ramflux_node_core::sign_federated_envelope_forward(&mut request, [81; 32])?;
        ramflux_node_core::verify_federated_envelope_forward(
            &request,
            &ramflux_crypto::public_key_base64url_from_seed(&[81; 32]),
        )?;
        let expected = serde_json::to_value(&request.migration_evidence)?;
        for (wire, accepted, outcome) in [
            (
                serde_json::json!({"accepted":false,"retryable":false,"reason":"base_mismatch"}),
                false,
                "forward_rejected",
            ),
            (
                serde_json::json!({"accepted":false,"retryable":true,"reason":"dormant_inbox"}),
                false,
                "forward_retryable",
            ),
            (
                serde_json::json!({"accepted":true,"retryable":false,"delivery":{
                    "outcome":"offline_queued","target_delivery_id":"peer","inbox_seq":1,
                    "cursor":null,"nack":null
                }}),
                true,
                "offline_queued",
            ),
            (
                serde_json::json!({"accepted":true,"retryable":false,"delivery":{
                    "outcome":"duplicate_federated_forward","target_delivery_id":"peer","inbox_seq":null,
                    "cursor":null,"nack":null
                }}),
                true,
                "duplicate_federated_forward",
            ),
        ] {
            let result = handle_verified_s8_receive_envelope(
                &request,
                &store,
                None,
                inbound_timing(1_760_000_010),
                || {
                    post_forwarded_to_router(&request, |path, body| {
                        assert_eq!(path, "/mvp0/envelope/forwarded");
                        assert_eq!(
                            serde_json::to_value(&body.migration_evidence).map_err(|e| {
                                ramflux_node_core::NodeCoreError::ItestJson(e.to_string())
                            })?,
                            expected
                        );
                        assert_eq!(body.envelope, request.envelope);
                        serde_json::from_value(wire)
                            .map_err(|e| ramflux_node_core::NodeCoreError::ItestJson(e.to_string()))
                    })
                },
            )?;
            assert_eq!(result.accepted, accepted);
            assert_eq!(result.delivery.outcome, outcome);
        }
        drop(store);
        Ok(())
    }
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "same native sender proves plain refusal, forwarded acceptance and closed gate"
    )]
    fn federation_without_migration_evidence_uses_plain_ingress_and_refuses_unregistered_foreign_sender()
    -> Result<(), Box<dyn std::error::Error>> {
        use ramflux_crypto::custody::{
            GenesisInput, MasterKey, RecoveryPhrase, SelfSigningKey, create_genesis,
        };
        let now = ramflux_node_core::now_unix_seconds();
        let master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[70; 32])?)?;
        let primary = SelfSigningKey::from_vault_seed(&zeroize::Zeroizing::new([71; 32]));
        let branch =
            ramflux_crypto::create_custody_device_branch("forward-sender", "primary", 1, [72; 32]);
        let agreement = ramflux_crypto::X25519KeyPair::from_seed([73; 32]);
        let record = create_genesis(
            &master,
            &primary,
            &branch,
            &agreement,
            GenesisInput {
                principal_kind: ramflux_protocol::PrincipalKind::Human,
                display_name: "Sender".into(),
                issued_at: now,
                master_cert_id: ramflux_protocol::encode_base64url([74; 32]),
                branch_cert_id: ramflux_protocol::encode_base64url([75; 32]),
                external_human_primary: None,
            },
        )?;
        let path = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "rf-plain-ingress-{}",
                ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
            ));
        let source_store = ramflux_node_core::RouterRedbStore::open(path.with_extension("source"))?;
        let destination_store =
            ramflux_node_core::RouterRedbStore::open(path.with_extension("destination"))?;
        let federation_store = ramflux_node_core::FederationRedbStore::open(&path)?;
        let source = ramflux_node_core::RouterCore::new();
        let destination = ramflux_node_core::RouterCore::new();
        source.publish_custody_record(
            &ramflux_node_core::CustodyPublication { record: record.clone(), compacted_ids: None },
            now,
            &source_store,
        )?;
        let mut request = inbound_handler_request()?;
        request.migration_evidence = None;
        request.envelope.source_principal_id = branch.principal_id.clone();
        request.envelope.source_device_id = branch.device_id.clone();
        request.envelope.created_at = i64::try_from(now)?;
        request.envelope.ext.ext.remove("source_device_authority");
        request
            .envelope
            .ext
            .ext
            .insert("source_root_commitment".into(), serde_json::json!(record.body.account_anchor));
        request.envelope.signed.signature =
            ramflux_crypto::sign_protocol_object_with_device_branch(&branch, &request.envelope)?;
        source.refresh_registered_envelope_authority(&mut request.envelope)?;
        let result = handle_verified_s8_receive_envelope(
            &request,
            &federation_store,
            None,
            inbound_timing(now),
            || {
                post_inbound_to_router(&request, true, |path, body| {
                    assert_eq!(path, "/mvp0/envelope");
                    let verified = body
                        .get("verified_source_node_id")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            ramflux_node_core::NodeCoreError::ItestHttp(
                                "plain ingress omitted the verified source node".into(),
                            )
                        })?;
                    assert_eq!(verified, request.source_node_id);
                    let envelope_value = body.get("envelope").cloned().ok_or_else(|| {
                        ramflux_node_core::NodeCoreError::ItestHttp(
                            "plain ingress omitted the envelope".into(),
                        )
                    })?;
                    let envelope: ramflux_protocol::Envelope =
                        serde_json::from_value(envelope_value).map_err(|e| {
                            ramflux_node_core::NodeCoreError::ItestJson(e.to_string())
                        })?;
                    assert!(
                        destination
                            .authenticated_envelope_source_from(
                                &envelope,
                                Some(&destination_store),
                                ramflux_node_core::RouterEnvelopeOrigin::Federation
                            )
                            .is_err()
                    );
                    Ok(
                        serde_json::json!({"outcome":"rejected_security","target_delivery_id":envelope.target_delivery_id,"inbox_seq":null,"cursor":null,"nack":null}),
                    )
                })
            },
        )?;
        assert!(!result.accepted);
        // A native plain-path durable acceptance uses the federation seen key too.
        let once = handle_verified_s8_receive_envelope(
            &request,
            &federation_store,
            None,
            inbound_timing(now),
            || {
                Ok(ramflux_node_core::EnvelopeSubmitResponse {
                    migration_refusal: None,
                    outcome: "offline_queued".into(),
                    target_delivery_id: request.envelope.target_delivery_id.clone(),
                    inbox_seq: Some(1),
                    cursor: None,
                    nack: None,
                })
            },
        )?;
        assert!(once.accepted);
        let replay = handle_verified_s8_receive_envelope(
            &request,
            &federation_store,
            None,
            inbound_timing(now),
            || {
                Err(ramflux_node_core::NodeCoreError::ItestHttp(
                    "plain native replay reached router".into(),
                ))
            },
        )?;
        assert!(!replay.accepted);
        assert_eq!(replay.delivery.outcome, "duplicate_federated_forward");
        // Positive arm uses the same sender through explicitly enabled migration ingress.
        request.migration_evidence = Some(ramflux_node_core::ForwardedMigrationEvidence {
            commit_proof: None,
            retain_until: i64::try_from(now + 300)?,
            floors: vec![],
        });
        let accepted = post_inbound_to_router(&request, true, |path, body| {
            assert_eq!(path, "/mvp0/envelope/forwarded");
            let body = serde_json::from_value(body.clone())
                .map_err(|e| ramflux_node_core::NodeCoreError::ItestJson(e.to_string()))?;
            assert!(matches!(
                destination.submit_forwarded_envelope(&destination_store, None, body, now)?,
                ramflux_node_core::RouterSubmitOutcome::OfflineQueued(_)
            ));
            Ok(
                serde_json::json!({"accepted":true,"retryable":false,"delivery":{"outcome":"offline_queued","target_delivery_id":"peer","inbox_seq":1,"cursor":null,"nack":null}}),
            )
        })?;
        assert_eq!(accepted.outcome, "offline_queued");
        let disabled = post_inbound_to_router(&request, false, |_, _| {
            Err(ramflux_node_core::NodeCoreError::ItestHttp(
                "closed gate posted migration ingress".into(),
            ))
        })?;
        assert_eq!(disabled.outcome, "forward_retryable");
        drop(source_store);
        drop(destination_store);
        drop(federation_store);
        for file in
            [path.clone(), path.with_extension("source"), path.with_extension("destination")]
        {
            std::fs::remove_file(file)?;
        }
        Ok(())
    }

    fn flow_issue_ca(
        root: &std::path::Path,
    ) -> Result<(std::path::PathBuf, std::path::PathBuf, String), Box<dyn std::error::Error>> {
        let ca_key = root.join("ca-key.pem");
        let ca_cert = root.join("ca.pem");
        let key_str = ca_key.to_str().ok_or("bad ca key path")?;
        let cert_str = ca_cert.to_str().ok_or("bad ca cert path")?;
        for args in [
            vec!["genpkey", "-algorithm", "ED25519", "-out", key_str],
            vec![
                "req",
                "-x509",
                "-new",
                "-key",
                key_str,
                "-out",
                cert_str,
                "-days",
                "30",
                "-subj",
                "/CN=Ramflux Federation Flow Wake Test CA",
            ],
        ] {
            let status = std::process::Command::new("openssl").args(&args).status()?;
            assert!(status.success(), "openssl CA command failed: {status}");
        }
        let mut pem = String::new();
        std::fs::File::open(&ca_cert)?.take(65_537).read_to_string(&mut pem)?;
        if pem.len() > 65_536 {
            return Err("test CA cert exceeds 64 KiB".into());
        }
        Ok((ca_cert, ca_key, pem))
    }

    fn flow_issue_cert(
        root: &std::path::Path,
        ca_cert: &std::path::Path,
        ca_key: &std::path::Path,
        service_id: &str,
        instance_id: Option<&str>,
    ) -> Result<ramflux_transport::MeshTlsConfig, Box<dyn std::error::Error>> {
        let dir = root.join(service_id);
        std::fs::create_dir_all(&dir)?;
        let key = dir.join("key.pem");
        let csr = dir.join("req.csr");
        let cert = dir.join("cert.pem");
        let ext = dir.join("ext.cnf");
        let spiffe = match instance_id {
            Some(id) => format!("spiffe://node-b.example/{service_id}/{id}"),
            None => format!("spiffe://node-b.example/{service_id}"),
        };
        std::fs::write(
            &ext,
            format!(
                "subjectAltName = DNS:{service_id}, DNS:localhost, URI:{spiffe}\n\
                 extendedKeyUsage = serverAuth, clientAuth\nkeyUsage = digitalSignature\n"
            ),
        )?;
        let key_str = key.to_str().ok_or("bad key path")?;
        let csr_str = csr.to_str().ok_or("bad csr path")?;
        let cert_str = cert.to_str().ok_or("bad cert path")?;
        let ca_str = ca_cert.to_str().ok_or("bad ca path")?;
        let ca_key_str = ca_key.to_str().ok_or("bad ca key path")?;
        let ext_str = ext.to_str().ok_or("bad ext path")?;
        let subj = format!("/CN={service_id}");
        for args in [
            vec!["genpkey", "-algorithm", "ED25519", "-out", key_str],
            vec!["req", "-new", "-key", key_str, "-out", csr_str, "-subj", &subj],
            vec![
                "x509",
                "-req",
                "-in",
                csr_str,
                "-CA",
                ca_str,
                "-CAkey",
                ca_key_str,
                "-CAcreateserial",
                "-out",
                cert_str,
                "-days",
                "30",
                "-extfile",
                ext_str,
            ],
        ] {
            let status = std::process::Command::new("openssl").args(&args).status()?;
            assert!(status.success(), "openssl cert command failed: {status}");
        }
        Ok(ramflux_transport::MeshTlsConfig {
            ca_cert: ca_cert.to_path_buf(),
            service_cert: cert,
            service_key: key,
        })
    }

    fn spawn_flow_router_stub(
        router_tls: ramflux_transport::MeshTlsConfig,
        ca_pem: String,
        outcome: &'static str,
        inbox_seq: u64,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let server = ramflux_transport::MeshTlsServer::bind("127.0.0.1:0", &router_tls)?;
        let endpoint = server.local_addr()?.to_string();
        std::thread::spawn(move || {
            let Ok(accepted) = server.accept_authenticated_with_pem_roots(&router_tls, &[ca_pem])
            else {
                return;
            };
            let mut stream = accepted.stream;
            let Ok(Some(req)) = ramflux_transport::read_mesh_http_request(&mut stream) else {
                return;
            };
            if req.path != "/mvp0/envelope" {
                return;
            }
            let Ok(body) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                return;
            };
            let target = body["envelope"]["target_delivery_id"].as_str().unwrap_or("peer");
            let reply = serde_json::json!({
                "outcome": outcome,
                "target_delivery_id": target,
                "inbox_seq": inbox_seq,
                "cursor": null,
            });
            let _ = ramflux_transport::write_mesh_json_response(&mut stream, "200 OK", &reply);
            let _ = ramflux_transport::close_mesh_server_stream(&mut stream);
        });
        Ok(endpoint)
    }

    fn spawn_flow_gateway_quic_stub(
        gateway_tls: ramflux_transport::MeshTlsConfig,
        ca_pem: String,
    ) -> Result<
        (String, std::sync::mpsc::Receiver<ramflux_node_core::GatewayFederatedDeliverRequest>),
        Box<dyn std::error::Error>,
    > {
        let (ep_tx, ep_rx) = std::sync::mpsc::sync_channel::<Result<String, String>>(1);
        let (req_tx, req_rx) = std::sync::mpsc::sync_channel(4);
        std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(error) => {
                    let _ = ep_tx.send(Err(error.to_string()));
                    return;
                }
            };
            runtime.block_on(async move {
                let roots = Arc::new(move || Ok(vec![ca_pem.clone()]));
                let server = match ramflux_transport::MeshQuicServer::bind_with_pem_roots_provider(
                    "127.0.0.1:0",
                    &gateway_tls,
                    roots,
                ) {
                    Ok(server) => server,
                    Err(error) => {
                        let _ = ep_tx.send(Err(error.to_string()));
                        return;
                    }
                };
                let addr = match server.local_addr() {
                    Ok(addr) => addr.to_string(),
                    Err(error) => {
                        let _ = ep_tx.send(Err(error.to_string()));
                        return;
                    }
                };
                let _ = ep_tx.send(Ok(addr));
                let Ok(connection) = server.accept_connection().await else { return };
                let Ok(accepted) =
                    ramflux_transport::MeshQuicServer::accept_request_on_connection(&connection)
                        .await
                else {
                    return;
                };
                if accepted.request.path == ramflux_node_core::GATEWAY_FEDERATED_DELIVER_PATH
                    && let Ok(parsed) = serde_json::from_value::<
                        ramflux_node_core::GatewayFederatedDeliverRequest,
                    >(accepted.request.body.clone())
                {
                    let _ = req_tx.send(parsed);
                    let _ = accepted
                        .write_json_response(
                            200,
                            &ramflux_node_core::GatewayFederatedDeliverResponse {
                                live_delivered: true,
                                wake_dispatched: false,
                            },
                        )
                        .await;
                }
            });
        });
        let endpoint = ep_rx.recv()??;
        Ok((endpoint, req_rx))
    }

    #[test]
    fn admit_authenticated_receive_notifies_gateway_and_ignores_notify_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = ramflux_test_support::TestPath::new().expect("test: allocate temp root");
        let (ca_cert, ca_key, ca_pem) = flow_issue_ca(&root)?;
        let fed_tls = flow_issue_cert(&root, &ca_cert, &ca_key, "ramflux-federation", None)?;
        let router_tls = flow_issue_cert(&root, &ca_cert, &ca_key, "ramflux-router", None)?;
        let gw_tls =
            flow_issue_cert(&root, &ca_cert, &ca_key, "ramflux-gateway", Some("ramflux-gateway"))?;

        // 1. Live gateway QUIC notification receives exact source_identity, source_epoch, and seq.
        let router_ep = spawn_flow_router_stub(router_tls.clone(), ca_pem.clone(), "online", 42)?;
        let (gw_ep, gw_rx) = spawn_flow_gateway_quic_stub(gw_tls, ca_pem.clone())?;
        let store = ramflux_node_core::FederationRedbStore::open(root.join("fed-ok.redb"))?;
        let request = inbound_handler_request()?;
        let router = RouterMeshClient {
            endpoint: router_ep,
            server_name: "ramflux-router".to_owned(),
            tls: fed_tls.clone(),
            client: ramflux_transport::MeshHttpClient::new(),
            async_mesh: None,
            gateway_endpoint: Some(gw_ep),
        };
        let response = admit_authenticated_receive(
            &request,
            &store,
            &router,
            None,
            AuthenticatedReceive {
                now: 1_760_000_000,
                total_started: std::time::Instant::now(),
                home: None,
            },
        )?;
        assert!(response.accepted, "inbound forward must be accepted");
        assert_eq!(response.delivery.outcome, "online");
        let notified = gw_rx.try_recv()?;
        let (_, expected_source) =
            ramflux_node_core::DeviceAuthKeyResponse::forwarded_envelope_source(&request.envelope)?;
        assert_eq!(notified.source_identity, expected_source.storage_key());
        assert_eq!(notified.source_epoch, 1);
        assert_eq!(notified.outcome, "online");
        assert_eq!(notified.target_delivery_id, request.envelope.target_delivery_id);
        assert_eq!(notified.inbox_seq, Some(42));
        assert_eq!(notified.envelope.envelope_id, request.envelope.envelope_id);

        // 2. Unreachable gateway endpoint must log warn only and still return Ok(response).
        let router_ep2 = spawn_flow_router_stub(router_tls, ca_pem, "offline_queued", 7)?;
        let store2 = ramflux_node_core::FederationRedbStore::open(root.join("fed-fail.redb"))?;
        let router2 = RouterMeshClient {
            endpoint: router_ep2,
            server_name: "ramflux-router".to_owned(),
            tls: fed_tls,
            client: ramflux_transport::MeshHttpClient::new(),
            async_mesh: None,
            gateway_endpoint: Some("127.0.0.1:1".to_owned()),
        };
        let mut request2 = inbound_handler_request()?;
        request2.envelope.envelope_id = "retained-2".to_owned();
        let authority = request2.envelope.ext.ext.remove("source_device_authority");
        request2.envelope.signed.signature =
            ramflux_crypto::sign_protocol_object(&request2.envelope)?;
        if let Some(authority) = authority {
            request2.envelope.ext.ext.insert("source_device_authority".to_owned(), authority);
        }
        let response2 = admit_authenticated_receive(
            &request2,
            &store2,
            &router2,
            None,
            AuthenticatedReceive {
                now: 1_760_000_001,
                total_started: std::time::Instant::now(),
                home: None,
            },
        )?;
        assert!(
            response2.accepted,
            "gateway notify failure must not fail committed inbound forward"
        );
        assert_eq!(response2.delivery.outcome, "offline_queued");
        assert_eq!(response2.delivery.inbox_seq, Some(7));
        Ok(())
    }
}
