// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Transport backends for `grpc_h2`, `quic_quinn`, and `https_json`.

mod admitted_mesh_request;
mod backend;
mod bounded_http;
mod bounded_http_dns;
mod bounded_mesh_request;
mod candidate_outer;
#[cfg(all(target_os = "linux", feature = "compio-gateway"))]
mod compio_gateway;
#[cfg(all(target_os = "linux", feature = "compio-mesh"))]
mod compio_mesh;
mod connection_policy;
mod error;
mod gateway_dial;
mod gateway_frame_reader;
#[cfg(all(feature = "http-connect-proxy", not(windows)))]
mod http_connect_proxy;
mod inbound_frame_budget;
pub use inbound_frame_budget::{
    InboundFrameBudget, IngressCharge, read_ingress_quic_frame, read_ingress_stream_frame,
};
mod loopback;
mod mesh_authority;
mod mesh_http;
pub use mesh_authority::MeshAuthorityClient;
mod mesh_quic;
mod mesh_quic_admission;
#[cfg(test)]
mod mesh_quic_handshake_tests;
mod mesh_quic_limited;
mod mesh_request_deadline;
mod mesh_tls;
mod perf_metrics;
mod policy;
mod public_well_known;
mod quic_errors;
mod quic_gateway;
/// Dormant checked QUIC resource policy; constructing a plan starts no runtime.
pub mod rawq_budget;
#[cfg(test)]
mod rawq_budget_tests;
mod relay_carrier;
mod relay_quic_pool;
mod tcp_tls_server;
mod test_node_endpoints;
mod tls_config;
mod tls_provider;
mod types;

pub use admitted_mesh_request::{
    AdmittedMeshHttpRequest, read_bounded_mesh_http_request_with_admission,
};
pub use backend::{GrpcH2Backend, HttpsJsonBackend, QuicQuinnBackend};
pub use bounded_http::{BoundedHttpPost, BoundedHttpTls, bounded_http_post};
pub use bounded_mesh_request::{
    read_bounded_mesh_http_request, read_bounded_mesh_http_request_by_path,
};
pub use candidate_outer::{decode_candidate_outer_frame, encode_candidate_outer_frame};
#[cfg(all(target_os = "linux", feature = "compio-gateway"))]
pub use compio_gateway::{
    CompioGatewayBidiStream, CompioGatewayQuicConnection, CompioGatewayQuicServer,
    CompioGatewayRecvStream, CompioGatewaySendStream,
};
#[cfg(all(target_os = "linux", feature = "compio-mesh"))]
pub use compio_mesh::{
    CompioMeshQuicAcceptedRequest, CompioMeshQuicAcceptedWireRequest, CompioMeshQuicConnection,
    CompioMeshQuicPostcardAcceptedRequest, CompioMeshQuicServer,
    compio_mesh_quic_post_json_with_peer_ca_pems,
};
pub use connection_policy::{
    AUTO_RACE_STAGGER, CarrierKind, DialInputs, DialLeg, DialPlan, NetworkDigest,
    PATH_MEMORY_MAX_NETWORKS, PATH_MEMORY_TTL, PathMemory, SESSION_KEEP_ALIVE_INTERVAL,
    SESSION_MAX_IDLE_TIMEOUT, bind_addr_for_peer,
};
pub use error::TransportError;
pub use gateway_dial::{DialError, DialedGateway, GatewayDialTarget, dial_gateway};
#[cfg(all(feature = "http-connect-proxy", not(windows)))]
pub use http_connect_proxy::{
    HTTP_CONNECT_MAX_RESPONSE_HEAD_BYTES, HttpConnectProxy, ProxyCredentials,
};
pub use loopback::transport_submit_result;
pub use mesh_http::{
    MAX_RAW_MESH_BODY_BYTES, MeshHttpClient, RawMeshPost, RawMeshResponse,
    close_mesh_server_stream, mesh_http_get_json, mesh_http_post_json,
    mesh_http_post_json_with_peer_ca_pems, mesh_http_post_status_body, read_mesh_http_request,
    read_mesh_http_request_limited, write_mesh_json_response, write_mesh_text_response,
};
#[cfg(any(test, feature = "test-support"))]
pub use mesh_quic::mesh_quic_post_postcard_raw_body_with_peer_ca_pems_async;
pub use mesh_quic::{
    MeshQuicAcceptedBiStream, MeshQuicAcceptedRequest, MeshQuicAcceptedWireRequest,
    MeshQuicConnection, MeshQuicPostcardAcceptedRequest, MeshQuicRawPost, MeshQuicServer,
    RAW_BODY_PATH_PREFIX, mesh_quic_get_json_with_peer_ca_pems,
    mesh_quic_get_json_with_peer_ca_pems_async, mesh_quic_post_json_with_peer_ca_pems,
    mesh_quic_post_json_with_peer_ca_pems_and_instance,
    mesh_quic_post_json_with_peer_ca_pems_async, mesh_quic_post_postcard_with_peer_ca_pems_async,
    mesh_quic_post_raw_with_peer_ca_pems_async, mesh_quic_post_signed_envelope,
};
#[cfg(any(test, feature = "test-support"))]
pub use mesh_quic_limited::mesh_quic_exchange_raw_response_frame;
pub use mesh_quic_limited::{
    LIMITED_ENVELOPE_SLACK, MeshQuicLimitedIngress, MeshQuicLimitedRequest,
    MeshQuicLimitedResponder, mesh_quic_exchange_raw_frame,
};
pub use mesh_request_deadline::{
    MeshRequestDeadline, mesh_request_deadline, mesh_socket_request_deadline,
};
pub use mesh_tls::{
    MeshTlsAcceptedStream, MeshTlsServer, MeshTlsServerStream, authenticate_federation_tcp_stream,
    authenticate_tcp_stream, authenticate_tcp_stream_with_pem_roots,
    extract_spiffe_uri_from_certificate,
};
pub use perf_metrics::{MeshHttpPerfSnapshot, mesh_perf_reset, mesh_perf_snapshot};
pub use public_well_known::{
    checked_mesh_address, checked_mesh_address_until, fetch_server_well_known,
    fetch_server_well_known_until, public_mesh_endpoint,
};
pub use test_node_endpoints::{TestNodeEndpoints, test_node_discovery_origin, test_node_endpoints};

/// Worst-case wall-clock budget for a router post, including QUIC probing and HTTP fallback.
#[must_use]
pub fn router_post_worst_case_timeout() -> std::time::Duration {
    mesh_quic::mesh_quic_post_worst_case_timeout()
        .saturating_add(mesh_http::mesh_http_post_worst_case_timeout())
}
pub use policy::{
    ShutdownDrain, ShutdownDrainPermit, TransportBackpressure, TransportBackpressurePermit,
    TransportRetryPolicy, retry_with_policy,
};
#[cfg(feature = "test-support")]
pub use quic_gateway::encode_gateway_session_frame_for_test;
pub use quic_gateway::{
    GatewaySessionFrameFuture, GatewaySessionFrameSink, GatewaySessionFrameSource,
    GatewaySessionTransport, GatewayTcpTlsStream, IngressFrameSource, QuicConnectPhase,
    QuicGatewayBidiStream, QuicGatewayClient, QuicRequestPhase, RelayClientQuicConfig,
    TcpTlsGatewayBidiStream, TcpTlsGatewayClient, drain_abandoned_quic, read_gateway_session_json,
    read_quic_json_frame, relay_client_quic_health, write_gateway_session_json,
    write_quic_json_frame, write_quic_json_message,
};
pub use relay_carrier::{RelayCarrierHint, RelayCarrierHintSource};
pub use relay_quic_pool::{
    RelayQuicBindFamily, RelayQuicCapacity, RelayQuicPool, RelayQuicPoolConfig, RelayQuicPoolKey,
    RelayQuicPoolMetricsSnapshot, RelayQuicRequestError, RelayQuicTimeouts,
};
pub use tcp_tls_server::{TcpTlsFrameHandshake, TcpTlsFrameIncoming, TcpTlsFrameListener};
pub use tls_config::{
    mesh_server_config, quic_gateway_client_config, quic_gateway_server_config,
    quic_gateway_session_client_config, tcp_gateway_client_config, tcp_gateway_server_config,
};
pub use tls_provider::{
    TLS_KX_LOG_TARGET, ensure_tls_crypto_provider_installed, tls_client_config_builder,
    tls_crypto_provider, tls_server_config_builder,
};
pub use types::{
    AckFrame, AuthRequest, BackendKind, BackendProductionStatus, CursorFrame, DeliveryFrame,
    EnvelopeBatch, GatewayQuicRequest, GatewayQuicResponse, MeshHttpRequest, MeshTlsConfig,
    NackFrame, ObjectChunkStream, SendEnvelopeRequest, SubmitEnvelopeRequest, SubmitEnvelopeResult,
    TransportBackend, TransportFuture, TransportListener, TransportSession,
};

pub const CRATE_NAME: &str = "ramflux-transport";

#[must_use]
pub const fn crate_name() -> &'static str {
    CRATE_NAME
}

/// Maximum serialized gateway frame length, shared by sender admission and wire codecs.
pub const MAX_GATEWAY_FRAME_BYTES: usize = 1024 * 1024;

const _: () =
    assert!(MAX_GATEWAY_FRAME_BYTES == ramflux_protocol::message::outer::MAX_COMPLETE_FRAME_BYTES);

#[cfg(test)]
mod tests {
    use rustls::{ClientConfig, ServerConfig};

    use crate::tls_provider::ensure_tls_crypto_provider_installed;
    use crate::{BackendKind, BackendProductionStatus};

    #[test]
    fn installed_tls_provider_allows_mesh_config_builders() {
        ensure_tls_crypto_provider_installed();
        drop(ServerConfig::builder());
        drop(ClientConfig::builder());
    }

    #[test]
    fn backend_production_statuses_are_explicit() {
        assert!(matches!(
            BackendKind::GrpcH2.production_status(),
            BackendProductionStatus::NonProduction { .. }
        ));
        assert!(matches!(
            BackendKind::QuicQuinn.production_status(),
            BackendProductionStatus::Production { .. }
        ));
        assert!(matches!(
            BackendKind::HttpsJson.production_status(),
            BackendProductionStatus::Production { .. }
        ));
    }
}

mod custody_binding;
pub use custody_binding::{
    custody_certificate_file_hash, custody_certificate_public_key_hash, custody_quic_exporter,
    custody_tcp_exporter, read_custody_open_frame, read_custody_tcp_frame,
    verify_custody_peer_certificate, write_custody_tcp_frame,
};

pub use mesh_quic_admission::{
    MeshQuicAdmissionLimits, MeshQuicHandshakeDriver, MeshQuicHandshakeMetrics,
    MeshQuicHandshakeSnapshot, MeshQuicReadyConnection,
};
