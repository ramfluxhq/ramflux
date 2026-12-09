// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

pub(crate) mod admission;

use quinn::VarInt;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::{WebPkiClientVerifier, danger::ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, ServerConfig,
    SignatureScheme, client::danger::HandshakeSignatureValid,
};
use std::fs::File;
use std::io::{BufReader, Cursor};
use std::path::Path;
use std::sync::Arc;

use crate::tls_provider::{
    ensure_tls_crypto_provider_installed, tls_client_config_builder, tls_crypto_provider,
    tls_server_config_builder, tls13_client_config_builder, tls13_server_config_builder,
};
use crate::{MeshTlsConfig, TransportError};

pub(crate) type MeshRootPemProvider =
    Arc<dyn Fn() -> Result<Vec<String>, TransportError> + Send + Sync>;

const MESH_QUIC_MAX_CONCURRENT_BIDI_STREAMS_ENV: &str =
    "RAMFLUX_MESH_QUIC_MAX_CONCURRENT_BIDI_STREAMS";
const MESH_QUIC_MAX_CONCURRENT_BIDI_STREAMS_DEFAULT: u32 = 4096;
const MESH_QUIC_RECEIVE_WINDOW_ENV: &str = "RAMFLUX_MESH_QUIC_RECEIVE_WINDOW";
const MESH_QUIC_STREAM_RECEIVE_WINDOW_ENV: &str = "RAMFLUX_MESH_QUIC_STREAM_RECEIVE_WINDOW";
const MESH_QUIC_SEND_WINDOW_ENV: &str = "RAMFLUX_MESH_QUIC_SEND_WINDOW";
const GATEWAY_QUIC_MAX_CONCURRENT_BIDI_STREAMS_ENV: &str =
    "RAMFLUX_GATEWAY_QUIC_MAX_CONCURRENT_BIDI_STREAMS";
const GATEWAY_QUIC_MAX_CONCURRENT_BIDI_STREAMS_DEFAULT: u32 = 4096;
const GATEWAY_QUIC_RECEIVE_WINDOW_ENV: &str = "RAMFLUX_GATEWAY_QUIC_RECEIVE_WINDOW";
const GATEWAY_QUIC_STREAM_RECEIVE_WINDOW_ENV: &str = "RAMFLUX_GATEWAY_QUIC_STREAM_RECEIVE_WINDOW";
const GATEWAY_QUIC_SEND_WINDOW_ENV: &str = "RAMFLUX_GATEWAY_QUIC_SEND_WINDOW";
const QUIC_RECEIVE_WINDOW_DEFAULT: u64 = 16 * 1024 * 1024;
const QUIC_STREAM_RECEIVE_WINDOW_DEFAULT: u64 = 1024 * 1024;
const QUIC_SEND_WINDOW_DEFAULT: u64 = 16 * 1024 * 1024;

/// # Errors
/// Returns an error when the mesh CA, certificate, or private key cannot be loaded or validated.
pub fn mesh_server_config(tls: &MeshTlsConfig) -> Result<ServerConfig, TransportError> {
    ensure_tls_crypto_provider_installed();
    let root_store = mesh_root_store(&tls.ca_cert)?;
    mesh_server_config_from_root_store(tls, root_store)
}

pub(crate) fn mesh_server_config_with_pem_roots(
    tls: &MeshTlsConfig,
    root_pems: &[String],
) -> Result<ServerConfig, TransportError> {
    ensure_tls_crypto_provider_installed();
    let mut root_store = mesh_root_store(&tls.ca_cert)?;
    add_pem_roots(&mut root_store, root_pems)?;
    mesh_server_config_from_root_store(tls, root_store)
}

pub(crate) fn mesh_server_config_with_dynamic_pem_roots(
    tls: &MeshTlsConfig,
    root_pems_provider: MeshRootPemProvider,
) -> Result<ServerConfig, TransportError> {
    ensure_tls_crypto_provider_installed();
    mesh_server_config_with_optional_client_auth(tls, root_pems_provider, false)
}

pub(crate) fn mesh_server_config_with_optional_client_auth(
    tls: &MeshTlsConfig,
    root_pems_provider: MeshRootPemProvider,
    optional: bool,
) -> Result<ServerConfig, TransportError> {
    ensure_tls_crypto_provider_installed();
    let mut verifier = DynamicMeshClientVerifier::new(tls.ca_cert.clone(), root_pems_provider)?;
    verifier.optional = optional;
    let verifier = Arc::new(verifier);
    tls_server_config_builder()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(load_certs(&tls.service_cert)?, load_private_key(&tls.service_key)?)
        .map_err(|error| TransportError::Tls(error.to_string()))
}

fn mesh_server_config_from_root_store(
    tls: &MeshTlsConfig,
    root_store: RootCertStore,
) -> Result<ServerConfig, TransportError> {
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), tls_crypto_provider())
            .build()
            .map_err(|error| TransportError::Tls(error.to_string()))?;
    tls_server_config_builder()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(load_certs(&tls.service_cert)?, load_private_key(&tls.service_key)?)
        .map_err(|error| TransportError::Tls(error.to_string()))
}

pub(crate) fn signed_mesh_client_config(roots: &[String]) -> Result<ClientConfig, TransportError> {
    ensure_tls_crypto_provider_installed();
    Ok(tls_client_config_builder()?
        .with_root_certificates(mesh_root_store_from_pems(roots)?)
        .with_no_client_auth())
}

pub(crate) fn signed_mesh_quic_client_config(
    roots: &[String],
) -> Result<quinn::ClientConfig, TransportError> {
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(signed_mesh_client_config(roots)?)
            .map_err(|error| TransportError::Tls(error.to_string()))?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

pub(crate) fn mesh_client_config(tls: &MeshTlsConfig) -> Result<ClientConfig, TransportError> {
    ensure_tls_crypto_provider_installed();
    mesh_client_config_from_root_store(tls, mesh_root_store(&tls.ca_cert)?)
}

pub(crate) fn mesh_client_config_with_pem_roots(
    tls: &MeshTlsConfig,
    root_pems: &[String],
) -> Result<ClientConfig, TransportError> {
    ensure_tls_crypto_provider_installed();
    mesh_client_config_from_root_store(tls, mesh_root_store_from_pems(root_pems)?)
}

fn mesh_client_config_from_root_store(
    tls: &MeshTlsConfig,
    root_store: RootCertStore,
) -> Result<ClientConfig, TransportError> {
    tls_client_config_builder()?
        .with_root_certificates(root_store)
        .with_client_auth_cert(load_certs(&tls.service_cert)?, load_private_key(&tls.service_key)?)
        .map_err(|error| TransportError::Tls(error.to_string()))
}

pub(crate) fn mesh_quic_server_config_with_dynamic_pem_roots(
    tls: &MeshTlsConfig,
    root_pems_provider: MeshRootPemProvider,
) -> Result<quinn::ServerConfig, TransportError> {
    let server_config = mesh_server_config_with_dynamic_pem_roots(tls, root_pems_provider)?;
    let quic_config = quinn::crypto::rustls::QuicServerConfig::try_from(server_config)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_config));
    server_config.transport_config(mesh_quic_transport_config());
    Ok(server_config)
}

pub(crate) fn mesh_quic_client_config_with_pem_roots(
    tls: &MeshTlsConfig,
    root_pems: &[String],
) -> Result<quinn::ClientConfig, TransportError> {
    let client_config = mesh_client_config_with_pem_roots(tls, root_pems)?;
    let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(client_config)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_config));
    client_config.transport_config(mesh_quic_transport_config());
    Ok(client_config)
}

pub(crate) fn mesh_quic_transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    apply_quic_transport_limits(
        &mut transport,
        QuicTransportLimitEnv {
            max_concurrent_bidi_streams: MESH_QUIC_MAX_CONCURRENT_BIDI_STREAMS_ENV,
            receive_window: MESH_QUIC_RECEIVE_WINDOW_ENV,
            stream_receive_window: MESH_QUIC_STREAM_RECEIVE_WINDOW_ENV,
            send_window: MESH_QUIC_SEND_WINDOW_ENV,
        },
        MESH_QUIC_MAX_CONCURRENT_BIDI_STREAMS_DEFAULT,
    );
    Arc::new(transport)
}

#[cfg(all(target_os = "linux", feature = "compio-mesh"))]
pub(crate) fn compio_mesh_quic_server_config_with_dynamic_pem_roots(
    tls: &MeshTlsConfig,
    root_pems_provider: MeshRootPemProvider,
) -> Result<compio_quic::ServerConfig, TransportError> {
    let server_config = mesh_server_config_with_dynamic_pem_roots(tls, root_pems_provider)?;
    let quic_config = compio_quic::crypto::rustls::QuicServerConfig::try_from(server_config)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    Ok(compio_quic::ServerConfig::with_crypto(Arc::new(quic_config)))
}

#[cfg(all(target_os = "linux", feature = "compio-mesh"))]
pub(crate) fn compio_mesh_quic_client_config_with_pem_roots(
    tls: &MeshTlsConfig,
    root_pems: &[String],
) -> Result<compio_quic::ClientConfig, TransportError> {
    let client_config = mesh_client_config_with_pem_roots(tls, root_pems)?;
    let quic_config = compio_quic::crypto::rustls::QuicClientConfig::try_from(client_config)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    Ok(compio_quic::ClientConfig::new(Arc::new(quic_config)))
}

#[cfg(all(target_os = "linux", feature = "compio-gateway"))]
pub(crate) fn compio_quic_gateway_server_config(
    tls: &MeshTlsConfig,
) -> Result<compio_quic::ServerConfig, TransportError> {
    ensure_tls_crypto_provider_installed();
    let server_config = tls_server_config_builder()?
        .with_no_client_auth()
        .with_single_cert(load_certs(&tls.service_cert)?, load_private_key(&tls.service_key)?)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    let quic_config = compio_quic::crypto::rustls::QuicServerConfig::try_from(server_config)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    Ok(compio_quic::ServerConfig::with_crypto(Arc::new(quic_config)))
}

struct DynamicMeshClientVerifier {
    optional: bool,
    local_ca_cert: std::path::PathBuf,
    root_pems_provider: MeshRootPemProvider,
    base_verifier: Arc<dyn ClientCertVerifier>,
    root_hint_subjects: Vec<rustls::DistinguishedName>,
}

impl std::fmt::Debug for DynamicMeshClientVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DynamicMeshClientVerifier")
            .field("local_ca_cert", &self.local_ca_cert)
            .finish_non_exhaustive()
    }
}

impl DynamicMeshClientVerifier {
    fn new(
        local_ca_cert: std::path::PathBuf,
        root_pems_provider: MeshRootPemProvider,
    ) -> Result<Self, TransportError> {
        let base_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(mesh_root_store(&local_ca_cert)?),
            tls_crypto_provider(),
        )
        .build()
        .map_err(|error| TransportError::Tls(error.to_string()))?;
        Ok(Self {
            optional: false,
            local_ca_cert,
            root_pems_provider,
            base_verifier,
            root_hint_subjects: Vec::new(),
        })
    }

    fn current_verifier(&self) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
        let mut root_store = mesh_root_store(&self.local_ca_cert)
            .map_err(|error| TlsError::General(error.to_string()))?;
        let root_pems =
            (self.root_pems_provider)().map_err(|error| TlsError::General(error.to_string()))?;
        add_pem_roots(&mut root_store, &root_pems)
            .map_err(|error| TlsError::General(error.to_string()))?;
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), tls_crypto_provider())
            .build()
            .map_err(|error| TlsError::General(error.to_string()))
    }
}

impl ClientCertVerifier for DynamicMeshClientVerifier {
    fn client_auth_mandatory(&self) -> bool {
        !self.optional
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &self.root_hint_subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, TlsError> {
        self.current_verifier()?.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.base_verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.base_verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.base_verifier.supported_verify_schemes()
    }
}

/// # Errors
/// Returns an error when the gateway certificate or key cannot produce a QUIC server config.
pub fn quic_gateway_server_config(
    tls: &MeshTlsConfig,
) -> Result<quinn::ServerConfig, TransportError> {
    let mut config = quic_single_cert_server_config(tls)?;
    config.transport_config(gateway_quic_transport_config());
    // The mesh endpoint's pre-handshake bounds: undecided incoming attempts and the bytes they
    // buffer. Each attempt is admitted or refused as soon as it is accepted.
    config
        .max_incoming(64)
        .incoming_buffer_size(64 * 1024)
        .incoming_buffer_size_total(4 * 1024 * 1024);
    Ok(config)
}

/// Quinn's `ServerConfig::with_single_cert` on the shared provider: TLS 1.3, no client
/// authentication, 0-RTT accepted.
fn quic_single_cert_server_config(
    tls: &MeshTlsConfig,
) -> Result<quinn::ServerConfig, TransportError> {
    let mut server = tls13_server_config_builder()?
        .with_no_client_auth()
        .with_single_cert(load_certs(&tls.service_cert)?, load_private_key(&tls.service_key)?)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    server.max_early_data_size = u32::MAX;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(crypto)))
}

/// Quinn's `ClientConfig::with_root_certificates` on the shared provider: TLS 1.3, early data
/// enabled.
fn quic_root_client_config(ca_cert: &Path) -> Result<quinn::ClientConfig, TransportError> {
    let mut client = tls13_client_config_builder()?
        .with_root_certificates(mesh_root_store(ca_cert)?)
        .with_no_client_auth();
    client.enable_early_data = true;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client)
        .map_err(|error| TransportError::Tls(error.to_string()))?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

/// # Errors
/// Returns an error when the CA bundle cannot produce a QUIC client config.
pub fn quic_gateway_client_config(ca_cert: &Path) -> Result<quinn::ClientConfig, TransportError> {
    let mut config = quic_root_client_config(ca_cert)?;
    config.transport_config(gateway_quic_transport_config());
    Ok(config)
}

fn gateway_quic_transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    apply_quic_transport_limits(
        &mut transport,
        QuicTransportLimitEnv {
            max_concurrent_bidi_streams: GATEWAY_QUIC_MAX_CONCURRENT_BIDI_STREAMS_ENV,
            receive_window: GATEWAY_QUIC_RECEIVE_WINDOW_ENV,
            stream_receive_window: GATEWAY_QUIC_STREAM_RECEIVE_WINDOW_ENV,
            send_window: GATEWAY_QUIC_SEND_WINDOW_ENV,
        },
        GATEWAY_QUIC_MAX_CONCURRENT_BIDI_STREAMS_DEFAULT,
    );
    Arc::new(transport)
}

/// Builds a QUIC client config for a pooled relay connection. Unlike
/// [`quic_gateway_client_config`], this sets an explicit `max_idle_timeout` and
/// `keep_alive_interval` so a pooled connection kept alive across reuses does not silently hit
/// quinn's 30s default idle timeout with no keep-alive (the s60 idle-timeout failure mode). The
/// stream/window limits still honor the same `RAMFLUX_GATEWAY_QUIC_*` env overrides as the gateway
/// client. Idle/keepalive durations are validated by the caller (nonzero, keepalive &lt; idle).
///
/// # Errors
/// Returns an error when the CA bundle cannot be loaded/validated or the idle timeout exceeds the
/// QUIC-representable maximum.
pub fn relay_quic_pool_client_config(
    ca_cert: &Path,
    max_idle_timeout: std::time::Duration,
    keep_alive_interval: std::time::Duration,
) -> Result<quinn::ClientConfig, TransportError> {
    let mut config = quic_root_client_config(ca_cert)?;
    config
        .transport_config(relay_quic_pool_transport_config(max_idle_timeout, keep_alive_interval)?);
    Ok(config)
}

fn relay_quic_pool_transport_config(
    max_idle_timeout: std::time::Duration,
    keep_alive_interval: std::time::Duration,
) -> Result<Arc<quinn::TransportConfig>, TransportError> {
    let mut transport = quinn::TransportConfig::default();
    apply_quic_transport_limits(
        &mut transport,
        QuicTransportLimitEnv {
            max_concurrent_bidi_streams: GATEWAY_QUIC_MAX_CONCURRENT_BIDI_STREAMS_ENV,
            receive_window: GATEWAY_QUIC_RECEIVE_WINDOW_ENV,
            stream_receive_window: GATEWAY_QUIC_STREAM_RECEIVE_WINDOW_ENV,
            send_window: GATEWAY_QUIC_SEND_WINDOW_ENV,
        },
        GATEWAY_QUIC_MAX_CONCURRENT_BIDI_STREAMS_DEFAULT,
    );
    let idle_timeout = quinn::IdleTimeout::try_from(max_idle_timeout).map_err(|error| {
        TransportError::Quic(format!("invalid relay QUIC pool idle timeout: {error}"))
    })?;
    transport.max_idle_timeout(Some(idle_timeout));
    transport.keep_alive_interval(Some(keep_alive_interval));
    Ok(Arc::new(transport))
}

#[derive(Clone, Copy)]
struct QuicTransportLimitEnv {
    max_concurrent_bidi_streams: &'static str,
    receive_window: &'static str,
    stream_receive_window: &'static str,
    send_window: &'static str,
}

fn apply_quic_transport_limits(
    transport: &mut quinn::TransportConfig,
    env: QuicTransportLimitEnv,
    default_stream_limit: u32,
) {
    let stream_limit = positive_u32_from_value(
        env.max_concurrent_bidi_streams,
        ramflux_core::environment::var(env.max_concurrent_bidi_streams).ok().as_deref(),
        default_stream_limit,
    );
    let receive_window = quic_varint_env(env.receive_window, QUIC_RECEIVE_WINDOW_DEFAULT);
    let stream_receive_window =
        quic_varint_env(env.stream_receive_window, QUIC_STREAM_RECEIVE_WINDOW_DEFAULT);
    let send_window = positive_u64_env(env.send_window, QUIC_SEND_WINDOW_DEFAULT);
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(stream_limit))
        .receive_window(receive_window)
        .stream_receive_window(stream_receive_window)
        .send_window(send_window);
}

fn quic_varint_env(name: &str, default: u64) -> VarInt {
    quic_varint_from_value(name, ramflux_core::environment::var(name).ok().as_deref(), default)
}

fn quic_varint_from_value(name: &str, value: Option<&str>, default: u64) -> VarInt {
    let value = ramflux_core::environment::parse_value::<u64>(name, value)
        .filter(|value| *value > 0)
        .unwrap_or(default)
        .min(VarInt::MAX.into_inner());
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

fn positive_u64_env(name: &str, default: u64) -> u64 {
    ramflux_core::environment::parsed::<u64>(name).filter(|value| *value > 0).unwrap_or(default)
}

fn positive_u32_from_value(name: &str, value: Option<&str>, default: u32) -> u32 {
    ramflux_core::environment::parse_value::<u32>(name, value)
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

/// # Errors
/// Returns an error when the gateway certificate or key cannot produce a TCP-TLS server config.
pub fn tcp_gateway_server_config(tls: &MeshTlsConfig) -> Result<ServerConfig, TransportError> {
    ensure_tls_crypto_provider_installed();
    tls_server_config_builder()?
        .with_no_client_auth()
        .with_single_cert(load_certs(&tls.service_cert)?, load_private_key(&tls.service_key)?)
        .map_err(|error| TransportError::Tls(error.to_string()))
}

/// # Errors
/// Returns an error when the CA bundle cannot produce a TCP-TLS client config.
pub fn tcp_gateway_client_config(ca_cert: &Path) -> Result<ClientConfig, TransportError> {
    ensure_tls_crypto_provider_installed();
    Ok(tls_client_config_builder()?
        .with_root_certificates(mesh_root_store(ca_cert)?)
        .with_no_client_auth())
}

/// QUIC client config for a long-lived gateway session: the same pinned roots and stream
/// limits as [`quic_gateway_client_config`], plus an explicit idle timeout and keep-alive so
/// the session does not depend on the transport default idle timeout.
///
/// # Errors
/// Returns an error when the CA bundle cannot be loaded or the idle timeout is not
/// representable.
pub fn quic_gateway_session_client_config(
    ca_cert: &Path,
    max_idle_timeout: std::time::Duration,
    keep_alive_interval: std::time::Duration,
) -> Result<quinn::ClientConfig, TransportError> {
    if keep_alive_interval.is_zero() || keep_alive_interval >= max_idle_timeout {
        return Err(TransportError::Quic(
            "gateway session keep-alive must be nonzero and below the idle timeout".to_owned(),
        ));
    }
    relay_quic_pool_client_config(ca_cert, max_idle_timeout, keep_alive_interval)
}

fn mesh_root_store(path: &Path) -> Result<RootCertStore, TransportError> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(path)? {
        roots.add(cert).map_err(|error| TransportError::Tls(error.to_string()))?;
    }
    if roots.is_empty() {
        return Err(TransportError::EmptyCertificateFile { file_class: "CA certificate bundle" });
    }
    Ok(roots)
}

fn mesh_root_store_from_pems(pems: &[String]) -> Result<RootCertStore, TransportError> {
    let mut roots = RootCertStore::empty();
    add_pem_roots(&mut roots, pems)?;
    if roots.is_empty() {
        return Err(TransportError::Tls("missing trusted mesh root certificates".to_owned()));
    }
    Ok(roots)
}

fn add_pem_roots(roots: &mut RootCertStore, pems: &[String]) -> Result<(), TransportError> {
    for pem in pems {
        let mut reader = Cursor::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut reader) {
            roots
                .add(cert.map_err(TransportError::Io)?)
                .map_err(|error| TransportError::Tls(error.to_string()))?;
        }
    }
    Ok(())
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let mut reader = BufReader::new(File::open(path)?);
    rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>().map_err(TransportError::Io)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TransportError> {
    let mut reader = BufReader::new(File::open(path)?);
    rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| TransportError::Tls(format!("missing private key in {}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::{
        GATEWAY_QUIC_MAX_CONCURRENT_BIDI_STREAMS_DEFAULT, QUIC_RECEIVE_WINDOW_DEFAULT,
        QUIC_SEND_WINDOW_DEFAULT, QUIC_STREAM_RECEIVE_WINDOW_DEFAULT, positive_u32_from_value,
        quic_varint_from_value,
    };

    #[test]
    fn server_admission_limits_are_applied() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    {
        let certs = crate::mesh_quic_handshake_tests::Certificates::new()?;
        assert_eq!(
            super::admission::server_tls(&certs.server, certs.roots())?.max_early_data_size,
            0
        );
        for (requested, streams, window) in [
            (crate::MeshQuicAdmissionLimits::default(), 64, 16 * 1024 * 1024),
            (
                crate::MeshQuicAdmissionLimits {
                    bidi_streams: 8,
                    receive_window: 4096,
                    ..Default::default()
                },
                8,
                4096,
            ),
            (
                crate::MeshQuicAdmissionLimits {
                    bidi_streams: u32::MAX,
                    receive_window: u32::MAX,
                    ..Default::default()
                },
                64,
                16 * 1024 * 1024,
            ),
        ] {
            let config = super::admission::server_config(&certs.server, certs.roots(), requested)?;
            let actual = format!("{config:?}");
            for field in [
                format!("max_concurrent_bidi_streams: {streams}"),
                format!("receive_window: {window}"),
                "max_concurrent_uni_streams: 0".into(),
                "stream_receive_window: 1048576".into(),
                "send_window: 16777216".into(),
                "crypto_buffer_size: 65536".into(),
                "datagram_receive_buffer_size: None".into(),
                "datagram_send_buffer_size: 0".into(),
                "max_incoming: 64".into(),
                "incoming_buffer_size: 65536".into(),
                "incoming_buffer_size_total: 4194304".into(),
                "max_idle_timeout: Some(30000)".into(),
            ] {
                assert!(actual.contains(&field), "missing {field} in {actual}");
            }
        }
        Ok(())
    }

    #[test]
    fn gateway_quic_stream_limit_parse_positive_env_value() {
        assert_eq!(positive_u32_from_value("QUIC_STREAM_LIMIT", Some("8192"), 4096), 8192);
        assert_eq!(positive_u32_from_value("QUIC_STREAM_LIMIT", Some("0"), 4096), 4096);
        assert_eq!(positive_u32_from_value("QUIC_STREAM_LIMIT", Some("bad"), 4096), 4096);
        assert_eq!(
            positive_u32_from_value(
                "QUIC_STREAM_LIMIT",
                None,
                GATEWAY_QUIC_MAX_CONCURRENT_BIDI_STREAMS_DEFAULT
            ),
            4096
        );
    }

    #[test]
    fn quic_flow_control_window_defaults_are_high_bandwidth_safe() {
        assert_eq!(QUIC_RECEIVE_WINDOW_DEFAULT, 16 * 1024 * 1024);
        assert_eq!(QUIC_SEND_WINDOW_DEFAULT, 16 * 1024 * 1024);
        assert_eq!(QUIC_STREAM_RECEIVE_WINDOW_DEFAULT, 1024 * 1024);
        assert_eq!(
            quic_varint_from_value("QUIC_WINDOW", None, QUIC_RECEIVE_WINDOW_DEFAULT).into_inner(),
            16 * 1024 * 1024
        );
        assert_eq!(
            quic_varint_from_value("QUIC_WINDOW", Some("0"), QUIC_RECEIVE_WINDOW_DEFAULT)
                .into_inner(),
            16 * 1024 * 1024
        );
        assert_eq!(
            quic_varint_from_value("QUIC_WINDOW", Some("8388608"), QUIC_RECEIVE_WINDOW_DEFAULT)
                .into_inner(),
            8 * 1024 * 1024
        );
    }
}
