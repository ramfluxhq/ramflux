// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The one rustls crypto provider for every TLS and QUIC link: aws-lc-rs with the hybrid
//! X25519MLKEM768 key exchange offered and preferred first. Classical groups follow it, so a peer
//! that does not offer the hybrid group (for example an older central service) still completes
//! a handshake on X25519.
//!
//! Each finished key exchange is recorded as a debug event on target `ramflux_tls_kx` with the
//! side and the group name only; no key material is logged.

use std::sync::{Arc, Once, OnceLock};

use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{
    ClientConfig, ConfigBuilder, Error, NamedGroup, ProtocolVersion, ServerConfig,
    SupportedProtocolVersion, WantsVerifier,
};

use crate::TransportError;

/// Tracing target of the negotiated key-exchange events.
pub const TLS_KX_LOG_TARGET: &str = "ramflux_tls_kx";

static DEFAULT_INSTALLED: Once = Once::new();

/// The process's TLS crypto provider (aws-lc-rs, X25519MLKEM768 first).
#[must_use]
pub fn tls_crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        // Hybrid first regardless of the `prefer-post-quantum` feature; the rest keep their order.
        provider.kx_groups.sort_by_key(|group| group.name() != NamedGroup::X25519MLKEM768);
        // Runs once per process: a fixed handful of small wrappers, never freed.
        provider.kx_groups = provider
            .kx_groups
            .iter()
            .map(|inner| -> &'static dyn SupportedKxGroup {
                Box::leak(Box::new(LoggedKxGroup { inner: *inner }))
            })
            .collect();
        Arc::new(provider)
    }))
}

/// Installs [`tls_crypto_provider`] as the process-wide rustls default, for libraries that read
/// the process default (reqwest). Idempotent; a default installed earlier is left in place.
pub fn ensure_tls_crypto_provider_installed() {
    DEFAULT_INSTALLED.call_once(|| {
        let _result = CryptoProvider::install_default((*tls_crypto_provider()).clone());
    });
}

/// A server config builder on [`tls_crypto_provider`] with the default protocol versions.
///
/// # Errors
/// Returns an error when the provider does not support the default protocol versions.
pub fn tls_server_config_builder()
-> Result<ConfigBuilder<ServerConfig, WantsVerifier>, TransportError> {
    ServerConfig::builder_with_provider(tls_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| TransportError::Tls(error.to_string()))
}

/// A client config builder on [`tls_crypto_provider`] with the default protocol versions.
///
/// # Errors
/// Returns an error when the provider does not support the default protocol versions.
pub fn tls_client_config_builder()
-> Result<ConfigBuilder<ClientConfig, WantsVerifier>, TransportError> {
    ClientConfig::builder_with_provider(tls_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| TransportError::Tls(error.to_string()))
}

/// A TLS 1.3-only server config builder on [`tls_crypto_provider`] (QUIC).
pub(crate) fn tls13_server_config_builder()
-> Result<ConfigBuilder<ServerConfig, WantsVerifier>, TransportError> {
    ServerConfig::builder_with_provider(tls_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| TransportError::Tls(error.to_string()))
}

/// A TLS 1.3-only client config builder on [`tls_crypto_provider`] (QUIC).
pub(crate) fn tls13_client_config_builder()
-> Result<ConfigBuilder<ClientConfig, WantsVerifier>, TransportError> {
    ClientConfig::builder_with_provider(tls_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| TransportError::Tls(error.to_string()))
}

fn log_negotiated(side: &'static str, group: NamedGroup) {
    tracing::debug!(target: TLS_KX_LOG_TARGET, side, group = ?group, "TLS key exchange negotiated");
}

/// Delegates to an aws-lc-rs group and records which group a handshake completed with.
#[derive(Debug)]
struct LoggedKxGroup {
    inner: &'static dyn SupportedKxGroup,
}

impl SupportedKxGroup for LoggedKxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(LoggedActiveKeyExchange { inner: self.inner.start()? }))
    }

    // Server side: called once, for the group the server selected.
    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let completed = self.inner.start_and_complete(peer_pub_key)?;
        log_negotiated("server", completed.group);
        Ok(completed)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.inner.usable_for_version(version)
    }
}

// Client side: the share the server's choice completes is the negotiated group.
struct LoggedActiveKeyExchange {
    inner: Box<dyn ActiveKeyExchange>,
}

impl ActiveKeyExchange for LoggedActiveKeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let group = self.inner.group();
        let secret = self.inner.complete(peer_pub_key)?;
        log_negotiated("client", group);
        Ok(secret)
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, Error> {
        let group = self.inner.group();
        let secret = self.inner.complete_for_tls_version(peer_pub_key, tls_version)?;
        log_negotiated("client", group);
        Ok(secret)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.inner.hybrid_component()
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        let group = self.inner.hybrid_component().map(|(group, _)| group);
        let secret = self.inner.complete_hybrid_component(peer_pub_key)?;
        if let Some(group) = group {
            log_negotiated("client", group);
        }
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        self.inner.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}
