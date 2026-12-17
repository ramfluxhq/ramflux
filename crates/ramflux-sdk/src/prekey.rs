// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use crate::prelude::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::ToSocketAddrs;

pub(crate) const SDK_HTTP_TIMEOUT: Duration = Duration::from_mins(1);

#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
pub struct SdkPrekeyPublishRequest {
    pub(crate) device_id: String,
    pub(crate) bundle: ramflux_crypto::PrekeyBundle,
}

#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
pub struct SdkIdentityRegisterRequest {
    #[serde(default)]
    pub(crate) device_set: Option<ramflux_protocol::SignedDeviceSetRecord>,
    pub(crate) root_public_key: String,
    pub(crate) principal_commitment: String,
    pub(crate) branch_public_key: String,
    pub(crate) proof: BranchProofDocument,
    pub(crate) target_delivery_id: String,
    pub(crate) gateway_id: String,
    pub(crate) session_id: String,
    pub(crate) push_alias_hash: Option<String>,
    pub(crate) now: i64,
    pub(crate) registration_pow: Option<serde_json::Value>,
    pub(crate) source_ip_hash: Option<String>,
}

#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
pub struct SdkIdentityRegistrationResponse {
    pub(crate) principal_id: String,
    pub(crate) device_id: String,
    pub(crate) device_epoch: u64,
    pub(crate) target_delivery_id: String,
    pub(crate) session_bound: bool,
    pub(crate) registration_trust_tier: String,
}

#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
pub struct SdkPrekeyResponse {
    pub(crate) device_id: String,
    pub(crate) bundle: Option<ramflux_crypto::PrekeyBundle>,
    pub(crate) principal_commitment: String,
    #[serde(default)]
    pub(crate) target_delivery_id: Option<String>,
}

mod manifest;
pub use manifest::SdkDeviceManifestResponse;
pub(crate) use manifest::{FetchStamp, SdkDeviceManifestEntry};

pub fn identity_root_public_key_commitment(root_public_key: &str) -> Result<String, SdkError> {
    if root_public_key.len() == ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BASE64URL_LEN {
        let vk = ramflux_crypto::custody::HybridVerifyingKey::from_base64url(root_public_key)
            .map_err(|error| SdkError::LocalBus(format!("invalid root public key: {error}")))?;
        return Ok(ramflux_crypto::custody::root_commitment(&vk));
    }
    let root_public_key_bytes = ramflux_protocol::decode_base64url(root_public_key)
        .map_err(|error| SdkError::LocalBus(format!("invalid root public key: {error}")))?;
    Ok(ramflux_crypto::blake3_256_base64url(
        "ramflux.identity.root_public_key.commitment.v1",
        &root_public_key_bytes,
    ))
}

#[must_use]
pub fn identity_root_public_key_commitment_for_seed(
    principal_id: &str,
    root_seed: [u8; 32],
) -> String {
    let root = ramflux_crypto::create_identity_root(principal_id, root_seed);
    ramflux_crypto::blake3_256_base64url(
        "ramflux.identity.root_public_key.commitment.v1",
        &root.signing_key.verifying_key().to_bytes(),
    )
}

pub(crate) fn sdk_publish_prekey_bundle(
    gateway_url: &str,
    device_id: &str,
    bundle: &ramflux_crypto::PrekeyBundle,
) -> Result<SdkPrekeyResponse, SdkError> {
    sdk_http_post_json(
        gateway_url,
        "/mvp1/prekey/publish",
        &SdkPrekeyPublishRequest { device_id: device_id.to_owned(), bundle: bundle.clone() },
    )
}

#[allow(dead_code, reason = "MLS: allowance removed in D15")]
pub(crate) fn sdk_fetch_prekey_bundle(
    gateway_url: &str,
    device_id: &str,
) -> Result<SdkPrekeyResponse, SdkError> {
    sdk_http_get_json(gateway_url, &format!("/mvp1/prekey/{device_id}"))
}

pub(crate) async fn sdk_gateway_post_json<T, R>(
    config: &GatewaySessionConfig,
    path: &str,
    value: &T,
) -> Result<R, SdkError>
where
    T: serde::Serialize,
    R: serde::de::DeserializeOwned,
{
    let body = serde_json::to_value(value)?;
    sdk_gateway_request_json(
        config,
        ramflux_transport::GatewayQuicRequest {
            method: "POST".to_owned(),
            path: path.to_owned(),
            body,
        },
    )
    .await
}

pub(crate) async fn sdk_gateway_get_json<R>(
    config: &GatewaySessionConfig,
    path: &str,
) -> Result<R, SdkError>
where
    R: serde::de::DeserializeOwned,
{
    sdk_gateway_request_json(
        config,
        ramflux_transport::GatewayQuicRequest {
            method: "GET".to_owned(),
            path: path.to_owned(),
            body: serde_json::Value::Null,
        },
    )
    .await
}

async fn sdk_gateway_request_json<R>(
    config: &GatewaySessionConfig,
    request: ramflux_transport::GatewayQuicRequest,
) -> Result<R, SdkError>
where
    R: serde::de::DeserializeOwned,
{
    // Keep carrier handshake state off the resident receive/courier callers' futures.
    let response = Box::pin(async {
        Ok::<_, SdkError>(match config.transport_kind {
            _ if config.has_http_proxy() => sdk_policy_gateway_request(config, &request).await?,
            GatewaySessionTransportKind::Auto => sdk_kept_gateway_request(config, &request).await?,
            GatewaySessionTransportKind::Quic => {
                sdk_quic_gateway_request(config, &request, config.timeout).await?
            }
            GatewaySessionTransportKind::TcpTls => {
                sdk_tcp_tls_gateway_request(config, &request).await?
            }
        })
    })
    .await?;
    if let Ok(error) = serde_json::from_value::<ramflux_protocol::IdentityRegistrationFailure>(
        response.body.clone(),
    ) {
        match error.error.reason_code {
            ramflux_protocol::IdentityDirectoryReason::PrincipalIdTaken => {
                return Err(crate::ContactReason::PrincipalIdTaken.into());
            }
            ramflux_protocol::IdentityDirectoryReason::RateLimited => {
                return Err(crate::ContactReason::LookupRateLimited.into());
            }
            ramflux_protocol::IdentityDirectoryReason::DeviceIdTaken => {
                return Err(crate::ContactReason::DeviceIdTaken.into());
            }
            _ => (),
        }
    }
    if response.status != 200 {
        return Err(SdkError::GatewaySessionRejected(format!(
            "gateway request {} {} rejected with status {}: {}",
            request.method, request.path, response.status, response.body
        )));
    }
    Ok(serde_json::from_value(response.body)?)
}

fn native_directory_request(
    config: &GatewaySessionConfig,
    request: &ramflux_transport::GatewayQuicRequest,
) -> bool {
    config.custody.is_some()
        && request.method == "GET"
        && (request.path.starts_with("/mvp1/device-manifest/")
            || request.path.starts_with(ramflux_protocol::custody::CUSTODY_HISTORY_PATH_PREFIX))
}

// The existing serial carrier helpers retain their strict decoder identities. The
// raced/proxy policy opens one winning stream and applies the same framed response rules.
async fn sdk_policy_gateway_request(
    config: &GatewaySessionConfig,
    request: &ramflux_transport::GatewayQuicRequest,
) -> Result<ramflux_transport::GatewayQuicResponse, SdkError> {
    let (owner, mut stream, _kind) = tokio::time::timeout(
        config.timeout.saturating_mul(3),
        crate::gateway::engine::open_gateway_session_transport(config),
    )
    .await
    .map_err(|_| SdkError::GatewaySessionRejected("gateway request timed out".into()))??;
    let result = tokio::time::timeout(
        config.timeout.saturating_mul(3),
        policy_gateway_exchange(&mut *stream, config, request),
    )
    .await;
    let _ = stream.finish();
    drop(stream);
    owner.shutdown().await;
    result.map_err(|_| SdkError::GatewaySessionRejected("gateway request timed out".into()))?
}

/// `Auto` without a proxy: the raced dial with the host's path memory, and a kept QUIC or TCP-TLS
/// connection reused across reads. Only a read is retried, once, and only when it failed on a
/// connection kept from an earlier request (a gateway that closes a TCP-TLS request connection
/// after one reply ends the kept connection this way).
async fn sdk_kept_gateway_request(
    config: &GatewaySessionConfig,
    request: &ramflux_transport::GatewayQuicRequest,
) -> Result<ramflux_transport::GatewayQuicResponse, SdkError> {
    let read = request.method == "GET";
    tokio::time::timeout(config.timeout.saturating_mul(3), async {
        let mut lease = crate::gateway::request_pool::acquire(config, read).await?;
        match policy_gateway_exchange(lease.stream(), config, request).await {
            Ok(response) => {
                lease.finish();
                Ok(response)
            }
            Err(error) if lease.reused() => {
                lease.discard().await;
                tracing::debug!(
                    %error,
                    path = %request.path,
                    "kept gateway connection failed; dialing again"
                );
                let mut lease = crate::gateway::request_pool::acquire(config, read).await?;
                let result = policy_gateway_exchange(lease.stream(), config, request).await;
                if result.is_ok() {
                    lease.finish();
                } else {
                    lease.discard().await;
                }
                result
            }
            Err(error) => {
                lease.discard().await;
                Err(error)
            }
        }
    })
    .await
    .map_err(|_| SdkError::GatewaySessionRejected("gateway request timed out".into()))?
}

async fn policy_gateway_exchange(
    stream: &mut (dyn ramflux_transport::GatewaySessionTransport + Send),
    config: &GatewaySessionConfig,
    request: &ramflux_transport::GatewayQuicRequest,
) -> Result<ramflux_transport::GatewayQuicResponse, SdkError> {
    ramflux_transport::write_gateway_session_json(stream, request).await?;
    if native_directory_request(config, request) {
        let bytes =
            ramflux_transport::GatewaySessionFrameSource::recv_custody_frame(stream).await?;
        return Ok(ramflux_protocol::parse_i_json(&bytes)?);
    }
    Ok(ramflux_transport::read_gateway_session_json(stream).await?)
}

async fn sdk_quic_gateway_request(
    config: &GatewaySessionConfig,
    request: &ramflux_transport::GatewayQuicRequest,
    timeout: Duration,
) -> Result<ramflux_transport::GatewayQuicResponse, SdkError> {
    let mut client = ramflux_transport::QuicGatewayClient::connect(
        config.bind_addr,
        config.gateway_addr,
        &config.server_name,
        &config.ca_cert,
        timeout,
    )
    .await?;
    client.set_session_timeout(config.timeout);
    let result = quic_gateway_exchange(&mut client, config, request, timeout).await;
    client.shutdown().await;
    result
}

async fn quic_gateway_exchange(
    client: &mut ramflux_transport::QuicGatewayClient,
    config: &GatewaySessionConfig,
    request: &ramflux_transport::GatewayQuicRequest,
    timeout: Duration,
) -> Result<ramflux_transport::GatewayQuicResponse, SdkError> {
    if !native_directory_request(config, request) {
        return Ok(client.request(request).await?);
    }
    let mut stream = client.open_bidi_stream().await?;
    let result = tokio::time::timeout(timeout, async {
        ramflux_transport::write_gateway_session_json(&mut stream, request).await?;
        let bytes =
            ramflux_transport::GatewaySessionFrameSource::recv_custody_frame(&mut stream).await?;
        Ok(ramflux_protocol::parse_i_json(&bytes)?)
    })
    .await
    .map_err(|_| SdkError::GatewaySessionRejected("native directory request timed out".into()))?;
    let _ = stream.finish();
    result
}

async fn sdk_tcp_tls_gateway_request(
    config: &GatewaySessionConfig,
    request: &ramflux_transport::GatewayQuicRequest,
) -> Result<ramflux_transport::GatewayQuicResponse, SdkError> {
    // Bound the whole connect+write+read sequence: an unresponsive gateway (or a
    // half-open TCP connection) must never hang the caller indefinitely. The cap
    // is 3x the per-step timeout to cover connect, write, and read in sequence.
    let overall_timeout = config.timeout.saturating_mul(3);
    tokio::time::timeout(overall_timeout, async {
        let (_client, mut stream) = ramflux_transport::TcpTlsGatewayClient::connect(
            config.bind_addr,
            config.tcp_gateway_addr.unwrap_or(config.gateway_addr),
            &config.server_name,
            &config.ca_cert,
            config.timeout,
        )
        .await?;
        ramflux_transport::write_gateway_session_json(&mut stream, request).await?;
        if native_directory_request(config, request) {
            let bytes =
                ramflux_transport::GatewaySessionFrameSource::recv_custody_frame(&mut stream)
                    .await?;
            return Ok(ramflux_protocol::parse_i_json(&bytes)?);
        }
        Ok(ramflux_transport::read_gateway_session_json(&mut stream).await?)
    })
    .await
    .map_err(|_| {
        SdkError::GatewaySessionRejected(format!(
            "gateway TCP-TLS request timed out after {overall_timeout:?}"
        ))
    })?
}

pub(crate) fn sdk_http_post_json<T, R>(base_url: &str, path: &str, value: &T) -> Result<R, SdkError>
where
    T: serde::Serialize,
    R: serde::de::DeserializeOwned,
{
    let body = serde_json::to_vec(value)?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        sdk_http_host_port(base_url)?,
        body.len()
    );
    sdk_http_json_request(base_url, request.as_bytes(), Some(&body))
}

pub(crate) fn sdk_http_get_json<R>(base_url: &str, path: &str) -> Result<R, SdkError>
where
    R: serde::de::DeserializeOwned,
{
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        sdk_http_host_port(base_url)?
    );
    sdk_http_json_request(base_url, request.as_bytes(), None)
}

pub(crate) fn sdk_http_get_json_with_deadline<R>(
    base_url: &str,
    path: &str,
    total_timeout: Duration,
) -> Result<R, SdkError>
where
    R: serde::de::DeserializeOwned,
{
    let deadline = std::time::Instant::now() + total_timeout;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        sdk_http_host_port(base_url)?
    );
    sdk_http_json_request_with_deadline(base_url, request.as_bytes(), None, deadline)
}

fn sdk_http_json_request_with_deadline<R>(
    base_url: &str,
    request_head: &[u8],
    request_body: Option<&[u8]>,
    deadline: std::time::Instant,
) -> Result<R, SdkError>
where
    R: serde::de::DeserializeOwned,
{
    let host_port = sdk_http_host_port(base_url)?;
    let addresses = host_port.to_socket_addrs()?.collect::<Vec<_>>();
    let mut last_error = None;
    let mut stream = None;
    for address in addresses {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match std::net::TcpStream::connect_timeout(&address, remaining.min(Duration::from_secs(2)))
        {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let stream = stream.ok_or_else(|| {
        last_error.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "SDK HTTP connect deadline expired")
        })
    })?;
    let mut stream = DeadlineStream { stream, deadline };
    stream.write_all(request_head)?;
    if let Some(body) = request_body {
        stream.write_all(body)?;
    }
    stream.flush()?;
    let (status_line, body) = read_sdk_http_response(&mut stream)?;
    if !status_line.contains(" 200 ") {
        return Err(SdkError::LocalBus(format!("SDK HTTP request failed: {status_line}")));
    }
    Ok(serde_json::from_slice(&body)?)
}

struct DeadlineStream {
    stream: std::net::TcpStream,
    deadline: std::time::Instant,
}

impl DeadlineStream {
    fn remaining(&self) -> std::io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "SDK HTTP deadline expired"))
        } else {
            Ok(remaining)
        }
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buffer)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.flush()
    }
}

pub(crate) fn sdk_http_json_request<R>(
    base_url: &str,
    request_head: &[u8],
    body: Option<&[u8]>,
) -> Result<R, SdkError>
where
    R: serde::de::DeserializeOwned,
{
    let host_port = sdk_http_host_port(base_url)?;
    let mut stream = std::net::TcpStream::connect(&host_port)?;
    stream.set_read_timeout(Some(SDK_HTTP_TIMEOUT))?;
    stream.set_write_timeout(Some(SDK_HTTP_TIMEOUT))?;
    stream.write_all(request_head)?;
    if let Some(body) = body {
        stream.write_all(body)?;
    }
    stream.flush()?;
    let (status_line, body) = read_sdk_http_response(&mut stream)?;
    if !status_line.contains(" 200 ") {
        return Err(SdkError::LocalBus(format!("SDK HTTP request failed: {status_line}")));
    }
    Ok(serde_json::from_slice(&body)?)
}

fn read_sdk_http_response(stream: &mut impl Read) -> Result<(String, Vec<u8>), SdkError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    if status_line.is_empty() {
        return Err(SdkError::LocalBus("SDK HTTP response missing status line".to_owned()));
    }
    let status_line = status_line.trim_end().to_owned();
    let mut content_length = None;
    loop {
        let mut header = String::new();
        let bytes = reader.read_line(&mut header)?;
        if bytes == 0 {
            return Err(SdkError::LocalBus(
                "SDK HTTP response ended before header terminator".to_owned(),
            ));
        }
        let trimmed = header.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed.strip_prefix("Content-Length:") {
            content_length = Some(value.trim().parse::<usize>().map_err(|source| {
                SdkError::LocalBus(format!("bad SDK HTTP response content length: {source}"))
            })?);
        }
    }
    let content_length = content_length
        .ok_or_else(|| SdkError::LocalBus("SDK HTTP response missing Content-Length".to_owned()))?;
    if content_length > http_async::DIRECTORY_BODY_LIMIT {
        return Err(SdkError::LocalBus("SDK HTTP response exceeds size limit".to_owned()));
    }
    let mut body = vec![0_u8; content_length];
    reader.read_exact(&mut body)?;
    Ok((status_line, body))
}

pub(crate) fn sdk_http_host_port(base_url: &str) -> Result<String, SdkError> {
    let rest = base_url
        .strip_prefix("http://")
        .ok_or_else(|| SdkError::LocalBus(format!("unsupported prekey URL: {base_url}")))?;
    Ok(rest.split('/').next().unwrap_or(rest).to_owned())
}

pub(crate) mod http_async;
