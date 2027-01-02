// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

mod admitted;
mod federation;
use std::net::{SocketAddr, ToSocketAddrs};

use compio_buf::bytes::Bytes;
use serde::{Serialize, de::DeserializeOwned};

use crate::mesh_tls::extract_spiffe_uri_from_certificate;
use crate::tls_config::{
    MeshRootPemProvider, compio_mesh_quic_client_config_with_pem_roots,
    compio_mesh_quic_server_config_with_dynamic_pem_roots,
};
use crate::{GatewayQuicRequest, GatewayQuicResponse, MeshTlsConfig, TransportError};

const COMP_IO_MESH_FRAME_MAX_BYTES: usize = 1024 * 1024;
const COMP_IO_MESH_POSTCARD_MAGIC: &[u8] = b"ramflux.mesh.postcard.v1\0";
const MESH_I_JSON_REJECT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);
const MESH_I_JSON_REJECTED_CODE: u32 = 0x4A53;

fn raw_attachment_body(frame: &[u8]) -> Result<Vec<u8>, ramflux_protocol::ProtocolError> {
    ramflux_protocol::validate_i_json_bytes(frame)?;
    let raw = serde_json::from_slice::<crate::mesh_quic_limited::RawBodyOnly>(frame)
        .map_err(ramflux_protocol::ProtocolError::IJson)?;
    Ok(raw.body.get().as_bytes().to_vec())
}

fn request_raw_body(
    frame: &[u8],
    path: &str,
    control: bool,
) -> Result<Option<Vec<u8>>, TransportError> {
    let authority = control || crate::mesh_quic::authority_path(path);
    if !authority && !path.starts_with(crate::mesh_quic::RAW_BODY_PATH_PREFIX) {
        return Ok(None);
    }
    let body = raw_attachment_body(frame)?;
    if authority && body.len() > 8192 {
        return Err(TransportError::FrameTooLarge { len: body.len() });
    }
    Ok(Some(body))
}

pub struct CompioMeshQuicServer {
    endpoint: compio_quic::Endpoint,
}

pub struct CompioMeshQuicConnection {
    connection: compio_quic::Connection,
    peer_spiffe_uri: Option<String>,
}

pub struct CompioMeshQuicAcceptedRequest {
    pub request: GatewayQuicRequest,
    /// The body exactly as received for `RAW_BODY_PATH_PREFIX` routes (see the tokio ingress).
    pub raw_body: Option<Vec<u8>>,
    control: Option<crate::mesh_quic::control_ingress::ControlRequest>,
    peer_spiffe_uri: Option<String>,
    send: compio_quic::SendStream,
    recv: compio_quic::RecvStream,
}

pub struct CompioMeshQuicPostcardAcceptedRequest {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    peer_spiffe_uri: Option<String>,
    send: compio_quic::SendStream,
    recv: compio_quic::RecvStream,
}

pub enum CompioMeshQuicAcceptedWireRequest {
    Json(CompioMeshQuicAcceptedRequest),
    Postcard(CompioMeshQuicPostcardAcceptedRequest),
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
struct CompioMeshQuicPostcardRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
struct CompioMeshQuicPostcardResponse {
    status: u16,
    body: Vec<u8>,
}

impl CompioMeshQuicServer {
    /// Optional verified client authentication, exclusively for federation route admission.
    /// # Errors
    /// Socket binding or TLS configuration failure.
    pub async fn bind_federation(
        addr: &str,
        tls: &MeshTlsConfig,
        roots: MeshRootPemProvider,
    ) -> Result<Self, TransportError> {
        let config =
            crate::tls_config::mesh_server_config_with_optional_client_auth(tls, roots, true)?;
        let crypto = compio_quic::crypto::rustls::QuicServerConfig::try_from(config)
            .map_err(|e| TransportError::Tls(e.to_string()))?;
        let mut config = compio_quic::ServerConfig::with_crypto(std::sync::Arc::new(crypto));
        config.max_incoming(32);
        Ok(Self { endpoint: compio_quic::Endpoint::server(addr, config).await? })
    }

    /// # Errors
    /// Returns an error when the UDP socket cannot bind or TLS material cannot be loaded.
    pub async fn bind_with_pem_roots_provider(
        addr: &str,
        tls: &MeshTlsConfig,
        root_pems_provider: MeshRootPemProvider,
    ) -> Result<Self, TransportError> {
        let endpoint = compio_quic::Endpoint::server(
            addr,
            compio_mesh_quic_server_config_with_dynamic_pem_roots(tls, root_pems_provider)?,
        )
        .await
        .map_err(TransportError::Io)?;
        Ok(Self { endpoint })
    }

    /// # Errors
    /// Returns an error when the UDP socket cannot be registered or TLS material cannot be loaded.
    pub fn bind_with_udp_socket_and_pem_roots_provider(
        socket: std::net::UdpSocket,
        tls: &MeshTlsConfig,
        root_pems_provider: MeshRootPemProvider,
    ) -> Result<Self, TransportError> {
        let socket = compio_net::UdpSocket::from_std(socket).map_err(TransportError::Io)?;
        let endpoint = compio_quic::Endpoint::new(
            socket,
            compio_quic::EndpointConfig::default(),
            Some(compio_mesh_quic_server_config_with_dynamic_pem_roots(tls, root_pems_provider)?),
            None,
        )
        .map_err(TransportError::Io)?;
        Ok(Self { endpoint })
    }

    /// # Errors
    /// Returns an error when the local UDP address cannot be read.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// # Errors
    /// Returns an error if the endpoint cannot gracefully shut down.
    pub async fn shutdown(self) -> Result<(), TransportError> {
        self.endpoint.shutdown().await.map_err(TransportError::Io)
    }

    /// # Errors
    /// Returns an error when QUIC accept or handshake fails.
    pub async fn accept_connection(&self) -> Result<CompioMeshQuicConnection, TransportError> {
        let incoming =
            self.endpoint.wait_incoming().await.ok_or_else(|| {
                TransportError::Quic("compio mesh QUIC endpoint closed".to_owned())
            })?;
        let connection = incoming.await.map_err(|error| TransportError::Quic(error.to_string()))?;
        let peer_spiffe_uri = compio_peer_spiffe_uri(&connection)?;
        Ok(CompioMeshQuicConnection { connection, peer_spiffe_uri })
    }

    /// # Errors
    /// Returns an error when QUIC accept, stream accept, or request decoding fails.
    pub async fn accept_request(&self) -> Result<CompioMeshQuicAcceptedRequest, TransportError> {
        let connection = self.accept_connection().await?;
        Self::accept_request_on_connection(&connection).await
    }

    /// # Errors
    /// Returns an error when stream accept or request decoding fails.
    pub async fn accept_request_on_connection(
        connection: &CompioMeshQuicConnection,
    ) -> Result<CompioMeshQuicAcceptedRequest, TransportError> {
        loop {
            match Self::accept_request_on_connection_once(connection, None).await {
                Err(error) if ramflux_protocol::is_i_json_rejection(&error) => {}
                result => return result,
            }
        }
    }

    async fn accept_request_on_connection_once(
        connection: &CompioMeshQuicConnection,
        reject_deadline: Option<std::time::Instant>,
    ) -> Result<CompioMeshQuicAcceptedRequest, TransportError> {
        let (send, mut recv) = connection
            .connection
            .accept_bi()
            .await
            .map_err(|error| TransportError::Quic(error.to_string()))?;
        tracing::trace!("compio mesh accepted bidirectional stream; reading request frame");
        let control = if connection
            .peer_spiffe_uri
            .as_deref()
            .is_some_and(|uri| uri.ends_with("/ramflux-notify"))
        {
            Some(crate::mesh_quic::control_ingress::admit()?)
        } else {
            None
        };
        let frame = read_admitted_frame(&mut recv, control.as_ref()).await?;
        let request: GatewayQuicRequest = match ramflux_protocol::parse_i_json(&frame) {
            Ok(request) => request,
            Err(error) => {
                let error = TransportError::Protocol(error);
                if ramflux_protocol::is_i_json_rejection(&error) {
                    reject_i_json(
                        send,
                        recv,
                        reject_deadline.unwrap_or_else(|| {
                            std::time::Instant::now() + MESH_I_JSON_REJECT_DEADLINE
                        }),
                    );
                }
                return Err(error);
            }
        };
        if frame.len() > COMP_IO_MESH_FRAME_MAX_BYTES
            && !crate::mesh_quic::allows_custody_mesh_frame(&request.path)
        {
            return Err(TransportError::FrameTooLarge { len: frame.len() });
        }
        tracing::trace!(
            method = %request.method,
            path = %request.path,
            "compio mesh request frame decoded"
        );
        let raw_body = request_raw_body(&frame, &request.path, control.is_some())?;
        Ok(CompioMeshQuicAcceptedRequest {
            request,
            raw_body,
            control,
            peer_spiffe_uri: connection.peer_spiffe_uri.clone(),
            send,
            recv,
        })
    }

    /// # Errors
    /// Returns an error when stream accept or request decoding fails.
    pub async fn accept_json_or_postcard_request_on_connection(
        connection: &CompioMeshQuicConnection,
    ) -> Result<CompioMeshQuicAcceptedWireRequest, TransportError> {
        loop {
            match Self::accept_json_or_postcard_request_on_connection_once(connection, None).await {
                Err(error) if ramflux_protocol::is_i_json_rejection(&error) => {}
                result => return result,
            }
        }
    }

    async fn accept_json_or_postcard_request_on_connection_once(
        connection: &CompioMeshQuicConnection,
        reject_deadline: Option<std::time::Instant>,
    ) -> Result<CompioMeshQuicAcceptedWireRequest, TransportError> {
        let (send, mut recv) = connection
            .connection
            .accept_bi()
            .await
            .map_err(|error| TransportError::Quic(error.to_string()))?;
        tracing::trace!("compio mesh accepted bidirectional stream; reading wire request frame");
        let control = if connection
            .peer_spiffe_uri
            .as_deref()
            .is_some_and(|uri| uri.ends_with("/ramflux-notify"))
        {
            Some(crate::mesh_quic::control_ingress::admit()?)
        } else {
            None
        };
        let frame = read_admitted_frame(&mut recv, control.as_ref()).await?;
        if control.is_some() && frame.starts_with(COMP_IO_MESH_POSTCARD_MAGIC) {
            return Err(TransportError::Quic("notification control requires JSON".into()));
        }
        if let Some(body) = frame.strip_prefix(COMP_IO_MESH_POSTCARD_MAGIC) {
            if frame.len() > COMP_IO_MESH_FRAME_MAX_BYTES {
                return Err(TransportError::FrameTooLarge { len: frame.len() });
            }
            let request = postcard_from_bytes::<CompioMeshQuicPostcardRequest>(body)?;
            tracing::trace!(
                method = %request.method,
                path = %request.path,
                "compio mesh postcard request frame decoded"
            );
            return Ok(CompioMeshQuicAcceptedWireRequest::Postcard(
                CompioMeshQuicPostcardAcceptedRequest {
                    method: request.method,
                    path: request.path,
                    body: request.body,
                    peer_spiffe_uri: connection.peer_spiffe_uri.clone(),
                    send,
                    recv,
                },
            ));
        }
        let request: GatewayQuicRequest = match ramflux_protocol::parse_i_json(&frame) {
            Ok(request) => request,
            Err(error) => {
                let error = TransportError::Protocol(error);
                if ramflux_protocol::is_i_json_rejection(&error) {
                    reject_i_json(
                        send,
                        recv,
                        reject_deadline.unwrap_or_else(|| {
                            std::time::Instant::now() + MESH_I_JSON_REJECT_DEADLINE
                        }),
                    );
                }
                return Err(error);
            }
        };
        if frame.len() > COMP_IO_MESH_FRAME_MAX_BYTES
            && !crate::mesh_quic::allows_custody_mesh_frame(&request.path)
        {
            return Err(TransportError::FrameTooLarge { len: frame.len() });
        }
        tracing::trace!(
            method = %request.method,
            path = %request.path,
            "compio mesh JSON request frame decoded"
        );
        let raw_body = request_raw_body(&frame, &request.path, control.is_some())?;
        Ok(CompioMeshQuicAcceptedWireRequest::Json(CompioMeshQuicAcceptedRequest {
            request,
            raw_body,
            control,
            peer_spiffe_uri: connection.peer_spiffe_uri.clone(),
            send,
            recv,
        }))
    }
}

fn reject_i_json(
    mut send: compio_quic::SendStream,
    mut recv: compio_quic::RecvStream,
    deadline: std::time::Instant,
) {
    let code = compio_quic::VarInt::from_u32(MESH_I_JSON_REJECTED_CODE);
    if let Err(error) = recv.stop(code) {
        tracing::debug!(%error, "failed to stop compio I-JSON request stream");
    }
    compio::runtime::spawn(async move {
        if std::time::Instant::now() >= deadline {
            tracing::debug!("compio I-JSON rejection response deadline expired");
            if let Err(error) = send.reset(code) {
                tracing::debug!(%error, "failed to reset rejected compio I-JSON response stream");
            }
            return;
        }
        let response = GatewayQuicResponse {
            status: 400,
            body: ramflux_protocol::i_json_rejection_body(),
        };
        let write = async {
            compio_write_json_message(&mut send, &response).await?;
            compio_finish_send_stream(&mut send)
        };
        match compio::time::timeout(deadline.saturating_duration_since(std::time::Instant::now()), write)
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::debug!(%error, "failed to write compio I-JSON rejection response");
                if let Err(reset_error) = send.reset(code) {
                    tracing::debug!(%reset_error, "failed to reset rejected compio I-JSON response stream");
                }
            }
            Err(_elapsed) => {
                tracing::debug!("compio I-JSON rejection response deadline expired");
                if let Err(error) = send.reset(code) {
                    tracing::debug!(%error, "failed to reset rejected compio I-JSON response stream");
                }
            }
        }
    })
    .detach();
}

impl CompioMeshQuicConnection {
    /// Close without reading another stream.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.connection.close(compio_quic::VarInt::from_u32(code), reason);
    }

    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    #[must_use]
    pub fn peer_spiffe_uri(&self) -> Option<&str> {
        self.peer_spiffe_uri.as_deref()
    }
}

impl CompioMeshQuicAcceptedRequest {
    #[must_use]
    pub fn peer_spiffe_uri(&self) -> Option<&str> {
        self.peer_spiffe_uri.as_deref()
    }

    /// # Errors
    /// Returns an error when response serialization or stream writes fail.
    pub async fn write_json_response<T: Serialize>(
        mut self,
        status: u16,
        value: &T,
    ) -> Result<(), TransportError> {
        let body = serde_json::to_value(value)?;
        let response = GatewayQuicResponse { status, body };
        self.write_response_and_drain_request(&response).await
    }

    /// # Errors
    /// Returns an error when response serialization or stream writes fail.
    pub async fn write_text_response(
        mut self,
        status: u16,
        body: &str,
    ) -> Result<(), TransportError> {
        let response = GatewayQuicResponse { status, body: serde_json::json!({ "error": body }) };
        self.write_response_and_drain_request(&response).await
    }

    async fn write_response_and_drain_request<T: Serialize>(
        &mut self,
        response: &T,
    ) -> Result<(), TransportError> {
        if let Some(control) = &self.control {
            let remaining = control.deadline.saturating_duration_since(std::time::Instant::now());
            return compio::time::timeout(remaining, async {
                compio_write_json_message(&mut self.send, response).await?;
                compio_finish_send_stream(&mut self.send)
            })
            .await
            .map_err(|_| {
                TransportError::Quic("notification control response deadline exceeded".into())
            })?;
        }
        compio_write_json_message(&mut self.send, response).await?;
        compio_finish_send_stream(&mut self.send)?;
        compio_drain_recv_to_fin(&mut self.recv).await
    }
}

impl CompioMeshQuicPostcardAcceptedRequest {
    #[must_use]
    pub fn peer_spiffe_uri(&self) -> Option<&str> {
        self.peer_spiffe_uri.as_deref()
    }

    /// # Errors
    /// Returns an error when response serialization or stream writes fail.
    pub async fn write_postcard_response<T: Serialize>(
        mut self,
        status: u16,
        value: &T,
    ) -> Result<(), TransportError> {
        let body = serde_json::to_vec(value)?;
        let response = CompioMeshQuicPostcardResponse { status, body };
        self.write_response_and_drain_request(&response).await
    }

    /// # Errors
    /// Returns an error when response serialization or stream writes fail.
    pub async fn write_text_response(
        mut self,
        status: u16,
        body: &str,
    ) -> Result<(), TransportError> {
        let response = CompioMeshQuicPostcardResponse { status, body: body.as_bytes().to_vec() };
        self.write_response_and_drain_request(&response).await
    }

    async fn write_response_and_drain_request<T: Serialize>(
        &mut self,
        response: &T,
    ) -> Result<(), TransportError> {
        compio_write_postcard_message(&mut self.send, response).await?;
        compio_finish_send_stream(&mut self.send)?;
        compio_drain_recv_to_fin(&mut self.recv).await
    }
}

/// # Errors
/// Returns an error when the JSON request cannot be encoded, QUIC/TLS fails, or
/// the response cannot be decoded.
pub async fn compio_mesh_quic_post_json_with_peer_ca_pems<T, R>(
    endpoint: &str,
    path: &str,
    tls: &MeshTlsConfig,
    server_name: &str,
    peer_ca_pems: &[String],
    value: &T,
) -> Result<R, TransportError>
where
    T: Serialize,
    R: DeserializeOwned,
{
    let body = serde_json::to_value(value)?;
    let response = compio_mesh_quic_request(
        endpoint,
        tls,
        server_name,
        peer_ca_pems,
        &GatewayQuicRequest { method: "POST".to_owned(), path: path.to_owned(), body },
    )
    .await?;
    if (200..300).contains(&response.status) {
        Ok(serde_json::from_value(response.body)?)
    } else {
        Err(TransportError::HttpStatus { status: response.status, body: response.body.to_string() })
    }
}

async fn compio_mesh_quic_request(
    endpoint: &str,
    tls: &MeshTlsConfig,
    server_name: &str,
    peer_ca_pems: &[String],
    request: &GatewayQuicRequest,
) -> Result<GatewayQuicResponse, TransportError> {
    let peer_addr = resolve_endpoint(endpoint)?;
    let endpoint = compio_quic::Endpoint::client("0.0.0.0:0").await.map_err(TransportError::Io)?;
    let client_config = compio_mesh_quic_client_config_with_pem_roots(tls, peer_ca_pems)?;
    tracing::trace!(%peer_addr, server_name, "compio mesh client connecting");
    let connection = endpoint
        .connect(peer_addr, server_name, Some(client_config))
        .map_err(|error| TransportError::Quic(error.to_string()))?
        .await
        .map_err(|error| TransportError::Quic(error.to_string()))?;
    tracing::trace!(%peer_addr, "compio mesh client connected");
    let (mut send, mut recv) =
        connection.open_bi().map_err(|error| TransportError::Quic(error.to_string()))?;
    tracing::trace!(%peer_addr, "compio mesh client opened bidirectional stream");
    compio_write_json_message(&mut send, request).await?;
    compio_finish_send_stream(&mut send)?;
    tracing::trace!(%peer_addr, "compio mesh client reading response");
    let response_limit = if crate::mesh_quic::allows_custody_mesh_frame(&request.path) {
        ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES
    } else {
        COMP_IO_MESH_FRAME_MAX_BYTES
    };
    let response: GatewayQuicResponse = compio_read_json_frame(&mut recv, response_limit).await?;
    compio_drain_recv_to_fin(&mut recv).await?;
    tracing::trace!(%peer_addr, status = response.status, "compio mesh client response decoded");
    drop(send);
    drop(recv);
    drop(connection);
    endpoint.shutdown().await.map_err(TransportError::Io)?;
    Ok(response)
}

async fn compio_write_json_message<T: Serialize>(
    send: &mut compio_quic::SendStream,
    value: &T,
) -> Result<(), TransportError> {
    let body = serde_json::to_vec(value)?;
    let len = u32::try_from(body.len())
        .map_err(|_error| TransportError::FrameTooLarge { len: body.len() })?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    let mut chunks = [Bytes::from(frame)];
    send.write_all_chunks(&mut chunks)
        .await
        .map_err(|error| TransportError::Quic(error.to_string()))?;
    tracing::trace!(len, "compio mesh JSON frame written");
    Ok(())
}

async fn compio_write_postcard_message<T: Serialize>(
    send: &mut compio_quic::SendStream,
    value: &T,
) -> Result<(), TransportError> {
    let payload = postcard_to_allocvec(value)?;
    let mut body =
        Vec::with_capacity(COMP_IO_MESH_POSTCARD_MAGIC.len().saturating_add(payload.len()));
    body.extend_from_slice(COMP_IO_MESH_POSTCARD_MAGIC);
    body.extend_from_slice(&payload);
    compio_write_raw_frame(send, &body).await?;
    tracing::trace!(len = body.len(), "compio mesh postcard frame written");
    Ok(())
}

async fn compio_read_json_frame<T: DeserializeOwned>(
    recv: &mut compio_quic::RecvStream,
    limit: usize,
) -> Result<T, TransportError> {
    tracing::trace!("compio mesh reading JSON frame length");
    let mut len_bytes = [0_u8; 4];
    compio_read_exact(recv, &mut len_bytes).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > limit.min(ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES) {
        return Err(TransportError::FrameTooLarge { len });
    }
    tracing::trace!(len, "compio mesh reading JSON frame body");
    let mut body = vec![0_u8; len];
    compio_read_exact(recv, &mut body).await?;
    Ok(ramflux_protocol::parse_i_json(&body)?)
}

async fn compio_write_raw_frame(
    send: &mut compio_quic::SendStream,
    body: &[u8],
) -> Result<(), TransportError> {
    let len = u32::try_from(body.len())
        .map_err(|_error| TransportError::FrameTooLarge { len: body.len() })?;
    if body.len() > COMP_IO_MESH_FRAME_MAX_BYTES {
        return Err(TransportError::FrameTooLarge { len: body.len() });
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(body);
    let mut chunks = [Bytes::from(frame)];
    send.write_all_chunks(&mut chunks)
        .await
        .map_err(|error| TransportError::Quic(error.to_string()))?;
    Ok(())
}

async fn read_admitted_frame(
    recv: &mut compio_quic::RecvStream,
    control: Option<&crate::mesh_quic::control_ingress::ControlRequest>,
) -> Result<Vec<u8>, TransportError> {
    match control {
        Some(control) => compio::time::timeout(
            control.deadline.saturating_duration_since(std::time::Instant::now()),
            compio_read_raw_frame_limited(recv, 8192 + 512),
        )
        .await
        .map_err(|_| TransportError::Quic("notification control read deadline exceeded".into()))?,
        None => {
            compio_read_raw_frame_limited(recv, ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES)
                .await
        }
    }
}

async fn compio_read_raw_frame_limited(
    recv: &mut compio_quic::RecvStream,
    limit: usize,
) -> Result<Vec<u8>, TransportError> {
    tracing::trace!("compio mesh reading raw frame length");
    let mut len_bytes = [0_u8; 4];
    compio_read_exact(recv, &mut len_bytes).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > limit.min(ramflux_protocol::custody::MAX_CUSTODY_FRAME_BYTES) {
        return Err(TransportError::FrameTooLarge { len });
    }
    tracing::trace!(len, "compio mesh reading raw frame body");
    let mut body = vec![0_u8; len];
    compio_read_exact(recv, &mut body).await?;
    Ok(body)
}

fn postcard_to_allocvec<T: Serialize>(value: &T) -> Result<Vec<u8>, TransportError> {
    postcard::to_allocvec(value)
        .map_err(|error| TransportError::Quic(format!("postcard encode failed: {error}")))
}

fn postcard_from_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, TransportError> {
    postcard::from_bytes(bytes)
        .map_err(|error| TransportError::Quic(format!("postcard decode failed: {error}")))
}

async fn compio_read_exact(
    recv: &mut compio_quic::RecvStream,
    out: &mut [u8],
) -> Result<(), TransportError> {
    let mut filled = 0;
    while filled < out.len() {
        let max_len = out.len() - filled;
        match recv.read_chunk(max_len, true).await {
            Ok(Some(chunk)) => {
                let bytes = chunk.bytes;
                let len = bytes.len();
                out[filled..filled + len].copy_from_slice(&bytes);
                filled += len;
            }
            Ok(None) => {
                return Err(TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("compio QUIC frame ended after {filled} of {} bytes", out.len()),
                )));
            }
            Err(error) => return Err(TransportError::Quic(error.to_string())),
        }
    }
    Ok(())
}

async fn compio_drain_recv_to_fin(
    recv: &mut compio_quic::RecvStream,
) -> Result<(), TransportError> {
    let mut drained = 0usize;
    while let Some(chunk) = recv
        .read_chunk(COMP_IO_MESH_FRAME_MAX_BYTES.saturating_sub(drained).saturating_add(1), true)
        .await
        .map_err(|error| TransportError::Quic(error.to_string()))?
    {
        let len = chunk.bytes.len();
        drained = drained.saturating_add(len);
        if drained > COMP_IO_MESH_FRAME_MAX_BYTES {
            return Err(TransportError::FrameTooLarge { len: drained });
        }
        tracing::trace!(len, drained, "compio mesh drained trailing request bytes");
    }
    Ok(())
}

fn compio_finish_send_stream(send: &mut compio_quic::SendStream) -> Result<(), TransportError> {
    tracing::trace!("compio mesh finishing send stream");
    send.finish().map_err(|error| TransportError::Quic(error.to_string()))?;
    tracing::trace!("compio mesh send stream finished");
    Ok(())
}

fn compio_peer_spiffe_uri(
    connection: &compio_quic::Connection,
) -> Result<Option<String>, TransportError> {
    match connection.peer_identity() {
        Some(certs) => match certs.first() {
            Some(cert) => extract_spiffe_uri_from_certificate(cert),
            None => Ok(None),
        },
        None => Ok(None),
    }
}

fn resolve_endpoint(endpoint: &str) -> Result<SocketAddr, TransportError> {
    endpoint
        .to_socket_addrs()
        .map_err(|source| TransportError::Http(format!("bad endpoint {endpoint}: {source}")))?
        .next()
        .ok_or_else(|| TransportError::Http(format!("bad endpoint {endpoint}: no addresses")))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use serde_json::json;
    use tracing_subscriber::EnvFilter;

    use crate::tls_config::mesh_quic_client_config_with_pem_roots;
    use crate::{
        GatewayQuicResponse, MeshQuicServer, MeshTlsConfig, mesh_quic_post_json_with_peer_ca_pems,
    };

    use super::{
        CompioMeshQuicAcceptedWireRequest, CompioMeshQuicServer, MESH_I_JSON_REJECT_DEADLINE,
        MESH_I_JSON_REJECTED_CODE, compio_mesh_quic_post_json_with_peer_ca_pems,
    };

    #[test]
    fn compio_server_accepts_tokio_quinn_client_mesh_frame()
    -> Result<(), Box<dyn std::error::Error>> {
        init_test_tracing();
        diag("dir1 test start: compio server <- tokio quinn client");
        let root = temp_cert_root("compio_server_accepts_tokio_quinn_client_mesh_frame")?;
        let node_a = issue_test_ca_and_service_cert(&root, "node-a")?;
        let node_b = issue_test_ca_and_service_cert(&root, "node-b")?;
        let (endpoint_tx, endpoint_rx) = mpsc::channel::<Result<String, String>>();
        let (spiffe_tx, spiffe_rx) = mpsc::channel::<Option<String>>();
        let server_tls = node_b.tls.clone();
        let trusted_client_ca = node_a.ca_pem.clone();
        let server_thread = thread::spawn(move || -> Result<(), String> {
            diag("dir1 server: creating compio runtime");
            let runtime = compio::runtime::Runtime::new().map_err(|error| error.to_string())?;
            runtime.block_on(async move {
                let roots = Arc::new(move || Ok(vec![trusted_client_ca.clone()]));
                diag("dir1 server: binding compio endpoint");
                let server = CompioMeshQuicServer::bind_with_pem_roots_provider(
                    "127.0.0.1:0",
                    &server_tls,
                    roots,
                )
                .await
                .map_err(|error| error.to_string())?;
                diag("dir1 server: bound compio endpoint");
                endpoint_tx
                    .send(
                        server
                            .local_addr()
                            .map(|addr| addr.to_string())
                            .map_err(|error| error.to_string()),
                    )
                    .map_err(|error| error.to_string())?;
                diag("dir1 server: accept_request before");
                let accepted = server.accept_request().await.map_err(|error| error.to_string())?;
                diag("dir1 server: accept_request after");
                if accepted.request.method != "POST"
                    || accepted.request.path != "/s8/federation/envelope"
                {
                    return Err(format!(
                        "unexpected request {} {}",
                        accepted.request.method, accepted.request.path
                    ));
                }
                spiffe_tx
                    .send(accepted.peer_spiffe_uri().map(str::to_owned))
                    .map_err(|error| error.to_string())?;
                diag("dir1 server: write_json_response before");
                accepted
                    .write_json_response(200, &json!({"accepted": true}))
                    .await
                    .map_err(|error| error.to_string())?;
                diag("dir1 server: endpoint shutdown before");
                server.shutdown().await.map_err(|error| error.to_string())?;
                diag("dir1 server: endpoint shutdown after");
                Ok(())
            })
        });
        let endpoint = endpoint_rx
            .recv()
            .map_err(|error| test_error(error.to_string()))?
            .map_err(test_error)?;
        diag("dir1 client: tokio quinn post before");
        let response: serde_json::Value = mesh_quic_post_json_with_peer_ca_pems(
            &endpoint,
            "/s8/federation/envelope",
            &node_a.tls,
            "ramflux-federation",
            std::slice::from_ref(&node_b.ca_pem),
            &json!({"source_node_id":"node-a","target_node_id":"node-b"}),
        )?;
        diag("dir1 client: tokio quinn post after");
        assert_eq!(response["accepted"], true);
        let spiffe = spiffe_rx.recv().map_err(|error| error.to_string())?;
        assert_eq!(spiffe.as_deref(), Some("spiffe://node-a/ramflux-federation"));
        diag("dir1 test: joining server thread");
        server_thread
            .join()
            .map_err(|_| test_error("server thread panicked"))?
            .map_err(test_error)?;
        diag("dir1 test done");
        Ok(())
    }

    #[test]
    #[ignore = "reverse compio-client to tokio-quinn-server interop is covered by B4b realnet with a persistent server; this in-process harness tears down the tokio server runtime immediately after response write"]
    fn tokio_quinn_server_accepts_compio_client_mesh_frame()
    -> Result<(), Box<dyn std::error::Error>> {
        init_test_tracing();
        diag("dir2 test start: tokio quinn server <- compio client");
        let root = temp_cert_root("tokio_quinn_server_accepts_compio_client_mesh_frame")?;
        let node_a = issue_test_ca_and_service_cert(&root, "node-a")?;
        let node_b = issue_test_ca_and_service_cert(&root, "node-b")?;
        let (endpoint_tx, endpoint_rx) = mpsc::channel::<Result<String, String>>();
        let server_tls = node_b.tls.clone();
        let trusted_client_ca = node_a.ca_pem.clone();
        let server_thread = thread::spawn(move || -> Result<(), String> {
            diag("dir2 server: creating tokio runtime");
            let roots = Arc::new(move || Ok(vec![trusted_client_ca.clone()]));
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async move {
                diag("dir2 server: binding tokio quinn endpoint");
                let server =
                    MeshQuicServer::bind_with_pem_roots_provider("127.0.0.1:0", &server_tls, roots)
                        .map_err(|error| error.to_string())?;
                diag("dir2 server: bound tokio quinn endpoint");
                endpoint_tx
                    .send(
                        server
                            .local_addr()
                            .map(|addr| addr.to_string())
                            .map_err(|error| error.to_string()),
                    )
                    .map_err(|error| error.to_string())?;
                diag("dir2 server: accept_request before");
                let accepted = server.accept_request().await.map_err(|error| error.to_string())?;
                diag("dir2 server: accept_request after");
                if accepted.request.method != "POST"
                    || accepted.request.path != "/s8/federation/envelope"
                {
                    return Err(format!(
                        "unexpected request {} {}",
                        accepted.request.method, accepted.request.path
                    ));
                }
                diag("dir2 server: write_json_response before");
                accepted
                    .write_json_response(200, &json!({"accepted": true}))
                    .await
                    .map_err(|error| error.to_string())?;
                diag("dir2 server: wait_idle before");
                server.wait_idle().await;
                diag("dir2 server: wait_idle after");
                Ok(())
            })
        });
        let endpoint = endpoint_rx
            .recv()
            .map_err(|error| test_error(error.to_string()))?
            .map_err(test_error)?;
        diag("dir2 client: creating compio runtime");
        let runtime = compio::runtime::Runtime::new()?;
        diag("dir2 client: compio post before");
        let response: serde_json::Value = runtime.block_on(async {
            compio_mesh_quic_post_json_with_peer_ca_pems(
                &endpoint,
                "/s8/federation/envelope",
                &node_a.tls,
                "ramflux-federation",
                std::slice::from_ref(&node_b.ca_pem),
                &json!({"source_node_id":"node-a","target_node_id":"node-b"}),
            )
            .await
        })?;
        diag("dir2 client: compio post after");
        assert_eq!(response["accepted"], true);
        diag("dir2 test: joining server thread");
        server_thread
            .join()
            .map_err(|_| test_error("server thread panicked"))?
            .map_err(test_error)?;
        diag("dir2 test done");
        Ok(())
    }

    #[test]
    fn compio_server_accepts_compio_client_mesh_frame() -> Result<(), Box<dyn std::error::Error>> {
        init_test_tracing();
        diag("dir3 test start: compio server <- compio client");
        let root = temp_cert_root("compio_server_accepts_compio_client_mesh_frame")?;
        let node_a = issue_test_ca_and_service_cert(&root, "node-a")?;
        let node_b = issue_test_ca_and_service_cert(&root, "node-b")?;
        let (endpoint_tx, endpoint_rx) = mpsc::channel::<Result<String, String>>();
        let (spiffe_tx, spiffe_rx) = mpsc::channel::<Option<String>>();
        let server_tls = node_b.tls.clone();
        let trusted_client_ca = node_a.ca_pem.clone();
        let server_thread = thread::spawn(move || -> Result<(), String> {
            diag("dir3 server: creating compio runtime");
            let runtime = compio::runtime::Runtime::new().map_err(|error| error.to_string())?;
            runtime.block_on(async move {
                let roots = Arc::new(move || Ok(vec![trusted_client_ca.clone()]));
                diag("dir3 server: binding compio endpoint");
                let server = CompioMeshQuicServer::bind_with_pem_roots_provider(
                    "127.0.0.1:0",
                    &server_tls,
                    roots,
                )
                .await
                .map_err(|error| error.to_string())?;
                diag("dir3 server: bound compio endpoint");
                endpoint_tx
                    .send(
                        server
                            .local_addr()
                            .map(|addr| addr.to_string())
                            .map_err(|error| error.to_string()),
                    )
                    .map_err(|error| error.to_string())?;
                diag("dir3 server: accept_request before");
                let accepted = server.accept_request().await.map_err(|error| error.to_string())?;
                diag("dir3 server: accept_request after");
                if accepted.request.method != "POST"
                    || accepted.request.path != "/s8/federation/envelope"
                {
                    return Err(format!(
                        "unexpected request {} {}",
                        accepted.request.method, accepted.request.path
                    ));
                }
                spiffe_tx
                    .send(accepted.peer_spiffe_uri().map(str::to_owned))
                    .map_err(|error| error.to_string())?;
                diag("dir3 server: write_json_response before");
                accepted
                    .write_json_response(200, &json!({"accepted": true}))
                    .await
                    .map_err(|error| error.to_string())?;
                diag("dir3 server: endpoint shutdown before");
                server.shutdown().await.map_err(|error| error.to_string())?;
                diag("dir3 server: endpoint shutdown after");
                Ok(())
            })
        });
        let endpoint = endpoint_rx
            .recv()
            .map_err(|error| test_error(error.to_string()))?
            .map_err(test_error)?;
        diag("dir3 client: creating compio runtime");
        let runtime = compio::runtime::Runtime::new()?;
        diag("dir3 client: compio post before");
        let response: serde_json::Value = runtime.block_on(async {
            compio_mesh_quic_post_json_with_peer_ca_pems(
                &endpoint,
                "/s8/federation/envelope",
                &node_a.tls,
                "ramflux-federation",
                std::slice::from_ref(&node_b.ca_pem),
                &json!({"source_node_id":"node-a","target_node_id":"node-b"}),
            )
            .await
        })?;
        diag("dir3 client: compio post after");
        assert_eq!(response["accepted"], true);
        let spiffe = spiffe_rx.recv().map_err(|error| error.to_string())?;
        assert_eq!(spiffe.as_deref(), Some("spiffe://node-a/ramflux-federation"));
        diag("dir3 test: joining server thread");
        server_thread
            .join()
            .map_err(|_| test_error("server thread panicked"))?
            .map_err(test_error)?;
        diag("dir3 test done");
        Ok(())
    }

    #[test]
    fn compio_server_rejects_unpinned_client_ca() -> Result<(), Box<dyn std::error::Error>> {
        init_test_tracing();
        diag("bad-ca test start");
        let root = temp_cert_root("compio_server_rejects_unpinned_client_ca")?;
        let trusted_client = issue_test_ca_and_service_cert(&root, "node-a")?;
        let server_peer = issue_test_ca_and_service_cert(&root, "node-b")?;
        let wrong_client = issue_test_ca_and_service_cert(&root, "node-c")?;
        let (endpoint_tx, endpoint_rx) = mpsc::channel::<Result<String, String>>();
        let server_tls = server_peer.tls.clone();
        let trusted_client_ca = trusted_client.ca_pem;
        let server_thread = thread::spawn(move || -> Result<bool, String> {
            diag("bad-ca server: creating compio runtime");
            let runtime = compio::runtime::Runtime::new().map_err(|error| error.to_string())?;
            runtime.block_on(async move {
                let roots = Arc::new(move || Ok(vec![trusted_client_ca.clone()]));
                diag("bad-ca server: binding compio endpoint");
                let server = CompioMeshQuicServer::bind_with_pem_roots_provider(
                    "127.0.0.1:0",
                    &server_tls,
                    roots,
                )
                .await
                .map_err(|error| error.to_string())?;
                diag("bad-ca server: bound compio endpoint");
                endpoint_tx
                    .send(
                        server
                            .local_addr()
                            .map(|addr| addr.to_string())
                            .map_err(|error| error.to_string()),
                    )
                    .map_err(|error| error.to_string())?;
                diag("bad-ca server: accept_connection before");
                Ok(server.accept_connection().await.is_err())
            })
        });
        let endpoint = endpoint_rx
            .recv()
            .map_err(|error| test_error(error.to_string()))?
            .map_err(test_error)?;
        let rejected = mesh_quic_post_json_with_peer_ca_pems::<_, serde_json::Value>(
            &endpoint,
            "/s8/federation/envelope",
            &wrong_client.tls,
            "ramflux-federation",
            &[server_peer.ca_pem],
            &json!({"source_node_id":"node-c","target_node_id":"node-b"}),
        );
        diag("bad-ca client: tokio quinn post returned");
        assert!(rejected.is_err());
        let server_rejected = server_thread
            .join()
            .map_err(|_| test_error("server thread panicked"))?
            .map_err(test_error)?;
        assert!(server_rejected);
        diag("bad-ca test done");
        Ok(())
    }

    async fn serve_compio_ijson_rows(
        connection: &super::CompioMeshQuicConnection,
        event_tx: &tokio::sync::mpsc::UnboundedSender<String>,
        acknowledgements: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    ) -> Result<(), String> {
        for (row, body, expired) in [
            ("plain", r#"{"x_probe":null,"x_probe":null}"#, false),
            ("unsafe-integer", r#"{"created_at":9007199254740992}"#, false),
            ("trailing-withheld-fin", r#"{"x_probe":null,"x_probe":null}"#, false),
            ("expired-deadline", r#"{"x_probe":null,"x_probe":null}"#, true),
        ] {
            assert!(
                ramflux_protocol::validate_i_json_bytes(body.as_bytes()).is_err(),
                "{row} fixture must be rejected as I-JSON: {body}"
            );
            for wire_api in [false, true] {
                let deadline = if expired {
                    std::time::Instant::now()
                        .checked_sub(std::time::Duration::from_millis(1))
                        .ok_or_else(|| "clock error".to_owned())?
                } else {
                    std::time::Instant::now() + MESH_I_JSON_REJECT_DEADLINE
                };
                let rejected = if wire_api {
                    CompioMeshQuicServer::accept_json_or_postcard_request_on_connection_once(
                        connection,
                        Some(deadline),
                    )
                    .await
                    .map(|_| ())
                } else {
                    CompioMeshQuicServer::accept_request_on_connection_once(
                        connection,
                        Some(deadline),
                    )
                    .await
                    .map(|_| ())
                };
                if !rejected.is_err_and(|error| ramflux_protocol::is_i_json_rejection(&error)) {
                    return Err(format!("{row}, wire_api={wire_api}: expected I-JSON refusal"));
                }
                let prefix = format!("{row}:{wire_api}");
                event_tx.send(format!("{prefix}:rejected")).map_err(|e| e.to_string())?;
                event_tx.send(format!("{prefix}:ready")).map_err(|e| e.to_string())?;
                let accepted = if wire_api {
                    match CompioMeshQuicServer::accept_json_or_postcard_request_on_connection(
                        connection,
                    )
                    .await
                    .map_err(|e| e.to_string())?
                    {
                        CompioMeshQuicAcceptedWireRequest::Json(accepted) => accepted,
                        CompioMeshQuicAcceptedWireRequest::Postcard(_) => {
                            return Err("valid JSON request accepted as postcard".to_owned());
                        }
                    }
                } else {
                    CompioMeshQuicServer::accept_request_on_connection(connection)
                        .await
                        .map_err(|e| e.to_string())?
                };
                if accepted.request.body["created_at"].as_i64() != Some(9_007_199_254_740_991_i64) {
                    return Err(
                        "safe integer endpoint did not reach the request handler".to_owned()
                    );
                }
                accepted
                    .write_json_response(200, &json!({"ok": true}))
                    .await
                    .map_err(|e| e.to_string())?;
                event_tx.send(format!("{prefix}:served")).map_err(|e| e.to_string())?;
                let acknowledgement = acknowledgements
                    .recv()
                    .await
                    .ok_or_else(|| "client acknowledgement channel closed".to_owned())?;
                if acknowledgement != format!("{prefix}:received") {
                    return Err(format!("unexpected client acknowledgement: {acknowledgement}"));
                }
            }
        }
        serve_compio_ijson_cap_rows(connection, event_tx, acknowledgements).await?;
        Ok(())
    }

    async fn serve_compio_ijson_cap_rows(
        connection: &super::CompioMeshQuicConnection,
        event_tx: &tokio::sync::mpsc::UnboundedSender<String>,
        acknowledgements: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    ) -> Result<(), String> {
        for wire_api in [false, true] {
            const MAX_BODY: usize = 16 * 1024;
            let raw_body = format!("{{\"a\":1{}}}", " ".repeat(MAX_BODY + 1 - 7));
            let accepted = if wire_api {
                match CompioMeshQuicServer::accept_json_or_postcard_request_on_connection(
                    connection,
                )
                .await
                .map_err(|error| error.to_string())?
                {
                    CompioMeshQuicAcceptedWireRequest::Json(accepted) => accepted,
                    CompioMeshQuicAcceptedWireRequest::Postcard(_) => {
                        return Err("attachment request accepted as postcard".to_owned());
                    }
                }
            } else {
                CompioMeshQuicServer::accept_request_on_connection(connection)
                    .await
                    .map_err(|error| error.to_string())?
            };
            let preserved = accepted
                .raw_body
                .as_deref()
                .ok_or_else(|| "attachment request lost its raw body".to_owned())?;
            if preserved != raw_body.as_bytes() || preserved.len() <= MAX_BODY {
                return Err(
                    "padded attachment body did not preserve over-cap wire bytes".to_owned()
                );
            }
            accepted.write_json_response(413, &"body").await.map_err(|error| error.to_string())?;
            event_tx.send(format!("cap:{wire_api}:served")).map_err(|error| error.to_string())?;
            let acknowledgement = acknowledgements
                .recv()
                .await
                .ok_or_else(|| "client cap acknowledgement channel closed".to_owned())?;
            if acknowledgement != format!("cap:{wire_api}:received") {
                return Err(format!("unexpected cap acknowledgement: {acknowledgement}"));
            }
        }
        Ok(())
    }

    async fn run_compio_ijson_server(
        server_tls: MeshTlsConfig,
        trusted_client_ca: String,
        endpoint_tx: mpsc::Sender<Result<String, String>>,
        event_tx: tokio::sync::mpsc::UnboundedSender<String>,
        mut acknowledgements: tokio::sync::mpsc::UnboundedReceiver<String>,
    ) -> Result<(), String> {
        let roots = Arc::new(move || Ok(vec![trusted_client_ca.clone()]));
        let server =
            CompioMeshQuicServer::bind_with_pem_roots_provider("127.0.0.1:0", &server_tls, roots)
                .await
                .map_err(|e| e.to_string())?;
        endpoint_tx
            .send(server.local_addr().map(|addr| addr.to_string()).map_err(|e| e.to_string()))
            .map_err(|e| e.to_string())?;
        let connection = server.accept_connection().await.map_err(|e| e.to_string())?;
        serve_compio_ijson_rows(&connection, &event_tx, &mut acknowledgements).await
    }

    fn compio_ijson_frame(
        body: &[u8],
        trailing: bool,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let len = u32::try_from(body.len())?;
        let mut frame = len.to_be_bytes().to_vec();
        frame.extend_from_slice(body);
        if trailing {
            frame.extend_from_slice(b"trailing");
        }
        Ok(frame)
    }

    async fn read_quinn_raw_frame(
        recv: &mut quinn::RecvStream,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut len_bytes = [0_u8; 4];
        recv.read_exact(&mut len_bytes).await?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len > super::COMP_IO_MESH_FRAME_MAX_BYTES {
            return Err(test_error(format!("QUIC response frame too large: {len}")));
        }
        let mut body = vec![0_u8; len];
        recv.read_exact(&mut body).await?;
        Ok(body)
    }

    async fn receive_compio_ijson_event(
        events: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
        expected: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let received = tokio::time::timeout(std::time::Duration::from_secs(10), events.recv())
            .await
            .map_err(|_| test_error(format!("timed out waiting for {expected}")))?
            .ok_or_else(|| test_error("compio I-JSON event channel closed"))?;
        assert_eq!(received, expected);
        Ok(())
    }

    async fn exercise_compio_ijson_client(
        endpoint: String,
        client_tls: MeshTlsConfig,
        server_ca_pem: String,
        mut events: tokio::sync::mpsc::UnboundedReceiver<String>,
        acknowledgements: tokio::sync::mpsc::UnboundedSender<String>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        client_endpoint.set_default_client_config(mesh_quic_client_config_with_pem_roots(
            &client_tls,
            &[server_ca_pem],
        )?);
        let connection = client_endpoint.connect(endpoint.parse()?, "ramflux-federation")?.await?;
        exercise_compio_ijson_rejection_rows(&connection, &mut events, &acknowledgements).await?;
        exercise_compio_ijson_cap_rows(&connection, &mut events, &acknowledgements).await?;
        Ok(())
    }

    async fn exercise_compio_ijson_rejection_rows(
        connection: &quinn::Connection,
        events: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
        acknowledgements: &tokio::sync::mpsc::UnboundedSender<String>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        for (row, body, trailing, expired) in [
            ("plain", r#"{"x_probe":null,"x_probe":null}"#, false, false),
            ("unsafe-integer", r#"{"created_at":9007199254740992}"#, false, false),
            ("trailing-withheld-fin", r#"{"x_probe":null,"x_probe":null}"#, true, false),
            ("expired-deadline", r#"{"x_probe":null,"x_probe":null}"#, false, true),
        ] {
            for wire_api in [false, true] {
                let prefix = format!("{row}:{wire_api}");
                let invalid = compio_ijson_frame(
                    format!(r#"{{"method":"POST","path":"/p","body":{body}}}"#).as_bytes(),
                    trailing,
                )?;
                let (mut send, mut recv) = connection.open_bi().await?;
                send.write_all(&invalid).await?;
                if !trailing {
                    send.finish()?;
                }
                receive_compio_ijson_event(events, &format!("{prefix}:rejected")).await?;
                if expired {
                    let result = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        recv.read_chunk(4, true),
                    )
                    .await
                    .map_err(|_| {
                        test_error(format!("expired rejection row {row}:{wire_api} did not reset"))
                    })?;
                    assert!(
                        matches!(result, Err(quinn::ReadError::Reset(code)) if code.into_inner() == u64::from(MESH_I_JSON_REJECTED_CODE)),
                        "expired deadline must reset the response stream with code 0x4A53"
                    );
                } else {
                    let response = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        read_quinn_raw_frame(&mut recv),
                    )
                    .await??;
                    assert_eq!(
                        response,
                        br#"{"status":400,"body":{"error":"i_json_rejected","reason_code":"i_json_rejected"}}"#,
                        "I-JSON rejection response must be byte-exact"
                    );
                }
                receive_compio_ijson_event(events, &format!("{prefix}:ready")).await?;
                let invalid = compio_ijson_frame(
                    br#"{"method":"POST","path":"/p","body":{"x_probe":null,"x_probe":null}}"#,
                    false,
                )?;
                let (mut invalid_send, mut invalid_recv) = connection.open_bi().await?;
                invalid_send.write_all(&invalid).await?;
                invalid_send.finish()?;
                let valid = serde_json::to_vec(&json!({
                    "method":"GET",
                    "path":"/p",
                    "body":{"created_at": 9_007_199_254_740_991_i64}
                }))?;
                let frame = compio_ijson_frame(&valid, false)?;
                let (mut send, mut recv) = connection.open_bi().await?;
                send.write_all(&frame).await?;
                send.finish()?;
                let rejection = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    read_quinn_raw_frame(&mut invalid_recv),
                )
                .await??;
                assert_eq!(
                    rejection,
                    br#"{"status":400,"body":{"error":"i_json_rejected","reason_code":"i_json_rejected"}}"#
                );
                let response = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    read_quinn_raw_frame(&mut recv),
                )
                .await??;
                assert_eq!(response, br#"{"status":200,"body":{"ok":true}}"#);
                receive_compio_ijson_event(events, &format!("{prefix}:served")).await?;
                acknowledgements
                    .send(format!("{prefix}:received"))
                    .map_err(|_| test_error("compio I-JSON acknowledgement channel closed"))?;
            }
        }
        Ok(())
    }

    async fn exercise_compio_ijson_cap_rows(
        connection: &quinn::Connection,
        events: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
        acknowledgements: &tokio::sync::mpsc::UnboundedSender<String>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        for wire_api in [false, true] {
            const MAX_BODY: usize = 16 * 1024;
            let raw_body = format!("{{\"a\":1{}}}", " ".repeat(MAX_BODY + 1 - 7));
            let request = format!(
                r#"{{"method":"POST","path":"/s9/attachments/renew/source","body":{raw_body}}}"#
            );
            let frame = compio_ijson_frame(request.as_bytes(), false)?;
            let (mut send, mut recv) = connection.open_bi().await?;
            send.write_all(&frame).await?;
            send.finish()?;
            receive_compio_ijson_event(events, &format!("cap:{wire_api}:served")).await?;
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                read_quinn_raw_frame(&mut recv),
            )
            .await
            .map_err(|_| test_error(format!("timed out reading cap response for {wire_api}")))??;
            assert_eq!(
                response,
                serde_json::to_vec(&GatewayQuicResponse { status: 413, body: json!("body") })?
            );
            acknowledgements
                .send(format!("cap:{wire_api}:received"))
                .map_err(|_| test_error("compio I-JSON cap acknowledgement channel closed"))?;
        }
        Ok(())
    }

    #[test]
    fn mesh_frame_ijson_rejected_on_stream() -> Result<(), Box<dyn std::error::Error>> {
        init_test_tracing();
        let root = temp_cert_root("mesh_frame_ijson_rejected_on_stream")?;
        let client = issue_test_ca_and_service_cert(&root, "ijson-client")?;
        let server_peer = issue_test_ca_and_service_cert(&root, "ijson-server")?;
        let client_tls = client.tls.clone();
        let server_tls = server_peer.tls.clone();
        let trusted_client_ca = client.ca_pem.clone();
        let server_ca_pem = server_peer.ca_pem.clone();
        let (endpoint_tx, endpoint_rx) = mpsc::channel::<Result<String, String>>();
        let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let (acknowledgement_tx, acknowledgement_rx) =
            tokio::sync::mpsc::unbounded_channel::<String>();
        let server_thread = thread::spawn(move || -> Result<(), String> {
            let error_tx = endpoint_tx.clone();
            let runtime = match compio::runtime::Runtime::new() {
                Ok(runtime) => runtime,
                Err(error) => {
                    let message = error.to_string();
                    let _ = error_tx.send(Err(message.clone()));
                    return Err(message);
                }
            };
            let result = runtime.block_on(run_compio_ijson_server(
                server_tls,
                trusted_client_ca,
                endpoint_tx,
                event_tx,
                acknowledgement_rx,
            ));
            if let Err(error) = &result {
                let _ = error_tx.send(Err(error.clone()));
            }
            result
        });
        let endpoint = endpoint_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .map_err(|error| test_error(error.to_string()))?
            .map_err(test_error)?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(exercise_compio_ijson_client(
            endpoint,
            client_tls,
            server_ca_pem,
            event_rx,
            acknowledgement_tx,
        ))?;
        server_thread
            .join()
            .map_err(|_| test_error("compio I-JSON server thread panicked"))?
            .map_err(test_error)?;
        Ok(())
    }

    struct TestPeerCerts {
        tls: MeshTlsConfig,
        ca_pem: String,
    }

    fn temp_cert_root(
        name: &str,
    ) -> Result<ramflux_test_support::TestPath, Box<dyn std::error::Error>> {
        let root = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "ramflux_transport_{name}_{}_{}",
                std::process::id(),
                Instant::now().elapsed().as_nanos()
            ));
        if root.exists() {
            std::fs::remove_dir_all(&root)?;
        }
        std::fs::create_dir_all(&root)?;
        Ok(root)
    }

    fn issue_test_ca_and_service_cert(
        root: &Path,
        node_id: &str,
    ) -> Result<TestPeerCerts, Box<dyn std::error::Error>> {
        let dir = root.join(node_id);
        std::fs::create_dir_all(&dir)?;
        let ca_key = dir.join("ca-key.pem");
        let ca_cert = dir.join("ca.pem");
        let service_key = dir.join("federation-key.pem");
        let service_csr = dir.join("federation.csr");
        let service_cert = dir.join("federation.pem");
        let ext = dir.join("federation.ext");
        run_openssl(&["genpkey", "-algorithm", "ED25519", "-out"], &ca_key)?;
        run_openssl(
            &[
                "req",
                "-x509",
                "-new",
                "-key",
                path_str(&ca_key)?,
                "-out",
                path_str(&ca_cert)?,
                "-days",
                "30",
                "-subj",
                "/CN=Ramflux Test Federation CA",
            ],
            Path::new(""),
        )?;
        run_openssl(&["genpkey", "-algorithm", "ED25519", "-out"], &service_key)?;
        run_openssl(
            &[
                "req",
                "-new",
                "-key",
                path_str(&service_key)?,
                "-out",
                path_str(&service_csr)?,
                "-subj",
                "/CN=ramflux-federation",
            ],
            Path::new(""),
        )?;
        std::fs::write(
            &ext,
            format!(
                "subjectAltName = DNS:ramflux-federation, DNS:localhost, URI:spiffe://{node_id}/ramflux-federation\nextendedKeyUsage = serverAuth, clientAuth\nkeyUsage = digitalSignature\n"
            ),
        )?;
        run_openssl(
            &[
                "x509",
                "-req",
                "-in",
                path_str(&service_csr)?,
                "-CA",
                path_str(&ca_cert)?,
                "-CAkey",
                path_str(&ca_key)?,
                "-CAcreateserial",
                "-out",
                path_str(&service_cert)?,
                "-days",
                "30",
                "-extfile",
                path_str(&ext)?,
            ],
            Path::new(""),
        )?;
        Ok(TestPeerCerts {
            tls: MeshTlsConfig { ca_cert: ca_cert.clone(), service_cert, service_key },
            ca_pem: std::fs::read_to_string(ca_cert)?,
        })
    }

    fn run_openssl(args: &[&str], output_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let mut command = Command::new("openssl");
        command.args(args);
        if !output_path.as_os_str().is_empty() {
            command.arg(path_str(output_path)?);
        }
        let output = command.output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("openssl failed: {}", String::from_utf8_lossy(&output.stderr)).into())
        }
    }

    fn path_str(path: &Path) -> Result<&str, Box<dyn std::error::Error>> {
        path.to_str().ok_or_else(|| format!("non-utf8 path {}", path.display()).into())
    }

    fn init_test_tracing() {
        let filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_error| EnvFilter::new("ramflux_transport=trace,compio=trace"));
        let _ = tracing_subscriber::fmt().with_env_filter(filter).with_test_writer().try_init();
    }

    fn diag(message: &str) {
        let millis =
            SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_millis());
        eprintln!("[b4a {millis}] {message}");
    }

    fn test_error(message: impl Into<String>) -> Box<dyn std::error::Error> {
        Box::new(std::io::Error::other(message.into()))
    }
}
