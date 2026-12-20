// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Server side of the TCP-TLS frame carrier: a TCP listener bound at startup, the gateway's
//! server-auth TLS configuration, and framed streams with the gateway's TCP-TLS framing.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

use crate::tls_config::tcp_gateway_server_config;
use crate::{MeshTlsConfig, TcpTlsGatewayBidiStream, TransportError};

/// A bound TCP-TLS listener whose TLS credentials are already validated. Binding is synchronous
/// so a taken port or a bad certificate fails startup instead of a background task.
pub struct TcpTlsFrameListener {
    listener: std::net::TcpListener,
    acceptor: TlsAcceptor,
}

impl TcpTlsFrameListener {
    /// # Errors
    /// Returns an error when the TLS credentials are invalid or the address cannot be bound.
    pub fn bind(addr: SocketAddr, tls: &MeshTlsConfig) -> Result<Self, TransportError> {
        let acceptor = TlsAcceptor::from(Arc::new(tcp_gateway_server_config(tls)?));
        let listener = std::net::TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, acceptor })
    }

    /// # Errors
    /// Returns an error when the socket has no local address.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.listener.local_addr()?)
    }

    /// Hand the listener to the current Tokio runtime.
    ///
    /// # Errors
    /// Returns an error when called outside a Tokio runtime or the socket cannot be registered.
    pub fn start(self) -> Result<TcpTlsFrameIncoming, TransportError> {
        Ok(TcpTlsFrameIncoming {
            listener: tokio::net::TcpListener::from_std(self.listener)?,
            handshake: TcpTlsFrameHandshake { acceptor: self.acceptor },
        })
    }
}

/// A started listener: accepts TCP connections; the TLS handshake runs per connection.
pub struct TcpTlsFrameIncoming {
    listener: tokio::net::TcpListener,
    handshake: TcpTlsFrameHandshake,
}

impl TcpTlsFrameIncoming {
    /// # Errors
    /// Returns the accept error; the caller decides whether to back off.
    pub async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        self.listener.accept().await
    }

    /// # Errors
    /// Returns an error when the socket has no local address.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.listener.local_addr()?)
    }

    #[must_use]
    pub fn handshake(&self) -> TcpTlsFrameHandshake {
        self.handshake.clone()
    }
}

/// Runs the server TLS handshake on an accepted connection.
#[derive(Clone)]
pub struct TcpTlsFrameHandshake {
    acceptor: TlsAcceptor,
}

impl TcpTlsFrameHandshake {
    /// Completes the TLS handshake before `handshake_timeout`; frame I/O on the returned stream
    /// uses `frame_timeout` as its partial-frame and write deadline.
    ///
    /// # Errors
    /// Returns an error when the handshake fails or does not finish in time.
    pub async fn accept(
        &self,
        tcp: TcpStream,
        handshake_timeout: Duration,
        frame_timeout: Duration,
    ) -> Result<TcpTlsGatewayBidiStream, TransportError> {
        let _ = tcp.set_nodelay(true);
        let stream = tokio::time::timeout(handshake_timeout, self.acceptor.accept(tcp))
            .await
            .map_err(|error| {
                TransportError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, error))
            })??;
        Ok(TcpTlsGatewayBidiStream::from_server(stream, frame_timeout))
    }
}
