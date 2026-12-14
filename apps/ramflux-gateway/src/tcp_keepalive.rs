// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! OS TCP keepalive configuration for fallback TCP-TLS client sockets.

use std::time::Duration;

const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(30);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
))]
const TCP_KEEPALIVE_RETRIES: u32 = 3;

/// Enables `SO_KEEPALIVE` with a 30s idle probe, 10s interval, and 3 probes on supported OSes.
///
/// # Errors
/// Returns an I/O error if the socket rejects TCP keepalive options.
pub(crate) fn configure(stream: &tokio::net::TcpStream) -> std::io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
    ))]
    let keepalive = keepalive.with_retries(TCP_KEEPALIVE_RETRIES);
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configures_tcp_keepalive_on_accepted_loopback_stream()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (client_res, accept_res) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept())
        })
        .await?;
        let _client = client_res?;
        let (accepted, _) = accept_res?;
        configure(&accepted)?;
        assert!(
            socket2::SockRef::from(&accepted).keepalive()?,
            "SO_KEEPALIVE must be enabled after configure()"
        );
        Ok(())
    }
}
