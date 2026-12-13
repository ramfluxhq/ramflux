//! TURN over TLS (`turns:`) between this client and the TURN server (RFC 8656 §3.1).
//!
//! TLS runs over the same TCP connection as TURN over TCP, and the TURN framing above it is the
//! same. The TLS session is a rustls [`ClientConnection`] driven sans-I/O over an
//! [`AsyncTcpStream`], so it works on every runtime and the result is again an
//! [`AsyncTcpStream`]: the TURN stream code and the driver see no difference.
//!
//! The application supplies the [`ClientConfig`]: it chooses the roots, the verifier and the
//! crypto provider. The certificate is checked against the URL's host name; this module offers
//! no way around that check.

use crate::runtime::AsyncTcpStream;
use log::debug;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use std::fmt;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};

/// Bytes requested from the TCP stream per read.
const TLS_READ_BUF_LEN: usize = 4096;

/// What a `turns:` connection is checked against: the application's TLS configuration and the
/// URL's host name.
#[derive(Debug, Clone)]
pub(crate) struct TurnTlsTarget {
    pub(crate) config: Arc<ClientConfig>,
    pub(crate) server_name: ServerName<'static>,
}

/// A TLS error. `InvalidData` marks it as not worth retrying: the same server answers the same
/// certificate on the next attempt.
fn tls_error(err: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

/// Every TLS record the session has ready to send.
fn take_tls_output(conn: &mut ClientConnection) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while conn.wants_write() {
        if conn.write_tls(&mut out)? == 0 {
            break;
        }
    }
    Ok(out)
}

/// Feeds bytes read from the TCP stream into the session.
fn feed_tls_input(conn: &mut ClientConnection, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        if conn.read_tls(&mut data)? == 0 {
            break;
        }
        conn.process_new_packets().map_err(tls_error)?;
    }
    Ok(())
}

/// Runs the TLS handshake on `stream` and returns the TLS stream.
///
/// # Errors
///
/// Fails with `InvalidData` when the server's certificate does not verify for the target's
/// server name or the handshake is refused, and with the stream's error when the TCP connection
/// fails or closes first. The caller bounds the time this takes.
pub(crate) async fn connect(
    stream: Arc<dyn AsyncTcpStream>,
    target: &TurnTlsTarget,
) -> io::Result<Arc<dyn AsyncTcpStream>> {
    let mut conn = ClientConnection::new(
        Arc::clone(&target.config),
        target.server_name.clone(),
    )
    .map_err(tls_error)?;
    let mut buf = vec![0u8; TLS_READ_BUF_LEN];
    loop {
        let out = take_tls_output(&mut conn)?;
        if !out.is_empty() {
            stream.write_all(&out).await?;
        }
        if !conn.is_handshaking() {
            break;
        }
        let n = stream.read(&mut buf).await?;
        let Some(data) = buf.get(..n).filter(|data| !data.is_empty()) else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TURN server closed the connection during the TLS handshake",
            ));
        };
        feed_tls_input(&mut conn, data)?;
    }
    debug!(
        "TURN TLS session established with {:?} ({:?}, {:?})",
        target.server_name,
        conn.protocol_version(),
        conn.negotiated_cipher_suite().map(|suite| suite.suite())
    );
    let local_addr = stream.local_addr()?;
    let peer_addr = stream.peer_addr()?;
    Ok(Arc::new(TurnTlsStream {
        inner: stream,
        conn: Mutex::new(conn),
        write_lock: futures::lock::Mutex::new(()),
        local_addr,
        peer_addr,
    }))
}

/// A TURN connection over TLS.
///
/// The driver keeps one read pending and awaits each write, so a read and a write can run at the
/// same time. The session itself is only locked between awaits. `write_lock` keeps TLS records in
/// the order the session produced them: a read can also produce records (an alert, a key update),
/// and those are taken and written under the same lock as application writes.
struct TurnTlsStream {
    inner: Arc<dyn AsyncTcpStream>,
    conn: Mutex<ClientConnection>,
    write_lock: futures::lock::Mutex<()>,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
}

impl fmt::Debug for TurnTlsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnTlsStream")
            .field("local_addr", &self.local_addr)
            .field("peer_addr", &self.peer_addr)
            .finish_non_exhaustive()
    }
}

impl TurnTlsStream {
    fn session(&self) -> io::Result<MutexGuard<'_, ClientConnection>> {
        self.conn
            .lock()
            .map_err(|_| io::Error::other("TURN TLS session lock poisoned"))
    }

    /// Writes the records the session has ready, in order with application writes.
    async fn flush_tls_output(&self) -> io::Result<()> {
        let _order = self.write_lock.lock().await;
        let out = take_tls_output(&mut *self.session()?)?;
        if out.is_empty() {
            Ok(())
        } else {
            self.inner.write_all(&out).await
        }
    }

    /// Plaintext already decrypted, if any. `Ok(Some(0))` is the server's close_notify.
    fn read_plaintext(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self.session()?.reader().read(buf) {
            Ok(n) => Ok(Some(n)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    }
}

impl AsyncTcpStream for TurnTlsStream {
    fn read<'a, 'b>(
        &'a self,
        buf: &'b mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'b>>
    where
        'a: 'b,
    {
        Box::pin(async move {
            let mut cipher = vec![0u8; TLS_READ_BUF_LEN];
            loop {
                if let Some(n) = self.read_plaintext(buf)? {
                    return Ok(n);
                }
                let n = self.inner.read(&mut cipher).await?;
                let Some(data) = cipher.get(..n).filter(|data| !data.is_empty()) else {
                    // End of the TCP stream without close_notify: the connection is gone either way.
                    return Ok(0);
                };
                feed_tls_input(&mut *self.session()?, data)?;
                self.flush_tls_output().await?;
            }
        })
    }

    fn write_all<'a, 'b>(
        &'a self,
        buf: &'b [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'b>>
    where
        'a: 'b,
    {
        Box::pin(async move {
            let _order = self.write_lock.lock().await;
            let mut rest = buf;
            loop {
                let (accepted, out) = {
                    let mut conn = self.session()?;
                    let accepted = if rest.is_empty() {
                        0
                    } else {
                        conn.writer().write(rest)?
                    };
                    (accepted, take_tls_output(&mut conn)?)
                };
                rest = rest.get(accepted..).unwrap_or_default();
                if !out.is_empty() {
                    self.inner.write_all(&out).await?;
                }
                if rest.is_empty() {
                    return Ok(());
                }
                if accepted == 0 && out.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TURN TLS session accepted no data",
                    ));
                }
            }
        })
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer_addr)
    }
}
