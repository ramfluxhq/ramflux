//! TURN over TCP between this client and the TURN server (RFC 8656 §3.1, §12.5).
//!
//! Only the client-to-server leg is a stream: the relayed transport the server allocates stays
//! UDP, so RFC 6062 (TCP allocations) is not involved. On the stream, STUN messages and
//! ChannelData messages follow each other without any extra framing: a STUN message carries its
//! own length, and ChannelData is padded to a multiple of four bytes so the next message starts
//! on a boundary the receiver can find.
//!
//! The streams are handled through [`AsyncTcpStream`], so a `turns:` connection is the same TCP
//! connection with a TLS session on it ([`super::turn_tls`]); the framing and the driver wiring
//! are shared.

use crate::peer_connection::driver::PeerConnectionDriverEvent;
use crate::peer_connection::transport::TcpReadResult;
use crate::peer_connection::transport::turn_tls::{self, TurnTlsTarget};
use crate::runtime::{AsyncTcpStream, Runtime, Sender};
use bytes::BytesMut;
use futures::FutureExt;
use futures::future::{AbortHandle, BoxFuture, Either, abortable};
use futures::stream::FuturesUnordered;
use log::{debug, error, trace, warn};
use rtc::shared::error::Result;
use rtc::shared::{FourTuple, TaggedBytesMut, TransportContext, TransportProtocol};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Deadline for establishing the TCP connection to the TURN server, including the TLS handshake
/// for `turns:`. It applies to each attempt.
pub(crate) const TURN_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Attempts to open one TURN connection. A single lost SYN or a reset from a middlebox must not
/// cost the URL its relay candidate; three attempts with their pauses stay under 17 s, while
/// gathering waits for the outcome.
pub(crate) const TURN_TCP_CONNECT_ATTEMPTS: u32 = 3;

/// Pause after a failed attempt, multiplied by the attempt number.
const TURN_TCP_CONNECT_RETRY_PAUSE: Duration = Duration::from_millis(500);

/// Deadline for handing one message to the stream. A server that stops reading must not stall
/// the driver, which awaits every write; a write that misses it drops the stream.
pub(crate) const TURN_TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bytes requested from the stream per read.
const TURN_TCP_READ_BUF_LEN: usize = 4096;

/// Largest STUN or ChannelData message accepted on a stream. Media and TURN control messages are
/// far below this (the media path keeps datagrams near 1200 bytes); a larger length is treated
/// as a protocol error rather than buffered.
pub(crate) const MAX_TURN_TCP_FRAME_LEN: usize = 8192;

const STUN_HEADER_LEN: usize = 20;
const CHANNEL_DATA_HEADER_LEN: usize = 4;
const FRAME_ALIGNMENT: usize = 4;

/// Why a stream's byte sequence cannot be split into TURN messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TurnFrameError {
    /// The first two bits are neither `00` (STUN) nor `01` (ChannelData).
    UnknownFrameType(u8),
    /// The announced message is larger than [`MAX_TURN_TCP_FRAME_LEN`].
    Oversize(usize),
    /// A STUN message length that is not a multiple of four.
    MisalignedStunLength(usize),
}

impl fmt::Display for TurnFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownFrameType(first) => {
                write!(f, "unknown TURN stream frame type 0x{first:02x}")
            }
            Self::Oversize(len) => write!(f, "TURN stream frame of {len} bytes exceeds the limit"),
            Self::MisalignedStunLength(len) => {
                write!(f, "STUN message length {len} is not a multiple of four")
            }
        }
    }
}

fn padded_len(len: usize) -> usize {
    len.div_ceil(FRAME_ALIGNMENT) * FRAME_ALIGNMENT
}

/// Total length of the message starting at `buf`, or `None` while its header is incomplete.
fn frame_len(buf: &[u8]) -> std::result::Result<Option<usize>, TurnFrameError> {
    let Some(&[first, _, len_hi, len_lo]) = buf.first_chunk::<4>() else {
        return Ok(None);
    };
    let len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    let total = match first >> 6 {
        0b00 => {
            if len % FRAME_ALIGNMENT != 0 {
                return Err(TurnFrameError::MisalignedStunLength(len));
            }
            STUN_HEADER_LEN + len
        }
        0b01 => CHANNEL_DATA_HEADER_LEN + padded_len(len),
        _ => return Err(TurnFrameError::UnknownFrameType(first)),
    };
    if total > MAX_TURN_TCP_FRAME_LEN {
        return Err(TurnFrameError::Oversize(total));
    }
    Ok(Some(total))
}

/// Splits the bytes of one TURN stream into whole STUN and ChannelData messages.
///
/// The buffer never holds more than one incomplete message plus one read: a header announcing
/// more than [`MAX_TURN_TCP_FRAME_LEN`] is refused as soon as its four bytes are present.
#[derive(Debug, Default)]
pub(crate) struct TurnStreamDecoder {
    buf: BytesMut,
}

impl TurnStreamDecoder {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Appends `data` and returns every message it completed, in stream order.
    ///
    /// # Errors
    ///
    /// Returns a [`TurnFrameError`] when the stream does not carry TURN messages; the stream
    /// cannot be resynchronised after that and must be dropped.
    pub(crate) fn push(
        &mut self,
        data: &[u8],
    ) -> std::result::Result<Vec<BytesMut>, TurnFrameError> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while let Some(total) = frame_len(&self.buf)? {
            if self.buf.len() < total {
                break;
            }
            out.push(self.buf.split_to(total));
        }
        Ok(out)
    }

    #[cfg(test)]
    fn buffered(&self) -> usize {
        self.buf.len()
    }
}

/// Pads a ChannelData message to a multiple of four bytes, as a stream requires
/// (RFC 8656 §12.5). STUN messages are always aligned and are left as they are.
pub(crate) fn pad_channel_data(message: &mut BytesMut) {
    let is_channel_data = message.first().is_some_and(|first| first >> 6 == 0b01);
    if is_channel_data {
        let padded = padded_len(message.len());
        message.resize(padded, 0);
    }
}

/// Runs `operation` until it completes or `deadline` (a sleep future) fires first.
async fn with_deadline<T, F>(
    operation: F,
    deadline: Pin<Box<dyn Future<Output = ()> + Send>>,
) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    futures::pin_mut!(operation);
    match futures::future::select(operation, deadline).await {
        Either::Left((result, _)) => result,
        Either::Right(((), _)) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TURN TCP deadline elapsed",
        )),
    }
}

/// Opens one TCP connection to `server_addr` and, for `turns:`, runs the TLS handshake on it.
async fn open(
    runtime: &dyn Runtime,
    server_addr: SocketAddr,
    tls: Option<&TurnTlsTarget>,
) -> io::Result<Arc<dyn AsyncTcpStream>> {
    let stream = runtime.connect_tcp(server_addr).await?;
    match tls {
        Some(target) => turn_tls::connect(stream, target).await,
        None => Ok(stream),
    }
}

/// Only a failure of the connection itself is retried. A TLS failure (`InvalidData`: a
/// certificate that does not verify, a refused handshake) would repeat on the next attempt.
fn is_retryable(err: &io::Error) -> bool {
    err.kind() != io::ErrorKind::InvalidData
}

/// Opens the connection to a TURN server in its own task, with up to
/// [`TURN_TCP_CONNECT_ATTEMPTS`] attempts, and reports the outcome to the driver as
/// [`PeerConnectionDriverEvent::TurnTcpConnected`].
pub(crate) fn connect(
    runtime: Arc<dyn Runtime>,
    id: u64,
    server_addr: SocketAddr,
    tls: Option<TurnTlsTarget>,
    tx: Sender<PeerConnectionDriverEvent>,
) {
    let task_runtime = Arc::clone(&runtime);
    let handle = runtime.spawn(Box::pin(async move {
        let kind = if tls.is_some() { "TLS" } else { "TCP" };
        let mut attempt = 1;
        let result = loop {
            trace!("Connecting TURN {kind} stream to {server_addr}, attempt {attempt}");
            let result = with_deadline(
                open(task_runtime.as_ref(), server_addr, tls.as_ref()),
                task_runtime.sleep(TURN_TCP_CONNECT_TIMEOUT),
            )
            .await;
            match result {
                Err(err) if attempt < TURN_TCP_CONNECT_ATTEMPTS && is_retryable(&err) => {
                    debug!(
                        "TURN {kind} connection to {server_addr} failed on attempt {attempt}: {err}; retrying"
                    );
                    task_runtime
                        .sleep(TURN_TCP_CONNECT_RETRY_PAUSE.saturating_mul(attempt))
                        .await;
                    attempt += 1;
                }
                other => break other,
            }
        };
        if result.is_ok() {
            debug!("TURN {kind} connection to {server_addr} open after {attempt} attempt(s)");
        }
        // overflow: detached per-connection task; a full channel parks only this task.
        let _ = tx
            .send(PeerConnectionDriverEvent::TurnTcpConnected { id, result })
            .await;
    }));
    handle.detach();
}

type TurnTcpReadFuture = BoxFuture<'static, Option<TcpReadResult>>;

/// The client-to-server TCP streams of the TURN clients, keyed by the stream's four-tuple (which
/// is also the TURN client's four-tuple).
pub(crate) struct RTCTurnTcpStreams {
    streams: HashMap<FourTuple, Arc<dyn AsyncTcpStream>>,
    decoders: HashMap<FourTuple, TurnStreamDecoder>,
    readers: HashMap<FourTuple, AbortHandle>,
    pub(crate) read_futures: FuturesUnordered<TurnTcpReadFuture>,
}

impl RTCTurnTcpStreams {
    pub(crate) fn new() -> Self {
        Self {
            streams: HashMap::new(),
            decoders: HashMap::new(),
            readers: HashMap::new(),
            read_futures: FuturesUnordered::new(),
        }
    }

    pub(crate) fn four_tuples(&self) -> Vec<FourTuple> {
        self.streams.keys().copied().collect()
    }

    pub(crate) fn register(&mut self, four_tuple: FourTuple, stream: Arc<dyn AsyncTcpStream>) {
        self.remove(&four_tuple);
        self.streams.insert(four_tuple, Arc::clone(&stream));
        self.decoders.insert(four_tuple, TurnStreamDecoder::new());
        self.arm_read(four_tuple, stream);
    }

    /// Drops a stream. Its pending read is aborted so the connection actually closes.
    pub(crate) fn remove(&mut self, four_tuple: &FourTuple) {
        self.streams.remove(four_tuple);
        self.decoders.remove(four_tuple);
        if let Some(reader) = self.readers.remove(four_tuple) {
            reader.abort();
        }
    }

    pub(crate) fn clear(&mut self) {
        for four_tuple in self.four_tuples() {
            self.remove(&four_tuple);
        }
        self.read_futures = FuturesUnordered::new();
    }

    fn arm_read(&mut self, four_tuple: FourTuple, stream: Arc<dyn AsyncTcpStream>) {
        let (read, reader) = abortable(async move {
            let mut buf = vec![0u8; TURN_TCP_READ_BUF_LEN];
            match stream.read(&mut buf).await {
                Ok(n) => TcpReadResult::Packet { four_tuple, n, buf },
                Err(err) => TcpReadResult::Error {
                    four_tuple,
                    err,
                    buf,
                },
            }
        });
        self.readers.insert(four_tuple, reader);
        self.read_futures
            .push(read.map(std::result::Result::ok).boxed());
    }

    /// Turns one completed read into TURN messages. Returns the messages and, when the stream
    /// ended or failed, its four-tuple: the stream is already dropped and the caller must drop
    /// the TURN client that used it.
    pub(crate) fn on_read(
        &mut self,
        now: Instant,
        res: TcpReadResult,
    ) -> (Vec<TaggedBytesMut>, Option<FourTuple>) {
        let mut out = Vec::new();
        match res {
            TcpReadResult::Packet { four_tuple, n, buf } => {
                if !self.streams.contains_key(&four_tuple) {
                    return (out, None);
                }
                if n == 0 {
                    warn!("TURN TCP stream {four_tuple:?} closed by the server");
                    self.remove(&four_tuple);
                    return (out, Some(four_tuple));
                }
                let Some(data) = buf.get(..n) else {
                    self.remove(&four_tuple);
                    return (out, Some(four_tuple));
                };
                let decoded = match self.decoders.get_mut(&four_tuple) {
                    Some(decoder) => decoder.push(data),
                    None => Ok(Vec::new()),
                };
                match decoded {
                    Ok(frames) => {
                        out.extend(frames.into_iter().map(|message| TaggedBytesMut {
                            now,
                            transport: TransportContext {
                                local_addr: four_tuple.local_addr,
                                peer_addr: four_tuple.peer_addr,
                                ecn: None,
                                transport_protocol: TransportProtocol::TCP,
                            },
                            message,
                        }));
                    }
                    Err(err) => {
                        error!("TURN TCP stream {four_tuple:?}: {err}");
                        self.remove(&four_tuple);
                        return (out, Some(four_tuple));
                    }
                }
                if let Some(stream) = self.streams.get(&four_tuple).cloned() {
                    self.arm_read(four_tuple, stream);
                }
                (out, None)
            }
            TcpReadResult::Error {
                four_tuple,
                err,
                buf: _,
            } => {
                if !self.streams.contains_key(&four_tuple) {
                    return (out, None);
                }
                // Only a read that was merely interrupted is retried. Any other error ends the
                // stream: some platforms keep returning a reset, and re-arming on it would spin.
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    trace!("Transient TURN TCP read error on {four_tuple:?}: {err}");
                    if let Some(stream) = self.streams.get(&four_tuple).cloned() {
                        self.arm_read(four_tuple, stream);
                    }
                    return (out, None);
                }
                error!("TURN TCP read error on {four_tuple:?}: {err}");
                self.remove(&four_tuple);
                (out, Some(four_tuple))
            }
        }
    }

    /// Writes one TURN message on the stream with the message's four-tuple, within the deadline
    /// `deadline` builds. Returns `None` when no TURN stream has that four-tuple.
    ///
    /// A failed or late write drops the stream at once: the messages still queued for it then
    /// find no stream and do not wait again, and the caller drops the TURN client that used it.
    pub(crate) async fn write<D>(
        &mut self,
        msg: &mut TaggedBytesMut,
        deadline: D,
    ) -> Option<Result<usize>>
    where
        D: FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>>,
    {
        let four_tuple = FourTuple::from(&msg.transport);
        let stream = self.streams.get(&four_tuple).cloned()?;
        let len = msg.message.len();
        pad_channel_data(&mut msg.message);
        match with_deadline(stream.write_all(&msg.message), deadline()).await {
            Ok(()) => Some(Ok(len)),
            Err(err) => {
                warn!("TURN TCP write on {four_tuple:?} failed: {err}");
                self.remove(&four_tuple);
                Some(Err(err.into()))
            }
        }
    }

    #[cfg(test)]
    fn contains(&self, four_tuple: &FourTuple) -> bool {
        self.streams.contains_key(four_tuple)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stun_message(body_len: u16) -> Vec<u8> {
        let mut raw = vec![0x01, 0x01];
        raw.extend_from_slice(&body_len.to_be_bytes());
        raw.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        raw.extend_from_slice(&[7u8; 12]);
        raw.extend(std::iter::repeat_n(0xabu8, usize::from(body_len)));
        raw
    }

    fn channel_data(payload: &[u8], padded: bool) -> Vec<u8> {
        let mut raw = vec![0x40, 0x01];
        let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
        raw.extend_from_slice(&len.to_be_bytes());
        raw.extend_from_slice(payload);
        if padded {
            raw.resize(padded_len(raw.len()), 0);
        }
        raw
    }

    #[test]
    fn decodes_messages_split_across_reads() {
        let stun = stun_message(8);
        let data = channel_data(&[1, 2, 3, 4, 5], true);
        let mut stream = stun.clone();
        stream.extend_from_slice(&data);

        let mut decoder = TurnStreamDecoder::new();
        let mut frames = Vec::new();
        for chunk in stream.chunks(3) {
            frames.extend(decoder.push(chunk).expect("valid TURN stream"));
        }

        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].as_ref(), stun.as_slice());
        assert_eq!(frames[1].as_ref(), data.as_slice());
        assert_eq!(decoder.buffered(), 0);
    }

    #[test]
    fn decodes_several_messages_from_one_read() {
        let first = channel_data(&[9; 4], true);
        let second = stun_message(0);
        let mut stream = first.clone();
        stream.extend_from_slice(&second);

        let frames = TurnStreamDecoder::new()
            .push(&stream)
            .expect("valid TURN stream");

        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].as_ref(), first.as_slice());
        assert_eq!(frames[1].as_ref(), second.as_slice());
    }

    #[test]
    fn channel_data_frame_includes_its_padding() {
        let data = channel_data(&[1, 2, 3], true);
        assert_eq!(data.len(), 8);

        let mut decoder = TurnStreamDecoder::new();
        let frames = decoder.push(&data[..7]).expect("valid prefix");
        assert!(frames.is_empty(), "the padding byte is still missing");

        let frames = decoder.push(&data[7..]).expect("valid TURN stream");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].len(), 8);
        assert_eq!(decoder.buffered(), 0);
    }

    #[test]
    fn refuses_oversize_frame_from_its_header() {
        let mut header = vec![0x40, 0x01];
        header.extend_from_slice(&u16::MAX.to_be_bytes());

        let err = TurnStreamDecoder::new()
            .push(&header)
            .expect_err("oversize frame must be refused");

        assert_eq!(
            err,
            TurnFrameError::Oversize(CHANNEL_DATA_HEADER_LEN + padded_len(usize::from(u16::MAX)))
        );
    }

    #[test]
    fn refuses_unknown_frame_type() {
        let err = TurnStreamDecoder::new()
            .push(&[0x80, 0x00, 0x00, 0x00])
            .expect_err("RTP/DTLS bytes are not TURN stream frames");

        assert_eq!(err, TurnFrameError::UnknownFrameType(0x80));
    }

    #[test]
    fn refuses_misaligned_stun_length() {
        let err = TurnStreamDecoder::new()
            .push(&[0x00, 0x01, 0x00, 0x05])
            .expect_err("STUN lengths are multiples of four");

        assert_eq!(err, TurnFrameError::MisalignedStunLength(5));
    }

    #[test]
    fn pads_unpadded_channel_data_for_the_stream() {
        let mut message = BytesMut::from(channel_data(&[1, 2, 3, 4, 5], false).as_slice());
        assert_eq!(message.len(), 9);

        pad_channel_data(&mut message);

        assert_eq!(message.len(), 12);
        assert_eq!(&message[9..], &[0, 0, 0]);
    }

    #[test]
    fn leaves_stun_messages_unchanged() {
        let stun = stun_message(4);
        let mut message = BytesMut::from(stun.as_slice());

        pad_channel_data(&mut message);

        assert_eq!(message.as_ref(), stun.as_slice());
    }

    #[test]
    fn connect_deadline_elapses_for_a_server_that_never_answers() {
        let never = futures::future::pending::<io::Result<()>>();
        let elapsed: Pin<Box<dyn Future<Output = ()> + Send>> =
            Box::pin(futures::future::ready(()));

        let err = futures::executor::block_on(with_deadline(never, elapsed))
            .expect_err("the deadline must fire");

        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn completed_connect_wins_over_a_pending_deadline() {
        let ready = futures::future::ready(io::Result::Ok(7u8));
        let later: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(futures::future::pending());

        let value = futures::executor::block_on(with_deadline(ready, later))
            .expect("the operation completed first");

        assert_eq!(value, 7);
    }

    #[derive(Debug)]
    struct ScriptedStream {
        write_error: Option<io::ErrorKind>,
    }

    impl AsyncTcpStream for ScriptedStream {
        fn read<'a, 'b>(
            &'a self,
            _buf: &'b mut [u8],
        ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'b>>
        where
            'a: 'b,
        {
            Box::pin(futures::future::pending())
        }

        fn write_all<'a, 'b>(
            &'a self,
            _buf: &'b [u8],
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'b>>
        where
            'a: 'b,
        {
            let result = match self.write_error {
                Some(kind) => Err(io::Error::from(kind)),
                None => Ok(()),
            };
            Box::pin(futures::future::ready(result))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 40000)))
        }

        fn peer_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 3478)))
        }
    }

    fn four_tuple() -> FourTuple {
        FourTuple {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 40000)),
            peer_addr: SocketAddr::from(([127, 0, 0, 1], 3478)),
        }
    }

    fn streams_with(write_error: Option<io::ErrorKind>) -> RTCTurnTcpStreams {
        let mut streams = RTCTurnTcpStreams::new();
        streams.register(four_tuple(), Arc::new(ScriptedStream { write_error }));
        streams
    }

    fn outgoing(message: &[u8]) -> TaggedBytesMut {
        TaggedBytesMut {
            now: Instant::now(),
            transport: TransportContext {
                local_addr: four_tuple().local_addr,
                peer_addr: four_tuple().peer_addr,
                ecn: None,
                transport_protocol: TransportProtocol::TCP,
            },
            message: BytesMut::from(message),
        }
    }

    fn never() -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(futures::future::pending())
    }

    #[test]
    fn failed_write_drops_the_stream_so_the_next_write_does_not_wait() {
        let mut streams = streams_with(Some(io::ErrorKind::BrokenPipe));
        let mut first = outgoing(&stun_message(4));
        let mut second = outgoing(&stun_message(4));

        let failed = futures::executor::block_on(streams.write(&mut first, never));
        let deadline_built = std::cell::Cell::new(false);
        let next = futures::executor::block_on(streams.write(&mut second, || {
            deadline_built.set(true);
            never()
        }));

        assert!(matches!(failed, Some(Err(_))));
        assert!(!streams.contains(&four_tuple()));
        assert!(next.is_none());
        assert!(!deadline_built.get());
    }

    #[test]
    fn written_channel_data_reports_its_unpadded_length() {
        let mut streams = streams_with(None);
        let mut msg = outgoing(&channel_data(&[1, 2, 3, 4, 5], false));

        let written = futures::executor::block_on(streams.write(&mut msg, never));

        assert!(matches!(written, Some(Ok(9))));
        assert_eq!(msg.message.len(), 12);
        assert!(streams.contains(&four_tuple()));
    }

    #[test]
    fn reset_read_error_ends_the_stream() {
        let mut streams = streams_with(None);

        let (packets, closed) = streams.on_read(
            Instant::now(),
            TcpReadResult::Error {
                four_tuple: four_tuple(),
                err: io::Error::from(io::ErrorKind::ConnectionReset),
                buf: Vec::new(),
            },
        );

        assert!(packets.is_empty());
        assert_eq!(closed, Some(four_tuple()));
        assert!(!streams.contains(&four_tuple()));
    }

    #[test]
    fn interrupted_read_keeps_the_stream() {
        let mut streams = streams_with(None);

        let (_, closed) = streams.on_read(
            Instant::now(),
            TcpReadResult::Error {
                four_tuple: four_tuple(),
                err: io::Error::from(io::ErrorKind::Interrupted),
                buf: Vec::new(),
            },
        );

        assert_eq!(closed, None);
        assert!(streams.contains(&four_tuple()));
    }

    #[test]
    fn end_of_stream_ends_the_stream() {
        let mut streams = streams_with(None);

        let (_, closed) = streams.on_read(
            Instant::now(),
            TcpReadResult::Packet {
                four_tuple: four_tuple(),
                n: 0,
                buf: vec![0u8; 16],
            },
        );

        assert_eq!(closed, Some(four_tuple()));
        assert!(!streams.contains(&four_tuple()));
    }

    #[test]
    fn framing_error_after_a_valid_message_ends_the_stream() {
        let mut streams = streams_with(None);
        let mut bytes = stun_message(4);
        bytes.extend_from_slice(&[0xc0, 0, 0, 0]);
        let n = bytes.len();

        let (packets, closed) = streams.on_read(
            Instant::now(),
            TcpReadResult::Packet {
                four_tuple: four_tuple(),
                n,
                buf: bytes,
            },
        );

        assert!(packets.is_empty());
        assert_eq!(closed, Some(four_tuple()));
        assert!(!streams.contains(&four_tuple()));
    }

    #[test]
    fn frames_up_to_the_limit_are_accepted_and_the_next_size_is_refused() {
        let largest_stun = stun_message(8172);
        let largest_channel_data = [0x40, 0x01, 0x1f, 0xfc];
        let first_oversize_channel_data = [0x40, 0x01, 0x1f, 0xfd];

        assert_eq!(frame_len(&largest_stun), Ok(Some(MAX_TURN_TCP_FRAME_LEN)));
        assert_eq!(
            frame_len(&largest_channel_data),
            Ok(Some(MAX_TURN_TCP_FRAME_LEN))
        );
        assert_eq!(
            frame_len(&stun_message(8176)),
            Err(TurnFrameError::Oversize(MAX_TURN_TCP_FRAME_LEN + 4))
        );
        assert_eq!(
            frame_len(&first_oversize_channel_data),
            Err(TurnFrameError::Oversize(MAX_TURN_TCP_FRAME_LEN + 4))
        );
    }
}
