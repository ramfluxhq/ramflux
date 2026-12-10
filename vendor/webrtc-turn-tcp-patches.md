# webrtc 0.21.1 TURN-over-TCP patch

The released `webrtc` 0.21.1 source is vendored under `vendor/webrtc` with its
MIT/Apache-2.0 licences. Original crates.io archive checksum from Cargo.lock:

- webrtc: `b621e736302bef784948cc8d8099fd0a8fdb5757693c80a344ffbe38c49387d2`
  (upstream commit `d658b5a803dd8dc389547450e245877310c9cbed`, from `.cargo_vcs_info.json`)

It is a path dependency excluded from the workspace, like the other vendored
crates: its upstream dev dependencies, examples and tests are not part of the
product graph or Cargo.lock. The package's repository tooling files
(`.github/`, `.devcontainer/`, `.vscode/`, `.gitignore`, `.gitmodules`) are
omitted; every other file is the released source. The TURN-over-TLS patch below
adds `rustls` (already in the graph through `rtc`, `std` feature only, no crypto
provider) to the crate's dependencies; no new package enters Cargo.lock.
Provenance is recorded in `vendor/webrtc/UPSTREAM.json`.

Why: the released client skips every `turn:` URL with `transport=tcp`
("Skipping unsupported non-UDP TURN url") and hard-codes UDP towards the TURN
server, so a client whose UDP to the server is blocked gathers no relay
candidate. `rtc-turn` 0.21.1 already supports a TCP connection to the server
(`ClientConfig::transport_protocol`, reliable-transport transaction timing);
only the async layer lacked the stream. Upstream master had the same skip when
this was vendored.

Patch inventory:

1. `src/peer_connection/transport/turn_tcp.rs` (new): the client-to-server
   stream for TURN over TCP (RFC 8656 §3.1, §12.5). STUN and ChannelData
   messages are split from the stream by their own lengths; ChannelData is
   padded to four bytes on write. One incomplete message of at most
   `MAX_TURN_TCP_FRAME_LEN` (8192) bytes is buffered; a larger announced
   length, an unknown frame type or a misaligned STUN length drops the
   stream. Connect and every write have a 5 s deadline; a write that fails or
   misses it drops the stream at once, so messages still queued for it do not
   wait again. A read error other than `Interrupted`/`WouldBlock` (for
   example a reset) ends the stream instead of re-arming the read. A stream's
   pending read is aborted when the stream is dropped. Streams are
   `AsyncTcpStream` trait objects, so a TLS stream can be supplied later.
   RFC 6062 TCP allocations are not used: the relayed transport stays UDP.
2. `src/peer_connection/transport/turn_relayer.rs`: a `turn:` URL with
   `transport=tcp` queues one connection request per URL
   (`poll_tcp_connect`); `handle_tcp_connected` creates the TURN client on the
   stream's four-tuple with `TransportProtocol::TCP` and starts the
   allocation; `handle_tcp_connect_failed` and stale attempts (after a
   reconfiguration) finish without a candidate. Gathering completes only when
   no connection is pending. Relay candidates allocated over TCP get the
   priority of local preference 32767 instead of 65535, so the UDP relay
   candidate wins when both allocate (`rtc-ice` gives both the same priority
   otherwise, as the relayed transport is UDP for both). `turns:` URLs are
   still skipped with their existing warning.
3. `src/peer_connection/driver.rs`: owns the TURN TCP streams, spawns the
   connections after gathering starts (`TurnTcpConnected` driver event), routes
   TCP writes of TURN clients to their stream, feeds stream reads only to the
   relayer, drops the TURN client of a stream that ends or fails (as for a
   socket write failure), closes streams whose client is gone after the
   relayer's writes (so Refresh(LIFETIME=0) is sent first), and drops all
   streams on a transport rebind.
4. `src/peer_connection/transport/mod.rs`: declares the new module.

Tests added: framing (split messages, several per read, padding, oversize
and the exact 8192-byte limit, unknown type, misaligned length), write padding,
deadline, a failed write dropping the stream without a second wait, a reset or
end of stream or framing error ending the stream, an interrupted read keeping
it, and relayer tests
for the TCP allocation, stale attempt, failed connect, `turns:` skip and
candidate priority. The upstream TURN relayer tests are unchanged.

## TURN over TLS (`turns:`) and connect retry

Why: with UDP and TCP 3478 to the TURN server blocked (a VPN or firewall that
passes only TLS), the client gathered no relay candidate, because `turns:` URLs
were skipped and a single failed TCP connect ended the URL.

1. `src/peer_connection/transport/turn_tls.rs` (new): a rustls
   `ClientConnection` driven sans-I/O over an `AsyncTcpStream`, itself an
   `AsyncTcpStream`, so the TURN framing, the stream table and the driver
   wiring of the TCP patch are reused unchanged. The handshake runs in the
   connect task; the session is locked only between awaits, and one async
   lock keeps TLS records written in order when a read produces records (an
   alert or key update) while a write runs.
2. `turn_relayer.rs`: a `turns:` URL over TCP queues a connection like a TCP
   URL, with a `TurnTlsTarget` (the application's `rustls::ClientConfig` and
   the URL host as server name). Without a configuration, or for DTLS
   (`turns:` with `transport=udp`), the URL is still skipped with the existing
   warning. Relay candidates reached over TLS get local preference 16383
   (UDP 65535 > TCP 32767 > TLS).
3. `turn_tcp.rs`: `connect` opens the stream and, for TLS, runs the handshake,
   within the existing 5 s deadline per attempt; up to three attempts, with a
   pause of 0.5 s then 1 s, so a URL holds gathering at most about 16.5 s. A
   TLS failure (`InvalidData`: certificate or handshake) is not retried.
4. `driver.rs`, `mod.rs`: `PeerConnectionBuilder::with_turn_tls_config`
   passes the configuration to the relayer (also after a rebind). The crate
   chooses no roots, verifier or crypto provider and has no way to skip the
   certificate check: the application decides them. Ramflux supplies the
   web PKI roots (`webpki-roots`) on aws-lc-rs.
5. `Cargo.toml`, `Cargo.toml.orig`: the `rustls` dependency.

No test is added; the existing relayer and stream tests run unchanged
(`secure_turn_url_is_still_skipped` covers a relayer without a TLS
configuration).

The project controller owns fork and upstream publication; this delivery
creates no remote fork. Third-party code retains its original licence.
