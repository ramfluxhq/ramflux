# rtc 0.21.1 native video patches

The released rtc-rtp and rtc-media 0.21.1 sources are vendored with their
MIT/Apache-2.0 licences. Original crates.io archive checksums from Cargo.lock:

- rtc-rtp: `2a640f266927139a899a3a93b5cf4aa3626594ee2e5d26202b60930bb42cb445`
- rtc-media: `a76840ad2aff52efeb16a613db26c16981841a6cf50907bff950884f00f9d9a9`

Both are explicit workspace members so all-target checks include their existing
dev dependencies and upstream tests. Their original package resolver declarations
are removed in favor of the workspace resolver. No runtime dependency is added.
Cargo.lock records the resulting upstream dev-dependency graph.

Patch inventory:

1. `rtc-rtp/src/codec/h264/mod.rs`: opt-in `preserve_nalus` leaves AUD, filler,
   SPS and PPS in input order, using the existing payloader/FU-A implementation.
   No replacement packetizer is provided. Default upstream behavior remains for
   other library users; a format-2 H.264 track must select preserving policy.
2. The production effects of upstream
   [#308](https://github.com/webrtc-rs/rtc/commit/81fde93b46f8fb1c1a191415558fa3574e48d5c7)
   are included: truncated STAP-A lengths return an error; a fresh FU-A start
   discards previous unfinished storage. The length read uses checked slices.
3. `rtc-rtp/src/codec/h264/bounded.rs`: opt-in cumulative reconstructed-AU cap,
   ordered sequence/SSRC/timestamp binding, FU start/end/type/NRI validation,
   rejection of orphan/interleaved fragments, and backing-storage release.
   `Depacketizer` gains default lifecycle hooks; the strict H.264 implementation
   checks its cumulative byte ceiling before every append and resets at AU end.
4. `rtc-media/src/io/sample_builder/mod.rs`: checked bounded sample append,
   complete marker/contiguous sequence requirement, depacketizer lifecycle hooks,
   two-sample queue ceiling, packet-byte accounting, and explicit reset/release.
   The ordinary single-packet path still returns the depacketized Bytes directly.
5. `rtc-media/src/io/sample_builder/bounded.rs`: one admitted SSRC, compact copies
   of only required RTP fields (no retained CSRC/extensions or shared input backing),
   <=512 payloads of <=1,150 bytes, <=4 timestamps, <=73,000 reconstructed bytes,
   first-packet 100ms deadlines, and drop-only expiry. The owner must service its
   deadline without requiring another packet. Unknown SSRCs allocate nothing.
6. Upstream unit-struct test constructors use the struct value directly for current
   Clippy compatibility; the existing VP9 counter loop uses an equivalent range.
   MSRV-compatible modulo arithmetic replaces upstream alignment checks in
   `rtc-rtp/src/header.rs`, `rtc-rtp/src/packet/mod.rs` and the IVF writer tests.
   The non-RFC 8285 header path rejects `extension_payload_len % 4 != 0`;
   this corrects the earlier bitwise-negation precedence error that accepted
   payload lengths congruent to 1 or 2 modulo 4. The test-only compatibility
   edits preserve assertions and behavior. No tests added.
7. Bounded H.264 reset clears only the occupied `filled` and `prepared` sequence
   ranges, including wraparound. Empty resets return before either slot-array
   walk, while still releasing private FU storage and clearing construction state.

The vendored Rust files were also normalized with the repository's rustfmt
configuration. Outside the semantic patches listed above, those differences
from the released sources are formatting only.

The budget is the target-specific fixed sequence-slot arrays plus 2 MiB dynamic.
Before packet copying the builder charges actual compact payload lengths, prepared
sample backing (73,000-byte upper allocation each), and a fixed 14 x 73,000-byte
reservation for private FU/output storage, profile/AEAD copies, zeroizing host
queues, keys/replay and bookkeeping. At worst: 1,022,000 + 588,800 + 146,000 =
1,756,800 charged dynamic bytes, below 2,097,152. Plaintext processing and rekeys
serialize under the shared call key-owner mutex; completed plaintext queue cap=2.
This is a conservative admission charge, not a measured allocator high-water.
The fixed slots are reported separately by `BoundedH264::slot_bytes()`.

The RTP timestamp lookahead rule remains. No timer-completion or upstream #309
change is included. Call tracks, policy factory wiring, negotiation and host
controls are integration work; this foundation does not expose video on a call.
The project controller owns subsequent fork/upstream publication; this delivery
creates no remote fork. Third-party code retains its original licence.
