# One-to-one voice calls

On the MLS voice path, see [installed key diagnostics](voice-key-state.md) for
the current key source, trust domain and debug readback, and
[epoch failures](voice-epoch-failures.md) for retirement and explicit recovery.

An account starts a call from an existing direct conversation:

```sh
rf call invite --account alice --conversation=thread
rf call list --account bob
rf call answer --account bob --call=CALL_ID
rf call reject --account bob --call=CALL_ID
rf call hangup --account alice --call=CALL_ID
```

The daemon generates a fresh 128-bit call ID, redrawing IDs beginning with `-`.
The CLI also accepts hyphen-prefixed opaque selectors as split argument values.
The former local-only offer/SRTP echo API is removed.

Controls are device-signed inside the existing device-pair AEAD channel. They bind
call ID, conversation, both root-qualified endpoints, sequence, timestamp and action.
The fresh receiver can establish its direct context; later call controls cannot
create unrelated conversations on an established pair. Existing contexts must bind
the same two participants. Current root-signed device authority and accepted contact
checks apply. The first answering device wins; losing devices receive
`answered_elsewhere`. The MLS exporter trust domain includes all members of the
current DM group. Ringing expires at 45 s.

The caller becomes active after authenticating the answer and allocating its lease.
It sends only a public lease offer to the callee. The callee signs consent binding
call ID, both root-qualified endpoints, lease ID and the hard expiry. It claims its
own credentials over its own authenticated gateway session, after authenticating the
caller's offer, then becomes active and returns the public signed consent. Neither
participant receives the other's token or rebind key. Renewal includes the consent.

Terminal controls, including Hangup, are attempted before releasing the shared relay
lease. A failed delivery attempt retains the bounded signaling retry, and an offline
peer does not prevent release. Either active participant that gets a relay refusal
while renewing or claiming a renewed offer discards the SDK-held copies of the media
credentials and keys but keeps
accepting authenticated call controls until its original allocation expiry. Hangup
within that interval completes the call; absent Hangup, expiry ends it as failed with
the original relay refusal reason. Repeated refusals and renewed offers cannot extend
that deadline. Authority refusals and initial setup failures still end immediately.
The external media engine may still hold its own copies; removal of the shared relay
lease makes those credentials unusable at the relay.
The gateway verifies either current born-v3 custody publications with an active
`call` branch capability or legacy root-signed device sets with active key
commitments, plus device epoch, live session root/actor and callee signature. The
node charges only the caller before consent, and the callee once after verified
consent. Repeated claims are idempotent. A changed/expired consent or revoked key
fails closed.

This version claims both participants' leases through gateways of the same home
node. Federated-home credential claiming/routing is not added here; a missing local
lease or authority fails the call rather than forwarding a claim to an arbitrary
peer-supplied endpoint.

## Public client contract

Methods are `call.invite {conversation_id}`, `call.answer|reject|hangup {call_id}`,
`call.list {}`, and the in-process `call.media.*` methods. Mutation replies and
`call.changed`
events use whole public rows: `call_id`, `conversation_id`, `peer_id`, `direction`,
`state`, `end_reason`, optional `failure_reason`, `seq`, `created_at`, `answered_at`,
`ended_at`, and `media_generation`, which advances on installed epoch changes
and ICE restart signaling. Times are Unix seconds. Direction is `outgoing` or
`incoming`.
States are `outgoing_ringing`, `incoming_ringing`, `connecting`, `active`, `ended`.
End reasons are `completed`, `cancelled`, `declined`, `busy`, `timeout`,
`answered_elsewhere`, `failed`, `missed`.
When `end_reason` is `failed`, `failure_reason` identifies the source as
`authority_unavailable`, `authority_refused`, `relay_unavailable`,
`media_lease_expired`, `daemon_restarted`, or `signaling_unavailable`.

`call.settings.get {}` returns `{always_relay}`. `call.settings.set {always_relay}`
stores the account's relay-only ICE policy and returns the stored `{always_relay}`;
a missing or non-boolean value is refused as invalid params (`ValidationFailed`).
When `always_relay` is true, every new peer connection uses relay candidates only,
so the peer never learns this device's address; if no TURN credential is available
the call fails with `relay_unavailable` instead of falling back to direct candidates.
Setting the policy drops the account's cached TURN credentials, so the next call
uses it without a restart; a call already in progress keeps its transport. The CLI
forms are `rf call settings get --account <id>` and
`rf call settings set --account <id> --always-relay <true|false>`.

`call.list` uses the account reader pool and returns at most 128 public records.
`message.read` contains `kind: "call"` records with duration and missed status.
Public rows, timeline entries and journal bodies never contain media keys, tokens,
rebind keys or private allocations. Terminal calls delete their control-sequence
receipts; retained public terminal records prevent resurrection.

## Media ownership and key installation

The SDK owns the WebRTC voice transport and installs current-DM exporter
material internally. Call controls carry signed descriptions and candidates,
not media base keys. Native clients use `call.media.open`, `call.media.status`
and the remaining in-process media controls; they do not copy raw keys into
an external engine. The older raw `call.media.session`/`call.media.keys`
handout model is not exposed by this voice path.

The profile is Opus 48 kHz mono, 20 ms, RFC 9605 SFrame suite 5. Send-tuple
ownership prevents a second sender from restarting at counter zero for the
same call, group, epoch, leaf and stream. Committed epochs switch the sender
and apply the documented receive grace. See [installed key diagnostics](voice-key-state.md)
for the context, KID layout, trust implications and readback contract.

Public rows, journal bodies and generic operation receipts contain no media
keys. Daemon restart retires unfinished calls and never reconstructs an old
sender. Old transports remain permanently retired. A different current group can
recover the same live call through a fresh transport and signed restart round; see
[group replacement recovery](voice-group-recovery.md). Installation and uncertain
publication failures still require a fresh call ID.

A local network change (a VPN switched on or off, Wi-Fi to cellular) is
recovered on the same transport. When the local ICE link of a call that was
connected becomes `failed`, or stays `disconnected` for 3 s, that device sends
the signed `Restart` control for the next signaling round; either side may.
The caller restarts ICE and sends the new offer, the callee answers it, and
both sides replace their UDP sockets and TURN allocations on the interfaces
that exist now. Group, keys, endpoints and pins are unchanged. A device starts
at most three rounds per outage: when the link is lost (t0), at t0 + 6 s and
at t0 + 18 s. If the link is still down at t0 + 42 s, the call ends as
`failed` with `relay_unavailable`. The count starts again once the link is
connected.
A stable call sends no restart. When both sides lose the link together, both
send `Restart` for the same round; each refuses the other's as stale and the
caller's offer settles the round. A refused control that arrives again (a
resubmitted envelope) is a no-op and never ends the live call. A call that is
retired without its keys (after a daemon restart) also closes its peer
connection, releasing its TURN allocations and relay streams.

A call keeps at most 128 control receipts. Receipts are grouped by signaling
round; when the limit is reached, the receipts of rounds older than the
current one are removed first, because those rounds can no longer be admitted.
A control that ends the call (hangup, reject, busy, timeout, failed, answered
elsewhere) is never refused by the limit.

## UDP source binding and HMAC rebinding

Ordinary datagrams are `u32be(token byte length) || decoded token || RTP/SFrame`.
The relay forwards only RTP/SFrame bytes. Empty framed payloads every 5 s maintain
NAT, but do not renew authorization. The first authenticated source is pinned.
Ordinary packets from another source cannot move the pin.

The connected media socket accepts challenges only from its configured relay.
On an address change the relay sends this raw challenge to the new source:

```text
"RFVC" || cookie[32] || new_addr_bytes
new_addr_bytes = family_byte || IP_octets || UDP_port_u16be
family_byte = 4 with 4 IPv4 octets, or 6 with 16 IPv6 octets
```

The challenge is 43 bytes for IPv4 or 55 for IPv6. It supplies the public NAT-mapped
address seen by the relay; do not substitute the engine's local socket address.
Compute:

```text
tag = HMAC-SHA256(decoded_rebind_key,
  ASCII("ramflux.voice.rebind.v1") || decoded_lease_id[16] || side_u8 ||
  cookie[32] || new_addr_bytes)[0..16]
response_payload = ASCII("RFVE") || cookie[32] || tag[16]
```

Send the 52-byte response payload in the normal token framing from that new socket
within five seconds. Only a valid, address/lease/side-bound HMAC echo moves the pin;
a copied token and cookie alone cannot. The response is consumed, never forwarded.
Each side has one outstanding challenge until expiry, and all such requests share
the endpoint bandwidth budget. Challenge replies are bounded to 55 bytes, once per
five-second outstanding challenge. Ordinary media needs no per-packet HMAC.
Changing only the socket preserves the existing SFrame counters and replay window.

## In-process SDK engine ownership

A trusted host constructs `LocalBusConfig::in_process` before opening accounts and
retains `media_control()`. This typed Rust control routes `open`, `status`,
`audio_active` and `close` to the existing account writer. `open` compares the
current call sequence and moves the private session into one SDK-owned engine;
its capture and playback adapters receive PCM only. It returns a credential-free
receipt and engine status, initially with audio inactive. Generic
`call.media.session` export remains denied in this mode.

One process-wide reservation covers pending calls and engine drain across all
accounts. A second take is refused, including after close or failed startup;
starting another engine requires a fresh call. Host audio readiness cannot grant
SDK authority. Gateway holds, stale session resolution and temporary authority
refresh gaps fence media and deactivate audio while retaining the same SFrame
sender and replay-protected receiver. An authenticated new grant and fresh host
readiness are required to resume. NAT rebinding retains those crypto objects too.

Workers enforce the lease with a monotonic deadline even when the account writer
is delayed. Repeated status reconciliation cannot extend that deadline; an actual
lease renewal can. Terminal calls, definitive authority loss, lock and shutdown
fence output, join workers and discard the session. Restart retains public call
history with the existing restart reason and cannot recover consumed media keys.
The C ABI exposes the same controls as execute methods (`call.media.*`, see
`docs/design/c-abi-v2.md`) and two PCM exports. Only one process-wide
in-process session exists (`max_sessions: 1`). Suspend refuses with
`AccountBusy` (18) while any account has a live or pending call; that probe runs
before anything is cancelled or parked. A call admitted after the probe is refused
by the file release and also yields 18 after the rollback, not a storage failure;
operations cancelled in that window are lost, so the host reopens its event
subscription from its cursor after any 18. Stats-only `call.media.changed` rows are coalesced to at most 4 per
second; control and terminal changes are journaled at once. A media tick on the
in-process loop (every 125 ms) reconciles the session, so a terminal change is
journaled within that tick and a pending stats row is published after its window.

## Native one-to-one video

Video uses the same signed call and WebRTC peer connection as voice. The host
captures, encodes, decodes and renders; the SDK transports encoded H.264 only.
Invite with `call.invite {conversation_id, video:true}` and answer with
`call.answer {call_id, video:true}` to accept video, then explicitly enable the
caller camera with set_video(true). Omitting video
answers with voice. A compatible video invitation can be accepted later with
`call.media.set_video {call_id, enabled:true}`. This in-process-only method
returns the public call row and journals `call.changed`. `enabled:false` stops
local video while retaining voice and consent to receive peer video. Enabling
again requires a fresh SPS/PPS+IDR. A voice-only invitation cannot be upgraded;
start a new video call. Unsupported video profiles settle as voice.

The call row has `video` with `offered`, `negotiated`, `local_enabled`,
`peer_enabled`, `local_receive_enabled`, `peer_receive_enabled`, `local_revision`,
`peer_revision` and `max_rung`. The receive fields report consent. Revisions are
monotonic per direction and start at 1. Enables use revisions 1–31; revision 32
is reserved for the final disable. On an active call, disable needs neither a
fresh authority grant nor an unheld transport. Disable always succeeds locally and is
accepted from the selected authenticated peer even at/above the budget (its
revision is clamped to u32 and never decreases). Repeated disable is idempotent.
They are JSON integers. Submit the current `local_revision` as the
frame's `track_revision`; received metadata names `peer_revision`. A stale
enable revision is refused. `enabled` expresses the host's explicit consent: the host
must stop capture before background, lock or camera permission loss, and call
set_video(false). The SDK also fences media on loss of call/account authority.
Remote Answer and VideoTrack controls update only peer consent/state; they
never enable the local camera. Only a local answer accepting video or a local
set_video(true) enables capture. A video invite offers receive consent; the
caller explicitly calls set_video(true) after the call becomes active, including
when accepting video after a voice-only answer. A late peer enable cannot
restore a local camera that was turned off.
Start capture only for an active, negotiated call with `local_enabled` and
`peer_receive_enabled`, while foreground and camera permission is granted.

Negotiate ABI 2.2 for this contract. The existing `ramflux_v2_video_submit`,
`ramflux_v2_video_take` and `ramflux_v2_video_status` signatures and structs stay.
Submit/take four-byte-length AVCC access units, at most 48,000 bytes and 64 NALs;
SPS/PPS are at most 1,024 bytes. Use H.264 Constrained Baseline `42e01f`, packet
format 2, at **15–30 fps** (640x480/15 fps acceptance target, 1280x720/30 ceiling).
Lower rates cannot satisfy the 100 ms reassembly deadline with the library's
next-timestamp lookahead. Consecutive input timestamps may be 25,000–80,000 us
apart: this includes nominal 15–30 fps with capture-clock jitter. The 80 ms
upper bound leaves 20 ms of the 100 ms first-packet reassembly window for
packetization, network and scheduling; it is not a guarantee on a delayed
network. Sustained capture should still target 15–30 fps. A pause drops its final AU: use set_video(false), then set_video(true)
and a new SPS/PPS+IDR to restart the cadence. IDR alone cannot bypass the floor.
Use strictly increasing frame IDs and presentation timestamps on the call's
microsecond clock. Frame IDs, timestamps and configuration revisions belong
to the encoder; track revisions belong to the signed SDK controls.

The SDK's format-2 wire profile terminates the escaped encrypted NAL with a
mandatory `0x80` framing byte. It removes that byte before unescaping and AEAD
verification, preserving ciphertext that ends in zero through Annex B/RTP
packetization. The restored host AVCC is byte-for-byte the encoded input.

Poll video_status off the real-time audio callback. Its bounded target bitrate
is the encoder's adaptation input. The target is zero when bandwidth cannot
cover voice plus the minimum video rung, or when video keys have been fenced;
retain voice and pause video. `keyframe_request_revision` advances for a peer
PLI or local restart; submit SPS/PPS+IDR to acknowledge it through
`keyframe_ack_revision`. Requests are coalesced to at most one per second per transport; nonzero request
IDs are process-wide monotonic across transport replacement. Exhaustion closes
video. Zero on an inactive/replacement transport means no request yet.
Video RTP uses a separate library pacer with the GCC estimate less 96 kb/s;
voice reserves 96 kb/s (64 kb/s Opus plus encrypted/RTP/RTCP overhead) and dequeues first, so it cannot sit behind a video IDR
FIFO. Each video AU is metered conservatively before queueing, with a 73 KB
burst and two jobs; the writer seals off the account actor and has a 100 ms
admission-to-write deadline. RTP departure/network delay still needs real-run
measurement. Submit, take and native video status use cached SDK authority:
events and the existing 125 ms media tick refresh it, and epoch/track/close
fences invalidate queued work. They perform no per-frame DB read or journal
flush. Already-receive-admitted, ahead-of-track authenticated AUs remain in the bounded receive queue
until signalling catches up; a peer toggle does not reset the local sender.
take returns only authenticated remote AUs; an undersized output buffer retains
the head AU. There is no local submit/take echo. Camera/rendering interoperability,
delivery rate and voice performance require a real call verification.

## Node configuration and acceptance

Configure all relay endpoints together: `RAMFLUX_RELAY_VOICE_UDP_ADDR`,
`RAMFLUX_RELAY_VOICE_CONTROL_ADDR`, `RAMFLUX_RELAY_VOICE_PUBLIC_ENDPOINT`.
The gateway uses `RAMFLUX_RELAY_VOICE_CONTROL_ENDPOINT`. The production
`deploy/docker-compose.voice.yml` overlay keeps the gateway-only mTLS control
listener internal. Without configuration, voice allocation is unavailable.

Leases last 60 s, renewed every 20 s, with an immutable four-hour hard deadline.
Limits are two concurrent allocations per root-qualified account, 4096 globally,
128 KiB/s per side, and a 1400-byte media payload. Clock rollback starts a new
bandwidth window. Expiry/release remove credentials and quota charges. Private and
special-use forwarding targets remain refused by default; QA explicitly opts in.

Development verification uses two real SDK peers and the real relay on QA,
driven through account-owned signalling and typed engine controls. A scratch
network proxy can retain encrypted packets and move relay-facing UDP addresses
to observe replay refusal and authenticated NAT rebinding. Platform speech,
audio-device and operating-system integration require separate client verification.

A saturated gateway writer returns the retryable session NACK
`gateway_writer_busy: retryable`, never a voice authority refusal. Both SDK call
drivers retry within existing call and lease deadlines. An active allocation stays
valid until its original expiry; initial media remains held until allocation or
acceptance succeeds. Busy replies neither acknowledge a lease operation nor extend
its expiry. Actual authority refusals remain terminal.
