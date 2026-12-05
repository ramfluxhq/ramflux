# Call signaling and MLS media generations

Signed SDP, ICE candidates and ICE restart controls use the live call's
`signaling_generation`. That counter starts at zero and advances only when
the selected peer's next restart is accepted. It is separate from the public
`media_generation`, which retains its counts of installed MLS key changes and
accepted ICE restarts. A key update must not make an otherwise current SDP
or ICE candidate stale, nor relabel an outgoing description or candidate.

Only the selected peer device may send these media controls. Current-round
SDP/ICE and exactly next-round Restart controls can enter the transport inbox.
Stale/future rounds are ignored without advancing the signaling round, public
media counter or per-peer sequence high-water mark. A mismatched control is
not queued merely because another call transition returned false. A selected
peer, call/endpoints, signature, authority, sequence and media shape still
have to pass their existing checks. Restart exhaustion refuses instead of
wrapping or saturating into a reusable signaling round.

The debug-only `debug.call.key_state` readback includes signaling_generation
alongside the installed epoch, KIDs, digest and public media_generation. A
committed MLS Update changes installed key metadata and media_generation,
while signaling_generation stays put. An accepted ICE restart advances its
own round and the existing public counter; it does not rederive MLS keys or
reset a sender counter.

The signaling counter is process-local call state. Daemon restart retires
unfinished calls rather than reconstructing this round from media_generation.
No public method, call argument or wire field is added, and there is no old
counter alias or compatibility fallback. Use the same updated SDK on both
participants. Media generation remains metadata; a matching number is not
proof of authenticated audio or successful negotiation.

A replacement MLS group uses the next signed Restart round before a fresh RTC
offer. The callee waits for that round and offer. Unsent round transitions are
preserved if another replacement invalidates startup, while obsolete SDP/ICE
work is discarded. See [group replacement recovery](voice-group-recovery.md).
This does not implement general future-round buffering or perfect negotiation.

Asynchronous answer completion, restart and remote ICE work retain their call
slot, transport, canonical group and signaling round. Before publishing a local
description or candidates, the writer rechecks that ownership and the current
account, endpoint authority and active call. A completion from a replaced slot,
old worker or different round cannot label old SDP with the newer round, attach
a pump or retire the newer owner. An ordinary MLS epoch update preserves the
transport and signaling round and therefore does not invalidate that work.
Controls admitted under a previous round are also removed from the bounded inbox
before RTC work is prepared; changing rounds while they waited cannot relabel
those controls as current work.

Delayed ICE configuration failures follow the same ownership checks. They can
start the existing relay-unavailable deadline only for the active call, source,
account worker and signaling round that requested the exchange. A failure from
obsolete prepared work cannot start or extend that deadline on its replacement.
The original startup's cancellation remains confined to its own reservation ticket.

Idle trickle publication checks the active, unheld call and its current
transport, account worker, canonical group, selected peer and endpoint authority
before removing a local candidate or advancing the signed control sequence.
A held or inactive call does not enqueue trickle controls. Ordinary MLS epoch
updates in the same group remain admissible under the unchanged signaling round.

Each trickle publication pass examines at most 32 queued candidates, including
candidates rejected by the shape validator. Rejected input cannot extend one
actor pass by avoiding the counter. Remaining candidates stay queued for the
next admitted pass; validation and signed-control ordering are unchanged.

At most 32 unsent local ICE controls may wait in the call's pending signaling
queue. When that budget is full, publication leaves candidates in the bounded
transport queue without advancing the control sequence. Successful delivery
frees pending slots for a later pass. SDP, restart and terminal controls retain
their existing admission and retry behavior; this budget does not discard them.
