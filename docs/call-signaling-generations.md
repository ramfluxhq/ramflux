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
