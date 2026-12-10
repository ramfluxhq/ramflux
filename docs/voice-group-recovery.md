# Voice recovery after a DM group replacement

The SDK can recover an active call after its canonical MLS conversation switches
to a different group. Old media is retired immediately. Recovery waits for a
valid current group containing the selected peer, derives its current exporter
material and reserves the existing send tuple before any RTC work can use it.
A retained history group cannot authorize recovery; ordinary updates do not
revive a removed source or a permanently failed session.

The caller queues the next signed Restart followed by a fresh offer. The callee
waits for that round and offer before starting a fresh answerer. Both sides use
the existing rtc transport implementation. Old transports remain retired on all
clones. Receive-only state, including replay windows, moves to the new transport
for at most ten seconds from retirement. Authenticated new-group traffic retires
the prior keys for that same member, even when its leaf index changed. New-group
keys always win a KID collision; authentication failure never falls back to an
old key. No sender, counter or exporter moves with receive grace. A new reservation ticket and signaling-round check reject stale async
completion and prevent cancellation of an old startup from invalidating its
replacement. Failed assembly consumes its tuple, as for normal startup.

The process-owned audio token and host callback generation remain stable during
this hold. Queued PCM is fenced under an internal frame epoch, the old pump is
aborted on transport replacement, and user audio/mute intent is preserved.
Explicit audio inactivity or I/O rotation during the hold prevents automatic
audio activation. A closed/retired audio session is never reopened. Current
endpoint authority, call activity and gateway resolution still gate activation.

Normal same-group epoch installation and receive-key grace remain unchanged.
A group replacement retires the old sender and transport, while keeping only
the bounded receive grace described above. It does not treat a retained group
as the current key source. Debug key-state reads stay unavailable while replacement material
is pending. The signaling round advances once per recovery handshake; public
media_generation continues to count accepted Restart and installed material as
separate existing events. Neither counter alone proves successful media flow.

Timing depends on the actual MLS recovery and RTC exchange. Verification must
show bidirectional audio returning within the specified recovery deadline on a
fresh admissible scope, including source-removal, stale-completion and explicit
close/inactive controls. There is no general future-round buffer, cross-device
answer transfer or daemon-restart resumption in this path.
