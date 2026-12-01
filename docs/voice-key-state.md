# Installed voice keys in debug builds

Build the SDK daemon and `rf` with `itest-mls-debug`. Use the socket of the
account's owning daemon and an already active voice call:

```sh
rf --socket "$SOCKET" debug call --account "$ACCOUNT" key-state --call "$CALL_ID"
```

This sends `debug.call.key_state` with `{"call_id":"..."}` under that account.
The reply contains `call_id`, `epoch`, `kids_send`, `kids_recv`, `base_key_b3`
and `media_generation`, plus `signaling_generation` for the current SDP/ICE
round. The numeric fields and KIDs are JSON integers.
`base_key_b3` is 16 lowercase hex characters: the first eight bytes of
BLAKE3 over the 32-byte base key used for that transport installation.
No base key, derived key, salt or nonce counter is returned.

The snapshot takes the same hub-then-crypto locks as an epoch installation.
It reads the transport's installed epoch and identifiers, rather than deriving
from today's MLS state. The digest is retained only in debug builds, at the
same reservation/install points as the supplied material. A starting slot,
failed or retired transport, held or ended call, unknown call, missing account
or different account worker refuses the read. Reading does not start media,
reserve a send tuple, install an epoch or reset a sender counter.

`kids_send` has the audio sender's one KID. `kids_recv` is sorted and unique;
it includes current keys and previous-epoch keys still inside their receive
grace. A prior sender leaf disappears after its first authenticated frame
under the new KID, or at ten seconds, whichever happens first. A snapshot
expires elapsed grace entries even if no packet has arrived. Therefore the
receive list may shrink between reads without a new epoch or generation.
Unknown KIDs are dropped and counted; the snapshot does not trigger catch-up.

`media_generation` counts accepted ICE restarts as well as key installations;
it is not an independent cryptographic install counter. It includes installations
recorded by the commit hook but not yet drained into the public call row.
`signaling_generation` labels signed SDP/ICE controls and advances only on an
accepted restart. A committed MLS update does not advance that signaling round.
See [signaling generations](call-signaling-generations.md) for admission rules. It does not advance just because this
method was read. Compare each endpoint's generation with its own baseline;
the numeric generation need not match across endpoints. Ordinary `rf call`
replies already print the public `media_generation` field unchanged.

To cross-check a healthy two-party call, require equal epoch and digest, and
require each endpoint's send KID in the other's receive set. During a committed
Update, each side must move to the new epoch/digest/KID after installing it;
a staged update or deliberately rolled-back write must not change these fields.
Metadata agreement alone does not prove delivery or authenticated audio.
Use the existing PCM path and authenticated/decode counters for that evidence.

The source profile is the current DM group. Its exporter label is
`SFrame 1.0 Base Key`, length 32, and context is ASCII `rf-call-v1`, followed by
the one-byte length of the ASCII call ID and the call ID bytes. Call IDs must
be nonempty, at most 255 bytes, and contain no NUL. Audio KIDs are
`(leaf << 4) | (epoch & 15)`; the complete layout reserves the upper stream
bits for other media. The implementation uses the existing RFC 9605 `sframe`
library, not a diagnostic key derivation.

All devices in that DM exporter group, including non-answering devices and
the caller's siblings, can derive the call key and decrypt **and forge** media.
This trust-domain expansion is accepted for this profile; answering a call is
not exclusive cryptographic authorization. Device-signed controls still select
the answering device. A digest is diagnostic metadata, not an identity proof.

The current failure contract is described in [epoch failures](voice-epoch-failures.md).
A lost or replaced current group retires the transport; a retained history
group is not a media fallback. A different valid current group can supply a fresh
transport for the same live call through [replacement recovery](voice-group-recovery.md).
Restart and failed assembly do not release used send tuples or reset an old sender.
This read exposes installed active material only; pending replacement material
remains unavailable. Pending identity changes continue to use the existing admission
refusal; this diagnostic method grants no new identity authorization.

The local bus registers the method even in default builds so it can return
`debug_disabled`; both the read implementation and retained digest are compiled
only with `itest-mls-debug`. Native in-process enumeration and C ABI admission
exclude every `debug.*` method. No mobile ABI, schema or method manifest changes
are required. Production builds must keep that debug feature disabled.

Previous-epoch receive keys retain their accumulated replay windows during grace.
A packet accepted before an epoch rotation remains a replay afterward, including
before the first authenticated new-epoch packet. Each new epoch starts its own
receive replay state; the ten-second and per-member retirement rules still apply.
