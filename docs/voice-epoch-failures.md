# Voice media after an MLS epoch installation failure

A live voice transport follows its DM group's MLS epochs. If the new exporter
cannot be read, the send-key reservation is exhausted or already consumed, or
key installation fails, the SDK permanently retires that transport's media.
All clones reject further PCM sends, sealed-frame sends and PCM reads; the
remote reader is stopped. A frame already submitted to the peer connection
cannot be recalled. No previous exporter is used as a fallback.

The in-process media status reports the existing `resync_required` gate, with
audio inactive and the session retired. End the affected call and start a new
call to obtain fresh material. Failed installation never releases a consumed
send-key tuple. Duplicate or older epoch notices do not reset a live sender's
counter or retire a successfully installed newer epoch.

The source is the conversation's current MLS group, not a retained read-only
group. A durable switch, removal or loss immediately retires the old transport;
late setup completion cannot publish an invalidated ticket. Conversation-state
writes use the same outer-commit notification as key writes. Captured previews
and rolled-back transactions do not publish a source change.

An explicit current-group replacement has a separate recovery path: the same
live call may reserve fresh material from a different current group containing
the selected peer, then create a fresh transport through the signed next-round
handshake. The owned audio session holds while that happens. Old transport clones
stay retired. Only receive keys and their replay state may move for the specified
ten-second/first-new-packet grace; no old exporter or sender is a fallback. See
[group replacement recovery](voice-group-recovery.md).

Cryptographic, installation, account-worker, uncertain-write and startup failures
keep the permanent failure rule above. A later ordinary epoch notification does
not revive those sessions. Used send tuples are never released by recovery.
