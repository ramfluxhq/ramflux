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
