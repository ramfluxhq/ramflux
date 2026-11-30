# ramflux-media

Validates one H.264 access unit before a client queues it. Voice audio is
carried by the WebRTC voice transport, not by this crate. This crate does
not open a microphone, a speaker, or a peer connection.

The SDK voice path owns its MLS exporter keys inside the WebRTC transport.
See [installed voice key diagnostics](../../docs/voice-key-state.md) for the
debug-only digest/KID readback and its limits.
