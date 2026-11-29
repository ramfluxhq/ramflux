# ramflux-media

Validates one H.264 access unit before a client queues it. Voice audio is
carried by the WebRTC voice transport, not by this crate. This crate does
not open a microphone, a speaker, or a peer connection.
