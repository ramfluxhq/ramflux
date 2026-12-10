// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Compose the library pacers with a reserved voice budget and audio-first dequeue.
//! No video RTP packet can occupy the voice FIFO. RTCP remains unpaced.
use rtc::interceptor::{
    Attribute, Interceptor, PacerBuilder, PacerInterceptor, Packet, StreamInfo, TaggedPacket,
};
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use std::time::Instant;

// 64 kb/s maximum Opus + 21.2 kb/s worst SFrame/RTP/TWCC overhead at 50 fps,
// plus RTCP/burst margin. The combined GCC estimate is not the voice encoder budget.
pub(crate) const VOICE_BPS: u32 = 96_000;

pub(crate) struct MediaPacer {
    voice: PacerInterceptor,
    video: PacerInterceptor,
    video_ssrc: Option<u32>,
}

impl MediaPacer {
    pub(crate) fn new() -> Self {
        // A complete bounded wire AU plus RTP overhead fits one video burst. Seed the
        // configured burst full, then apply the estimate; the admission bucket meters AUs.
        let mut video = PacerBuilder::new()
            .with_target_bitrate(8_000_000.0)
            .with_burst_bits(640_000.0)
            .with_queue_limit(128)
            .build();
        video.pacer_mut().set_target_bitrate(450_000.0);
        Self {
            voice: PacerBuilder::new()
                .with_target_bitrate(f64::from(VOICE_BPS))
                .with_burst_bits(16_000.0)
                .with_queue_limit(32)
                .build(),
            video,
            video_ssrc: None,
        }
    }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for MediaPacer {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, message: TaggedPacket) -> Result<(), Error> {
        if let Some(Attribute::TargetBitrateChanged { bits_per_second }) =
            message.message.get(&Attribute::TargetBitrateChanged { bits_per_second: 0.0 })
        {
            self.video
                .pacer_mut()
                .set_target_bitrate((*bits_per_second - f64::from(VOICE_BPS)).max(0.0));
        }
        self.voice.handle_read(message)?;
        // The library observes the shared estimate; restore the explicit voice reservation.
        self.voice.pacer_mut().set_target_bitrate(f64::from(VOICE_BPS));
        Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
        self.voice.poll_read()
    }
    fn handle_write(&mut self, message: TaggedPacket) -> Result<(), Error> {
        if matches!(&message.message.packet, Packet::Rtp(packet) if Some(packet.header.ssrc) == self.video_ssrc)
        {
            self.video.handle_write(message)
        } else {
            self.voice.handle_write(message)
        }
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.voice.poll_write().or_else(|| self.video.poll_write())
    }
    fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.voice.handle_timeout(now)?;
        self.video.handle_timeout(now)
    }
    fn poll_timeout(&mut self) -> Option<Instant> {
        match (self.voice.poll_timeout(), self.video.poll_timeout()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

impl Interceptor for MediaPacer {
    fn bind_local_stream(&mut self, info: &StreamInfo) {
        if info.mime_type.eq_ignore_ascii_case("video/h264") {
            self.video_ssrc = Some(info.ssrc);
        }
    }
    fn unbind_local_stream(&mut self, info: &StreamInfo) {
        if self.video_ssrc == Some(info.ssrc) {
            self.video_ssrc = None;
        }
    }
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
}
