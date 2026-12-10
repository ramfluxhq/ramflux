// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Encoded video on the existing RTC payloader/packetizer and raw local track.
use super::diagnostics::Stage;
use super::{FrameRefusal, VideoFoundation, VideoFrame};
use crate::Error;
use bytes::Bytes;
use rtc::rtp::{self, packetizer::Packetizer};
use rtc::rtp_transceiver::rtp_sender::{RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters};
use std::{
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};
use webrtc::media_stream::track_local::{
    TrackLocal, TrackLocalEvent, static_rtp::TrackLocalStaticRTP,
};
use webrtc::media_stream::track_remote::TrackRemote;
use webrtc::rtp_transceiver::RtpSender;

const FRAME_MIN_US: u64 = 25_000;
// Three nominal 15 fps intervals without input request decoder recovery, never off/on.
const KEYFRAME_GAP_US: u64 = 200_000;
static KEYFRAME_REQUEST: AtomicU32 = AtomicU32::new(0);
const JOB_LIFETIME: Duration = Duration::from_millis(100);
const VIDEO_PAYLOAD: u8 = 102;

pub(crate) struct VideoTrack {
    pub local: Arc<TrackLocalStaticRTP>,
    pub sender: Arc<dyn RtpSender>,
    pub ssrc: u32,
    pub feedback_active: Arc<AtomicBool>,
}

/// Signed directional state, installed by the account owner, never supplied with a frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VideoDirection {
    pub send_enabled: bool,
    pub receive_enabled: bool,
    pub local_revision: u32,
    pub peer_revision: u32,
    pub max_rung: u32,
}

/// Native encoder control. The ABI maps these existing three fields without layout changes.
#[derive(Clone, Copy, Debug, Default)]
pub struct EncoderStatus {
    pub target_bps: u32,
    pub request_revision: u32,
    pub ack_revision: u32,
}

pub(super) struct Controls {
    pub direction: VideoDirection,
    last_input: Option<(u64, u64)>,
    need_idr: bool,
    request: u32,
    ack: u32,
    requested_at: Option<Instant>,
    tokens: u64,
    credited_at: Instant,
    closed: bool,
}

impl Controls {
    pub(super) fn request_idr(&mut self) {
        self.need_idr = true;
        if self.requested_at.is_none_or(|last| last.elapsed() >= Duration::from_secs(1)) {
            if let Ok(previous) =
                KEYFRAME_REQUEST
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| value.checked_add(1))
            {
                self.request = previous + 1;
                self.requested_at = Some(Instant::now());
            } else {
                self.closed = true;
            }
        }
    }
}

struct Job {
    frame: VideoFrame,
    generation: u64,
    reserved_bytes: u64,
    revision: u32,
    pts_us: u64,
    idr: bool,
    request: u32,
    admitted: Instant,
}

pub(crate) struct VideoTransport {
    pub(super) controls: Arc<Mutex<Controls>>,
    pub(super) foundation: VideoFoundation,
    target: Arc<AtomicU64>,
    feedback_active: Arc<AtomicBool>,
    jobs: mpsc::Sender<Job>,
    cancel: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl VideoTransport {
    pub(crate) fn start(
        track: VideoTrack,
        remote: mpsc::Receiver<Arc<dyn TrackRemote>>,
        foundation: VideoFoundation,
        target: Arc<AtomicU64>,
    ) -> Self {
        let feedback_active = Arc::clone(&track.feedback_active);
        let controls = Arc::new(Mutex::new(Controls {
            direction: VideoDirection::default(),
            last_input: None,
            need_idr: true,
            request: 0,
            ack: 0,
            requested_at: None,
            tokens: 73_000,
            credited_at: Instant::now(),
            closed: false,
        }));
        let (jobs, receiver) = mpsc::channel(2);
        let (cancel, cancelled) = watch::channel(false);
        let feedback_track = track.local.clone();
        let writer = tokio::spawn(write_jobs(
            track,
            receiver,
            controls.clone(),
            foundation.clone(),
            cancelled.clone(),
        ));
        let feedback =
            tokio::spawn(read_feedback(feedback_track, controls.clone(), cancelled.clone()));
        let reader = tokio::spawn(super::receive::run(
            remote,
            foundation.clone(),
            controls.clone(),
            cancelled,
        ));
        Self {
            controls,
            foundation,
            target,
            feedback_active,
            jobs,
            cancel,
            tasks: vec![writer, feedback, reader],
        }
    }

    pub(crate) fn configure(&self, direction: VideoDirection) -> Result<(), Error> {
        let mut state = lock(&self.controls)?;
        if state.closed {
            return Err(rejected());
        }
        if state.direction != direction {
            let sender_changed = direction.send_enabled != state.direction.send_enabled
                || direction.local_revision != state.direction.local_revision;
            if sender_changed {
                self.foundation.fence_sender()?;
            }
            if !direction.receive_enabled {
                self.foundation.release_receiver()?;
            }
            if sender_changed && direction.send_enabled {
                state.request_idr();
            }
            self.feedback_active
                .store(direction.send_enabled || direction.receive_enabled, Ordering::Relaxed);
            state.direction = direction;
        }
        Ok(())
    }

    pub(crate) fn submit(&self, frame: VideoFrame) -> Result<(), Error> {
        super::profile::normalize(&frame).map_err(|_| FrameRefusal::InvalidFrame.error())?;
        let mut state = self.controls.try_lock().map_err(|_| FrameRefusal::Busy.error())?;
        let direction = state.direction;
        if state.closed {
            return Err(FrameRefusal::HandleClosed.error());
        }
        if !direction.send_enabled {
            return Err(FrameRefusal::NotEnabled.error());
        }
        if frame.metadata.track_revision != direction.local_revision {
            return Err(FrameRefusal::InvalidFrame.error());
        }
        check_cadence(&mut state, &frame)?;
        let idr = frame.metadata.flags & 3 == 3;
        if state.need_idr && !idr {
            return Err(FrameRefusal::KeyframeNeeded.error());
        }
        let permit = self.jobs.try_reserve().map_err(|error| {
            state.request_idr();
            match error {
                mpsc::error::TrySendError::Full(()) => FrameRefusal::Dropped.error(),
                mpsc::error::TrySendError::Closed(()) => FrameRefusal::HandleClosed.error(),
            }
        })?;
        let target = self.target_bps(direction.max_rung);
        credit(&mut state, target);
        let length = frame.avcc.len().saturating_mul(3) / 2 + 512;
        let charge = u64::try_from(length).map_err(|_| FrameRefusal::InvalidFrame.error())?;
        if target == 0 || charge > state.tokens {
            state.request_idr();
            return Err(FrameRefusal::BandwidthLimited.error());
        }
        let generation = self.foundation.generation()?;
        state.tokens -= charge;
        let input = (frame.metadata.frame_id, frame.metadata.pts_us);
        let job = Job {
            revision: direction.local_revision,
            pts_us: frame.metadata.pts_us,
            idr,
            request: state.request,
            admitted: Instant::now(),
            generation,
            reserved_bytes: charge,
            frame,
        };
        permit.send(job);
        self.foundation.record(Stage::Admitted);
        state.last_input = Some(input);
        if idr {
            state.need_idr = false;
        }
        Ok(())
    }

    pub(crate) fn take(&self, capacity: usize) -> Result<Option<VideoFrame>, Error> {
        let state = self.controls.try_lock().map_err(|_| FrameRefusal::Busy.error())?;
        if state.closed {
            return Err(FrameRefusal::HandleClosed.error());
        }
        if !state.direction.receive_enabled {
            return Err(FrameRefusal::NotEnabled.error());
        }
        self.foundation.take_for_revision(capacity, state.direction.peer_revision)
    }

    pub(crate) fn status(&self) -> Result<EncoderStatus, Error> {
        let state = self.controls.try_lock().map_err(|_| FrameRefusal::Busy.error())?;
        if state.closed {
            return Err(FrameRefusal::HandleClosed.error());
        }
        Ok(EncoderStatus {
            target_bps: if state.direction.send_enabled && self.foundation.try_available()? {
                self.target_bps(state.direction.max_rung)
            } else {
                0
            },
            request_revision: state.request,
            ack_revision: state.ack,
        })
    }

    fn target_bps(&self, max_rung: u32) -> u32 {
        let available = crate::factory::load_bps(&self.target)
            .saturating_sub(u64::from(super::pacing::VOICE_BPS));
        if available < 192_000 {
            return 0;
        }
        let ceiling = match max_rung {
            0 => 192_000,
            1 => 450_000,
            2 => 900_000,
            _ => 1_500_000,
        };
        u32::try_from(available).unwrap_or(1_500_000).clamp(192_000, ceiling)
    }

    pub(crate) fn close(&self) {
        self.feedback_active.store(false, Ordering::Relaxed);
        self.cancel.send_replace(true);
        if let Ok(mut state) = self.controls.lock() {
            state.closed = true;
        }
        for task in &self.tasks {
            task.abort();
        }
        let _ = self.foundation.reset_track();
    }
}

impl Drop for VideoTransport {
    fn drop(&mut self) {
        self.close();
    }
}

fn check_cadence(state: &mut Controls, frame: &VideoFrame) -> Result<(), Error> {
    if let Some((previous_id, previous_pts)) = state.last_input {
        let delta = frame
            .metadata
            .pts_us
            .checked_sub(previous_pts)
            .ok_or_else(|| FrameRefusal::InvalidFrame.error())?;
        if frame.metadata.frame_id <= previous_id || delta == 0 {
            return Err(FrameRefusal::InvalidFrame.error());
        }
        if delta < FRAME_MIN_US {
            state.request_idr();
            return Err(FrameRefusal::TooFast.error());
        }
        if delta >= KEYFRAME_GAP_US {
            state.request_idr();
        }
    }
    Ok(())
}

fn credit(state: &mut Controls, target_bps: u32) {
    let now = Instant::now();
    let elapsed = now.duration_since(state.credited_at).as_micros().min(3_000_000);
    let added = elapsed * u128::from(target_bps) / 8_000_000;
    state.tokens = state.tokens.saturating_add(u64::try_from(added).unwrap_or(73_000)).min(73_000);
    state.credited_at = now;
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, Error> {
    mutex.lock().map_err(|_| Error::Poisoned)
}
fn rejected() -> Error {
    Error::rejected("video frame not admitted")
}

pub(crate) fn codec() -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        payload_type: VIDEO_PAYLOAD,
        rtp_codec: RTCRtpCodec {
            mime_type: "video/H264".to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: "level-asymmetry-allowed=0;packetization-mode=1;profile-level-id=42e01f"
                .to_owned(),
            rtcp_feedback: vec![RTCPFeedback {
                typ: "nack".to_owned(),
                parameter: "pli".to_owned(),
            }],
        },
    }
}

async fn write_jobs(
    track: VideoTrack,
    mut jobs: mpsc::Receiver<Job>,
    controls: Arc<Mutex<Controls>>,
    foundation: VideoFoundation,
    mut cancel: watch::Receiver<bool>,
) {
    let mut payloader = rtp::codec::h264::H264Payloader::default();
    payloader.preserve_nalus = true;
    let mut packetizer = rtp::packetizer::new_packetizer(
        Instant::now(),
        1_162,
        VIDEO_PAYLOAD,
        track.ssrc,
        Box::new(payloader),
        Box::new(rtp::sequence::new_random_sequencer()),
        90_000,
    );
    loop {
        let job = tokio::select! {
            biased;
            _ = cancel.changed() => break,
            job = jobs.recv() => match job { Some(job) => job, None => break },
        };
        let Some(deadline) = job.admitted.checked_add(JOB_LIFETIME) else { break };
        let deadline = tokio::time::Instant::from_std(deadline);
        let written = tokio::select! {
            biased;
            _ = cancel.changed() => false,
            result = tokio::time::timeout_at(deadline,
                write_job(&track.local, &track.sender, &mut packetizer, &job, &controls, &foundation)) => {
                matches!(result, Ok(Ok(())))
            }
        };
        foundation.record(if written { Stage::Sent } else { Stage::SendFailed });
        if let Ok(mut state) = controls.lock() {
            if written && job.idr && state.direction.local_revision == job.revision {
                state.ack = state.ack.max(job.request);
            } else if !written {
                state.request_idr();
            }
        }
    }
}

async fn write_job(
    local: &TrackLocalStaticRTP,
    sender: &Arc<dyn RtpSender>,
    packetizer: &mut impl Packetizer,
    job: &Job,
    controls: &Mutex<Controls>,
    foundation: &VideoFoundation,
) -> Result<(), Error> {
    // This worker owns the bounded plaintext. Never seal under Controls or on the account actor.
    let sealed = foundation.seal_at(&job.frame, job.generation)?;
    let data = foundation.submit(&sealed, Bytes::copy_from_slice)?;
    // Return conservative escape headroom promptly. Steady-state metering charges
    // actual wire bytes, so the reservation itself cannot force a P-frame/IDR loop.
    let actual = u64::try_from(data.len()).map_err(|_| rejected())?;
    {
        let mut state = lock(controls)?;
        state.tokens =
            state.tokens.saturating_add(job.reserved_bytes.saturating_sub(actual)).min(73_000);
    }
    let parameters = sender.get_parameters().await?;
    let codec = parameters
        .rtp_parameters
        .codecs
        .iter()
        .find(|codec| {
            codec.rtp_codec.mime_type.eq_ignore_ascii_case("video/h264")
                && codec.rtp_codec.sdp_fmtp_line.contains("42e01f")
        })
        .ok_or_else(rejected)?;
    let mut packets = packetizer.packetize(Instant::now(), &data, 0)?;
    if packets.is_empty() || packets.len() > 128 {
        return Err(rejected());
    }
    let timestamp = u32::try_from((u128::from(job.pts_us) * 90 / 1_000) & u128::from(u32::MAX))
        .map_err(|_| rejected())?;
    for packet in &mut packets {
        packet.header.timestamp = timestamp;
        packet.header.payload_type = codec.payload_type;
    }
    for packet in packets {
        {
            let state = lock(controls)?;
            if state.closed
                || !state.direction.send_enabled
                || state.direction.local_revision != job.revision
            {
                return Err(rejected());
            }
            foundation.submit(&sealed, |_| ())?;
        }
        // The write future owns one already-admitted packet; epoch changes fence the next one.
        local.write_rtp(packet).await?;
        foundation.record(Stage::SentRtp);
    }
    Ok(())
}

async fn read_feedback(
    local: Arc<TrackLocalStaticRTP>,
    controls: Arc<Mutex<Controls>>,
    mut cancel: watch::Receiver<bool>,
) {
    loop {
        let event = tokio::select! {
            biased;
            _ = cancel.changed() => break,
            event = local.poll() => event,
        };
        match event {
            Some(TrackLocalEvent::OnRtcpPacket(packets)) if packets.iter().any(|packet| {
                packet.as_any().is::<rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication>()
            }) => { if let Ok(mut state) = controls.lock() { state.request_idr(); } }
            None => {
                tokio::select! {
                    biased;
                    _ = cancel.changed() => break,
                    () = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
            _ => {}
        }
    }
}
