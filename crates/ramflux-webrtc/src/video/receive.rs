// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One negotiated video SSRC, independent of the audio reader and its key-wait budget.
use super::diagnostics::Stage;
use super::{
    VideoFoundation,
    transport::{Controls, lock},
};
use rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};

pub(super) async fn run(
    mut tracks: mpsc::Receiver<Arc<dyn TrackRemote>>,
    foundation: VideoFoundation,
    controls: Arc<Mutex<Controls>>,
    mut cancel: watch::Receiver<bool>,
) {
    let mut current: Option<Arc<dyn TrackRemote>> = None;
    let mut admitted = None;
    let mut last_pli: Option<Instant> = None;
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if *cancel.borrow() {
            break;
        }
        if let Some(track) = current.clone() {
            tokio::select! {
                biased;
                _ = cancel.changed() => break,
                _ = tick.tick() => {
                    maintain(&track, &foundation, &controls, &mut admitted, &mut last_pli).await;
                }
                event = track.poll() => match event {
                    None | Some(TrackRemoteEvent::OnEnded) => {
                        let _ = foundation.release_receiver();
                        admitted = None;
                        current = None;
                    }
                    Some(TrackRemoteEvent::OnRtpPacket(packet)) => {
                        foundation.record(Stage::Received);
                        if !receive_enabled(&controls) {
                            foundation.record(Stage::Ignored);
                            continue;
                        }
                        let current_ssrc = foundation.status().ok().and_then(|status| status.receiver_ssrc);
                        if current_ssrc.is_none() && accepts(&track, packet.header.ssrc).await {
                            if foundation.admit_ssrc(packet.header.ssrc).is_err() { continue; }
                            admitted = Some(packet.header.ssrc);
                        }
                        if admitted == Some(packet.header.ssrc) {
                            let _ = foundation.push_rtp(&packet);
                        } else {
                            foundation.record(Stage::Ignored);
                        }
                    }
                    Some(_) => {}
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = cancel.changed() => break,
                track = tracks.recv() => match track {
                    Some(track) => current = Some(track),
                    None => break,
                }
            }
        }
    }
    let _ = foundation.release_receiver();
}

fn receive_enabled(controls: &Mutex<Controls>) -> bool {
    lock(controls).is_ok_and(|state| state.direction.receive_enabled)
}

async fn accepts(track: &Arc<dyn TrackRemote>, ssrc: u32) -> bool {
    let ssrcs = track.ssrcs().await;
    ssrcs.len() == 1
        && ssrcs.first() == Some(&ssrc)
        && track.codec(ssrc).await.is_some_and(|codec| {
            codec.mime_type.eq_ignore_ascii_case("video/h264")
                && codec.sdp_fmtp_line.contains("42e01f")
                && codec.sdp_fmtp_line.contains("packetization-mode=1")
        })
}

async fn maintain(
    track: &Arc<dyn TrackRemote>,
    foundation: &VideoFoundation,
    controls: &Mutex<Controls>,
    admitted: &mut Option<u32>,
    last_pli: &mut Option<Instant>,
) {
    if !receive_enabled(controls) {
        if admitted.take().is_some() {
            let _ = foundation.release_receiver();
        }
        return;
    }
    let Some(ssrc) = *admitted else { return };
    if foundation.status().is_ok_and(|status| status.waiting_for_idr)
        && last_pli.is_none_or(|last| last.elapsed() >= Duration::from_secs(1))
    {
        *last_pli = Some(Instant::now());
        let _ = tokio::time::timeout(
            Duration::from_millis(100),
            track.write_rtcp(vec![Box::new(PictureLossIndication {
                sender_ssrc: 0,
                media_ssrc: ssrc,
            })]),
        )
        .await;
    }
}
