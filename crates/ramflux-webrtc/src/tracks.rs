// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Opus samples on a local static track, and the remote track reader.
//! `SFrame` is applied to the encoded packet before `write_sample`. The jitter
//! buffer reorders RTP before this reader sees it.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rtc::media::Sample;
use tokio::sync::{mpsc, watch};
use webrtc::media_stream::track_local::static_sample::TrackLocalStaticSample;
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::rtp_transceiver::RtpSender;

use crate::audio::{Decoder, FRAME_SAMPLES, PcmFrame};
use crate::crypto::{FrameCrypto, Opened};
use crate::error::Error;
use crate::factory::OPUS_PAYLOAD_TYPE;
use crate::stats::Stats;

const FRAME: Duration = Duration::from_millis(20);
/// A sequence jump larger than this is a restart, not a gap to conceal.
const MAX_CONCEAL_GAP: u16 = 64;

/// Writes one already-sealed frame as an Opus sample.
///
/// # Errors
/// The sender has no negotiated codec, or the track rejected the sample.
pub async fn write_sealed(
    local: &TrackLocalStaticSample,
    sender: &Arc<dyn RtpSender>,
    ssrc: u32,
    frame: &[u8],
) -> Result<(), Error> {
    let payload_type = negotiated_payload_type(sender).await?;
    local
        .sample_writer(ssrc, payload_type)
        .write_sample(&Sample {
            data: Bytes::copy_from_slice(frame),
            duration: FRAME,
            ..Sample::new(Instant::now())
        })
        .await?;
    Ok(())
}

async fn negotiated_payload_type(sender: &Arc<dyn RtpSender>) -> Result<u8, Error> {
    let parameters = sender.get_parameters().await?;
    Ok(parameters
        .rtp_parameters
        .codecs
        .first()
        .map_or(OPUS_PAYLOAD_TYPE, |codec| codec.payload_type))
}

/// What the remote reader needs. The queues are bounded by their constructors.
pub struct RemoteReader {
    pub tracks: mpsc::Receiver<Arc<dyn TrackRemote>>,
    pub crypto: Arc<Mutex<FrameCrypto>>,
    pub decoder: Arc<Mutex<Decoder>>,
    pub pcm: mpsc::Sender<PcmFrame>,
    pub stats: Arc<Stats>,
    pub cancel: watch::Receiver<bool>,
}

/// Reads remote Opus until cancelled or the track ends.
pub async fn read_remote(mut reader: RemoteReader) {
    let mut current: Option<Arc<dyn TrackRemote>> = None;
    let mut last_seq: Option<u16> = None;
    loop {
        if cancel_is_set(&reader.cancel) {
            break;
        }
        if let Some(track) = current.clone() {
            tokio::select! {
                biased;
                changed = reader.cancel.changed() => {
                    if changed.is_err() || cancel_is_set(&reader.cancel) {
                        break;
                    }
                }
                event = track.poll() => match event {
                    None => current = None,
                    Some(TrackRemoteEvent::OnRtpPacket(packet)) => {
                        note_gap(packet.header.sequence_number, &mut last_seq, &reader);
                        deliver(&packet.payload, &reader);
                    }
                    Some(_) => {}
                },
            }
        } else {
            tokio::select! {
                biased;
                changed = reader.cancel.changed() => {
                    if changed.is_err() || cancel_is_set(&reader.cancel) {
                        break;
                    }
                }
                incoming = reader.tracks.recv() => match incoming {
                    Some(track) => current = Some(track),
                    None => break,
                },
            }
        }
    }
}

fn cancel_is_set(cancel: &watch::Receiver<bool>) -> bool {
    *cancel.borrow()
}

fn note_gap(seq: u16, last_seq: &mut Option<u16>, reader: &RemoteReader) {
    if let Some(prev) = *last_seq {
        let gap = seq.wrapping_sub(prev);
        if gap > 1
            && gap <= MAX_CONCEAL_GAP
            && let Ok(mut decoder) = reader.decoder.lock()
            && decoder.conceal().is_ok()
        {
            Stats::add(&reader.stats.concealed);
        }
    }
    *last_seq = Some(seq);
}

fn deliver(payload: &[u8], reader: &RemoteReader) {
    let opened = match reader.crypto.lock() {
        Ok(mut crypto) => crypto.open(payload),
        Err(_) => return,
    };
    match opened {
        Opened::UnknownKid => Stats::add(&reader.stats.unknown_kid),
        Opened::Replay => Stats::add(&reader.stats.replay_rejected),
        Opened::Auth => Stats::add(&reader.stats.auth_failed),
        Opened::Audio(opus) => {
            Stats::add(&reader.stats.authenticated);
            Stats::add(&reader.stats.decrypted);
            let Ok(mut decoder) = reader.decoder.lock() else {
                return;
            };
            let Ok(frame) = decoder.decode(&opus) else {
                Stats::add(&reader.stats.auth_failed);
                return;
            };
            drop(decoder);
            Stats::add(&reader.stats.decoded);
            if reader.pcm.try_send(frame).is_err() {
                Stats::add(&reader.stats.overflow);
            }
        }
    }
}

/// Native `s16` bytes into one frame.
///
/// # Errors
/// The buffer is not exactly one 20 ms frame.
pub fn pcm_from_bytes(bytes: &[u8]) -> Result<PcmFrame, Error> {
    if bytes.len() != FRAME_SAMPLES * 2 {
        return Err(Error::rejected("pcm frame must be 960 native s16 samples"));
    }
    let mut frame = [0_i16; FRAME_SAMPLES];
    for (index, sample) in frame.iter_mut().enumerate() {
        let start = index * 2;
        let Some(pair) = bytes.get(start..start + 2) else {
            return Err(Error::rejected("pcm frame is short"));
        };
        let Some(bytes) = pair.try_into().ok() else {
            return Err(Error::rejected("pcm frame is short"));
        };
        *sample = i16::from_ne_bytes(bytes);
    }
    Ok(frame)
}

/// One frame as native `s16` bytes.
#[must_use]
pub fn pcm_to_bytes(frame: &PcmFrame) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(FRAME_SAMPLES * 2);
    for sample in frame {
        bytes.extend_from_slice(&sample.to_ne_bytes());
    }
    bytes
}
