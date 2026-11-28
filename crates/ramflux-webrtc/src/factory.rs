// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Peer connection factory. Defaults omit GCC, the pacer and the TWCC sender, so
//! this module installs them explicitly and publishes the GCC target.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use async_trait::async_trait;
use rtc::interceptor::{
    BandwidthEstimator, EstimatorStats, Gcc, JitterBufferBuilder, PacketReport, Slot,
};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::interceptor_registry::{
    CongestionFeedback, Registry, configure_congestion_control, register_default_interceptors,
};
use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::peer_connection::transport::RTCIceServer;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_local::static_sample::TrackLocalStaticSample;
use webrtc::media_stream::track_remote::TrackRemote;
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCIceGatheringState,
    RTCPeerConnectionState,
};
use webrtc::rtp_transceiver::RtpSender;
use webrtc::runtime::{Runtime, default_runtime};

use crate::audio::INITIAL_BITRATE;
use crate::error::Error;

/// Opus payload type both sides register before negotiation.
pub const OPUS_PAYLOAD_TYPE: u8 = 111;
/// Voice GCC range, in bits per second. The pacer follows the same estimate.
const GCC_INITIAL: f64 = 32_000.0;
const GCC_MIN: f64 = 6_000.0;
const GCC_MAX: f64 = 64_000.0;

static RUNTIME: OnceLock<Arc<dyn Runtime>> = OnceLock::new();

/// How to bind and which ICE servers to offer. Credentials are never logged.
pub struct TransportConfig {
    /// `STUN` or `TURN` URLs. Empty means host candidates only.
    pub ice_urls: Vec<String>,
    /// TURN username. Empty when the server does not need one.
    pub ice_username: String,
    /// TURN credential. Empty when the server does not need one.
    pub ice_credential: String,
    /// Local UDP addresses. Empty selects every interface plus loopback.
    pub bind: Vec<String>,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            ice_urls: Vec::new(),
            ice_username: String::new(),
            ice_credential: String::new(),
            bind: vec!["0.0.0.0:0".to_owned(), "127.0.0.1:0".to_owned()],
        }
    }
}

/// A built peer connection and the pieces the voice session drives.
pub struct Built {
    pub peer: Arc<dyn PeerConnection>,
    pub local: Arc<TrackLocalStaticSample>,
    pub sender: Arc<dyn RtpSender>,
    pub ssrc: u32,
    pub remote_rx: tokio::sync::mpsc::Receiver<Arc<dyn TrackRemote>>,
    pub gather_rx: tokio::sync::mpsc::Receiver<()>,
    pub connection: Arc<Mutex<String>>,
    pub gathering: Arc<Mutex<String>>,
    pub target_bits: Arc<AtomicU64>,
}

struct SharedGcc {
    inner: Gcc,
    target: Arc<AtomicU64>,
}

impl SharedGcc {
    fn publish(&self) {
        store_rate(&self.target, self.inner.target_bitrate());
    }
}

impl BandwidthEstimator for SharedGcc {
    fn on_reports(&mut self, now: Instant, reports: &[PacketReport]) {
        self.inner.on_reports(now, reports);
    }

    fn target_bitrate(&self) -> f64 {
        let rate = self.inner.target_bitrate();
        store_rate(&self.target, rate);
        rate
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.inner.handle_timeout(now);
        self.publish();
    }

    fn poll_timeout(&self) -> Option<Instant> {
        self.inner.poll_timeout()
    }

    fn stats(&self) -> EstimatorStats {
        self.inner.stats()
    }
}

struct Handler {
    gather_tx: tokio::sync::mpsc::Sender<()>,
    remote_tx: tokio::sync::mpsc::Sender<Arc<dyn TrackRemote>>,
    connection: Arc<Mutex<String>>,
    gathering: Arc<Mutex<String>>,
}

#[async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if let Ok(mut slot) = self.gathering.lock() {
            *slot = state.to_string();
        }
        if state == RTCIceGatheringState::Complete {
            let _ = self.gather_tx.try_send(());
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        if let Ok(mut slot) = self.connection.lock() {
            *slot = state.to_string();
        }
        tracing::debug!(state = %state, "voice peer connection state");
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        let _ = self.remote_tx.try_send(track);
    }
}

/// Builds one audio peer connection with GCC, TWCC and the pacer.
///
/// # Errors
/// The runtime, the media engine, or the peer connection failed to start.
pub async fn build(config: &TransportConfig) -> Result<Built, Error> {
    let runtime = shared_runtime()?;
    let mut media = MediaEngine::default();
    let codec = opus_codec();
    media.register_codec(codec.clone(), RtpCodecKind::Audio)?;
    let registry = register_default_interceptors(Registry::new(), &mut media)?;
    let target_bits = Arc::new(AtomicU64::new(f64::to_bits(GCC_INITIAL)));
    let estimator = SharedGcc {
        inner: Gcc::new(GCC_INITIAL, GCC_MIN, GCC_MAX),
        target: Arc::clone(&target_bits),
    };
    let registry =
        configure_congestion_control(registry, estimator, CongestionFeedback::Twcc, &mut media)?;
    let registry = registry.with(Slot::JitterBuffer, JitterBufferBuilder::new().build());
    let configuration =
        RTCConfigurationBuilder::new().with_ice_servers(ice_servers(config)).build();
    let (gather_tx, gather_rx) = tokio::sync::mpsc::channel(1);
    let (remote_tx, remote_rx) = tokio::sync::mpsc::channel(4);
    let connection = Arc::new(Mutex::new("new".to_owned()));
    let gathering = Arc::new(Mutex::new("new".to_owned()));
    let handler = Arc::new(Handler {
        gather_tx,
        remote_tx,
        connection: Arc::clone(&connection),
        gathering: Arc::clone(&gathering),
    });
    let binds =
        if config.bind.is_empty() { TransportConfig::default().bind } else { config.bind.clone() };
    let peer = Box::pin(
        PeerConnectionBuilder::new()
            .with_configuration(configuration)
            .with_media_engine(media)
            .with_interceptor_registry(registry)
            .with_handler(handler)
            .with_runtime(Arc::clone(&runtime))
            .with_udp_addrs(binds)
            .build(),
    )
    .await?;
    let peer: Arc<dyn PeerConnection> = Arc::new(peer);
    let ssrc = fresh_ssrc()?;
    let local = Arc::new(TrackLocalStaticSample::new(
        Instant::now(),
        MediaStreamTrack::new(
            "rf-voice-stream".to_owned(),
            "rf-voice-track".to_owned(),
            "rf-voice".to_owned(),
            RtpCodecKind::Audio,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: codec.rtp_codec.clone(),
                ..Default::default()
            }],
        ),
    )?);
    let sender = peer.add_track(Arc::clone(&local) as Arc<dyn TrackLocal>).await?;
    Ok(Built {
        peer,
        local,
        sender,
        ssrc,
        remote_rx,
        gather_rx,
        connection,
        gathering,
        target_bits,
    })
}

fn opus_codec() -> RTCRtpCodecParameters {
    // RFC 7587: the rtpmap channel count is 2 even when the packets are mono.
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: "audio/opus".to_owned(),
            clock_rate: 48_000,
            channels: 2,
            sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
            rtcp_feedback: Vec::new(),
        },
        payload_type: OPUS_PAYLOAD_TYPE,
    }
}

fn ice_servers(config: &TransportConfig) -> Vec<RTCIceServer> {
    if config.ice_urls.is_empty() {
        return Vec::new();
    }
    vec![RTCIceServer {
        urls: config.ice_urls.clone(),
        username: config.ice_username.clone(),
        credential: config.ice_credential.clone(),
    }]
}

fn shared_runtime() -> Result<Arc<dyn Runtime>, Error> {
    if let Some(existing) = RUNTIME.get() {
        return Ok(Arc::clone(existing));
    }
    let created =
        default_runtime().ok_or_else(|| Error::rejected("webrtc runtime is unavailable"))?;
    let _ = RUNTIME.set(Arc::clone(&created));
    Ok(RUNTIME.get().map_or(created, Arc::clone))
}

fn fresh_ssrc() -> Result<u32, Error> {
    let mut bytes = [0_u8; 4];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    let ssrc = u32::from_ne_bytes(bytes);
    Ok(if ssrc == 0 { 1 } else { ssrc })
}

fn store_rate(target: &AtomicU64, rate: f64) {
    if rate.is_finite() && rate > 0.0 {
        target.store(rate.to_bits(), Ordering::Relaxed);
    }
}

/// The published GCC target, in bits per second.
pub(crate) fn load_bps(target: &AtomicU64) -> u64 {
    rate_to_bps(f64::from_bits(target.load(Ordering::Relaxed)))
}

fn rate_to_bps(rate: f64) -> u64 {
    if !rate.is_finite() || rate <= 0.0 {
        return u64::try_from(INITIAL_BITRATE).unwrap_or(32_000);
    }
    let capped = if rate > 4_000_000_000.0 { 4_000_000_000.0 } else { rate };
    // `capped` is finite and inside `0..=4e9`, which fits `u64`.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        capped.round() as u64
    }
}
