// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Peer connection factory. Defaults omit GCC, the pacer and the TWCC sender, so
//! this module installs them explicitly and publishes the GCC target.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use async_trait::async_trait;
use rtc::interceptor::{
    BandwidthEstimator, EstimatorStats, Gcc, JitterBufferBuilder, PacketReport, Slot,
};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::interceptor_registry::{
    CongestionFeedback, Registry, configure_congestion_control, register_default_interceptors,
};
use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceTransportPolicy};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
use webrtc::media_stream::track_local::static_sample::TrackLocalStaticSample;
use webrtc::media_stream::track_remote::TrackRemote;
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCIceGatheringState,
    RTCPeerConnectionState,
};
use webrtc::rtp_transceiver::RtpSender;
use webrtc::runtime::{Runtime, default_runtime};

use zeroize::Zeroize;

use crate::audio::INITIAL_BITRATE;
use crate::error::Error;
use crate::ice::{ICE_DISCONNECT_GRACE, IceHealth, IceLink, LocalCandidate};

/// Opus payload type both sides register before negotiation.
pub const OPUS_PAYLOAD_TYPE: u8 = 111;
/// Voice GCC range, in bits per second. The pacer follows the same estimate.
const GCC_INITIAL: f64 = 32_000.0;
const GCC_MIN: f64 = 6_000.0;
const GCC_MAX: f64 = 64_000.0;

static RUNTIME: OnceLock<Arc<dyn Runtime>> = OnceLock::new();

/// TLS client configuration for `turns:` servers on the caller's crypto provider: the public
/// web PKI roots, each certificate checked against the host name of its URL.
fn turn_tls_config(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<rustls::ClientConfig>, Error> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map(|builder| Arc::new(builder.with_root_certificates(roots).with_no_client_auth()))
        .map_err(|error| Error::Detail(format!("turns TLS configuration: {error}")))
}

/// How to bind and which ICE servers to offer. Credentials are never logged.
pub struct TransportConfig {
    /// Offer a compatible H.264 track. Consent is enforced separately on the frame path.
    pub video: bool,
    /// Servers from `client::call::ice::ice_servers_from_turn`. Empty gathers direct candidates.
    pub ice_servers: Vec<rtc::peer_connection::transport::RTCIceServer>,
    /// Relay-only ICE policy. Set only from `calls.always_relay`. This crate does not read that setting.
    pub relay_only: bool,
    /// Local UDP addresses. Empty selects every interface plus loopback.
    pub bind: Vec<String>,
    /// Wake the signaling owner when a newly gathered candidate is queued, and when the ICE
    /// link becomes `disconnected` or `failed` (again once [`ICE_DISCONNECT_GRACE`] later).
    pub candidate_wake: Option<Arc<dyn Fn() + Send + Sync>>,
    /// The process TLS crypto provider, for `turns:` servers. `None` skips `turns:` URLs.
    pub tls_provider: Option<Arc<rustls::crypto::CryptoProvider>>,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            video: false,
            ice_servers: Vec::new(),
            relay_only: false,
            candidate_wake: None,
            tls_provider: None,
            bind: vec!["0.0.0.0:0".to_owned(), "127.0.0.1:0".to_owned()],
        }
    }
}

impl Drop for TransportConfig {
    fn drop(&mut self) {
        for server in &mut self.ice_servers {
            server.username.zeroize();
            server.credential.zeroize();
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
    pub candidate_rx: tokio::sync::mpsc::Receiver<LocalCandidate>,
    pub connection: Arc<Mutex<String>>,
    pub gathering: Arc<Mutex<String>>,
    pub ice: Arc<Mutex<String>>,
    pub ice_health: Arc<Mutex<IceHealth>>,
    pub target_bits: Arc<AtomicU64>,
    pub video: Option<crate::video::transport::VideoTrack>,
    pub video_rx: tokio::sync::mpsc::Receiver<Arc<dyn TrackRemote>>,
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
    stats: Arc<crate::stats::Stats>,
    candidate_wake: Option<Arc<dyn Fn() + Send + Sync>>,
    candidate_tx: tokio::sync::mpsc::Sender<LocalCandidate>,
    remote_tx: tokio::sync::mpsc::Sender<Arc<dyn TrackRemote>>,
    video_tx: tokio::sync::mpsc::Sender<Arc<dyn TrackRemote>>,
    connection: Arc<Mutex<String>>,
    gathering: Arc<Mutex<String>>,
    ice: Arc<Mutex<String>>,
    ice_health: Arc<Mutex<IceHealth>>,
}

impl Handler {
    /// Record the reduced ICE link and wake the signaling owner when recovery may be due.
    fn note_link(&self, state: webrtc::peer_connection::RTCIceConnectionState) {
        use webrtc::peer_connection::RTCIceConnectionState;
        let link = match state {
            RTCIceConnectionState::Connected | RTCIceConnectionState::Completed => {
                IceLink::Connected
            }
            RTCIceConnectionState::Disconnected => IceLink::Disconnected,
            RTCIceConnectionState::Failed => IceLink::Failed,
            _ => IceLink::Other,
        };
        let watched = {
            let mut health =
                self.ice_health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if health.link != link {
                health.link = link;
                health.since = std::time::Instant::now();
            }
            health.connected_once |= link == IceLink::Connected;
            health.connected_once && matches!(link, IceLink::Disconnected | IceLink::Failed)
        };
        if !watched {
            return;
        }
        let Some(wake) = self.candidate_wake.clone() else { return };
        wake();
        if link == IceLink::Disconnected
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            // One bounded timer per transition: the owner re-reads the link after the grace.
            drop(runtime.spawn(async move {
                let grace =
                    ICE_DISCONNECT_GRACE.saturating_add(std::time::Duration::from_millis(100));
                tokio::time::sleep(grace).await;
                wake();
            }));
        }
    }
}

#[async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_candidate(&self, event: webrtc::peer_connection::RTCPeerConnectionIceEvent) {
        let Ok(init) = event.candidate.to_json() else { return };
        let candidate = init.candidate;
        if candidate.is_empty() || candidate.len() > 512 {
            return;
        }
        if self
            .candidate_tx
            .try_send(LocalCandidate {
                mid: init.sdp_mid.unwrap_or_default(),
                mline_index: u32::from(init.sdp_mline_index.unwrap_or(0)),
                candidate,
            })
            .is_ok()
        {
            self.stats.startup.record(crate::StartupStage::LocalCandidate);
            if let Some(wake) = &self.candidate_wake {
                wake();
            }
        }
    }

    async fn on_ice_connection_state_change(
        &self,
        state: webrtc::peer_connection::RTCIceConnectionState,
    ) {
        use webrtc::peer_connection::RTCIceConnectionState;
        match state {
            RTCIceConnectionState::Checking => {
                self.stats.startup.record(crate::StartupStage::IceChecking);
            }
            RTCIceConnectionState::Connected | RTCIceConnectionState::Completed => {
                self.stats.startup.record(crate::StartupStage::IceConnected);
            }
            _ => {}
        }
        if let Ok(mut slot) = self.ice.lock() {
            *slot = state.to_string();
        }
        self.note_link(state);
    }

    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if let Ok(mut slot) = self.gathering.lock() {
            *slot = state.to_string();
        }
        if state == RTCIceGatheringState::Complete {
            self.stats.startup.record(crate::StartupStage::GatherComplete);
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        if state == RTCPeerConnectionState::Connected {
            self.stats.startup.record(crate::StartupStage::Connected);
        }
        if let Ok(mut slot) = self.connection.lock() {
            *slot = state.to_string();
        }
        tracing::debug!(state = %state, "voice peer connection state");
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        if track.kind().await == RtpCodecKind::Video {
            let _ = self.video_tx.try_send(track);
        } else {
            let _ = self.remote_tx.try_send(track);
        }
    }
}

/// Builds one audio peer connection with GCC, TWCC and the pacer.
///
/// # Errors
/// The runtime, the media engine, or the peer connection failed to start.
pub(crate) async fn build(
    config: &TransportConfig,
    stats: Arc<crate::stats::Stats>,
) -> Result<Built, Error> {
    let runtime = shared_runtime()?;
    if let Err(error) = crate::media_task::admit_reactor(&runtime).await {
        tracing::error!(target: "rf_diag", kind = "voice_startup", stage = "reactor_failed", reason_code = "media_reactor_unavailable");
        return Err(error);
    }
    stats.startup.record(crate::StartupStage::Build);
    let video_feedback = Arc::new(AtomicBool::new(false));
    let (media, registry, target_bits) =
        configured_media(config.video, Arc::clone(&video_feedback), Arc::clone(&stats))?;
    let codec = opus_codec();
    let policy =
        if config.relay_only { RTCIceTransportPolicy::Relay } else { RTCIceTransportPolicy::All };
    let servers = config.ice_servers.clone();
    let configuration = RTCConfigurationBuilder::new()
        .with_ice_servers(servers)
        .with_ice_transport_policy(policy)
        .build();
    let (candidate_tx, candidate_rx) = tokio::sync::mpsc::channel(32);
    let (remote_tx, remote_rx) = tokio::sync::mpsc::channel(4);
    let (video_tx, video_rx) = tokio::sync::mpsc::channel(1);
    let connection = Arc::new(Mutex::new("new".to_owned()));
    let gathering = Arc::new(Mutex::new("new".to_owned()));
    let ice_state = Arc::new(Mutex::new("new".to_owned()));
    let ice_health = Arc::new(Mutex::new(IceHealth::new()));
    let handler = Arc::new(Handler {
        stats,
        candidate_wake: config.candidate_wake.clone(),
        candidate_tx,
        remote_tx,
        video_tx,
        connection: Arc::clone(&connection),
        gathering: Arc::clone(&gathering),
        ice: Arc::clone(&ice_state),
        ice_health: Arc::clone(&ice_health),
    });
    let binds = if config.bind.is_empty() {
        TransportConfig::default().bind.clone()
    } else {
        config.bind.clone()
    };
    // A restart replaces the sockets and drops the candidates that named them, so a call
    // moves onto the interfaces that exist now (VPN switched, Wi-Fi to cellular). Without
    // this the restarted generation checks over the dead sockets and never connects.
    let settings =
        SettingEngineBuilder::new().with_discard_local_candidates_during_ice_restart(true).build();
    let mut builder = PeerConnectionBuilder::new()
        .with_configuration(configuration)
        .with_setting_engine(settings)
        .with_media_engine(media)
        .with_interceptor_registry(registry)
        .with_handler(handler)
        .with_runtime(Arc::clone(&runtime))
        .with_dedicated_reactor_pool_size(crate::media_task::REACTOR_THREADS)
        .with_udp_addrs(binds);
    if let Some(provider) = &config.tls_provider {
        builder = builder.with_turn_tls_config(turn_tls_config(Arc::clone(provider))?);
    }
    let peer = Box::pin(builder.build()).await?;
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
    let video = build_video(&peer, config.video, video_feedback).await?;
    Ok(Built {
        peer,
        local,
        sender,
        ssrc,
        remote_rx,
        candidate_rx,
        connection,
        gathering,
        ice: ice_state,
        ice_health,
        target_bits,
        video,
        video_rx,
    })
}

async fn build_video(
    peer: &Arc<dyn PeerConnection>,
    enabled: bool,
    feedback_active: Arc<AtomicBool>,
) -> Result<Option<crate::video::transport::VideoTrack>, Error> {
    let video = if enabled {
        let video_ssrc = fresh_ssrc()?;
        let track = Arc::new(TrackLocalStaticRTP::new(MediaStreamTrack::new(
            "rf-video-stream".to_owned(),
            "rf-video-track".to_owned(),
            "rf-video".to_owned(),
            RtpCodecKind::Video,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(video_ssrc),
                    ..Default::default()
                },
                codec: crate::video::transport::codec().rtp_codec,
                ..Default::default()
            }],
        )));
        let video_sender = peer.add_track(Arc::clone(&track) as Arc<dyn TrackLocal>).await?;
        Some(crate::video::transport::VideoTrack {
            local: track,
            sender: video_sender,
            ssrc: video_ssrc,
            feedback_active,
        })
    } else {
        None
    };
    Ok(video)
}

fn configured_media(
    video: bool,
    feedback_active: Arc<AtomicBool>,
    stats: Arc<crate::stats::Stats>,
) -> Result<(MediaEngine, Registry, Arc<AtomicU64>), Error> {
    let mut media = MediaEngine::default();
    let codec = opus_codec();
    media.register_codec(codec.clone(), RtpCodecKind::Audio)?;
    if video {
        media.register_codec(crate::video::transport::codec(), RtpCodecKind::Video)?;
    }
    let registry = register_default_interceptors(Registry::new(), &mut media)?;
    let (initial, min, max) =
        if video { (546_000.0, GCC_MIN, 1_596_000.0) } else { (GCC_INITIAL, GCC_MIN, GCC_MAX) };
    let target_bits = Arc::new(AtomicU64::new(f64::to_bits(initial)));
    let estimator =
        SharedGcc { inner: Gcc::new(initial, min, max), target: Arc::clone(&target_bits) };
    let registry =
        configure_congestion_control(registry, estimator, CongestionFeedback::Twcc, &mut media)?;
    let registry = registry.with(
        Slot::JitterBuffer,
        crate::jitter_accounting::JitterAccounting {
            inner: JitterBufferBuilder::new().build(),
            stats,
        },
    );
    let registry = if video {
        registry.with(Slot::Pacer, crate::video::pacing::MediaPacer::new()).with(
            Slot::from(100_000),
            crate::video::feedback::KeyframeFeedback::new(feedback_active),
        )
    } else {
        registry
    };
    Ok((media, registry, target_bits))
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

pub(crate) fn shared_runtime() -> Result<Arc<dyn Runtime>, Error> {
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
