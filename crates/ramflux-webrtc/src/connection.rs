// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One voice peer connection: offer/answer, sealed Opus, and a bounded shutdown.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rtc::peer_connection::sdp::{RTCSdpType, RTCSessionDescription};
use rtc::peer_connection::transport::RTCIceCandidateInit;
use rtc::statistics::report::RTCStatsReportEntry;
use tokio::sync::{Notify, mpsc, watch};
use webrtc::peer_connection::{PeerConnection, StatsSelector};

use crate::audio::{Decoder, Encoder, PcmFrame, encoder_bitrate};
use crate::crypto::{CallMaterial, FrameCrypto, MAX_FRAME};
use crate::error::Error;
use crate::factory::{TransportConfig, build, load_bps};
use crate::ice::{CandidateType, IceHealth, LocalCandidate, SelectedPair};
use crate::stats::{Counters, Meters, Stats};
use crate::tracks::{self, RemoteReader};

const CLOSE_WAIT: Duration = Duration::from_secs(2);
const PCM_QUEUE: usize = 32;
/// Largest SDP this entry will accept.
pub const MAX_SDP: usize = 64 * 1024;
/// How long the first description waits for gathering to finish before it is produced. Local
/// host candidates appear within 2 ms of the description in the retained r8b timing logs
/// (`local_description` to `gather_complete`); 100 ms is fifty times that. Candidates that miss
/// the bound are trickled as before, so the bound only trades latency for fewer controls.
const GATHER_WAIT: Duration = Duration::from_millis(100);
const GATHER_POLL: Duration = Duration::from_millis(2);
/// Embedded candidates are dropped, and trickled instead, when the SDP would exceed this.
/// The call control body budget is 16 KiB for the JSON-escaped SDP plus the envelope.
const EMBED_SDP_MAX: usize = 8 * 1024;
/// The longest candidate line the trickle path forwards (`factory.rs` `on_ice_candidate`).
const CANDIDATE_MAX: usize = 512;

/// Which description a caller is applying.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptionKind {
    /// The caller's offer.
    Offer,
    /// The answerer's answer.
    Answer,
}

/// An SDP description. It may contain host addresses. Callers must not log it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionDescription {
    /// `"offer"` or `"answer"`.
    pub sdp_type: String,
    /// The SDP text.
    pub sdp: String,
}

/// Connection and gathering names, plus the frame counters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportStatus {
    /// Peer connection state.
    pub connection: String,
    /// ICE gathering state.
    pub gathering: String,
    /// ICE connection state. Not a candidate address.
    pub ice: String,
    /// Decoded frames still waiting for the PCM consumer.
    pub pcm_queued: usize,
    /// Frame counters, including the last ICE RTT and loss sample.
    pub counters: Counters,
    /// Candidate types of the selected pair at the last meter refresh. `None` before ICE
    /// selects a pair.
    pub selected: Option<SelectedPair>,
}

enum Role {
    Offerer,
    Answerer,
}

struct Inner {
    peer: Arc<dyn PeerConnection>,
    local: Arc<webrtc::media_stream::track_local::static_sample::TrackLocalStaticSample>,
    sender: Arc<dyn webrtc::rtp_transceiver::RtpSender>,
    ssrc: u32,
    crypto: Arc<Mutex<FrameCrypto>>,
    video_crypto: Arc<Mutex<crate::video::VideoState>>,
    video: Option<crate::video::transport::VideoTransport>,
    encoder: Mutex<Encoder>,
    connection: Arc<Mutex<String>>,
    gathering: Arc<Mutex<String>>,
    ice: Arc<Mutex<String>>,
    ice_health: Arc<Mutex<IceHealth>>,
    candidates: Mutex<mpsc::Receiver<LocalCandidate>>,
    rtt_ms: AtomicU64,
    lost: AtomicU64,
    rtp_received: AtomicU64,
    selected: Mutex<Option<SelectedPair>>,
    muted: AtomicBool,
    mute_reset: AtomicBool,
    target_bits: Arc<std::sync::atomic::AtomicU64>,
    stats: Arc<Stats>,
    pcm: Mutex<mpsc::Receiver<PcmFrame>>,
    pcm_ready: Arc<Notify>,
    last_frame: Mutex<Vec<u8>>,
    cancel: watch::Sender<bool>,
    reader: Mutex<Option<crate::MediaTask>>,
    role: Role,
    send_kid: AtomicU64,
    epoch: AtomicU64,
    key_updates: watch::Sender<u64>,
    /// Candidates already carried by the first local SDP; the trickle queue skips them.
    embedded: Mutex<HashSet<String>>,
}

/// One encrypted Opus peer connection.
#[derive(Clone)]
pub struct VoiceTransport {
    inner: Arc<Inner>,
}

impl VoiceTransport {
    /// Video capability sharing the call's epoch owner, with a separate data mutex.
    #[must_use]
    pub fn video_foundation(&self) -> crate::video::VideoFoundation {
        crate::video::VideoFoundation::new(Arc::clone(&self.inner.video_crypto))
    }

    /// Installs the signed call's directional video consent. No host frame can grant consent.
    /// # Errors
    /// Video is unavailable or the owner has retired.
    pub fn configure_video(&self, direction: crate::video::VideoDirection) -> Result<(), Error> {
        self.ensure_media_active()?;
        self.inner
            .video
            .as_ref()
            .ok_or_else(|| Error::rejected("video not offered"))?
            .configure(direction)
    }

    /// Moves one encoded AU into a bounded asynchronous sender; its worker seals it.
    /// # Errors
    /// Consent, metadata, queue, bitrate or profile admission failed.
    pub fn submit_video(&self, frame: crate::video::VideoFrame) -> Result<(), Error> {
        self.ensure_media_active()?;
        self.inner.video.as_ref().ok_or_else(|| Error::rejected("video not offered"))?.submit(frame)
    }

    /// Takes authenticated remote AVCC, preserving a frame when the caller's buffer is short.
    /// # Errors
    /// Media is retired, the output buffer is too small, or the video mutex is poisoned.
    pub fn take_video(&self, capacity: usize) -> Result<Option<crate::video::VideoFrame>, Error> {
        self.ensure_media_active()?;
        match &self.inner.video {
            Some(video) => video.take(capacity),
            None => Ok(None),
        }
    }

    /// Bounded encoder target and the PLI request/IDR acknowledgement revisions.
    /// # Errors
    /// The video mutex is poisoned.
    pub fn video_status(&self) -> Result<crate::video::EncoderStatus, Error> {
        self.inner.video.as_ref().map_or_else(
            || Ok(crate::video::EncoderStatus::default()),
            crate::video::transport::VideoTransport::status,
        )
    }

    /// Creates the offerer and returns its initial SDP.
    ///
    /// # Errors
    /// See [`Self::answer`].
    pub async fn offer(
        material: &CallMaterial,
        config: &TransportConfig,
    ) -> Result<(Self, SessionDescription), Error> {
        let transport = Box::pin(Self::start(material, config, Role::Offerer)).await?;
        let description = transport.first_description(DescriptionKind::Offer).await?;
        Ok((transport, description))
    }

    /// Accepts an offer and returns the initial answer.
    ///
    /// # Errors
    /// The keys, the peer connection, or the SDP failed.
    pub async fn answer(
        material: &CallMaterial,
        config: &TransportConfig,
        offer: &str,
    ) -> Result<(Self, SessionDescription), Error> {
        let transport = Box::pin(Self::start(material, config, Role::Answerer)).await?;
        transport.set_remote(DescriptionKind::Offer, offer).await?;
        let description = transport.first_description(DescriptionKind::Answer).await?;
        Ok((transport, description))
    }

    /// Applies the remote answer. Only the offerer does this.
    ///
    /// # Errors
    /// This transport did not create the offer, or the SDP was rejected.
    pub async fn complete(&self, answer: &str) -> Result<(), Error> {
        if !matches!(self.inner.role, Role::Offerer) {
            return Err(Error::rejected("only the offerer applies an answer"));
        }
        self.set_remote(DescriptionKind::Answer, answer).await
    }

    /// Encodes, seals and sends one 20 ms frame.
    ///
    /// # Errors
    /// The frame, the codec, or the track failed.
    pub async fn push_pcm(&self, frame: &PcmFrame) -> Result<Counters, Error> {
        self.ensure_media_active()?;
        let target = load_bps(&self.inner.target_bits);
        let opus = {
            let mut encoder = lock(&self.inner.encoder)?;
            encoder.set_target_bps(encoder_bitrate(target))?;
            if self.inner.muted.load(Ordering::SeqCst)
                && !self.inner.mute_reset.swap(true, Ordering::SeqCst)
            {
                encoder.reset()?;
            }
            let silence = [0_i16; crate::audio::FRAME_SAMPLES];
            let source = if self.inner.muted.load(Ordering::SeqCst) { &silence } else { frame };
            encoder.encode(source)?
        };
        Stats::add(&self.inner.stats.encoded);
        let sealed = {
            let mut crypto = lock(&self.inner.crypto)?;
            crypto.seal(&opus)?
        };
        Stats::add(&self.inner.stats.sealed);
        self.send_frame(&sealed).await?;
        Ok(self.counters())
    }

    /// Sends an already sealed frame. Used to replay or tamper a captured frame.
    ///
    /// # Errors
    /// The frame is empty or too large, or the track rejected it.
    pub async fn push_frame(&self, frame: &[u8]) -> Result<Counters, Error> {
        if frame.is_empty() || frame.len() > MAX_FRAME {
            return Err(Error::rejected("sealed frame length"));
        }
        self.send_frame(frame).await?;
        Ok(self.counters())
    }

    /// The next decoded frame, if one is queued.
    ///
    /// # Errors
    /// The receive queue lock is poisoned.
    pub fn take_pcm(&self) -> Result<Option<PcmFrame>, Error> {
        self.ensure_media_active()?;
        let mut queue = lock(&self.inner.pcm)?;
        match queue.try_recv() {
            Ok(frame) => Ok(Some(frame)),
            Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                Ok(None)
            }
        }
    }

    /// Wait for decoded PCM without polling or holding a lock across an await.
    ///
    /// # Errors
    /// The receive queue is poisoned or the media authority was retired.
    pub async fn next_pcm(&self) -> Result<PcmFrame, Error> {
        loop {
            let ready = self.inner.pcm_ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            if let Some(frame) = self.take_pcm()? {
                return Ok(frame);
            }
            ready.await;
        }
    }

    /// Counters and connection names.
    ///
    /// # Errors
    /// A state lock is poisoned.
    pub fn status(&self) -> Result<TransportStatus, Error> {
        Ok(TransportStatus {
            connection: lock(&self.inner.connection)?.clone(),
            gathering: lock(&self.inner.gathering)?.clone(),
            ice: lock(&self.inner.ice)?.clone(),
            pcm_queued: lock(&self.inner.pcm)?.len(),
            counters: self.counters(),
            selected: *lock(&self.inner.selected)?,
        })
    }

    /// The local ICE link and when it last changed. Call recovery reads this.
    ///
    /// # Errors
    /// The state lock is poisoned.
    pub fn ice_health(&self) -> Result<IceHealth, Error> {
        Ok(*lock(&self.inner.ice_health)?)
    }

    /// The next local trickle candidate, if one is queued.
    ///
    /// # Errors
    /// The candidate queue lock is poisoned.
    pub fn take_local_candidate(&self) -> Result<Option<LocalCandidate>, Error> {
        let mut queue = lock(&self.inner.candidates)?;
        loop {
            match queue.try_recv() {
                Ok(candidate) => {
                    if lock(&self.inner.embedded)?.contains(&candidate_key(&candidate.candidate)) {
                        continue;
                    }
                    return Ok(Some(candidate));
                }
                Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                    return Ok(None);
                }
            }
        }
    }

    /// Adds one remote trickle candidate. An empty line is end-of-candidates.
    ///
    /// # Errors
    /// The peer connection rejected the candidate.
    pub async fn add_remote_candidate(
        &self,
        mid: &str,
        mline_index: u32,
        candidate: &str,
    ) -> Result<(), Error> {
        if candidate.is_empty() {
            return Ok(());
        }
        let Some(index) = u16::try_from(mline_index).ok() else {
            return Err(Error::rejected("mline"));
        };
        self.inner
            .peer
            .add_ice_candidate(RTCIceCandidateInit {
                candidate: candidate.to_owned(),
                sdp_mid: Some(mid.to_owned()),
                sdp_mline_index: Some(index),
                username_fragment: None,
                url: None,
            })
            .await?;
        self.inner.stats.startup.record(crate::StartupStage::RemoteCandidate);
        Ok(())
    }

    /// Applies a restarted remote offer and returns the initial answer.
    ///
    /// # Errors
    /// The offer or the local answer was rejected.
    pub async fn accept_offer(&self, offer: &str) -> Result<SessionDescription, Error> {
        self.set_remote(DescriptionKind::Offer, offer).await?;
        self.local_description(DescriptionKind::Answer).await
    }

    /// Restarts ICE and returns the new gathered offer.
    ///
    /// # Errors
    /// The peer connection or the new description failed.
    pub async fn restart(&self) -> Result<SessionDescription, Error> {
        self.inner.peer.restart_ice().await?;
        self.local_description(DescriptionKind::Offer).await
    }

    /// Silence after an encoder reset while `muted` is set. Unmute sends captured audio again.
    pub fn set_muted(&self, muted: bool) {
        self.inner.muted.store(muted, Ordering::SeqCst);
        if muted {
            self.inner.mute_reset.store(false, Ordering::SeqCst);
        }
    }

    /// Replaces the epoch keys. The send counter restarts at zero.
    ///
    /// # Errors
    /// The new material was refused, or the crypto lock is poisoned.
    pub fn install_material(&self, material: &CallMaterial) -> Result<(), Error> {
        self.ensure_media_active()?;
        let mut crypto = lock(&self.inner.crypto)?;
        crypto.install_epoch(material)?;
        self.inner.send_kid.store(crypto.send_kid(), Ordering::Relaxed);
        self.inner.epoch.store(crypto.epoch(), Ordering::Relaxed);
        let epoch = crypto.epoch();
        drop(crypto);
        self.inner.key_updates.send_replace(epoch);
        Ok(())
    }

    /// Record one bounded signaling milestone without descriptions or addresses.
    pub fn note_startup(&self, stage: crate::StartupStage) {
        self.inner.stats.startup.record(stage);
    }

    /// Whether these handles own the same peer connection and crypto state.
    #[must_use]
    pub fn same_instance(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Take the last receive epoch after retirement, retaining its replay window for grace.
    /// # Errors
    /// Refuses a live transport or an unavailable crypto lock.
    pub fn take_receive_grace(&self) -> Result<crate::ReceiveGrace, Error> {
        if !*self.inner.cancel.borrow() {
            return Err(Error::rejected("transport is not retired"));
        }
        lock(&self.inner.crypto)?.take_receive_grace()
    }

    /// Adopt receive-only grace without changing this transport's sender or current keys.
    /// # Errors
    /// Refuses retired media or an unavailable crypto lock.
    pub fn install_receive_grace(&self, previous: crate::ReceiveGrace) -> Result<(), Error> {
        let mut crypto = lock(&self.inner.crypto)?;
        self.ensure_media_active()?;
        crypto.install_receive_grace(previous)
    }

    /// Snapshots the installed epoch and live key identifiers under the crypto lock.
    /// This does not derive keys, reset counters or reveal key material.
    ///
    /// # Errors
    /// Media was retired, or the crypto lock is poisoned.
    #[cfg(feature = "itest-mls-debug")]
    pub fn key_state(&self) -> Result<crate::KeyState, Error> {
        let mut crypto = lock(&self.inner.crypto)?;
        self.ensure_media_active()?;
        Ok(crypto.key_state())
    }

    /// Permanently fences media on every clone without waiting for peer shutdown.
    ///
    /// Use when an epoch cannot be installed. A fresh call must obtain fresh
    /// material; this transport cannot resume under its previous exporter.
    /// Frames already submitted to the peer connection cannot be recalled.
    pub fn retire_media(&self) {
        self.inner.cancel.send_replace(true);
        self.inner.pcm_ready.notify_waiters();
        if let Some(video) = &self.inner.video {
            video.close();
        }
        if let Ok(mut video) = self.inner.video_crypto.lock() {
            video.close();
        }
        let reader = self.inner.reader.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(handle) = reader.as_ref() {
            handle.abort();
        }
    }

    fn ensure_media_active(&self) -> Result<(), Error> {
        if *self.inner.cancel.borrow() {
            return Err(Error::rejected("voice media has been retired"));
        }
        Ok(())
    }

    /// Samples ICE RTT and inbound loss into the counters.
    ///
    /// # Errors
    /// The peer connection could not be reached. A missing report leaves the last sample.
    pub async fn refresh_meters(&self) -> Result<(), Error> {
        let report =
            self.inner.peer.get_stats(std::time::Instant::now(), StatsSelector::None).await;
        let meters = meters_of(&report);
        self.inner.rtt_ms.store(meters.ice_rtt_ms, Ordering::Relaxed);
        self.inner.lost.store(meters.packets_lost, Ordering::Relaxed);
        self.inner.rtp_received.store(meters.rtp_received, Ordering::Relaxed);
        *lock(&self.inner.selected)? = selected_of(&report);
        Ok(())
    }

    /// The last sealed frame that was written, if it fits the cap.
    ///
    /// # Errors
    /// The frame lock is poisoned.
    pub fn last_frame(&self) -> Result<Option<Vec<u8>>, Error> {
        let frame = lock(&self.inner.last_frame)?;
        if frame.is_empty() { Ok(None) } else { Ok(Some(frame.clone())) }
    }

    /// Closes the peer connection and stops the reader within [`CLOSE_WAIT`].
    ///
    /// # Errors
    /// The peer connection failed to close. The reader is still aborted.
    pub async fn close(&self) -> Result<(), Error> {
        self.retire_media();
        let close = self.inner.peer.close().await;
        let handle = self.inner.reader.lock().ok().and_then(|mut slot| slot.take());
        if let Some(mut handle) = handle {
            handle.abort();
            let _ = tokio::time::timeout(CLOSE_WAIT, handle.stopped()).await;
        }
        close.map_err(Error::from)
    }

    async fn start(
        material: &CallMaterial,
        config: &TransportConfig,
        role: Role,
    ) -> Result<Self, Error> {
        let crypto = FrameCrypto::install(material)?;
        let video_crypto = Arc::clone(&crypto.video);
        let send_kid = crypto.send_kid();
        let epoch = crypto.epoch();
        let stats = Arc::new(Stats::new());
        let built = Box::pin(build(config, Arc::clone(&stats))).await?;
        let (pcm_tx, pcm_rx) = mpsc::channel(PCM_QUEUE);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (key_updates, key_rx) = watch::channel(epoch);
        let decoder = Arc::new(Mutex::new(Decoder::new()?));
        let crypto = Arc::new(Mutex::new(crypto));
        if built.video.is_some() {
            let _ = crate::video::VideoFoundation::arm(&video_crypto);
        }
        let video = built.video.map(|track| {
            crate::video::transport::VideoTransport::start(
                track,
                built.video_rx,
                crate::video::VideoFoundation::new(Arc::clone(&video_crypto)),
                Arc::clone(&built.target_bits),
            )
        });
        let pcm_ready = Arc::new(Notify::new());
        let reader = crate::spawn_media(tracks::read_remote(RemoteReader {
            tracks: built.remote_rx,
            crypto: Arc::clone(&crypto),
            decoder,
            pcm: pcm_tx,
            pcm_ready: Arc::clone(&pcm_ready),
            stats: Arc::clone(&stats),
            cancel: cancel_rx,
            key_updates: key_rx,
            waited_epoch: None,
        }))?;
        let encoder = Encoder::new()?;
        Ok(Self {
            inner: Arc::new(Inner {
                peer: built.peer,
                local: built.local,
                sender: built.sender,
                ssrc: built.ssrc,
                crypto,
                video_crypto,
                video,
                encoder: Mutex::new(encoder),
                connection: built.connection,
                gathering: built.gathering,
                ice: built.ice,
                ice_health: built.ice_health,
                candidates: Mutex::new(built.candidate_rx),
                target_bits: built.target_bits,
                stats,
                pcm: Mutex::new(pcm_rx),
                pcm_ready,
                last_frame: Mutex::new(Vec::new()),
                cancel: cancel_tx,
                reader: Mutex::new(Some(reader)),
                role,
                send_kid: AtomicU64::new(send_kid),
                epoch: AtomicU64::new(epoch),
                key_updates,
                rtt_ms: AtomicU64::new(0),
                lost: AtomicU64::new(0),
                rtp_received: AtomicU64::new(0),
                selected: Mutex::new(None),
                muted: AtomicBool::new(false),
                mute_reset: AtomicBool::new(true),
                embedded: Mutex::new(HashSet::new()),
            }),
        })
    }

    fn counters(&self) -> Counters {
        self.inner.stats.snapshot(
            load_bps(&self.inner.target_bits),
            self.inner.send_kid.load(Ordering::Relaxed),
            self.inner.epoch.load(Ordering::Relaxed),
            Meters {
                ice_rtt_ms: self.inner.rtt_ms.load(Ordering::Relaxed),
                packets_lost: self.inner.lost.load(Ordering::Relaxed),
                rtp_received: self.inner.rtp_received.load(Ordering::Relaxed),
            },
        )
    }

    /// The first description of this peer connection. After a bounded wait for gathering, the
    /// candidates already gathered travel inside the SDP; later ones are trickled.
    async fn first_description(&self, kind: DescriptionKind) -> Result<SessionDescription, Error> {
        let created = match kind {
            DescriptionKind::Offer => self.inner.peer.create_offer(None).await?,
            DescriptionKind::Answer => self.inner.peer.create_answer(None).await?,
        };
        self.inner.peer.set_local_description(created).await?;
        self.inner.stats.startup.record(crate::StartupStage::LocalDescription);
        let waited = self.wait_gathered().await;
        let Some(description) = self.inner.peer.local_description().await else {
            return Err(Error::rejected("local description is missing"));
        };
        let embedded = embed_gathered(&description.sdp);
        let count = embedded.keys.len();
        lock(&self.inner.embedded)?.clone_from(&embedded.keys);
        tracing::info!(target: "rf_diag", kind = "voice_startup", stage = "sdp_embedded", candidates = count, gather_wait_ms = waited);
        Ok(SessionDescription { sdp_type: description.sdp_type.to_string(), sdp: embedded.sdp })
    }

    /// Waits until gathering completes or [`GATHER_WAIT`] passes. Returns the milliseconds waited.
    async fn wait_gathered(&self) -> u64 {
        let began = std::time::Instant::now();
        loop {
            let done = lock(&self.inner.gathering).is_ok_and(|state| state.as_str() == "complete");
            if done || began.elapsed() >= GATHER_WAIT {
                return u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
            }
            tokio::time::sleep(GATHER_POLL).await;
        }
    }

    async fn local_description(&self, kind: DescriptionKind) -> Result<SessionDescription, Error> {
        let created = match kind {
            DescriptionKind::Offer => self.inner.peer.create_offer(None).await?,
            DescriptionKind::Answer => self.inner.peer.create_answer(None).await?,
        };
        self.inner.peer.set_local_description(created).await?;
        self.inner.stats.startup.record(crate::StartupStage::LocalDescription);
        let Some(description) = self.inner.peer.local_description().await else {
            return Err(Error::rejected("local description is missing"));
        };
        Ok(SessionDescription { sdp_type: description.sdp_type.to_string(), sdp: description.sdp })
    }

    async fn set_remote(&self, kind: DescriptionKind, sdp: &str) -> Result<(), Error> {
        if sdp.is_empty() || sdp.len() > MAX_SDP {
            return Err(Error::rejected("sdp length"));
        }
        // Candidates carried in the SDP are applied like trickled ones, so the stats report
        // registers every signaled remote candidate and `selected_of` can tell peer-reflexive.
        let carried = split_remote_candidates(sdp);
        let description = match kind {
            DescriptionKind::Offer => RTCSessionDescription::offer(carried.sdp)?,
            DescriptionKind::Answer => RTCSessionDescription::answer(carried.sdp)?,
        };
        if description.sdp_type != expected_type(kind) {
            return Err(Error::rejected("sdp type"));
        }
        self.inner.peer.set_remote_description(description).await?;
        self.inner.stats.startup.record(crate::StartupStage::RemoteDescription);
        for candidate in carried.candidates {
            self.inner.peer.add_ice_candidate(candidate).await?;
        }
        Ok(())
    }

    async fn send_frame(&self, frame: &[u8]) -> Result<(), Error> {
        self.ensure_media_active()?;
        tracks::write_sealed(&self.inner.local, &self.inner.sender, self.inner.ssrc, frame).await?;
        if let Ok(mut slot) = self.inner.last_frame.lock() {
            slot.clear();
            slot.extend_from_slice(frame);
        }
        self.inner.stats.startup.record(crate::StartupStage::FirstSend);
        Stats::add(&self.inner.stats.sent);
        Ok(())
    }
}

impl Drop for VoiceTransport {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) > 1 {
            return;
        }
        self.retire_media();
        if let Ok(mut slot) = self.inner.reader.lock()
            && let Some(handle) = slot.take()
        {
            handle.abort();
        }
        let peer = Arc::clone(&self.inner.peer);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = peer.close().await;
            });
        }
    }
}

fn meters_of(report: &rtc::statistics::report::RTCStatsReport) -> Meters {
    let mut rtt_ms = 0_u64;
    let mut lost = 0_u64;
    let mut received = 0_u64;
    for entry in report.iter() {
        match entry {
            RTCStatsReportEntry::IceCandidatePair(pair) if pair.nominated => {
                let seconds = pair.current_round_trip_time;
                if seconds.is_finite() && seconds > 0.0 {
                    let millis = seconds * 1_000.0;
                    if millis < 60_000.0 {
                        // `millis` is finite and below 60_000, which fits `u64`.
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        {
                            rtt_ms = millis.round() as u64;
                        }
                    }
                }
            }
            RTCStatsReportEntry::InboundRtp(inbound) => {
                received =
                    received.saturating_add(inbound.received_rtp_stream_stats.packets_received);
                let packets = inbound.received_rtp_stream_stats.packets_lost;
                if packets > 0 {
                    lost = lost.saturating_add(u64::try_from(packets).unwrap_or(0));
                }
            }
            _ => {}
        }
    }
    Meters { ice_rtt_ms: rtt_ms, packets_lost: lost, rtp_received: received }
}

/// The candidate types of the pair the transport stats name as selected.
///
/// Every local candidate the gatherer produced and every remote candidate that was signaled
/// (SDP or trickle) is registered in the report. A selected end with no registered candidate
/// was therefore learned from a connectivity check: peer-reflexive.
fn selected_of(report: &rtc::statistics::report::RTCStatsReport) -> Option<SelectedPair> {
    let pair_id = report.iter().find_map(|entry| match entry {
        RTCStatsReportEntry::Transport(transport)
            if !transport.selected_candidate_pair_id.is_empty() =>
        {
            Some(transport.selected_candidate_pair_id.as_str())
        }
        _ => None,
    })?;
    let pair = report.iter().find_map(|entry| match entry {
        RTCStatsReportEntry::IceCandidatePair(pair) if pair.stats.id == pair_id => Some(pair),
        _ => None,
    })?;
    let local_id = format!("RTCLocalIceCandidate_{}", pair.local_candidate_id);
    let remote_id = format!("RTCRemoteIceCandidate_{}", pair.remote_candidate_id);
    let mut local = Some(CandidateType::PeerReflexive);
    let mut remote = Some(CandidateType::PeerReflexive);
    for entry in report.iter() {
        match entry {
            RTCStatsReportEntry::LocalCandidate(candidate) if candidate.stats.id == local_id => {
                local = candidate_type(candidate.candidate_type);
            }
            RTCStatsReportEntry::RemoteCandidate(candidate) if candidate.stats.id == remote_id => {
                remote = candidate_type(candidate.candidate_type);
            }
            _ => {}
        }
    }
    Some(SelectedPair { local: local?, remote: remote? })
}

fn candidate_type(
    kind: rtc::peer_connection::transport::RTCIceCandidateType,
) -> Option<CandidateType> {
    use rtc::peer_connection::transport::RTCIceCandidateType as Kind;
    match kind {
        Kind::Host => Some(CandidateType::Host),
        Kind::Srflx => Some(CandidateType::ServerReflexive),
        Kind::Prflx => Some(CandidateType::PeerReflexive),
        Kind::Relay => Some(CandidateType::Relay),
        _ => None,
    }
}

/// A remote SDP without its media-level candidates, and those candidates to add one by one.
struct Carried {
    sdp: String,
    candidates: Vec<RTCIceCandidateInit>,
}

/// Moves the `a=candidate` lines of active media sections out of a remote SDP, keeping their
/// order, `mid` and section index. Inactive sections keep theirs: the peer connection ignores
/// them there, so they are not added either.
fn split_remote_candidates(sdp: &str) -> Carried {
    let mut inactive = Vec::new();
    for line in sdp.lines() {
        let text = line.trim_end();
        if text.starts_with("m=") {
            inactive.push(false);
        } else if text == "a=inactive"
            && let Some(last) = inactive.last_mut()
        {
            *last = true;
        }
    }
    let mut out = String::with_capacity(sdp.len().min(MAX_SDP));
    let mut candidates = Vec::new();
    let mut section: Option<usize> = None;
    let mut mids: Vec<String> = Vec::new();
    let mut pending: Vec<(usize, String)> = Vec::new();
    for line in sdp.split_inclusive('\n') {
        let text = line.trim_end();
        if text.starts_with("m=") {
            section = Some(section.map_or(0, |index| index.saturating_add(1)));
            mids.push(String::new());
        } else if let Some(mid) = text.strip_prefix("a=mid:")
            && let Some(slot) = mids.last_mut()
        {
            mid.clone_into(slot);
        }
        if let (Some(index), Some(candidate)) = (section, text.strip_prefix("a="))
            && candidate.starts_with("candidate:")
            && !inactive.get(index).copied().unwrap_or(false)
        {
            pending.push((index, candidate.to_owned()));
            continue;
        }
        out.push_str(line);
    }
    for (index, candidate) in pending {
        candidates.push(RTCIceCandidateInit {
            candidate,
            sdp_mid: mids.get(index).filter(|mid| !mid.is_empty()).cloned(),
            sdp_mline_index: u16::try_from(index).ok(),
            username_fragment: None,
            url: None,
        });
    }
    Carried { sdp: out, candidates }
}

/// The SDP to send and the candidates it carries.
struct Embedded {
    sdp: String,
    keys: HashSet<String>,
}

/// Compares candidates by everything except the component, so an `a=candidate:` line of the
/// SDP and the same candidate from the trickle queue (`candidate:` prefix) have one key.
fn candidate_key(line: &str) -> String {
    let body = line.strip_prefix("a=").unwrap_or(line);
    let body = body.strip_prefix("candidate:").unwrap_or(body);
    let mut key = String::new();
    for (index, token) in body.split_whitespace().enumerate() {
        if index == 1 {
            continue;
        }
        if !key.is_empty() {
            key.push(' ');
        }
        key.push_str(token);
    }
    key
}

/// Whether an `a=candidate` line is one the trickle path would also have sent: component 1 and
/// within the trickle length cap. Everything else is dropped, never embedded.
fn forwardable(line: &str) -> bool {
    let body = line.strip_prefix("a=candidate:").unwrap_or(line);
    let component_one = body.split_whitespace().nth(1) == Some("1");
    component_one && body.len().saturating_add("candidate:".len()) <= CANDIDATE_MAX
}

/// Keeps the candidates that the trickle path would send, as standard `a=candidate` lines, and
/// removes component-2 lines, over-long lines and `a=end-of-candidates`. When the result would
/// exceed [`EMBED_SDP_MAX`], no candidate is embedded and every candidate trickles.
fn embed_gathered(sdp: &str) -> Embedded {
    let mut kept = String::with_capacity(sdp.len().min(MAX_SDP));
    let mut bare = String::with_capacity(sdp.len().min(MAX_SDP));
    let mut keys = HashSet::new();
    for line in sdp.split_inclusive('\n') {
        let text = line.trim_end();
        if text == "a=end-of-candidates" {
            continue;
        }
        if text.starts_with("a=candidate:") {
            if forwardable(text) {
                keys.insert(candidate_key(text));
                kept.push_str(line);
            }
            continue;
        }
        kept.push_str(line);
        bare.push_str(line);
    }
    if kept.len() > EMBED_SDP_MAX {
        return Embedded { sdp: bare, keys: HashSet::new() };
    }
    Embedded { sdp: kept, keys }
}

fn expected_type(kind: DescriptionKind) -> RTCSdpType {
    match kind {
        DescriptionKind::Offer => RTCSdpType::Offer,
        DescriptionKind::Answer => RTCSdpType::Answer,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, Error> {
    mutex.lock().map_err(|_| Error::Poisoned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    const HOST: &str = "candidate:1 1 udp 2130706431 10.0.0.1 40000 typ host";
    const HOST_RTCP: &str = "candidate:1 2 udp 2130706430 10.0.0.1 40000 typ host";
    const RELAY: &str =
        "candidate:2 1 udp 41885439 203.0.113.9 50000 typ relay raddr 0.0.0.0 rport 0";
    const WAIT: Duration = Duration::from_secs(10);

    fn sdp_with(lines: &[&str]) -> String {
        let mut sdp = String::from(
            "v=0\r\no=- 1 2 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
             a=ice-ufrag:abcd\r\na=ice-pwd:0123456789012345678901\r\na=ice-options:trickle\r\n",
        );
        for line in lines {
            sdp.push_str(line);
            sdp.push_str("\r\n");
        }
        sdp.push_str("a=fingerprint:sha-256 AA:BB\r\n");
        sdp
    }

    fn material(leaf: u32) -> CallMaterial {
        CallMaterial {
            epoch: 1,
            own_leaf: leaf,
            base_key: Zeroizing::new([7_u8; 32]),
            member_leaves: vec![0, 1],
        }
    }

    fn loopback() -> TransportConfig {
        let mut config = TransportConfig::default();
        config.bind = vec!["127.0.0.1:0".to_owned()];
        config
    }

    fn drain(transport: &VoiceTransport) -> usize {
        let mut count = 0_usize;
        while let Some(_candidate) = transport.take_local_candidate().expect("test: queue lock") {
            count += 1;
            assert!(count <= 64, "test: candidate queue is bounded by its channel");
        }
        count
    }

    #[test]
    fn embeds_component_one_candidates_and_keeps_other_lines() {
        let sdp = sdp_with(&[
            &format!("a={HOST}"),
            &format!("a={HOST_RTCP}"),
            &format!("a={RELAY}"),
            "a=end-of-candidates",
        ]);
        let embedded = embed_gathered(&sdp);
        assert!(embedded.sdp.contains(&format!("a={HOST}\r\n")), "host candidate is embedded");
        assert!(embedded.sdp.contains(&format!("a={RELAY}\r\n")), "relay candidate is embedded");
        assert!(!embedded.sdp.contains(HOST_RTCP), "component 2 is never sent by trickle");
        assert!(!embedded.sdp.contains("end-of-candidates"), "trickle never sends it either");
        assert!(embedded.sdp.contains("a=fingerprint:sha-256 AA:BB\r\n"), "other lines survive");
        assert_eq!(embedded.keys.len(), 2, "one key per embedded candidate");
    }

    #[test]
    fn leaves_a_bare_sdp_unchanged() {
        let sdp = sdp_with(&[]);
        let embedded = embed_gathered(&sdp);
        assert_eq!(embedded.sdp, sdp, "a peer-compatible bare SDP stays byte for byte");
        assert!(embedded.keys.is_empty(), "nothing is suppressed from the trickle queue");
    }

    #[test]
    fn drops_candidates_the_trickle_path_would_withhold() {
        let long =
            format!("a=candidate:3 1 udp 1 10.0.0.2 1 typ host {}", "x".repeat(CANDIDATE_MAX));
        let embedded = embed_gathered(&sdp_with(&[&long, &format!("a={HOST}")]));
        assert!(!embedded.sdp.contains("10.0.0.2"), "an over-long line is not embedded");
        assert_eq!(embedded.keys.len(), 1, "only the forwardable candidate is registered");
    }

    #[test]
    fn falls_back_to_trickle_when_the_sdp_would_be_too_large() {
        let many: Vec<String> = (0..200)
            .map(|index| {
                format!("a=candidate:{index} 1 udp 2130706431 10.0.{index}.1 4000 typ host")
            })
            .collect();
        let lines: Vec<&str> = many.iter().map(String::as_str).collect();
        let embedded = embed_gathered(&sdp_with(&lines));
        assert!(!embedded.sdp.contains("a=candidate:"), "no candidate is embedded");
        assert!(embedded.keys.is_empty(), "so every candidate still trickles");
        assert!(embedded.sdp.len() <= EMBED_SDP_MAX, "the SDP stays inside the control budget");
    }

    #[test]
    fn sdp_line_and_trickle_string_share_a_key() {
        assert_eq!(
            candidate_key(&format!("a={HOST}")),
            candidate_key(HOST),
            "the same candidate must dedupe between SDP and trickle"
        );
        assert_ne!(candidate_key(HOST), candidate_key(RELAY), "different candidates differ");
    }

    #[tokio::test]
    async fn first_sdp_carries_the_gathered_candidates_and_trickles_none_again() {
        let started = tokio::time::timeout(WAIT, async {
            let late = Box::pin(VoiceTransport::start(&material(0), &loopback(), Role::Offerer))
                .await
                .expect("test: peer builds");
            late.local_description(DescriptionKind::Offer).await.expect("test: bare offer");
            let (offerer, offer) =
                VoiceTransport::offer(&material(0), &loopback()).await.expect("test: offer");
            let (answerer, answer) = VoiceTransport::answer(&material(1), &loopback(), &offer.sdp)
                .await
                .expect("test: answer from an SDP with candidates");
            (late, offerer, offer, answerer, answer)
        })
        .await
        .expect("test: negotiation stays within its deadline");
        let (late, offerer, offer, answerer, answer) = started;
        assert!(offer.sdp.contains("a=candidate:"), "the offer carries gathered candidates");
        assert!(answer.sdp.contains("a=candidate:"), "the answer carries gathered candidates");
        assert_eq!(drain(&offerer), 0, "embedded offer candidates are not trickled again");
        assert_eq!(drain(&answerer), 0, "embedded answer candidates are not trickled again");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(drain(&late) > 0, "candidates that were not embedded still trickle");
        offerer.complete(&answer.sdp).await.expect("test: answer with candidates applies");
        for transport in [late, offerer, answerer] {
            transport.close().await.expect("test: close");
        }
    }

    #[tokio::test]
    async fn answers_a_bare_offer_and_applies_trickled_candidates() {
        let (offerer, _) = Box::pin(async {
            let transport =
                Box::pin(VoiceTransport::start(&material(0), &loopback(), Role::Offerer))
                    .await
                    .expect("test: peer builds");
            let description = transport
                .local_description(DescriptionKind::Offer)
                .await
                .expect("test: bare offer");
            (transport, description)
        })
        .await;
        let bare = offerer
            .inner
            .peer
            .local_description()
            .await
            .map(|description| embed_gathered(&description.sdp).sdp.replace("a=candidate:", "a=x-"))
            .expect("test: description exists");
        assert!(!bare.contains("a=candidate:"), "test: the offer has no candidate lines");
        let (answerer, answer) = VoiceTransport::answer(&material(1), &loopback(), &bare)
            .await
            .expect("test: a bare offer is accepted");
        offerer.complete(&answer.sdp).await.expect("test: answer applies");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut applied = 0_usize;
        while let Some(candidate) = answerer.take_local_candidate().expect("test: queue lock") {
            offerer
                .add_remote_candidate(&candidate.mid, candidate.mline_index, &candidate.candidate)
                .await
                .expect("test: a trickled candidate applies");
            applied += 1;
            assert!(applied <= 64, "test: bounded by the channel");
        }
        offerer.close().await.expect("test: close");
        answerer.close().await.expect("test: close");
    }
}
