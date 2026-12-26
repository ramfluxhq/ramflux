// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One account's in-process voice session. The peer connection lives here, not in a process table.

use super::media_contract::{HostAudio, issue_media_token, media_view};
use super::media_gate::{GateReason, GateSnapshot, MediaStats};
use super::pcm_bridge::{self, DRAIN_DEADLINE};
use crate::bus::protocol::MediaOwnership;
use crate::{SdkError, client::RamfluxClient};
use ramflux_media::video::access_unit::AccessUnit;
use ramflux_webrtc::VoiceTransport;
use ramflux_webrtc::video::{
    EncoderStatus, FrameRefusal, VideoDirection, VideoFrame, VideoMetadata,
};
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::watch;

static AUDIO_RESERVED: AtomicBool = AtomicBool::new(false);

pub(crate) struct Reservation {
    call_id: String,
    carrier: PcmCarrier,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if self.carrier == PcmCarrier::Bridge {
            AUDIO_RESERVED.store(false, Ordering::Release);
        }
    }
}

/// Non-secret result of opening the in-process session.
#[derive(Clone, Debug)]
#[must_use]
pub struct InProcessMediaReceipt {
    /// Call the session belongs to.
    pub call_id: String,
    /// Local device id.
    pub device_id: String,
    /// Gateway resolution generation at open.
    pub resolution_generation: String,
    /// Unused. Relay leases are not part of this session.
    pub lease_expires_at: u64,
}

/// Credential-free view of the session.
#[derive(Clone, Debug)]
pub struct InProcessMediaStatus {
    /// Binding copied at open.
    pub receipt: InProcessMediaReceipt,
    /// Admission fence.
    pub gate: GateSnapshot,
    /// Frame counters.
    pub stats: MediaStats,
    /// The PCM bridge finished draining.
    pub drained: bool,
}

/// Where the host's PCM enters and leaves the owned session. Fixed per process.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum PcmCarrier {
    /// Host audio callbacks through the lock-free bridge (the in-process C ABI host).
    #[default]
    Bridge,
    /// `call.transport.push_pcm` and `take_pcm` over the local bus socket (the rf daemon).
    /// The session owns the gate and the video handle; the bus pump owns the PCM queue.
    Bus,
}

pub(crate) struct OwnedMedia {
    pub receipt: InProcessMediaReceipt,
    token: u64,
    carrier: PcmCarrier,
    binding: Binding,
    running: Arc<Mutex<Running>>,
    journal: Mutex<Option<JournalMark>>,
    pump: Mutex<Option<Pump>>,
}

struct JournalMark {
    at: Instant,
    control: serde_json::Value,
    content: serde_json::Value,
}

struct Binding {
    call_ref: Option<String>,
    caller: ramflux_protocol::CallEndpoint,
    callee: ramflux_protocol::CallEndpoint,
    generation: Option<String>,
}

struct Running {
    gate: GateSnapshot,
    host: HostAudio,
    last: InProcessMediaStatus,
    transport: Option<VoiceTransport>,
    replacement_audio: Option<bool>,
    held_audio: Option<bool>,
    video_direction: VideoDirection,
}

struct Pump {
    cancel: watch::Sender<bool>,
    task: ramflux_webrtc::MediaTask,
}

fn audio_busy() -> SdkError {
    SdkError::LocalBusRefused {
        code: "rate_limited".into(),
        message: "voice call: audio slot busy".into(),
        body: Box::new(serde_json::Value::Null),
    }
}

fn unavailable() -> SdkError {
    SdkError::LocalBus("voice call: media engine unavailable".into())
}

/// Minimum spacing of stats-only `call.media.changed` rows per session.
pub(crate) const STATS_INTERVAL: Duration = Duration::from_millis(250);

/// How often the account writer reconciles media.
#[cfg(feature = "c-abi")]
pub(crate) const MEDIA_TICK: Duration = Duration::from_millis(125);

/// The `M` row without its counters and revision.
pub(crate) fn control_part(value: &serde_json::Value) -> serde_json::Value {
    let mut control = value.clone();
    if let Some(object) = control.as_object_mut() {
        object.remove("stats");
        object.remove("status_revision");
    }
    control
}

/// The `M` row without its revision.
pub(crate) fn content_part(value: &serde_json::Value) -> serde_json::Value {
    let mut content = value.clone();
    if let Some(object) = content.as_object_mut() {
        object.remove("status_revision");
    }
    content
}

fn fill_counters(
    host: &mut HostAudio,
    (captured, capture_drops, render_underruns): (u64, u64, u64),
) {
    host.captured_frames = captured;
    host.capture_drops = capture_drops;
    host.render_underruns = render_underruns;
}

impl Drop for OwnedMedia {
    fn drop(&mut self) {
        self.stop(GateReason::Terminal);
    }
}

impl OwnedMedia {
    pub(crate) fn open(
        receipt: InProcessMediaReceipt,
        call: &super::state::LiveCall,
        carrier: PcmCarrier,
    ) -> Result<Self, SdkError> {
        let token = issue_media_token()?;
        let gate = GateSnapshot {
            reason: Some(GateReason::AudioInactive),
            generation: 1,
            audio_active: false,
            retired: false,
        };
        let status = InProcessMediaStatus {
            receipt: receipt.clone(),
            gate,
            stats: MediaStats::default(),
            drained: false,
        };
        if carrier == PcmCarrier::Bridge {
            pcm_bridge::publish(token, gate.generation)?;
        }
        Ok(Self {
            token,
            carrier,
            binding: Binding {
                call_ref: call.call_ref.clone(),
                caller: call.caller.clone(),
                callee: call.callee.clone(),
                generation: call.gateway_generation.clone(),
            },
            running: Arc::new(Mutex::new(Running {
                gate,
                host: HostAudio::default(),
                last: status,
                transport: None,
                replacement_audio: None,
                held_audio: None,
                video_direction: VideoDirection::default(),
            })),
            journal: Mutex::new(None),
            pump: Mutex::new(None),
            receipt,
        })
    }

    pub(crate) fn video_handle(&self) -> NativeVideoHandle {
        NativeVideoHandle { running: Arc::clone(&self.running) }
    }

    pub(crate) fn update_host(&self, change: impl FnOnce(&mut HostAudio)) {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut running.host);
        running.host.status_revision = running.host.status_revision.saturating_add(1);
    }

    pub(crate) fn set_engine_muted(&self, muted: bool) -> Result<(), SdkError> {
        let running = self.running.lock().map_err(|_| unavailable())?;
        if let Some(transport) = &running.transport {
            transport.set_muted(muted);
        }
        Ok(())
    }

    pub(crate) const fn token(&self) -> u64 {
        self.token
    }

    pub(crate) const fn uses_pcm_bridge(&self) -> bool {
        matches!(self.carrier, PcmCarrier::Bridge)
    }

    pub(crate) fn journal_due(
        &self,
        control: &serde_json::Value,
        content: &serde_json::Value,
        interval: Duration,
    ) -> bool {
        let journal = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        journal.as_ref().is_none_or(|mark| {
            mark.control != *control || (mark.content != *content && mark.at.elapsed() >= interval)
        })
    }

    pub(crate) fn record_journal(&self, control: serde_json::Value, content: serde_json::Value) {
        let mut journal = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        *journal = Some(JournalMark { at: Instant::now(), control, content });
    }

    pub(crate) fn host_state(&self) -> HostAudio {
        let mut host = self.running.lock().unwrap_or_else(PoisonError::into_inner).host;
        if self.uses_pcm_bridge()
            && let Some(counters) = pcm_bridge::counters(self.token)
        {
            fill_counters(&mut host, counters);
        }
        host
    }

    /// Attach the negotiated peer connection and start the PCM pump.
    pub(crate) fn attach_transport(&self, transport: &VoiceTransport) {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if running.gate.retired {
            return;
        }
        let changed = running.transport.as_ref().is_some_and(|old| !old.same_instance(transport));
        if changed {
            self.hold_replacement_locked(&mut running);
        }
        transport.set_muted(running.host.muted);
        running.transport = Some(transport.clone());
        if changed
            && let Some(pump) = self.pump.lock().unwrap_or_else(PoisonError::into_inner).take()
        {
            let _ = pump.cancel.send(true);
            pump.task.abort();
        }
        drop(running);
        if let Err(error) = self.ensure_pump(transport.clone()) {
            tracing::error!(target: "rf_diag", kind = "voice_startup", stage = "pump_failed", reason_code = "media_reactor_unavailable", %error);
            transport.retire_media();
            self.stop(GateReason::ResyncRequired);
        }
    }

    fn hold_replacement(&self) {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        self.hold_replacement_locked(&mut running);
    }

    fn hold_replacement_locked(&self, running: &mut Running) {
        if running.gate.retired {
            return;
        }
        if running.replacement_audio.is_none() {
            running.replacement_audio = Some(running.gate.audio_active);
            if self.uses_pcm_bridge() {
                let _ = pcm_bridge::hold_transport(self.token, running.gate.generation);
            }
        }
        running.gate.audio_active = false;
        running.gate.reason = Some(GateReason::ResyncRequired);
        running.video_direction = VideoDirection::default();
        if let Some(transport) = &running.transport {
            let _ = transport.configure_video(VideoDirection::default());
        }
    }

    pub(crate) fn rotate_io(&self) {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        running.gate.generation = running.gate.generation.saturating_add(1);
        running.gate.audio_active = false;
        if running.replacement_audio.is_some() {
            running.replacement_audio = Some(false);
        }
        if running.held_audio.is_some() {
            running.held_audio = Some(false);
        }
        let generation = running.gate.generation;
        let open = running.gate.reason.is_none();
        drop(running);
        if self.uses_pcm_bridge() {
            let _ = pcm_bridge::set_generation(self.token, generation, open);
        }
    }

    fn ensure_pump(&self, transport: VoiceTransport) -> Result<(), ramflux_webrtc::Error> {
        // A bus host reads and writes PCM through the transport itself; a bridge pump here
        // would drain the same receive queue into callbacks that no host registers.
        if self.carrier == PcmCarrier::Bus {
            return Ok(());
        }
        let mut slot = self.pump.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.is_some() {
            return Ok(());
        }
        let (cancel, watch_rx) = watch::channel(false);
        let token = self.token;
        let task =
            ramflux_webrtc::spawn_media(async move { pump(token, transport, watch_rx).await })?;
        *slot = Some(Pump { cancel, task });
        Ok(())
    }

    fn stop(&self, reason: GateReason) {
        if self.uses_pcm_bridge() {
            pcm_bridge::retire(self.token);
        }
        if let Some(pump) = self.pump.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = pump.cancel.send(true);
            pump.task.abort();
        }
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if self.uses_pcm_bridge()
            && let Some(counters) = pcm_bridge::counters(self.token)
        {
            fill_counters(&mut running.host, counters);
        }
        if let Some(transport) = &running.transport {
            let _ = transport.configure_video(ramflux_webrtc::video::VideoDirection::default());
        }
        running.video_direction = VideoDirection::default();
        running.transport = None;
        running.replacement_audio = None;
        running.held_audio = None;
        running.gate.reason = Some(reason);
        running.gate.audio_active = false;
        running.gate.retired = true;
        running.last.gate = running.gate;
        running.last.drained = if self.uses_pcm_bridge() {
            pcm_bridge::drain(self.token, DRAIN_DEADLINE)
        } else {
            true
        };
    }

    fn sync_pcm(&self, running: &Running) {
        if self.uses_pcm_bridge() {
            let open = running.gate.reason.is_none() && running.gate.audio_active;
            let _ = pcm_bridge::set_generation(self.token, running.gate.generation, open);
        }
    }

    fn refresh_stats(running: &mut Running) {
        if let Some(transport) = &running.transport
            && let Ok(status) = transport.status()
        {
            running.last.stats = MediaStats {
                sent: status.counters.sent,
                authenticated: status.counters.authenticated,
                played: status.counters.decoded,
                concealed: status.counters.concealed,
                ..MediaStats::default()
            };
            if let Ok(video) = transport.video_status() {
                running.last.stats.video_target_bps = video.target_bps;
                running.last.stats.keyframe_request_revision = video.request_revision;
                running.last.stats.keyframe_ack_revision = video.ack_revision;
            }
        }
        running.last.gate = running.gate;
    }

    fn snapshot(&self) -> InProcessMediaStatus {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        Self::refresh_stats(&mut running);
        running.last.clone()
    }
}

async fn pump(token: u64, transport: VoiceTransport, cancel: watch::Receiver<bool>) {
    // Both directions live on the bounded media reactor, away from account storage work.
    tokio::join!(
        pump_capture(token, &transport, cancel.clone()),
        pump_render(token, &transport, cancel)
    );
}

async fn pump_capture(token: u64, transport: &VoiceTransport, mut cancel: watch::Receiver<bool>) {
    // Preserve the callback bridge's existing atomic-only capture sampling cadence.
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    loop {
        if *cancel.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = cancel.changed() => break,
            _ = tick.tick() => {}
        }
        if pcm_bridge::is_open(token) {
            while let Some(frame) = pcm_bridge::pop_capture(token) {
                let started = Instant::now();
                let result = transport.push_pcm(&frame).await;
                pcm_bridge::note_tx(token, started.elapsed(), result.is_err());
            }
        }
    }
}

async fn pump_render(token: u64, transport: &VoiceTransport, mut cancel: watch::Receiver<bool>) {
    loop {
        if *cancel.borrow() {
            break;
        }
        let frame = tokio::select! {
            biased;
            _ = cancel.changed() => break,
            frame = transport.next_pcm() => match frame { Ok(frame) => frame, Err(_) => break },
        };
        let started = Instant::now();
        if pcm_bridge::is_open(token) {
            let _ = pcm_bridge::push_render(token, &frame);
        }
        pcm_bridge::note_rx(token, started.elapsed());
    }
}

pub(crate) type AudioReservation = RefCell<Option<Reservation>>;

impl RamfluxClient {
    /// Fix this process to in-process media ownership before any account is open.
    ///
    /// # Errors
    /// Returns [`SdkError::LocalBusPermissionDenied`] when an account is already open
    /// or ownership was already fixed to external.
    pub fn fix_in_process_media_ownership(&mut self) -> Result<(), SdkError> {
        if self.active_account_db.is_some()
            || self.born_v3_account.is_some()
            || self.identity_root.is_some()
        {
            return Err(SdkError::LocalBusPermissionDenied);
        }
        if self.media_ownership_bound && self.media_ownership != MediaOwnership::InProcess {
            return Err(SdkError::LocalBusPermissionDenied);
        }
        self.media_ownership = MediaOwnership::InProcess;
        self.media_ownership_bound = true;
        Ok(())
    }

    pub(crate) fn bind_process_media_ownership(
        &mut self,
        ownership: MediaOwnership,
    ) -> Result<(), SdkError> {
        if self.media_ownership_bound && self.media_ownership != ownership {
            return Err(SdkError::LocalBusPermissionDenied);
        }
        self.media_ownership = ownership;
        self.media_ownership_bound = true;
        Ok(())
    }

    pub(crate) fn bind_process_pcm_carrier(&mut self, carrier: PcmCarrier) {
        self.pcm_carrier = carrier;
    }

    pub(crate) fn reserve_call_audio(&self, call_id: &str) -> Result<(), SdkError> {
        self.reserve_call_audio_with_carrier(call_id, self.pcm_carrier)
    }

    pub(crate) fn reserve_call_audio_with_carrier(
        &self,
        call_id: &str,
        carrier: PcmCarrier,
    ) -> Result<(), SdkError> {
        if self.media_ownership != MediaOwnership::InProcess {
            return Ok(());
        }
        let mut slot = self.media_reservation.borrow_mut();
        if let Some(held) = slot.as_ref() {
            return if held.call_id == call_id && held.carrier == carrier {
                Ok(())
            } else {
                Err(audio_busy())
            };
        }
        if carrier == PcmCarrier::Bridge {
            AUDIO_RESERVED
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| audio_busy())?;
        }
        *slot = Some(Reservation { call_id: call_id.to_owned(), carrier });
        Ok(())
    }

    /// Open the in-process session for `call_id`. PCM flows through the bridge once a transport exists.
    ///
    /// # Errors
    /// Refuses a stale sequence, the wrong ownership, or a second live session.
    pub fn start_in_process_media(
        &mut self,
        call_id: &str,
        expected_seq: u64,
    ) -> Result<InProcessMediaStatus, SdkError> {
        self.start_owned_media(call_id, expected_seq, PcmCarrier::Bridge)
    }

    /// Open the owned session with the process's PCM carrier.
    ///
    /// # Errors
    /// Refuses a stale sequence, the wrong ownership, or a second live session.
    pub(crate) fn start_owned_media(
        &mut self,
        call_id: &str,
        expected_seq: u64,
        carrier: PcmCarrier,
    ) -> Result<InProcessMediaStatus, SdkError> {
        let call = self.voice_calls.get(call_id).ok_or_else(unavailable)?;
        if call.row.seq != expected_seq {
            return Err(SdkError::EditConflict {
                target: call_id.to_owned(),
                expected: expected_seq,
                received: call.row.seq,
            });
        }
        if self.media_ownership != MediaOwnership::InProcess {
            return Err(SdkError::LocalBusPermissionDenied);
        }
        self.reserve_call_audio_with_carrier(call_id, carrier)?;
        let receipt = InProcessMediaReceipt {
            call_id: call_id.to_owned(),
            device_id: call.local.device_id.clone(),
            resolution_generation: call.gateway_generation.clone().unwrap_or_default(),
            lease_expires_at: 0,
        };
        let owned = match OwnedMedia::open(receipt, call, carrier) {
            Ok(owned) => owned,
            Err(error) => {
                self.media_reservation.borrow_mut().take();
                return Err(error);
            }
        };
        self.in_process_media = Some(Box::new(owned));
        self.attach_voice_pump(call_id);
        self.in_process_media_status(call_id)
    }

    pub(crate) fn attach_voice_pump(&self, call_id: &str) {
        let Ok(transport) = self.voice.transport(call_id) else { return };
        let Some(owned) = self.in_process_media.as_ref() else { return };
        if owned.receipt.call_id == call_id {
            owned.attach_transport(&transport);
        }
    }

    pub(crate) fn voice_pcm_diagnostics(&self, call_id: &str) -> serde_json::Value {
        self.in_process_media
            .as_ref()
            .filter(|owned| owned.receipt.call_id == call_id && owned.uses_pcm_bridge())
            .and_then(|owned| pcm_bridge::diagnostics(owned.token))
            .unwrap_or(serde_json::Value::Null)
    }

    /// Current in-process voice status for one call.
    ///
    /// # Errors
    /// The call has no owned session, or the media gate cannot be read.
    pub fn in_process_media_status(&self, call_id: &str) -> Result<InProcessMediaStatus, SdkError> {
        self.reconcile_in_process_media()?;
        let owned = self
            .in_process_media
            .as_ref()
            .filter(|owned| owned.receipt.call_id == call_id)
            .ok_or_else(unavailable)?;
        Ok(owned.snapshot())
    }

    /// Open or close the PCM bridge for one owned call.
    ///
    /// # Errors
    /// The call is not owned, the session is retired, or another gate reason is set.
    pub fn set_in_process_audio_active(
        &self,
        call_id: &str,
        active: bool,
    ) -> Result<InProcessMediaStatus, SdkError> {
        self.reconcile_in_process_media()?;
        let owned = self
            .in_process_media
            .as_ref()
            .filter(|owned| owned.receipt.call_id == call_id)
            .ok_or_else(unavailable)?;
        {
            let mut running = owned.running.lock().map_err(|_| unavailable())?;
            if running.gate.retired {
                return Err(SdkError::LocalBusPermissionDenied);
            }
            if active
                && running.gate.reason.is_some_and(|reason| reason != GateReason::AudioInactive)
            {
                return Err(SdkError::LocalBusPermissionDenied);
            }
            running.gate.audio_active = active;
            if !active && running.replacement_audio.is_some() {
                running.replacement_audio = Some(false);
            }
            if !active && running.held_audio.is_some() {
                running.held_audio = Some(false);
            }
            if active {
                running.gate.reason = None;
            } else if running.gate.reason.is_none() {
                running.gate.reason = Some(GateReason::AudioInactive);
            }
            owned.sync_pcm(&running);
        }
        Ok(owned.snapshot())
    }

    /// Stop the owned session and release the process audio reservation.
    ///
    /// # Errors
    /// The call has no owned session.
    pub fn close_in_process_media(&self, call_id: &str) -> Result<InProcessMediaStatus, SdkError> {
        let owned = self
            .in_process_media
            .as_ref()
            .filter(|owned| owned.receipt.call_id == call_id)
            .ok_or_else(unavailable)?;
        owned.stop(GateReason::Terminal);
        self.media_reservation.borrow_mut().take();
        Ok(owned.snapshot())
    }

    pub(crate) fn media_by_token(&self, token: u64) -> Option<&OwnedMedia> {
        self.in_process_media.as_deref().filter(|owned| owned.token == token)
    }

    pub(crate) fn stop_in_process_media(&self, reason: GateReason) {
        if let Some(owned) = &self.in_process_media {
            owned.stop(reason);
        }
        self.media_reservation.borrow_mut().take();
    }

    pub(crate) fn flush_media_journal(
        &self,
        force: bool,
    ) -> Result<Option<serde_json::Value>, SdkError> {
        let Some(owned) = self.in_process_media.as_deref() else { return Ok(None) };
        let seq = self.voice_calls.get(&owned.receipt.call_id).map_or(0, |call| call.row.seq);
        let current = media_view(&owned.snapshot(), owned.token(), seq, owned.host_state());
        let (control, content) = (control_part(&current), content_part(&current));
        if !force && !owned.journal_due(&control, &content, STATS_INTERVAL) {
            return Ok(None);
        }
        owned.update_host(|_| {});
        let value = media_view(&owned.snapshot(), owned.token(), seq, owned.host_state());
        let revision =
            value.get("status_revision").and_then(serde_json::Value::as_str).unwrap_or("0");
        self.account_db()?.append_journal(
            &format!("media:{}:{revision}", owned.token()),
            "call.media.changed",
            &value,
            crate::time::now_unix_timestamp(),
            None,
        )?;
        owned.record_journal(control, content_part(&value));
        Ok(Some(value))
    }

    pub(crate) fn has_in_process_media_work(&self) -> bool {
        if self.voice.translations.has_work()
            || self.media_reservation.borrow().is_some()
            || self.voice_calls.values().any(|call| call.row.state != "ended")
        {
            return true;
        }
        let Some(owned) = self.in_process_media.as_deref() else {
            return false;
        };
        let snapshot = owned.snapshot();
        if !snapshot.gate.retired {
            return true;
        }
        let seq = self.voice_calls.get(&owned.receipt.call_id).map_or(0, |call| call.row.seq);
        let current = media_view(&snapshot, owned.token(), seq, owned.host_state());
        owned.journal_due(&control_part(&current), &content_part(&current), STATS_INTERVAL)
    }

    pub(crate) fn reconcile_in_process_media(&self) -> Result<(), SdkError> {
        if let Some(owned) = &self.in_process_media {
            self.reconcile_owned_media(owned);
        }
        self.voice.translations.retain_active(|call_id| {
            self.voice_calls
                .get(call_id)
                .is_some_and(|call| call.row.state == "active" && !call.media_held)
        });
        let subtitles = self.voice.translations.drain_subtitles();
        if !subtitles.is_empty()
            && let Ok(db) = self.account_db()
        {
            let now = crate::time::now_unix_timestamp();
            for (seq, subtitle) in subtitles {
                let call_id = subtitle["call_id"].as_str().unwrap_or("call");
                let _ = db.append_journal(
                    &format!("call.translation:{call_id}:{seq}"),
                    "call.translation",
                    &subtitle,
                    now,
                    None,
                );
            }
        }
        let release = self.media_reservation.borrow().as_ref().is_some_and(|reservation| {
            self.voice_calls.get(&reservation.call_id).is_none_or(|call| call.row.state == "ended")
        });
        if release {
            self.media_reservation.borrow_mut().take();
        }
        self.flush_media_journal(false).map(|_| ())
    }

    pub(crate) fn current_call_media_authority(
        &self,
        call: &super::state::LiveCall,
    ) -> Result<(), SdkError> {
        if self.call_local_endpoint()? != call.local {
            return Err(SdkError::LocalBusPermissionDenied);
        }
        let peer = if call.local == call.caller { &call.callee } else { &call.caller };
        let record = self.trusted_device(
            crate::client::identity_authority::HeadUse::NewAuthorization,
            &self.call_device_identity(peer)?,
        )?;
        if !record
            .get("signing_public_key")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|key| call.peer_key_matches(peer, key))
        {
            return Err(SdkError::LocalBusPermissionDenied);
        }
        Ok(())
    }

    fn reconcile_owned_media(&self, owned: &OwnedMedia) {
        let Some(call) = self.voice_calls.get(&owned.receipt.call_id) else {
            owned.stop(GateReason::Terminal);
            return;
        };
        if call.row.state == "ended" {
            owned.stop(GateReason::Terminal);
            return;
        }
        if self.voice.media_failed(&owned.receipt.call_id) {
            owned.stop(GateReason::ResyncRequired);
            return;
        }
        let authority_hold = match self.current_call_media_authority(call) {
            Ok(()) => None,
            Err(error) if crate::error_policy::approval_retryable(&error) => {
                Some(GateReason::ResyncRequired)
            }
            _ => {
                owned.stop(GateReason::Terminal);
                return;
            }
        };
        let changed_peer = owned.binding.caller != call.caller
            || owned.binding.callee != call.callee
            || owned.binding.call_ref != call.call_ref;
        if changed_peer {
            owned.stop(GateReason::ResyncRequired);
            return;
        }
        if self.voice.recovering(&owned.receipt.call_id) {
            owned.hold_replacement();
            return;
        }
        let reason = if let Some(reason) = authority_hold {
            Some(reason)
        } else if call.gateway_generation.is_none()
            || *self.media_connection_generation.borrow() != call.gateway_generation
        {
            Some(GateReason::ResyncRequired)
        } else if call.media_held {
            Some(if owned.binding.generation == call.gateway_generation {
                GateReason::GatewayHold
            } else {
                GateReason::ResyncRequired
            })
        } else if call.row.state != "active" {
            Some(GateReason::CallNotActive)
        } else {
            None
        };
        let mut running = owned.running.lock().unwrap_or_else(PoisonError::into_inner);
        if reason.is_none() {
            self.restore_held_audio(owned, &mut running);
        }
        if let Some(reason) = reason {
            if running.gate.reason != Some(reason) {
                if running.held_audio.is_none() {
                    running.held_audio =
                        Some(running.replacement_audio.unwrap_or(running.gate.audio_active));
                }
                tracing::info!(target: "rf_diag", kind = "media_hold", stage = "generic_hold",
                    active = running.held_audio.unwrap_or(false), reason_code = ?reason,
                    generation = running.gate.generation);
                running.gate.audio_active = false;
            }
            running.gate.reason = Some(reason);
        } else if running.gate.reason != Some(GateReason::AudioInactive)
            || running.gate.audio_active
        {
            running.gate.reason =
                if running.gate.audio_active { None } else { Some(GateReason::AudioInactive) };
        }
        if let Some(generation) = &call.gateway_generation {
            running.last.receipt.resolution_generation.clone_from(generation);
        }
        owned.sync_pcm(&running);
        Self::sync_video(&mut running, call, reason.is_none());
    }

    fn sync_video(running: &mut Running, call: &super::state::LiveCall, authorized: bool) {
        if let Some(transport) = &running.transport {
            let allowed = authorized && !running.gate.retired;
            let video = &call.row.video;
            let direction = VideoDirection {
                send_enabled: allowed
                    && video.negotiated.is_enabled()
                    && video.local_enabled.is_enabled()
                    && video.peer_receive_enabled.is_enabled(),
                receive_enabled: allowed
                    && video.negotiated.is_enabled()
                    && video.peer_enabled.is_enabled()
                    && video.local_receive_enabled.is_enabled(),
                local_revision: video.local_revision,
                peer_revision: video.peer_revision,
                max_rung: video.max_rung,
            };
            running.video_direction = direction;
            let _ = transport.configure_video(direction);
        }
    }

    fn restore_held_audio(&self, owned: &OwnedMedia, running: &mut Running) {
        if running.gate.retired {
            return;
        }
        let fresh = self.voice.transport(&owned.receipt.call_id).ok();
        let installed = fresh.as_ref().is_some_and(|fresh| {
            running.transport.as_ref().is_some_and(|current| current.same_instance(fresh))
        });
        if installed {
            let intent = running.held_audio.take().or(running.replacement_audio.take());
            if let Some(active) = intent {
                running.gate.audio_active = active;
                tracing::info!(target: "rf_diag", kind = "media_hold", stage = "resumed",
                    active, generation = running.gate.generation);
            }
        }
    }
}

/// A client-owned view of the owner's actual gate and existing two-frame queues.
#[derive(Clone)]
pub(crate) struct NativeVideoHandle {
    running: Arc<Mutex<Running>>,
}

impl NativeVideoHandle {
    fn gate(&self) -> Result<MutexGuard<'_, Running>, FrameRefusal> {
        let state = self.running.try_lock().map_err(|_| FrameRefusal::Busy)?;
        if state.gate.retired {
            return Err(FrameRefusal::HandleClosed);
        }
        if !matches!(state.gate.reason, None | Some(GateReason::AudioInactive)) {
            return Err(FrameRefusal::NotEnabled);
        }
        Ok(state)
    }

    pub(crate) fn submit(&self, unit: AccessUnit) -> Result<(), FrameRefusal> {
        let state = self.gate()?;
        if !state.video_direction.send_enabled {
            return Err(FrameRefusal::NotEnabled);
        }
        let transport = state.transport.as_ref().ok_or(FrameRefusal::NotEnabled)?;
        let frame = VideoFrame {
            metadata: VideoMetadata {
                frame_id: unit.frame_id,
                pts_us: unit.pts_us,
                track_revision: unit.track_revision,
                config_revision: unit.config_revision,
                rotation: u16::from(unit.rotation),
                flags: u16::from(unit.idr) | (u16::from(unit.config) << 1),
            },
            avcc: zeroize::Zeroizing::new(unit.data),
        };
        transport.submit_video(frame).map_err(|error| FrameRefusal::from_error(&error))
    }

    pub(crate) fn take(&self, capacity: usize) -> Result<Option<VideoFrame>, FrameRefusal> {
        let state = self.gate()?;
        if !state.video_direction.receive_enabled {
            return Err(FrameRefusal::NotEnabled);
        }
        state
            .transport
            .as_ref()
            .ok_or(FrameRefusal::NotEnabled)?
            .take_video(capacity)
            .map_err(|error| FrameRefusal::from_error(&error))
    }

    pub(crate) fn status(&self) -> Result<EncoderStatus, FrameRefusal> {
        let state = self.gate()?;
        if !state.video_direction.send_enabled && !state.video_direction.receive_enabled {
            return Err(FrameRefusal::NotEnabled);
        }
        state
            .transport
            .as_ref()
            .ok_or(FrameRefusal::NotEnabled)?
            .video_status()
            .map_err(|error| FrameRefusal::from_error(&error))
    }
}
