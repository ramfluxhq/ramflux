// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One call's video capability. Epoch installs are owned by voice; data uses its own lock.

use super::diagnostics::{Stage, Trace};
use super::{VideoCrypto, VideoFrame, profile};
use crate::{CallMaterial, Error};
use rtc::{media::io::sample_builder::bounded::BoundedH264, rtp::Packet};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, Weak},
    time::Instant,
};
use tokio::sync::Notify;

/// Ciphertext and its sender generation. Retransmission uses the identical bytes.
/// Bytes are accessible only inside a generation-checked submission closure.
pub struct SealedVideo {
    bytes: Vec<u8>,
    generation: u64,
    owner: Weak<Mutex<VideoState>>,
}

/// Non-secret state. Charged memory includes conservative scratch reservations.
#[derive(Clone, Copy, Debug, Default)]
pub struct VideoStatus {
    pub available: bool,
    pub receiver_ssrc: Option<u32>,
    pub unknown_keys: u64,
    pub rejected: u64,
    pub waiting_for_idr: bool,
    pub needs_epoch_update: bool,
    pub fixed_slot_bytes: usize,
    pub charged_dynamic_bytes: usize,
}

#[derive(Clone, Copy)]
enum ReceiveBoundary {
    Complete,
    Partial,
    Discarding,
}

pub(crate) struct VideoState {
    trace: Option<Arc<Trace>>,
    crypto: Option<VideoCrypto>,
    builder: Option<BoundedH264>,
    completed: VecDeque<VideoFrame>,
    generation: u64,
    waiting_idr: bool,
    boundary: ReceiveBoundary,
    unknown_keys: u64,
    rejected: u64,
    wake: Arc<Notify>,
    timer: Option<tokio::task::JoinHandle<()>>,
    closed: bool,
}

impl VideoState {
    pub(crate) fn new(material: &CallMaterial) -> Self {
        let crypto = VideoCrypto::install(material).ok();
        let closed = crypto.is_none();
        Self {
            trace: Trace::new(),
            crypto,
            builder: None,
            completed: VecDeque::with_capacity(2),
            generation: 1,
            waiting_idr: true,
            boundary: ReceiveBoundary::Complete,
            unknown_keys: 0,
            rejected: 0,
            wake: Arc::new(Notify::new()),
            timer: None,
            closed,
        }
    }

    pub(crate) fn install_epoch(&mut self, material: &CallMaterial) {
        if self.closed {
            return;
        }
        let installed = self
            .crypto
            .as_mut()
            .ok_or_else(profile::reject)
            .and_then(|crypto| crypto.install_epoch(material));
        let Some(next) = self.generation.checked_add(1) else {
            self.close();
            return;
        };
        if installed.is_err() {
            self.close();
            return;
        }
        self.generation = next;
        self.record(Stage::EpochInstall, 1);
        self.wake.notify_one();
    }

    pub(crate) fn close(&mut self) {
        if !self.closed {
            self.record(Stage::Closed, 1);
        }
        self.closed = true;
        self.crypto = None;
        self.builder = None;
        self.record(Stage::Cleared, u64::try_from(self.completed.len()).unwrap_or(u64::MAX));
        self.completed.clear();
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
        self.wake.notify_waiters();
        if let Some(trace) = &self.trace {
            trace.report(true);
        }
    }

    fn service(&mut self, now: Instant) {
        if let Some(trace) = &self.trace {
            trace.report(false);
        }
        if let Some(crypto) = self.crypto.as_mut() {
            crypto.expire(now);
        }
        if self.builder.as_mut().is_some_and(|builder| builder.expire(now)) {
            self.record(Stage::SampleExpired, 1);
            self.loss();
        }
    }

    fn loss(&mut self) {
        self.record(Stage::Cleared, u64::try_from(self.completed.len()).unwrap_or(u64::MAX));
        if let Some(builder) = self.builder.as_mut() {
            builder.reset();
        }
        // Pop retains lookahead from the next AU. Reset discards its prefix;
        // drain that AU's suffix before attempting authentication again.
        if !matches!(self.boundary, ReceiveBoundary::Complete) {
            self.boundary = ReceiveBoundary::Discarding;
        }
        self.completed.clear();
        self.waiting_idr = true;
        self.rejected = self.rejected.saturating_add(1);
    }

    fn deadline(&self) -> Option<Instant> {
        self.builder
            .as_ref()
            .and_then(BoundedH264::deadline)
            .into_iter()
            .chain(self.crypto.as_ref().and_then(VideoCrypto::deadline))
            .chain(self.trace.as_ref().and_then(|trace| trace.deadline()))
            .min()
    }

    fn record(&self, stage: Stage, amount: u64) {
        if let Some(trace) = &self.trace {
            trace.add(stage, amount);
        }
    }

    fn packet(&mut self, now: Instant, packet: &Packet) -> Result<(), Error> {
        self.service(now);
        let builder = self.builder.as_ref().ok_or_else(profile::reject)?;
        if packet.header.ssrc != builder.ssrc() {
            return Err(profile::reject());
        }
        if matches!(self.boundary, ReceiveBoundary::Discarding) {
            if packet.header.marker {
                self.boundary = ReceiveBoundary::Complete;
            }
            self.record(Stage::Ignored, 1);
            return Ok(());
        }
        self.boundary =
            if packet.header.marker { ReceiveBoundary::Complete } else { ReceiveBoundary::Partial };
        let builder = self.builder.as_mut().ok_or_else(profile::reject)?;
        if !builder.push(now, packet) {
            self.record(Stage::SampleRejected, 1);
            self.loss();
            return Err(profile::reject());
        }
        for _ in 0..4 {
            let builder = self.builder.as_mut().ok_or_else(profile::reject)?;
            let rejected = builder.rejected_samples();
            let sample = builder.pop(now);
            if builder.rejected_samples() != rejected {
                self.record(Stage::SampleRejected, 1);
                self.loss();
                return Err(profile::reject());
            }
            let Some(sample) = sample else {
                break;
            };
            self.record(Stage::Assembled, 1);
            let result = self.crypto.as_mut().ok_or_else(profile::reject)?.open(&sample.data);
            match result {
                Ok(Some(frame)) => {
                    self.record(Stage::Authenticated, 1);
                    if self.waiting_idr && frame.metadata.flags & 3 != 3 {
                        self.record(Stage::WaitingIdr, 1);
                        continue;
                    }
                    if self.completed.len() >= 2 {
                        self.record(Stage::DroppedFull, 1);
                        self.loss();
                        return Err(profile::reject());
                    }
                    self.waiting_idr = false;
                    self.completed.push_back(frame);
                    self.record(Stage::Queued, 1);
                }
                Ok(None) => {
                    self.record(Stage::UnknownKey, 1);
                    self.unknown_keys = self.unknown_keys.saturating_add(1);
                }
                Err(error) => {
                    self.record(Stage::AuthFailed, 1);
                    self.loss();
                    self.wake.notify_one();
                    return Err(error);
                }
            }
        }
        self.wake.notify_one();
        Ok(())
    }
}

impl Drop for VideoState {
    fn drop(&mut self) {
        self.close();
    }
}

/// Video data has a separate mutex; the voice epoch owner serializes key installation.
#[derive(Clone)]
pub struct VideoFoundation {
    shared: Arc<Mutex<VideoState>>,
    trace: Option<Arc<Trace>>,
}

impl VideoFoundation {
    pub(crate) fn new(shared: Arc<Mutex<VideoState>>) -> Self {
        let trace = shared.lock().ok().and_then(|state| state.trace.clone());
        Self { shared, trace }
    }

    pub(super) fn record(&self, stage: Stage) {
        if let Some(trace) = &self.trace {
            trace.add(stage, 1);
        }
    }

    pub(crate) fn arm(shared: &Arc<Mutex<VideoState>>) -> Result<(), Error> {
        let mut guard = shared.lock().map_err(|_| profile::reject())?;
        let state = &mut *guard;
        if state.closed || state.timer.is_some() {
            return Ok(());
        }
        let weak = Arc::downgrade(shared);
        let wake = Arc::clone(&state.wake);
        state.timer = Some(tokio::spawn(run_deadlines(weak, wake)));
        Ok(())
    }

    /// Replaces the negotiated receive SSRC, releasing the previous builder first.
    /// # Errors
    /// Refuses a closed/poisoned owner. No builder exists before this explicit admission.
    pub fn admit_ssrc(&self, ssrc: u32) -> Result<(), Error> {
        let mut guard = self.shared.lock().map_err(|_| profile::reject())?;
        let state = &mut *guard;
        if state.closed {
            return Err(profile::reject());
        }
        state.record(Stage::ReceiverReset, 1);
        state.builder = None;
        state.record(Stage::Cleared, u64::try_from(state.completed.len()).unwrap_or(u64::MAX));
        state.completed.clear();
        state.waiting_idr = true;
        state.boundary = ReceiveBoundary::Complete;
        state.builder = Some(BoundedH264::new(ssrc));
        state.wake.notify_one();
        Ok(())
    }

    /// Releases the receive builder/queued plaintext when the peer track is disabled or ends.
    /// # Errors
    /// Poisoned video lock.
    pub fn release_receiver(&self) -> Result<(), Error> {
        let mut state = self.shared.lock().map_err(|_| profile::reject())?;
        state.record(Stage::ReceiverReleased, 1);
        state.builder = None;
        state.record(Stage::Cleared, u64::try_from(state.completed.len()).unwrap_or(u64::MAX));
        state.completed.clear();
        state.waiting_idr = true;
        state.boundary = ReceiveBoundary::Complete;
        Ok(())
    }

    /// Seals an AU with the move-only sender. There is no library packetizer replacement.
    /// # Errors
    /// Invalid profile, retired owner, exhausted counter or failed encryption.
    pub fn seal(&self, frame: &VideoFrame) -> Result<SealedVideo, Error> {
        let mut guard = self.shared.lock().map_err(|_| profile::reject())?;
        let state = &mut *guard;
        let bytes = state.crypto.as_mut().ok_or_else(profile::reject)?.seal(frame)?;
        Ok(SealedVideo { bytes, generation: state.generation, owner: Arc::downgrade(&self.shared) })
    }

    /// Snapshot the sender fence before queueing unsealed work.
    /// # Errors
    /// Poisoned or closed video owner.
    pub(crate) fn generation(&self) -> Result<u64, Error> {
        let state = self.shared.try_lock().map_err(|_| super::FrameRefusal::Busy.error())?;
        if state.closed {
            return Err(super::FrameRefusal::HandleClosed.error());
        }
        Ok(state.generation)
    }

    /// Seal outside the account actor, only if the admission fence is still current.
    /// # Errors
    /// Retired generation, invalid profile or encryption failure.
    pub(crate) fn seal_at(
        &self,
        frame: &VideoFrame,
        generation: u64,
    ) -> Result<SealedVideo, Error> {
        let mut state = self.shared.lock().map_err(|_| profile::reject())?;
        if state.closed || state.generation != generation {
            return Err(profile::reject());
        }
        let bytes = state.crypto.as_mut().ok_or_else(profile::reject)?.seal(frame)?;
        Ok(SealedVideo { bytes, generation, owner: Arc::downgrade(&self.shared) })
    }

    /// Fence local sender work without discarding independent peer receive state.
    /// # Errors
    /// Poisoned/closed owner or generation exhaustion.
    pub(crate) fn fence_sender(&self) -> Result<(), Error> {
        let mut state = self.shared.lock().map_err(|_| profile::reject())?;
        if state.closed {
            return Err(profile::reject());
        }
        state.generation = state.generation.checked_add(1).ok_or_else(profile::reject)?;
        state.record(Stage::SenderFence, 1);
        Ok(())
    }

    /// Erase all video material after an authority/retirement failure. Voice remains independent.
    pub fn close(&self) {
        self.shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner).close();
    }

    /// Checks the generation immediately before synchronous packet submission/retransmission.
    /// The epoch/close lock stays held for the submission; the closure must not await/reenter.
    /// # Errors
    /// Refuses ciphertext from a retired sender generation, or a closed owner.
    pub fn submit<T>(
        &self,
        frame: &SealedVideo,
        send: impl FnOnce(&[u8]) -> T,
    ) -> Result<T, Error> {
        let guard = self.shared.lock().map_err(|_| profile::reject())?;
        let state = &*guard;
        if state.closed
            || state.generation != frame.generation
            || !Weak::ptr_eq(&frame.owner, &Arc::downgrade(&self.shared))
        {
            return Err(profile::reject());
        }
        Ok(send(&frame.bytes))
    }

    /// Feeds an admitted video packet after the caller's SRTP processing.
    /// # Errors
    /// Unadmitted SSRC, bounds, AU/FU discontinuity or failed authentication.
    pub fn push_rtp(&self, packet: &Packet) -> Result<(), Error> {
        self.shared.lock().map_err(|_| profile::reject())?.packet(Instant::now(), packet)
    }

    /// Takes a fully authenticated AVCC AU, never a submitted local frame.
    /// # Errors
    /// Poisoned owner lock.
    pub fn take(&self) -> Result<Option<VideoFrame>, Error> {
        self.take_if_fits(48_000)
    }

    /// Takes one remote frame only if its AVCC fits; an undersized buffer retains the head.
    /// # Errors
    /// Poisoned owner or an output buffer smaller than the next AU.
    pub fn take_if_fits(&self, capacity: usize) -> Result<Option<VideoFrame>, Error> {
        self.take_checked(capacity, None)
    }

    /// Discards stale authenticated track metadata before checking the native output capacity.
    /// # Errors
    /// Poisoned owner or an output buffer smaller than the next current-track AU.
    pub fn take_for_revision(
        &self,
        capacity: usize,
        revision: u32,
    ) -> Result<Option<VideoFrame>, Error> {
        self.take_checked(capacity, Some(revision))
    }

    fn take_checked(
        &self,
        capacity: usize,
        revision: Option<u32>,
    ) -> Result<Option<VideoFrame>, Error> {
        let mut guard = self.shared.try_lock().map_err(|_| super::FrameRefusal::Busy.error())?;
        guard.service(Instant::now());
        if let Some(revision) = revision {
            while guard
                .completed
                .front()
                .is_some_and(|frame| frame.metadata.track_revision < revision)
            {
                guard.completed.pop_front();
                guard.record(Stage::Stale, 1);
            }
            // Signalling can arrive after authenticated media. Keep the bounded future AU.
            if guard.completed.front().is_some_and(|frame| frame.metadata.track_revision > revision)
            {
                return Ok(None);
            }
        }
        if guard.completed.front().is_some_and(|frame| frame.avcc.len() > capacity) {
            return Err(Error::rejected("video buffer too small"));
        }
        let frame = guard.completed.pop_front();
        if frame.is_some() {
            guard.record(Stage::Taken, 1);
        }
        Ok(frame)
    }

    /// Fences queued sender jobs and discards old track AUs without resetting counters/keys.
    /// # Errors
    /// Poisoned/closed owner or generation exhaustion.
    pub fn reset_track(&self) -> Result<(), Error> {
        let mut state = self.shared.lock().map_err(|_| profile::reject())?;
        if state.closed {
            return Err(profile::reject());
        }
        state.generation = state.generation.checked_add(1).ok_or_else(profile::reject)?;
        state.loss();
        Ok(())
    }

    /// Drops affected AU/FU/output state on declared transport loss.
    /// # Errors
    /// Poisoned owner lock.
    pub fn declare_loss(&self) -> Result<(), Error> {
        self.shared.lock().map_err(|_| profile::reject())?.loss();
        Ok(())
    }

    /// Erases departed identities before the commit hook installs the new epoch.
    /// The shared SDK owner resolves identities to their OLD leaves, including leaf reuse.
    /// # Errors
    /// More than 32 leaves, or a poisoned owner lock.
    pub fn retire_leaves(&self, leaves: &[u32]) -> Result<(), Error> {
        if leaves.len() > 32 {
            return Err(profile::reject());
        }
        if leaves.is_empty() {
            return Ok(());
        }
        let mut guard = self.shared.lock().map_err(|_| profile::reject())?;
        let state = &mut *guard;
        if let Some(crypto) = state.crypto.as_mut() {
            crypto.retire_leaves(leaves);
        }
        state.loss();
        Ok(())
    }

    /// Target-specific sequence-slot cost even while the builder is unallocated.
    #[must_use]
    pub const fn fixed_slot_bytes() -> usize {
        BoundedH264::slot_bytes()
    }

    pub(super) fn try_available(&self) -> Result<bool, Error> {
        let state = self.shared.try_lock().map_err(|_| super::FrameRefusal::Busy.error())?;
        Ok(!state.closed)
    }

    /// Reads counters and key exhaustion without exposing material.
    /// # Errors
    /// Poisoned owner lock.
    pub fn status(&self) -> Result<VideoStatus, Error> {
        let mut guard = self.shared.lock().map_err(|_| profile::reject())?;
        let state = &mut *guard;
        state.service(Instant::now());
        Ok(VideoStatus {
            available: !state.closed,
            receiver_ssrc: state.builder.as_ref().map(BoundedH264::ssrc),
            unknown_keys: state.unknown_keys,
            rejected: state.rejected,
            waiting_for_idr: state.waiting_idr,
            needs_epoch_update: state.crypto.as_ref().is_some_and(VideoCrypto::needs_update),
            fixed_slot_bytes: Self::fixed_slot_bytes(),
            charged_dynamic_bytes: state.builder.as_ref().map_or(0, BoundedH264::charged_bytes),
        })
    }
}

async fn run_deadlines(shared: Weak<Mutex<VideoState>>, wake: Arc<Notify>) {
    loop {
        let notified = wake.notified();
        let deadline = {
            let Some(shared) = shared.upgrade() else { return };
            let Ok(mut guard) = shared.lock() else { return };
            if guard.closed {
                return;
            }
            guard.service(Instant::now());
            guard.deadline()
        };
        if let Some(deadline) = deadline {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {}
                () = notified => {}
            }
        } else {
            notified.await;
        }
    }
}
