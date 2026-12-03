// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! One call's dormant video capability, sharing the voice key-owner lock.

use super::{VideoCrypto, VideoFrame, profile};
use crate::{CallMaterial, Error, crypto::FrameCrypto};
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
    owner: Weak<Mutex<FrameCrypto>>,
}

/// Non-secret state. Charged memory includes conservative scratch reservations.
#[derive(Clone, Copy, Debug, Default)]
pub struct VideoStatus {
    pub unknown_keys: u64,
    pub rejected: u64,
    pub waiting_for_idr: bool,
    pub needs_epoch_update: bool,
    pub fixed_slot_bytes: usize,
    pub charged_dynamic_bytes: usize,
}

pub(crate) struct VideoState {
    crypto: Option<VideoCrypto>,
    builder: Option<BoundedH264>,
    completed: VecDeque<VideoFrame>,
    generation: u64,
    waiting_idr: bool,
    unknown_keys: u64,
    rejected: u64,
    wake: Arc<Notify>,
    timer: Option<tokio::task::JoinHandle<()>>,
    closed: bool,
}

impl VideoState {
    pub(crate) fn new(material: &CallMaterial) -> Result<Self, Error> {
        Ok(Self {
            crypto: Some(VideoCrypto::install(material)?),
            builder: None,
            completed: VecDeque::with_capacity(2),
            generation: 1,
            waiting_idr: true,
            unknown_keys: 0,
            rejected: 0,
            wake: Arc::new(Notify::new()),
            timer: None,
            closed: false,
        })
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
        self.wake.notify_one();
    }

    pub(crate) fn close(&mut self) {
        self.closed = true;
        self.crypto = None;
        self.builder = None;
        self.completed.clear();
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
        self.wake.notify_waiters();
    }

    fn service(&mut self, now: Instant) {
        if let Some(crypto) = self.crypto.as_mut() {
            crypto.expire(now);
        }
        if self.builder.as_mut().is_some_and(|builder| builder.expire(now)) {
            self.loss();
        }
    }

    fn loss(&mut self) {
        if let Some(builder) = self.builder.as_mut() {
            builder.reset();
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
            .min()
    }

    fn packet(&mut self, now: Instant, packet: &Packet) -> Result<(), Error> {
        self.service(now);
        let builder = self.builder.as_mut().ok_or_else(profile::reject)?;
        if packet.header.ssrc != builder.ssrc() {
            return Err(profile::reject());
        }
        if !builder.push(now, packet) {
            self.loss();
            return Err(profile::reject());
        }
        for _ in 0..4 {
            let builder = self.builder.as_mut().ok_or_else(profile::reject)?;
            let rejected = builder.rejected_samples();
            let sample = builder.pop(now);
            if builder.rejected_samples() != rejected {
                self.loss();
                return Err(profile::reject());
            }
            let Some(sample) = sample else {
                break;
            };
            let result = self.crypto.as_mut().ok_or_else(profile::reject)?.open(&sample.data);
            match result {
                Ok(Some(frame)) => {
                    if self.waiting_idr && frame.metadata.flags & 3 != 3 {
                        continue;
                    }
                    if self.completed.len() >= 2 {
                        self.loss();
                        return Err(profile::reject());
                    }
                    self.waiting_idr = false;
                    self.completed.push_back(frame);
                }
                Ok(None) => self.unknown_keys = self.unknown_keys.saturating_add(1),
                Err(error) => {
                    self.loss();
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

/// Library capability under the SAME mutex/epoch install as voice, not a host media path.
/// Only unit 2 may admit a negotiated SSRC and connect its packets to this capability.
pub struct VideoFoundation {
    shared: Arc<Mutex<FrameCrypto>>,
}

impl VideoFoundation {
    pub(crate) fn new(shared: Arc<Mutex<FrameCrypto>>) -> Self {
        Self { shared }
    }

    pub(crate) fn arm(shared: &Arc<Mutex<FrameCrypto>>) -> Result<(), Error> {
        let mut guard = shared.lock().map_err(|_| profile::reject())?;
        let state = &mut guard.video;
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
        let state = &mut guard.video;
        if state.closed {
            return Err(profile::reject());
        }
        state.builder = None;
        state.completed.clear();
        state.waiting_idr = true;
        state.builder = Some(BoundedH264::new(ssrc));
        state.wake.notify_one();
        Ok(())
    }

    /// Seals an AU with the move-only sender. There is no library packetizer replacement.
    /// # Errors
    /// Invalid profile, retired owner, exhausted counter or failed encryption.
    pub fn seal(&self, frame: &VideoFrame) -> Result<SealedVideo, Error> {
        let mut guard = self.shared.lock().map_err(|_| profile::reject())?;
        let state = &mut guard.video;
        let bytes = state.crypto.as_mut().ok_or_else(profile::reject)?.seal(frame)?;
        Ok(SealedVideo { bytes, generation: state.generation, owner: Arc::downgrade(&self.shared) })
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
        let state = &guard.video;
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
        self.shared.lock().map_err(|_| profile::reject())?.video.packet(Instant::now(), packet)
    }

    /// Takes a fully authenticated AVCC AU, never a submitted local frame.
    /// # Errors
    /// Poisoned owner lock.
    pub fn take(&self) -> Result<Option<VideoFrame>, Error> {
        let mut guard = self.shared.lock().map_err(|_| profile::reject())?;
        guard.video.service(Instant::now());
        Ok(guard.video.completed.pop_front())
    }

    /// Drops affected AU/FU/output state on declared transport loss.
    /// # Errors
    /// Poisoned owner lock.
    pub fn declare_loss(&self) -> Result<(), Error> {
        self.shared.lock().map_err(|_| profile::reject())?.video.loss();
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
        let state = &mut guard.video;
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

    /// Reads counters and key exhaustion without exposing material.
    /// # Errors
    /// Poisoned owner lock.
    pub fn status(&self) -> Result<VideoStatus, Error> {
        let mut guard = self.shared.lock().map_err(|_| profile::reject())?;
        let state = &mut guard.video;
        state.service(Instant::now());
        Ok(VideoStatus {
            unknown_keys: state.unknown_keys,
            rejected: state.rejected,
            waiting_for_idr: state.waiting_idr,
            needs_epoch_update: state.crypto.as_ref().is_some_and(VideoCrypto::needs_update),
            fixed_slot_bytes: Self::fixed_slot_bytes(),
            charged_dynamic_bytes: state.builder.as_ref().map_or(0, BoundedH264::charged_bytes),
        })
    }
}

async fn run_deadlines(shared: Weak<Mutex<FrameCrypto>>, wake: Arc<Notify>) {
    loop {
        let notified = wake.notified();
        let deadline = {
            let Some(shared) = shared.upgrade() else { return };
            let Ok(mut guard) = shared.lock() else { return };
            if guard.video.closed {
                return;
            }
            guard.video.service(Instant::now());
            guard.video.deadline()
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
