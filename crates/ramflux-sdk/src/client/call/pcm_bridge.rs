// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Lock-free PCM bridge between host audio callbacks and the engine workers (C0 bounds).
//!
//! One process-wide slot: the audio reservation already admits one in-process session at a
//! time. Storage is static: 5 capture frames and 10 render frames of atomic samples
//! (28,800 bytes), so the callbacks never allocate. Callbacks use only atomics: no lock, no
//! registry lookup, no logging, no I/O, no waiting. Publish, bind and drain run on the
//! account writer under `CONTROL`, never from a callback.
//!
//! Stale-frame policy (controller decision, overrules checkpoint 2; C0:35-48): the render
//! callback is the only consumer. When more than `RENDER_TARGET_DEPTH` frames are queued, it
//! discards the oldest ones (consumer side, lock-free) until the newest remain, then renders
//! one. The producer never evicts. A full ring (last resort, host not reading) makes the
//! producer drop the new frame and count it in `render_drops`.
//!
//! Threading (C0 SPSC rule): at most one host thread calls capture and at most one calls
//! render for a given `media_token` at a time. The two may run concurrently with each other.
//! Concurrent callers of the same endpoint can overwrite a slot and garble a frame; memory
//! stays safe because every shared field is an atomic.

use crate::client::call::media_contract::PCM_FRAME_SAMPLES;
use std::sync::atomic::{AtomicBool, AtomicI16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const FRAME: usize = PCM_FRAME_SAMPLES;
const CAPTURE_FRAMES: usize = 5;
const RENDER_FRAMES: usize = 10;
/// Frames the render callback keeps queued after discarding the stale backlog.
#[cfg(feature = "c-abi")]
const RENDER_TARGET_DEPTH: usize = 2;
/// Recent closed tokens remembered per process; older tokens read as unknown.
const RECEIPT_CAP: usize = 128;

/// Callback refusal codes. The numeric values are the C ABI codes (C0 results).
#[cfg(feature = "c-abi")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum PcmError {
    /// Stale generation, foreign token or client, or unknown token.
    InvalidArgument = 1,
    /// Valid session whose SDK authority or OS audio gate is closed.
    PermissionDenied = 12,
    /// Capture ring full: the new frame was dropped.
    RateLimited = 15,
    /// Retired token or client.
    Closed = 26,
}

/// Single-producer, single-consumer ring of whole frames over shared atomic samples. Each
/// frame carries the fence epoch current when it was queued; stale epochs are discarded.
struct Ring<const F: usize> {
    head: AtomicUsize,
    tail: AtomicUsize,
}

/// Sample atomics and per-frame epoch tags of one ring.
#[derive(Clone, Copy)]
struct Storage<'a> {
    samples: &'a [AtomicI16],
    tags: &'a [AtomicU64],
}

impl<const F: usize> Ring<F> {
    const fn new() -> Self {
        Self { head: AtomicUsize::new(0), tail: AtomicUsize::new(0) }
    }

    /// Producer only. Returns `false` when the ring is full or the shape is wrong.
    fn push(&self, storage: Storage<'_>, tag: u64, frame: &[i16]) -> bool {
        let tail = self.tail.load(Ordering::Relaxed);
        if tail.wrapping_sub(self.head.load(Ordering::Acquire)) >= F || frame.len() != FRAME {
            return false;
        }
        let index = tail % F;
        let base = index * FRAME;
        let Some(window) = storage.samples.get(base..base + FRAME) else { return false };
        let Some(slot_tag) = storage.tags.get(index) else { return false };
        for (slot, sample) in window.iter().zip(frame) {
            slot.store(*sample, Ordering::Relaxed);
        }
        slot_tag.store(tag, Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Consumer only. Copies the oldest frame into `out` and returns its epoch tag.
    fn pop(&self, storage: Storage<'_>, out: &mut [i16]) -> Option<u64> {
        let head = self.head.load(Ordering::Relaxed);
        if head == self.tail.load(Ordering::Acquire) || out.len() != FRAME {
            return None;
        }
        let index = head % F;
        let base = index * FRAME;
        let window = storage.samples.get(base..base + FRAME)?;
        let tag = storage.tags.get(index)?.load(Ordering::Relaxed);
        for (sample, slot) in out.iter_mut().zip(window) {
            *sample = slot.load(Ordering::Relaxed);
        }
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(tag)
    }

    /// Frames currently queued. Exact for the consumer; the producer can only add to it.
    #[cfg(feature = "c-abi")]
    fn len(&self) -> usize {
        self.tail.load(Ordering::Acquire).wrapping_sub(self.head.load(Ordering::Relaxed))
    }

    /// Consumer only. Discards the oldest frame without copying it.
    #[cfg(feature = "c-abi")]
    fn skip(&self) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        if head == self.tail.load(Ordering::Acquire) {
            return false;
        }
        self.head.store(head.wrapping_add(1), Ordering::Release);
        true
    }

    /// Empty the ring and zero its storage. Only after both endpoints have stopped.
    fn reset(&self, storage: Storage<'_>) {
        self.head.store(0, Ordering::SeqCst);
        self.tail.store(0, Ordering::SeqCst);
        for sample in storage.samples {
            sample.store(0, Ordering::Relaxed);
        }
        for tag in storage.tags {
            tag.store(0, Ordering::Relaxed);
        }
    }
}

struct Slot {
    published: AtomicBool,
    open: AtomicBool,
    token: AtomicU64,
    client: AtomicU64,
    generation: AtomicU64,
    /// Callbacks and worker frame copies inside the bridge; drain waits for zero.
    guards: AtomicUsize,
    /// Fence epoch: bumped once per generation change, after in-flight callbacks drain.
    epoch: AtomicU64,
    /// Generation whose epoch fence has completed; activation requires it.
    fenced: AtomicU64,
    /// Captured frames removed by the pump.
    capture_popped: AtomicU64,
    /// Capture frames discarded at the generation fence.
    capture_stale: AtomicU64,
    /// Decoded frames accepted by the render ring.
    render_in: AtomicU64,
    /// Frames served by the render callback.
    render_served: AtomicU64,
    /// Render frames discarded at the generation fence.
    render_stale: AtomicU64,
    /// Pump transmit failures.
    tx_errors: AtomicU64,
    /// Cumulative pump transmit duration in microseconds.
    tx_wait_us: AtomicU64,
    /// Longest pump transmit duration in microseconds.
    tx_wait_max_us: AtomicU64,
    /// Cumulative pump receive-drain duration in microseconds.
    rx_drain_us: AtomicU64,
    captured: AtomicU64,
    capture_drops: AtomicU64,
    render_underruns: AtomicU64,
    /// Producer-side last-resort drops of a decoded frame (ring full).
    render_drops: AtomicU64,
    /// Consumer-side discards of stale queued frames (render callback policy).
    #[cfg(feature = "c-abi")]
    render_discards: AtomicU64,
    capture: Ring<CAPTURE_FRAMES>,
    render: Ring<RENDER_FRAMES>,
    capture_samples: [AtomicI16; CAPTURE_FRAMES * FRAME],
    capture_tags: [AtomicU64; CAPTURE_FRAMES],
    render_samples: [AtomicI16; RENDER_FRAMES * FRAME],
    render_tags: [AtomicU64; RENDER_FRAMES],
}

static SLOT: Slot = Slot {
    published: AtomicBool::new(false),
    open: AtomicBool::new(false),
    token: AtomicU64::new(0),
    client: AtomicU64::new(0),
    generation: AtomicU64::new(0),
    epoch: AtomicU64::new(1),
    fenced: AtomicU64::new(0),
    guards: AtomicUsize::new(0),
    capture_popped: AtomicU64::new(0),
    capture_stale: AtomicU64::new(0),
    render_in: AtomicU64::new(0),
    render_served: AtomicU64::new(0),
    render_stale: AtomicU64::new(0),
    tx_errors: AtomicU64::new(0),
    tx_wait_us: AtomicU64::new(0),
    tx_wait_max_us: AtomicU64::new(0),
    rx_drain_us: AtomicU64::new(0),
    captured: AtomicU64::new(0),
    capture_drops: AtomicU64::new(0),
    render_underruns: AtomicU64::new(0),
    render_drops: AtomicU64::new(0),
    #[cfg(feature = "c-abi")]
    render_discards: AtomicU64::new(0),
    capture: Ring::new(),
    render: Ring::new(),
    capture_samples: [const { AtomicI16::new(0) }; CAPTURE_FRAMES * FRAME],
    capture_tags: [const { AtomicU64::new(0) }; CAPTURE_FRAMES],
    render_samples: [const { AtomicI16::new(0) }; RENDER_FRAMES * FRAME],
    render_tags: [const { AtomicU64::new(0) }; RENDER_FRAMES],
};

fn capture_storage() -> Storage<'static> {
    Storage { samples: &SLOT.capture_samples, tags: &SLOT.capture_tags }
}

fn render_storage() -> Storage<'static> {
    Storage { samples: &SLOT.render_samples, tags: &SLOT.render_tags }
}

static RECEIPTS: [AtomicU64; RECEIPT_CAP] = [const { AtomicU64::new(0) }; RECEIPT_CAP];
static RECEIPT_NEXT: AtomicUsize = AtomicUsize::new(0);

/// Serializes publish, bind, retire and drain. Callbacks never take it.
static CONTROL: Mutex<()> = Mutex::new(());

/// Drain deadline for the writer. A deadline is not proof of drain: storage stays live.
pub(crate) const DRAIN_DEADLINE: Duration = Duration::from_secs(5);

/// Proof that one callback is inside the bridge. Dropping it releases the guard.
struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        SLOT.guards.fetch_sub(1, Ordering::SeqCst);
    }
}

fn control() -> std::sync::MutexGuard<'static, ()> {
    CONTROL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Enter the bridge for one callback. Counts the guard before reading the published fields,
/// so a concurrent retire either sees this guard or this call sees the retired state.
#[cfg(feature = "c-abi")]
fn enter(client: u64, token: u64, generation: u64) -> Result<Guard, PcmError> {
    SLOT.guards.fetch_add(1, Ordering::SeqCst);
    let guard = Guard;
    // Tokens and clients are nonzero. Zero is also the empty marker of RECEIPTS, and an unbound
    // slot holds client 0: neither may ever match a callback.
    if token == 0 || client == 0 {
        return Err(PcmError::InvalidArgument);
    }
    if SLOT.published.load(Ordering::SeqCst)
        && SLOT.token.load(Ordering::SeqCst) == token
        && SLOT.client.load(Ordering::SeqCst) == client
    {
        if SLOT.generation.load(Ordering::SeqCst) != generation {
            return Err(PcmError::InvalidArgument);
        }
        return if SLOT.open.load(Ordering::SeqCst) {
            Ok(guard)
        } else {
            Err(PcmError::PermissionDenied)
        };
    }
    if RECEIPTS.iter().any(|receipt| receipt.load(Ordering::SeqCst) == token) {
        return Err(PcmError::Closed);
    }
    Err(PcmError::InvalidArgument)
}

/// Capture callback body: one 960-sample frame into the capture ring (producer side).
/// Touches: slot atomics, the capture ring and its atomics, capture counters. Nothing else.
#[cfg(feature = "c-abi")]
pub(crate) fn capture_frame(
    client: u64,
    token: u64,
    generation: u64,
    frame: &[i16],
) -> Result<(), PcmError> {
    let _guard = enter(client, token, generation)?;
    let epoch = SLOT.epoch.load(Ordering::SeqCst);
    if SLOT.capture.push(capture_storage(), epoch, frame) {
        SLOT.captured.fetch_add(1, Ordering::Relaxed);
        Ok(())
    } else {
        SLOT.capture_drops.fetch_add(1, Ordering::Relaxed);
        Err(PcmError::RateLimited)
    }
}

/// Render callback body: one 960-sample frame from the render ring (consumer side).
/// Touches: slot atomics, the render ring and its atomics, render counters. On every
/// failure the valid buffer is zeroed; underrun is zero-filled success.
/// Touches: slot atomics, render ring atomics, `out` (the host buffer). Nothing else.
#[cfg(feature = "c-abi")]
pub(crate) fn render_frame(
    client: u64,
    token: u64,
    generation: u64,
    out: &mut [i16],
) -> Result<(), PcmError> {
    let _guard = match enter(client, token, generation) {
        Ok(guard) => guard,
        Err(error) => {
            out.fill(0);
            return Err(error);
        }
    };
    let epoch = SLOT.epoch.load(Ordering::SeqCst);
    // Stale backlog (C0:35-48): keep the newest RENDER_TARGET_DEPTH frames, discard older ones.
    for _ in 0..RENDER_FRAMES {
        if SLOT.render.len() <= RENDER_TARGET_DEPTH || !SLOT.render.skip() {
            break;
        }
        SLOT.render_discards.fetch_add(1, Ordering::Relaxed);
    }
    // Frames queued before the last generation fence are stale too: skip them, bounded.
    for _ in 0..=RENDER_FRAMES {
        match SLOT.render.pop(render_storage(), out) {
            Some(tag) if tag == epoch => {
                SLOT.render_served.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            Some(_) => {
                SLOT.render_stale.fetch_add(1, Ordering::Relaxed);
            }
            None => break,
        }
    }
    SLOT.render_underruns.fetch_add(1, Ordering::Relaxed);
    out.fill(0);
    Ok(())
}

/// Make a fresh, closed slot callable for `token`. Refuses while another token is live.
pub(crate) fn publish(token: u64, generation: u64) -> Result<(), crate::SdkError> {
    let _control = control();
    if SLOT.published.load(Ordering::SeqCst) || SLOT.guards.load(Ordering::SeqCst) != 0 {
        return Err(crate::SdkError::LocalBus("voice call: audio bridge busy".into()));
    }
    SLOT.open.store(false, Ordering::SeqCst);
    SLOT.client.store(0, Ordering::SeqCst);
    SLOT.token.store(token, Ordering::SeqCst);
    SLOT.generation.store(generation, Ordering::SeqCst);
    SLOT.capture.reset(capture_storage());
    SLOT.render.reset(render_storage());
    // Counters are per session: a new token starts from zero, never from the last call's totals.
    SLOT.capture_popped.store(0, Ordering::SeqCst);
    SLOT.capture_stale.store(0, Ordering::SeqCst);
    SLOT.render_in.store(0, Ordering::SeqCst);
    SLOT.render_served.store(0, Ordering::SeqCst);
    SLOT.render_stale.store(0, Ordering::SeqCst);
    SLOT.tx_errors.store(0, Ordering::SeqCst);
    SLOT.tx_wait_us.store(0, Ordering::SeqCst);
    SLOT.tx_wait_max_us.store(0, Ordering::SeqCst);
    SLOT.rx_drain_us.store(0, Ordering::SeqCst);
    SLOT.captured.store(0, Ordering::SeqCst);
    SLOT.capture_drops.store(0, Ordering::SeqCst);
    SLOT.render_underruns.store(0, Ordering::SeqCst);
    SLOT.render_drops.store(0, Ordering::SeqCst);
    #[cfg(feature = "c-abi")]
    SLOT.render_discards.store(0, Ordering::SeqCst);
    SLOT.fenced.store(generation, Ordering::SeqCst);
    SLOT.published.store(true, Ordering::SeqCst);
    Ok(())
}

/// Bind the C client handle that opened `token`. Returns `false` for any other token.
#[cfg(feature = "c-abi")]
pub(crate) fn bind_client(token: u64, client: u64) -> bool {
    let _control = control();
    if client == 0
        || !SLOT.published.load(Ordering::SeqCst)
        || SLOT.token.load(Ordering::SeqCst) != token
    {
        return false;
    }
    SLOT.client.store(client, Ordering::SeqCst);
    true
}

/// Unpublish first: no new callback passes after this returns. Then remember the token.
pub(crate) fn retire(token: u64) {
    let _control = control();
    if !SLOT.published.load(Ordering::SeqCst) || SLOT.token.load(Ordering::SeqCst) != token {
        return;
    }
    SLOT.published.store(false, Ordering::SeqCst);
    SLOT.open.store(false, Ordering::SeqCst);
    let index = RECEIPT_NEXT.fetch_add(1, Ordering::SeqCst) % RECEIPT_CAP;
    if let Some(receipt) = RECEIPTS.get(index) {
        receipt.store(token, Ordering::SeqCst);
    }
}

/// Wait for in-flight callbacks, then wipe the rings and identity. Call only after the
/// engine that uses the rings has stopped. Returns `false` at the deadline, keeping storage.
pub(crate) fn drain(token: u64, deadline: Duration) -> bool {
    let _control = control();
    if SLOT.token.load(Ordering::SeqCst) != token {
        return true;
    }
    let started = Instant::now();
    while SLOT.guards.load(Ordering::SeqCst) != 0 {
        if started.elapsed() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    SLOT.capture.reset(capture_storage());
    SLOT.render.reset(render_storage());
    SLOT.client.store(0, Ordering::SeqCst);
    SLOT.generation.store(0, Ordering::SeqCst);
    SLOT.token.store(0, Ordering::SeqCst);
    true
}

/// Count worker frame copies as well as callbacks before any reset or epoch fence.
fn worker_guard(token: u64) -> Option<Guard> {
    SLOT.guards.fetch_add(1, Ordering::SeqCst);
    let guard = Guard;
    if token == 0
        || !SLOT.published.load(Ordering::SeqCst)
        || SLOT.token.load(Ordering::SeqCst) != token
        || !SLOT.open.load(Ordering::SeqCst)
    {
        return None;
    }
    Some(guard)
}

/// One captured frame for the voice pump. `None` when the ring is empty or the epoch is stale.
pub(crate) fn pop_capture(token: u64) -> Option<[i16; FRAME]> {
    let _guard = worker_guard(token)?;
    let mut frame = [0_i16; FRAME];
    let tag = SLOT.capture.pop(capture_storage(), &mut frame)?;
    SLOT.capture_popped.fetch_add(1, Ordering::Relaxed);
    if tag == SLOT.epoch.load(Ordering::SeqCst) {
        Some(frame)
    } else {
        SLOT.capture_stale.fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// Queue one decoded frame for the render callback. Drops it when the ring is full.
pub(crate) fn push_render(token: u64, frame: &[i16]) -> bool {
    let Some(_guard) = worker_guard(token) else { return false };
    let epoch = SLOT.epoch.load(Ordering::SeqCst);
    if SLOT.render.push(render_storage(), epoch, frame) {
        SLOT.render_in.fetch_add(1, Ordering::Relaxed);
        true
    } else {
        SLOT.render_drops.fetch_add(1, Ordering::Relaxed);
        false
    }
}

/// Mirror the engine's `generation` and the callback gate `open` into the slot, in one call.
/// Unchanged generation (already fenced): `open` is stored once and nothing else moves, so the
/// gate never passes through a false value on a steady call. Changed generation: the new
/// generation is stored (old-generation callbacks refuse), the gate is closed, in-flight
/// callbacks drain, the epoch advances so frames queued before the change are discarded, and
/// `open` is stored last. Returns `false` at the deadline with the gate closed; activation
/// stays refused until a later call completes the fence.
pub(crate) fn set_generation(token: u64, generation: u64, open: bool) -> bool {
    update_generation(token, generation, open, false)
}

/// Close admission and fence queued frames while retaining the host callback generation.
pub(crate) fn hold_transport(token: u64, generation: u64) -> bool {
    update_generation(token, generation, false, true)
}

fn update_generation(token: u64, generation: u64, open: bool, force: bool) -> bool {
    let _control = control();
    // A retired (unpublished) slot stays closed: only a live session's gate can move.
    if !SLOT.published.load(Ordering::SeqCst) || SLOT.token.load(Ordering::SeqCst) != token {
        return false;
    }
    if force && SLOT.generation.load(Ordering::SeqCst) != generation {
        return false;
    }
    if !force
        && SLOT.fenced.load(Ordering::SeqCst) == generation
        && SLOT.generation.load(Ordering::SeqCst) == generation
    {
        SLOT.open.store(open, Ordering::SeqCst);
        return true;
    }
    SLOT.generation.store(generation, Ordering::SeqCst);
    SLOT.open.store(false, Ordering::SeqCst);
    // A timed-out forced fence must not take the unchanged-generation fast path later.
    SLOT.fenced.store(0, Ordering::SeqCst);
    let started = Instant::now();
    while SLOT.guards.load(Ordering::SeqCst) != 0 {
        if started.elapsed() >= DRAIN_DEADLINE {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    SLOT.epoch.fetch_add(1, Ordering::SeqCst);
    SLOT.fenced.store(generation, Ordering::SeqCst);
    SLOT.open.store(open, Ordering::SeqCst);
    true
}

/// Whether host callbacks are admitted for `token`.
pub(crate) fn is_open(token: u64) -> bool {
    SLOT.published.load(Ordering::SeqCst)
        && SLOT.token.load(Ordering::SeqCst) == token
        && SLOT.open.load(Ordering::SeqCst)
}

/// Whether the epoch fence of `generation` has completed for `token`.
pub(crate) fn fenced(token: u64, generation: u64) -> bool {
    SLOT.token.load(Ordering::SeqCst) == token && SLOT.fenced.load(Ordering::SeqCst) == generation
}

/// Public counters of `token` for the status row: `(captured, capture_drops, render_underruns)`.
/// `None` once the slot no longer holds `token` (drained, or reused by a later session).
pub(crate) fn counters(token: u64) -> Option<(u64, u64, u64)> {
    let _control = control();
    if token == 0 || SLOT.token.load(Ordering::SeqCst) != token {
        return None;
    }
    Some((
        SLOT.captured.load(Ordering::SeqCst),
        SLOT.capture_drops.load(Ordering::SeqCst),
        SLOT.render_underruns.load(Ordering::SeqCst),
    ))
}

/// Record pump work without exposing frame contents or changing callback admission.
pub(crate) fn note_tx(token: u64, elapsed: Duration, failed: bool) {
    let Some(_guard) = worker_guard(token) else { return };
    let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
    SLOT.tx_wait_us.fetch_add(micros, Ordering::Relaxed);
    SLOT.tx_wait_max_us.fetch_max(micros, Ordering::Relaxed);
    if failed {
        SLOT.tx_errors.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) fn note_rx(token: u64, elapsed: Duration) {
    let Some(_guard) = worker_guard(token) else { return };
    let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
    SLOT.rx_drain_us.fetch_add(micros, Ordering::Relaxed);
}

/// Per-session accounting, sampled independently of the real-time callbacks.
pub(crate) fn diagnostics(token: u64) -> Option<serde_json::Value> {
    let _control = match CONTROL.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return None,
    };
    if token == 0 || SLOT.token.load(Ordering::SeqCst) != token {
        return None;
    }
    Some(serde_json::json!({
        "captured": SLOT.captured.load(Ordering::Relaxed),
        "capture_drops": SLOT.capture_drops.load(Ordering::Relaxed),
        "capture_popped": SLOT.capture_popped.load(Ordering::Relaxed),
        "capture_stale": SLOT.capture_stale.load(Ordering::Relaxed),
        "render_in": SLOT.render_in.load(Ordering::Relaxed),
        "render_served": SLOT.render_served.load(Ordering::Relaxed),
        "render_stale": SLOT.render_stale.load(Ordering::Relaxed),
        "tx_errors": SLOT.tx_errors.load(Ordering::Relaxed),
        "tx_wait_us": SLOT.tx_wait_us.load(Ordering::Relaxed),
        "tx_wait_max_us": SLOT.tx_wait_max_us.load(Ordering::Relaxed),
        "rx_drain_us": SLOT.rx_drain_us.load(Ordering::Relaxed),
        "render_underruns": SLOT.render_underruns.load(Ordering::Relaxed),
        "render_drops": SLOT.render_drops.load(Ordering::Relaxed),
        "render_discards": render_discards(),
        "capture_pending": SLOT.capture.tail.load(Ordering::Acquire).wrapping_sub(SLOT.capture.head.load(Ordering::Acquire)),
        "render_pending": SLOT.render.tail.load(Ordering::Acquire).wrapping_sub(SLOT.render.head.load(Ordering::Acquire)),
    }))
}

fn render_discards() -> u64 {
    #[cfg(feature = "c-abi")]
    {
        SLOT.render_discards.load(Ordering::Relaxed)
    }
    #[cfg(not(feature = "c-abi"))]
    {
        0
    }
}
