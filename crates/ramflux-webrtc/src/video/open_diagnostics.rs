// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded normal-build open refusals; no keys, fingerprints of keys or media bytes.

use super::profile::MAX_WIRE;
use crate::Error;
use rtc::crypto::{CryptoError, HashAlgorithm, RTCCryptoProvider};
use sframe::frame::EncryptedFrameView;
use std::{
    fmt::Write,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const REASONS: usize = 21;
const INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
pub(super) enum OpenStage {
    WirePrefix,
    SliceBound,
    Unescape,
    SframeParse,
    CounterBound,
    KeyLookup,
    ValidatedDecrypt,
    Restore,
}

impl OpenStage {
    fn name(self) -> &'static str {
        match self {
            Self::WirePrefix => "wire_prefix",
            Self::SliceBound => "slice_bound",
            Self::Unescape => "unescape",
            Self::SframeParse => "sframe_parse",
            Self::CounterBound => "counter_bound",
            Self::KeyLookup => "key_lookup",
            Self::ValidatedDecrypt => "validated_decrypt",
            Self::Restore => "restore",
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct FrameContext {
    kid: Option<u64>,
    counter: Option<u64>,
    aad_len: Option<u64>,
    aad_hash: Option<[u8; 8]>,
    cipher_len: Option<u64>,
    kind: &'static str,
}

impl FrameContext {
    pub(super) fn capture(frame: &EncryptedFrameView<'_>) -> Self {
        let prefix = frame.meta_data();
        let kind = match prefix.get(prefix.len().saturating_sub(2)).map(|v| v & 31) {
            Some(5) => "observed_idr",
            Some(1) => "observed_delta",
            _ => "unknown",
        };
        Self {
            kid: Some(frame.header().key_id()),
            counter: Some(frame.header().counter()),
            aad_len: u64::try_from(frame.header().len() + prefix.len()).ok(),
            aad_hash: aad_hash(frame),
            cipher_len: u64::try_from(frame.cipher_text().len()).ok(),
            kind,
        }
    }

    pub(super) fn authenticated(&mut self, flags: u16) {
        self.kind = match flags {
            3 => "config_idr",
            2 => "config_delta",
            1 => "idr",
            0 => "delta",
            _ => "unknown",
        };
    }

    fn emit(self, serial: u64, kind: &str, point: OpenStage, code: u8) {
        let mut fingerprint = String::with_capacity(16);
        if let Some(hash) = self.aad_hash {
            for byte in hash {
                let _ = write!(fingerprint, "{byte:02x}");
            }
        } else {
            fingerprint.push_str("unknown");
        }
        let phase = if self.kind.is_empty() { "unknown" } else { self.kind };
        let state = if self.kid.is_some() { "header_present" } else { "header_unknown" };
        tracing::info!(target: "rf_diag", kind, stage = point.name(), code = u64::from(code),
            generation = serial, request_counter = self.kid.unwrap_or(0),
            count = self.counter.unwrap_or(0), bytes = self.aad_len.unwrap_or(0),
            name = fingerprint.as_str(), objects_total = self.cipher_len.unwrap_or(0), phase, state);
    }
}

#[derive(Clone, Copy)]
struct FirstRefusal {
    point: OpenStage,
    code: u8,
    frame: FrameContext,
    previous: Option<FrameContext>,
}

pub(super) struct Refusals {
    counts: [u64; REASONS],
    dirty: [bool; REASONS],
    last: Option<FrameContext>,
    first: Option<FirstRefusal>,
    next: Option<Instant>,
    serial: u64,
}

impl Refusals {
    pub(super) fn new() -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(1);
        let serial = SERIAL
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
            .unwrap_or(u64::MAX);
        Self {
            counts: [0; REASONS],
            dirty: [false; REASONS],
            last: None,
            first: None,
            next: None,
            serial,
        }
    }

    pub(super) fn wants_context(&self) -> bool {
        self.first.is_none()
    }

    pub(super) fn authenticated(&mut self, context: FrameContext) {
        if self.first.is_none() {
            self.last = Some(context);
        }
    }

    pub(super) fn refused(&mut self, point: OpenStage, context: FrameContext, error: &Error) {
        let code = reason(error);
        if let Some(count) = self.counts.get_mut(usize::from(code)) {
            *count = count.saturating_add(1);
        }
        if let Some(dirty) = self.dirty.get_mut(usize::from(code)) {
            *dirty = true;
        }
        if self.first.is_none() {
            let first = FirstRefusal { point, code, frame: context, previous: self.last };
            self.emit_context(first);
            self.first = Some(first);
        }
        self.report(Instant::now(), false);
    }

    fn emit_context(&self, first: FirstRefusal) {
        first.frame.emit(self.serial, "video_open_first", first.point, first.code);
        if let Some(previous) = first.previous {
            previous.emit(self.serial, "video_open_previous", OpenStage::Restore, 0);
        } else {
            tracing::info!(target: "rf_diag", kind = "video_open_previous", stage = "none", generation = self.serial);
        }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.dirty.iter().any(|dirty| *dirty).then_some(self.next).flatten()
    }

    pub(super) fn report(&mut self, now: Instant, force: bool) {
        if !force && self.next.is_some_and(|next| now < next) {
            return;
        }
        let mut emitted = false;
        for (code, (count, dirty)) in self.counts.iter().zip(&mut self.dirty).enumerate() {
            if !*dirty {
                continue;
            }
            tracing::info!(target: "rf_diag", kind = "video_open_refusal", stage = "count",
                code = u64::try_from(code).unwrap_or(20), count = *count, generation = self.serial);
            *dirty = false;
            emitted = true;
        }
        if emitted {
            self.next = now.checked_add(INTERVAL);
        }
    }
}

impl Drop for Refusals {
    fn drop(&mut self) {
        self.report(Instant::now(), true);
        if let Some(first) = self.first {
            self.emit_context(first);
        }
    }
}

fn reason(error: &Error) -> u8 {
    use sframe::{error::SframeError, frame::validation::ReplayAttackProtectionError as Replay};
    match error {
        Error::Rejected(_) => 1,
        Error::Sframe(SframeError::DecryptionFailure) => 10,
        Error::Sframe(SframeError::MissingDecryptionKey { .. }) => 11,
        Error::Sframe(inner @ SframeError::FrameValidationFailed(_)) => {
            match inner.source_as::<Replay>() {
                Some(Replay::DuplicatedFrame { .. }) => 12,
                Some(Replay::CounterTooOld { .. }) => 13,
                Some(Replay::KeyIdMismatch { .. }) => 14,
                None => 15,
            }
        }
        Error::Sframe(SframeError::InvalidBuffer(_)) => 16,
        Error::Sframe(SframeError::OutOfRange { .. }) => 17,
        Error::Sframe(_) => 18,
        _ => 20,
    }
}

fn aad_hash(frame: &EncryptedFrameView<'_>) -> Option<[u8; 8]> {
    static PROVIDER: OnceLock<Result<Arc<dyn RTCCryptoProvider>, CryptoError>> = OnceLock::new();
    let provider = PROVIDER.get_or_init(rtc::crypto::default_provider).as_ref().ok()?;
    let prefix = frame.meta_data();
    if prefix.len() > MAX_WIRE {
        return None;
    }
    let mut aad = Zeroizing::new(Vec::with_capacity(MAX_WIRE + 17));
    aad.resize(frame.header().len(), 0);
    frame.header().serialize(&mut *aad).ok()?;
    aad.extend_from_slice(prefix);
    let hash = provider.crypto().hash(HashAlgorithm::Sha256, &aad).ok()?;
    hash.get(..8)?.try_into().ok()
}
