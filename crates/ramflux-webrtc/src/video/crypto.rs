// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Move-only video sender and full-epoch, per-leaf authenticated receive state.

use super::open_diagnostics::{FrameContext, OpenStage, Refusals};
use super::profile::{self, MAX_WIRE, VideoFrame};
use crate::{CallMaterial, Error, Stream, kid};
use sframe::{
    CipherSuite,
    frame::validation::{ReplayAttackProtection, Tolerance},
    frame::{EncryptedFrameView, MediaFrameView, MonotonicCounter},
    key::{DecryptionKey, EncryptionKey},
};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const SUITE: CipherSuite = CipherSuite::AesGcm256Sha512;
const COUNTERS: u64 = 1 << 20;
const GRACE: Duration = Duration::from_secs(10);

struct Sender {
    key: EncryptionKey,
    counter: MonotonicCounter,
}

struct Receiver {
    leaf: u32,
    kid: u64,
    key: DecryptionKey,
    replay: ReplayAttackProtection,
}

struct Generation {
    epoch: u64,
    until: Option<Instant>,
    keys: Vec<Receiver>,
}

pub(crate) struct VideoCrypto {
    epoch: u64,
    sender: Sender,
    generations: Vec<Generation>,
    diagnostics: Refusals,
}

impl VideoCrypto {
    pub(crate) fn install(material: &CallMaterial) -> Result<Self, Error> {
        let (sender, generation) = derive(material)?;
        Ok(Self {
            epoch: material.epoch,
            sender,
            generations: vec![generation],
            diagnostics: Refusals::new(),
        })
    }

    pub(crate) fn install_epoch(&mut self, material: &CallMaterial) -> Result<(), Error> {
        self.expire(Instant::now());
        if material.epoch == self.epoch {
            return Ok(());
        }
        if material.epoch < self.epoch {
            return Err(profile::reject());
        }
        let (sender, next) = derive(material)?;
        let until = Instant::now().checked_add(GRACE).ok_or_else(profile::reject)?;
        // Remove departed leaves immediately; keep grace only for still-authorized senders.
        for generation in &mut self.generations {
            generation.keys.retain(|old| next.keys.iter().any(|key| key.leaf == old.leaf));
            generation.until.get_or_insert(until);
        }
        self.generations.retain(|generation| !generation.keys.is_empty());
        if self.generations.len() >= 16
            || self.generations.iter().any(|old| {
                old.keys.iter().any(|key| next.keys.iter().any(|new| new.kid == key.kid))
            })
        {
            return Err(Error::rejected("video epoch key alias; fresh video keys required"));
        }
        self.sender = sender;
        self.epoch = material.epoch;
        self.generations.push(next);
        Ok(())
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.generations
            .iter()
            .filter_map(|generation| generation.until)
            .chain(self.diagnostics.deadline())
            .min()
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        self.diagnostics.report(now, false);
        self.generations.retain(|generation| generation.until.is_none_or(|until| now < until));
    }

    pub(crate) fn retire_leaves(&mut self, leaves: &[u32]) {
        for generation in &mut self.generations {
            generation.keys.retain(|key| !leaves.contains(&key.leaf));
        }
        self.generations.retain(|generation| !generation.keys.is_empty());
    }

    pub(crate) fn needs_update(&self) -> bool {
        self.sender.counter.current() >= COUNTERS - 1 || self.sender.counter.is_exhausted()
    }

    pub(crate) fn seal(&mut self, frame: &VideoFrame) -> Result<Vec<u8>, Error> {
        let (annex, boundary) = profile::normalize(frame)?;
        let prefix = annex.get(..boundary).ok_or_else(profile::reject)?;
        let tail = annex.get(boundary..).ok_or_else(profile::reject)?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(MAX_WIRE));
        plaintext.extend_from_slice(&frame.metadata.encode()?);
        plaintext.extend_from_slice(tail);
        // try_with_meta_data burns CTR before AEAD, including failed encryption attempts.
        let media =
            MediaFrameView::try_with_meta_data(&mut self.sender.counter, &*plaintext, prefix)?;
        let mut encrypted = Zeroizing::new(Vec::with_capacity(MAX_WIRE));
        let view = media.encrypt_into(&self.sender.key, &mut *encrypted)?;
        profile::escape(prefix, view.sframe_cipher_text())
    }

    pub(crate) fn open(&mut self, wire: &[u8]) -> Result<Option<VideoFrame>, Error> {
        self.expire(Instant::now());
        let mut point = OpenStage::WirePrefix;
        let mut context = FrameContext::default();
        let result = self.open_frame(wire, &mut point, &mut context);
        match &result {
            Ok(Some(frame)) => {
                context.authenticated(frame.metadata.flags);
                self.diagnostics.authenticated(context);
            }
            Err(error) => self.diagnostics.refused(point, context, error),
            Ok(None) => {}
        }
        result
    }

    fn open_frame(
        &mut self,
        wire: &[u8],
        point: &mut OpenStage,
        context: &mut FrameContext,
    ) -> Result<Option<VideoFrame>, Error> {
        let boundary = profile::wire_prefix(wire)?;
        *point = OpenStage::SliceBound;
        let prefix = wire.get(..boundary).ok_or_else(profile::reject)?;
        let escaped = wire.get(boundary..).ok_or_else(profile::reject)?;
        *point = OpenStage::Unescape;
        let encrypted = profile::unescape(prefix, escaped)?;
        *point = OpenStage::SframeParse;
        let frame = EncryptedFrameView::try_with_meta_data(&*encrypted, prefix)?;
        let kid = frame.header().key_id();
        let Some(index) = self
            .generations
            .iter()
            .position(|generation| generation.keys.iter().any(|key| key.kid == kid))
        else {
            return Ok(None);
        };
        if self.diagnostics.wants_context() {
            *context = FrameContext::capture(&frame);
        }
        *point = OpenStage::CounterBound;
        // Unknown keys drop/count only, even if their unauthenticated CTR is out of range.
        if frame.header().counter() >= COUNTERS {
            return Err(profile::reject());
        }
        *point = OpenStage::KeyLookup;
        let generation = self.generations.get_mut(index).ok_or_else(profile::reject)?;
        let full_epoch = generation.epoch;
        let receiver =
            generation.keys.iter_mut().find(|key| key.kid == kid).ok_or_else(profile::reject)?;
        let leaf = receiver.leaf;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(MAX_WIRE));
        *point = OpenStage::ValidatedDecrypt;
        let opened =
            frame.validated_decrypt_into(&receiver.key, &mut *plaintext, &mut receiver.replay)?;
        *point = OpenStage::Restore;
        let result = profile::restore(prefix, opened.payload())?;
        // Only a fully authenticated and validated AU retires this sender's older epochs.
        for generation in &mut self.generations {
            if generation.epoch < full_epoch {
                generation.keys.retain(|key| key.leaf != leaf);
            }
        }
        self.generations.retain(|generation| !generation.keys.is_empty());
        Ok(Some(result))
    }
}

fn derive(material: &CallMaterial) -> Result<(Sender, Generation), Error> {
    let mut leaves = Vec::with_capacity(32);
    for leaf in material.member_leaves.iter().copied().chain(std::iter::once(material.own_leaf)) {
        if leaves.contains(&leaf) {
            continue;
        }
        if leaves.len() >= 32 {
            return Err(profile::reject());
        }
        let _ = kid::encode_for_epoch(Stream::Video, leaf, material.epoch)
            .map_err(|_| profile::reject())?;
        leaves.push(leaf);
    }
    let id = kid::encode_for_epoch(Stream::Video, material.own_leaf, material.epoch)
        .map_err(|_| profile::reject())?;
    let sender = Sender {
        key: EncryptionKey::derive_from(SUITE, id, material.base_key.as_ref())?,
        counter: MonotonicCounter::new(COUNTERS - 1),
    };
    let mut keys = Vec::with_capacity(32);
    for leaf in leaves {
        let kid = kid::encode_for_epoch(Stream::Video, leaf, material.epoch)
            .map_err(|_| profile::reject())?;
        keys.push(Receiver {
            leaf,
            kid,
            key: DecryptionKey::derive_from(SUITE, kid, material.base_key.as_ref())?,
            replay: ReplayAttackProtection::new(kid, Tolerance::try_new(128).map_err(Error::from)?),
        });
    }
    Ok((sender, Generation { epoch: material.epoch, until: None, keys }))
}
