// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! RFC 9605 frames keyed from the MLS-CALL exporter.
//!
//! The base key is `MLS-Exporter("SFrame 1.0 Base Key", context, 32)` with the
//! product context. Per-sender keys are the RFC 9605 §4.4.2 derivation inside
//! `sframe`. The key id is [`crate::kid`] with stream 0 for audio. A new epoch
//! replaces the send key at once and keeps the previous epoch's receive keys
//! for 10 seconds, or until that sender's first authenticated new-epoch frame.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sframe::frame::validation::{
    ReplayAttackProtectionError, ReplayAttackProtectionStore, Tolerance,
};
use sframe::frame::{EncryptedFrame, MediaFrame, MonotonicCounter};
use sframe::key::{DecryptionKey, EncryptionKey};
use sframe::{CipherSuite, error::SframeError};
use zeroize::Zeroizing;

use crate::error::Error;
use crate::kid::{self, Stream};
mod replacement;
pub use replacement::ReceiveGrace;

/// AES-256-GCM-SHA-512, the suite the exporter length matches.
const SUITE: CipherSuite = CipherSuite::AesGcm256Sha512;
/// How far behind the newest frame a counter may lag. The jitter buffer reorders
/// inside this window.
const REPLAY_TOLERANCE: usize = 128;
/// Most sender leaves one voice call installs.
const MAX_LEAVES: usize = 32;
/// Largest `SFrame` ciphertext this transport will send or accept.
pub const MAX_FRAME: usize = 2048;
/// How long the previous epoch's receive keys stay available (MLS-CALL L4).
const EPOCH_GRACE: Duration = Duration::from_secs(10);

/// What opening one ciphertext produced.
pub(crate) enum Opened {
    /// Authenticated Opus packet.
    Audio(Vec<u8>),
    /// The key id is not an installed leaf of this epoch.
    UnknownKid,
    /// The replay window rejected the counter.
    Replay,
    /// The header or the authentication tag failed.
    Auth,
}

/// Key material of one call epoch. The base key is wiped on drop.
pub struct CallMaterial {
    /// Group epoch the exporter was read from.
    pub epoch: u64,
    /// This device's leaf index.
    pub own_leaf: u32,
    /// Exporter output. Wiped on drop and omitted from `Debug`.
    pub base_key: Zeroizing<[u8; 32]>,
    /// Leaf index of every member, including this device.
    pub member_leaves: Vec<u32>,
}

impl fmt::Debug for CallMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallMaterial")
            .field("epoch", &self.epoch)
            .field("own_leaf", &self.own_leaf)
            .field("base_key", &"<redacted>")
            .field("members", &self.member_leaves.len())
            .finish()
    }
}

struct Derived {
    send: EncryptionKey,
    send_kid: u64,
    epoch: u64,
    receive: HashMap<u64, DecryptionKey>,
}

struct Prior {
    keys: HashMap<u64, DecryptionKey>,
    replay: ReplayAttackProtectionStore,
    until: Instant,
    leaf_map: Option<HashMap<u32, u32>>,
}

/// A snapshot of installed key identifiers, without any key material.
#[cfg(feature = "itest-mls-debug")]
#[derive(Debug, Eq, PartialEq)]
pub struct KeyState {
    /// The epoch installed for sending and current reception.
    pub epoch: u64,
    /// The single installed audio sender KID.
    pub kids_send: Vec<u64>,
    /// Current and unexpired grace-period receive KIDs, sorted and deduplicated.
    pub kids_recv: Vec<u64>,
}

pub(crate) struct FrameCrypto {
    pub(crate) video: Arc<Mutex<crate::video::VideoState>>,
    send: EncryptionKey,
    send_kid: u64,
    epoch: u64,
    counter: MonotonicCounter,
    receive: HashMap<u64, DecryptionKey>,
    replay: ReplayAttackProtectionStore,
    prior: Option<Prior>,
    replacement: Option<Prior>,
}

impl FrameCrypto {
    /// Derives the send key and one receive key per leaf.
    ///
    /// # Errors
    /// A leaf does not fit, the member list is empty or over the cap, or `sframe`
    /// refused the base key.
    pub fn install(material: &CallMaterial) -> Result<Self, Error> {
        let derived = derive(material)?;
        let tolerance = Tolerance::try_new(REPLAY_TOLERANCE).map_err(Error::from)?;
        Ok(Self {
            video: Arc::new(Mutex::new(crate::video::VideoState::new(material))),
            send: derived.send,
            send_kid: derived.send_kid,
            epoch: derived.epoch,
            counter: MonotonicCounter::default(),
            receive: derived.receive,
            replay: ReplayAttackProtectionStore::new(tolerance),
            prior: None,
            replacement: None,
        })
    }

    /// Switches the sender to `material` immediately. The previous epoch stays
    /// valid for decrypt until 10 seconds pass or that sender authenticates a
    /// frame under the new key id.
    ///
    /// # Errors
    /// The new material was refused.
    pub fn install_epoch(&mut self, material: &CallMaterial) -> Result<(), Error> {
        if material.epoch == self.epoch {
            return Ok(());
        }
        let derived = derive(material)?;
        let tolerance = Tolerance::try_new(REPLAY_TOLERANCE).map_err(Error::from)?;
        let until = Instant::now()
            .checked_add(EPOCH_GRACE)
            .ok_or_else(|| Error::rejected("receive grace deadline overflow"))?;
        // Grace retains the replay decisions already made under these keys.
        let replay =
            std::mem::replace(&mut self.replay, ReplayAttackProtectionStore::new(tolerance));
        self.prior =
            Some(Prior { keys: std::mem::take(&mut self.receive), replay, until, leaf_map: None });
        // Video is optional. Its admission/derivation failure must never retire audio.
        if let Ok(mut video) = self.video.lock() {
            video.install_epoch(material);
        }
        self.send = derived.send;
        self.send_kid = derived.send_kid;
        self.epoch = derived.epoch;
        self.counter = MonotonicCounter::default();
        self.receive = derived.receive;
        Ok(())
    }

    #[cfg(feature = "itest-mls-debug")]
    pub(crate) fn key_state(&mut self) -> KeyState {
        self.expire_prior();
        let mut kids_recv: Vec<_> = self.receive.keys().copied().collect();
        if let Some(prior) = &self.prior {
            kids_recv.extend(prior.keys.keys().copied());
        }
        if let Some(prior) = &self.replacement {
            kids_recv.extend(prior.keys.keys().copied());
        }
        kids_recv.sort_unstable();
        kids_recv.dedup();
        KeyState { epoch: self.epoch, kids_send: vec![self.send_kid], kids_recv }
    }

    pub(crate) const fn send_kid(&self) -> u64 {
        self.send_kid
    }

    pub(crate) const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Seals one Opus packet. The counter advances only when encryption succeeds.
    ///
    /// # Errors
    /// The packet is empty or too large, or `sframe` failed.
    pub fn seal(&mut self, opus: &[u8]) -> Result<Vec<u8>, Error> {
        if opus.is_empty() || opus.len() > MAX_FRAME {
            return Err(Error::rejected("opus packet length"));
        }
        let media = MediaFrame::try_new(&mut self.counter, opus)?;
        let encrypted = media.encrypt(&self.send)?;
        let bytes = encrypted.as_ref();
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err(Error::rejected("sframe frame length"));
        }
        Ok(bytes.to_vec())
    }

    /// Whether a bounded frame names a current member with the next epoch's low bits.
    /// This is only a scheduling hint; it never authorizes or authenticates a frame.
    #[must_use]
    pub(crate) fn awaits_next_epoch(&self, bytes: &[u8]) -> bool {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return false;
        }
        let Ok(frame) = EncryptedFrame::try_new(bytes) else { return false };
        let Ok(parts) = kid::decode(frame.header().key_id()) else { return false };
        let Some(next) = self.epoch.checked_add(1) else { return false };
        if parts.stream != Stream::Audio || parts.epoch_bits != kid::epoch_bits(next) {
            return false;
        }
        audio_id(parts.leaf, self.epoch).is_ok_and(|id| self.receive.contains_key(&id))
    }

    /// Opens one `SFrame` ciphertext.
    ///
    /// An unknown key id is counted by the caller and does not touch the replay window.
    pub fn open(&mut self, bytes: &[u8]) -> Opened {
        self.expire_prior();
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Opened::Auth;
        }
        let Ok(frame) = EncryptedFrame::try_new(bytes) else {
            return Opened::Auth;
        };
        let kid = frame.header().key_id();
        if self.receive.contains_key(&kid) {
            let opened = decrypt(&frame, &self.receive, &mut self.replay);
            if matches!(opened, Opened::Audio(_)) {
                self.drop_prior_leaf(kid);
                self.drop_replacement_leaf(kid);
            }
            return opened;
        }
        if let Some(prior) = self.prior.as_mut()
            && prior.keys.contains_key(&kid)
        {
            let opened = decrypt(&frame, &prior.keys, &mut prior.replay);
            if matches!(opened, Opened::Audio(_)) {
                self.drop_replacement_leaf(kid);
            }
            return opened;
        }
        match self.replacement.as_mut() {
            Some(prior) if prior.keys.contains_key(&kid) => {
                decrypt(&frame, &prior.keys, &mut prior.replay)
            }
            _ => Opened::UnknownKid,
        }
    }

    fn expire_prior(&mut self) {
        if self.prior.as_ref().is_some_and(|prior| Instant::now() >= prior.until) {
            self.prior = None;
        }
        if self.replacement.as_ref().is_some_and(|prior| Instant::now() >= prior.until) {
            self.replacement = None;
        }
    }

    fn drop_prior_leaf(&mut self, kid: u64) {
        let Ok(parts) = kid::decode(kid) else {
            return;
        };
        let Some(prior) = self.prior.as_mut() else {
            return;
        };
        prior.keys.retain(|old, _| kid::decode(*old).map_or(true, |item| item.leaf != parts.leaf));
        if prior.keys.is_empty() {
            self.prior = None;
        }
    }
}

fn derive(material: &CallMaterial) -> Result<Derived, Error> {
    let mut leaves = Vec::new();
    for leaf in material.member_leaves.iter().copied().chain(std::iter::once(material.own_leaf)) {
        if leaves.contains(&leaf) {
            continue;
        }
        if leaves.len() >= MAX_LEAVES {
            return Err(Error::rejected("call member list exceeds the voice bound"));
        }
        let _ = audio_id(leaf, material.epoch)?;
        leaves.push(leaf);
    }
    if leaves.is_empty() {
        return Err(Error::rejected("call has no sender leaf"));
    }
    let send_kid = audio_id(material.own_leaf, material.epoch)?;
    let send = EncryptionKey::derive_from(SUITE, send_kid, material.base_key.as_ref())?;
    let mut receive = HashMap::new();
    for leaf in leaves {
        let id = audio_id(leaf, material.epoch)?;
        let key = DecryptionKey::derive_from(SUITE, id, material.base_key.as_ref())?;
        let _ = receive.insert(id, key);
    }
    Ok(Derived { send, send_kid, epoch: material.epoch, receive })
}

fn audio_id(leaf: u32, epoch: u64) -> Result<u64, Error> {
    kid::encode_for_epoch(Stream::Audio, leaf, epoch)
        .map_err(|_| Error::rejected("leaf does not fit the call key id"))
}

fn decrypt(
    frame: &EncryptedFrame,
    keys: &HashMap<u64, DecryptionKey>,
    replay: &mut ReplayAttackProtectionStore,
) -> Opened {
    match frame.validated_decrypt(keys, replay) {
        Ok(media) => {
            let payload = media.payload();
            if payload.is_empty() || payload.len() > MAX_FRAME {
                Opened::Auth
            } else {
                Opened::Audio(payload.to_vec())
            }
        }
        Err(error) => classify(&error),
    }
}

fn classify(error: &SframeError) -> Opened {
    if error.source_as::<ReplayAttackProtectionError>().is_some() {
        return Opened::Replay;
    }
    match error {
        SframeError::MissingDecryptionKey { .. } => Opened::UnknownKid,
        _ => Opened::Auth,
    }
}
