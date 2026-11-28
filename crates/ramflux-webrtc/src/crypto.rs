// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! RFC 9605 frames keyed from the MLS-CALL exporter.
//!
//! The base key is `MLS-Exporter("SFrame 1.0 Base Key", context, 32)` with the
//! product context. This module does not call the crate's MLS helper: that helper
//! uses an empty context and a different key-id layout. Per-sender keys are the
//! RFC 9605 §4.4.2 derivation inside `sframe`. The audio key id is
//! `(stream << 20) | (leaf << 4) | (epoch & 0x0f)` with stream 0.

use std::collections::HashMap;
use std::fmt;

use sframe::frame::validation::{
    ReplayAttackProtectionError, ReplayAttackProtectionStore, Tolerance,
};
use sframe::frame::{EncryptedFrame, MediaFrame, MonotonicCounter};
use sframe::key::{DecryptionKey, EncryptionKey};
use sframe::{CipherSuite, error::SframeError};
use zeroize::Zeroizing;

use crate::error::Error;

/// AES-256-GCM-SHA-512, the suite the exporter length matches.
const SUITE: CipherSuite = CipherSuite::AesGcm256Sha512;
/// Leaf field width. Leaves at or above `2^16` do not fit.
const LEAF_LIMIT: u32 = 1 << 16;
/// Epoch bits in the key id.
const EPOCH_MASK: u64 = 0x0f;
/// How far behind the newest frame a counter may lag. The jitter buffer reorders
/// inside this window.
const REPLAY_TOLERANCE: usize = 128;
/// Most sender leaves one voice call installs.
const MAX_LEAVES: usize = 32;
/// Largest `SFrame` ciphertext this transport will send or accept.
pub const MAX_FRAME: usize = 2048;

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

/// The audio key id of `leaf` in `epoch`.
///
/// # Errors
/// The leaf does not fit the 16-bit field.
pub fn audio_kid(leaf: u32, epoch: u64) -> Result<u64, Error> {
    if leaf >= LEAF_LIMIT {
        return Err(Error::rejected("leaf does not fit the call key id"));
    }
    Ok((u64::from(leaf) << 4) | (epoch & EPOCH_MASK))
}

pub(crate) struct FrameCrypto {
    send: EncryptionKey,
    send_kid: u64,
    epoch: u64,
    counter: MonotonicCounter,
    receive: HashMap<u64, DecryptionKey>,
    replay: ReplayAttackProtectionStore,
}

impl FrameCrypto {
    /// Derives the send key and one receive key per leaf.
    ///
    /// # Errors
    /// A leaf does not fit, the member list is empty or over the cap, or `sframe`
    /// refused the base key.
    pub fn install(material: &CallMaterial) -> Result<Self, Error> {
        let mut leaves = Vec::new();
        for leaf in material.member_leaves.iter().copied().chain(std::iter::once(material.own_leaf))
        {
            if leaves.contains(&leaf) {
                continue;
            }
            if leaves.len() >= MAX_LEAVES {
                return Err(Error::rejected("call member list exceeds the voice bound"));
            }
            let _ = audio_kid(leaf, material.epoch)?;
            leaves.push(leaf);
        }
        if leaves.is_empty() {
            return Err(Error::rejected("call has no sender leaf"));
        }
        let send_kid = audio_kid(material.own_leaf, material.epoch)?;
        let send = EncryptionKey::derive_from(SUITE, send_kid, material.base_key.as_ref())?;
        let mut receive = HashMap::new();
        for leaf in leaves {
            let kid = audio_kid(leaf, material.epoch)?;
            let key = DecryptionKey::derive_from(SUITE, kid, material.base_key.as_ref())?;
            let _ = receive.insert(kid, key);
        }
        let tolerance = Tolerance::try_new(REPLAY_TOLERANCE).map_err(Error::from)?;
        Ok(Self {
            send,
            send_kid,
            epoch: material.epoch,
            counter: MonotonicCounter::default(),
            receive,
            replay: ReplayAttackProtectionStore::new(tolerance),
        })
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

    /// Opens one `SFrame` ciphertext.
    ///
    /// An unknown key id is counted by the caller and does not touch the replay window.
    pub fn open(&mut self, bytes: &[u8]) -> Opened {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Opened::Auth;
        }
        let Ok(frame) = EncryptedFrame::try_new(bytes) else {
            return Opened::Auth;
        };
        let kid = frame.header().key_id();
        if !self.receive.contains_key(&kid) {
            return Opened::UnknownKid;
        }
        match frame.validated_decrypt(&self.receive, &mut self.replay) {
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
