// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Uniform complete-set ban status: every join outcome carries all 4096 slots.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use super::LgError;
use super::ban::{BanId, MAX_ACTIVE_BANS};
use super::codec::{Dec, Enc};

/// The slot block always has this width, including for an empty set.
pub const ACTIVE_BAN_SLOT_BYTES: usize = MAX_ACTIVE_BANS * 16;
/// Full canonical status block, including its domain, scope, counter, digest, nonce and signature.
pub const ACTIVE_BAN_SET_BYTES: usize =
    4 + SNAPSHOT_DOMAIN.len() + 32 + 8 + 4 + ACTIVE_BAN_SLOT_BYTES + 32 + 16 + 64;

const SET_DOMAIN: &[u8] = b"rf-lg-active-ban-set-v1";
const SNAPSHOT_DOMAIN: &[u8] = b"rf-lg-active-ban-snapshot-v1";
const ZERO_ID: BanId = [0; 16];

fn check_ids(ids: &[BanId]) -> Result<u32, LgError> {
    if ids.len() > MAX_ACTIVE_BANS
        || ids.contains(&ZERO_ID)
        || ids.iter().zip(ids.iter().skip(1)).any(|(a, b)| a >= b)
    {
        return Err(LgError::Format("active ban ids must be bounded and strictly sorted"));
    }
    u32::try_from(ids.len()).map_err(|_| LgError::Format("active ban count"))
}

fn write_slots(enc: &mut Enc, ids: &[BanId]) {
    for index in 0..MAX_ACTIVE_BANS {
        enc.fixed(ids.get(index).unwrap_or(&ZERO_ID));
    }
}

/// The common preceding-set hash bound by envelopes and complete policy snapshots.
///
/// # Errors
/// More than 4096 ids, a zero id, duplicate ids or noncanonical ordering.
pub fn active_ban_set_hash(group_id: &[u8; 32], ids: &[BanId]) -> Result<[u8; 32], LgError> {
    let count = check_ids(ids)?;
    let mut enc = Enc::new(SET_DOMAIN);
    enc.fixed(group_id).u32(count);
    write_slots(&mut enc, ids);
    Ok(*blake3::hash(&enc.finish()).as_bytes())
}

/// A nonce-bound whole-set response. It has no selected ban id or membership-proof selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveBanSet {
    pub group_id: [u8; 32],
    pub head_seq: u64,
    pub ids: Vec<BanId>,
    pub set_hash: [u8; 32],
    pub poll_nonce: [u8; 16],
    pub host_signature: [u8; 64],
}

impl ActiveBanSet {
    fn check(&self) -> Result<u32, LgError> {
        if self.head_seq > ramflux_protocol::MAX_SAFE_JSON_INTEGER
            || active_ban_set_hash(&self.group_id, &self.ids)? != self.set_hash
        {
            return Err(LgError::Format("active ban snapshot commitment"));
        }
        check_ids(&self.ids)
    }

    fn message(&self) -> Result<Vec<u8>, LgError> {
        let count = self.check()?;
        let mut enc = Enc::new(SNAPSHOT_DOMAIN);
        enc.fixed(&self.group_id)
            .u64(self.head_seq)
            .u32(count)
            .fixed(&self.set_hash)
            .fixed(&self.poll_nonce);
        Ok(enc.finish())
    }

    /// Sign the complete accepted set at one host read snapshot.
    ///
    /// # Errors
    /// A counter or sorted active-id set violates its structural bounds.
    pub fn sign(
        group_id: [u8; 32],
        head_seq: u64,
        ids: Vec<BanId>,
        poll_nonce: [u8; 16],
        host_seed: &[u8; 32],
    ) -> Result<Self, LgError> {
        let set_hash = active_ban_set_hash(&group_id, &ids)?;
        let mut snapshot =
            Self { group_id, head_seq, ids, set_hash, poll_nonce, host_signature: [0; 64] };
        snapshot.host_signature =
            SigningKey::from_bytes(host_seed).sign(&snapshot.message()?).to_bytes();
        Ok(snapshot)
    }

    /// Verify the complete set, invited host key, group and this poll's fresh nonce.
    ///
    /// # Errors
    /// Structural/digest corruption, wrong group/nonce/key or invalid signature.
    pub fn verify(
        &self,
        host_key: &[u8; 32],
        group_id: &[u8; 32],
        poll_nonce: &[u8; 16],
    ) -> Result<(), LgError> {
        if self.group_id != *group_id || self.poll_nonce != *poll_nonce {
            return Err(LgError::Verify("active ban snapshot scope or nonce"));
        }
        let key = VerifyingKey::from_bytes(host_key).map_err(|_| LgError::Verify("host key"))?;
        key.verify_strict(&self.message()?, &Signature::from_bytes(&self.host_signature))
            .map_err(|_| LgError::Verify("active ban snapshot signature"))
    }

    /// Encode exactly 4096 slots regardless of count or the join outcome.
    ///
    /// # Errors
    /// The counter, ordering or commitment is invalid.
    pub fn encode(&self) -> Result<Vec<u8>, LgError> {
        let count = self.check()?;
        let mut enc = Enc::new(SNAPSHOT_DOMAIN);
        enc.fixed(&self.group_id).u64(self.head_seq).u32(count);
        write_slots(&mut enc, &self.ids);
        enc.fixed(&self.set_hash).fixed(&self.poll_nonce).fixed(&self.host_signature);
        Ok(enc.finish())
    }

    /// Decode the full block; authenticate it before making any local cancellation decision.
    ///
    /// # Errors
    /// A wrong width/domain, overflow, noncanonical set, padding or digest corruption.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        if bytes.len() != ACTIVE_BAN_SET_BYTES {
            return Err(LgError::Format("active ban snapshot width"));
        }
        let mut dec = Dec::new(bytes);
        if dec.var(SNAPSHOT_DOMAIN.len())? != SNAPSHOT_DOMAIN {
            return Err(LgError::Format("active ban snapshot domain"));
        }
        let group_id = dec.fixed()?;
        let head_seq = dec.u64()?;
        let count = usize::try_from(dec.u32()?).map_err(|_| LgError::Format("active ban count"))?;
        if count > MAX_ACTIVE_BANS {
            return Err(LgError::Format("active ban count"));
        }
        let mut ids = Vec::new();
        for index in 0..MAX_ACTIVE_BANS {
            let id = dec.fixed()?;
            if index < count {
                ids.push(id);
            } else if id != ZERO_ID {
                return Err(LgError::Format("active ban snapshot padding"));
            }
        }
        let snapshot = Self {
            group_id,
            head_seq,
            ids,
            set_hash: dec.fixed()?,
            poll_nonce: dec.fixed()?,
            host_signature: dec.fixed()?,
        };
        dec.finish()?;
        snapshot.check()?;
        Ok(snapshot)
    }
}
