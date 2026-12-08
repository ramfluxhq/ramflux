// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Retained, host-signed evidence of an accepted pseudonym removal batch.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use super::codec::{Dec, Enc};
use super::{LgError, MAX_REMOVED};

/// Random operation identifier of one accepted Ban commit.
pub type BanId = [u8; 16];
/// Maximum active identifiers and encrypted anchor-index entries per group.
pub const MAX_ACTIVE_BANS: usize = 4096;
/// Maximum encoded receipt retained for one active ban.
pub const MAX_BAN_RECEIPT_BYTES: usize = 8192;
/// Maximum original credential binding retained for one ban identifier.
pub const MAX_BAN_BINDING_BYTES: usize = 32 * 1024;
/// Aggregate active receipt and credential-binding budget for one group.
pub const MAX_ACTIVE_BAN_PROOF_BYTES: usize = 8 * 1024 * 1024;
/// Maximum complete encrypted roster/policy blob; SDK plaintext leaves room for MLS framing.
pub const MAX_POLICY_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

const RECEIPT_DOMAIN: &[u8] = b"rf-lg-ban-receipt-v1";

/// Facts created atomically with the accepted Ban commit; no account identity is exposed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BanReceiptBody {
    pub group_id: [u8; 32],
    pub ban_id: BanId,
    pub ban_log_seq: u64,
    pub accepted_entry_hash: [u8; 32],
    pub authority_hash: [u8; 32],
    pub removed_p: Vec<[u8; 32]>,
}

impl BanReceiptBody {
    fn check(&self) -> Result<(), LgError> {
        if self.ban_id == [0; 16]
            || self.ban_log_seq == 0
            || self.ban_log_seq > ramflux_protocol::MAX_SAFE_JSON_INTEGER
            || self.removed_p.is_empty()
            || self.removed_p.len() > MAX_REMOVED
        {
            return Err(LgError::Format("ban receipt bounds"));
        }
        for (index, p) in self.removed_p.iter().enumerate() {
            if self.removed_p.get(..index).is_some_and(|before| before.contains(p)) {
                return Err(LgError::Format("duplicate banned pseudonym"));
            }
        }
        Ok(())
    }

    fn message(&self) -> Result<Vec<u8>, LgError> {
        self.check()?;
        let count = u32::try_from(self.removed_p.len())
            .map_err(|_| LgError::Format("ban receipt count"))?;
        let mut enc = Enc::new(RECEIPT_DOMAIN);
        enc.fixed(&self.group_id)
            .fixed(&self.ban_id)
            .u64(self.ban_log_seq)
            .fixed(&self.accepted_entry_hash)
            .fixed(&self.authority_hash)
            .u32(count);
        for p in &self.removed_p {
            enc.fixed(p);
        }
        Ok(enc.finish())
    }
}

/// Independently verifiable evidence retained after the full Ban log entry is pruned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BanReceipt {
    pub body: BanReceiptBody,
    pub host_signature: [u8; 64],
}

impl BanReceipt {
    /// Exact canonical byte charge of a future receipt; counters/hashes/signatures are fixed width.
    ///
    /// # Errors
    /// An empty batch or more than the inherited100 removals.
    pub fn encoded_len_for_removed(count: usize) -> Result<usize, LgError> {
        if count == 0 || count > MAX_REMOVED {
            return Err(LgError::Format("ban receipt count"));
        }
        Ok(4 + RECEIPT_DOMAIN.len() + 32 + 16 + 8 + 32 + 32 + 4 + count * 32 + 64)
    }

    /// Sign the accepted batch with the group's installed host-head key.
    ///
    /// # Errors
    /// Invalid identifier, counter, empty/oversized batch, or repeated pseudonym.
    pub fn sign(body: BanReceiptBody, host_seed: &[u8; 32]) -> Result<Self, LgError> {
        let message = body.message()?;
        let host_signature = SigningKey::from_bytes(host_seed).sign(&message).to_bytes();
        Ok(Self { body, host_signature })
    }

    /// Verify against the invited genesis key and the caller's expected group.
    ///
    /// # Errors
    /// A mismatched group, malformed body/key, or invalid host signature.
    pub fn verify(&self, host_key: &[u8; 32], group_id: &[u8; 32]) -> Result<(), LgError> {
        if self.body.group_id != *group_id {
            return Err(LgError::Verify("ban receipt group"));
        }
        let key = VerifyingKey::from_bytes(host_key).map_err(|_| LgError::Verify("host key"))?;
        key.verify_strict(&self.body.message()?, &Signature::from_bytes(&self.host_signature))
            .map_err(|_| LgError::Verify("ban receipt signature"))
    }

    /// Encode one canonical bounded receipt.
    ///
    /// # Errors
    /// Invalid receipt body or an oversized encoding.
    pub fn encode(&self) -> Result<Vec<u8>, LgError> {
        let mut bytes = self.body.message()?;
        bytes.extend_from_slice(&self.host_signature);
        if bytes.len() > MAX_BAN_RECEIPT_BYTES {
            return Err(LgError::Format("ban receipt bytes"));
        }
        Ok(bytes)
    }

    /// Decode without authenticating; callers must verify the installed host key before use.
    ///
    /// # Errors
    /// Oversized, truncated, noncanonical, duplicate or out-of-bound fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        if bytes.len() > MAX_BAN_RECEIPT_BYTES {
            return Err(LgError::Format("ban receipt bytes"));
        }
        let mut dec = Dec::new(bytes);
        if dec.var(RECEIPT_DOMAIN.len())? != RECEIPT_DOMAIN {
            return Err(LgError::Format("ban receipt domain"));
        }
        let group_id = dec.fixed()?;
        let ban_id = dec.fixed()?;
        let ban_log_seq = dec.u64()?;
        let accepted_entry_hash = dec.fixed()?;
        let authority_hash = dec.fixed()?;
        let count =
            usize::try_from(dec.u32()?).map_err(|_| LgError::Format("ban receipt count"))?;
        if count == 0 || count > MAX_REMOVED {
            return Err(LgError::Format("ban receipt count"));
        }
        let mut removed_p = Vec::new();
        for _ in 0..count {
            removed_p.push(dec.fixed()?);
        }
        let body = BanReceiptBody {
            group_id,
            ban_id,
            ban_log_seq,
            accepted_entry_hash,
            authority_hash,
            removed_p,
        };
        body.check()?;
        let receipt = Self { body, host_signature: dec.fixed()? };
        dec.finish()?;
        Ok(receipt)
    }
}

/// Private HPKE note contents. These fields must never appear in a host-visible operation body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BanEvidence {
    pub receipt: BanReceipt,
    pub credential_binding: Vec<u8>,
}

impl BanEvidence {
    /// Encode one bounded private note body for the generic join-result HPKE union.
    ///
    /// # Errors
    /// Invalid receipt or oversized credential evidence.
    pub fn encode(&self) -> Result<Vec<u8>, LgError> {
        if self.credential_binding.len() > MAX_BAN_BINDING_BYTES {
            return Err(LgError::Format("ban evidence binding bytes"));
        }
        let mut out = Enc::default();
        out.var(&self.receipt.encode()?).var(&self.credential_binding);
        Ok(out.finish())
    }

    /// Decode private evidence; recipients must verify its receipt, credential and whole set.
    ///
    /// # Errors
    /// An invalid or oversized receipt/binding, truncation or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        if bytes.len() > MAX_BAN_RECEIPT_BYTES + MAX_BAN_BINDING_BYTES + 8 {
            return Err(LgError::Format("ban evidence bytes"));
        }
        let mut input = Dec::new(bytes);
        let receipt = BanReceipt::decode(input.var(MAX_BAN_RECEIPT_BYTES)?)?;
        let credential_binding = input.var(MAX_BAN_BINDING_BYTES)?.to_vec();
        input.finish()?;
        Ok(Self { receipt, credential_binding })
    }
}
