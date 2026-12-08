// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Nonce-bound join arbitration and uniformly shaped private result polling.

use super::{ActiveBanSet, LgError, LgReader as Dec, LgWriter as Enc};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};

pub const NOTE_BYTES: usize = 65_536;
/// HPKE encapsulated-key size of the group suite 0x0011 (X-Wing): the fixed prefix of every
/// sealed private result.
pub const RESULT_KEM_BYTES: usize = 1_120;
/// AEAD tag size of the group suite's HPKE (AES-256-GCM).
pub const RESULT_TAG_BYTES: usize = 16;
pub const NOTE_PLAIN_BYTES: usize = NOTE_BYTES - RESULT_KEM_BYTES - RESULT_TAG_BYTES;
/// Largest sealed private decline or ban result (`encrypted_reply`).
pub const MAX_REFUSAL_REPLY_BYTES: usize = 4_096;
/// Largest encoded outcome receipt (a refusal carries its sealed reply).
pub const MAX_RECEIPT_BYTES: usize = 8_192;
pub const NOTE_SLOTS: usize = 4;
pub const MAILBOX_BYTES: usize = 8 * 1024 * 1024;
pub const JOIN_POLL_BYTES: usize = 512 * 1024;
pub const JOIN_RESULT_INFO: &[u8] = b"rf-lg-join-result-v1";

fn verify(key: &[u8; 32], bytes: &[u8], signature: &[u8; 64]) -> Result<(), LgError> {
    VerifyingKey::from_bytes(key)
        .map_err(|_| LgError::Verify("join signing key"))?
        .verify(bytes, &Signature::from_bytes(signature))
        .map_err(|_| LgError::Verify("join signature"))
}

/// A host decision is immutable. Hints and cancellation intent are never terminal receipts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinDecision {
    Joined {
        commit_seq: u64,
        welcome_ref: [u8; 32],
        epoch: u64,
    },
    Refused {
        issuer_p: [u8; 32],
        authority_hash: [u8; 32],
        encrypted_reply: Vec<u8>,
    },
    Cancelled {
        cancel_id: [u8; 16],
    },
    Expired {
        expired_at: u64,
    },
    /// Public group closure; the poll must also carry the owner's signed closure proof.
    Dissolved {
        log_seq: u64,
    },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinOutcomeReceipt {
    pub group_id: [u8; 32],
    pub pending_p: [u8; 32],
    pub request_nonce: [u8; 16],
    pub request_hash: [u8; 32],
    pub decision_id: [u8; 16],
    pub decision: JoinDecision,
    pub signature: [u8; 64],
}
impl JoinOutcomeReceipt {
    fn message(&self) -> Vec<u8> {
        let mut o = Enc::new(b"rf-lg-join-outcome-v1");
        o.fixed(&self.group_id)
            .fixed(&self.pending_p)
            .fixed(&self.request_nonce)
            .fixed(&self.request_hash)
            .fixed(&self.decision_id);
        match &self.decision {
            JoinDecision::Joined { commit_seq, welcome_ref, epoch } => {
                o.u8(1).u64(*commit_seq).fixed(welcome_ref).u64(*epoch);
            }
            JoinDecision::Refused { issuer_p, authority_hash, encrypted_reply } => {
                o.u8(2).fixed(issuer_p).fixed(authority_hash).var(encrypted_reply);
            }
            JoinDecision::Cancelled { cancel_id } => {
                o.u8(3).fixed(cancel_id);
            }
            JoinDecision::Expired { expired_at } => {
                o.u8(4).u64(*expired_at);
            }
            JoinDecision::Dissolved { log_seq } => {
                o.u8(5).u64(*log_seq);
            }
        }
        o.finish()
    }
    pub fn sign(&mut self, seed: &[u8; 32]) {
        self.signature = SigningKey::from_bytes(seed).sign(&self.message()).to_bytes();
    }
    /// # Errors
    /// Rejects a forged host decision.
    pub fn verify(&self, key: &[u8; 32]) -> Result<(), LgError> {
        verify(key, &self.message(), &self.signature)
    }
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut o = self.message();
        o.extend_from_slice(&self.signature);
        o
    }
    /// # Errors
    /// Rejects malformed, oversized or unknown decision bodies.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        let mut d = Dec::new(bytes);
        if d.var(64)? != b"rf-lg-join-outcome-v1" {
            return Err(LgError::Format("join outcome domain"));
        }
        let group_id = d.fixed()?;
        let pending_p = d.fixed()?;
        let request_nonce = d.fixed()?;
        let request_hash = d.fixed()?;
        let decision_id = d.fixed()?;
        let decision = match d.u8()? {
            1 => JoinDecision::Joined {
                commit_seq: d.u64()?,
                welcome_ref: d.fixed()?,
                epoch: d.u64()?,
            },
            2 => JoinDecision::Refused {
                issuer_p: d.fixed()?,
                authority_hash: d.fixed()?,
                encrypted_reply: d.var(MAX_REFUSAL_REPLY_BYTES)?.to_vec(),
            },
            3 => JoinDecision::Cancelled { cancel_id: d.fixed()? },
            4 => JoinDecision::Expired { expired_at: d.u64()? },
            5 => JoinDecision::Dissolved { log_seq: d.u64()? },
            _ => return Err(LgError::Format("join outcome kind")),
        };
        let signature = d.fixed()?;
        d.finish()?;
        Ok(Self {
            group_id,
            pending_p,
            request_nonce,
            request_hash,
            decision_id,
            decision,
            signature,
        })
    }
}

#[derive(Clone, Debug)]
pub struct JoinPollReply {
    pub genesis: Vec<u8>,
    pub authority: Vec<Vec<u8>>,
    pub active: ActiveBanSet,
    pub receipt: Option<JoinOutcomeReceipt>,
    pub welcome: Vec<u8>,
    pub notes: Vec<([u8; 16], Vec<u8>)>,
    pub closure: Vec<u8>,
}
impl JoinPollReply {
    /// Encode the full policy set with the ordinary join outcome.
    ///
    /// # Errors
    /// Invalid active-set structure or an over-budget poll.
    pub fn encode(&self) -> Result<Vec<u8>, LgError> {
        let mut o = Enc::new(b"rf-lg-join-poll-v1");
        o.var(&self.genesis).u32(u32::try_from(self.authority.len()).unwrap_or(u32::MAX));
        for link in &self.authority {
            o.var(link);
        }
        o.var(&self.active.encode()?)
            .var(&self.receipt.as_ref().map_or_else(Vec::new, JoinOutcomeReceipt::encode))
            .var(&self.welcome)
            .u8(u8::try_from(self.notes.len()).unwrap_or(u8::MAX));
        for (id, note) in &self.notes {
            o.fixed(id).var(note);
        }
        o.var(&self.closure);
        let bytes = o.finish();
        if bytes.len() > JOIN_POLL_BYTES {
            return Err(LgError::Format("join poll byte budget"));
        }
        Ok(bytes)
    }
    /// # Errors
    /// Rejects an over-budget poll or malformed fixed-width note/set.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        if bytes.len() > JOIN_POLL_BYTES {
            return Err(LgError::Format("join poll byte budget"));
        }
        let mut d = Dec::new(bytes);
        if d.var(64)? != b"rf-lg-join-poll-v1" {
            return Err(LgError::Format("join poll domain"));
        }
        let genesis = d.var(16 * 1024)?.to_vec();
        let count = d.u32()?;
        if count > 64 {
            return Err(LgError::Format("join authority bound"));
        }
        let mut authority = Vec::new();
        for _ in 0..count {
            authority.push(d.var(16 * 1024)?.to_vec());
        }
        let active = ActiveBanSet::decode(d.var(NOTE_BYTES + 256)?)?;
        let raw = d.var(MAX_RECEIPT_BYTES)?;
        let receipt = if raw.is_empty() { None } else { Some(JoinOutcomeReceipt::decode(raw)?) };
        let welcome = d.var(32 * 1024)?.to_vec();
        let count = d.u8()?;
        if usize::from(count) > NOTE_SLOTS {
            return Err(LgError::Format("join note slots"));
        }
        let mut notes = Vec::new();
        for _ in 0..count {
            let id = d.fixed()?;
            let note = d.var(NOTE_BYTES)?;
            if note.len() != NOTE_BYTES {
                return Err(LgError::Format("join note width"));
            }
            notes.push((id, note.to_vec()));
        }
        let closure = d.var(128 * 1024)?.to_vec();
        d.finish()?;
        Ok(Self { genesis, authority, active, receipt, welcome, notes, closure })
    }
}

/// Signed plaintext inside a private admin reply. The outer request has the same binding.
#[derive(Clone, Debug)]
pub struct PrivateJoinResult {
    pub pending_p: [u8; 32],
    pub request_nonce: [u8; 16],
    pub decision_id: [u8; 16],
    pub authority_hash: [u8; 32],
    /// 1 = declined, 2 = banned. No free-form reason crosses the mailbox.
    pub reason: u8,
}
impl PrivateJoinResult {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Enc::new(b"rf-lg-private-join-result-v1");
        o.fixed(&self.pending_p)
            .fixed(&self.request_nonce)
            .fixed(&self.decision_id)
            .fixed(&self.authority_hash)
            .u8(self.reason);
        o.finish()
    }
    /// # Errors
    /// Rejects malformed bindings and unknown reasons.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        let mut d = Dec::new(bytes);
        if d.var(64)? != b"rf-lg-private-join-result-v1" {
            return Err(LgError::Format("private join result domain"));
        }
        let result = Self {
            pending_p: d.fixed()?,
            request_nonce: d.fixed()?,
            decision_id: d.fixed()?,
            authority_hash: d.fixed()?,
            reason: d.u8()?,
        };
        d.finish()?;
        if !matches!(result.reason, 1 | 2) {
            return Err(LgError::Format("join refusal reason"));
        }
        Ok(result)
    }
}

/// Typed hint payload. A ban witness is merely a candidate until its receipt and credential
/// binding are verified against the complete active set by the SDK admission policy.
#[derive(Clone, Debug)]
pub enum JoinNoteBody {
    Eligibility { hint: u8 },
    BanEvidence { receipt: Vec<u8>, credential_binding: Vec<u8> },
}
#[derive(Clone, Debug)]
pub struct JoinNotePlain {
    pub group_id: [u8; 32],
    pub pending_p: [u8; 32],
    pub request_nonce: [u8; 16],
    pub note_id: [u8; 16],
    pub body: JoinNoteBody,
}
impl JoinNotePlain {
    /// # Errors
    /// Rejects an unknown hint or over-budget witness before encoding.
    pub fn encode(&self) -> Result<Vec<u8>, LgError> {
        let mut o = Enc::new(b"rf-lg-join-note-v1");
        o.fixed(&self.group_id)
            .fixed(&self.pending_p)
            .fixed(&self.request_nonce)
            .fixed(&self.note_id);
        match &self.body {
            JoinNoteBody::Eligibility { hint } if matches!(hint, 1..=3) => {
                o.u8(1).u8(*hint);
            }
            JoinNoteBody::BanEvidence { receipt, credential_binding }
                if receipt.len() <= 8192 && credential_binding.len() <= 32 * 1024 =>
            {
                o.u8(2).var(receipt).var(credential_binding);
            }
            _ => return Err(LgError::Format("join note body bound")),
        }
        Ok(o.finish())
    }
    /// # Errors
    /// Rejects malformed/oversized witnesses and non-canonical hints.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        let mut d = Dec::new(bytes);
        if d.var(64)? != b"rf-lg-join-note-v1" {
            return Err(LgError::Format("join note domain"));
        }
        let group_id = d.fixed()?;
        let pending_p = d.fixed()?;
        let request_nonce = d.fixed()?;
        let note_id = d.fixed()?;
        let body = match d.u8()? {
            1 => {
                let hint = d.u8()?;
                if !matches!(hint, 1..=3) {
                    return Err(LgError::Format("eligibility hint"));
                }
                JoinNoteBody::Eligibility { hint }
            }
            2 => JoinNoteBody::BanEvidence {
                receipt: d.var(8192)?.to_vec(),
                credential_binding: d.var(32 * 1024)?.to_vec(),
            },
            _ => return Err(LgError::Format("join note kind")),
        };
        d.finish()?;
        Ok(Self { group_id, pending_p, request_nonce, note_id, body })
    }
}
