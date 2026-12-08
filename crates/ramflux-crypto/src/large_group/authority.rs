// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Pure ordered authority changes and host receipts; no clock or directory lookup.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use super::{LgError, LgReader as Dec, LgWriter as Enc, SignedReq};

pub const AUTHORITY_LIMIT: usize = 64;
const LINK_DOMAIN: &[u8] = b"rf-lg-authority-link-v1";
const TRANSFER_DOMAIN: &[u8] = b"rf-lg-owner-transfer-v1";
const RECEIPT_DOMAIN: &[u8] = b"rf-lg-admin-receipt-v1";

/// The AAD-bound ownership action of an envelope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Lifecycle {
    #[default]
    None,
    Transfer(Box<TransferRecord>),
    Dissolve {
        operation_nonce: [u8; 16],
    },
}

/// All fields of an owner-authorized transfer, before signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferBody {
    pub previous_hash: [u8; 32],
    pub authority_seq: u64,
    pub old_owner_p: [u8; 32],
    pub new_owner_p: [u8; 32],
    pub expected_epoch: u64,
    pub operation_nonce: [u8; 16],
}

impl TransferBody {
    fn write(&self, out: &mut Enc) {
        out.fixed(&self.previous_hash)
            .u64(self.authority_seq)
            .fixed(&self.old_owner_p)
            .fixed(&self.new_owner_p)
            .u64(self.expected_epoch)
            .fixed(&self.operation_nonce);
    }

    fn read(input: &mut Dec<'_>) -> Result<Self, LgError> {
        Ok(Self {
            previous_hash: input.fixed()?,
            authority_seq: input.u64()?,
            old_owner_p: input.fixed()?,
            new_owner_p: input.fixed()?,
            expected_epoch: input.u64()?,
            operation_nonce: input.fixed()?,
        })
    }
}

/// Owner signature binds the immutable group and the exact preceding authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferRecord {
    pub body: TransferBody,
    pub owner_signature: [u8; 64],
}

impl TransferRecord {
    fn message(group: &[u8; 32], body: &TransferBody) -> Vec<u8> {
        let mut out = Enc::new(TRANSFER_DOMAIN);
        out.fixed(group);
        body.write(&mut out);
        out.finish()
    }

    /// # Errors
    /// Refuses a signer other than the claimed preceding owner.
    pub fn sign(group: &[u8; 32], body: TransferBody, seed: &[u8; 32]) -> Result<Self, LgError> {
        let key = SigningKey::from_bytes(seed);
        if key.verifying_key().to_bytes() != body.old_owner_p {
            return Err(LgError::Verify("transfer owner"));
        }
        let owner_signature = key.sign(&Self::message(group, &body)).to_bytes();
        Ok(Self { body, owner_signature })
    }

    /// # Errors
    /// Refuses an invalid owner signature or a no-op ownership transition.
    pub fn verify(&self, group: &[u8; 32]) -> Result<(), LgError> {
        if self.body.old_owner_p == self.body.new_owner_p {
            return Err(LgError::Format("transfer to current owner"));
        }
        verify(&self.body.old_owner_p, &Self::message(group, &self.body), &self.owner_signature)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Enc::default();
        self.body.write(&mut out);
        out.fixed(&self.owner_signature);
        out.finish()
    }

    /// # Errors
    /// Refuses malformed or trailing fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        let mut input = Dec::new(bytes);
        let record =
            Self { body: TransferBody::read(&mut input)?, owner_signature: input.fixed()? };
        input.finish()?;
        Ok(record)
    }
}

/// The body carried by the doubly signed ordinary admin envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleRequest {
    pub operation_nonce: [u8; 16],
    pub expected_authority_hash: [u8; 32],
    pub action: u8,
    pub target_p: [u8; 32],
}

impl RoleRequest {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Enc::default();
        out.u8(2)
            .fixed(&self.operation_nonce)
            .fixed(&self.expected_authority_hash)
            .u8(self.action)
            .fixed(&self.target_p);
        out.finish()
    }

    /// # Errors
    /// Refuses any format except the current format and unknown actions.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        let mut input = Dec::new(bytes);
        if input.u8()? != 2 {
            return Err(LgError::Format("admin request version"));
        }
        let request = Self {
            operation_nonce: input.fixed()?,
            expected_authority_hash: input.fixed()?,
            action: input.u8()?,
            target_p: input.fixed()?,
        };
        input.finish()?;
        if !matches!(request.action, 1 | 2) {
            return Err(LgError::Format("admin action"));
        }
        Ok(request)
    }
}

/// One member-authorized change in the ordered proof chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorityChange {
    Role(SignedReq),
    Transfer(TransferRecord),
}

/// A change plus its independently addressable position in the group log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityLink {
    pub previous_hash: [u8; 32],
    pub change: AuthorityChange,
    pub log_seq: u64,
    pub appended_at_ms: u64,
    pub entry_hash: [u8; 32],
}

impl AuthorityLink {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Enc::new(LINK_DOMAIN);
        out.fixed(&self.previous_hash);
        match &self.change {
            AuthorityChange::Role(request) => {
                out.u8(1).var(&request.encode());
            }
            AuthorityChange::Transfer(record) => {
                out.u8(2).var(&record.encode());
            }
        }
        out.u64(self.log_seq).u64(self.appended_at_ms).fixed(&self.entry_hash);
        out.finish()
    }

    /// # Errors
    /// Refuses unbounded, malformed or unknown proof formats.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        if bytes.len() > 16 * 1024 {
            return Err(LgError::Format("authority proof bound"));
        }
        let mut input = Dec::new(bytes);
        if input.var(LINK_DOMAIN.len())? != LINK_DOMAIN {
            return Err(LgError::Format("authority link domain"));
        }
        let previous_hash = input.fixed()?;
        let kind = input.u8()?;
        let change = match kind {
            1 => AuthorityChange::Role(SignedReq::decode(input.var(16 * 1024)?)?),
            2 => AuthorityChange::Transfer(TransferRecord::decode(input.var(512)?)?),
            _ => return Err(LgError::Format("authority link kind")),
        };
        let link = Self {
            previous_hash,
            change,
            log_seq: input.u64()?,
            appended_at_ms: input.u64()?,
            entry_hash: input.fixed()?,
        };
        input.finish()?;
        Ok(link)
    }

    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        *blake3::hash(&self.encode()).as_bytes()
    }
}

/// Pure authority at a specific accepted prefix, rooted in immutable genesis.
#[derive(Clone, Debug)]
pub struct AuthorityState {
    pub owner_p: [u8; 32],
    pub hash: [u8; 32],
    pub count: usize,
    pub log_seq: u64,
    pub roles: BTreeMap<[u8; 32], u8>,
}

impl AuthorityState {
    #[must_use]
    pub fn new(group: [u8; 32], owner_p: [u8; 32]) -> Self {
        Self { owner_p, hash: group, count: 0, log_seq: 0, roles: BTreeMap::from([(owner_p, 2)]) }
    }

    #[must_use]
    pub fn role(&self, p: &[u8; 32]) -> u8 {
        self.roles.get(p).copied().unwrap_or(0)
    }

    /// # Errors
    /// Refuses a gap, rollback, invalid signature or unauthorized policy change.
    pub fn advance(&mut self, group: &[u8; 32], link: &AuthorityLink) -> Result<(), LgError> {
        if self.count >= AUTHORITY_LIMIT
            || self.hash != link.previous_hash
            || link.log_seq <= self.log_seq
        {
            return Err(LgError::Verify("authority prefix"));
        }
        match &link.change {
            AuthorityChange::Role(signed) => self.apply_role(group, signed)?,
            AuthorityChange::Transfer(record) => self.apply_transfer(group, record)?,
        }
        self.count += 1;
        self.log_seq = link.log_seq;
        self.hash = link.hash();
        Ok(())
    }

    fn apply_role(&mut self, group: &[u8; 32], signed: &SignedReq) -> Result<(), LgError> {
        signed.verify("admin")?;
        let request = RoleRequest::decode(&signed.body)?;
        if signed.gid != *group
            || request.expected_authority_hash != self.hash
            || request.target_p == self.owner_p
        {
            return Err(LgError::Verify("role authority"));
        }
        match request.action {
            1 if signed.p == self.owner_p && self.role(&request.target_p) == 0 => {
                self.roles.insert(request.target_p, 1);
            }
            2 if self.role(&signed.p) != 0 && self.role(&request.target_p) == 1 => {
                self.roles.remove(&request.target_p);
            }
            _ => return Err(LgError::Verify("role permission")),
        }
        Ok(())
    }

    fn apply_transfer(&mut self, group: &[u8; 32], record: &TransferRecord) -> Result<(), LgError> {
        record.verify(group)?;
        let body = &record.body;
        if body.previous_hash != self.hash
            || body.old_owner_p != self.owner_p
            || body.authority_seq
                != u64::try_from(self.count)
                    .map_err(|_| LgError::Format("authority count"))?
                    .checked_add(1)
                    .ok_or(LgError::Format("authority count"))?
        {
            return Err(LgError::Verify("transfer prefix"));
        }
        self.roles.insert(body.old_owner_p, 1);
        self.roles.insert(body.new_owner_p, 2);
        self.owner_p = body.new_owner_p;
        Ok(())
    }
}

/// Fixed-width signed receipt; all fields, including group and derived authority, are signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminReceipt {
    pub group_id: [u8; 32],
    pub operation_nonce: [u8; 16],
    pub request_hash: [u8; 32],
    pub log_seq: u64,
    pub appended_at_ms: u64,
    pub epoch: u64,
    pub previous_authority_hash: [u8; 32],
    pub authority_hash: [u8; 32],
    pub entry_hash: [u8; 32],
    pub head_hash: [u8; 32],
    pub receipt_signature: [u8; 64],
}

impl AdminReceipt {
    fn unsigned(&self) -> Vec<u8> {
        let mut out = Enc::new(RECEIPT_DOMAIN);
        out.fixed(&self.group_id)
            .fixed(&self.operation_nonce)
            .fixed(&self.request_hash)
            .u64(self.log_seq)
            .u64(self.appended_at_ms)
            .u64(self.epoch)
            .fixed(&self.previous_authority_hash)
            .fixed(&self.authority_hash)
            .fixed(&self.entry_hash)
            .fixed(&self.head_hash);
        out.finish()
    }

    pub fn sign(&mut self, seed: &[u8; 32]) {
        self.receipt_signature = SigningKey::from_bytes(seed).sign(&self.unsigned()).to_bytes();
    }

    /// # Errors
    /// Refuses a signature not made by the installed genesis host-head key.
    pub fn verify(&self, key: &[u8; 32]) -> Result<(), LgError> {
        verify(key, &self.unsigned(), &self.receipt_signature)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.unsigned();
        out.extend_from_slice(&self.receipt_signature);
        out
    }

    /// # Errors
    /// Refuses any malformed, extended or old-format receipt.
    pub fn decode(bytes: &[u8]) -> Result<Self, LgError> {
        let mut input = Dec::new(bytes);
        if input.var(RECEIPT_DOMAIN.len())? != RECEIPT_DOMAIN {
            return Err(LgError::Format("admin receipt domain"));
        }
        let receipt = Self {
            group_id: input.fixed()?,
            operation_nonce: input.fixed()?,
            request_hash: input.fixed()?,
            log_seq: input.u64()?,
            appended_at_ms: input.u64()?,
            epoch: input.u64()?,
            previous_authority_hash: input.fixed()?,
            authority_hash: input.fixed()?,
            entry_hash: input.fixed()?,
            head_hash: input.fixed()?,
            receipt_signature: input.fixed()?,
        };
        input.finish()?;
        Ok(receipt)
    }
}

/// Empty active-set commitment used until the moderation unit installs a nonempty set.
#[must_use]
pub fn empty_ban_set_hash(group: &[u8; 32]) -> [u8; 32] {
    let mut prefix = Enc::new(b"rf-lg-active-ban-set-v1");
    prefix.fixed(group).u32(0);
    let mut hash = blake3::Hasher::new();
    hash.update(&prefix.finish());
    for _ in 0..64 {
        hash.update(&[0_u8; 1024]);
    }
    *hash.finalize().as_bytes()
}

fn verify(key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<(), LgError> {
    VerifyingKey::from_bytes(key)
        .map_err(|_| LgError::Verify("authority key"))?
        .verify(message, &Signature::from_bytes(signature))
        .map_err(|_| LgError::Verify("authority signature"))
}
