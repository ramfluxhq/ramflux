// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Compact pending mailbox rows backed either inline or by durable router WAL coordinates.
use crate::router_wal::{RouterWalFileCache, WalBackedInboxEntry};
use crate::{InboxEntry, NodeCoreError};
use std::borrow::Cow;

#[derive(Clone, Debug)]
pub(crate) struct PendingInboxRow {
    pub(crate) inbox_seq: u64,
    pub(crate) target_delivery_id: String,
    pub(crate) envelope_id: String,
    payload: PendingInboxPayload,
}

#[derive(Clone, Debug)]
enum PendingInboxPayload {
    Inline(Box<InboxEntry>),
    Wal(WalBackedInboxEntry),
}

impl PendingInboxRow {
    #[must_use]
    pub(crate) fn from_entry(entry: InboxEntry) -> Self {
        Self {
            inbox_seq: entry.inbox_seq,
            target_delivery_id: entry.target_delivery_id.clone(),
            envelope_id: entry.envelope.envelope_id.clone(),
            payload: PendingInboxPayload::Inline(Box::new(entry)),
        }
    }

    #[must_use]
    pub(crate) fn from_wal(wal: WalBackedInboxEntry) -> Self {
        let meta = wal.meta();
        Self {
            inbox_seq: meta.inbox_seq,
            target_delivery_id: meta.target_delivery_id.clone(),
            envelope_id: meta.envelope_id.clone(),
            payload: PendingInboxPayload::Wal(wal),
        }
    }

    #[must_use]
    pub(crate) fn estimated_bytes(&self) -> u64 {
        match &self.payload {
            PendingInboxPayload::Wal(wal) => wal.record_byte_len(),
            PendingInboxPayload::Inline(entry) => inline_entry_estimated_bytes(entry),
        }
    }

    pub(crate) fn demote_to_wal(&mut self, wal: WalBackedInboxEntry) {
        let meta = wal.meta();
        if self.inbox_seq == meta.inbox_seq
            && self.target_delivery_id == meta.target_delivery_id
            && self.envelope_id == meta.envelope_id
        {
            self.payload = PendingInboxPayload::Wal(wal);
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_wal_backed(&self) -> bool {
        matches!(self.payload, PendingInboxPayload::Wal(_))
    }

    pub(crate) fn resolve(&self) -> Result<Cow<'_, InboxEntry>, NodeCoreError> {
        match &self.payload {
            PendingInboxPayload::Inline(entry) => Ok(Cow::Borrowed(entry.as_ref())),
            PendingInboxPayload::Wal(wal) => wal.load().map(Cow::Owned),
        }
    }

    pub(crate) fn resolve_cached(
        &self,
        files: &mut RouterWalFileCache,
    ) -> Result<Cow<'_, InboxEntry>, NodeCoreError> {
        match &self.payload {
            PendingInboxPayload::Inline(entry) => Ok(Cow::Borrowed(entry.as_ref())),
            PendingInboxPayload::Wal(wal) => wal.load_cached(files).map(Cow::Owned),
        }
    }

    #[cfg(test)]
    pub(crate) fn envelope_mut(
        &mut self,
    ) -> Result<&mut ramflux_protocol::Envelope, NodeCoreError> {
        if let PendingInboxPayload::Wal(wal) = &self.payload {
            let entry = wal.load()?;
            self.payload = PendingInboxPayload::Inline(Box::new(entry));
        }
        match &mut self.payload {
            PendingInboxPayload::Inline(entry) => Ok(&mut entry.envelope),
            PendingInboxPayload::Wal(_) => {
                Err(NodeCoreError::Redb("pending row materialization invariant".into()))
            }
        }
    }
}

impl PartialEq for PendingInboxRow {
    fn eq(&self, other: &Self) -> bool {
        if self.inbox_seq != other.inbox_seq
            || self.target_delivery_id != other.target_delivery_id
            || self.envelope_id != other.envelope_id
        {
            return false;
        }
        match (self.resolve(), other.resolve()) {
            (Ok(left), Ok(right)) => left.as_ref() == right.as_ref(),
            _ => false,
        }
    }
}

impl Eq for PendingInboxRow {}

fn inline_entry_estimated_bytes(entry: &InboxEntry) -> u64 {
    let env = &entry.envelope;
    let ext_bytes: usize = env
        .ext
        .ext
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.as_str().map_or(64, str::len)))
        .sum();
    let total = 256_usize
        .saturating_add(entry.target_delivery_id.len())
        .saturating_add(env.envelope_id.len())
        .saturating_add(env.encrypted_payload.len())
        .saturating_add(env.signed.signature.len())
        .saturating_add(env.signed.signing_key_id.len())
        .saturating_add(ext_bytes);
    u64::try_from(total).unwrap_or(u64::MAX)
}
