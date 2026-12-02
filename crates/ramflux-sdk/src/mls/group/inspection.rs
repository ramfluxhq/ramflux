// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Per-request private inspection notes, durably deferred behind admission funding.

use super::{
    Parts, commit, host, join,
    store::{GroupRow, Store},
};
use crate::SdkError;
use serde::{Deserialize, Serialize};

const QUEUE: &str = "rf/lg/inspection-work";
const MAX_NOTES: usize = 2000;

#[derive(Serialize, Deserialize)]
struct Note {
    p: [u8; 32],
    nonce: [u8; 16],
    reply_pk: [u8; 32],
    join_pk_id: [u8; 32],
    kind: u8,
    requested: u64,
    expires: u64,
    request_hash: [u8; 32],
    raw: Vec<u8>,
    authority: [u8; 32],
    bans: [u8; 32],
    completed: bool,
    retry_at: u64,
    terminal_receipt: Option<Vec<u8>>,
}

pub(super) fn enqueue(
    store: &Store,
    group: &GroupRow,
    row: &commit::QueuedJoin,
    opened: &join::OpenedRoster,
) -> Result<(), SdkError> {
    if group.approval && !group.admin {
        return Ok(());
    }
    let mut notes: Vec<Note> = store.read(QUEUE, &group.group_id)?.unwrap_or_default();
    if notes.iter().any(|note| {
        note.p == row.p
            && note.nonce == row.request_nonce
            && note.authority == group.authority_hash
            && note.bans == group.ban_set_hash
    }) {
        return Ok(());
    }
    if notes.len() >= MAX_NOTES {
        return Err(host::fail("rate_limited", "durable inspection queue"));
    }
    notes.push(Note {
        p: row.p,
        nonce: row.request_nonce,
        reply_pk: row.reply_hpke_pk,
        join_pk_id: row.join_pk_id,
        kind: row.kind.code(),
        requested: row.requested_at,
        expires: row.expires_at,
        request_hash: row.request_hash,
        raw: super::roster::raw(opened),
        authority: group.authority_hash,
        bans: group.ban_set_hash,
        completed: false,
        retry_at: 0,
        terminal_receipt: None,
    });
    store.write(QUEUE, &group.group_id, &notes)
}

pub(super) async fn drain(parts: &Parts<'_>, group: &GroupRow, now: u64) -> Result<(), SdkError> {
    if (group.approval && !group.admin) || super::admit::pending(parts.store, &group.group_id)? {
        return Ok(());
    }
    let mut notes: Vec<Note> = parts.store.read(QUEUE, &group.group_id)?.unwrap_or_default();
    let Some(note) = notes.iter_mut().find(|note| !note.completed && note.retry_at <= now) else {
        return Ok(());
    };
    let current = match commit::fetch_request_receipt(parts, group, &host::b64(&note.p)).await {
        Ok(current) => current,
        Err(error) => {
            note.retry_at = now.saturating_add(60_000);
            parts.store.write(QUEUE, &group.group_id, &notes)?;
            tracing::debug!(%error, "inspection receipt lookup deferred");
            return Ok(());
        }
    };
    if current.request_nonce != note.nonce || current.request_hash != note.request_hash {
        return Err(host::fail("policy_rejected", "inspection request binding changed"));
    }
    if let Some(receipt) = current.outcome {
        // fetch_request_receipt independently verifies the signature and exact request binding.
        note.terminal_receipt = Some(receipt.encode());
        note.completed = true;
        tracing::debug!("inspection note superseded by verified terminal receipt");
        return parts.store.write(QUEUE, &group.group_id, &notes);
    }
    if !super::tokens::can_spend(parts.store, group, super::election::reserve(group) + 1, now)? {
        return Ok(());
    }
    let opened = join::parse_opened(&note.raw)?;
    let row = commit::QueuedJoin {
        p: note.p,
        join_pk_id: note.join_pk_id,
        key_package: Vec::new(),
        sealed: Vec::new(),
        kind: ramflux_crypto::large_group::JoinKind::from_code(note.kind)
            .map_err(|error| host::fail("internal", error.to_string()))?,
        requested_at: note.requested,
        expires_at: note.expires,
        request_nonce: note.nonce,
        reply_hpke_pk: note.reply_pk,
        request_hash: note.request_hash,
        outcome: None,
    };
    // The queue order and retry interval do not depend on ban status or note contents.
    match Box::pin(super::join_result::emit_inspection_note(parts, group, &row, &opened, now)).await
    {
        Ok(()) => note.completed = true,
        Err(error) => {
            note.retry_at = now.saturating_add(60_000);
            tracing::debug!(%error,"private inspection note deferred");
        }
    }
    parts.store.write(QUEUE, &group.group_id, &notes)
}
