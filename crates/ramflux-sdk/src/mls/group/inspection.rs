// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Per-request private inspection notes, durably deferred behind admission funding.

use super::{
    Parts, commit, host, join, join_result,
    store::{GroupRow, Store},
};
use crate::SdkError;
use serde::{Deserialize, Serialize};

const QUEUE: &str = "rf/lg/inspection-work";
const MAX_NOTES: usize = 2000;

#[derive(Clone, Serialize, Deserialize)]
struct Note {
    p: [u8; 32],
    nonce: [u8; 16],
    reply_pk: Vec<u8>,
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
    now: u64,
) -> Result<(), SdkError> {
    if group.approval && !group.admin {
        return Ok(());
    }
    let mut notes = prune(store, group, now)?;
    if notes.iter().any(|note| {
        note.p == row.p
            && note.nonce == row.request_nonce
            && note.authority == group.authority_hash
            && note.bans == group.ban_set_hash
    }) {
        return Ok(());
    }
    if notes.len() >= MAX_NOTES {
        // The host retains the exact pending request; selection will reconstruct this work.
        tracing::debug!("inspection enqueue deferred to durable pending request");
        return Ok(());
    }
    notes.push(Note {
        p: row.p,
        nonce: row.request_nonce,
        reply_pk: row.reply_hpke_pk.clone(),
        join_pk_id: row.join_pk_id,
        kind: row.kind.code(),
        requested: row.requested_at,
        expires: row.expires_at,
        request_hash: row.request_hash,
        raw: super::roster::raw(opened),
        authority: group.authority_hash,
        bans: group.ban_set_hash,
        completed: false,
        // Give explicit approvals and the bounded fill window priority over optional notes.
        // This delay is uniform for all requests, including banned and unapproved requests.
        retry_at: now.saturating_add(super::fill::MAX_WAIT_MS),
        terminal_receipt: None,
    });
    store.write(QUEUE, &group.group_id, &notes)
}

fn note_id(note: &Note) -> [u8; 32] {
    join_result::inspection_id(&note.p, &note.nonce, &note.authority, &note.bans)
}

fn prune(store: &Store, group: &GroupRow, now: u64) -> Result<Vec<Note>, SdkError> {
    let notes: Vec<Note> = store.read(QUEUE, &group.group_id)?.unwrap_or_default();
    store.project(|pending| {
        let mut live = Vec::new();
        for note in notes {
            if note.completed || note.expires <= now {
                join_result::retire_inspection(
                    pending,
                    &group.group_id,
                    &note_id(&note),
                    note.terminal_receipt.is_some() || note.expires <= now,
                )?;
            } else {
                live.push(note);
            }
        }
        pending.write(QUEUE, &group.group_id, &live)?;
        Ok(live)
    })
}

fn complete(
    store: &Store,
    group: &GroupRow,
    notes: &mut Vec<Note>,
    note: &Note,
    terminal: bool,
) -> Result<(), SdkError> {
    let id = note_id(note);
    notes.retain(|old| note_id(old) != id);
    store.project(|pending| {
        join_result::retire_inspection(pending, &group.group_id, &id, terminal)?;
        pending.write(QUEUE, &group.group_id, notes)
    })
}

pub(super) fn clear(store: &Store, id: &[u8; 32]) -> Result<(), SdkError> {
    let notes: Vec<Note> = store.read(QUEUE, id)?.unwrap_or_default();
    for note in notes {
        join_result::retire_inspection(store, id, &note_id(&note), true)?;
    }
    store.remove("rf/lg/join-note-attempts", id)?;
    store.remove(QUEUE, id)
}

pub(super) async fn drain(parts: &Parts<'_>, group: &GroupRow, now: u64) -> Result<(), SdkError> {
    if (group.approval && !group.admin) || super::admit::pending(parts.store, &group.group_id)? {
        return Ok(());
    }
    let mut notes = prune(parts.store, group, now)?;
    let Some(mut note) = notes.iter().find(|note| note.retry_at <= now).cloned() else {
        return Ok(());
    };
    let current = match commit::fetch_request_receipt(parts, group, &host::b64(&note.p)).await {
        Ok(current) => current,
        Err(error) => {
            note.retry_at = now.saturating_add(60_000);
            tracing::debug!(%error, "inspection receipt lookup deferred");
            return retry(parts.store, group, &mut notes, note);
        }
    };
    if current.request_nonce != note.nonce || current.request_hash != note.request_hash {
        tracing::debug!("inspection note superseded by a different request binding");
        return complete(parts.store, group, &mut notes, &note, true);
    }
    if current.outcome.is_some() {
        // fetch_request_receipt verifies the signature and exact request binding independently.
        tracing::debug!("inspection note superseded by verified terminal receipt");
        return complete(parts.store, group, &mut notes, &note, true);
    }
    if !super::tokens::can_spend(
        parts.store,
        group,
        super::election::reserve(group) + super::fill::MANAGEMENT_RESERVE + 1,
        now,
    )? {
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
        reply_hpke_pk: note.reply_pk.clone(),
        request_hash: note.request_hash,
        outcome: None,
    };
    // Queue order and retry interval do not depend on ban status or note contents.
    match Box::pin(join_result::emit_inspection_note(parts, group, &row, &opened, now)).await {
        Ok(()) => complete(parts.store, group, &mut notes, &note, false),
        Err(error) => {
            note.retry_at = now.saturating_add(60_000);
            tracing::debug!(%error, "private inspection note deferred");
            retry(parts.store, group, &mut notes, note)
        }
    }
}

fn retry(store: &Store, group: &GroupRow, notes: &mut [Note], note: Note) -> Result<(), SdkError> {
    let id = note_id(&note);
    let Some(saved) = notes.iter_mut().find(|old| note_id(old) == id) else {
        return Err(host::fail("internal", "inspection retry disappeared"));
    };
    *saved = note;
    store.write(QUEUE, &group.group_id, &notes)
}
