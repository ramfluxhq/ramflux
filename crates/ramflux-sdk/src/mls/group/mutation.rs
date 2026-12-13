// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated post mutations, projected strictly in host-log order.

use ramflux_crypto::large_group::{EnvKind, LgReader, LgWriter, LogView};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::events::body_event;
use super::host::{b64, b64_fixed, fail, random_bytes};
use super::store::{GroupRow, HistoryRow, Store};
use super::{GroupEngine, Parts, SendState, commit, display, join, post};
use crate::SdkError;

const PENDING: &str = "rf/lg/post-mutation";
const RESULT: &str = "rf/lg/post-mutation-result";
const REJECTED: &str = "rf/lg/post-mutation-rejected";

fn pending_key(group: &[u8; 32], post: &[u8; 16]) -> Vec<u8> {
    let mut key = group.to_vec();
    key.extend_from_slice(post);
    key
}
const EDIT: u8 = 5;
const REACTION: u8 = 6;
const MAX_TOKENS: usize = 32;
const MAX_REACTIONS: usize = 256;
const MAX_BY: usize = 32;
// An edit's target/revision/frame framing occupies 45 bytes of a 64 KiB post.
const MAX_TEXT: usize = 64 * 1024 - 45;

#[derive(Clone, Serialize, Deserialize)]
struct Mutation {
    post_id: [u8; 16],
    target: String,
    change: Change,
}

#[derive(Clone, Serialize, Deserialize)]
enum Change {
    Edit { revision: u64, text: String },
    Reaction { token: String, remove: bool },
}

#[derive(Serialize, Deserialize)]
struct Outcome {
    post_id: [u8; 16],
    reason: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct Rejection {
    count: u64,
    log_seq: u64,
    reason: String,
}

impl GroupEngine<'_> {
    pub(crate) async fn edit_json(
        &self,
        group_id: &[u8; 32],
        body: &Value,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        let target = body
            .get("post_id")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("bad_request", "post_id"))?;
        b64_fixed::<16>(target)?;
        let text = body
            .get("text")
            .and_then(Value::as_str)
            .filter(|text| text.len() <= MAX_TEXT)
            .ok_or_else(|| fail("bad_request", "text exceeds group frame capacity"))?;
        let expected = body
            .get("expected_revision")
            .and_then(Value::as_u64)
            .ok_or_else(|| fail("bad_request", "expected_revision"))?;
        let revision =
            expected.checked_add(1).ok_or_else(|| fail("bad_request", "revision exhausted"))?;
        let group = self.mutation_group(group_id, now_ms).await?;
        let store = self.store_handle()?;
        let rows = store.history(group_id)?;
        let row = rows
            .iter()
            .find(|row| row.post_id == target)
            .ok_or_else(|| fail("message_not_found", target))?;
        if !is_author(&store, &group, row, &b64(&display::our_p(&group.owner_seed)))? {
            return Err(fail("not_author", target));
        }
        eligible(row, true).map_err(|reason| fail(reason, target))?;
        if row.revision != expected {
            return Err(conflict(row, revision));
        }
        let mutation = Mutation {
            post_id: random_bytes()?,
            target: target.to_owned(),
            change: Change::Edit { revision, text: text.to_owned() },
        };
        self.send_mutation(&group, &mutation, now_ms).await
    }

    async fn mutation_group(&self, group_id: &[u8; 32], now_ms: u64) -> Result<GroupRow, SdkError> {
        self.push_events(self.apply(group_id, now_ms).await?);
        let store = self.store_handle()?;
        let group = commit::load_group(&store, group_id)?;
        commit::require_member(&group)?;
        super::ownership::require_active(&group)?;
        super::ban_policy::require_ready(&store, group_id)?;
        if store.outbox(group_id)?.is_some() || group.applied_seq < group.log_seq {
            return Err(fail("queued", "catch_up"));
        }
        Ok(group)
    }

    pub(crate) async fn react_json(
        &self,
        group_id: &[u8; 32],
        body: &Value,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        let target = body
            .get("post_id")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("bad_request", "post_id"))?;
        b64_fixed::<16>(target)?;
        let token = body
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("bad_request", "token"))?;
        ramflux_protocol::message::validation::validate_reaction_token(token)
            .map_err(|_| fail("bad_request", "token"))?;
        let remove = match body.get("remove") {
            None => false,
            Some(Value::Bool(remove)) => *remove,
            _ => return Err(fail("bad_request", "remove")),
        };
        let group = self.mutation_group(group_id, now_ms).await?;
        let store = self.store_handle()?;
        let mut row = store
            .history(group_id)?
            .into_iter()
            .find(|row| row.post_id == target)
            .ok_or_else(|| fail("message_not_found", target))?;
        eligible(&row, false).map_err(|reason| fail(reason, target))?;
        let actor = member_anchor(&store, &group, &b64(&display::our_p(&group.owner_seed)))?;
        if actor.is_empty() {
            return Err(fail("policy_rejected", "own member anchor unavailable"));
        }
        let existed = row.reactions.get(token).is_some_and(|members| members.contains(&actor));
        if existed != remove {
            return Ok(
                json!({"post_id":target,"state":"reacted","token":token,"remove":remove,"changed":false,
                "reactions":reaction_summary(&row,&actor)}),
            );
        }
        react_row(&mut row, &actor, token, remove).map_err(|reason| fail(reason, target))?;
        let mutation = Mutation {
            post_id: random_bytes()?,
            target: target.to_owned(),
            change: Change::Reaction { token: token.to_owned(), remove },
        };
        self.send_mutation(&group, &mutation, now_ms).await
    }

    async fn send_mutation(
        &self,
        group: &GroupRow,
        mutation: &Mutation,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        let group_id = &group.group_id;
        let target = mutation.target.as_str();
        let store = self.store_handle()?;
        let (kind, content) = encode(mutation)?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        post::require_mutation_ready(&parts, group, kind, &content, now_ms)?;
        let key = pending_key(group_id, &mutation.post_id);
        store.write(PENDING, &key, mutation)?;
        let sent =
            post::submit_mutation(&parts, group, mutation.post_id, kind, &content, now_ms).await;
        let has_outbox = store.outbox(group_id)?.is_some();
        let sent = match sent {
            Ok(state @ (SendState::Queued { .. } | SendState::DelayedPrivacy { .. }))
                if !has_outbox =>
            {
                Err(post::mutation_hold_refusal(state))
            }
            other => other,
        };
        let held = matches!(&sent, Err(SdkError::Mls { code: "queued" | "delayed_privacy", .. }));
        if held || !has_outbox && !matches!(sent, Ok(SendState::Sent { .. })) {
            store.remove(PENDING, &key)?;
        }
        let sent = sent?;
        let SendState::Sent { log_seq } = sent else {
            let quota = super::tokens::quota_view(group, &store.wallet(group_id)?, now_ms);
            let (state, params) = super::json_out::state_value(&sent, &quota);
            return Ok(json!({"post_id":target,"state":state,"params":params}));
        };
        self.push_events(self.apply(group_id, now_ms).await?);
        let outcome: Outcome = store
            .read(RESULT, group_id)?
            .filter(|outcome: &Outcome| outcome.post_id == mutation.post_id)
            .ok_or_else(|| fail("queued", "accepted mutation awaits ordered replay"))?;
        if let Some(reason) = outcome.reason {
            if reason == "edit_conflict" {
                let rows = store.history(group_id)?;
                let row = rows
                    .iter()
                    .find(|row| row.post_id == target)
                    .ok_or_else(|| fail("message_not_found", target))?;
                if let Change::Edit { revision, .. } = &mutation.change {
                    return Err(conflict(row, *revision));
                }
            }
            return Err(fail("mutation_refused", reason));
        }
        let row = store
            .history(group_id)?
            .into_iter()
            .find(|row| row.post_id == target)
            .ok_or_else(|| fail("message_not_found", target))?;
        let mine = member_anchor(&store, group, &b64(&display::our_p(&group.owner_seed)))?;
        Ok(match &mutation.change {
            Change::Edit { .. } => {
                json!({"post_id":target,"state":"edited","revision":row.revision,"edited_at":row.edited_at,"log_seq":log_seq})
            }
            Change::Reaction { token, remove } => {
                json!({"post_id":target,"state":"reacted","token":token,"remove":remove,"reactions":reaction_summary(&row,&mine),"log_seq":log_seq})
            }
        })
    }
}

pub(super) fn own_anchor(parts: &Parts<'_>, group: &GroupRow) -> Result<String, SdkError> {
    let anchor = member_anchor(parts.store, group, &b64(&display::our_p(&group.owner_seed)))?;
    if anchor.is_empty() {
        return Err(fail("policy_rejected", "own member anchor unavailable"));
    }
    Ok(anchor)
}

/// Called inside the same projection that retires the refused sealed outbox.
pub(super) fn refuse_outbox(
    store: &Store,
    group_id: &[u8; 32],
    post_id: &[u8; 16],
    reason: &str,
) -> Result<Option<super::events::GroupEvent>, SdkError> {
    let key = pending_key(group_id, post_id);
    let Some(mutation) = store.read::<Mutation>(PENDING, &key)? else { return Ok(None) };
    store.remove(PENDING, &key)?;
    store.write(
        RESULT,
        group_id,
        &Outcome { post_id: *post_id, reason: Some(reason.to_owned()) },
    )?;
    Ok(Some(body_event(
        "mutation_refused",
        group_id,
        json!({"post_id":mutation.target,"operation_id":b64(post_id),"reason":reason}),
    )))
}

pub(super) fn member_anchor(
    store: &Store,
    group: &GroupRow,
    pseudonym: &str,
) -> Result<String, SdkError> {
    Ok(store
        .roster(&group.group_id)?
        .iter()
        .find(|row| b64(&row.p) == pseudonym)
        .map(|row| row.anchor.clone())
        .unwrap_or_default())
}

fn is_author(
    store: &Store,
    group: &GroupRow,
    row: &HistoryRow,
    sender: &str,
) -> Result<bool, SdkError> {
    if row.author_p == sender {
        return Ok(true);
    }
    let anchor = member_anchor(store, group, sender)?;
    Ok(!anchor.is_empty() && anchor == row.author_anchor)
}

fn conflict(row: &HistoryRow, received: u64) -> SdkError {
    SdkError::EditConflict {
        target: row.post_id.clone(),
        expected: row.revision.saturating_add(1),
        received,
    }
}

fn eligible(row: &HistoryRow, text_only: bool) -> Result<(), &'static str> {
    if row.state == "deleted" {
        return Err("message_deleted");
    }
    if row.log_seq.is_none() {
        return Err("message_not_sent");
    }
    if text_only && row.kind != "text" {
        return Err("unsupported_post_kind");
    }
    Ok(())
}

pub(super) fn receive(
    parts: &Parts<'_>,
    group: &GroupRow,
    entry: &LogView,
    kind: &str,
    content: &[u8],
    sender_leaf: u32,
) -> Result<(), SdkError> {
    let Some(mutation) = decode(entry.envelope.header.post_id, kind, content) else {
        return reject(parts, group, entry.seq, "invalid_mutation");
    };
    // The tree maps the authenticated MLS sender leaf to the same pseudonym as delete.
    let tree: Vec<([u8; 32], u32)> =
        parts.store.read("rf/lg/tree", &group.group_id)?.unwrap_or_default();
    let Some((sender, _)) = tree.iter().find(|(_, leaf)| *leaf == sender_leaf) else {
        return reject(parts, group, entry.seq, "unknown_sender");
    };
    let reason = project(parts, group, entry, &mutation, &b64(sender))?;
    if let Some(reason) = reason {
        reject(parts, group, entry.seq, reason)?;
    }
    Ok(())
}

fn encode(mutation: &Mutation) -> Result<(u8, Vec<u8>), SdkError> {
    let mut wire = LgWriter::default();
    wire.fixed(&b64_fixed::<16>(&mutation.target)?);
    let kind = match &mutation.change {
        Change::Edit { revision, text } => {
            wire.u64(*revision);
            wire.var(text.as_bytes());
            EDIT
        }
        Change::Reaction { token, remove } => {
            wire.var(token.as_bytes());
            wire.u8(u8::from(*remove));
            REACTION
        }
    };
    Ok((kind, wire.finish()))
}

fn decode(post_id: [u8; 16], kind: &str, content: &[u8]) -> Option<Mutation> {
    let mut wire = LgReader::new(content);
    let target = b64(&wire.fixed::<16>().ok()?);
    let change = match kind {
        "edit" => Change::Edit {
            revision: wire.u64().ok()?,
            text: std::str::from_utf8(wire.var(MAX_TEXT).ok()?).ok()?.to_owned(),
        },
        "reaction" => {
            let token = std::str::from_utf8(wire.var(64).ok()?).ok()?.to_owned();
            ramflux_protocol::message::validation::validate_reaction_token(&token).ok()?;
            let remove = match wire.u8().ok()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            Change::Reaction { token, remove }
        }
        _ => return None,
    };
    wire.finish().ok()?;
    Some(Mutation { post_id, target, change })
}

pub(super) fn apply_own(
    parts: &Parts<'_>,
    group: &GroupRow,
    entry: &LogView,
) -> Result<(), SdkError> {
    if entry.envelope.header.kind != EnvKind::Post {
        return Ok(());
    }
    let Some(mutation) = parts
        .store
        .read::<Mutation>(PENDING, &pending_key(&group.group_id, &entry.envelope.header.post_id))?
        .filter(|mutation| mutation.post_id == entry.envelope.header.post_id)
    else {
        return Ok(());
    };
    let reason = project(parts, group, entry, &mutation, &b64(&display::our_p(&group.owner_seed)))?;
    if let Some(reason) = reason {
        reject(parts, group, entry.seq, reason)?;
    }
    parts.store.write(
        RESULT,
        &group.group_id,
        &Outcome { post_id: mutation.post_id, reason: reason.map(str::to_owned) },
    )?;
    parts.store.remove(PENDING, &pending_key(&group.group_id, &entry.envelope.header.post_id))
}

fn project(
    parts: &Parts<'_>,
    group: &GroupRow,
    entry: &LogView,
    mutation: &Mutation,
    sender: &str,
) -> Result<Option<&'static str>, SdkError> {
    let mut rows = parts.store.history(&group.group_id)?;
    let Some(row) = rows.iter_mut().find(|row| row.post_id == mutation.target) else {
        return Ok(Some("message_not_found"));
    };
    if let Err(reason) = eligible(row, matches!(mutation.change, Change::Edit { .. })) {
        return Ok(Some(reason));
    }
    let actor = member_anchor(parts.store, group, sender)?;
    let result = match &mutation.change {
        Change::Edit { revision, text } => {
            if !is_author(parts.store, group, row, sender)? {
                return Ok(Some("not_author"));
            }
            edit_row(row, *revision, text, entry.appended_at_ms)
        }
        Change::Reaction { token, remove } => react_row(row, &actor, token, *remove),
    };
    if let Err(reason) = result {
        return Ok(Some(reason));
    }
    let mine = member_anchor(parts.store, group, &b64(&display::our_p(&group.owner_seed)))?;
    let event = mutation_event(&group.group_id, row, &mutation.change, entry.seq, &actor, &mine);
    parts.store.put_history(&group.group_id, &rows)?;
    parts.store.queue_event_named(
        &group.group_id,
        event,
        format!("post-mutation/{}", entry.seq),
    )?;
    Ok(None)
}

fn edit_row(row: &mut HistoryRow, revision: u64, text: &str, at: u64) -> Result<(), &'static str> {
    if row.revision.checked_add(1) != Some(revision) {
        return Err("edit_conflict");
    }
    text.clone_into(&mut row.body);
    row.revision = revision;
    row.edited_at = Some(at);
    Ok(())
}

fn react_row(
    row: &mut HistoryRow,
    account_anchor: &str,
    token: &str,
    remove: bool,
) -> Result<(), &'static str> {
    if account_anchor.is_empty() {
        return Err("unknown_sender");
    }
    if remove {
        if let Some(members) = row.reactions.get_mut(token) {
            members.remove(account_anchor);
            if members.is_empty() {
                row.reactions.remove(token);
            }
        }
        return Ok(());
    }
    if row.reactions.get(token).is_some_and(|members| members.contains(account_anchor)) {
        return Ok(());
    }
    if row.reactions.values().map(std::collections::BTreeSet::len).sum::<usize>() >= MAX_REACTIONS
        || !row.reactions.contains_key(token) && row.reactions.len() >= MAX_TOKENS
    {
        return Err("reaction_capacity");
    }
    row.reactions.entry(token.to_owned()).or_default().insert(account_anchor.to_owned());
    Ok(())
}

pub(super) fn reaction_summary(row: &HistoryRow, mine: &str) -> Vec<Value> {
    row.reactions
        .iter()
        .map(|(token, members)| {
            json!({
                "token":token,"count":members.len(),"mine":members.contains(mine),
                "by":members.iter().take(MAX_BY).collect::<Vec<_>>(),
            })
        })
        .collect()
}

fn mutation_event(
    group: &[u8; 32],
    row: &HistoryRow,
    change: &Change,
    seq: u64,
    actor: &str,
    mine: &str,
) -> super::events::GroupEvent {
    match change {
        Change::Edit { .. } => body_event(
            "post_edited",
            group,
            json!({
                "post_id":row.post_id,"text":row.body,"revision":row.revision,"edited_at":row.edited_at,"log_seq":seq,
            }),
        ),
        Change::Reaction { token, remove } => body_event(
            "reaction",
            group,
            json!({
                "post_id":row.post_id,"token":token,"remove":remove,"actor":actor,"log_seq":seq,
                "reactions":reaction_summary(row, mine),
            }),
        ),
    }
}

pub(super) fn reject(
    parts: &Parts<'_>,
    group: &GroupRow,
    seq: u64,
    reason: &str,
) -> Result<(), SdkError> {
    let mut record: Rejection = parts.store.read(REJECTED, &group.group_id)?.unwrap_or_default();
    record.count = record.count.saturating_add(1);
    record.log_seq = seq;
    reason.clone_into(&mut record.reason);
    tracing::debug!(log_seq = seq, reason, "group post mutation dropped");
    parts.store.write(REJECTED, &group.group_id, &record)
}
