// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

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
const EDIT: u8 = 5;
// An edit's target/revision/frame framing occupies 45 bytes of a 64 KiB post.
const MAX_TEXT: usize = 64 * 1024 - 45;

#[derive(Clone, Serialize, Deserialize)]
struct Mutation {
    post_id: [u8; 16],
    target: String,
    revision: u64,
    text: String,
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
        self.push_events(self.apply(group_id, now_ms).await?);
        let store = self.store_handle()?;
        let group = commit::load_group(&store, group_id)?;
        commit::require_member(&group)?;
        super::ownership::require_active(&group)?;
        super::ban_policy::require_ready(&store, group_id)?;
        if store.outbox(group_id)?.is_some() || group.applied_seq < group.log_seq {
            return Err(fail("queued", "catch_up"));
        }
        let rows = store.history(group_id)?;
        let row = rows
            .iter()
            .find(|row| row.post_id == target)
            .ok_or_else(|| fail("message_not_found", target))?;
        if !is_author(&store, &group, row, &b64(&display::our_p(&group.owner_seed)))? {
            return Err(fail("not_author", target));
        }
        eligible(row).map_err(|reason| fail(reason, target))?;
        if row.revision != expected {
            return Err(conflict(row, revision));
        }
        let mutation = Mutation {
            post_id: random_bytes()?,
            target: target.to_owned(),
            revision,
            text: text.to_owned(),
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
        let revision = mutation.revision;
        let text = mutation.text.as_str();
        let store = self.store_handle()?;
        let mut wire = LgWriter::default();
        wire.fixed(&b64_fixed::<16>(target)?);
        wire.u64(revision);
        wire.var(text.as_bytes());
        let content = wire.finish();
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        store.write(PENDING, group_id, mutation)?;
        let sent =
            post::submit_mutation(&parts, group, mutation.post_id, EDIT, &content, now_ms).await;
        if store.outbox(group_id)?.is_none() && !matches!(sent, Ok(SendState::Sent { .. })) {
            store.remove(PENDING, group_id)?;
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
            .ok_or_else(|| fail("queued", "accepted edit awaits ordered replay"))?;
        if let Some(reason) = outcome.reason {
            if reason == "edit_conflict" {
                let rows = store.history(group_id)?;
                let row = rows
                    .iter()
                    .find(|row| row.post_id == target)
                    .ok_or_else(|| fail("message_not_found", target))?;
                return Err(conflict(row, revision));
            }
            return Err(fail("edit_refused", reason));
        }
        let row = store
            .history(group_id)?
            .into_iter()
            .find(|row| row.post_id == target)
            .ok_or_else(|| fail("message_not_found", target))?;
        Ok(json!({"post_id":target,"state":"edited","revision":row.revision,
            "edited_at":row.edited_at,"log_seq":log_seq}))
    }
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

fn eligible(row: &HistoryRow) -> Result<(), &'static str> {
    if row.state == "deleted" {
        return Err("message_deleted");
    }
    if row.log_seq.is_none() {
        return Err("message_not_sent");
    }
    if row.kind != "text" {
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

fn decode(post_id: [u8; 16], kind: &str, content: &[u8]) -> Option<Mutation> {
    if kind != "edit" {
        return None;
    }
    let mut wire = LgReader::new(content);
    let target = b64(&wire.fixed::<16>().ok()?);
    let revision = wire.u64().ok()?;
    let text = std::str::from_utf8(wire.var(MAX_TEXT).ok()?).ok()?.to_owned();
    wire.finish().ok()?;
    Some(Mutation { post_id, target, revision, text })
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
        .read::<Mutation>(PENDING, &group.group_id)?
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
    parts.store.remove(PENDING, &group.group_id)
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
    if let Err(reason) = eligible(row) {
        return Ok(Some(reason));
    }
    if !is_author(parts.store, group, row, sender)? {
        return Ok(Some("not_author"));
    }
    if row.revision.checked_add(1) != Some(mutation.revision) {
        return Ok(Some("edit_conflict"));
    }
    row.body.clone_from(&mutation.text);
    row.revision = mutation.revision;
    row.edited_at = Some(entry.appended_at_ms);
    let event = body_event(
        "post_edited",
        &group.group_id,
        json!({
            "post_id":row.post_id,"text":row.body,"revision":row.revision,
            "edited_at":row.edited_at,"log_seq":entry.seq,
        }),
    );
    parts.store.put_history(&group.group_id, &rows)?;
    parts.store.queue_event_named(
        &group.group_id,
        event,
        format!("post-mutation/{}", entry.seq),
    )?;
    Ok(None)
}

fn reject(parts: &Parts<'_>, group: &GroupRow, seq: u64, reason: &str) -> Result<(), SdkError> {
    let mut record: Rejection = parts.store.read(REJECTED, &group.group_id)?.unwrap_or_default();
    record.count = record.count.saturating_add(1);
    record.log_seq = seq;
    reason.clone_into(&mut record.reason);
    tracing::debug!(log_seq = seq, reason, "group post mutation dropped");
    parts.store.write(REJECTED, &group.group_id, &record)
}
