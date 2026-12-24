// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Posts, cards, attachments and tombstones. Privacy delay uses the caller's `now_ms`.

#![allow(clippy::too_many_arguments)]

use ramflux_crypto::large_group::{
    CARD_JSON_MAX, EnvKind, LgWriter, TokenBucket, privacy_delay_applies, settle_at_ms,
};
use serde_json::{Value, json};

use super::commit::{self, require_member};
use super::host::{b64, b64_fixed, fail, put_var, random_bytes};
use super::store::{GroupFileRef, GroupRow, HistoryRow, PrivacyU, Store};
use super::tokens::take;
use super::{Parts, SendState};
use crate::SdkError;

const KIND_TEXT: u8 = 1;
const KIND_CARD: u8 = 2;
const KIND_ATTACH: u8 = 3;
const KIND_APP: u8 = 4;

pub(crate) fn privacy_skips(leaf_count: u32) -> bool {
    !privacy_delay_applies(leaf_count)
}

pub(crate) async fn submit_application(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    bytes: &[u8],
    now_ms: u64,
) -> Result<SendState, SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    super::ownership::require_active(&group)?;
    super::ban_policy::require_ready(parts.store, group_id)?;
    let post_id = random_bytes()?;
    let mut ignored = Vec::new();
    deliver(
        parts,
        DeliverInput {
            group: &group,
            kind_code: KIND_APP,
            kind_name: "application",
            post_id,
            content: bytes,
            refs: &[],
            attachments: Vec::new(),
            del_hash: None,
            now_ms,
            existing: false,
            tags: plain_tags(&post_id)?,
            mentions: &[],
            reply_to: None,
        },
        &mut ignored,
    )
    .await
}

pub(crate) async fn delete_post(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    post_id: &str,
    now_ms: u64,
) -> Result<SendState, SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    super::ownership::require_active(&group)?;
    super::ban_policy::require_ready(parts.store, group_id)?;
    let rows = parts.store.history(group_id)?;
    let Some(row) = rows.iter().find(|row| row.post_id == post_id) else {
        return Err(fail("not_found", "post"));
    };
    if !row.is_me && !group.admin {
        return Err(fail("not_author", post_id));
    }
    let id = b64_fixed::<16>(post_id)?;
    if row.log_seq.is_none() {
        // An unsent message that is deleted must not be resubmitted from the outbox.
        if let Some(out) = parts.store.outbox(group_id)?
            && ramflux_crypto::large_group::Envelope::decode(&out.bytes)
                .is_ok_and(|envelope| envelope.header.post_id == id)
        {
            parts.store.clear_outbox(group_id)?;
        }
        mark_deleted(parts, group_id, post_id, 0)?;
        return Ok(SendState::Sent { log_seq: 0 });
    }
    let plain = commit::padded(Vec::new())?;
    let mut secrets =
        take(parts.store, &group, &parts.root, TokenBucket::Post, 1, now_ms, &group.owner_seed)
            .await?;
    let Some(secret) = secrets.pop() else {
        return Ok(super::rate_limited_state("post"));
    };
    let envelope = commit::seal_application(
        parts,
        &group,
        EnvKind::Tombstone,
        id,
        &plain,
        &secret,
        None,
        plain_tags(&id)?,
    )?;
    commit::remember_outbox(parts.store, &group, envelope.clone(), "tombstone", now_ms)?;
    match commit::submit(parts, &group, &envelope, "post", now_ms).await {
        Ok(receipt) => {
            parts.store.clear_outbox(group_id)?;
            // Hide the accepted deletion without changing canonical history: earlier edits
            // still replay before the tombstone and preserve identical revision metadata.
            super::media::mark_deleted(parts.store, group_id, post_id, receipt.log_seq)?;
            Ok(SendState::Sent { log_seq: receipt.log_seq })
        }
        Err(error) => {
            if settle_refusal(parts.store, &group, &error, now_ms, &mut Vec::new())? {
                return if rate_limited(&error) { as_send(error) } else { Err(error) };
            }
            Ok(super::send_state_of(Err(error)))
        }
    }
}

const QUEUE_MARK: &str = "rf/lg/queue-mark";
/// A group whose queued row could not be sent this many turns in a row stops being hot.
const QUEUE_TRIES: u32 = 6;
const QUEUE_COOL_MS: u64 = 5 * 60 * 1000;

/// O(1) marker of a group with a queued or delayed row: when it is due and how many maintenance
/// passes left a due row unsent. Read by the poll instead of decoding the history.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy)]
struct QueueMark {
    due_at: u64,
    tries: u32,
}

fn row_due_at(row: &HistoryRow) -> Option<u64> {
    let send = row.send.as_ref()?;
    match send.get("state").and_then(Value::as_str) {
        Some("queued") => Some(0),
        Some("delayed_privacy") => send.get("send_after").and_then(Value::as_u64),
        _ => None,
    }
}

fn note_queued(store: &Store, group_id: &[u8; 32], row: &HistoryRow) -> Result<(), SdkError> {
    let Some(due) = row_due_at(row) else { return Ok(()) };
    let old: Option<QueueMark> = store.read(QUEUE_MARK, group_id)?;
    let due_at = old.map_or(due, |mark| mark.due_at.min(due));
    store.write(QUEUE_MARK, group_id, &QueueMark { due_at, tries: 0 })
}

/// After a pass over the rows: drop the marker when nothing waits, back off a group whose due row
/// stays unsent, otherwise keep the earliest due time.
fn settle_queue_mark(store: &Store, group_id: &[u8; 32], now_ms: u64) -> Result<(), SdkError> {
    let rows = store.history(group_id)?;
    let Some(earliest) = rows.iter().filter_map(row_due_at).min() else {
        return store.remove(QUEUE_MARK, group_id);
    };
    let tries = store.read::<QueueMark>(QUEUE_MARK, group_id)?.map_or(0, |mark| mark.tries);
    let mark = if earliest > now_ms {
        QueueMark { due_at: earliest, tries: 0 }
    } else if tries.saturating_add(1) >= QUEUE_TRIES {
        QueueMark { due_at: now_ms.saturating_add(QUEUE_COOL_MS), tries: 0 }
    } else {
        QueueMark { due_at: 0, tries: tries.saturating_add(1) }
    };
    store.write(QUEUE_MARK, group_id, &mark)
}

pub(crate) async fn flush_delayed(
    parts: &Parts<'_>,
    group: &GroupRow,
    now_ms: u64,
    events: &mut Vec<super::events::GroupEvent>,
) -> Result<(), SdkError> {
    let result = flush_rows(parts, group, now_ms, events).await;
    settle_queue_mark(parts.store, &group.group_id, now_ms)?;
    result
}

async fn flush_rows(
    parts: &Parts<'_>,
    group: &GroupRow,
    now_ms: u64,
    events: &mut Vec<super::events::GroupEvent>,
) -> Result<(), SdkError> {
    let exhausted = parts
        .store
        .read::<QueueMark>(QUEUE_MARK, &group.group_id)?
        .is_some_and(|mark| mark.tries.saturating_add(1) >= QUEUE_TRIES);
    let rows = parts.store.history(&group.group_id)?;
    let due: Vec<HistoryRow> = rows.into_iter().filter(|row| delayed_due(row, now_ms)).collect();
    for row in due {
        let id = b64_fixed::<16>(&row.post_id)?;
        let code = kind_code(&row.kind);
        let refs = Vec::new();
        let content = if row.kind == "attachment" {
            match super::media::payload(parts.store, &group.group_id, &id, group.epoch) {
                Ok(content) => content,
                Err(SdkError::Mls { code: "epoch_changed", .. }) => {
                    // Metadata that stays unsealed for the new epoch fails visibly after a
                    // bounded number of passes instead of keeping the group hot forever.
                    if exhausted {
                        super::media::fail_post(
                            parts.store,
                            &group.group_id,
                            &id,
                            "epoch_changed",
                        )?;
                        events.push(super::events::post_state_event(
                            &group.group_id,
                            &row.post_id,
                            "failed",
                            json!({"reason":"epoch_changed"}),
                            None,
                        ));
                    }
                    continue;
                }
                Err(SdkError::Mls {
                    code: code @ ("attachment_expired" | "attachment_revoked" | "layout_invalid"),
                    ..
                }) => {
                    super::media::fail_post(parts.store, &group.group_id, &id, code)?;
                    events.push(super::events::post_state_event(
                        &group.group_id,
                        &row.post_id,
                        "failed",
                        json!({"reason":code}),
                        None,
                    ));
                    continue;
                }
                Err(error) => return Err(error),
            }
        } else {
            row.body.as_bytes().to_vec()
        };
        let mentions = row.mentions.clone();
        let reply = row.reply_to.clone();
        let state = deliver(
            parts,
            DeliverInput {
                group,
                kind_code: code,
                kind_name: &row.kind,
                post_id: id,
                content: &content,
                refs: &refs,
                attachments: row.attachments.clone(),
                del_hash: None,
                now_ms,
                existing: true,
                tags: plain_tags(&id)?,
                mentions: &mentions,
                reply_to: reply.as_deref(),
            },
            events,
        )
        .await;
        let state = match state {
            Ok(state) => state,
            Err(error) => {
                tracing::debug!(group_id = %b64(&group.group_id), %error, "queued send deferred");
                continue;
            }
        };
        let (name, params) = super::json_out::state_value(&state);
        events.push(super::events::post_state_event(
            &group.group_id,
            &row.post_id,
            &name,
            params,
            match state {
                SendState::Sent { log_seq } => Some(log_seq),
                _ => None,
            },
        ));
    }
    Ok(())
}

pub(super) fn mutation_hold_refusal(held: SendState) -> SdkError {
    match held {
        SendState::DelayedPrivacy { send_after, .. } => {
            fail("delayed_privacy", send_after.to_string())
        }
        SendState::Queued { reason } => fail("queued", reason),
        _ => fail("queued", "catch_up"),
    }
}

pub(super) fn require_mutation_ready(
    parts: &Parts<'_>,
    group: &GroupRow,
    kind: u8,
    content: &[u8],
    now_ms: u64,
) -> Result<(), SdkError> {
    require_mutation_caught_up(parts, group)?;
    super::mutation_privacy::authorize(parts, group, kind, content, now_ms, false)
}

fn require_mutation_caught_up(parts: &Parts<'_>, group: &GroupRow) -> Result<(), SdkError> {
    if group.applied_seq < group.log_seq || parts.store.outbox(&group.group_id)?.is_some() {
        return Err(fail("queued", "catch_up"));
    }
    Ok(())
}

pub(super) async fn submit_mutation(
    parts: &Parts<'_>,
    group: &GroupRow,
    post_id: [u8; 16],
    kind: u8,
    content: &[u8],
    now_ms: u64,
) -> Result<SendState, SdkError> {
    require_mutation_ready(parts, group, kind, content, now_ms)?;
    // Validate the entire encoded frame before spending a token or creating an outbox.
    commit::padded(framed(kind, content, &[], &[], None)?)?;
    let mut ignored = Vec::new();
    deliver(
        parts,
        DeliverInput {
            group,
            kind_code: kind,
            kind_name: "mutation",
            post_id,
            content,
            refs: &[],
            attachments: Vec::new(),
            del_hash: None,
            now_ms,
            existing: false,
            tags: plain_tags(&post_id)?,
            mentions: &[],
            reply_to: None,
        },
        &mut ignored,
    )
    .await
}

struct DeliverInput<'a> {
    group: &'a GroupRow,
    kind_code: u8,
    kind_name: &'a str,
    post_id: [u8; 16],
    content: &'a [u8],
    refs: &'a [[u8; 32]],
    attachments: Vec<GroupFileRef>,
    del_hash: Option<[u8; 32]>,
    now_ms: u64,
    existing: bool,
    tags: [[u8; 16]; 8],
    mentions: &'a [String],
    reply_to: Option<&'a str>,
}

async fn deliver(
    parts: &Parts<'_>,
    input: DeliverInput<'_>,
    events: &mut Vec<super::GroupEvent>,
) -> Result<SendState, SdkError> {
    let skip_history =
        input.kind_code >= 5 || input.kind_code == KIND_APP && is_profile(input.content);
    if let Some(held) = check_or_hold_post(
        parts,
        input.group,
        input.kind_code,
        input.content,
        input.existing,
        input.now_ms,
    )? {
        if !input.existing && !skip_history {
            store_pending(
                parts,
                input.group,
                &input.post_id,
                input.kind_name,
                input.content,
                input.attachments,
                &held,
                input.mentions,
                input.reply_to,
            )?;
        }
        return Ok(held);
    }
    if !input.existing && !skip_history {
        let submitting = SendState::Queued { reason: "submitting".to_owned() };
        store_pending(
            parts,
            input.group,
            &input.post_id,
            input.kind_name,
            input.content,
            input.attachments.clone(),
            &submitting,
            input.mentions,
            input.reply_to,
        )?;
    }
    let envelope = match seal_post(
        parts,
        input.group,
        input.kind_code,
        input.post_id,
        input.content,
        input.refs,
        input.del_hash,
        input.tags,
        input.mentions,
        input.reply_to,
        input.now_ms,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(error) if skip_history => return as_send(error),
        Err(error) => {
            let failed = Failed {
                post_id: &input.post_id,
                kind_name: input.kind_name,
                content: input.content,
                existing: input.existing,
                now_ms: input.now_ms,
            };
            return settle_failure(
                parts,
                input.group,
                &failed,
                input.attachments,
                input.mentions,
                input.reply_to,
                error,
                false,
            );
        }
    };
    commit::remember_outbox(parts.store, input.group, envelope.clone(), "post", input.now_ms)?;
    submit_sealed_post(parts, input, &envelope, skip_history, events).await
}

async fn submit_sealed_post(
    parts: &Parts<'_>,
    input: DeliverInput<'_>,
    envelope: &[u8],
    skip_history: bool,
    events: &mut Vec<super::GroupEvent>,
) -> Result<SendState, SdkError> {
    match commit::submit(parts, input.group, envelope, "post", input.now_ms).await {
        Ok(receipt) => {
            parts.store.clear_outbox(&input.group.group_id)?;
            if !skip_history {
                store_sent(
                    parts,
                    input.group,
                    &input.post_id,
                    input.kind_name,
                    input.content,
                    input.attachments,
                    receipt.log_seq,
                    receipt.appended_at_ms,
                    input.mentions,
                    input.reply_to,
                )?;
            }
            Ok(SendState::Sent { log_seq: receipt.log_seq })
        }
        Err(error) => {
            if matches!(error, SdkError::Mls { code: "stale", .. }) && !skip_history {
                return recover_stale_post(parts, input, events).await;
            }
            if skip_history {
                return settle_skip_history_error(parts, input.group, error, input.now_ms);
            }
            let failed = Failed {
                post_id: &input.post_id,
                kind_name: input.kind_name,
                content: input.content,
                existing: input.existing,
                now_ms: input.now_ms,
            };
            settle_failure(
                parts,
                input.group,
                &failed,
                input.attachments,
                input.mentions,
                input.reply_to,
                error,
                true,
            )
        }
    }
}

fn settle_skip_history_error(
    parts: &Parts<'_>,
    group: &GroupRow,
    error: SdkError,
    now_ms: u64,
) -> Result<SendState, SdkError> {
    if settle_refusal(parts.store, group, &error, now_ms, &mut Vec::new())? {
        return if rate_limited(&error) { as_send(error) } else { Err(error) };
    }
    if rate_limited(&error) && !super::pacing::is_gateway_refusal(&error) {
        parts.store.clear_outbox(&group.group_id)?;
        return as_send(error);
    }
    Ok(retained_state(&error))
}

struct Failed<'a> {
    post_id: &'a [u8; 16],
    kind_name: &'a str,
    content: &'a [u8],
    existing: bool,
    now_ms: u64,
}

fn retained_state(error: &SdkError) -> SendState {
    let reason = if super::pacing::is_gateway_refusal(error) {
        "gateway_rate_limited"
    } else {
        super::queued_reason(error)
    };
    SendState::Queued { reason: reason.to_owned() }
}

fn check_or_hold_post(
    parts: &Parts<'_>,
    group: &GroupRow,
    kind_code: u8,
    content: &[u8],
    existing: bool,
    now_ms: u64,
) -> Result<Option<SendState>, SdkError> {
    if kind_code >= 5 {
        require_mutation_caught_up(parts, group)?;
        super::mutation_privacy::authorize(parts, group, kind_code, content, now_ms, true)?;
        Ok(None)
    } else {
        held_state(parts, group, existing, now_ms)
    }
}

async fn recover_stale_post(
    parts: &Parts<'_>,
    stale: DeliverInput<'_>,
    events: &mut Vec<super::GroupEvent>,
) -> Result<SendState, SdkError> {
    parts.store.clear_outbox(&stale.group.group_id)?;
    if let Ok(applied) =
        Box::pin(super::apply::apply(parts, &stale.group.group_id, stale.now_ms)).await
    {
        events.extend(applied);
    }
    let fresh = commit::load_group(parts.store, &stale.group.group_id)?;
    if let Err(err) = commit::require_member(&fresh)
        .and_then(|()| super::ownership::require_active(&fresh))
        .and_then(|()| super::ban_policy::require_ready(parts.store, &fresh.group_id))
    {
        let failed = Failed {
            post_id: &stale.post_id,
            kind_name: stale.kind_name,
            content: stale.content,
            existing: stale.existing,
            now_ms: stale.now_ms,
        };
        return settle_failure(
            parts,
            &fresh,
            &failed,
            stale.attachments,
            stale.mentions,
            stale.reply_to,
            err,
            false,
        );
    }
    if stale.kind_code != KIND_ATTACH && fresh.epoch > stale.group.epoch {
        return reseal_after_stale_catch_up(parts, &fresh, stale).await;
    }
    if !stale.existing {
        store_queued(
            parts,
            &fresh,
            &stale.post_id,
            stale.kind_name,
            stale.content,
            stale.attachments,
            "catch_up",
            stale.mentions,
            stale.reply_to,
        )?;
    }
    Ok(SendState::Queued { reason: "catch_up".to_owned() })
}

async fn reseal_after_stale_catch_up(
    parts: &Parts<'_>,
    fresh: &GroupRow,
    stale: DeliverInput<'_>,
) -> Result<SendState, SdkError> {
    let resealed = match seal_post(
        parts,
        fresh,
        stale.kind_code,
        stale.post_id,
        stale.content,
        stale.refs,
        stale.del_hash,
        stale.tags,
        stale.mentions,
        stale.reply_to,
        stale.now_ms,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(err) => {
            let failed = Failed {
                post_id: &stale.post_id,
                kind_name: stale.kind_name,
                content: stale.content,
                existing: stale.existing,
                now_ms: stale.now_ms,
            };
            return settle_failure(
                parts,
                fresh,
                &failed,
                stale.attachments,
                stale.mentions,
                stale.reply_to,
                err,
                false,
            );
        }
    };
    commit::remember_outbox(parts.store, fresh, resealed.clone(), "post", stale.now_ms)?;
    match commit::submit(parts, fresh, &resealed, "post", stale.now_ms).await {
        Ok(receipt) => {
            parts.store.clear_outbox(&fresh.group_id)?;
            store_sent(
                parts,
                fresh,
                &stale.post_id,
                stale.kind_name,
                stale.content,
                stale.attachments,
                receipt.log_seq,
                receipt.appended_at_ms,
                stale.mentions,
                stale.reply_to,
            )?;
            Ok(SendState::Sent { log_seq: receipt.log_seq })
        }
        Err(SdkError::Mls { code: "stale", .. }) => {
            parts.store.clear_outbox(&fresh.group_id)?;
            if !stale.existing {
                store_queued(
                    parts,
                    fresh,
                    &stale.post_id,
                    stale.kind_name,
                    stale.content,
                    stale.attachments,
                    "catch_up",
                    stale.mentions,
                    stale.reply_to,
                )?;
            }
            Ok(SendState::Queued { reason: "catch_up".to_owned() })
        }
        Err(err2) => {
            let failed = Failed {
                post_id: &stale.post_id,
                kind_name: stale.kind_name,
                content: stale.content,
                existing: stale.existing,
                now_ms: stale.now_ms,
            };
            settle_failure(
                parts,
                fresh,
                &failed,
                stale.attachments,
                stale.mentions,
                stale.reply_to,
                err2,
                true,
            )
        }
    }
}

fn is_retryable(error: &SdkError) -> bool {
    super::pacing::is_gateway_refusal(error)
        || super::session::is_host_unreachable(error)
        || matches!(error, SdkError::Mls { code: "internal" | "token_epoch_stale", .. })
}

fn error_code(error: &SdkError) -> &'static str {
    match error {
        SdkError::Mls { code, .. } => code,
        _ => "internal",
    }
}

/// The stored row and the reported state always agree: retryable keeps a queued row, a final
/// refusal removes a new send's row or fails a queued row (the caller emits its `post_state`).
fn settle_failure(
    parts: &Parts<'_>,
    group: &GroupRow,
    failed: &Failed<'_>,
    attachments: Vec<GroupFileRef>,
    mentions: &[String],
    reply_to: Option<&str>,
    error: SdkError,
    drop_outbox: bool,
) -> Result<SendState, SdkError> {
    if is_retryable(&error) {
        let state = super::send_state_of(Err(error));
        if let SendState::Queued { reason } = &state
            && !failed.existing
        {
            store_queued(
                parts,
                group,
                failed.post_id,
                failed.kind_name,
                failed.content,
                attachments,
                reason,
                mentions,
                reply_to,
            )?;
        }
        return Ok(state);
    }
    parts.store.project(|pending| {
        if drop_outbox {
            pending.clear_outbox(&group.group_id)?;
        }
        if failed.existing && rate_limited(&error) {
            // The queued row remains eligible for a fresh attempt after a quota/pacing refusal.
            return Ok(());
        }
        if failed.existing {
            super::media::fail_post(pending, &group.group_id, failed.post_id, error_code(&error))?;
        } else {
            let post = b64(failed.post_id);
            let mut rows = pending.history(&group.group_id)?;
            rows.retain(|row| !(row.post_id == post && row.log_seq.is_none()));
            pending.put_history(&group.group_id, &rows)?;
        }
        settle_queue_mark(pending, &group.group_id, failed.now_ms)
    })?;
    if failed.existing && !rate_limited(&error) {
        Ok(SendState::Failed { reason: error_code(&error).to_owned() })
    } else {
        as_send(error)
    }
}

/// Retire only a refused post/tombstone, together with its pending local projection.
/// Transport failures and gateway gates keep their bytes until ordered replay resolves them.
pub(super) fn settle_refusal(
    store: &Store,
    group: &GroupRow,
    error: &SdkError,
    now_ms: u64,
    events: &mut Vec<super::events::GroupEvent>,
) -> Result<bool, SdkError> {
    let SdkError::Mls { code, detail } = error else { return Ok(false) };
    // A stale token epoch and every rate limit stay retryable, exactly as in `is_retryable`.
    if !commit::definitive_refusal(detail) || detail == "token_epoch_stale" {
        return Ok(false);
    }
    let Some(out) = store.outbox(&group.group_id)? else { return Ok(false) };
    if !matches!(out.kind.as_str(), "post" | "tombstone") {
        return Ok(false);
    }
    let envelope = ramflux_crypto::large_group::Envelope::decode(&out.bytes)
        .map_err(|error| fail("internal", error.to_string()))?;
    let post = envelope.header.post_id;
    let reason = if *code == "internal" { detail.as_str() } else { *code };
    let event = store.project(|pending| {
        pending.clear_outbox(&group.group_id)?;
        if out.kind == "tombstone" {
            return Ok(None);
        }
        let mutation = super::mutation::refuse_outbox(pending, &group.group_id, &post, reason)?;
        let unsent = pending
            .history(&group.group_id)?
            .iter()
            .any(|row| row.is_me && row.post_id == b64(&post) && row.log_seq.is_none());
        if unsent {
            super::media::fail_post(pending, &group.group_id, &post, reason)?;
        }
        settle_queue_mark(pending, &group.group_id, now_ms)?;
        Ok(mutation.or_else(|| {
            unsent.then(|| {
                super::events::post_state_event(
                    &group.group_id,
                    &b64(&post),
                    "failed",
                    json!({"reason":reason}),
                    None,
                )
            })
        }))
    })?;
    events.extend(event);
    Ok(true)
}

fn held_state(
    parts: &Parts<'_>,
    group: &GroupRow,
    existing: bool,
    now_ms: u64,
) -> Result<Option<SendState>, SdkError> {
    if group.applied_seq < group.log_seq || parts.store.outbox(&group.group_id)?.is_some() {
        return Ok(Some(SendState::Queued { reason: "catch_up".to_owned() }));
    }
    if !existing {
        return privacy_hold(parts, group, now_ms);
    }
    Ok(None)
}

async fn seal_post(
    parts: &Parts<'_>,
    group: &GroupRow,
    kind_code: u8,
    post_id: [u8; 16],
    content: &[u8],
    refs: &[[u8; 32]],
    del_hash: Option<[u8; 32]>,
    tags: [[u8; 16]; 8],
    mentions: &[String],
    reply_to: Option<&str>,
    now_ms: u64,
) -> Result<Vec<u8>, SdkError> {
    let mut secrets =
        take(parts.store, group, &parts.root, TokenBucket::Post, 1, now_ms, &group.owner_seed)
            .await?;
    let secret = secrets.pop().ok_or_else(|| fail("rate_limited", "post"))?;
    let plain = commit::padded(framed(kind_code, content, refs, mentions, reply_to)?)?;
    let envelope = commit::seal_application(
        parts,
        group,
        EnvKind::Post,
        post_id,
        &plain,
        &secret,
        del_hash,
        tags,
    )?;
    Ok(envelope)
}

pub(super) fn privacy_hold(
    parts: &Parts<'_>,
    group: &GroupRow,
    now_ms: u64,
) -> Result<Option<SendState>, SdkError> {
    if privacy_skips(group.leaf_count) {
        return Ok(None);
    }
    let mut row = parts.store.privacy(&group.group_id)?;
    if row.roll_appended_at_ms == 0 {
        draw_u(&mut row, group.created_at_ms.max(1), group.te)?;
        parts.store.put_privacy(&group.group_id, &row)?;
    }
    let settle = settle_at_ms(now_ms, row.roll_appended_at_ms, row.u_ms);
    if now_ms < settle {
        let delay_s = settle.saturating_sub(now_ms).div_ceil(1000);
        return Ok(Some(SendState::DelayedPrivacy { send_after: settle, delay_s }));
    }
    Ok(None)
}

#[allow(clippy::unnecessary_wraps)]
pub(crate) fn draw_u(row: &mut PrivacyU, roll_at: u64, te: u32) -> Result<(), SdkError> {
    row.u_ms = 0;
    row.roll_appended_at_ms = roll_at.max(1);
    row.te = te;
    Ok(())
}

fn framed(
    kind: u8,
    content: &[u8],
    refs: &[[u8; 32]],
    mentions: &[String],
    reply_to: Option<&str>,
) -> Result<Vec<u8>, SdkError> {
    let mut enc = LgWriter::default();
    enc.u8(kind);
    put_var(&mut enc, content);
    let count = u32::try_from(refs.len()).map_err(|_| fail("too_many_attachments", "refs"))?;
    enc.u32(count);
    for item in refs {
        enc.fixed(item);
    }
    let named = u32::try_from(mentions.len()).map_err(|_| fail("bad_request", "mentions"))?;
    enc.u32(named);
    for item in mentions {
        put_var(&mut enc, item.as_bytes());
    }
    put_var(&mut enc, reply_to.unwrap_or("").as_bytes());
    Ok(enc.finish())
}

fn plain_tags(post_id: &[u8; 16]) -> Result<[[u8; 16]; 8], SdkError> {
    super::routes::post_tags(post_id, &[], random_bytes)
}

fn is_profile(content: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(content) else {
        return false;
    };
    value.get("kind").and_then(Value::as_str) == Some("profile")
}

fn store_pending(
    parts: &Parts<'_>,
    group: &GroupRow,
    post_id: &[u8; 16],
    kind_name: &str,
    content: &[u8],
    attachments: Vec<GroupFileRef>,
    state: &SendState,
    mentions: &[String],
    reply_to: Option<&str>,
) -> Result<(), SdkError> {
    let send = match state {
        SendState::DelayedPrivacy { send_after, .. } => {
            json!({ "state": "delayed_privacy", "send_after": send_after })
        }
        // A send held behind a retained submission or a replay is kept as a queued row and sent
        // in order once the way is clear; it is never reported queued and dropped.
        SendState::Queued { reason } => json!({ "state": "queued", "reason": reason }),
        _ => return Ok(()),
    };
    upsert(
        parts,
        &group.group_id,
        HistoryRow {
            log_seq: None,
            appended_at: None,
            post_id: b64(post_id),
            kind: kind_name.to_owned(),
            body: history_body(parts, group, post_id, kind_name, content)?,
            author_p: b64(&super::display::our_p(&group.owner_seed)),
            author_anchor: super::mutation::own_anchor(parts, group)?,
            is_me: true,
            state: "pending".to_owned(),
            send: Some(send),
            attachments,
            mentions: mentions.to_vec(),
            reply_to: reply_to.map(str::to_owned),
            revision: 1,
            edited_at: None,
            reactions: std::collections::BTreeMap::new(),
        },
    )
}

fn store_queued(
    parts: &Parts<'_>,
    group: &GroupRow,
    post_id: &[u8; 16],
    kind_name: &str,
    content: &[u8],
    attachments: Vec<GroupFileRef>,
    reason: &str,
    mentions: &[String],
    reply_to: Option<&str>,
) -> Result<(), SdkError> {
    upsert(
        parts,
        &group.group_id,
        HistoryRow {
            log_seq: None,
            appended_at: None,
            post_id: b64(post_id),
            kind: kind_name.to_owned(),
            body: history_body(parts, group, post_id, kind_name, content)?,
            author_p: b64(&super::display::our_p(&group.owner_seed)),
            author_anchor: super::mutation::own_anchor(parts, group)?,
            is_me: true,
            state: "pending".to_owned(),
            send: Some(json!({ "state": "queued", "reason": reason })),
            attachments,
            mentions: mentions.to_vec(),
            reply_to: reply_to.map(str::to_owned),
            revision: 1,
            edited_at: None,
            reactions: std::collections::BTreeMap::new(),
        },
    )
}

fn store_sent(
    parts: &Parts<'_>,
    group: &GroupRow,
    post_id: &[u8; 16],
    kind_name: &str,
    content: &[u8],
    attachments: Vec<GroupFileRef>,
    log_seq: u64,
    appended_at: u64,
    mentions: &[String],
    reply_to: Option<&str>,
) -> Result<(), SdkError> {
    upsert(
        parts,
        &group.group_id,
        HistoryRow {
            log_seq: Some(log_seq),
            appended_at: Some(appended_at),
            post_id: b64(post_id),
            kind: kind_name.to_owned(),
            body: history_body(parts, group, post_id, kind_name, content)?,
            author_p: b64(&super::display::our_p(&group.owner_seed)),
            author_anchor: super::mutation::own_anchor(parts, group)?,
            is_me: true,
            state: "sent".to_owned(),
            send: Some(json!({ "state": "sent" })),
            attachments,
            mentions: mentions.to_vec(),
            reply_to: reply_to.map(str::to_owned),
            revision: 1,
            edited_at: None,
            reactions: std::collections::BTreeMap::new(),
        },
    )
}

fn history_body(
    parts: &Parts<'_>,
    group: &GroupRow,
    post: &[u8; 16],
    kind: &str,
    content: &[u8],
) -> Result<String, SdkError> {
    if kind == "attachment" {
        super::media::caption(parts.store, &group.group_id, post)
    } else {
        Ok(String::from_utf8_lossy(content).into_owned())
    }
}

fn upsert(parts: &Parts<'_>, group_id: &[u8; 32], row: HistoryRow) -> Result<(), SdkError> {
    note_queued(parts.store, group_id, &row)?;
    let mut rows = parts.store.history(group_id)?;
    if let Some(existing) = rows.iter_mut().find(|item| item.post_id == row.post_id) {
        *existing = row;
    } else {
        rows.push(row);
    }
    parts.store.put_history(group_id, &rows)
}

fn mark_deleted(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    post_id: &str,
    seq: u64,
) -> Result<(), SdkError> {
    let mut rows = parts.store.history(group_id)?;
    if let Some(row) = rows.iter_mut().find(|row| row.post_id == post_id) {
        "deleted".clone_into(&mut row.state);
        row.attachments.clear();
        row.body.clear();
        row.reactions.clear();
        row.send = None;
        super::media::mark_deleted(parts.store, group_id, post_id, seq)?;
    }
    parts.store.put_history(group_id, &rows)
}

/// A retained text post sealed in an earlier epoch. Replay has reached the head (the caller checked
/// the host head against the applied state) and the row is still unsent, so the old operation is
/// not in the retained log. With the whole prefix retained the outbox is dropped and the queued
/// row is sealed once more under the current epoch (same post id, new operation). A pruned prefix
/// proves nothing: the row is failed visibly, never resent blind. Returns true when handled.
pub(super) fn reconcile_text_outbox(
    store: &Store,
    group: &GroupRow,
    out: &super::store::OutboxRow,
    now_ms: u64,
    events: &mut Vec<super::events::GroupEvent>,
) -> Result<bool, SdkError> {
    if out.kind != "post" || out.epoch >= group.epoch {
        return Ok(false);
    }
    let envelope = ramflux_crypto::large_group::Envelope::decode(&out.bytes)
        .map_err(|error| fail("internal", error.to_string()))?;
    let post = b64(&envelope.header.post_id);
    let mut rows = store.history(&group.group_id)?;
    let Some(row) = rows.iter_mut().find(|row| row.post_id == post && row.log_seq.is_none()) else {
        return Ok(false);
    };
    if group.applied_seq != group.log_seq {
        return Ok(true);
    }
    if group.floor_seq > 1 {
        "failed".clone_into(&mut row.state);
        row.send = Some(json!({ "state": "failed", "reason": "reconciliation_required" }));
        store.put_history(&group.group_id, &rows)?;
        store.clear_outbox(&group.group_id)?;
        // No queued row is left, so the old marker goes; clients learn the failure now.
        settle_queue_mark(store, &group.group_id, now_ms)?;
        events.push(super::events::post_state_event(
            &group.group_id,
            &post,
            "failed",
            json!({"reason":"reconciliation_required"}),
            None,
        ));
        return Ok(true);
    }
    // The row is re-sealed by the next flush: make sure it is a queued row with a marker, whatever
    // wrote it, so it cannot stay unsent without one.
    if row.send.as_ref().and_then(|send| send.get("state")).and_then(Value::as_str)
        != Some("queued")
    {
        row.send = Some(json!({ "state": "queued", "reason": "epoch_changed" }));
        store.put_history(&group.group_id, &rows)?;
    }
    store.write(QUEUE_MARK, &group.group_id, &QueueMark { due_at: 0, tries: 0 })?;
    store.clear_outbox(&group.group_id)?;
    Ok(true)
}

/// True when a queued or delayed post of this group is due: one marker read, no history decode.
pub(super) fn queued_due(
    store: &Store,
    group_id: &[u8; 32],
    now_ms: u64,
) -> Result<bool, SdkError> {
    Ok(store.read::<QueueMark>(QUEUE_MARK, group_id)?.is_some_and(|mark| now_ms >= mark.due_at))
}

fn delayed_due(row: &HistoryRow, now_ms: u64) -> bool {
    let Some(send) = &row.send else {
        return false;
    };
    send.get("state").and_then(Value::as_str) == Some("queued")
        || send.get("state").and_then(Value::as_str) == Some("delayed_privacy")
            && send.get("send_after").and_then(Value::as_u64).is_some_and(|at| now_ms >= at)
}

fn kind_code(name: &str) -> u8 {
    match name {
        "card" => KIND_CARD,
        "attachment" => KIND_ATTACH,
        "application" => KIND_APP,
        _ => KIND_TEXT,
    }
}

fn rate_limited(error: &SdkError) -> bool {
    matches!(error, SdkError::Mls { code, .. } if *code == "rate_limited")
}

fn as_send(error: SdkError) -> Result<SendState, SdkError> {
    if let SdkError::Mls { code, detail } = &error {
        if *code == "rate_limited" {
            return Ok(super::rate_limited_state(detail));
        }
        if *code == "internal" {
            return Ok(SendState::Queued { reason: error.to_string() });
        }
    }
    Err(error)
}

pub(crate) enum Outbound {
    Text(String),
    Card(String),
    Native(Box<super::media::NativePost>),
}

pub(crate) struct TrackedSend {
    pub post_id: String,
    pub state: SendState,
    pub events: Vec<super::events::GroupEvent>,
}

pub(crate) async fn send_tracked(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    body: Outbound,
    mention_keys: &[[u8; 32]],
    mentions: &[String],
    reply_to: Option<&str>,
    now_ms: u64,
) -> Result<TrackedSend, SdkError> {
    send_tracked_with_id(parts, group_id, body, None, mention_keys, mentions, reply_to, now_ms)
        .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_tracked_with_id(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    body: Outbound,
    explicit_post_id: Option<[u8; 16]>,
    mention_keys: &[[u8; 32]],
    mentions: &[String],
    reply_to: Option<&str>,
    now_ms: u64,
) -> Result<TrackedSend, SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    super::ownership::require_active(&group)?;
    super::ban_policy::require_ready(parts.store, group_id)?;
    let post_id = match &body {
        Outbound::Native(draft) => draft.post_id,
        _ => match explicit_post_id {
            Some(id) => id,
            None => random_bytes::<16>()?,
        },
    };
    let tags = super::routes::post_tags(&post_id, mention_keys, random_bytes)?;
    let mut events = Vec::new();
    let (code, name, content, refs, stored, del_hash) = match body {
        Outbound::Text(text) => {
            (KIND_TEXT, "text", text.into_bytes(), Vec::new(), Vec::new(), None)
        }
        Outbound::Card(card) => {
            if card.len() > CARD_JSON_MAX {
                return Err(fail("bad_request", "card_json exceeds 64 KiB"));
            }
            let canonical = super::card_surface::validate_outbound_card_json(group_id, &card)?;
            (KIND_CARD, "card", canonical.into_bytes(), Vec::new(), Vec::new(), None)
        }
        Outbound::Native(draft) => {
            if draft.epoch != group.epoch {
                return Err(fail("epoch_changed", "metadata must be resealed"));
            }
            let stored = super::media::remember_outgoing(parts.store, group_id, &draft)?;
            let content =
                super::media::payload(parts.store, group_id, &draft.post_id, group.epoch)?;
            (KIND_ATTACH, "attachment", content, Vec::new(), stored, None)
        }
    };
    let state = deliver(
        parts,
        DeliverInput {
            group: &group,
            kind_code: code,
            kind_name: name,
            post_id,
            content: &content,
            refs: &refs,
            attachments: stored,
            del_hash,
            now_ms,
            existing: false,
            tags,
            mentions,
            reply_to,
        },
        &mut events,
    )
    .await?;
    if let SendState::Sent { log_seq } = &state {
        events.push(super::events::post_state_event(
            group_id,
            &b64(&post_id),
            "sent",
            json!({ "log_seq": log_seq }),
            Some(*log_seq),
        ));
    }
    Ok(TrackedSend { post_id: b64(&post_id), state, events })
}

#[cfg(test)]
mod tests {
    use super::privacy_skips;

    #[test]
    fn privacy_delay_is_disabled_across_all_group_sizes() {
        assert!(privacy_skips(0), "test: an empty roster skips the privacy delay");
        assert!(privacy_skips(49), "test: 49 leaves skip the privacy delay");
        assert!(privacy_skips(50), "test: 50 leaves skip the privacy delay");
        assert!(privacy_skips(3_000), "test: a full roster skips the privacy delay");
    }
}
