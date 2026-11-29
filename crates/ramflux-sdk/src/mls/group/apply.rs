// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Apply the host log: merge or discard our commit, receive everyone else's, then elect.

use ramflux_crypto::large_group::{
    EnvKind, LgReader, ReadReply, ReadRequest, late_roll, parse_void_payload,
};
use serde_json::{Value, json};

use super::Parts;
use super::commit::{self, require_member};
use super::display;
use super::events::{self, GroupEvent};
use super::host::{b64, b64_fixed, fail};
use super::post::{self, draw_u};
use super::session::{member_op, reply_bytes};
use super::store::{AttachRef, GroupRow, HistoryRow, RosterEntry};
use crate::SdkError;

pub(crate) async fn apply(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    now_ms: u64,
) -> Result<Vec<GroupEvent>, SdkError> {
    let mut group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    let mut events = Vec::new();
    for _ in 0..8 {
        let page = read_page(parts, &group, now_ms).await?;
        if page.entries.is_empty() {
            group.te = page.te;
            group.log_seq = page.last_seq;
            break;
        }
        for entry in &page.entries {
            if entry.seq <= group.applied_seq {
                continue;
            }
            apply_one(parts, &mut group, entry, now_ms, &mut events)?;
            group.applied_seq = entry.seq;
            group.log_seq = entry.seq;
        }
        group.te = page.te;
        group.log_seq = page.last_seq;
        if page.entries.len() < 64 {
            break;
        }
    }
    if let Ok(status) = parts.mls.status(group_id) {
        group.epoch = status.epoch;
        group.own_leaf = status.own_leaf;
        group.leaf_count =
            u32::try_from(status.leaves).map_err(|_| fail("internal", "leaf count"))?;
    }
    let _ = post::flush_delayed(parts, &group, now_ms).await;
    if let Err(error) = resubmit(parts, &mut group, now_ms).await
        && !soft(&error)
    {
        parts.store.put_group_merged(parts.mls, &group)?;
        return Err(error);
    }
    if let Err(error) = commit::elect(parts, &mut group, now_ms).await
        && !soft(&error)
    {
        parts.store.put_group_merged(parts.mls, &group)?;
        return Err(error);
    }
    parts.store.put_group_merged(parts.mls, &group)?;
    super::display::flush_pending(parts, group_id, now_ms).await;
    Ok(events)
}

fn apply_one(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    now_ms: u64,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    let encoded = entry.envelope.encode();
    if let Some(out) = parts.store.outbox(&group.group_id)? {
        if out.bytes == encoded {
            if header.kind == EnvKind::Commit {
                commit::merge_own(parts, group, now_ms)?;
            }
            parts.store.clear_outbox(&group.group_id)?;
            note_sent(parts, group, header.post_id, entry.seq, entry.appended_at_ms)?;
            return Ok(());
        }
        if header.kind == EnvKind::Commit && out.kind == "commit" && out.epoch == header.epoch {
            commit::discard_quiet(parts, &group.group_id);
            parts.store.clear_outbox(&group.group_id)?;
        }
    }
    match header.kind {
        EnvKind::Leave | EnvKind::Void | EnvKind::Roll => {
            record_plain(parts, group, entry, now_ms, events)?;
            Ok(())
        }
        EnvKind::Commit
        | EnvKind::Proposal
        | EnvKind::Post
        | EnvKind::State
        | EnvKind::Tombstone => match parts.mls.receive(&entry.envelope.payload) {
            Ok(staged) => {
                let leaves_before = commit::roster_leaves(parts, &group.group_id)?;
                let output = staged.commit_plain().map_err(super::host::kv_err)?;
                match output {
                    ramflux_mls::ReceivedMessage::Application {
                        plaintext, sender_leaf, ..
                    } => {
                        record_application(parts, group, entry, &plaintext, sender_leaf, events)?;
                    }
                    ramflux_mls::ReceivedMessage::Commit { epoch, removed } => {
                        group.epoch = epoch;
                        if removed {
                            group.removed = true;
                            group.member = false;
                        }
                        commit::assign_added_leaves(
                            parts,
                            &group.group_id,
                            &header.added_p,
                            &leaves_before,
                        )?;
                        let changes = header
                            .added_p
                            .iter()
                            .map(|p| json!({ "op": "add", "p": b64(p) }))
                            .collect::<Vec<_>>();
                        let changes = serde_json::Value::Array(changes);
                        events.push(events::membership_event(&group.group_id, &changes, None));
                    }
                    ramflux_mls::ReceivedMessage::Proposal { .. }
                    | ramflux_mls::ReceivedMessage::Own { .. } => {
                        note_sent(parts, group, header.post_id, entry.seq, entry.appended_at_ms)?;
                    }
                }
                Ok(())
            }
            Err(error) if header.kind == EnvKind::Commit => Err(error.into()),
            Err(_) => {
                commit::push_warning(group, "host_unusual");
                Ok(())
            }
        },
    }
}

fn record_plain(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    now_ms: u64,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    match entry.envelope.header.kind {
        EnvKind::Void => {
            let voided = parse_void_payload(&entry.envelope.payload).unwrap_or(entry.seq);
            events.push(events::void_event(
                &group.group_id,
                voided,
                entry.envelope.header.epoch,
                None,
            ));
        }
        EnvKind::Roll => {
            if late_roll(entry.appended_at_ms, now_ms) {
                commit::push_warning(group, "host_unusual");
            }
            let mut privacy = parts.store.privacy(&group.group_id)?;
            if privacy.roll_appended_at_ms != entry.appended_at_ms {
                draw_u(&mut privacy, entry.appended_at_ms, group.te)?;
                parts.store.put_privacy(&group.group_id, &privacy)?;
            }
        }
        EnvKind::Leave => {
            events.push(events::membership_event(&group.group_id, &json!([{"op": "leave"}]), None));
        }
        _ => {}
    }
    Ok(())
}

fn record_application(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    plaintext: &[u8],
    sender_leaf: u32,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let header = &entry.envelope.header;
    if header.kind == EnvKind::Tombstone {
        let post_id = b64(&header.post_id);
        let post_log_seq = parts
            .store
            .history(&group.group_id)?
            .iter()
            .find(|row| row.post_id == post_id)
            .and_then(|row| row.log_seq)
            .unwrap_or(entry.seq);
        events.push(events::post_deleted_event(&group.group_id, &post_id, post_log_seq, entry.seq));
        return Ok(());
    }
    if header.kind == EnvKind::State {
        return apply_state(parts, group, trim_pad(plaintext), sender_leaf, events);
    }
    if header.kind != EnvKind::Post {
        return Ok(());
    }
    let Some(frame) = parse_frame(plaintext) else {
        return Ok(());
    };
    if frame.kind == "application" {
        return apply_profile_post(parts, group, frame.content, sender_leaf);
    }
    store_received(parts, group, entry, &frame, sender_leaf, events)
}

fn note_sent(
    parts: &Parts<'_>,
    group: &GroupRow,
    post_id: [u8; 16],
    log_seq: u64,
    appended_at: u64,
) -> Result<(), SdkError> {
    let id = b64(&post_id);
    let mut rows = parts.store.history(&group.group_id)?;
    let Some(row) = rows.iter_mut().find(|row| row.post_id == id) else {
        return Ok(());
    };
    row.log_seq = Some(log_seq);
    row.appended_at = Some(appended_at);
    "sent".clone_into(&mut row.state);
    parts.store.put_history(&group.group_id, &rows)
}

async fn read_page(
    parts: &Parts<'_>,
    group: &GroupRow,
    now_ms: u64,
) -> Result<ReadReply, SdkError> {
    let body = ReadRequest { from_seq: group.applied_seq.saturating_add(1), limit: 64 }.encode();
    let reply = member_op(&group.host_node_id, &parts.root, group.group_id, "read", &body, || {
        commit::open_frame(parts.store, group, &parts.root, now_ms, &group.owner_seed)
    })
    .await?;
    if reply.status != "ok" {
        return Err(fail(super::session::status_code(&reply.status), reply.status));
    }
    ReadReply::decode(&reply_bytes(&reply)?).map_err(|error| fail("bad_request", error.to_string()))
}

async fn resubmit(parts: &Parts<'_>, group: &mut GroupRow, now_ms: u64) -> Result<(), SdkError> {
    let Some(out) = parts.store.outbox(&group.group_id)? else {
        return Ok(());
    };
    let bucket = if out.kind == "commit" || out.kind == "state" { "commit" } else { "post" };
    let receipt = commit::submit(parts, group, &out.bytes, bucket, now_ms).await?;
    if out.kind == "commit" {
        commit::merge_own(parts, group, now_ms)?;
    }
    parts.store.clear_outbox(&group.group_id)?;
    let _ = receipt;
    Ok(())
}

struct ReceivedFrame<'a> {
    kind: &'static str,
    content: &'a [u8],
    refs: Vec<[u8; 32]>,
    mentions: Vec<String>,
    reply_to: Option<String>,
}

fn trim_pad(bytes: &[u8]) -> &[u8] {
    match bytes.iter().rposition(|byte| *byte != 0) {
        Some(index) => &bytes[..=index],
        None => &[],
    }
}

fn parse_frame(bytes: &[u8]) -> Option<ReceivedFrame<'_>> {
    let mut dec = LgReader::new(bytes);
    let kind = match dec.u8().ok()? {
        1 => "text",
        2 => "card",
        3 => "attachment",
        4 => "application",
        _ => return None,
    };
    let content = dec.var(64 * 1024).ok()?;
    let count = usize::try_from(dec.u32().ok()?).ok()?;
    if count > 64 {
        return None;
    }
    let mut refs = Vec::with_capacity(count);
    for _ in 0..count {
        refs.push(dec.fixed::<32>().ok()?);
    }
    let (mentions, reply_to) = read_frame_tail(&mut dec);
    Some(ReceivedFrame { kind, content, refs, mentions, reply_to })
}

fn read_frame_tail(dec: &mut LgReader<'_>) -> (Vec<String>, Option<String>) {
    let Ok(named) = dec.u32() else {
        return (Vec::new(), None);
    };
    if named > 50 {
        return (Vec::new(), None);
    }
    let mut mentions = Vec::new();
    for _ in 0..named {
        let Ok(raw) = dec.var(256) else {
            return (mentions, None);
        };
        if let Ok(text) = String::from_utf8(raw.to_vec()) {
            mentions.push(text);
        }
    }
    let reply_to = dec
        .var(128)
        .ok()
        .and_then(|raw| String::from_utf8(raw.to_vec()).ok())
        .filter(|text| !text.is_empty());
    (mentions, reply_to)
}

fn apply_state(
    parts: &Parts<'_>,
    group: &mut GroupRow,
    bytes: &[u8],
    sender_leaf: u32,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return Ok(());
    };
    match value.get("kind").and_then(Value::as_str) {
        Some("settings") => {
            let name = value.get("name").and_then(Value::as_str);
            let approval = value.get("approval").and_then(Value::as_bool);
            if let Some(name) = name {
                name.clone_into(&mut group.name);
            }
            if let Some(approval) = approval {
                group.approval = approval;
            }
            let by = leaf_author(parts, group, sender_leaf);
            events.push(events::settings_event(&group.group_id, name, approval, Some(&by)));
        }
        Some("ban") => apply_ban(parts, group, value.get("p").and_then(Value::as_str))?,
        Some("roster") => apply_roster(parts, group, &value)?,
        _ => {}
    }
    Ok(())
}

fn apply_ban(parts: &Parts<'_>, group: &GroupRow, text: Option<&str>) -> Result<(), SdkError> {
    let Some(text) = text else {
        return Ok(());
    };
    let Ok(p) = b64_fixed::<32>(text) else {
        return Ok(());
    };
    let mut bans = parts.store.bans(&group.group_id)?;
    if !bans.contains(&p) {
        bans.push(p);
        parts.store.put_bans(&group.group_id, &bans)?;
    }
    Ok(())
}

fn apply_roster(parts: &Parts<'_>, group: &GroupRow, value: &Value) -> Result<(), SdkError> {
    let Some(text) = value.get("p").and_then(Value::as_str) else {
        return Ok(());
    };
    let Ok(p) = b64_fixed::<32>(text) else {
        return Ok(());
    };
    let anchor = value.get("anchor").and_then(Value::as_str).unwrap_or("").to_owned();
    let self_name = value
        .get("self_name")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned);
    let role = value
        .get("role")
        .and_then(Value::as_u64)
        .and_then(|role| u8::try_from(role).ok())
        .unwrap_or(0);
    let ai_flag = u8::from(value.get("ai").and_then(Value::as_bool) == Some(true));
    let mention_key = value
        .get("mention")
        .and_then(Value::as_str)
        .and_then(|text| b64_fixed::<32>(text).ok())
        .unwrap_or([0; 32]);
    let mut rows = parts.store.roster(&group.group_id)?;
    if let Some(row) = rows.iter_mut().find(|row| row.p == p) {
        row.anchor = anchor;
        row.self_name = self_name;
        row.role = role;
        row.ai_flag = ai_flag;
        row.mention_key = mention_key;
    } else {
        rows.push(RosterEntry {
            p,
            anchor,
            self_name,
            role,
            ai_flag,
            mention_key,
            devices: Vec::new(),
            leaf: None,
        });
    }
    parts.store.put_roster(&group.group_id, &rows)
}

fn apply_profile_post(
    parts: &Parts<'_>,
    group: &GroupRow,
    content: &[u8],
    sender_leaf: u32,
) -> Result<(), SdkError> {
    let Ok(value) = serde_json::from_slice::<Value>(content) else {
        return Ok(());
    };
    if value.get("kind").and_then(Value::as_str) != Some("profile") {
        return Ok(());
    }
    let Some(raw) = value.get("self_name").and_then(Value::as_str) else {
        return Ok(());
    };
    let Ok(cleaned) = display::clean_self_name(raw) else {
        return Ok(());
    };
    let mut rows = parts.store.roster(&group.group_id)?;
    let Some(row) = rows.iter_mut().find(|row| row.leaf == Some(sender_leaf)) else {
        return Ok(());
    };
    row.self_name = cleaned;
    parts.store.put_roster(&group.group_id, &rows)
}

fn store_received(
    parts: &Parts<'_>,
    group: &GroupRow,
    entry: &ramflux_crypto::large_group::LogView,
    frame: &ReceivedFrame<'_>,
    sender_leaf: u32,
    events: &mut Vec<GroupEvent>,
) -> Result<(), SdkError> {
    let roster = parts.store.roster(&group.group_id)?;
    let author = roster.iter().find(|row| row.leaf == Some(sender_leaf));
    let mine = display::our_p(&group.owner_seed);
    let is_me = author.is_some_and(|row| row.p == mine);
    let author_p = author.map(|row| b64(&row.p)).unwrap_or_default();
    let post_id = b64(&entry.envelope.header.post_id);
    let body = String::from_utf8_lossy(frame.content).into_owned();
    let attachments = frame
        .refs
        .iter()
        .map(|blob| AttachRef {
            blob_ref: b64(blob),
            state: "available".to_owned(),
            attachment_id: b64(blob),
            name: String::new(),
            mime: String::new(),
            size: 0,
            thumb: None,
        })
        .collect();
    let mut rows = parts.store.history(&group.group_id)?;
    let stored = HistoryRow {
        log_seq: Some(entry.seq),
        appended_at: Some(entry.appended_at_ms),
        post_id: post_id.clone(),
        kind: frame.kind.to_owned(),
        body: body.clone(),
        author_p,
        is_me,
        state: "sent".to_owned(),
        send: Some(json!({ "state": "sent" })),
        attachments,
        mentions: frame.mentions.clone(),
        reply_to: frame.reply_to.clone(),
    };
    if let Some(existing) = rows.iter_mut().find(|row| row.post_id == stored.post_id) {
        *existing = stored;
    } else {
        rows.push(stored);
    }
    parts.store.put_history(&group.group_id, &rows)?;
    let author_body = leaf_author(parts, group, sender_leaf);
    events.push(events::post_event(
        &group.group_id,
        json!({
            "log_seq": entry.seq,
            "appended_at": entry.appended_at_ms,
            "kind": frame.kind,
            "post_id": post_id,
            "author": author_body,
            "body": body.clone(),
            "text": body,
            "reply_to": frame.reply_to,
            "mentions": frame.mentions,
            "state": "visible",
        }),
    ));
    Ok(())
}

fn leaf_author(parts: &Parts<'_>, group: &GroupRow, sender_leaf: u32) -> Value {
    let Ok(roster) = parts.store.roster(&group.group_id) else {
        return json!({
            "anchor": "",
            "display": Value::Null,
            "display_source": Value::Null,
            "ai_flag": false,
            "is_me": false,
        });
    };
    let row = roster.iter().find(|row| row.leaf == Some(sender_leaf));
    let mine = display::our_p(&group.owner_seed);
    let is_me = row.is_some_and(|row| row.p == mine);
    let anchor = row.map_or("", |row| row.anchor.as_str());
    let self_name = row.and_then(|row| row.self_name.as_deref());
    let resolved = display::resolve_display(None, self_name, is_me);
    json!({
        "anchor": anchor,
        "display": resolved.display,
        "display_source": resolved.display_source,
        "ai_flag": row.is_some_and(|row| row.ai_flag != 0),
        "is_me": is_me,
    })
}

fn soft(error: &SdkError) -> bool {
    match error {
        SdkError::Mls { code, .. } => matches!(*code, "rate_limited" | "internal" | "queued"),
        _ => true,
    }
}
