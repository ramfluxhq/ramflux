// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Exact, bounded MLS post reads for bridge admission and retained source authority.

use super::SourceKind;
use crate::{AgentBus, Error, Result, participant};
use serde_json::{Value, json};
use sha2::Digest as _;

const PAGE_SIZE: u64 = 200;
const MAX_PAGES: usize = 16;

pub(super) async fn admit(
    bus: &mut impl AgentBus,
    input: &crate::ConversationInput<'_>,
    sender: &Value,
) -> Result<(Value, SourceKind)> {
    let mut before = Value::Null;
    for _ in 0..MAX_PAGES {
        let page = bus
            .request(
                "group.history",
                json!({"group_id":input.conversation_id,"before_log_seq":before,"limit":PAGE_SIZE}),
                None,
            )
            .await?;
        let posts = rows(&page)?;
        if let Some(post) = posts.iter().find(|row| row["post_id"] == input.message_id) {
            if post["body"].as_str() != Some(input.text)
                || post["author"]["anchor"] != sender["principal_id"]
                || post["author"]["ai_flag"].as_bool() != Some(sender["kind"] == "headless_ai")
            {
                return Err(Error::Unauthorized);
            }
            let sequence = post["log_seq"].as_u64().filter(|seq| *seq > 0).ok_or(Error::State)?;
            let fingerprint = fingerprint(post)?;
            return Ok((post.clone(), SourceKind::GroupPost { sequence, fingerprint }));
        }
        if page["more"] != true {
            return Err(Error::Unauthorized);
        }
        let next =
            posts.iter().filter_map(|row| row["log_seq"].as_u64()).min().ok_or(Error::State)?;
        if before.as_u64().is_some_and(|cursor| next >= cursor) {
            return Err(Error::State);
        }
        before = json!(next);
    }
    Err(Error::Limit)
}

pub(super) async fn read(
    bus: &mut impl AgentBus,
    identity: &crate::Checkpoint,
    conversation: &str,
    message: &str,
    sequence: u64,
    expected: &[u8; 32],
) -> Result<Value> {
    let after = sequence.checked_sub(1).ok_or(Error::Unauthorized)?;
    let page = bus
        .request(
            "group.history",
            json!({"group_id":conversation,"after_log_seq":after,"limit":1}),
            None,
        )
        .await?;
    let post = rows(&page)?
        .iter()
        .find(|row| row["post_id"] == message && row["log_seq"] == sequence)
        .ok_or(Error::Unauthorized)?;
    if fingerprint(post)? != *expected
        || participant::conversation(bus, identity, conversation)
            .await?
            .is_none_or(|row| row["group_id"] != conversation)
    {
        return Err(Error::Unauthorized);
    }
    Ok(post.clone())
}

fn rows(page: &Value) -> Result<&Vec<Value>> {
    let rows = page["posts"].as_array().ok_or(Error::State)?;
    if rows.len() > 200 || serde_json::to_vec(page).map_err(|_| Error::State)?.len() > 1_048_576 {
        return Err(Error::Limit);
    }
    if page.get("state").is_some() {
        return Err(Error::Unauthorized);
    }
    Ok(rows)
}

fn fingerprint(post: &Value) -> Result<[u8; 32]> {
    if post["kind"] != "text"
        || post["state"] != "visible"
        || post["author"]["is_me"] != false
        || post["attachments"].as_array().is_none_or(|files| !files.is_empty())
        || post["body"].as_str().is_none_or(|text| text.len() > crate::config::MAX_TEXT_BYTES)
    {
        return Err(Error::Unauthorized);
    }
    participant::field(&post["author"], "anchor")?;
    let bytes = ramflux_protocol::canonical_json_bytes(&json!({
        "post_id":post["post_id"],"log_seq":post["log_seq"],"kind":post["kind"],
        "author":post["author"]["anchor"],"ai_flag":post["author"]["ai_flag"],
        "body":post["body"],"attachments":post["attachments"],
        "mentions":post["mentions"],"reply_to":post["reply_to"],
    }))
    .map_err(|_| Error::State)?;
    Ok(sha2::Sha256::digest(bytes).into())
}
