// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Exact, bounded MLS post reads for bridge admission and retained source authority.

use super::{Source, SourceKind};
use crate::{AgentBus, Error, Result, participant};
use serde_json::{Value, json};
use sha2::Digest as _;

const MAX_FILES: usize = 16;

pub(in crate::bridge) fn context_metadata(files: &[Value]) -> Result<Vec<Value>> {
    if files.len() > MAX_FILES {
        return Err(Error::Limit);
    }
    files
        .iter()
        .map(|file| {
            let name = participant::field(file, "name")?;
            let mime = participant::field(file, "mime")?;
            let size = file["size"].as_u64().ok_or(Error::State)?;
            if name.len() > super::NAME_BYTES
                || mime.len() > 255
                || name.chars().chain(mime.chars()).any(char::is_control)
            {
                return Err(Error::Limit);
            }
            Ok(json!({"name":name,"mime":mime,"size":size}))
        })
        .collect()
}

pub(super) fn source(file: &Value, index: usize) -> Result<Source> {
    if file["state"] != "available" {
        return Err(Error::Unauthorized);
    }
    // The public reference is an alias derived from group/post/index, never a bundle key.
    let object_id = participant::field(file, "attachment_id")?;
    let name = participant::field(file, "name")?;
    let mime = participant::field(file, "mime")?;
    if object_id.len() > 1024 {
        return Err(Error::Limit);
    }
    super::validate_metadata(name, mime)?;
    Ok(Source {
        object_id: object_id.into(),
        name: name.into(),
        mime: mime.into(),
        size: file["size"].as_u64().ok_or(Error::State)?,
        index: u64::try_from(index).map_err(|_| Error::Limit)?,
    })
}

pub(super) async fn admit(
    bus: &mut impl AgentBus,
    input: &crate::ConversationInput<'_>,
    sender: &Value,
    sequence: u64,
) -> Result<(Value, SourceKind)> {
    let post = post(bus, input.conversation_id, input.message_id, sequence).await?;
    if post["body"].as_str() != Some(input.text)
        || post["author"]["anchor"] != sender["principal_id"]
        || post["author"]["ai_flag"].as_bool() != Some(sender["kind"] == "headless_ai")
    {
        return Err(Error::Unauthorized);
    }
    let fingerprint = fingerprint(&post)?;
    Ok((post, SourceKind::GroupPost { sequence, fingerprint }))
}

pub(super) async fn read(
    bus: &mut impl AgentBus,
    identity: &crate::Checkpoint,
    conversation: &str,
    message: &str,
    sequence: u64,
    expected: &[u8; 32],
) -> Result<Value> {
    let post = post(bus, conversation, message, sequence).await?;
    if fingerprint(&post)? != *expected
        || participant::conversation(bus, identity, conversation)
            .await?
            .is_none_or(|row| row["group_id"] != conversation)
    {
        return Err(Error::Unauthorized);
    }
    Ok(post)
}

async fn post(
    bus: &mut impl AgentBus,
    conversation: &str,
    message: &str,
    sequence: u64,
) -> Result<Value> {
    let after = sequence.checked_sub(1).ok_or(Error::Unauthorized)?;
    let page = bus
        .request(
            "group.history",
            json!({"group_id":conversation,"after_log_seq":after,"limit":1}),
            None,
        )
        .await?;
    rows(&page)?
        .iter()
        .find(|row| row["post_id"] == message && row["log_seq"] == sequence)
        .cloned()
        .ok_or(Error::Unauthorized)
}

fn rows(page: &Value) -> Result<&Vec<Value>> {
    let rows = page["posts"].as_array().ok_or(Error::State)?;
    if rows.len() > 1 || serde_json::to_vec(page).map_err(|_| Error::State)?.len() > 1_048_576 {
        return Err(Error::Limit);
    }
    if page.get("state").is_some() {
        return Err(Error::Unauthorized);
    }
    Ok(rows)
}

fn fingerprint(post: &Value) -> Result<[u8; 32]> {
    if !matches!(post["kind"].as_str(), Some("text" | "attachment"))
        || post["state"] != "visible"
        || post["author"]["is_me"] != false
        || post["attachments"].as_array().is_none_or(|files| files.len() > MAX_FILES)
        || post["body"].as_str().is_none_or(|text| text.len() > crate::config::MAX_TEXT_BYTES)
    {
        return Err(Error::Unauthorized);
    }
    participant::field(&post["author"], "anchor")?;
    let bytes = ramflux_protocol::canonical_json_bytes(&json!({
        "post_id":post["post_id"],"log_seq":post["log_seq"],"kind":post["kind"],
        "author":post["author"]["anchor"],"ai_flag":post["author"]["ai_flag"],
        "body":post["body"],"revision":post["revision"],"attachments":post["attachments"],
        "mentions":post["mentions"],"reply_to":post["reply_to"],
    }))
    .map_err(|_| Error::State)?;
    Ok(sha2::Sha256::digest(bytes).into())
}
