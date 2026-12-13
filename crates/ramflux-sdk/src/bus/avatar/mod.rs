// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Personal and friend avatars. Group icons are not part of this unit.

mod apply;
mod dispatch;
pub(crate) mod image;
mod publish;
mod state;

use serde_json::{Value, json};

use crate::SdkError;

pub(crate) use dispatch::dispatch;
pub(crate) use publish::{deliver_current, fence_peer};
pub(crate) use state::{peer_of, reopen_fanout};

fn refused(code: &str, message: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: code.to_owned(),
        message: message.to_owned(),
        body: Box::new(json!({ "reason_code": code, "details": {} })),
    }
}

fn object_keys(body: &Value) -> Result<&serde_json::Map<String, Value>, SdkError> {
    body.as_object().ok_or_else(|| refused("avatar_invalid_image", "avatar body must be an object"))
}

fn reject_unknown(body: &serde_json::Map<String, Value>, allowed: &[&str]) -> Result<(), SdkError> {
    if body.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(refused("avatar_invalid_image", "unknown avatar field"));
    }
    Ok(())
}

fn canonical_decimal(text: &str) -> Result<u64, SdkError> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(refused("avatar_conflict", "revision is not a canonical decimal"));
    }
    text.parse().map_err(|_| refused("avatar_conflict", "revision does not fit"))
}

fn revision(body: &Value) -> Result<(String, u64), SdkError> {
    let object =
        body.as_object().ok_or_else(|| refused("avatar_conflict", "revision is required"))?;
    reject_unknown(object, &["writer_epoch", "seq"])?;
    let epoch = object
        .get("writer_epoch")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("avatar_conflict", "writer_epoch is required"))?;
    let seq = object
        .get("seq")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("avatar_conflict", "seq is required"))?;
    let epoch_n = canonical_decimal(epoch)?;
    let seq_n = canonical_decimal(seq)?;
    if epoch != epoch_n.to_string() {
        return Err(refused("avatar_conflict", "writer_epoch is not canonical"));
    }
    Ok((epoch.to_owned(), seq_n))
}
