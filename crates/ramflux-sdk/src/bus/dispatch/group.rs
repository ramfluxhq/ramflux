// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! `group.*` local-bus methods. The engine owns the bytes; this file maps JSON.

use serde_json::{Value, json};

use crate::bus::io::local_bus_event;
use crate::bus::state::LocalBusConnectionState;
use crate::mls::group::{GroupEngine, GroupEvent, JoinOutcome};
use crate::prelude::*;
use crate::push_keyset::unix_millis_now;

pub(crate) async fn dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    connection: &mut LocalBusConnectionState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let now_ms = unix_millis_now().ok_or_else(|| invalid("clock"))?;
    let outcome = drive(request, state, &account_id, now_ms).await;
    match outcome {
        Ok(done) => {
            let mut frames = Vec::new();
            for event in done.events {
                frames.push(event_frame(request, &account_id, &event, now_ms));
            }
            let mut event = None;
            if let Some(last) = frames.pop() {
                for extra in frames {
                    connection.push_event(extra);
                }
                event = Some(last);
            }
            Ok(LocalBusDispatchResult { response_body: done.body, event, owner_copy: None })
        }
        Err(error) => Err(bus_error(error)),
    }
}

struct Done {
    body: Value,
    events: Vec<GroupEvent>,
}

async fn drive(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
    now_ms: u64,
) -> Result<Done, SdkError> {
    let account = local_bus_account_mut(state, account_id)?;
    let config = account.gateway_config.clone();
    // `LocalBusAccountState.mls` exists only in `itest-mls-debug` builds. Production opens a
    // stack slot; the group state itself lives in the account MLS store.
    let mut runtime_slot = None;
    let runtime = account.client.mls_runtime(&mut runtime_slot)?;
    let engine = GroupEngine::new(&account.client, runtime);
    let body = &request.body;
    let method = request.method.as_str();
    let result = match method {
        "group.attachment.get" => attachment_get(&engine, body, now_ms).await?,
        "group.create" => create(&engine, body, now_ms).await?,
        "group.list" => {
            engine.list_json(opt_str(body, "cursor"), opt_u32(body, "limit"), now_ms)?
        }
        "group.info" => engine.info_json(&gid(body)?, now_ms)?,
        "group.members" => {
            engine.members_json(&gid(body)?, opt_str(body, "cursor"), opt_u32(body, "limit"))?
        }
        "group.invite.create" => invite_create(&engine, body, now_ms).await?,
        "group.invite.revoke" => {
            engine.invite_revoke(&gid(body)?, &id16(body, "invite_id")?, now_ms).await?;
            json!({ "state": "revoked" })
        }
        "group.invite.list" => engine.invites_json(&gid(body)?)?,
        "group.join" => join_json(&engine, body, now_ms).await?,
        "group.join.pending" => engine.pending_json()?,
        "group.requests.list" => {
            engine
                .requests_json(&gid(body)?, opt_str(body, "cursor"), opt_u32(body, "limit"), now_ms)
                .await?
        }
        "group.requests.approve" => {
            let seq = engine.approve(&gid(body)?, req_id(body)?, now_ms).await?;
            json!({ "state": "committed", "log_seq": seq })
        }
        "group.requests.decline" => {
            engine.decline(&gid(body)?, req_id(body)?).await?;
            json!({ "state": "declined" })
        }
        "group.send" => engine.send_json(&gid(body)?, body, now_ms).await?,
        "group.history" => engine.history_json(
            &gid(body)?,
            opt_u64(body, "after_log_seq"),
            opt_u64(body, "before_log_seq"),
            opt_u32(body, "limit"),
        )?,
        "group.refresh" => engine.refresh_json(opt_gid(body)?, now_ms).await?,
        "group.mark_read" => engine.mark_read_json(&gid(body)?, req_u64(body, "log_seq")?)?,
        "group.message.delete" => {
            engine.delete_json(&gid(body)?, req_str(body, "post_id")?, now_ms).await?
        }
        "group.leave" => {
            engine.leave(&gid(body)?, now_ms).await?;
            json!({ "state": "left" })
        }
        "group.member.remove" => {
            committed(engine.remove(&gid(body)?, req_str(body, "anchor")?, false, now_ms).await?)
        }
        "group.member.ban" => {
            committed(engine.remove(&gid(body)?, req_str(body, "anchor")?, true, now_ms).await?)
        }
        "group.role.set" => {
            let seq = engine
                .set_role(&gid(body)?, req_str(body, "anchor")?, req_str(body, "role")?, now_ms)
                .await?;
            committed(seq)
        }
        "group.settings.set" => engine.settings_json(&gid(body)?, body, &config, now_ms).await?,
        "group.catch_up" => {
            engine
                .catch_up_json(
                    &gid(body)?,
                    body.get("skip").and_then(Value::as_bool).unwrap_or(false),
                    now_ms,
                )
                .await?
        }
        "group.void" => {
            let epoch = engine.void_head(&gid(body)?, req_u64(body, "log_seq")?).await?;
            json!({ "state": "voided", "epoch": epoch })
        }
        _ => return Err(SdkError::LocalBus(format!("unsupported local bus method: {method}"))),
    };
    let events = engine.take_events();
    Ok(Done { body: result, events })
}

async fn attachment_get(
    engine: &GroupEngine<'_>,
    body: &Value,
    now_ms: u64,
) -> Result<Value, SdkError> {
    let number = |name: &str, default: u64| -> Result<u64, SdkError> {
        body.get(name).map_or(Ok(default), |value| value.as_u64().ok_or_else(|| invalid(name)))
    };
    let offset = number("offset", 0)?;
    let limit = u32::try_from(number("limit", 512 * 1024)?).map_err(|_| invalid("limit"))?;
    let id = req_str(body, "attachment_id")?;
    let (bytes, size) = engine
        .load_attachment(&gid(body)?, &crate::mls::group::parse_id(id)?, offset, limit, now_ms)
        .await?;
    let width = u64::try_from(bytes.len()).map_err(|_| invalid("attachment length"))?;
    let next = offset.saturating_add(width);
    Ok(json!({ "attachment_id":id, "data":crate::mls::group::b64_id(&bytes),
        "offset":offset, "size":size, "next_offset":(next < size).then_some(next) }))
}

fn committed(log_seq: u64) -> Value {
    json!({ "state": "committed", "log_seq": log_seq })
}

async fn create(engine: &GroupEngine<'_>, body: &Value, now_ms: u64) -> Result<Value, SdkError> {
    let tier = body.get("tier").and_then(Value::as_u64).unwrap_or(1000);
    if tier != 1000 {
        return Err(SdkError::Mls { code: "tier_unavailable", detail: "1000".to_owned() });
    }
    let name = req_str(body, "name")?;
    let approval = body.get("approval").and_then(Value::as_bool).unwrap_or(false);
    engine.create_json(name, approval, now_ms).await
}

async fn invite_create(
    engine: &GroupEngine<'_>,
    body: &Value,
    now_ms: u64,
) -> Result<Value, SdkError> {
    let requested_uses = body.get("max_uses").and_then(Value::as_u64).unwrap_or(100);
    let lifetime_ms =
        body.get("ttl_s").and_then(Value::as_u64).unwrap_or(604_800).saturating_mul(1000);
    let max_uses = u32::try_from(requested_uses).map_err(|_| invalid("max_uses"))?;
    engine.invite_json(&gid(body)?, max_uses, lifetime_ms, now_ms).await
}

async fn join_json(engine: &GroupEngine<'_>, body: &Value, now_ms: u64) -> Result<Value, SdkError> {
    let link = normalize_link(req_str(body, "link")?)?;
    let outcome = engine.join_invite(&link, now_ms).await?;
    Ok(match outcome {
        JoinOutcome::Joined { group_id } => {
            json!({ "state": "joined", "group_id": crate::mls::group::b64_id(&group_id) })
        }
        JoinOutcome::Pending { request_id, reason, expires_at } => {
            json!({ "state": "pending", "request_id": request_id, "reason": reason, "expires_at": expires_at })
        }
        JoinOutcome::Refused { reason, params } => {
            json!({ "state": "refused", "reason": reason, "params": params })
        }
    })
}

fn normalize_link(link: &str) -> Result<String, SdkError> {
    let Some(query) = link.strip_prefix("ramflux://group/join?") else {
        return Ok(link.to_owned());
    };
    let encoded =
        query.split('&').find_map(|part| part.strip_prefix("l=")).ok_or_else(|| invalid("link"))?;
    percent_decode(encoded)
}

fn percent_decode(text: &str) -> Result<String, SdkError> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            let hi = bytes.get(index + 1).copied().ok_or_else(|| invalid("link"))?;
            let lo = bytes.get(index + 2).copied().ok_or_else(|| invalid("link"))?;
            let hex = [hi, lo];
            let text = std::str::from_utf8(&hex).map_err(|_| invalid("link"))?;
            out.push(u8::from_str_radix(text, 16).map_err(|_| invalid("link"))?);
            index = index.saturating_add(3);
        } else {
            out.push(byte);
            index = index.saturating_add(1);
        }
    }
    String::from_utf8(out).map_err(|_| invalid("link"))
}

fn event_frame(
    request: &LocalBusFrame,
    account_id: &str,
    event: &GroupEvent,
    at_ms: u64,
) -> LocalBusFrame {
    let body = crate::bus::events::stamp_group_event(&event, at_ms);
    local_bus_event(request, account_id, "group", "group.event", body)
}

fn bus_error(error: SdkError) -> SdkError {
    match error {
        SdkError::Mls { code, detail } => SdkError::LocalBusRefused {
            code: code.to_owned(),
            message: detail.clone(),
            body: Box::new(error_body(code, &detail)),
        },
        other => other,
    }
}

fn error_body(code: &str, detail: &str) -> Value {
    match code {
        "void_not_head" => json!({ "head_log_seq": detail.parse::<u64>().unwrap_or(0) }),
        "paced" => json!({ "retry_at": detail.parse::<u64>().unwrap_or(0) }),
        "group_full" => json!({ "leaf_cap": detail.parse::<u64>().unwrap_or(3000) }),
        "tier_unavailable" => json!({ "allowed": [1000] }),
        "not_member" => json!({ "group_id": detail }),
        "not_admin" => json!({ "required": "admin" }),
        "attachment_too_large" => json!({ "max_bytes": 16_777_216 }),
        "too_many_attachments" => json!({ "max": 10 }),
        _ => json!({ "detail": detail }),
    }
}

fn invalid(what: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: "InvalidArgument".to_owned(),
        message: what.to_owned(),
        body: Box::new(json!({ "field": what })),
    }
}

fn gid(body: &Value) -> Result<[u8; 32], SdkError> {
    parse_gid(req_str(body, "group_id")?)
}

fn opt_gid(body: &Value) -> Result<Option<[u8; 32]>, SdkError> {
    match opt_str(body, "group_id") {
        None => Ok(None),
        Some(text) => Ok(Some(parse_gid(text)?)),
    }
}

fn parse_gid(text: &str) -> Result<[u8; 32], SdkError> {
    if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (index, slot) in out.iter_mut().enumerate() {
            let start = index.saturating_mul(2);
            let pair =
                text.get(start..start.saturating_add(2)).ok_or_else(|| invalid("group_id"))?;
            *slot = u8::from_str_radix(pair, 16).map_err(|_| invalid("group_id"))?;
        }
        return Ok(out);
    }
    crate::mls::group::parse_id(text).map_err(|_| invalid("group_id"))
}

fn req_str<'a>(body: &'a Value, key: &str) -> Result<&'a str, SdkError> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| invalid(key))
}

fn req_id(body: &Value) -> Result<&str, SdkError> {
    req_str(body, "request_id")
}

fn opt_str<'a>(body: &'a Value, key: &str) -> Option<&'a str> {
    body.get(key).and_then(Value::as_str).filter(|text| !text.is_empty())
}

fn opt_u32(body: &Value, key: &str) -> Option<u32> {
    body.get(key).and_then(Value::as_u64).and_then(|value| u32::try_from(value).ok())
}

fn opt_u64(body: &Value, key: &str) -> Option<u64> {
    body.get(key).and_then(Value::as_u64)
}

fn req_u64(body: &Value, key: &str) -> Result<u64, SdkError> {
    opt_u64(body, key).ok_or_else(|| invalid(key))
}

fn id16(body: &Value, key: &str) -> Result<[u8; 16], SdkError> {
    crate::mls::group::parse_id16(req_str(body, key)?).map_err(|_| invalid(key))
}
