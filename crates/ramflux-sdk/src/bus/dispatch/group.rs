// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `group.*` local-bus methods. The engine owns the bytes; this file maps JSON.

use serde_json::{Value, json};

use crate::bus::state::LocalBusConnectionState;
use crate::mls::group::{GroupEngine, JoinOutcome};
use crate::prelude::*;
use crate::push_keyset::unix_millis_now;

pub(crate) async fn dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    _connection: &mut LocalBusConnectionState,
) -> Result<LocalBusDispatchResult, SdkError> {
    if matches!(
        request.method.as_str(),
        "group.archive" | "group.hide" | "group.pin" | "group.purge"
    ) {
        return Box::pin(super::conversation_controls::dispatch(request, state)).await;
    }
    let account_id = request_account_id(request)?.to_owned();
    let now_ms = unix_millis_now().ok_or_else(|| invalid("clock"))?;
    let started = std::time::Instant::now();
    let command_end = super::super::command_admission::current_deadline();
    let request_end = request.deadline_ms.and_then(|end| {
        tokio::time::Instant::now()
            .checked_add(std::time::Duration::from_millis(end.saturating_sub(now_ms)))
    });
    let deadline = match (command_end, request_end) {
        (Some(command), Some(request)) => Some(command.min(request)),
        (command, request) => command.or(request),
    };
    let body = crate::mls::group::transport_cause::scope(&request.method, deadline, async {
        Box::pin(drive(request, state, &account_id, now_ms)).await.map_err(|error| {
            crate::mls::group::transport_cause::before_normalization(
                &request.method,
                started,
                &error,
            );
            bus_error(error)
        })
    })
    .await?;
    Ok(local_bus_ok(body))
}

pub(crate) fn read_group(
    client: &RamfluxClient,
    request: &LocalBusFrame,
) -> Result<Value, SdkError> {
    let now_ms = unix_millis_now().ok_or_else(|| invalid("clock"))?;
    let started = std::time::Instant::now();
    read_group_inner(client, request, now_ms).map_err(|error| {
        crate::mls::group::transport_cause::before_normalization(&request.method, started, &error);
        bus_error(error)
    })
}

fn read_group_inner(
    client: &RamfluxClient,
    request: &LocalBusFrame,
    now_ms: u64,
) -> Result<Value, SdkError> {
    let mut runtime_slot = None;
    let runtime = client.mls_runtime(&mut runtime_slot)?;
    let engine = GroupEngine::new(client, runtime);
    let body = &request.body;
    match request.method.as_str() {
        "group.list" => engine.list_json(opt_str(body, "cursor"), opt_u32(body, "limit"), now_ms),
        "group.info" => engine.info_json(&gid(body)?, now_ms),
        "group.members" => {
            engine.members_json(&gid(body)?, opt_str(body, "cursor"), opt_u32(body, "limit"))
        }
        "group.invite.list" => engine.invites_json(&gid(body)?),
        "group.join.pending" => engine.pending_json(),
        "group.bans.list" => {
            engine.bans_json(&gid(body)?, opt_str(body, "cursor"), opt_u32(body, "limit"))
        }
        "group.history" => engine.history_json(
            &gid(body)?,
            opt_u64(body, "after_log_seq"),
            opt_u64(body, "before_log_seq"),
            opt_u32(body, "limit"),
        ),
        method => Err(SdkError::LocalBus(format!("unsupported group reader request: {method}"))),
    }
}

pub(in crate::bus) fn queue_media_page_hint(
    account: &LocalBusAccountState,
    body: &Value,
) -> Result<(), SdkError> {
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let group = gid(body)?;
    let engine = GroupEngine::new(&account.client, runtime);
    if engine.media_group_gate(&group).is_ok() {
        engine.queue_media_page(
            &group,
            opt_u64(body, "after_log_seq"),
            opt_u64(body, "before_log_seq"),
            opt_u32(body, "limit"),
        )?;
    }
    Ok(())
}

async fn drive(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
    now_ms: u64,
) -> Result<Value, SdkError> {
    let account = local_bus_account_mut(state, account_id)?;
    let network = super::super::method_table::classify(&request.method).is_some_and(|method| {
        method.class == super::super::method_table::MethodClass::NeedsNetwork
    });
    if request.method == "group.message.delete" {
        let mut slot = None;
        let runtime = account.client.mls_runtime(&mut slot)?;
        let engine = GroupEngine::new(&account.client, runtime);
        let group = gid(&request.body)?;
        let post = req_str(&request.body, "post_id")?;
        engine.authorize_media_delete(&group, post, now_ms).await?;
        crate::attachment_send::group_journal::request_delete(
            &account.client,
            &crate::mls::group::b64_id(&group),
            post,
        )?;
        crate::attachment_send::fence_group_post(&group, &crate::mls::group::parse_id16(post)?);
        engine.fence_media_post(&group, post)?;
    }
    if network
        && !matches!(request.method.as_str(), "group.avatar.set" | "group.avatar.clear")
        && let Err(error) = crate::attachment_send::group_cleanup::sweep(account).await
    {
        tracing::warn!(%error, "group attachment cleanup deferred");
    }
    if super::super::publication_wait::carries_group_media(request) {
        return Box::pin(super::group_media::send(account, request, now_ms)).await;
    }
    if request.method == "group.history" {
        let mut slot = None;
        let runtime = account.client.mls_runtime(&mut slot)?;
        let group = gid(&request.body)?;
        let engine = GroupEngine::new(&account.client, runtime);
        if engine.media_group_gate(&group).is_ok() {
            engine.queue_media_page(
                &group,
                opt_u64(&request.body, "after_log_seq"),
                opt_u64(&request.body, "before_log_seq"),
                opt_u32(&request.body, "limit"),
            )?;
        }
    }
    let config = account.gateway_config.clone();
    // `LocalBusAccountState.mls` exists only in `itest-mls-debug` builds. Production opens a
    // stack slot; the group state itself lives in the account MLS store.
    let mut runtime_slot = None;
    let runtime = account.client.mls_runtime(&mut runtime_slot)?;
    let engine = GroupEngine::new(&account.client, runtime);
    let result = Box::pin(invoke(&engine, request, &config, now_ms)).await;
    crate::mls::group::journal_events(&account.client, &engine.take_events())?;
    if let Some(group) = opt_gid(&request.body)?
        && engine.media_group_gate(&group).is_err()
    {
        crate::attachment_send::fence_group(&group);
        crate::attachment_send::group_journal::fence_group(&account.client, &group)?;
        crate::mls::group::clear_deferred_read_sync(&account.client, &group)?;
        crate::client::voice_played::clear_deferred_group(&account.client, &group)?;
        if network && let Err(error) = crate::attachment_send::group_cleanup::sweep(account).await {
            tracing::warn!(%error, "group attachment cleanup deferred");
        }
    }
    if request.method == "group.refresh"
        && let Ok(body) = &result
        && let Some(groups) = body.get("groups").and_then(Value::as_array)
    {
        for row in groups {
            if row
                .pointer("/readiness/reasons")
                .and_then(Value::as_array)
                .is_some_and(|reasons| reasons.iter().any(|reason| reason == "snapshot_pending"))
            {
                continue;
            }
            if let Some(id) = row.get("group_id").and_then(Value::as_str) {
                let gid = parse_gid(id)?;
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    crate::attachment_send::group_import::hydrate(account, &gid, now_ms),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        tracing::debug!(%error, group_id = id, "foreground group media hydrate deferred");
                    }
                    Err(_) => {
                        tracing::debug!(
                            group_id = id,
                            "foreground group media hydrate budget elapsed; background poll continues"
                        );
                    }
                }
            }
        }
    }
    result
}

async fn invoke(
    engine: &GroupEngine<'_>,
    request: &LocalBusFrame,
    config: &crate::gateway::GatewaySessionConfig,
    now_ms: u64,
) -> Result<Value, SdkError> {
    let body = &request.body;
    let method = request.method.as_str();
    Ok(match method {
        "group.create" => create(engine, body, now_ms).await?,
        "group.list" => {
            engine.list_json(opt_str(body, "cursor"), opt_u32(body, "limit"), now_ms)?
        }
        "group.info" => engine.info_json(&gid(body)?, now_ms)?,
        "group.avatar.get" => engine.avatar_get_json(&gid(body)?)?,
        "group.avatar.set" | "group.avatar.clear" => {
            engine
                .avatar_change_json(
                    &gid(body)?,
                    if method == "group.avatar.set" { Some(req_str(body, "image")?) } else { None },
                    now_ms,
                )
                .await?
        }
        "group.members" => {
            engine.members_json(&gid(body)?, opt_str(body, "cursor"), opt_u32(body, "limit"))?
        }
        "group.invite.create" => invite_create(engine, body, now_ms).await?,
        "group.invite.revoke" => {
            engine.invite_revoke(&gid(body)?, &id16(body, "invite_id")?, now_ms).await?;
            json!({ "state": "revoked" })
        }
        "group.invite.list" => engine.invites_json(&gid(body)?)?,
        "group.join" => join_json(engine, request, now_ms).await?,
        "group.join.pending" => engine.pending_json()?,
        "group.requests.list" => {
            engine
                .requests_json(&gid(body)?, opt_str(body, "cursor"), opt_u32(body, "limit"), now_ms)
                .await?
        }
        "group.bans.list" => {
            engine.bans_json(&gid(body)?, opt_str(body, "cursor"), opt_u32(body, "limit"))?
        }
        "group.requests.approve" => {
            let seq = engine.approve(&gid(body)?, req_id(body)?, now_ms).await?;
            json!({ "state": if seq == 0 { "pending" } else { "committed" }, "log_seq": seq })
        }
        "group.requests.decline" | "group.join.cancel" => {
            private_join(engine, request, now_ms).await?
        }
        "group.send" => {
            engine.send_json(&gid(body)?, body, request.operation_id.as_deref(), now_ms).await?
        }
        "group.history" => engine.history_json(
            &gid(body)?,
            opt_u64(body, "after_log_seq"),
            opt_u64(body, "before_log_seq"),
            opt_u32(body, "limit"),
        )?,
        "group.refresh" => Box::pin(engine.refresh_json(opt_gid(body)?, now_ms)).await?,
        "group.mark_read" => engine.mark_read_json(&gid(body)?, req_u64(body, "log_seq")?)?,
        "group.voice_played" => {
            crate::client::voice_played::dispatch_group_voice_played(engine, body)?
        }
        "group.message.edit" => engine.edit_json(&gid(body)?, body, now_ms).await?,
        "group.message.react" => engine.react_json(&gid(body)?, body, now_ms).await?,
        "group.message.delete" => {
            engine.delete_json(&gid(body)?, req_str(body, "post_id")?, now_ms).await?
        }
        "group.leave" => {
            engine.leave(&gid(body)?, now_ms).await?;
            json!({ "state": "left" })
        }
        "group.member.remove" | "group.member.ban" => {
            member_remove_or_ban(engine, request, now_ms).await?
        }
        "group.member.unban" => {
            engine.unban_json(&gid(body)?, req_str(body, "anchor")?, now_ms).await?
        }
        "group.role.set" | "group.owner.transfer" | "group.dissolve" => {
            authority_dispatch(engine, request, now_ms).await?
        }
        "group.settings.set" => engine.settings_json(&gid(body)?, body, config, now_ms).await?,
        "group.catch_up" => {
            let skip = body.get("skip").and_then(Value::as_bool).unwrap_or(false);
            engine.catch_up_json(&gid(body)?, skip, now_ms).await?
        }
        "group.void" => {
            let epoch = engine.void_head(&gid(body)?, req_u64(body, "log_seq")?).await?;
            json!({ "state": "voided", "epoch": epoch })
        }
        _ => return Err(SdkError::LocalBus(format!("unsupported local bus method: {method}"))),
    })
}

async fn member_remove_or_ban(
    engine: &GroupEngine<'_>,
    request: &LocalBusFrame,
    now_ms: u64,
) -> Result<Value, SdkError> {
    let body = &request.body;
    let ban = request.method == "group.member.ban";
    let key =
        if ban { None } else { super::super::mutation_intent::MutationIntent::new(request)?.key };
    Ok(committed(engine.remove(&gid(body)?, req_str(body, "anchor")?, ban, now_ms, key).await?))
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
    let description = match body.get("description") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.as_str()),
        Some(_) => {
            return Err(SdkError::Mls {
                code: "bad_request",
                detail: "invalid group description".to_owned(),
            });
        }
    };
    let approval = body.get("approval").and_then(Value::as_bool).unwrap_or(false);
    engine.create_json(name, description, approval, now_ms).await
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

async fn join_json(
    engine: &GroupEngine<'_>,
    request: &LocalBusFrame,
    now_ms: u64,
) -> Result<Value, SdkError> {
    let body = &request.body;
    if body.as_object().is_none_or(|body| body.keys().any(|k| k != "link")) {
        return Err(invalid("join input fields"));
    }
    let operation =
        request.operation_id.as_deref().ok_or_else(|| invalid("operation_id required"))?;
    let deadline = request.deadline_ms.ok_or_else(|| invalid("deadline_ms required"))?;
    let link = normalize_link(req_str(body, "link")?)?;
    let outcome = engine.join_invite_keyed(&link, operation, deadline, now_ms).await?;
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

pub(crate) fn bus_error(error: SdkError) -> SdkError {
    match error {
        SdkError::Mls { code, detail } => refused_mls(code, &detail),
        other if crate::mls::group::session::is_host_unreachable(&other) => {
            let details = match crate::mls::group::session::unreachable_retry_s(&other) {
                Some(secs) => json!({ "retry_after_s": secs }),
                None => json!({}),
            };
            SdkError::LocalBusRefused {
                code: "host_unreachable".to_owned(),
                message: "host unreachable".to_owned(),
                body: Box::new(json!({ "reason_code": "host_unreachable", "details": details })),
            }
        }
        other => other,
    }
}

fn refused_mls(code: &str, detail: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: code.to_owned(),
        message: if detail.is_empty() { code.to_owned() } else { detail.to_owned() },
        body: Box::new(error_body(code, detail)),
    }
}

/// Group business refusal. Parameters live only under `details`.
fn error_body(code: &str, detail: &str) -> Value {
    let details = match code {
        "not_ready" | "policy_not_ready" | "catch_up_running" => {
            json!({"detail":detail,"retryable":true,"retry_after_s":2})
        }
        "void_not_head" => u64_field(detail, "head_log_seq"),
        "paced" => u64_field(detail, "retry_at"),
        "delayed_privacy" => {
            let mut value = u64_field(detail, "send_after");
            if let Some(fields) = value.as_object_mut() {
                fields.insert("retryable".to_owned(), json!(true));
            }
            value
        }
        "queued" => json!({"detail":detail,"retryable":true}),
        "group_full" => u64_field(detail, "leaf_cap"),
        "tier_unavailable" => json!({ "allowed": [1000] }),
        "not_member" => json!({ "group_id": detail }),
        "request_decided" => json!({"state":detail}),
        "not_owner" => json!({"required":"owner"}),
        "authority_conflict" if !detail.is_empty() && detail != "authority_conflict" => {
            json!({"current_owner":detail})
        }
        "group_dissolved" => match detail.rsplit_once(':') {
            Some((group, sequence)) => match sequence.parse::<u64>() {
                Ok(seq) => json!({"group_id":group,"log_seq":seq}),
                Err(_) => json!({}),
            },
            None => json!({}),
        },
        "not_admin" => match detail {
            "admin" | "owner" => json!({ "required": detail }),
            _ => json!({}),
        },
        "avatar_too_large" => json!({"max_bytes": 40960}),
        "attachment_too_large" => json!({ "max_bytes": 4_294_967_296_u64 }),
        "too_many_attachments" => json!({ "max": 16 }),
        "too_many_devices" => json!({"max":ramflux_crypto::large_group::MAX_REMOVED}),
        "rejoin_needed" => json!({ "reason": detail }),
        "too_large" => u64_field(detail, "max_bytes"),
        "rate_limited" => rate_limited_details(detail),
        "unknown_invite" | "banned" => json!({}),
        _ if detail.is_empty() => json!({}),
        _ => json!({ "detail": detail }),
    };
    json!({ "reason_code": code, "details": details })
}

fn u64_field(detail: &str, key: &str) -> Value {
    let Ok(value) = detail.parse::<u64>() else {
        return json!({});
    };
    let mut details = serde_json::Map::new();
    details.insert(key.to_owned(), Value::from(value));
    Value::Object(details)
}

fn rate_limited_details(detail: &str) -> Value {
    let mut parts = detail.split(':');
    let bucket = parts.next().filter(|text| !text.is_empty());
    let secs = parts.next().and_then(|text| text.parse::<u64>().ok());
    match (bucket, secs) {
        (Some(bucket), Some(secs)) => json!({ "bucket": bucket, "retry_after_s": secs }),
        (Some(bucket), None) => json!({ "bucket": bucket }),
        _ => json!({}),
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

async fn private_join(
    engine: &crate::mls::group::GroupEngine<'_>,
    request: &LocalBusFrame,
    now: u64,
) -> Result<Value, SdkError> {
    let operation =
        request.operation_id.as_deref().ok_or_else(|| invalid("operation_id required"))?;
    let deadline = request.deadline_ms.ok_or_else(|| invalid("deadline_ms required"))?;
    let body = &request.body;
    let cancel = request.method == "group.join.cancel";
    let object = body.as_object().ok_or_else(|| invalid("join decision body"))?;
    if object.keys().any(|k| k != "request_id" && (cancel || k != "group_id")) {
        return Err(invalid("unknown join decision input field"));
    }
    if cancel {
        engine.cancel_join(req_id(body)?, operation, deadline, now).await
    } else {
        engine.decline_request(&gid(body)?, req_id(body)?, operation, deadline, now).await
    }
}
async fn authority_dispatch(
    engine: &crate::mls::group::GroupEngine<'_>,
    request: &LocalBusFrame,
    now: u64,
) -> Result<Value, SdkError> {
    let operation =
        request.operation_id.as_deref().ok_or_else(|| invalid("operation_id required"))?;
    let deadline = request.deadline_ms.ok_or_else(|| invalid("deadline_ms required"))?;
    engine.authority_command(&request.method, &request.body, operation, deadline, now).await
}
