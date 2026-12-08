// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `rf group` preserves bus outcomes and adds local recovery guidance.

use std::path::PathBuf;

use ramflux_sdk::{LocalBusClient, LocalBusFrame};
use serde_json::{Value, json};

use crate::RfError;
use crate::cli::{
    BansAction, GroupAction, GroupCatchUp, GroupCommand, GroupCreate, GroupDissolve, GroupHistory,
    GroupJoin, GroupList, GroupMarkRead, GroupPage, GroupRefresh, GroupScoped, GroupSend,
    GroupVoid, InviteAction, InviteCreate, InviteRevoke, JoinCancel, JoinPending, MemberAction,
    MessageAction, OwnerAction, OwnerTransfer, RequestId, RequestsAction, RoleAction,
    SettingsAction,
};

pub(crate) async fn handle(socket: PathBuf, command: GroupCommand) -> Result<(), RfError> {
    let mut bus = LocalBusClient::connect(socket).await?;
    let action = match command.action {
        GroupAction::Send(send) if !send.attach.is_empty() => {
            return super::attachment::send_group(&mut bus, send).await;
        }
        other => other,
    };
    let operation = match &action {
        GroupAction::Send(send) => send.operation_id.clone(),
        GroupAction::Join(GroupJoin { pending: Some(JoinPending::Cancel(cancel)), .. }) => {
            cancel.operation_id.clone()
        }
        GroupAction::Owner(owner) => match &owner.action {
            OwnerAction::Transfer(transfer) => transfer.operation_id.clone(),
        },
        GroupAction::Dissolve(dissolve) => dissolve.operation_id.clone(),
        _ => None,
    };
    let (account, method, body) = body_of(action)?;
    // Join, join cancel, request decline and the authority commands are journaled by operation
    // id and bounded by a deadline in the daemon; the CLI has no flag for them, so each call
    // carries a fresh id and a deadline of its own.
    let operation = operation.or_else(|| keyed_operation(method));
    let response = if let Some(operation) = operation {
        let mut frame =
            LocalBusFrame::request("rf-group-send", Some(account), "group", method, body);
        if keyed(method) {
            frame.deadline_ms = Some(now_ms().saturating_add(KEYED_DEADLINE_MS));
        }
        frame.operation_id = Some(operation);
        bus.request_frame_structured(frame).await
    } else {
        bus.request_frame_structured(LocalBusFrame::request(
            "rf-group-read",
            Some(account),
            "group",
            method,
            body,
        ))
        .await
    };
    let mut response = response.inspect_err(explain_refusal)?;
    if let Some(guidance) = outcome_guidance(method, &response)
        && let Some(output) = response.as_object_mut()
    {
        output.insert("guidance".into(), guidance);
    }
    super::print_json(&response)?;
    // A refused post keeps its JSON on stdout and also fails the process.
    if let Some(reason) = post_refusal(method, &response) {
        return Err(RfError::Message(reason));
    }
    Ok(())
}

/// The commands whose success means a post was submitted to the group log.
fn submits_post(method: &str) -> bool {
    matches!(
        method,
        "group.send" | "group.message.edit" | "group.message.react" | "group.message.delete"
    )
}

/// A post the client or host refused (`rate_limited`, `failed`) fails the command. Sent,
/// deleted, reacted, durably queued and privacy-delayed posts are accepted.
fn post_refusal(method: &str, response: &Value) -> Option<String> {
    if !submits_post(method) {
        return None;
    }
    let detail = |key: &str| {
        response.pointer(&format!("/params/{key}")).and_then(Value::as_str).unwrap_or("unknown")
    };
    match response.get("state").and_then(Value::as_str)? {
        "rate_limited" => Some(format!("rate_limited: {} quota exhausted", detail("bucket"))),
        "failed" => Some(format!("failed: {}", detail("reason"))),
        _ => None,
    }
}

fn guidance(state: &str, next: &str, message: &str) -> Value {
    json!({"state":state,"next":next,"message":message})
}

fn outcome_guidance(method: &str, response: &Value) -> Option<Value> {
    let state = response.get("state").and_then(Value::as_str);
    match state {
        Some("pending") if method == "group.join" => Some(guidance(
            "joining",
            "group.join.pending",
            "Joining. If approval is required, a group administrator must approve this request; wait for Joined before sending.",
        )),
        Some("joined") if method == "group.join" => Some(guidance(
            "joined",
            "group.info",
            "Joined with this device. A fresh invitation does not restore your former role, owner authority or pre-join history.",
        )),
        Some("refused") => {
            response.get("reason").and_then(Value::as_str).and_then(refusal_guidance)
        }
        _ if method == "group.list"
            && response.get("groups").and_then(Value::as_array).is_some_and(Vec::is_empty) =>
        {
            Some(guidance(
                "no_local_groups",
                "group.join",
                "No groups on this device. After account recovery, ask a group administrator for a fresh invitation. Group keys are not included in content backups.",
            ))
        }
        _ => None,
    }
}

fn refusal_guidance(code: &str) -> Option<Value> {
    let (state, next, message) = match code {
        "NetworkingPending" | "networking_pending" => (
            "authorization_or_connection_pending",
            "account.status",
            "Check account status. After a fresh content restore, explicitly recover account authority; otherwise wait for networking to connect. Recovery revokes all old active devices.",
        ),
        "not_member" => (
            "invitation_required",
            "group.join",
            "This device has no active group membership. Ask a group administrator for a fresh invitation; account recovery does not restore group keys.",
        ),
        "not_owner" | "owner_device_unavailable" => (
            "owner_authority_required",
            "group.info",
            "This action needs the designated owner's authority. Other administrators cannot take ownership. If that authority is lost, create a replacement group with the members' consent.",
        ),
        "owner_protected" => (
            "owner_protected",
            "group.owner.transfer",
            "The designated owner cannot be removed. Transfer ownership from its authorized device first. If owner authority is lost, recreate the group with the members' consent.",
        ),
        "banned" => (
            "banned",
            "group.member.unban",
            "A group administrator must unban this account before a fresh invitation can work.",
        ),
        "group_full" | "leaf_cap" => (
            "group_full",
            "group.members",
            "A group administrator must free capacity before this device can join.",
        ),
        "invite_expired" | "invite_invalid" | "link_invalid" => (
            "invitation_invalid",
            "group.invite.create",
            "Ask a group administrator for a fresh invitation.",
        ),
        _ => return None,
    };
    Some(guidance(state, next, message))
}

fn explain_refusal(error: &ramflux_sdk::SdkError) {
    let code = match error {
        ramflux_sdk::SdkError::LocalBusRefused { code, .. } => code.as_str(),
        ramflux_sdk::SdkError::Mls { code, .. } => code,
        ramflux_sdk::SdkError::NetworkingPending => "NetworkingPending",
        _ => return,
    };
    if let Some(value) = refusal_guidance(code)
        && let Some(message) = value.get("message").and_then(Value::as_str)
    {
        eprintln!("Group guidance: {message}");
    }
}

/// Deadline of a keyed group command from the moment the CLI builds the frame; the daemon accepts at most 30 s.
const KEYED_DEADLINE_MS: u64 = 25_000;

fn keyed(method: &str) -> bool {
    matches!(
        method,
        "group.join"
            | "group.join.cancel"
            | "group.requests.decline"
            | "group.role.set"
            | "group.owner.transfer"
            | "group.dissolve"
    )
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| u64::try_from(time.as_millis()).unwrap_or(u64::MAX))
}

/// Unique per invocation: wall-clock nanoseconds plus the process id.
fn keyed_operation(method: &str) -> Option<String> {
    keyed(method).then(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |time| time.as_nanos());
        format!("rf-{method}-{nanos}-{}", std::process::id())
    })
}

fn body_of(action: GroupAction) -> Result<(String, &'static str, Value), RfError> {
    Ok(match action {
        GroupAction::Create(GroupCreate { account, name, tier, approval }) => {
            (account, "group.create", json!({ "name": name, "tier": tier, "approval": approval }))
        }
        GroupAction::List(GroupList { account, cursor, limit }) => {
            (account, "group.list", json!({ "cursor": cursor, "limit": limit }))
        }
        GroupAction::Info(scope) => scoped(scope, "group.info", json!({})),
        GroupAction::Members(GroupPage { group, cursor, limit }) => {
            scoped(group, "group.members", json!({ "cursor": cursor, "limit": limit }))
        }
        GroupAction::Invite(invite) => invite_body(invite.action),
        GroupAction::Join(GroupJoin { account, link, pending }) => {
            if let Some(JoinPending::Cancel(JoinCancel { request_id, .. })) = pending {
                (account, "group.join.cancel", json!({ "request_id": request_id }))
            } else if pending.is_some() {
                (account, "group.join.pending", json!({}))
            } else {
                let link =
                    link.ok_or_else(|| RfError::Message("group join needs --link".to_owned()))?;
                (account, "group.join", json!({ "link": link }))
            }
        }
        GroupAction::Requests(requests) => match requests.action {
            RequestsAction::List(GroupPage { group, cursor, limit }) => {
                scoped(group, "group.requests.list", json!({ "cursor": cursor, "limit": limit }))
            }
            RequestsAction::Approve(RequestId { group, request_id }) => {
                scoped(group, "group.requests.approve", json!({ "request_id": request_id }))
            }
            RequestsAction::Decline(RequestId { group, request_id }) => {
                scoped(group, "group.requests.decline", json!({ "request_id": request_id }))
            }
        },
        GroupAction::Send(GroupSend {
            group,
            text,
            card_json,
            media,
            reply_to,
            mention,
            prepare,
            ..
        }) => {
            let media = media.map(|text| serde_json::from_str::<Value>(&text)).transpose()?;
            scoped(
                group,
                "group.send",
                json!({ "text": text, "card_json": card_json, "media": media,
                    "prepares": (!prepare.is_empty()).then(|| prepare.iter().map(|id| json!({"prepare_id":id})).collect::<Vec<_>>()),
                    "reply_to": reply_to, "mentions": mention }),
            )
        }
        GroupAction::History(GroupHistory { group, after_log_seq, before_log_seq, limit }) => {
            scoped(
                group,
                "group.history",
                json!({ "after_log_seq": after_log_seq, "before_log_seq": before_log_seq, "limit": limit }),
            )
        }
        GroupAction::Refresh(GroupRefresh { account, group_id }) => {
            (account, "group.refresh", json!({ "group_id": group_id }))
        }
        GroupAction::MarkRead(GroupMarkRead { group, log_seq }) => {
            scoped(group, "group.mark_read", json!({ "log_seq": log_seq }))
        }
        GroupAction::Message(message) => message_body(message.action),
        other => admin_body(other)?,
    })
}

/// Membership and control subcommands (everything after the read and send commands).
fn admin_body(action: GroupAction) -> Result<(String, &'static str, Value), RfError> {
    Ok(match action {
        GroupAction::Leave(scope) => scoped(scope, "group.leave", json!({})),
        GroupAction::Member(member) => match member.action {
            MemberAction::Remove(row) => {
                scoped(row.group, "group.member.remove", json!({ "anchor": row.anchor }))
            }
            MemberAction::Ban(row) => {
                scoped(row.group, "group.member.ban", json!({ "anchor": row.anchor }))
            }
            MemberAction::Unban(row) => {
                scoped(row.group, "group.member.unban", json!({ "anchor": row.anchor }))
            }
        },
        GroupAction::Owner(owner) => match owner.action {
            OwnerAction::Transfer(OwnerTransfer { group, to, .. }) => {
                scoped(group, "group.owner.transfer", json!({ "to": to }))
            }
        },
        GroupAction::Dissolve(GroupDissolve { group, .. }) => {
            scoped(group, "group.dissolve", json!({}))
        }
        GroupAction::Bans(bans) => match bans.action {
            BansAction::List(GroupPage { group, cursor, limit }) => {
                scoped(group, "group.bans.list", json!({ "cursor": cursor, "limit": limit }))
            }
        },
        GroupAction::Role(role) => match role.action {
            RoleAction::Set(row) => scoped(
                row.group,
                "group.role.set",
                json!({ "anchor": row.anchor, "role": row.role }),
            ),
        },
        GroupAction::Settings(settings) => match settings.action {
            SettingsAction::Set(row) => scoped(
                row.group,
                "group.settings.set",
                json!({ "name": row.name, "approval": row.approval, "push": row.push }),
            ),
        },
        GroupAction::CatchUp(GroupCatchUp { group, skip }) => {
            scoped(group, "group.catch_up", json!({ "skip": skip }))
        }
        GroupAction::Void(GroupVoid { group, log_seq }) => {
            scoped(group, "group.void", json!({ "log_seq": log_seq }))
        }
        _ => return Err(RfError::Message("not a group control command".to_owned())),
    })
}

fn scoped(
    group: GroupScoped,
    method: &'static str,
    mut extra: Value,
) -> (String, &'static str, Value) {
    if let Some(object) = extra.as_object_mut() {
        object.insert("group_id".to_owned(), json!(group.group_id));
    }
    (group.account, method, extra)
}

fn invite_body(action: InviteAction) -> (String, &'static str, Value) {
    match action {
        InviteAction::Create(InviteCreate { group, max_uses, ttl_s }) => {
            scoped(group, "group.invite.create", json!({ "max_uses": max_uses, "ttl_s": ttl_s }))
        }
        InviteAction::Revoke(InviteRevoke { group, invite_id }) => {
            scoped(group, "group.invite.revoke", json!({ "invite_id": invite_id }))
        }
        InviteAction::List(group) => scoped(group, "group.invite.list", json!({})),
    }
}

fn message_body(action: MessageAction) -> (String, &'static str, Value) {
    match action {
        MessageAction::React(react) => scoped(
            react.target.group,
            "group.message.react",
            json!({"post_id":react.target.post_id,"token":react.token,"remove":react.remove}),
        ),
        MessageAction::Edit(edit) => scoped(
            edit.target.group,
            "group.message.edit",
            json!({"post_id":edit.target.post_id,"text":edit.text,"expected_revision":edit.expected_revision}),
        ),
        MessageAction::Delete(delete) => {
            scoped(delete.group, "group.message.delete", json!({ "post_id": delete.post_id }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::post_refusal;
    use serde_json::json;

    #[test]
    fn refused_posts_fail_the_command() {
        let limited = json!({"post_id": "p1", "state": "rate_limited",
            "params": {"bucket": "post", "limit": 20, "remaining": 0, "first_day": 20}});
        let failed =
            json!({"post_id": "p1", "state": "failed", "params": {"reason": "not_member"}});
        for method in
            ["group.send", "group.message.edit", "group.message.react", "group.message.delete"]
        {
            assert_eq!(
                post_refusal(method, &limited).as_deref(),
                Some("rate_limited: post quota exhausted"),
                "a quota refusal of {method} must fail the command"
            );
            assert_eq!(
                post_refusal(method, &failed).as_deref(),
                Some("failed: not_member"),
                "a failed post of {method} must fail the command"
            );
        }
    }

    #[test]
    fn accepted_and_queued_posts_pass() {
        let accepted = [
            json!({"post_id": "p1", "state": "sent", "params": {"log_seq": 14}}),
            json!({"post_id": "p1", "state": "queued", "params": {"reason": "catching_up"}}),
            json!({"post_id": "p1", "state": "delayed_privacy",
                "params": {"send_after": 1, "delay_s": 3}}),
            json!({"post_id": "p1", "state": "deleted", "log_seq": 15}),
            json!({"post_id": "p1", "state": "reacted", "changed": false}),
        ];
        for response in &accepted {
            assert!(
                post_refusal("group.send", response).is_none(),
                "an accepted or queued post must exit 0: {response}"
            );
        }
    }

    #[test]
    fn non_post_commands_keep_their_exit_code() {
        let refused = json!({"state": "failed", "params": {"reason": "x"}});
        assert!(
            post_refusal("group.info", &refused).is_none(),
            "only post submissions are judged by their state"
        );
    }
}
