// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! `rf group` prints the bus JSON unchanged.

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
        bus.request_frame_structured(frame).await?
    } else {
        bus.request(Some(account), "group", method, body).await?
    };
    super::print_json(&response)?;
    Ok(())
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
