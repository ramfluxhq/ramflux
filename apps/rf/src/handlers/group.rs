// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! `rf group` prints the bus JSON unchanged.

use std::path::PathBuf;

use ramflux_sdk::LocalBusClient;
use serde_json::{Value, json};

use crate::RfError;
use crate::cli::{
    GroupAction, GroupAttachmentAction, GroupCatchUp, GroupCommand, GroupCreate, GroupHistory,
    GroupJoin, GroupList, GroupMarkRead, GroupPage, GroupRefresh, GroupScoped, GroupSend,
    GroupVoid, InviteAction, InviteCreate, InviteRevoke, MemberAction, MessageAction, RequestId,
    RequestsAction, RoleAction, SettingsAction,
};

pub(crate) async fn handle(socket: PathBuf, command: GroupCommand) -> Result<(), RfError> {
    let mut bus = LocalBusClient::connect(socket).await?;
    let (account, method, body) = body_of(command.action)?;
    super::print_json(&bus.request(Some(account), "group", method, body).await?)?;
    Ok(())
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
        GroupAction::Attachment(attachment) => attachment_body(attachment.action),
        GroupAction::Members(GroupPage { group, cursor, limit }) => {
            scoped(group, "group.members", json!({ "cursor": cursor, "limit": limit }))
        }
        GroupAction::Invite(invite) => match invite.action {
            InviteAction::Create(InviteCreate { group, max_uses, ttl_s }) => scoped(
                group,
                "group.invite.create",
                json!({ "max_uses": max_uses, "ttl_s": ttl_s }),
            ),
            InviteAction::Revoke(InviteRevoke { group, invite_id }) => {
                scoped(group, "group.invite.revoke", json!({ "invite_id": invite_id }))
            }
            InviteAction::List(group) => scoped(group, "group.invite.list", json!({})),
        },
        GroupAction::Join(GroupJoin { account, link, pending }) => {
            if pending.is_some() {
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
        GroupAction::Send(GroupSend { group, text, card_json, media, reply_to, mention }) => {
            let media = media.map(|text| serde_json::from_str::<Value>(&text)).transpose()?;
            scoped(
                group,
                "group.send",
                json!({ "text": text, "card_json": card_json, "media": media, "reply_to": reply_to, "mentions": mention }),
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
        GroupAction::Message(message) => match message.action {
            MessageAction::Delete(delete) => {
                scoped(delete.group, "group.message.delete", json!({ "post_id": delete.post_id }))
            }
        },
        GroupAction::Leave(scope) => scoped(scope, "group.leave", json!({})),
        GroupAction::Member(member) => match member.action {
            MemberAction::Remove(row) => {
                scoped(row.group, "group.member.remove", json!({ "anchor": row.anchor }))
            }
            MemberAction::Ban(row) => {
                scoped(row.group, "group.member.ban", json!({ "anchor": row.anchor }))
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
    })
}

fn attachment_body(action: GroupAttachmentAction) -> (String, &'static str, Value) {
    match action {
        GroupAttachmentAction::Get(row) => scoped(
            row.group,
            "group.attachment.get",
            json!({ "attachment_id": row.attachment_id, "offset": row.offset, "limit": row.limit }),
        ),
    }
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
