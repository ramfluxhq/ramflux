// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! `rf group` — one subcommand per `group.*` method. The handler prints bus JSON.

use clap::{Args, Subcommand};

#[derive(Args)]
pub(crate) struct GroupCommand {
    #[command(subcommand)]
    pub(crate) action: GroupAction,
}

#[derive(Subcommand)]
pub(crate) enum GroupAction {
    Create(GroupCreate),
    List(GroupList),
    Info(GroupScoped),
    Members(GroupPage),
    Invite(GroupInvite),
    /// `rf group join --account --link` or `rf group join pending --account`.
    Join(GroupJoin),
    Requests(GroupRequests),
    Send(GroupSend),
    History(GroupHistory),
    Attachment(GroupAttachment),
    Refresh(GroupRefresh),
    #[command(name = "mark_read")]
    MarkRead(GroupMarkRead),
    Message(GroupMessage),
    Leave(GroupScoped),
    Member(GroupMember),
    Role(GroupRole),
    Settings(GroupSettings),
    #[command(name = "catch_up")]
    CatchUp(GroupCatchUp),
    Void(GroupVoid),
}

#[derive(Args)]
pub(crate) struct AccountOnly {
    #[arg(long)]
    pub(crate) account: String,
}

#[derive(Args)]
pub(crate) struct GroupScoped {
    #[arg(long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) group_id: String,
}

#[derive(Args)]
pub(crate) struct GroupCreate {
    #[arg(long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) name: String,
    #[arg(long, default_value_t = 1000)]
    pub(crate) tier: u64,
    #[arg(long, default_value_t = false)]
    pub(crate) approval: bool,
}

#[derive(Args)]
pub(crate) struct GroupList {
    #[arg(long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) cursor: Option<String>,
    #[arg(long)]
    pub(crate) limit: Option<u32>,
}

#[derive(Args)]
pub(crate) struct GroupPage {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) cursor: Option<String>,
    #[arg(long)]
    pub(crate) limit: Option<u32>,
}

#[derive(Args)]
pub(crate) struct GroupInvite {
    #[command(subcommand)]
    pub(crate) action: InviteAction,
}

#[derive(Subcommand)]
pub(crate) enum InviteAction {
    Create(InviteCreate),
    Revoke(InviteRevoke),
    List(GroupScoped),
}

#[derive(Args)]
pub(crate) struct InviteCreate {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) max_uses: Option<u32>,
    #[arg(long)]
    pub(crate) ttl_s: Option<u64>,
}

#[derive(Args)]
pub(crate) struct InviteRevoke {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) invite_id: String,
}

#[derive(Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct GroupJoin {
    #[arg(long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) link: Option<String>,
    #[command(subcommand)]
    pub(crate) pending: Option<JoinPending>,
}

#[derive(Subcommand)]
pub(crate) enum JoinPending {
    #[command(name = "pending")]
    Pending,
}

#[derive(Args)]
pub(crate) struct GroupRequests {
    #[command(subcommand)]
    pub(crate) action: RequestsAction,
}

#[derive(Subcommand)]
pub(crate) enum RequestsAction {
    List(GroupPage),
    Approve(RequestId),
    Decline(RequestId),
}

#[derive(Args)]
pub(crate) struct RequestId {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) request_id: String,
}

#[derive(Args)]
pub(crate) struct GroupSend {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) text: Option<String>,
    #[arg(long)]
    pub(crate) card_json: Option<String>,
    /// JSON array. Each item is `{data, name?, mime?}` with base64url bytes.
    #[arg(long)]
    pub(crate) media: Option<String>,
    #[arg(long)]
    pub(crate) reply_to: Option<String>,
    #[arg(long)]
    pub(crate) mention: Vec<String>,
}

#[derive(Args)]
pub(crate) struct GroupHistory {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) after_log_seq: Option<u64>,
    #[arg(long)]
    pub(crate) before_log_seq: Option<u64>,
    #[arg(long)]
    pub(crate) limit: Option<u32>,
}

#[derive(Args)]
pub(crate) struct GroupRefresh {
    #[arg(long)]
    pub(crate) account: String,
    #[arg(long)]
    pub(crate) group_id: Option<String>,
}

#[derive(Args)]
pub(crate) struct GroupMarkRead {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) log_seq: u64,
}

#[derive(Args)]
pub(crate) struct GroupMessage {
    #[command(subcommand)]
    pub(crate) action: MessageAction,
}

#[derive(Subcommand)]
pub(crate) enum MessageAction {
    Delete(MessageDelete),
}

#[derive(Args)]
pub(crate) struct MessageDelete {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) post_id: String,
}

#[derive(Args)]
pub(crate) struct GroupMember {
    #[command(subcommand)]
    pub(crate) action: MemberAction,
}

#[derive(Subcommand)]
pub(crate) enum MemberAction {
    Remove(MemberAnchor),
    Ban(MemberAnchor),
}

#[derive(Args)]
pub(crate) struct MemberAnchor {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) anchor: String,
}

#[derive(Args)]
pub(crate) struct GroupRole {
    #[command(subcommand)]
    pub(crate) action: RoleAction,
}

#[derive(Subcommand)]
pub(crate) enum RoleAction {
    Set(RoleSet),
}

#[derive(Args)]
pub(crate) struct RoleSet {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) anchor: String,
    #[arg(long)]
    pub(crate) role: String,
}

#[derive(Args)]
pub(crate) struct GroupSettings {
    #[command(subcommand)]
    pub(crate) action: SettingsAction,
}

#[derive(Subcommand)]
pub(crate) enum SettingsAction {
    Set(SettingsSet),
}

#[derive(Args)]
pub(crate) struct SettingsSet {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) name: Option<String>,
    #[arg(long)]
    pub(crate) approval: Option<bool>,
    #[arg(long)]
    pub(crate) push: Option<String>,
}

#[derive(Args)]
pub(crate) struct GroupCatchUp {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long, default_value_t = false)]
    pub(crate) skip: bool,
}

#[derive(Args)]
pub(crate) struct GroupVoid {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) log_seq: u64,
}

#[derive(Args)]
pub(crate) struct GroupAttachment {
    #[command(subcommand)]
    pub(crate) action: GroupAttachmentAction,
}

#[derive(Subcommand)]
pub(crate) enum GroupAttachmentAction {
    Get(GroupAttachmentGet),
}

#[derive(Args)]
pub(crate) struct GroupAttachmentGet {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long)]
    pub(crate) attachment_id: String,
    #[arg(long, default_value_t = 0)]
    pub(crate) offset: u64,
    #[arg(long, default_value_t = 524288)]
    pub(crate) limit: u32,
}
