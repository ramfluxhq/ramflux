// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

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
    /// `rf group join --account --link` or `rf group join --account pending`.
    Join(GroupJoin),
    Requests(GroupRequests),
    Send(GroupSend),
    History(GroupHistory),
    Refresh(GroupRefresh),
    #[command(name = "mark_read")]
    MarkRead(GroupMarkRead),
    Message(GroupMessage),
    Leave(GroupScoped),
    Member(GroupMember),
    Owner(GroupOwner),
    /// Dissolve the group (owner only).
    Dissolve(GroupDissolve),
    Bans(GroupBans),
    Role(GroupRole),
    Settings(GroupSettings),
    #[command(name = "catch_up")]
    CatchUp(GroupCatchUp),
    Void(GroupVoid),
}

#[derive(Args)]
pub(crate) struct AccountOnly {
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) account: String,
}

#[derive(Args)]
pub(crate) struct GroupScoped {
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) group_id: String,
}

#[derive(Args)]
pub(crate) struct GroupCreate {
    #[arg(long, allow_hyphen_values = true)]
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
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) cursor: Option<String>,
    #[arg(long)]
    pub(crate) limit: Option<u32>,
}

#[derive(Args)]
pub(crate) struct GroupPage {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long, allow_hyphen_values = true)]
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
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) invite_id: String,
}

#[derive(Args)]
pub(crate) struct GroupJoin {
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) link: Option<String>,
    #[command(subcommand)]
    pub(crate) pending: Option<JoinPending>,
}

#[derive(Subcommand)]
pub(crate) enum JoinPending {
    #[command(name = "pending")]
    Pending,
    /// Cancel a pending join request: `rf group join --account A cancel --request-id R`.
    Cancel(JoinCancel),
}

#[derive(Args)]
pub(crate) struct JoinCancel {
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) request_id: String,
    /// Retry identity; a fresh one is generated when omitted.
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) operation_id: Option<String>,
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
    #[arg(long, allow_hyphen_values = true)]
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
    /// Generated `MediaRef` JSON for already sealed, locally owned group files.
    #[arg(long, requires = "operation_id", conflicts_with_all = ["prepare", "attach", "card_json"])]
    pub(crate) media: Option<String>,
    /// Stream this file through the shared attachment prepare pipeline.
    #[arg(long, requires = "operation_id", conflicts_with_all = ["media", "prepare", "card_json"])]
    pub(crate) attach: Vec<std::path::PathBuf>,
    #[arg(long, requires = "operation_id", conflicts_with_all = ["media", "attach", "card_json"], allow_hyphen_values = true)]
    pub(crate) prepare: Vec<String>,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) operation_id: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) reply_to: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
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
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) account: String,
    #[arg(long, allow_hyphen_values = true)]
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
    Edit(MessageEdit),
    React(MessageReact),
}

#[derive(Args)]
pub(crate) struct MessageDelete {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) post_id: String,
}

#[derive(Args)]
pub(crate) struct MessageEdit {
    #[command(flatten)]
    pub(crate) target: MessageDelete,
    #[arg(long)]
    pub(crate) text: String,
    #[arg(long)]
    pub(crate) expected_revision: u64,
}

#[derive(Args)]
pub(crate) struct MessageReact {
    #[command(flatten)]
    pub(crate) target: MessageDelete,
    #[arg(long)]
    pub(crate) token: String,
    #[arg(long, default_value_t = false)]
    pub(crate) remove: bool,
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
    Unban(MemberAnchor),
}

#[derive(Args)]
pub(crate) struct GroupOwner {
    #[command(subcommand)]
    pub(crate) action: OwnerAction,
}

#[derive(Subcommand)]
pub(crate) enum OwnerAction {
    Transfer(OwnerTransfer),
}

#[derive(Args)]
pub(crate) struct OwnerTransfer {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    /// Account anchor of the new owner (an active member).
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) to: String,
    /// Retry identity; a fresh one is generated when omitted.
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) operation_id: Option<String>,
}

#[derive(Args)]
pub(crate) struct GroupDissolve {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    /// Retry identity; a fresh one is generated when omitted.
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) operation_id: Option<String>,
}

#[derive(Args)]
pub(crate) struct GroupBans {
    #[command(subcommand)]
    pub(crate) action: BansAction,
}

#[derive(Subcommand)]
pub(crate) enum BansAction {
    List(GroupPage),
}

#[derive(Args)]
pub(crate) struct MemberAnchor {
    #[command(flatten)]
    pub(crate) group: GroupScoped,
    #[arg(long, allow_hyphen_values = true)]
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
    #[arg(long, allow_hyphen_values = true)]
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
