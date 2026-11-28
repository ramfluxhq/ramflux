// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Home-committed reach and scoped reply permissions on authenticated owner sessions.
use super::{Result, directory, home::HomeService, refuse};
use ramflux_protocol::{
    custody::{DeviceSet, Envelope},
    home_migration::ResolveResult,
    username_directory as w,
};

impl HomeService {
    pub(super) fn execute_reach(
        &self,
        root: &str,
        authority: &Envelope<DeviceSet>,
        history: &ResolveResult,
        action: w::NativeUsernameAction,
    ) -> Result<w::NativeUsernameReply> {
        match action {
            w::NativeUsernameAction::ReplyAuthorize {
                peer_root,
                conversation_id,
                operation_id,
            } => {
                let permission = self.directory.authorize_reply(
                    root,
                    &peer_root,
                    &conversation_id,
                    &operation_id,
                )?;
                self.publish_open_account(root)?;
                Ok(w::NativeUsernameReply::ReplyAuthorized { permission })
            }
            w::NativeUsernameAction::ReachGet => {
                self.report_reach(root)?;
                Ok(w::NativeUsernameReply::Reach {
                    state: Box::new(self.reach_state(root, authority, history)?),
                })
            }
            w::NativeUsernameAction::ReachSet { policy } => {
                self.report_reach(root)?;
                let state = self.directory.commit_reach(
                    *policy,
                    authority,
                    history,
                    crate::now_unix_seconds()?,
                )?;
                self.report_reach(root)?;
                self.publish_open_account(root)?;
                Ok(w::NativeUsernameReply::Reach { state: Box::new(state) })
            }
            w::NativeUsernameAction::RelationshipReport {
                expected_revision,
                accepted,
                blocked,
            } => {
                let committed = self.directory.commit_relationship(
                    root,
                    expected_revision,
                    &accepted,
                    &blocked,
                )?;
                let (revision, conflict) = match committed {
                    directory::RelationshipCommit::Stored(row) => (row.revision, false),
                    directory::RelationshipCommit::Conflict(row) => (row.revision, true),
                };
                if !conflict {
                    self.publish_open_account(root)?;
                }
                Ok(w::NativeUsernameReply::Relationship { revision, conflict })
            }
            _ => refuse("unsupported reach action"),
        }
    }

    fn publish_open_account(&self, root: &str) -> Result<()> {
        let mode = self.directory.reach_commit(root)?.map(|row| row.policy.body.mode);
        let relationship = self.directory.relationship(root)?;
        let reply = self.directory.reply_peers(root)?;
        let (accepted, blocked) =
            relationship.map_or((Vec::new(), Vec::new()), |row| (row.accepted, row.blocked));
        let body = ramflux_node_core::open_account::OpenAccountPush {
            owner: root.to_owned(),
            policy: ramflux_node_core::open_account::OpenAccountPolicy {
                mode,
                accepted: accepted.into_iter().collect(),
                blocked: blocked.into_iter().collect(),
                reply: reply.into_iter().collect(),
            },
        };
        let _: serde_json::Value =
            crate::router_post_json(&self.client.router, "/internal/open-account/policy", &body)?;
        Ok(())
    }

    fn report_reach(&self, root: &str) -> Result<()> {
        match self
            .client
            .exchange_blocking(root, &directory::DirectoryRequest::Status { operation_id: None })?
        {
            directory::AuthorityResponse::Receipt { .. } => Ok(()),
            directory::AuthorityResponse::Refused { failure }
                if failure.code == w::DirectoryCode::NotFound =>
            {
                Ok(())
            }
            directory::AuthorityResponse::Refused { failure } => {
                Err(directory::CheckpointError::Directory(failure.code).into())
            }
            _ => refuse("reach reporting response mismatch"),
        }
    }

    fn reach_state(
        &self,
        root: &str,
        current: &ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
        history: &ramflux_protocol::home_migration::ResolveResult,
    ) -> Result<ramflux_protocol::account_reach::ReachState> {
        let commit = self.directory.reach_commit(root)?;
        let (policy, authority) =
            commit.map_or((None, current.clone()), |row| (Some(row.policy), row.authority));
        Ok(ramflux_protocol::account_reach::ReachState {
            policy,
            authority: Box::new(authority),
            history: Box::new(history.clone()),
            conflict: false,
        })
    }
}
