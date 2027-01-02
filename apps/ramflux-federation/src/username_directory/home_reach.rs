// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Home-committed reach and scoped reply permissions on authenticated owner sessions.
use super::{Result, directory, home::HomeService, refuse};
use ramflux_protocol::{
    custody::{DeviceSet, Envelope},
    home_migration::ResolveResult,
    username_directory as w,
};

impl HomeService {
    pub(super) fn execute_local_reach(
        &self,
        root: &str,
        action: w::NativeUsernameAction,
    ) -> Result<w::NativeUsernameReply> {
        match action {
            w::NativeUsernameAction::ReplyAuthorize {
                accepted,
                peer_root,
                conversation_id,
                operation_id,
            } => {
                let permission = self.directory.authorize_reply(
                    root,
                    &peer_root,
                    &conversation_id,
                    &operation_id,
                    accepted,
                )?;
                self.publish_open_account(root)?;
                Ok(w::NativeUsernameReply::ReplyAuthorized { permission })
            }
            w::NativeUsernameAction::ReplyDelete { peer_root } => {
                self.directory.delete_reach_grant(root, &peer_root)?;
                self.publish_open_account(root)?;
                Ok(w::NativeUsernameReply::ReplyDeleted { peer_root })
            }
            w::NativeUsernameAction::RelationshipReport {
                expected_revision,
                accepted,
                blocked,
                decisions,
            } => {
                let committed = self.directory.commit_relationship(
                    root,
                    expected_revision,
                    &accepted,
                    &blocked,
                    &decisions,
                )?;
                let (row, conflict) = match committed {
                    directory::RelationshipCommit::Stored(row) => (row, false),
                    directory::RelationshipCommit::Conflict(row) => (row, true),
                };
                if !conflict {
                    self.publish_open_account(root)?;
                }
                Ok(w::NativeUsernameReply::Relationship {
                    revision: row.revision,
                    conflict,
                    decisions: row.decisions,
                })
            }
            _ => refuse("unsupported local reach action"),
        }
    }

    pub(super) fn execute_reach(
        &self,
        root: &str,
        authority: &Envelope<DeviceSet>,
        history: &ResolveResult,
        action: w::NativeUsernameAction,
    ) -> Result<w::NativeUsernameReply> {
        match action {
            w::NativeUsernameAction::ReachGet => {
                self.publish_open_account(root)?;
                Ok(w::NativeUsernameReply::Reach {
                    state: Box::new(self.reach_state(root, authority, history)?),
                })
            }
            w::NativeUsernameAction::ReachSet { policy } => {
                let mut state = self.directory.commit_reach(
                    *policy,
                    authority,
                    history,
                    crate::now_unix_seconds()?,
                )?;
                // Resolve responses carry the centre's retained reach record. Publish this
                // owner's new floor before acknowledging it, so profile fetches see the same
                // revision at the centre and at this home. Replays also repair a lost exchange.
                let _ = self.client.revalidate(&self.directory, root, None)?;
                self.publish_open_account(root)?;
                state.grants = self.directory.reach_grants(root)?;
                Ok(w::NativeUsernameReply::Reach { state: Box::new(state) })
            }
            other => self.execute_local_reach(root, other),
        }
    }

    pub(super) fn publish_open_account(&self, root: &str) -> Result<()> {
        let Some(body) = self.directory.open_account_projection(root)? else {
            return Ok(());
        };
        let _: serde_json::Value =
            crate::router_post_json(&self.client.router, "/internal/open-account/policy", &body)?;
        Ok(())
    }

    pub(super) async fn reconcile_open_accounts(
        self: std::sync::Arc<Self>,
        shutdown: tokio_util::sync::CancellationToken,
    ) {
        let mut cursor: Option<String> = None;
        loop {
            if shutdown.is_cancelled() {
                return;
            }
            match self.directory.open_account_projection_roots(cursor.as_deref(), 128) {
                Ok(roots) => {
                    cursor = roots.last().cloned();
                    for root in roots {
                        let owner = self.clone();
                        let job =
                            tokio::task::spawn_blocking(move || owner.publish_open_account(&root));
                        tokio::select! {
                            () = shutdown.cancelled() => return,
                            outcome = job => if !matches!(outcome, Ok(Ok(()))) {
                                tracing::warn!("open account projection remains queued");
                            }
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "open account projection scan deferred");
                    cursor = None;
                }
            }
            tokio::select! { () = shutdown.cancelled() => return, () = tokio::time::sleep(std::time::Duration::from_secs(2)) => {} }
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
            grants: self.directory.reach_grants(root)?,
        })
    }
}
