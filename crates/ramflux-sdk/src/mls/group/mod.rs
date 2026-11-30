// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! SDK group engine. Decisions take the caller's `now_ms` and do not read a clock.

mod admin;
mod apply;
mod attach;
mod authority;
mod ban;
mod ban_evidence;
mod ban_policy;
mod commit;
mod device;
mod display;
pub(crate) use device::debug_dispatch;
mod events;
mod host;
mod join;
mod join_moderation;
mod join_operation;
mod join_result;
mod json_out;
mod lifecycle;
mod members;
mod own_control;
mod ownership;
pub(crate) use own_control::{receive_own_control, validate_own_control};
mod policy_snapshot;
mod post;
mod presentation;
pub(super) mod roster;
mod rotation;
mod routes;
pub(crate) mod session;
mod store;
mod tokens;

use std::cell::RefCell;
use std::path::PathBuf;

use ramflux_mls::Mls;
use serde_json::Value;

pub(crate) use self::events::GroupEvent;
pub(crate) use join::data_root;
pub(crate) use lifecycle::{Background, journal_events, load_event, poll_account};

pub(crate) fn b64_id(bytes: &[u8]) -> String {
    host::b64(bytes)
}

pub(crate) fn parse_id(text: &str) -> Result<[u8; 32], SdkError> {
    host::b64_fixed(text)
}

pub(crate) fn parse_id16(text: &str) -> Result<[u8; 16], SdkError> {
    host::b64_fixed(text)
}
use self::store::{PendingRow, Store};
use crate::mls::{MlsRuntime, SqlMlsKv};
use crate::{RamfluxClient, SdkError};

/// Borrowed account handles for one group operation.
pub(crate) struct Parts<'a> {
    pub mls: &'a Mls<SqlMlsKv>,
    pub store: &'a Store,
    pub root: PathBuf,
}

pub(crate) struct GroupEngine<'a> {
    client: &'a RamfluxClient,
    runtime: &'a MlsRuntime,
    events: RefCell<Vec<GroupEvent>>,
}

pub(crate) struct CreateResult {
    pub group_id: [u8; 32],
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) enum JoinOutcome {
    Joined { group_id: [u8; 32] },
    Pending { request_id: String, reason: String, expires_at: u64 },
    Refused { reason: String, params: Value },
}

pub(crate) enum SendState {
    Sent { log_seq: u64 },
    Queued { reason: String },
    DelayedPrivacy { send_after: u64, delay_s: u64 },
    RateLimited { bucket: &'static str },
    Failed { reason: String },
}

pub(crate) struct InviteRecord {
    pub invite_id: [u8; 16],
    pub link: String,
    pub max_uses: u32,
    pub expires_at: u64,
    pub revoked: bool,
}

impl<'a> GroupEngine<'a> {
    pub(crate) fn new(client: &'a RamfluxClient, runtime: &'a MlsRuntime) -> Self {
        Self { client, runtime, events: RefCell::new(Vec::new()) }
    }

    fn store_handle(&self) -> Result<Store, SdkError> {
        let db = self.client.account_db()?;
        Ok(Store::with_owner(db.mls_kv(), db.local_account_id.clone()))
    }

    pub(crate) async fn create(
        &self,
        name: &str,
        approval: bool,
        now_ms: u64,
    ) -> Result<CreateResult, SdkError> {
        let store = self.store_handle()?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        commit::create(self.client, &parts, name, approval, now_ms).await
    }

    pub(crate) async fn invite_put(
        &self,
        group_id: &[u8; 32],
        max_uses: u32,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<InviteRecord, SdkError> {
        let store = self.store_handle()?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        commit::invite_put(&parts, group_id, max_uses, ttl_ms, now_ms).await
    }

    pub(crate) async fn invite_revoke(
        &self,
        group_id: &[u8; 32],
        invite_id: &[u8; 16],
        now_ms: u64,
    ) -> Result<(), SdkError> {
        let store = self.store_handle()?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        let _ = now_ms;
        commit::invite_revoke(&parts, group_id, invite_id).await
    }

    pub(crate) fn invite_list(&self, group_id: &[u8; 32]) -> Result<Vec<InviteRecord>, SdkError> {
        commit::invite_list(&self.store_handle()?, group_id)
    }

    pub(crate) async fn join_invite(
        &self,
        link: &str,
        now_ms: u64,
    ) -> Result<JoinOutcome, SdkError> {
        let store = self.store_handle()?;
        join::join_invite(self.client, self.runtime.mls(), &store, link, now_ms).await
    }

    pub(crate) fn join_own_device(
        &self,
        group_id: [u8; 32],
        host: &str,
        join_pk: [u8; 32],
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        join::prepare_device(
            self.client,
            self.runtime.mls(),
            &self.store_handle()?,
            group_id,
            host,
            join_pk,
            now_ms,
        )
    }

    pub(crate) async fn rejoin(
        &self,
        group_id: &[u8; 32],
        now_ms: u64,
    ) -> Result<JoinOutcome, SdkError> {
        let store = self.store_handle()?;
        ownership::require_active(&commit::load_group(&store, group_id)?)?;
        if let Some(row) =
            store.pending()?.iter().find(|row| &row.group_id == group_id && row.expires_at > now_ms)
        {
            return Ok(join::pending_outcome(row));
        }
        join::join_member_kind(
            self.client,
            self.runtime.mls(),
            &store,
            group_id,
            ramflux_crypto::large_group::JoinKind::Rejoin,
            now_ms,
        )
        .await
    }

    pub(crate) async fn welcome_poll(
        &self,
        group_id: &[u8; 32],
        now_ms: u64,
    ) -> Result<JoinOutcome, SdkError> {
        let store = self.store_handle()?;
        join::welcome_poll(self.client, self.runtime.mls(), &store, group_id, now_ms).await
    }

    pub(crate) async fn delete_own(
        &self,
        group_id: &[u8; 32],
        post_id: &str,
        now_ms: u64,
    ) -> Result<SendState, SdkError> {
        let store = self.store_handle()?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        post::delete_own(&parts, group_id, post_id, now_ms).await
    }

    pub(crate) async fn load_attachment(
        &self,
        group_id: &[u8; 32],
        blob_ref: &[u8; 32],
        offset: u64,
        limit: u32,
        now_ms: u64,
    ) -> Result<(Vec<u8>, u64), SdkError> {
        let store = self.store_handle()?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        post::load_attachment(&parts, group_id, blob_ref, offset, limit, now_ms).await
    }

    pub(crate) async fn apply(
        &self,
        group_id: &[u8; 32],
        now_ms: u64,
    ) -> Result<Vec<GroupEvent>, SdkError> {
        let store = self.store_handle()?;
        if store.pending()?.iter().any(|row| &row.group_id == group_id && row.expires_at > now_ms)
            && let Some(group) = store.group(group_id)?
            && group.member
            && !group.removed
        {
            let pending = store.staging();
            presentation::catch_up(&pending, &group)?;
            pending.commit_projection()?;
            return Ok(Vec::new());
        }
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        match apply::apply(&parts, group_id, now_ms).await {
            Ok(events) => {
                if let Some(group) = store.group(group_id)?
                    && group.dissolved_seq.is_some()
                {
                    routes::cleanup_closed(&parts, &group).await;
                }
                Ok(events)
            }
            Err(SdkError::Mls {
                code: code @ ("pruned" | "gate_rejected" | "apply_failed" | "state_lost"),
                ..
            }) => {
                let mut group = commit::load_group(&store, group_id)?;
                presentation::warning(
                    &mut group,
                    "rejoin_needed",
                    serde_json::json!({"reason":code}),
                );
                store.put_group_progress(&group)?;
                match self.rejoin(group_id, now_ms).await? {
                    JoinOutcome::Pending { .. } => Ok(vec![events::body_event(
                        "catch_up",
                        group_id,
                        serde_json::json!({ "state": "rejoining", "done":group.applied_seq,"total":group.log_seq }),
                    )]),
                    JoinOutcome::Refused { reason, .. } => Err(host::fail("rejoin_needed", reason)),
                    JoinOutcome::Joined { .. } => Ok(Vec::new()),
                }
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn mark_read(
        &self,
        group_id: &[u8; 32],
        log_seq: u64,
    ) -> Result<GroupEvent, SdkError> {
        let store = self.store_handle()?;
        let mut group = commit::load_group(&store, group_id)?;
        ownership::require_active(&group)?;
        if log_seq > group.read_log_seq {
            group.read_log_seq = log_seq;
            store.put_group_merged(self.runtime.mls(), &group)?;
        }
        let unread = group.log_seq.saturating_sub(group.read_log_seq);
        Ok(events::read_event(&group.group_id, group.read_log_seq, unread, 0))
    }

    pub(crate) fn pending_joins(&self) -> Result<Vec<PendingRow>, SdkError> {
        self.store_handle()?.pending()
    }
}

pub(crate) fn rate_limited_state(detail: &str) -> SendState {
    let mut parts = detail.split(':');
    let bucket = match parts.next() {
        Some("commit") => "commit",
        Some("open") => "open",
        Some("attach") => "attach",
        _ => "post",
    };
    SendState::RateLimited { bucket }
}

fn queued_reason(error: &SdkError) -> &'static str {
    if session::is_host_unreachable(error) {
        "host_unreachable"
    } else if matches!(error, SdkError::Mls { code: "token_epoch_stale", .. }) {
        "fetching_tokens"
    } else {
        "catching_up"
    }
}

pub(crate) fn send_state_of(result: Result<u64, SdkError>) -> SendState {
    match result {
        Ok(log_seq) => SendState::Sent { log_seq },
        Err(error) => match &error {
            SdkError::Mls { code, detail } if *code == "rate_limited" => rate_limited_state(detail),
            SdkError::Mls { code, .. }
                if *code == "not_member" || *code == "bad_request" || *code == "unauthorized" =>
            {
                SendState::Failed { reason: (*code).to_owned() }
            }
            _ => SendState::Queued { reason: queued_reason(&error).to_owned() },
        },
    }
}

/// Approver-side pairing seam; the pairing lane installs its caller after integration.
pub(crate) fn schedule_own_device_add(
    client: &RamfluxClient,
    account: &str,
    new_device: &str,
) -> Result<(), SdkError> {
    lifecycle::schedule_own_device_add(client, account, new_device)
}

/// A sibling retains the old leaf until the replacement is admitted.
pub(crate) fn schedule_own_sibling_replacement(
    client: &RamfluxClient,
    account: &str,
    device: &str,
) -> Result<(), SdkError> {
    lifecycle::schedule_own_sibling_replacement(client, account, device)
}
