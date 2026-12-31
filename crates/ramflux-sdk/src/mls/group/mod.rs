// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! SDK group engine. Decisions take the caller's `now_ms` and do not read a clock.

mod admin;
mod avatar;
mod avatar_cache;
pub(crate) use avatar::size_error as avatar_size_error;
pub(crate) use avatar_cache::erase_account_cache as erase_avatar_cache;
mod admission;
mod admit;
mod apply;
mod authority;
mod ban;
mod ban_evidence;
mod ban_policy;
mod card_surface;
mod closure;
mod commit;
mod commit_blob;
mod departure;
mod device;
mod device_exchange;
pub(crate) mod display;
mod settings;
pub(crate) use device::debug_dispatch;
mod election;
mod events;
mod fill;
mod grant_forget;
mod host;
mod inspection;
mod join;
mod join_key;
mod join_moderation;
mod join_operation;
mod join_result;
mod json_out;
mod leave;
mod lifecycle;
pub(crate) mod media;
mod members;
mod mutation;
mod mutation_privacy;
pub(crate) use media::{NativePost, PendingMedia};
mod own_control;
mod ownership;
mod pacing;
pub(crate) use own_control::{receive_own_control, validate_own_control};
mod policy_snapshot;
mod post;
mod presentation;
mod read_sync;
#[cfg(test)]
pub(crate) use read_sync::seed_test_group_for_mark_read;
pub(crate) use read_sync::{
    clear_deferred as clear_deferred_read_sync, flush_deferred as flush_deferred_read_sync,
};
mod remove_refusal;
mod revocation;
pub(super) mod roster;
mod rotation;
pub(crate) mod routes;
pub(crate) mod session;
pub(crate) mod store;
mod sweep;
mod tokens;
pub(crate) mod transport_cause;
mod unconfirmed;

use std::cell::RefCell;
use std::path::PathBuf;

use ramflux_mls::Mls;
use serde_json::Value;

pub(crate) use self::events::GroupEvent;
pub(crate) use join::data_root;

/// Sign-out: this account keeps no bearer proof of any group socket.
pub(crate) fn forget_open_grants(client: &RamfluxClient) -> Result<(), SdkError> {
    let db = client.account_db()?;
    session::forget_all_grants(&Store::with_owner(db.mls_kv(), db.local_account_id.clone()))
}

/// Sign-out of an account that cannot be opened (locked): the encrypted proof rows stay, so a
/// small non-secret marker outside the account store records that they must be dropped. The next
/// group open of that account consumes it. Best effort: sign-out never fails because of it.
pub(crate) fn mark_forget_open_grants(root: &std::path::Path, account: &str) {
    if let Err(error) = grant_forget::write(root, account) {
        tracing::debug!(%error, "group proof marker not written");
    }
}

pub(crate) use grant_forget::remove as remove_forget_open_grants;
pub(crate) use json_out::MediaPolicy;
pub(crate) use lifecycle::{Background, journal_events, load_event, poll_account};

pub(crate) fn b64_id(bytes: &[u8]) -> String {
    host::b64(bytes)
}

pub(crate) fn parse_id(text: &str) -> Result<[u8; 32], SdkError> {
    if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut out = [0_u8; 32];
        for (index, slot) in out.iter_mut().enumerate() {
            let start = index.saturating_mul(2);
            let pair = text
                .get(start..start.saturating_add(2))
                .ok_or_else(|| host::fail("bad_request", "group_id"))?;
            *slot =
                u8::from_str_radix(pair, 16).map_err(|_| host::fail("bad_request", "group_id"))?;
        }
        return Ok(out);
    }
    host::b64_fixed(text)
}

pub(crate) fn parse_id16(text: &str) -> Result<[u8; 16], SdkError> {
    host::b64_fixed(text)
}

pub(crate) fn fence_native_post(
    client: &crate::RamfluxClient,
    group: &[u8; 32],
    post: &[u8; 16],
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    media::fence_post(&Store::with_owner(db.mls_kv(), db.local_account_id.clone()), group, post)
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
    pub(crate) client: &'a RamfluxClient,
    runtime: &'a MlsRuntime,
    events: RefCell<Vec<GroupEvent>>,
    media_due: RefCell<std::collections::BTreeSet<[u8; 32]>>,
    /// Set once this engine has seen no proven revocation of the local device.
    unfenced: std::cell::Cell<bool>,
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
        Self {
            client,
            runtime,
            events: RefCell::new(Vec::new()),
            media_due: RefCell::new(std::collections::BTreeSet::new()),
            unfenced: std::cell::Cell::new(false),
        }
    }

    fn store_handle(&self) -> Result<Store, SdkError> {
        if !self.unfenced.get() {
            revocation::require_not_revoked(self.client)?;
            self.unfenced.set(true);
        }
        let db = self.client.account_db()?;
        Ok(Store::with_owner(db.mls_kv(), db.local_account_id.clone()))
    }

    pub(crate) async fn create(
        &self,
        name: &str,
        description: &str,
        approval: bool,
        now_ms: u64,
    ) -> Result<CreateResult, SdkError> {
        let store = self.store_handle()?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        commit::create(self.client, &parts, name, description, approval, now_ms).await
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
        join_pk: &[u8],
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

    pub(crate) async fn delete_post(
        &self,
        group_id: &[u8; 32],
        post_id: &str,
        now_ms: u64,
    ) -> Result<SendState, SdkError> {
        let store = self.store_handle()?;
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        let state = post::delete_post(&parts, group_id, post_id, now_ms).await?;
        if matches!(state, SendState::Sent { log_seq } if log_seq != 0) {
            match self.apply(group_id, now_ms).await {
                Ok(events) => self.push_events(events),
                Err(error) => tracing::warn!(%error, "accepted group delete replay deferred"),
            }
        }
        Ok(state)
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
            crate::attachment_send::fence_group(group_id);
            return Ok(Vec::new());
        }
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        let result = match apply::apply(&parts, group_id, now_ms).await {
            Ok(mut events) => {
                card_surface::project_replayed_cards(self.client, &store, group_id, &mut events)?;
                if let Some(group) = store.group(group_id)?
                    && (group.dissolved_seq.is_some() || group.removed)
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
        };
        let inaccessible = store.group(group_id)?.is_none_or(|group| {
            group.dissolved_seq.is_some() || commit::require_member(&group).is_err()
        }) || store.pending()?.iter().any(|row| &row.group_id == group_id);
        if inaccessible {
            crate::attachment_send::fence_group(group_id);
            for row in store.history(group_id)? {
                if let Ok(post_bytes) = host::b64_fixed::<16>(&row.post_id) {
                    media::erase(&store, group_id, &post_bytes)?;
                }
            }
            media::fence_unpublished(&store, group_id)?;
            settings::erase(
                &Parts {
                    mls: self.runtime.mls(),
                    store: &store,
                    root: join::data_root(self.client)?,
                },
                group_id,
            )?;
            crate::attachment_send::group_journal::fence_group(self.client, group_id)?;
            read_sync::clear_deferred(self.client, group_id)?;
            crate::client::voice_played::clear_deferred_group(self.client, group_id)?;
        } else if result.is_ok() && media::has_pending(&store, group_id)? {
            self.media_due.borrow_mut().insert(*group_id);
        }
        if let Ok(events) = &result {
            for event in events.iter().filter(|event| event.kind == "post_deleted") {
                if let Some(post) = &event.post_id {
                    let post_bytes = parse_id16(post)?;
                    crate::attachment_send::fence_group_post(group_id, &post_bytes);
                    crate::client::voice_played::clear_group_post_deferred(
                        self.client,
                        group_id,
                        &post_bytes,
                    )?;
                }
            }
        }
        result
    }

    pub(crate) fn mark_read(
        &self,
        group_id: &[u8; 32],
        log_seq: u64,
    ) -> Result<GroupEvent, SdkError> {
        let store = self.store_handle()?;
        let mut group = commit::load_group(&store, group_id)?;
        ownership::require_active(&group)?;
        let known_log_seq = store.observed_log_seq(&group)?;
        let target_log_seq = log_seq.min(known_log_seq);
        if target_log_seq > group.read_log_seq {
            group.read_log_seq = target_log_seq;
            self.client.account_db()?.join_write(|| {
                let previous: u64 = store.read(read_sync::POSITION, group_id)?.unwrap_or(0);
                if target_log_seq > previous {
                    store.write(read_sync::POSITION, group_id, &target_log_seq)?;
                }
                store.put_group_progress(&group)
            })?;
            read_sync::stage_or_defer(self.client, group_id, target_log_seq)?;
        }
        let (unread, mentions) = if group.read_log_seq >= known_log_seq {
            (0, 0)
        } else {
            let parts = Parts {
                mls: self.runtime.mls(),
                store: &store,
                root: join::data_root(self.client)?,
            };
            json_out::unread_counts(self, &parts, &group)?
        };
        Ok(events::read_event(&group.group_id, group.read_log_seq, unread, mentions))
    }

    pub(crate) fn pending_joins(&self) -> Result<Vec<PendingRow>, SdkError> {
        self.store_handle()?.pending()
    }
}

pub(crate) fn rate_limited_state(detail: &str) -> SendState {
    // The gateway's own source gate is neither a wallet bucket nor a daily quota: the submission
    // stays retained and is retried after the window, so it is reported as queued.
    if detail == "rate_limited" || detail.starts_with("gateway:") {
        return SendState::Queued { reason: "gateway_rate_limited".to_owned() };
    }
    let mut parts = detail.split(':');
    let bucket = match parts.next() {
        Some("commit") => "commit",
        Some("open") => "open",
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
