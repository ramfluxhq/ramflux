// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! JSON faces the bus calls. This is a compiled module (`mod json_out` in `group/mod.rs`).
//!
//! `GroupEngine` also gains `events: std::cell::RefCell<Vec<GroupEvent>>`, set in `new`.
//! Re-export `clean_self_name`, `resolve_display`, `GroupEvent`, and
//! `b64_id` / `parse_id` / `parse_id16` (thin wrappers over `host::b64` / `b64_fixed`).

use ramflux_crypto::large_group::settle_at_ms;
use serde_json::{Value, json};

use super::admin;
use super::display::{self, resolve_display};
use super::events::{self, GroupEvent};
use super::host::{self, b64, fail};
use super::join;
use super::members;
use super::post::{self, Outbound};
use super::routes;
use super::store::{GroupRow, HistoryRow, RosterEntry, Store};
use super::{GroupEngine, Parts, SendState};
use crate::SdkError;
use crate::gateway::GatewaySessionConfig;

pub(crate) struct MediaPolicy {
    pub epoch: u64,
    pub log_seq: u64,
    pub floor_seq: u64,
    pub accepted_log_seq: Option<u64>,
    pub held: Option<SendState>,
}

macro_rules! open_parts {
    ($self:ident, $store:ident, $parts:ident) => {
        let $store = $self.store_handle()?;
        let root = join::data_root($self.client)?;
        let $parts = Parts { mls: $self.runtime.mls(), store: &$store, root };
    };
}

impl GroupEngine<'_> {
    pub(crate) fn take_events(&self) -> Vec<GroupEvent> {
        self.events.borrow_mut().drain(..).collect()
    }

    pub(super) fn push_events(&self, events: Vec<GroupEvent>) {
        self.events.borrow_mut().extend(events);
    }

    pub(crate) async fn fan_self_name(&self, name: &str, now_ms: u64) -> Result<(), SdkError> {
        open_parts!(self, store, parts);
        display::fan_self_name(&parts, name, now_ms).await
    }

    pub(crate) async fn delete_routes_before_remove(&self) -> Result<(), SdkError> {
        open_parts!(self, store, parts);
        routes::delete_routes_before_remove(&parts).await
    }

    pub(crate) async fn create_json(
        &self,
        name: &str,
        approval: bool,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
            return Err(fail("bad_request", "invalid group name"));
        }
        let created = self.create(name, approval, now_ms).await?;
        seed_owner(self, &created.group_id, now_ms).await?;
        self.push_events(self.apply(&created.group_id, now_ms).await?);
        let invite =
            self.invite_put(&created.group_id, 100, 7 * 24 * 60 * 60 * 1000, now_ms).await?;
        Ok(json!({
            "group_id": b64(&created.group_id),
            "invite": invite_value(&invite, false),
        }))
    }

    pub(crate) fn list_json(
        &self,
        cursor: Option<&str>,
        limit: Option<u32>,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        open_parts!(self, store, parts);
        let (groups, next) = members::list_groups(&parts, cursor, limit)?;
        let mut rows = Vec::new();
        for item in &groups {
            // A typed refusal about this group's verified state degrades its row; storage,
            // internal and integrity errors still fail the whole list.
            match info_value(self, &parts, &item.row, item.activity, now_ms, true) {
                Ok(row) => rows.push(row),
                Err(error) if degradable(&error) => {
                    tracing::warn!(
                        group_id = %b64(&item.row.group_id),
                        %error,
                        "group.list degraded a row whose verified state is not presentable"
                    );
                    rows.push(minimal_row(&store, &item.row)?);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(json!({ "groups": rows, "cursor": next }))
    }

    pub(crate) fn info_json(&self, group_id: &[u8; 32], now_ms: u64) -> Result<Value, SdkError> {
        open_parts!(self, store, parts);
        let group = super::commit::load_group(&store, group_id)?;
        let state = super::commit::departure_state(&group);
        if state.is_none() {
            super::commit::require_member(&group)?;
        }
        let activity = activity_of(&parts, &group)?;
        let mut info = info_value(self, &parts, &group, activity, now_ms, false)?;
        if let Some(state) = state {
            info.as_object_mut()
                .ok_or_else(|| fail("internal", "group info"))?
                .insert("state".to_owned(), json!(state));
        }
        Ok(info)
    }

    pub(crate) fn members_json(
        &self,
        group_id: &[u8; 32],
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Value, SdkError> {
        open_parts!(self, store, parts);
        let page = members::members(&parts, group_id, cursor, limit)?;
        let group = super::commit::load_group(&store, group_id)?;
        let mine = display::our_p(&group.owner_seed);
        let mut rows = Vec::new();
        for entry in page.rows {
            rows.push(member_row(self, &group, &entry, mine));
        }
        Ok(json!({ "rows": rows, "cursor": page.cursor }))
    }

    pub(crate) fn invites_json(&self, group_id: &[u8; 32]) -> Result<Value, SdkError> {
        let invites = self.invite_list(group_id)?;
        let rows: Vec<Value> = invites.iter().map(|invite| invite_value(invite, true)).collect();
        Ok(json!({ "invites": rows }))
    }

    pub(crate) async fn invite_json(
        &self,
        group_id: &[u8; 32],
        max_uses: u32,
        ttl_ms: u64,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        let invite = self.invite_put(group_id, max_uses, ttl_ms, now_ms).await?;
        Ok(invite_value(&invite, false))
    }

    pub(crate) fn pending_json(&self) -> Result<Value, SdkError> {
        let rows = self.pending_joins()?;
        let requests: Vec<Value> = rows
            .iter()
            .map(|row| {
                json!({
                    "request_id": row.request_id,
                    "group_id": b64(&row.group_id),
                    "host_node": row.host_node_id,
                    "reason": row.reason,
                    "requested_at": row.requested_at,
                    "expires_at": row.expires_at,
                })
            })
            .collect();
        Ok(json!({ "requests": requests }))
    }

    pub(crate) async fn requests_json(
        &self,
        group_id: &[u8; 32],
        cursor: Option<&str>,
        limit: Option<u32>,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        open_parts!(self, store, parts);
        let rows = admin::requests(&parts, group_id, now_ms).await?;
        let limit = members::page_limit(limit)?;
        let start = request_start(cursor, &rows);
        let end = start.saturating_add(limit).min(rows.len());
        let kept: Vec<Value> = rows
            .get(start..end)
            .unwrap_or(&[])
            .iter()
            .map(|row| enrich_request(self, row))
            .collect();
        let next = if end < rows.len() {
            kept.last()
                .and_then(|row| row.get("request_id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        } else {
            None
        };
        Ok(json!({ "requests": kept, "cursor": next }))
    }

    /// Admin-only list of active bans, served from local state (ban index, roster, history).
    pub(crate) fn bans_json(
        &self,
        group_id: &[u8; 32],
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Value, SdkError> {
        let store = self.store_handle()?;
        let group = super::commit::load_group(&store, group_id)?;
        super::ownership::require_active(&group)?;
        admin::require_admin(&group)?;
        let limit = members::page_limit(limit)?;
        let listed = super::ban_policy::listing(&store, group_id)?;
        let start = cursor
            .filter(|text| !text.is_empty())
            .and_then(|text| listed.iter().position(|row| row.anchor == text))
            .map_or(0, |index| index.saturating_add(1));
        let end = start.saturating_add(limit).min(listed.len());
        let roster = store.roster(group_id)?;
        let services = store.services(group_id)?;
        let mine = display::our_p(&group.owner_seed);
        let mine_b64 = b64(&mine);
        let mut rows = Vec::new();
        for ban in listed.get(start..end).unwrap_or(&[]) {
            let change = services
                .iter()
                .filter(|row| row.log_seq == ban.ban_log_seq && row.kind == "membership")
                .find_map(|row| {
                    let found = row.body.get("changes")?.as_array()?.iter().find(|item| {
                        item.get("change").and_then(Value::as_str) == Some("banned")
                            && item.get("anchor").and_then(Value::as_str)
                                == Some(ban.anchor.as_str())
                    })?;
                    Some((row.appended_at, found.clone()))
                });
            let stored_name =
                change.as_ref().and_then(|(_, item)| item.get("display")).and_then(Value::as_str);
            let contact = contact_name(self.client, &ban.anchor);
            let resolved = resolve_display(contact.as_deref(), stored_name, false);
            rows.push(json!({
                "anchor": ban.anchor,
                "display": resolved.display,
                "display_source": resolved.display_source,
                "ai_flag": change
                    .as_ref()
                    .and_then(|(_, item)| item.get("ai_flag"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                "banned_at": change.as_ref().map(|(at, _)| *at),
                "by": author_value(self, &roster, &ban.banned_by_p, ban.banned_by_p == mine_b64, mine),
            }));
        }
        let next = if end < listed.len() {
            listed.get(end.saturating_sub(1)).map(|row| row.anchor.clone())
        } else {
            None
        };
        Ok(json!({ "rows": rows, "cursor": next }))
    }

    pub(crate) async fn approve(
        &self,
        group_id: &[u8; 32],
        request_id: &str,
        now_ms: u64,
    ) -> Result<u64, SdkError> {
        self.require_current_policy(group_id, now_ms, true).await?;
        open_parts!(self, store, parts);
        let mut events = Vec::new();
        let seq =
            admin::approve(self.client, &parts, group_id, request_id, now_ms, &mut events).await?;
        self.push_events(events);
        Ok(seq)
    }

    pub(super) async fn require_current(
        &self,
        group_id: &[u8; 32],
        now_ms: u64,
    ) -> Result<(), SdkError> {
        self.require_current_policy(group_id, now_ms, false).await
    }

    async fn require_current_policy(
        &self,
        group_id: &[u8; 32],
        now_ms: u64,
        approval_only: bool,
    ) -> Result<(), SdkError> {
        self.push_events(self.apply(group_id, now_ms).await?);
        let store = self.store_handle()?;
        let group = super::commit::load_group(&store, group_id)?;
        super::ownership::require_active(&group)?;
        if group.applied_seq != group.log_seq {
            return Err(fail("catch_up_running", "replay is still running"));
        }
        if store.pending()?.iter().any(|row| &row.group_id == group_id) {
            return Err(fail("rejoin_needed", "rejoining"));
        }
        if approval_only {
            return super::ban_policy::require_ready(&store, group_id);
        }
        if store.outbox(group_id)?.is_some() {
            return Err(fail("queued", "pending group submission"));
        }
        let parts =
            Parts { mls: self.runtime.mls(), store: &store, root: join::data_root(self.client)? };
        let mut group = group;
        super::ban_policy::require_ready(&store, group_id)?;
        super::rotation::publish(&parts, &mut group, now_ms).await?;
        if store.read::<bool>("rf/lg/snapshot-due", group_id)?.unwrap_or(false) {
            super::roster::publish_snapshot(&parts, &mut group, now_ms).await?;
        }
        Ok(())
    }

    /// Gate a shared prepare/publication against current group policy.
    pub(crate) async fn require_media_member(
        &self,
        group_id: &[u8; 32],
        now_ms: u64,
    ) -> Result<u64, SdkError> {
        self.require_current(group_id, now_ms).await?;
        let store = self.store_handle()?;
        let group = super::commit::load_group(&store, group_id)?;
        super::commit::require_member(&group)?;
        Ok(group.epoch)
    }

    /// Reconcile the original post before changing its metadata or reader audience.
    pub(crate) async fn media_policy(
        &self,
        group_id: &[u8; 32],
        post_id: Option<&str>,
        now_ms: u64,
    ) -> Result<MediaPolicy, SdkError> {
        self.push_events(self.apply(group_id, now_ms).await?);
        open_parts!(self, store, parts);
        let group = super::commit::load_group(&store, group_id)?;
        super::commit::require_member(&group)?;
        super::ownership::require_active(&group)?;
        super::ban_policy::require_ready(&store, group_id)?;
        if store.pending()?.iter().any(|row| &row.group_id == group_id) {
            return Err(fail("rejoin_needed", "rejoining"));
        }
        let accepted = match post_id {
            Some(id) => store
                .visible_history(group_id)?
                .iter()
                .find(|row| row.post_id == id && row.is_me)
                .and_then(|row| row.log_seq),
            None => None,
        };
        let held = if group.applied_seq != group.log_seq || store.outbox(group_id)?.is_some() {
            Some(SendState::Queued { reason: "catching_up".into() })
        } else {
            post::privacy_hold(&parts, &group, now_ms)?
        };
        Ok(MediaPolicy {
            epoch: group.epoch,
            log_seq: group.log_seq,
            floor_seq: group.floor_seq,
            accepted_log_seq: accepted,
            held,
        })
    }

    pub(crate) fn media_state_json(
        &self,
        group_id: &[u8; 32],
        post: &str,
        state: &SendState,
        _now_ms: u64,
    ) -> Result<Value, SdkError> {
        let (name, params) = state_value(state);
        super::journal_events(
            self.client,
            &[events::post_state_event(
                group_id,
                post,
                &name,
                params.clone(),
                match state {
                    SendState::Sent { log_seq } => Some(*log_seq),
                    _ => None,
                },
            )],
        )?;
        Ok(json!({ "post_id": post, "state": name, "params": params }))
    }

    pub(crate) fn media_uploading(
        &self,
        group: &[u8; 32],
        post: &[u8; 16],
    ) -> Result<(), SdkError> {
        super::journal_events(
            self.client,
            &[events::post_state_event(group, &b64(post), "uploading", json!({}), None)],
        )
    }

    pub(crate) fn media_failed(
        &self,
        group: &[u8; 32],
        post: &[u8; 16],
        reason: &str,
    ) -> Result<(), SdkError> {
        let store = self.store_handle()?;
        let mut rows = store.history(group)?;
        if let Some(row) = rows
            .iter_mut()
            .find(|row| row.is_me && row.post_id == b64(post) && row.log_seq.is_none())
        {
            row.state = "failed".into();
            row.send = Some(json!({"state":"failed","reason":reason}));
            row.attachments.clear();
            store.put_history(group, &rows)?;
        }
        Ok(())
    }

    pub(crate) async fn send_native_media_json(
        &self,
        group_id: &[u8; 32],
        draft: super::media::NativePost,
        body: &Value,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        self.require_current(group_id, now_ms).await?;
        let mentions = mention_list(body)?;
        let reply_to = body.get("reply_to").and_then(Value::as_str);
        open_parts!(self, store, parts);
        let keys = mention_keys(&parts, group_id, &mentions)?;
        let tracked = post::send_tracked(
            &parts,
            group_id,
            Outbound::Native(Box::new(draft)),
            &keys,
            &mentions,
            reply_to,
            now_ms,
        )
        .await?;
        if matches!(tracked.state, SendState::Sent { .. }) {
            super::media::accept(&store, group_id, &super::host::b64_fixed(&tracked.post_id)?)?;
        }
        self.push_events(tracked.events);
        self.media_state_json(group_id, &tracked.post_id, &tracked.state, now_ms)
    }

    pub(crate) fn validate_media_input(
        &self,
        group: &[u8; 32],
        body: &Value,
    ) -> Result<(), SdkError> {
        if body.get("card_json").is_some_and(|value| !value.is_null()) {
            return Err(invalid("card_json"));
        }
        if let Some(text) = body.get("text").filter(|value| !value.is_null())
            && text.as_str().is_none_or(|text| {
                text.len() > ramflux_protocol::message::validation::MAX_TEXT_BYTES
            })
        {
            return Err(invalid("text"));
        }
        if let Some(reply) = body.get("reply_to").filter(|value| !value.is_null()) {
            super::parse_id16(reply.as_str().ok_or_else(|| invalid("reply_to"))?)?;
        }
        let mentions = mention_list(body)?;
        open_parts!(self, store, parts);
        mention_keys(&parts, group, &mentions)?;
        Ok(())
    }

    pub(crate) async fn require_media_reader(
        &self,
        group_id: &[u8; 32],
        now_ms: u64,
    ) -> Result<(), SdkError> {
        self.push_events(self.apply(group_id, now_ms).await?);
        let store = self.store_handle()?;
        if store.pending()?.iter().any(|row| &row.group_id == group_id) {
            return Err(fail("rejoin_needed", "rejoining"));
        }
        super::commit::require_member(&super::commit::load_group(&store, group_id)?)
    }

    pub(crate) fn media_group_gate(&self, group: &[u8; 32]) -> Result<(), SdkError> {
        let store = self.store_handle()?;
        super::commit::require_member(&super::commit::load_group(&store, group)?)
    }

    pub(crate) fn pending_media(
        &self,
        group: &[u8; 32],
    ) -> Result<Vec<super::media::PendingMedia>, SdkError> {
        super::media::pending(&self.store_handle()?, group)
    }

    pub(crate) fn pending_media_post(
        &self,
        group: &[u8; 32],
        post: &[u8; 16],
    ) -> Result<Vec<super::media::PendingMedia>, SdkError> {
        Ok(super::media::pending_post(&self.store_handle()?, group, post)?.into_iter().collect())
    }

    pub(crate) fn note_media_attempt(
        &self,
        group: &[u8; 32],
        post: &[u8; 16],
    ) -> Result<(), SdkError> {
        let store = self.store_handle()?;
        super::media::gate(&store, group, post)?;
        super::media::note_attempt(&store, group, post)
    }

    pub(crate) fn queue_media_page(
        &self,
        group: &[u8; 32],
        after: Option<u64>,
        before: Option<u64>,
        limit: Option<u32>,
    ) -> Result<(), SdkError> {
        open_parts!(self, store, parts);
        let (rows, _, _, _) = members::history_page(&parts, group, after, before, limit)?;
        let mut out = Vec::new();
        for row in rows {
            if let members::TimelineRow::Post(row) = row
                && row.kind == "attachment"
                && row.state != "deleted"
                && row.log_seq.is_some()
                && super::media::needs_metadata(
                    &store,
                    group,
                    &super::host::b64_fixed(&row.post_id)?,
                )?
            {
                out.push(super::host::b64_fixed(&row.post_id)?);
            }
        }
        super::media::queue(&store, group, &out)
    }

    pub(crate) fn install_media(
        &self,
        expected: &super::media::PendingMedia,
        bundle: crate::attachment_send::group_bundle::GroupMediaBundle,
    ) -> Result<(), SdkError> {
        let store = self.store_handle()?;
        let staged = store.staging();
        super::media::install(&staged, expected, bundle)?;
        staged.commit_projection()?;
        let group = super::commit::load_group(&store, &expected.group_id)?;
        if let Some(row) = store
            .history(&expected.group_id)?
            .iter()
            .find(|row| row.post_id == b64(&expected.post_id))
        {
            let value = self.history_row_value(&group, row)?;
            self.push_events(vec![events::post_event(&expected.group_id, value)]);
        }
        Ok(())
    }

    pub(crate) fn history_row_value(
        &self,
        group: &GroupRow,
        row: &HistoryRow,
    ) -> Result<Value, SdkError> {
        let store = self.store_handle()?;
        let roster = store.roster(&group.group_id)?;
        history_value(
            self,
            &store,
            &group.group_id,
            &roster,
            row,
            display::our_p(&group.owner_seed),
        )
    }

    pub(crate) fn media_handle_gate(
        &self,
        group: &[u8; 32],
        post: &[u8; 16],
    ) -> Result<(), SdkError> {
        super::media::gate(&self.store_handle()?, group, post)
    }

    pub(crate) fn media_bundle(
        &self,
        group: &[u8; 32],
        post: &[u8; 16],
    ) -> Result<
        (
            crate::attachment_send::group_bundle::Locator,
            crate::attachment_send::group_bundle::GroupMediaBundle,
        ),
        SdkError,
    > {
        super::media::bundle(&self.store_handle()?, group, post)
    }

    pub(crate) async fn send_json(
        &self,
        group_id: &[u8; 32],
        body: &Value,
        operation_id: Option<&str>,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        self.push_events(self.apply(group_id, now_ms).await?);
        if self.store_handle()?.pending()?.iter().any(|row| &row.group_id == group_id) {
            return Err(fail("rejoin_needed", "rejoining"));
        }
        let outbound = one_outbound(group_id, body)?;
        let is_card = matches!(&outbound, Outbound::Card(_));
        let mentions = mention_list(body)?;
        let reply_to = body.get("reply_to").and_then(Value::as_str).map(str::to_owned);
        open_parts!(self, store, parts);
        let keys = mention_keys(&parts, group_id, &mentions)?;
        let fixed_post_id = if let Some(op) = operation_id.filter(|op| !op.is_empty())
            && !matches!(&outbound, Outbound::Native(_))
        {
            let canonical = ramflux_protocol::canonical_json_bytes(&(group_id, body))?;
            let fingerprint =
                ramflux_crypto::blake3_256_base64url("ramflux.group.send.op.v1", &canonical);
            let op_hash = ramflux_crypto::blake3_256_base64url(
                "ramflux.group.send.op.key.v1",
                format!("{}:{op}", b64(group_id)).as_bytes(),
            );
            let post_id = store.lookup_or_bind_send_op(
                group_id,
                &op_hash,
                &fingerprint,
                super::host::random_bytes,
            )?;
            let post_b64 = b64(&post_id);
            if let Some(existing) =
                store.history(group_id)?.into_iter().find(|row| row.post_id == post_b64)
            {
                if let Some(log_seq) = existing.log_seq {
                    return Ok(json!({
                        "post_id": post_b64,
                        "state": "sent",
                        "params": { "log_seq": log_seq },
                    }));
                }
                let group = super::commit::load_group(&store, group_id)?;
                let mut flush_events = Vec::new();
                post::flush_delayed(&parts, &group, now_ms, &mut flush_events).await?;
                self.push_events(flush_events);
                if let Some(after) =
                    store.history(group_id)?.into_iter().find(|row| row.post_id == post_b64)
                {
                    if let Some(log_seq) = after.log_seq {
                        return Ok(json!({
                            "post_id": post_b64,
                            "state": "sent",
                            "params": { "log_seq": log_seq },
                        }));
                    }
                    return Ok(json!({
                        "post_id": post_b64,
                        "state": after.state,
                        "params": after.send.unwrap_or_else(|| json!({})),
                    }));
                }
            }
            Some(post_id)
        } else {
            None
        };
        let tracked = post::send_tracked_with_id(
            &parts,
            group_id,
            outbound,
            fixed_post_id,
            &keys,
            &mentions,
            reply_to.as_deref(),
            now_ms,
        )
        .await?;
        if is_card && self.client.device_branch.is_some() {
            super::card_surface::project_post_by_id(
                self.client,
                &store,
                group_id,
                &tracked.post_id,
            )?;
        }
        self.push_events(tracked.events);
        let (state, params) = state_value(&tracked.state);
        Ok(json!({ "post_id": tracked.post_id, "state": state, "params": params }))
    }

    pub(crate) fn history_json(
        &self,
        group_id: &[u8; 32],
        after: Option<u64>,
        before: Option<u64>,
        limit: Option<u32>,
    ) -> Result<Value, SdkError> {
        open_parts!(self, store, parts);
        let group = super::commit::load_group(&store, group_id)?;
        let state = super::commit::departure_state(&group);
        let (mut rows, floor, last, more) =
            members::history_page(&parts, group_id, after, before, limit)?;
        for row in &mut rows {
            if let members::TimelineRow::Post(row) = row
                && row.kind == "attachment"
                && row.state != "deleted"
            {
                let now = crate::attachment_send::unix_now()?;
                for file in &mut row.attachments {
                    if now >= file.expires_at {
                        file.state = "expired".into();
                    }
                }
            }
        }
        let mine = display::our_p(&group.owner_seed);
        let roster = store.roster(group_id)?;
        let allow_write = self.client.device_branch.is_some();
        let posts: Vec<Value> = rows
            .iter()
            .map(|row| match row {
                members::TimelineRow::Post(row) => {
                    let mut value = history_value(self, &store, group_id, &roster, row, mine)?;
                    if row.kind == "card" {
                        let projected = super::card_surface::project_group_card_row(
                            self.client,
                            group_id,
                            &roster,
                            row,
                            allow_write,
                        )?;
                        if let Some(obj) = value.as_object_mut() {
                            if let Some((surface_ref, surface_id)) = projected {
                                obj.insert("surface_ref".to_owned(), json!(surface_ref));
                                obj.insert("surface_id".to_owned(), json!(surface_id));
                            } else {
                                obj.insert("surface_ref".to_owned(), Value::Null);
                                obj.insert("surface_id".to_owned(), Value::Null);
                            }
                        }
                    }
                    Ok(value)
                }
                members::TimelineRow::Service(row) => enrich_service(self, row.json()?, &row.kind),
            })
            .collect::<Result<_, SdkError>>()?;
        let mut body = json!({
            "posts": posts,
            "floor_log_seq": floor,
            "last_log_seq": last,
            "more": more,
        });
        if let Some(state) = state {
            body.as_object_mut()
                .ok_or_else(|| fail("internal", "group history"))?
                .insert("state".to_owned(), json!(state));
        }
        Ok(body)
    }

    pub(crate) async fn refresh_json(
        &self,
        group_id: Option<[u8; 32]>,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        Box::pin(self.poll(group_id.into_iter().collect(), group_id.is_none(), now_ms)).await?;
        open_parts!(self, store, parts);
        let ids = group_id.map_or_else(|| store.index_ids(), |id| Ok(vec![id]))?;
        let mut groups = Vec::new();
        for id in ids {
            let Some(group) = store.group(&id)? else { continue };
            if !group.member || group.removed {
                continue;
            }
            let roster = store.roster(&id)?;
            let mut owner = serde_json::Map::new();
            if let Err(error) = super::closure::owner_fields(&store, &group, &mut owner)
                && !degradable(&error)
            {
                return Err(error);
            }
            let (new_posts, _) = unread_counts(self, &parts, &group)?;
            groups.push(json!({ "group_id": b64(&id), "last_log_seq": group.log_seq,
                "new_posts": new_posts,
                "readiness": readiness_value(&store, &group, &roster, known_owner(&owner))? }));
        }
        Ok(json!({ "groups": groups }))
    }

    pub(crate) fn mark_read_json(
        &self,
        group_id: &[u8; 32],
        log_seq: u64,
    ) -> Result<Value, SdkError> {
        let event = self.mark_read(group_id, log_seq)?;
        let read_log_seq = event.read_log_seq.unwrap_or(0);
        let unread = event.unread.unwrap_or(0);
        let mentions = event.unread_mentions.unwrap_or(0);
        self.push_events(vec![event]);
        Ok(json!({
            "read_log_seq": read_log_seq,
            "unread": unread,
            "unread_mentions": mentions,
        }))
    }

    pub(crate) async fn delete_json(
        &self,
        group_id: &[u8; 32],
        post_id: &str,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        self.authorize_media_delete(group_id, post_id, now_ms).await?;
        open_parts!(self, store, _parts);
        if let Some(seq) = super::media::deleted_seq(&store, group_id, post_id)? {
            return Ok(json!({"post_id":post_id,"state":"deleted","log_seq":seq}));
        }
        let rows = store.visible_history(group_id)?;
        match rows.iter().find(|row| row.post_id == post_id) {
            None => return Err(fail("message_not_found", post_id)),
            Some(row) if !row.is_me && !super::commit::load_group(&store, group_id)?.admin => {
                return Err(fail("not_author", post_id));
            }
            Some(_) => {}
        }
        let state = self.delete_post(group_id, post_id, now_ms).await?;
        let (name, params) = state_value(&state);
        if name == "sent" {
            let log_seq = params.get("log_seq").and_then(Value::as_u64).unwrap_or(0);
            return Ok(json!({ "post_id": post_id, "state": "deleted", "log_seq": log_seq }));
        }
        Ok(json!({ "post_id": post_id, "state": name, "params": params }))
    }

    pub(crate) async fn authorize_media_delete(
        &self,
        group: &[u8; 32],
        post: &str,
        now: u64,
    ) -> Result<(), SdkError> {
        self.require_current(group, now).await?;
        self.media_group_gate(group)?;
        let store = self.store_handle()?;
        let current = super::commit::load_group(&store, group)?;
        let rows = store.visible_history(group)?;
        match rows.iter().find(|row| row.post_id == post) {
            Some(row) if row.is_me || current.admin => Ok(()),
            Some(_) => Err(fail("not_author", post)),
            None => Err(fail("message_not_found", post)),
        }
    }

    pub(crate) fn fence_media_post(&self, group: &[u8; 32], post: &str) -> Result<(), SdkError> {
        let post_bytes = super::host::b64_fixed(post)?;
        super::media::fence_post(&self.store_handle()?, group, &post_bytes)?;
        crate::client::voice_played::clear_group_post_deferred(self.client, group, &post_bytes)
    }

    pub(crate) async fn leave(&self, group_id: &[u8; 32], now_ms: u64) -> Result<(), SdkError> {
        {
            let store = self.store_handle()?;
            let group = super::commit::load_group(&store, group_id)?;
            super::ownership::require_active(&group)?;
            // Replay may request a rejoin: reject a missing subject before that work too.
            super::presentation::subject(&store, &group, &display::our_p(&group.owner_seed))?;
        }
        self.push_events(self.apply(group_id, now_ms).await?);
        open_parts!(self, store, parts);
        let result = super::leave::request(self.client, &parts, group_id, now_ms).await;
        if result.is_ok() {
            crate::attachment_send::fence_group(group_id);
            crate::attachment_send::group_journal::fence_group(self.client, group_id)?;
        }
        result
    }

    pub(crate) async fn remove(
        &self,
        group_id: &[u8; 32],
        anchor: &str,
        ban: bool,
        now_ms: u64,
        operation: Option<&str>,
    ) -> Result<u64, SdkError> {
        self.require_current(group_id, now_ms).await?;
        open_parts!(self, store, parts);
        let mut refused = false;
        let result = admin::remove(&parts, group_id, anchor, ban, now_ms, &mut refused).await;
        if refused && let Some(operation) = operation {
            self.client.account_db()?.release_pending_operation(operation)?;
        }
        result
    }

    pub(crate) async fn unban_json(
        &self,
        group_id: &[u8; 32],
        anchor: &str,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        self.require_current(group_id, now_ms).await?;
        open_parts!(self, store, parts);
        match super::ban::unban(&parts, group_id, anchor, now_ms).await? {
            Some(log_seq) => Ok(json!({"state":"applied","log_seq":log_seq})),
            None => Ok(json!({"state":"unchanged"})),
        }
    }

    pub(crate) async fn settings_json(
        &self,
        group_id: &[u8; 32],
        body: &Value,
        config: &GatewaySessionConfig,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        let name = body.get("name").and_then(Value::as_str).filter(|text| !text.is_empty());
        let approval = body.get("approval").and_then(Value::as_bool);
        let push = body.get("push").and_then(Value::as_str);
        if name.is_none() && approval.is_none() && push.is_none() {
            return Err(fail("bad_request", "settings"));
        }
        let observed = super::settings::sequence(&self.store_handle()?, group_id)?;
        self.require_current(group_id, now_ms).await?;
        open_parts!(self, store, parts);
        if let Some(mode) = push {
            routes::set_push(
                &parts,
                self.client,
                config,
                group_id,
                routes::parse_mode(mode)?,
                now_ms,
            )
            .await?;
        }
        if name.is_some() || approval.is_some() {
            if push.is_some() {
                self.require_current(group_id, now_ms).await?;
            }
            super::settings::ensure_sequence(&store, group_id, observed)?;
            let seq = admin::set_named(&parts, group_id, name, approval, now_ms).await?;
            self.push_events(self.apply(group_id, now_ms).await?);
            return Ok(json!({ "state": "applied", "log_seq": seq }));
        }
        Ok(json!({ "state": "applied" }))
    }

    pub(crate) async fn catch_up_json(
        &self,
        group_id: &[u8; 32],
        skip: bool,
        now_ms: u64,
    ) -> Result<Value, SdkError> {
        if skip {
            return match self.rejoin(group_id, now_ms).await? {
                super::JoinOutcome::Pending { .. } => Ok(json!({ "state": "rejoining" })),
                super::JoinOutcome::Joined { .. } => self.info_json(group_id, now_ms),
                super::JoinOutcome::Refused { reason, .. } => Err(fail("rejoin_needed", reason)),
            };
        }
        self.push_events(self.apply(group_id, now_ms).await?);
        let store = self.store_handle()?;
        let group = super::commit::load_group(&store, group_id)?;
        let rejoining = store.pending()?.iter().any(|row| &row.group_id == group_id);
        let state = if rejoining {
            "rejoining"
        } else if group.applied_seq == group.log_seq {
            "idle"
        } else {
            "running"
        };
        Ok(json!({ "state": state, "done": group.applied_seq, "total": group.log_seq }))
    }

    pub(crate) async fn void_head(
        &self,
        group_id: &[u8; 32],
        log_seq: u64,
    ) -> Result<u64, SdkError> {
        open_parts!(self, store, parts);
        admin::void_head(&parts, group_id, log_seq).await
    }
}

async fn seed_owner(
    engine: &GroupEngine<'_>,
    group_id: &[u8; 32],
    now_ms: u64,
) -> Result<(), SdkError> {
    let store = engine.store_handle()?;
    let mut group = super::commit::load_group(&store, group_id)?;
    let opened = join::local_roster(engine.client, &group)?;
    let admission = super::roster::Admission {
        kind: ramflux_crypto::large_group::JoinKind::Invite.code(),
        join_pk_id: *blake3::hash(&group.join_pk).as_bytes(),
        raw: super::roster::raw(&opened),
    };
    let parts =
        Parts { mls: engine.runtime.mls(), store: &store, root: join::data_root(engine.client)? };
    let body = super::settings::seed_document(&group, &super::roster::state(&admission)?)?;
    let seq = super::admin::admin_state(&parts, &mut group, &body, now_ms).await?;
    super::roster::remember(&store, group_id, &admission)?;
    super::roster::activate(&store, group_id, &[opened.p])?;
    super::commit::assign_added_leaves(&parts, group_id, &[opened.p])?;
    group.log_seq = seq;
    store.put_group_progress(&group)
}

fn invite_value(invite: &super::InviteRecord, list: bool) -> Value {
    let mut row = json!({
        "invite_id": b64(&invite.invite_id),
        "link": posted_link(&invite.link),
        "max_uses": invite.max_uses,
        "uses_left": Value::Null,
        "expires_at": invite.expires_at,
    });
    if list && let Some(object) = row.as_object_mut() {
        object.insert("revoked".to_owned(), json!(invite.revoked));
    }
    row
}

fn posted_link(link: &str) -> String {
    if link.starts_with("ramflux://") {
        return link.to_owned();
    }
    format!("ramflux://group/join?l={}", percent_encode(link))
}

fn percent_encode(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
            continue;
        }
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        let Some(hi) = HEX.get(hi).copied() else {
            continue;
        };
        let Some(lo) = HEX.get(lo).copied() else {
            continue;
        };
        out.push('%');
        out.push(char::from(hi));
        out.push(char::from(lo));
    }
    out
}

/// Typed per-group refusals about the verified roster/owner (`policy_rejected`, `not_ready`).
fn degradable(error: &SdkError) -> bool {
    matches!(error, SdkError::Mls { code: "policy_rejected" | "not_ready", .. })
}

fn minimal_row(store: &Store, group: &GroupRow) -> Result<Value, SdkError> {
    let roster = store.roster(&group.group_id)?;
    Ok(json!({
        "group_id": b64(&group.group_id),
        "name": group.name,
        "state": if group.dissolved_seq.is_some() { "dissolved" } else { "active" },
        "owner": Value::Null,
        "roster_ready": false,
        "readiness": readiness_value(store, group, &roster, false)?,
    }))
}

fn known_owner(object: &serde_json::Map<String, Value>) -> bool {
    object.get("owner").is_some_and(|owner| !owner.is_null())
}

fn readiness_value(
    store: &Store,
    group: &GroupRow,
    roster: &[RosterEntry],
    owner_known: bool,
) -> Result<Value, SdkError> {
    let policy_ready = match super::ban_policy::require_ready(store, &group.group_id) {
        Ok(()) => true,
        Err(SdkError::Mls { code: "policy_not_ready", .. }) => false,
        Err(error) => return Err(error),
    };
    let own_p = display::our_p(&group.owner_seed);
    let snapshot_pending = !policy_ready || !roster.iter().any(|row| row.p == own_p);
    let rejoining = store.pending()?.iter().any(|row| row.group_id == group.group_id);
    let reasons: Vec<&str> = [
        (snapshot_pending, "snapshot_pending"),
        (group.applied_seq < group.log_seq, "catching_up"),
        (rejoining, "rejoin_pending"),
        (store.outbox(&group.group_id)?.is_some(), "outbox_pending"),
        (!owner_known, "owner_unknown"),
    ]
    .into_iter()
    .filter(|(pending, _)| *pending)
    .map(|(_, reason)| reason)
    .collect();
    Ok(json!({"ready": reasons.is_empty(), "reasons": reasons}))
}

fn info_value(
    engine: &GroupEngine<'_>,
    parts: &Parts<'_>,
    group: &GroupRow,
    activity: u64,
    now_ms: u64,
    lenient: bool,
) -> Result<Value, SdkError> {
    let roster = parts.store.roster(&group.group_id)?;
    let (unread, mentions) = unread_counts(engine, parts, group)?;
    let agents = roster.iter().filter(|row| row.ai_flag != 0).count();
    let view = parts.store.view(&group.group_id)?;
    let pending_requests = if group.admin {
        view.pending.as_ref().map(|rows| {
            rows.iter()
                .filter(|row| {
                    row.get("expires_at")
                        .and_then(Value::as_u64)
                        .is_some_and(|expiry| expiry > now_ms)
                })
                .count()
        })
    } else {
        None
    };
    let head_commit_log_seq = view.head_commit_log_seq.filter(|seq| *seq == group.log_seq);
    let last_log_seq = parts.store.observed_log_seq(group)?;
    let mut value = json!({
        "group_id": b64(&group.group_id),
        "state": if group.dissolved_seq.is_some() { "dissolved" } else { "active" },
        "dissolved_at_log_seq": group.dissolved_seq,
        "name": group.name,
        "avatar": if group.member && !group.removed { super::settings::avatar_view(parts.store, &group.group_id)? } else { Value::Null },
        "tier": 1000,
        "members": roster.len(),
        "leaves": group.leaf_count,
        "agents": agents,
        "approval": group.approval,
        "my_role": members::my_role(group),
        "host_node": group.host_node_id,
        "push": routes::mode_name(parts.store.push_mode(&group.group_id)?),
        "catch_up": catch_up_view(parts, group)?,
        "privacy_delay": privacy_view(parts, group, now_ms)?,
        "quota": Value::Null,
        "last_log_seq": last_log_seq,
        "pending_requests": pending_requests,
        "head_commit_log_seq": head_commit_log_seq,
        "last_activity_at": activity,
        "unread": unread,
        "unread_mentions": mentions,
        "read_log_seq": group.read_log_seq,
        "last_post": last_post(engine, group, &roster)?,
        "warnings": warning_rows(&group.warnings),
    });
    let object = value.as_object_mut().ok_or_else(|| fail("internal", "group info object"))?;
    // A fresh joiner has no verified roster until its first snapshot: show no owner, never an
    // unverified one. Roster presentation also requires a resolved, verified owner.
    let mut ready = !roster.is_empty() || group.dissolved_seq.is_some();
    if ready && let Err(error) = super::closure::owner_fields(parts.store, group, object) {
        if !lenient || !degradable(&error) {
            return Err(error);
        }
        tracing::warn!(group_id = %b64(&group.group_id), %error, "group row owner not verifiable");
        ready = false;
    }
    if !ready {
        object.insert("owner".to_owned(), Value::Null);
    }
    let owner_known = known_owner(object);
    object.insert("roster_ready".to_owned(), json!(ready && owner_known));
    object
        .insert("readiness".to_owned(), readiness_value(parts.store, group, &roster, owner_known)?);
    Ok(value)
}

fn catch_up_view(parts: &Parts<'_>, group: &GroupRow) -> Result<Value, SdkError> {
    let rejoining = parts.store.pending()?.iter().any(|row| row.group_id == group.group_id);
    let state = if rejoining {
        "rejoining"
    } else if group.applied_seq == group.log_seq {
        "idle"
    } else {
        "running"
    };
    Ok(json!({ "state": state, "done": group.applied_seq, "total": group.log_seq }))
}

fn privacy_view(parts: &Parts<'_>, group: &GroupRow, now_ms: u64) -> Result<Value, SdkError> {
    if post::privacy_skips(group.leaf_count) {
        return Ok(Value::Null);
    }
    let row = parts.store.privacy(&group.group_id)?;
    if row.roll_appended_at_ms == 0 {
        return Ok(json!({ "send_after": Value::Null }));
    }
    let settle = settle_at_ms(now_ms, row.roll_appended_at_ms, row.u_ms);
    if now_ms < settle {
        Ok(json!({ "send_after": settle }))
    } else {
        Ok(json!({ "send_after": Value::Null }))
    }
}

fn warning_rows(raw: &[super::presentation::WarningRow]) -> Vec<Value> {
    raw.iter().map(|row| json!({"code":row.code,"params":row.params})).collect()
}

fn activity_of(parts: &Parts<'_>, group: &GroupRow) -> Result<u64, SdkError> {
    let hist = parts
        .store
        .visible_history(&group.group_id)?
        .into_iter()
        .filter_map(|row| row.appended_at)
        .max()
        .unwrap_or(0);
    let service =
        parts.store.services(&group.group_id)?.iter().map(|row| row.appended_at).max().unwrap_or(0);
    Ok(group.last_commit_ms.max(group.created_at_ms).max(hist).max(service))
}

fn member_row(
    engine: &GroupEngine<'_>,
    group: &GroupRow,
    entry: &RosterEntry,
    mine: [u8; 32],
) -> Value {
    let is_me = entry.p == mine;
    let resolved = if is_me {
        resolve_display(None, local_name(engine.client).as_deref(), true)
    } else {
        let contact = contact_name(engine.client, &entry.anchor);
        resolve_display(contact.as_deref(), entry.self_name.as_deref(), false)
    };
    json!({
        "anchor": entry.anchor,
        "display": resolved.display,
        "display_source": resolved.display_source,
        "role": role_name(group, entry),
        "ai_flag": entry.ai_flag != 0,
        "devices": entry.devices,
        "is_me": is_me,
    })
}

fn role_name(group: &GroupRow, entry: &RosterEntry) -> &'static str {
    if entry.p == group.owner_p || entry.role == host::ROLE_OWNER {
        "owner"
    } else if entry.role == host::ROLE_ADMIN {
        "admin"
    } else {
        "member"
    }
}

fn local_name(client: &crate::RamfluxClient) -> Option<String> {
    let raw = client.born_v3_account.as_ref()?.record().body.profile.display_name.clone();
    display::clean_self_name(&raw).ok().flatten()
}

fn contact_name(client: &crate::RamfluxClient, anchor: &str) -> Option<String> {
    if anchor.is_empty() || !client.friend_link_peer_is_accepted(anchor).unwrap_or(false) {
        return None;
    }
    let entry = client.contact_entry(anchor).ok()?;
    entry
        .get("display_name")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

pub(super) fn enrich_request(engine: &GroupEngine<'_>, row: &Value) -> Value {
    let anchor = row.get("anchor").and_then(Value::as_str).unwrap_or("");
    let self_name = row.get("self_name").and_then(Value::as_str);
    let contact = contact_name(engine.client, anchor);
    let resolved = resolve_display(contact.as_deref(), self_name, false);
    json!({
        "request_id": row.get("request_id").cloned().unwrap_or(Value::Null),
        "anchor": anchor,
        "display": resolved.display,
        "display_source": resolved.display_source,
        "ai_flag": row.get("ai_flag").cloned().unwrap_or(Value::Bool(false)),
        "requested_at": row.get("requested_at").cloned().unwrap_or(Value::Null),
        "expires_at": row.get("expires_at").cloned().unwrap_or(Value::Null),
    })
}

fn request_start(cursor: Option<&str>, rows: &[Value]) -> usize {
    let Some(cursor) = cursor.filter(|text| !text.is_empty()) else {
        return 0;
    };
    rows.iter()
        .position(|row| row.get("request_id").and_then(Value::as_str) == Some(cursor))
        .map_or(0, |index| index.saturating_add(1))
}

fn one_outbound(group_id: &[u8; 32], body: &Value) -> Result<Outbound, SdkError> {
    let text = body.get("text").and_then(Value::as_str);
    let card = body.get("card_json").and_then(Value::as_str);
    let media = body.get("media").filter(|value| !value.is_null());
    let mut kinds = 0u8;
    if text.is_some() {
        kinds = kinds.saturating_add(1);
    }
    if card.is_some() {
        kinds = kinds.saturating_add(1);
    }
    if media.is_some() {
        kinds = kinds.saturating_add(1);
    }
    if kinds != 1 {
        return Err(invalid("text|media|card_json"));
    }
    if let Some(text) = text {
        return Ok(Outbound::Text(text.to_owned()));
    }
    if let Some(card) = card {
        let canonical = super::card_surface::validate_outbound_card_json(group_id, card)?;
        return Ok(Outbound::Card(canonical));
    }
    Err(invalid("text|card_json"))
}

fn mention_list(body: &Value) -> Result<Vec<String>, SdkError> {
    match body.get("mentions") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) if items.len() <= 50 => {
            Ok(items.iter().filter_map(|item| item.as_str().map(str::to_owned)).collect())
        }
        Some(Value::Array(_)) => Err(fail("bad_request", "mentions")),
        Some(_) => Err(invalid("mentions")),
    }
}

fn mention_keys(
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    mentions: &[String],
) -> Result<Vec<[u8; 32]>, SdkError> {
    let roster = parts.store.roster(group_id)?;
    let mut keys = Vec::new();
    for anchor in mentions {
        if let Some(row) = roster.iter().find(|row| row.anchor == *anchor) {
            keys.push(row.mention_key);
        }
    }
    Ok(keys)
}

pub(super) fn state_value(state: &SendState) -> (String, Value) {
    match state {
        SendState::Sent { log_seq } => ("sent".to_owned(), json!({ "log_seq": log_seq })),
        SendState::Queued { reason } => {
            ("queued".to_owned(), json!({ "reason": queue_reason(reason) }))
        }
        SendState::DelayedPrivacy { send_after, delay_s } => {
            ("delayed_privacy".to_owned(), json!({ "send_after": send_after, "delay_s": delay_s }))
        }
        SendState::RateLimited { bucket } => {
            ("rate_limited".to_owned(), json!({ "bucket": bucket }))
        }
        SendState::Failed { reason } => ("failed".to_owned(), json!({ "reason": reason })),
    }
}

fn queue_reason(raw: &str) -> &'static str {
    match raw {
        "fetching_tokens" => "fetching_tokens",
        "host_unreachable" => "host_unreachable",
        _ => "catching_up",
    }
}

pub(super) fn enrich_service(
    engine: &GroupEngine<'_>,
    mut value: Value,
    kind: &str,
) -> Result<Value, SdkError> {
    fn enrich(engine: &GroupEngine<'_>, author: &mut Value) -> Result<(), SdkError> {
        let is_me = author.get("is_me").and_then(Value::as_bool).unwrap_or(false);
        let anchor = author.get("anchor").and_then(Value::as_str).unwrap_or("");
        let contact = if is_me { None } else { contact_name(engine.client, anchor) };
        let local = is_me.then(|| local_name(engine.client)).flatten();
        let name = local.as_deref().or_else(|| author.get("display").and_then(Value::as_str));
        let resolved = resolve_display(contact.as_deref(), name, is_me);
        let object =
            author.as_object_mut().ok_or_else(|| fail("internal", "service author object"))?;
        object.insert("display".to_owned(), json!(resolved.display));
        object.insert("display_source".to_owned(), json!(resolved.display_source));
        Ok(())
    }
    if let Some(rows) = value.get_mut("changes").and_then(Value::as_array_mut) {
        for row in rows {
            enrich(engine, row)?;
        }
    }
    if !super::closure::unattributed_service(kind, &value)
        && let Some(by) = value.get_mut("by")
    {
        enrich(engine, by)?;
    }
    Ok(value)
}

/// The account anchor of this device's own verified roster leaf; empty until the roster has it.
fn own_anchor(roster: &[RosterEntry], mine: [u8; 32]) -> &str {
    roster.iter().find(|entry| entry.p == mine).map_or("", |entry| entry.anchor.as_str())
}

/// A post is the account's own when this device wrote it or a sibling leaf with the same
/// verified account anchor did. Every read surface uses this one rule.
fn own_post(row: &HistoryRow, mine_anchor: &str) -> bool {
    row.is_me || !mine_anchor.is_empty() && row.author_anchor == mine_anchor
}

fn history_value(
    engine: &GroupEngine<'_>,
    store: &Store,
    group_id: &[u8; 32],
    roster: &[RosterEntry],
    row: &HistoryRow,
    mine: [u8; 32],
) -> Result<Value, SdkError> {
    let mine_anchor = own_anchor(roster, mine);
    let is_me = own_post(row, mine_anchor);
    let author = author_value(engine, roster, &row.author_p, is_me, mine);
    let voice_played = row
        .attachments
        .iter()
        .any(|item| item.voice_note == Some(true))
        .then(|| crate::client::voice_played::is_group_post_played(store, group_id, &row.post_id))
        .transpose()?;
    Ok(json!({
        "log_seq": row.log_seq,
        "appended_at": row.appended_at,
        "kind": row.kind,
        "post_id": row.post_id,
        "author": author,
        "body": row.body,
        "mentions": row.mentions,
        "reply_to": row.reply_to,
        "attachments": row
            .attachments
            .iter()
            .map(|item| crate::client::voice_played::group_attachment_value(item, voice_played))
            .collect::<Vec<_>>(),
        "state": history_state(&row.state),
        "send": row.send.as_ref().map(send_value),
        "revision": row.revision,
        "edited_at": row.edited_at,
        "reactions": super::mutation::reaction_summary(row, mine_anchor),
    }))
}

/// A queued row exposes only the documented queue reasons, whatever raw reason was stored.
fn send_value(send: &Value) -> Value {
    let mut out = send.clone();
    if out.get("state").and_then(Value::as_str) == Some("queued")
        && let Some(reason) = out.get("reason").and_then(Value::as_str)
    {
        out["reason"] = json!(queue_reason(reason));
    }
    out
}

fn history_state(state: &str) -> &str {
    match state {
        "sent" => "visible",
        other => other,
    }
}

fn author_value(
    engine: &GroupEngine<'_>,
    roster: &[RosterEntry],
    author_p: &str,
    is_me: bool,
    mine: [u8; 32],
) -> Value {
    let entry = roster.iter().find(|row| b64(&row.p) == author_p || (is_me && row.p == mine));
    let anchor = entry.map_or("", |row| row.anchor.as_str());
    let self_name = entry.and_then(|row| row.self_name.as_deref());
    let ai = entry.is_some_and(|row| row.ai_flag != 0);
    let resolved = if is_me {
        resolve_display(None, local_name(engine.client).as_deref(), true)
    } else {
        let contact = contact_name(engine.client, anchor);
        resolve_display(contact.as_deref(), self_name, false)
    };
    json!({
        "anchor": anchor,
        "display": resolved.display,
        "display_source": resolved.display_source,
        "ai_flag": ai,
        "is_me": is_me,
    })
}

fn last_post(
    engine: &GroupEngine<'_>,
    group: &GroupRow,
    roster: &[RosterEntry],
) -> Result<Option<Value>, SdkError> {
    let mut rows = engine.store_handle()?.visible_history(&group.group_id)?;
    rows.retain(|row| (row.kind == "text" || row.kind == "attachment") && row.log_seq.is_some());
    rows.sort_by_key(|left| std::cmp::Reverse(left.log_seq));
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let mine = display::our_p(&group.owner_seed);
    let author =
        author_value(engine, roster, &row.author_p, own_post(row, own_anchor(roster, mine)), mine);
    Ok(Some(crate::client::voice_played::group_last_post_value(row, &author)))
}

pub(super) fn unread_counts(
    engine: &GroupEngine<'_>,
    parts: &Parts<'_>,
    group: &GroupRow,
) -> Result<(u64, u64), SdkError> {
    let mine = display::our_p(&group.owner_seed);
    let material = join::local_material(engine.client).ok();
    let history = parts.store.history(&group.group_id)?;
    let roster = parts.store.roster(&group.group_id)?;
    let mine_anchor = own_anchor(&roster, mine);
    let anchor = material
        .as_ref()
        .map(|item| item.anchor.as_str())
        .filter(|item| !item.is_empty())
        .unwrap_or(mine_anchor);
    let mine_posts: Vec<&str> = history
        .iter()
        .filter(|row| own_post(row, anchor))
        .map(|row| row.post_id.as_str())
        .collect();
    let mut unread = 0u64;
    let mut mentions = 0u64;
    for row in &history {
        let Some(seq) = row.log_seq else { continue };
        if own_post(row, anchor)
            || seq <= group.read_log_seq
            || history_state(&row.state) != "visible"
            || super::media::deleted_seq(parts.store, &group.group_id, &row.post_id)?.is_some()
        {
            continue;
        }
        unread = unread.saturating_add(1);
        let named = row
            .mentions
            .iter()
            .any(|item| (!anchor.is_empty() && item == anchor) || item == &b64(&mine));
        let replied = row.reply_to.as_deref().is_some_and(|id| mine_posts.contains(&id));
        if named || replied {
            mentions = mentions.saturating_add(1);
        }
    }
    Ok((unread, mentions))
}

fn invalid(what: &str) -> SdkError {
    SdkError::LocalBusRefused {
        code: "InvalidArgument".to_owned(),
        message: what.to_owned(),
        body: Box::new(json!({ "field": what })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post_by(author_anchor: &str, is_me: bool) -> HistoryRow {
        HistoryRow {
            log_seq: Some(7),
            appended_at: Some(1),
            post_id: "post".to_owned(),
            kind: "text".to_owned(),
            body: "hello".to_owned(),
            author_p: String::new(),
            author_anchor: author_anchor.to_owned(),
            is_me,
            state: "sent".to_owned(),
            send: None,
            attachments: Vec::new(),
            mentions: Vec::new(),
            reply_to: None,
            revision: 1,
            edited_at: None,
            reactions: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn sibling_device_post_of_the_same_account_is_own() {
        assert!(own_post(&post_by("account-x", false), "account-x"), "sibling leaf post");
        assert!(own_post(&post_by("", true), "account-x"), "this device's post");
        assert!(!own_post(&post_by("account-y", false), "account-x"), "another account");
        assert!(!own_post(&post_by("", false), ""), "unknown anchors never match");
    }

    #[test]
    fn state_value_omits_removed_daily_quota_fields() {
        for bucket in ["post", "commit", "open"] {
            let (name, detail) = state_value(&SendState::RateLimited { bucket });
            assert_eq!(name, "rate_limited");
            assert_eq!(detail, json!({ "bucket": bucket }));
        }
    }

    fn seeded_group_row(group_id: [u8; 32], log_seq: u64, read_log_seq: u64) -> GroupRow {
        GroupRow {
            group_id,
            name: "Confirmed Read Group".to_owned(),
            host_node_id: "node.test".to_owned(),
            approval: false,
            created_at_ms: 1_700_000_000_000,
            joined_at_ms: 1_700_000_000_000,
            owner_seed: [3_u8; 32],
            owner_p: [4_u8; 32],
            authority_hash: group_id,
            ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
            dissolved_seq: None,
            join_pk: vec![5_u8; 32],
            join_sk: [6_u8; 32],
            mention_key: [7_u8; 32],
            epoch: 1,
            log_seq,
            applied_seq: log_seq,
            te: 1,
            floor_seq: 1,
            leaf_count: 2,
            own_leaf: 0,
            admin: true,
            read_log_seq,
            genesis: Vec::new(),
            token_root_pk: [8_u8; 32],
            warnings: Vec::new(),
            open_per_day: 0,
            open_spent: 0,
            member: true,
            removed: false,
            last_commit_ms: 0,
        }
    }

    fn sample_accepted_tombstone(group_id: [u8; 32]) -> ramflux_crypto::large_group::Envelope {
        use ramflux_crypto::large_group::{
            EnvAuth, EnvHeader, EnvKind, Envelope, Lifecycle, Token, TokenBucket,
        };
        Envelope {
            header: EnvHeader {
                group_id,
                authority_hash: group_id,
                ban_set_hash: ramflux_crypto::large_group::empty_ban_set_hash(&group_id),
                revoke_ban_ids: Vec::new(),
                lifecycle: Lifecycle::None,
                kind: EnvKind::Tombstone,
                epoch: 1,
                post_id: [9_u8; 16],
                bucket: Some(TokenBucket::Post),
                tags: [[0_u8; 16]; 8],
                del_hash: None,
                blob_ref: None,
                welcome_ref: None,
                added_p: Vec::new(),
                added_nonces: Vec::new(),
                removed: Vec::new(),
                join_pk_new: None,
                auth: EnvAuth::Token(Token { te: 1, input: [11_u8; 32], tag: [12_u8; 32] }),
            },
            payload: vec![1, 2, 3, 4],
        }
    }

    #[test]
    fn mark_read_accepts_confirmed_sent_seq_before_catch_up_and_clamps_unconfirmed_seq()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture =
            crate::client::native_test_support::account::blocking("group-mark-read", "local")?;
        let client = &fixture.client;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        let engine = GroupEngine::new(client, runtime);
        let store = engine.store_handle()?;
        let group_id = [42_u8; 32];
        store.put_group(&seeded_group_row(group_id, 64, 64))?;

        // Negative control 1: benign out-of-range log_seq > observed ceiling (64) clamps cleanly
        // without error or pre-advancing read_sync::POSITION past 64.
        let clamped_initial = engine.mark_read_json(&group_id, 65)?;
        assert_eq!(
            clamped_initial,
            json!({ "read_log_seq": 64, "unread": 0, "unread_mentions": 0 })
        );
        assert_eq!(store.group(&group_id)?.expect("test: group row").read_log_seq, 64);
        assert_eq!(
            store.read::<u64>(super::super::read_sync::POSITION, &group_id)?.unwrap_or(0),
            0
        );

        // Negative control 2: a queued/pending local row (log_seq: None) must not inflate ceiling.
        let mut pending = post_by("account-x", true);
        pending.post_id = b64(&[64_u8; 16]);
        pending.log_seq = None;
        pending.state = "pending".to_owned();
        store.put_history(&group_id, &[pending])?;
        let clamped_pending = engine.mark_read_json(&group_id, 65)?;
        assert_eq!(clamped_pending["read_log_seq"], json!(64));
        assert_eq!(store.group(&group_id)?.expect("test: group row").read_log_seq, 64);

        // Positive proof: host-confirmed group.send row at log_seq=65 while group.log_seq is 64.
        let mut sent = post_by("account-x", true);
        sent.post_id = b64(&[65_u8; 16]);
        sent.log_seq = Some(65);
        sent.state = "sent".to_owned();
        let _ = engine.take_events();
        store.put_history(&group_id, &[sent])?;

        let marked = engine.mark_read_json(&group_id, 65)?;
        assert_eq!(marked, json!({ "read_log_seq": 65, "unread": 0, "unread_mentions": 0 }));
        let events = engine.take_events();
        assert_eq!(events.len(), 1, "test: mark_read_json must emit one read event");
        assert_eq!(events[0].read_log_seq, Some(65));
        assert_eq!(store.group(&group_id)?.expect("test: group row").read_log_seq, 65);
        assert_eq!(engine.history_json(&group_id, None, None, None)?["last_log_seq"], json!(65));
        let current_row = store.group(&group_id)?.expect("test: active row");
        let parts =
            Parts { mls: engine.runtime.mls(), store: &store, root: join::data_root(client)? };
        assert_eq!(catch_up_view(&parts, &current_row)?["state"], json!("idle"));

        // Negative control 3: sent_log_seq + 10 (75) clamps to 65 and MUST NOT poison unread
        // counts when a peer post subsequently arrives at log_seq = 66.
        let clamped_beyond_sent = engine.mark_read_json(&group_id, 75)?;
        assert_eq!(clamped_beyond_sent["read_log_seq"], json!(65));
        assert_eq!(store.group(&group_id)?.expect("test: group row").read_log_seq, 65);
        assert_eq!(
            store.read::<u64>(super::super::read_sync::POSITION, &group_id)?,
            Some(65),
            "test: persisted POSITION must record clamped ceiling, never unclamped future seq"
        );

        let mut peer_post = post_by("peer-account", false);
        peer_post.post_id = b64(&[66_u8; 16]);
        peer_post.log_seq = Some(66);
        peer_post.state = "sent".to_owned();
        store.put_history(&group_id, &[peer_post])?;
        let mut at_66 = store.group(&group_id)?.expect("test: row at 66");
        at_66.log_seq = 66;
        at_66.applied_seq = 66;
        store.put_group_progress(&at_66)?;
        let refreshed_66 = store.group(&group_id)?.expect("test: refreshed row at 66");
        assert_eq!(refreshed_66.read_log_seq, 65);
        assert_eq!(
            unread_counts(&engine, &parts, &refreshed_66)?,
            (1, 0),
            "test: peer post arriving after clamped mark_read(75) must still count as unread"
        );

        // Accepted op ceiling + remote read-through clamping until catch-up reaches 99.
        store.note_accepted(&group_id, 67, &sample_accepted_tombstone(group_id).encode())?;
        assert_eq!(engine.mark_read_json(&group_id, 67)?["read_log_seq"], json!(67));
        assert_eq!(engine.mark_read_json(&group_id, 68)?["read_log_seq"], json!(67));
        store.write(super::super::read_sync::POSITION, &group_id, &99_u64)?;
        store.put_group_progress(&store.group(&group_id)?.expect("test: group row"))?;
        assert_eq!(store.group(&group_id)?.expect("test: clamped row").read_log_seq, 67);
        let mut caught_up = store.group(&group_id)?.expect("test: caught-up base");
        caught_up.log_seq = 99;
        caught_up.applied_seq = 99;
        store.put_group_progress(&caught_up)?;
        assert_eq!(store.group(&group_id)?.expect("test: caught-up row").read_log_seq, 99);
        drop(fixture);
        Ok(())
    }

    #[test]
    fn unread_counts_and_mark_read_event_ignore_non_post_log_entries_and_own_or_deleted_posts()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture =
            crate::client::native_test_support::account::blocking("group-unread-posts", "local")?;
        let client = &fixture.client;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        let engine = GroupEngine::new(client, runtime);
        let store = engine.store_handle()?;
        let group_id = [44_u8; 32];
        let row = seeded_group_row(group_id, 25, 10);
        let mine_p = b64(&display::our_p(&row.owner_seed));
        store.put_group(&row)?;

        // Sequences 11..=25 span 15 log entries, mostly Roll/State/Commit/Admin entries plus
        // one deleted post (14) and one own post (16), and only 2 visible peer posts (12, 18).
        let mut peer_plain = post_by("peer-a", false);
        peer_plain.post_id = b64(&[12_u8; 16]);
        peer_plain.log_seq = Some(12);

        let mut peer_deleted = post_by("peer-a", false);
        peer_deleted.post_id = b64(&[14_u8; 16]);
        peer_deleted.log_seq = Some(14);
        peer_deleted.state = "deleted".to_owned();

        let mut own = post_by("local-self", true);
        own.post_id = b64(&[16_u8; 16]);
        own.log_seq = Some(16);

        let mut peer_mention = post_by("peer-b", false);
        peer_mention.post_id = b64(&[18_u8; 16]);
        peer_mention.log_seq = Some(18);
        peer_mention.mentions = vec![mine_p];

        store.put_history(&group_id, &[peer_plain, peer_deleted, own, peer_mention])?;

        // Negative control: log_seq - read_log_seq is 15, but unread visible peer posts are 2.
        let event_at_10 = engine.mark_read(&group_id, 10)?;
        assert_eq!(event_at_10.read_log_seq, Some(10));
        assert_eq!(event_at_10.unread, Some(2));
        assert_eq!(event_at_10.unread_mentions, Some(1));

        let marked_12 = engine.mark_read_json(&group_id, 12)?;
        assert_eq!(marked_12, json!({ "read_log_seq": 12, "unread": 1, "unread_mentions": 1 }));

        let clamped_all = engine.mark_read_json(&group_id, 500)?;
        assert_eq!(clamped_all, json!({ "read_log_seq": 25, "unread": 0, "unread_mentions": 0 }));
        drop(fixture);
        Ok(())
    }

    #[test]
    fn departed_group_caps_observed_log_seq_at_departure_position()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture =
            crate::client::native_test_support::account::blocking("group-departed-cap", "local")?;
        let client = &fixture.client;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        let engine = GroupEngine::new(client, runtime);
        let store = engine.store_handle()?;
        let group_id = [43_u8; 32];
        let mut departed = seeded_group_row(group_id, 50, 50);
        departed.removed = true;
        departed.member = false;
        store.put_group(&departed)?;

        let mut trailing = post_by("account-x", true);
        trailing.post_id = b64(&[55_u8; 16]);
        trailing.log_seq = Some(55);
        store.put_history(&group_id, &[trailing])?;
        store.note_accepted(&group_id, 58, &sample_accepted_tombstone(group_id).encode())?;

        assert_eq!(
            store.observed_log_seq(&departed)?,
            50,
            "test: departed member observed_log_seq must stay capped at departure log_seq"
        );
        assert_eq!(engine.history_json(&group_id, None, None, None)?["last_log_seq"], json!(50));
        store.write(super::super::read_sync::POSITION, &group_id, &58_u64)?;
        store.put_group_progress(&departed)?;
        assert_eq!(store.group(&group_id)?.expect("test: departed row").read_log_seq, 50);
        drop(fixture);
        Ok(())
    }

    #[test]
    fn pre_snapshot_sibling_posts_use_account_anchor_fallback_and_exclude_from_unread()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = crate::client::native_test_support::account::blocking(
            "group-pre-snapshot-sibling-unread",
            "local",
        )?;
        let client = &fixture.client;
        let own_anchor = client.own_account_anchor()?;
        let mut slot = None;
        let runtime = client.mls_runtime(&mut slot)?;
        let engine = GroupEngine::new(client, runtime);
        let store = engine.store_handle()?;
        let group_id = [45_u8; 32];
        let row = seeded_group_row(group_id, 20, 10);
        let mine_p = b64(&display::our_p(&row.owner_seed));
        store.put_group(&row)?;

        // No roster snapshot is written yet (`mine_anchor` from roster::snapshot is empty),
        // simulating a freshly joined group before its first roster snapshot refresh.
        let mut sibling_post = post_by("sibling-pseudonym", false);
        sibling_post.post_id = b64(&[11_u8; 16]);
        sibling_post.log_seq = Some(11);
        sibling_post.author_anchor = own_anchor;
        sibling_post.mentions = vec![mine_p.clone()];

        let mut peer_post = post_by("foreign-peer", false);
        peer_post.post_id = b64(&[12_u8; 16]);
        peer_post.log_seq = Some(12);
        peer_post.author_anchor = "foreign-root-anchor".to_owned();
        peer_post.mentions = vec![mine_p];

        store.put_history(&group_id, &[sibling_post.clone(), peer_post.clone()])?;
        let counts = engine.mark_read(&group_id, 10)?;
        assert_eq!(
            counts.unread,
            Some(1),
            "pre-snapshot sibling-device post sharing own_account_anchor must not increment unread"
        );
        assert_eq!(
            counts.unread_mentions,
            Some(1),
            "pre-snapshot sibling-device post must not self-increment unread_mentions"
        );

        // Negative control: changing author_anchor to another peer's anchor increments both to 2.
        sibling_post.author_anchor = "second-foreign-anchor".to_owned();
        store.put_history(&group_id, &[sibling_post, peer_post])?;
        let foreign_counts = engine.mark_read(&group_id, 10)?;
        assert_eq!(
            foreign_counts.unread,
            Some(2),
            "negative control: distinct peer anchor must count as unread"
        );
        assert_eq!(foreign_counts.unread_mentions, Some(2));

        // Verify send_op binding in mls_kv replays identical post_id and rejects payload mutation.
        let p1 = store.lookup_or_bind_send_op(&group_id, "op-1", "fp-a", || Ok([9_u8; 16]))?;
        let p2 = store.lookup_or_bind_send_op(&group_id, "op-1", "fp-a", || Ok([8_u8; 16]))?;
        assert_eq!(p1, [9_u8; 16]);
        assert_eq!(p2, p1, "same (group_id, operation_id, fingerprint) must replay exact post_id");
        assert!(
            matches!(
                store.lookup_or_bind_send_op(&group_id, "op-1", "fp-mutated", || Ok([7_u8; 16])),
                Err(SdkError::OperationReconciliationRequired(_))
            ),
            "negative control: mutated payload under same operation_id must fail OperationReconciliationRequired"
        );
        drop(fixture);
        Ok(())
    }
}
