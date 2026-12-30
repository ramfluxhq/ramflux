// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Device-local push mode and the host route register / delete pair.

#![allow(clippy::too_many_arguments)]

use ramflux_crypto::large_group::LgWriter;

use super::Parts;
use super::commit::{self, require_member};
use super::host::{b64, b64_bytes, fail, put_var, random_bytes};
use super::session::ident_call;
use super::store::{GroupRow, LocalRoute};
use crate::SdkError;
use crate::gateway::{GatewayPushProvider, GatewayPushRouteRegistration, GatewaySessionConfig};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const RENEW_DAYS: u64 = 7;
pub(crate) const MODE_NONE: u8 = 0;
pub(crate) const MODE_MENTIONS: u8 = 1;
pub(crate) const MODE_ALL: u8 = 2;

pub(crate) fn mode_name(mode: u8) -> &'static str {
    match mode {
        MODE_ALL => "all",
        MODE_NONE => "none",
        _ => "mentions_replies",
    }
}

pub(crate) fn parse_mode(text: &str) -> Result<u8, SdkError> {
    match text {
        "none" => Ok(MODE_NONE),
        "all" => Ok(MODE_ALL),
        "mentions_replies" => Ok(MODE_MENTIONS),
        _ => Err(fail("bad_request", "push mode")),
    }
}

/// Eight tags. The first slots are keyed BLAKE3 of `post_id`; the rest are the caller's padding.
pub(crate) fn post_tags(
    post_id: &[u8; 16],
    mention_keys: &[[u8; 32]],
    mut padding: impl FnMut() -> Result<[u8; 16], SdkError>,
) -> Result<[[u8; 16]; 8], SdkError> {
    let mut tags = [[0u8; 16]; 8];
    let mut used = 0usize;
    for key in mention_keys.iter().take(8) {
        let hash = blake3::keyed_hash(key, post_id);
        let bytes = hash.as_bytes();
        let slice = bytes.get(..16).ok_or_else(|| fail("internal", "tag"))?;
        let tag = <[u8; 16]>::try_from(slice).map_err(|_| fail("internal", "tag"))?;
        let Some(slot) = tags.get_mut(used) else {
            break;
        };
        *slot = tag;
        used = used.saturating_add(1);
    }
    while used < 8 {
        let Some(slot) = tags.get_mut(used) else {
            break;
        };
        *slot = padding()?;
        used = used.saturating_add(1);
    }
    Ok(tags)
}

pub(crate) fn is_group_archived(client: &crate::RamfluxClient, group_id: &[u8; 32]) -> bool {
    let key = format!("mls:{}", b64(group_id));
    client
        .account_db()
        .ok()
        .and_then(|db| db.peek_conversation_list_state(&key).ok())
        .is_some_and(|state| state.archived)
}

pub(crate) async fn set_push(
    parts: &Parts<'_>,
    client: &crate::RamfluxClient,
    config: &GatewaySessionConfig,
    group_id: &[u8; 32],
    mode: u8,
    now_ms: u64,
) -> Result<(), SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    require_member(&group)?;
    parts.store.put_push_mode(group_id, mode)?;
    if mode == MODE_NONE || is_group_archived(client, group_id) {
        delete_route(parts, &group).await?;
        return Ok(());
    }
    let day = now_ms / DAY_MS;
    let current = parts.store.route_of(group_id)?;
    let stale = match &current {
        None => true,
        Some(row) => day.saturating_sub(row.registered_day) >= RENEW_DAYS,
    };
    if stale {
        register_route(parts, client, config, &group, mode, day, now_ms).await?;
    }
    Ok(())
}

/// Best-effort host push route synchronization on group archive (`MODE_NONE` route deletion)
/// and unarchive (restoring the user's saved push mode when active and push-configured).
pub(crate) async fn sync_archive_route(
    parts: &Parts<'_>,
    client: &crate::RamfluxClient,
    config: &GatewaySessionConfig,
    group_id: &[u8; 32],
    archived: bool,
    now_ms: u64,
) {
    let Ok(Some(group)) = parts.store.group(group_id) else {
        return;
    };
    let deadline = std::time::Duration::from_millis(1500);
    if archived {
        let _ = tokio::time::timeout(deadline, delete_route(parts, &group)).await;
        return;
    }
    if !group.member || group.removed || group.dissolved_seq.is_some() {
        return;
    }
    let Ok(mode) = parts.store.push_mode(group_id) else {
        return;
    };
    if mode == MODE_NONE || parts.store.route_of(group_id).ok().flatten().is_some() {
        return;
    }
    if raw_registration(client).is_err() {
        return;
    }
    let day = now_ms / DAY_MS;
    let _ = tokio::time::timeout(
        deadline,
        register_route(parts, client, config, &group, mode, day, now_ms),
    )
    .await;
}

pub(crate) async fn delete_route(parts: &Parts<'_>, group: &GroupRow) -> Result<(), SdkError> {
    let Some(route) = parts.store.route_of(&group.group_id)? else {
        return Ok(());
    };
    let mut body = LgWriter::default();
    body.fixed(&route.rt);
    put_var(&mut body, &route.del_secret);
    let reply = ident_call(
        &group.host_node_id,
        &parts.root,
        group.group_id,
        "route.delete",
        &body.finish(),
    )
    .await?;
    if reply.status != "ok" && reply.status != "not_found" {
        return Err(fail(super::session::status_code(&reply.status), reply.status));
    }
    parts.store.clear_route(&group.group_id)
}

/// Retiring a terminal group's own route never delays durable closure acceptance indefinitely.
pub(super) async fn cleanup_closed(parts: &Parts<'_>, group: &GroupRow) {
    let deadline = std::time::Duration::from_secs(1);
    let _ = tokio::time::timeout(deadline, delete_route(parts, group)).await;
}

/// Days after which the host has dropped a route on its own (`ROUTE_DAYS` on the host).
const HOST_ROUTE_DAYS: u64 = 8;

/// A retired group's route is deleted on every maintenance turn until the host confirms, or the
/// host's own expiry has passed (then only the local row is dropped). Nothing else of the group
/// is kept for this.
pub(super) async fn retire_pending(parts: &Parts<'_>, group: &GroupRow, now_ms: u64) {
    let Ok(Some(route)) = parts.store.route_of(&group.group_id) else { return };
    if route.registered_day.saturating_add(HOST_ROUTE_DAYS) <= now_ms / DAY_MS {
        let _ = parts.store.clear_route(&group.group_id);
        return;
    }
    cleanup_closed(parts, group).await;
}

pub(crate) async fn delete_routes_before_remove(parts: &Parts<'_>) -> Result<(), SdkError> {
    for id in parts.store.index_ids()? {
        let Some(group) = parts.store.group(&id)? else {
            continue;
        };
        if parts.store.route_of(&id)?.is_none() {
            continue;
        }
        let _ = delete_route(parts, &group).await;
    }
    Ok(())
}

async fn register_route(
    parts: &Parts<'_>,
    client: &crate::RamfluxClient,
    config: &GatewaySessionConfig,
    group: &GroupRow,
    mode: u8,
    day: u64,
    now_ms: u64,
) -> Result<(), SdkError> {
    let _ = delete_route(parts, group).await;
    let raw = raw_registration(client)?;
    let rt = random_bytes::<16>()?;
    let del_secret = random_bytes::<32>()?;
    let record = crate::node::fetch_node_client_record(&parts.root, &group.host_node_id).await?;
    let sealed = seal_group_token(config, raw, &rt, &record.node_public_key, now_ms)?;
    let mut body = LgWriter::default();
    body.fixed(&rt);
    put_var(&mut body, &sealed);
    body.fixed(&group.mention_key).u8(mode).fixed(blake3::hash(&del_secret).as_bytes());
    let reply = super::session::member_op(
        &group.host_node_id,
        super::session::MemberContext { root: &parts.root, store: parts.store },
        group.group_id,
        "route.register",
        &body.finish(),
        || super::commit::open_frame(parts.store, group, &parts.root, now_ms, &group.owner_seed),
    )
    .await?;
    if reply.status != "ok" {
        return Err(fail(super::session::status_code(&reply.status), reply.status));
    }
    parts
        .store
        .put_route(&group.group_id, &LocalRoute { rt, del_secret, mode, registered_day: day })
}

fn raw_registration(
    client: &crate::RamfluxClient,
) -> Result<GatewayPushRouteRegistration, SdkError> {
    let stored = crate::bus::dispatch::device::stored_push_route(client)?;
    let mut found = None;
    for provider in
        [GatewayPushProvider::Apns, GatewayPushProvider::Fcm, GatewayPushProvider::ApnsVoip]
    {
        let Some(row) = stored.routes.get(&provider) else {
            continue;
        };
        if row.sealed == Some(true) || row.provider == GatewayPushProvider::WebPush {
            continue;
        }
        found = Some(row.clone());
        break;
    }
    found.ok_or_else(|| {
        crate::SdkError::PushRouteRefused(
            crate::gateway::GatewayPushRouteRefusal::PushKeysetUnavailable,
        )
    })
}

fn seal_group_token(
    config: &GatewaySessionConfig,
    mut raw: GatewayPushRouteRegistration,
    rt: &[u8; 16],
    node_public_key: &str,
    now_ms: u64,
) -> Result<Vec<u8>, SdkError> {
    let app = raw.app.clone();
    raw.route_tag = b64(rt);
    raw.sealed = None;
    let sealed =
        crate::push_keyset::seal_registration(config, raw, app, node_public_key, Some(now_ms))?;
    b64_bytes(&sealed.token)
}
