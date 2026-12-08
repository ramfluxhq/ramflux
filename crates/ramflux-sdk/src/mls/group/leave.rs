// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable account leave intent, bound to the initiating membership pseudonym.

use ramflux_crypto::large_group::{EnvKind, RemoveGround};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::display::our_p;
use super::host::{b64, fail};
use super::session::{ident_call, reply_bytes};
use super::store::{RosterEntry, Store};
use super::{GroupEngine, Parts, admin, commit, routes};
use crate::{RamfluxClient, SdkError};

pub(super) const INTENT: &str = "rf/lg/leave-intent";

#[derive(Serialize, Deserialize)]
struct Intent {
    p: [u8; 32],
    before: Vec<RosterEntry>,
}

pub(super) async fn request(
    client: &RamfluxClient,
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    now_ms: u64,
) -> Result<(), SdkError> {
    let group = commit::load_group(parts.store, group_id)?;
    super::ownership::require_active(&group)?;
    let before = parts.store.roster(group_id)?;
    // A refused precondition must not create an intent that later leaves the group.
    super::presentation::subject(parts.store, &group, &our_p(&group.owner_seed))?;
    let local = client.owned_device_identity()?;
    if our_p(&group.owner_seed) == group.owner_p
        || before.iter().any(|row| row.anchor == local.root_commitment() && row.p == group.owner_p)
    {
        return Err(fail("owner_must_transfer", "owner account"));
    }
    if group.applied_seq != group.log_seq {
        return Err(fail("catch_up_running", "replay is still running"));
    }
    if parts.store.pending()?.iter().any(|row| row.group_id == *group_id) {
        return Err(fail("rejoin_needed", "rejoining"));
    }
    let previous: Option<Intent> = parts.store.read(INTENT, group_id)?;
    if previous.is_none_or(|intent| intent.p != our_p(&group.owner_seed)) {
        parts.store.write(INTENT, group_id, &Intent { p: our_p(&group.owner_seed), before })?;
    }
    // The existing pacing error remains truthful. Its durable intent is retried
    // by maintenance; success still means the existing terminal state "left".
    complete(client, parts, group_id, now_ms).await
}

pub(super) async fn poll(
    engine: &GroupEngine<'_>,
    store: &Store,
    now_ms: u64,
) -> Result<(), SdkError> {
    for id in store.index_ids()? {
        let Some(intent) = store.read::<Intent>(INTENT, &id)? else { continue };
        let Some(group) = store.group(&id)? else {
            store.remove(INTENT, &id)?;
            continue;
        };
        if !group.member
            || group.removed
            || group.dissolved_seq.is_some()
            || intent.p != our_p(&group.owner_seed)
        {
            store.remove(INTENT, &id)?;
            continue;
        }
        if store.outbox(&id)?.is_some()
            || group.applied_seq != group.log_seq
            || store.pending()?.iter().any(|row| row.group_id == id)
        {
            continue;
        }
        let parts = Parts {
            mls: engine.runtime.mls(),
            store,
            root: super::join::data_root(engine.client)?,
        };
        match complete(engine.client, &parts, &id, now_ms).await {
            Ok(()) => {
                crate::attachment_send::fence_group(&id);
                crate::attachment_send::group_journal::fence_group(engine.client, &id)?;
            }
            Err(error) => {
                if matches!(error, SdkError::Mls { code: "owner_must_transfer", .. }) {
                    store.remove(INTENT, &id)?;
                }
                tracing::debug!(group_id = %b64(&id), %error, "durable group leave deferred");
            }
        }
    }
    Ok(())
}

async fn complete(
    client: &crate::RamfluxClient,
    parts: &Parts<'_>,
    group_id: &[u8; 32],
    now_ms: u64,
) -> Result<(), SdkError> {
    let mut group = commit::load_group(parts.store, group_id)?;
    super::ownership::require_active(&group)?;
    if our_p(&group.owner_seed) == group.owner_p {
        return Err(fail("owner_must_transfer", "owner"));
    }
    let intent: Intent = parts
        .store
        .read(INTENT, group_id)?
        .ok_or_else(|| fail("internal", "missing leave intent"))?;
    if intent.p != our_p(&group.owner_seed) {
        return Err(fail("not_member", "leave intent belongs to a former membership"));
    }
    let before = parts.store.roster(group_id)?;
    let local = client.owned_device_identity()?;
    if before.iter().any(|row| row.anchor == local.root_commitment() && row.p == group.owner_p) {
        return Err(fail("owner_must_transfer", "owner account"));
    }
    // Resolve attribution before sibling removals, route deletion or the signed Leave.
    let subject = super::presentation::subject(parts.store, &group, &our_p(&group.owner_seed))?;
    require_pacing(&group, &before, local.root_commitment(), now_ms)?;
    // A member may remove its own sibling leaves using the existing OwnSibling
    // policy. The final signed Leave then removes the calling leaf as usual.
    let ours = our_p(&group.owner_seed);
    for sibling in
        before.iter().filter(|row| row.anchor == local.root_commitment() && row.p != ours)
    {
        let leaf = sibling.leaf.ok_or_else(|| fail("policy_rejected", "sibling leaf"))?;
        admin::remove_leaf(parts, &mut group, sibling.p, leaf, RemoveGround::OwnSibling, now_ms)
            .await?;
    }
    routes::delete_route(parts, &group).await?;
    let p = our_p(&group.owner_seed);
    let envelope = admin::signed_plain(&group, EnvKind::Leave, p.as_ref(), false)?;
    let reply =
        ident_call(&group.host_node_id, &parts.root, group.group_id, "leave", &envelope).await?;
    if reply.status != "ok" {
        return Err(admin::host_error(
            &reply.status,
            reply.retry_at_ms,
            group.log_seq,
            "admin",
            Some(now_ms),
        ));
    }
    parts.store.forget_open_grant(group_id)?;
    let receipt = commit::parse_receipt(&reply_bytes(&reply)?)?;
    let pending = parts.store.staging();
    pending.service(
        &group,
        super::presentation::ServiceRow {
            log_seq: receipt.log_seq,
            appended_at: receipt.appended_at_ms,
            kind: "membership".to_owned(),
            body: json!({"changes":[super::presentation::change(&subject,&group,"left")]}),
        },
    )?;
    group.member = false;
    group.join_sk = [0; 32];
    pending.put_retired(group_id, &[])?;
    pending.clear_membership_outbox(group_id)?;
    super::ban::clear_projection_undo(&pending, group_id)?;
    super::media::fence_unpublished(&pending, &group.group_id)?;
    super::settings::erase(
        &Parts { mls: parts.mls, store: &pending, root: parts.root.clone() },
        group_id,
    )?;
    group.log_seq = group.log_seq.max(receipt.log_seq);
    pending.put_group_progress(&group)?;
    let retired = parts.mls.delete_group(group_id)?;
    client.account_db()?.join_write(|| {
        super::departure::stage(client, &group, &intent.before, now_ms)?;
        pending.commit_staged(parts.mls, group_id, retired)
    })?;
    Ok(())
}

fn require_pacing(
    group: &super::store::GroupRow,
    before: &[RosterEntry],
    anchor: &str,
    now_ms: u64,
) -> Result<(), SdkError> {
    if before.iter().any(|row| row.anchor == anchor && row.p != our_p(&group.owner_seed)) {
        let gap = if group.admin {
            ramflux_crypto::large_group::ADMIN_COMMIT_GAP_MS
        } else {
            ramflux_crypto::large_group::MEMBER_COMMIT_GAP_MS
        };
        let retry_at = group.last_commit_ms.saturating_add(gap);
        if now_ms < retry_at {
            return Err(fail(
                "rate_limited",
                format!("commit:{}", (retry_at - now_ms).div_ceil(1000)),
            ));
        }
    }
    Ok(())
}

pub(super) fn pending(store: &Store, id: &[u8; 32]) -> Result<bool, SdkError> {
    Ok(store.read::<Intent>(INTENT, id)?.is_some())
}
