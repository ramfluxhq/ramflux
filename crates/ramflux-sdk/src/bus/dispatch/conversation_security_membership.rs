// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Ordered removal of devices revoked by the current verified local directory.
use super::{
    CommitOutcome, ConvStore, RamfluxClient, Scope, SdkError, UpdateContext, hex, json, lifecycle,
    member_json, now_u64, store_event, store_fork,
};

pub(super) async fn remove_known_revoked(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::MlsFrameAccess,
    scope: &Scope,
) -> Result<(), SdkError> {
    // No Remove commit before consent either: a quiet scope sends nothing.
    if super::quiet::is_quiet_scope(client, scope)? {
        return Ok(());
    }
    let roots: Vec<_> = scope.anchors.iter().map(String::as_str).collect();
    let runtime = crate::mls::MlsRuntime::open_for(client, &roots)?;
    let store = ConvStore::new(runtime.mls().kv());
    let Some(state) = store.get(&scope.conversation_id)? else { return Ok(()) };
    if state.removed {
        return Ok(());
    }
    let before = runtime.mls().status(&state.group_id)?;
    let leaves: Vec<u32> = before
        .members
        .iter()
        .filter(|member| member.revoked && member.leaf != before.own_leaf)
        .map(|member| member.leaf)
        .collect();
    if leaves.is_empty() {
        return Ok(());
    }
    let now = now_u64();
    let report =
        Box::pin(lifecycle::remove_leaves(engine, runtime.mls(), &store, scope, &leaves, now))
            .await?;
    let removed: Vec<_> = before
        .members
        .iter()
        .filter(|member| report.removed.contains(&member.leaf))
        .map(member_json)
        .collect();
    if !removed.is_empty() {
        store_event(
            client,
            "devices-changed",
            &hex(&scope.conversation_id),
            json!({"conversation_id":hex(&scope.conversation_id),"added":[],"removed":removed}),
        )?;
    }
    if matches!(report.stopped, Some(CommitOutcome::Forked)) {
        store_fork(client, scope, now)?;
    }
    if report.stopped.is_some() {
        return Err(SdkError::NetworkingPending);
    }
    let updated = Box::pin(lifecycle::update_if_due(
        engine,
        runtime.mls(),
        &store,
        scope,
        now,
        UpdateContext { membership_changed_by_us: true, custody_head_changed: false },
    ))
    .await?;
    match updated {
        Some(CommitOutcome::Accepted { .. }) | None => Ok(()),
        Some(CommitOutcome::Forked) => {
            store_fork(client, scope, now)?;
            Err(SdkError::NetworkingPending)
        }
        _ => Err(SdkError::NetworkingPending),
    }
}
