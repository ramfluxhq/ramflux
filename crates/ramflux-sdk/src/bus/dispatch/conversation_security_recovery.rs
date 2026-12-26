// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Ordered recovery of admitted scopes and explicitly recovered content archives.
use super::{
    ConvStore, EVENT_PREFIX, EstablishKind, EstablishSend, LocalBusAccountState, PreparedSend,
    RamfluxClient, Scope, ScopeActivity, SdkError, Value, drain_welcomes, enqueue, establish_dm,
    evict_forgotten, gate_anchor, hex, json, load_event, mark_recovery_marker, member_json,
    not_member, open_kv, order, scope_of_row, scopes, store_event, take_recovery_marker,
};
use crate::bus::connection_manager::CooperativeYield;

pub(super) fn local_scope_lost(client: &RamfluxClient, scope: &Scope) -> Result<bool, SdkError> {
    let kv = open_kv(client)?;
    let store = ConvStore::new(&kv);
    let Some(state) = store.get(&scope.conversation_id)? else { return Ok(false) };
    if state.removed {
        return Ok(false);
    }
    let mut slot = None;
    let runtime = client.mls_runtime(&mut slot)?;
    Ok(!runtime.mls().has_group(&state.group_id)?)
}

pub(super) fn has_marked_recovery(account: &LocalBusAccountState) -> Result<bool, SdkError> {
    let root = account.client.account_index()?.root();
    let id = &account.client.account_db()?.local_account_id;
    Ok(super::has_recovery_marker(root, id))
}

/// Re-establish only an existing, locally admitted scope; new devices wait for their Welcome.
pub(crate) async fn reestablish_known_scope(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    scope: &Scope,
) -> Result<(), SdkError> {
    // A scope joined before consent never re-establishes: that would commit toward a stranger.
    if super::quiet::is_quiet_scope(client, scope)? {
        return Err(SdkError::NetworkingPending);
    }
    let conversation = if scope.kind == order::DmGroupKind::SelfGroup {
        format!("self:{}", ramflux_protocol::encode_base64url(&scope.conversation_id))
    } else {
        String::from_utf8(scope.conversation_id.clone())
            .map_err(|_| SdkError::InboundRejected("invalid MLS recovery scope".into()))?
    };
    let kv = open_kv(client)?;
    let state = ConvStore::new(&kv)
        .get(&scope.conversation_id)?
        .ok_or_else(|| not_member(&conversation))?;
    if state.removed {
        return Err(not_member(&conversation));
    }
    #[cfg(feature = "itest-mls-debug")]
    Box::pin(super::super::debug_mls::before_recovery(client, scope)).await?;
    establish_scope(client, engine, scope).await
}

async fn establish_scope(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    scope: &Scope,
) -> Result<(), SdkError> {
    let own = client.own_account_anchor()?;
    let conversation = if scope.kind == order::DmGroupKind::SelfGroup {
        format!("self:{}", ramflux_protocol::encode_base64url(&scope.conversation_id))
    } else {
        String::from_utf8(scope.conversation_id.clone())
            .map_err(|_| SdkError::InboundRejected("invalid MLS recovery scope".into()))?
    };
    if !scope.anchors.contains(&own) {
        return Err(not_member(&conversation));
    }
    let anchor = match scope.kind {
        order::DmGroupKind::SelfGroup => own.as_str(),
        order::DmGroupKind::Dm => scope
            .anchors
            .iter()
            .find(|anchor| **anchor != own)
            .map(String::as_str)
            .ok_or_else(|| not_member(&conversation))?,
    };
    if anchor != own {
        gate_anchor(client, anchor, "scope-recovery")?;
    }
    let held = establish_dm(
        client,
        engine,
        EstablishSend {
            scope,
            anchor,
            conversation: &conversation,
            operation: "scope-recovery",
            kind: EstablishKind::ReEstablish,
        },
    )
    .await?;
    evict_forgotten(client, &held.forgotten)?;
    if held.welcome.is_some() {
        drain_welcomes(client, engine).await?;
    }
    match held.prepared {
        PreparedSend::Ready => Ok(()),
        PreparedSend::Held { .. } => {
            Err(SdkError::InboundPending("MLS scope recovery awaits the orderer or Welcome".into()))
        }
    }
}

/// The orderer still names a group this device deleted silently (a declined, blocked or expired
/// stranger scope), so its Welcome can never arrive here. With consent again, replace it through
/// the ordered re-establish; the peer joins the new group's Welcome and its reconcile switches.
pub(super) async fn replace_forgotten(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    send: EstablishSend<'_>,
) -> Result<(), SdkError> {
    tracing::info!("MLS scope deleted here is replaced before the send");
    let scope = send.scope;
    let held = establish_dm(client, engine, send).await?;
    evict_forgotten(client, &held.forgotten)?;
    if held.welcome.is_some() {
        drain_welcomes(client, engine).await?;
    }
    match held.prepared {
        PreparedSend::Ready => {
            super::quiet::clear_forgotten(client, scope)?;
            client.rotate_revoked_contact_channel(engine, scope).await
        }
        PreparedSend::Held { .. } => Err(SdkError::NetworkingPending),
    }
}

/// A first send into a scope this device deleted silently: a Create would lose to the deleted
/// group, so reconcile and replace it ([`replace_forgotten`]); without consent the send waits as
/// `awaiting_welcome`, like any send whose group has not arrived.
pub(super) async fn prepare_forgotten(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    anchor: &str,
    conversation: &str,
    operation: &str,
) -> Result<PreparedSend, SdkError> {
    match super::ensure_dm_scope(client, engine, anchor, operation, ScopeActivity::Send).await {
        Ok(()) => Ok(PreparedSend::Ready),
        Err(SdkError::NetworkingPending) => {
            enqueue(client, conversation, operation, "awaiting_welcome")?;
            Ok(PreparedSend::Held { reason: "awaiting_welcome" })
        }
        Err(error) => Err(error),
    }
}

/// Only the local marker created by a successful attended recovery permits restored scopes
/// without MLS keys to replace their old groups. A paired device has no such marker.
pub(super) async fn recover_marked(
    account: &LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<(), SdkError> {
    let root = account.client.account_index()?.root().to_path_buf();
    let id = account.client.account_db()?.local_account_id.clone();
    if !take_recovery_marker(&root, &id) {
        return Ok(());
    }
    let result = recover_scopes(&account.client, engine, yield_signal).await;
    match result {
        Ok(true) => Ok(()),
        Ok(false) => {
            mark_recovery_marker(&root, &id)?;
            Ok(())
        }
        Err(error) => {
            mark_recovery_marker(&root, &id)?;
            Err(error)
        }
    }
}

async fn recover_scopes(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
    yield_signal: Option<CooperativeYield<'_>>,
) -> Result<bool, SdkError> {
    let anchor = client.own_account_anchor()?;
    let device =
        client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?.device_id.clone();
    for row in scopes(client)? {
        if yield_signal.is_some_and(CooperativeYield::requested) {
            return Ok(false);
        }
        let Some(scope) = scope_of_row(client, &row) else { continue };
        if super::quiet::is_quiet(client, &row)? {
            continue;
        }
        let kv = open_kv(client)?;
        if ConvStore::new(&kv).get(&scope.conversation_id)?.is_some_and(|state| state.removed) {
            continue;
        }
        let mut added = admitted_device(client, &scope, &anchor, &device)?;
        if added.is_empty() {
            establish_scope(client, engine, &scope).await?;
            added = admitted_device(client, &scope, &anchor, &device)?;
        }
        if added.is_empty() {
            return Err(SdkError::InboundPending("recovered device awaits MLS admission".into()));
        }
        let conversation_id = hex(&scope.conversation_id);
        let body = json!({"conversation_id":conversation_id,"added":added,"removed":[]});
        let event_key = format!("{EVENT_PREFIX}devices-changed/{conversation_id}");
        if load_event(client, &event_key)?.as_ref() != Some(&body) {
            store_event(client, "devices-changed", &conversation_id, body)?;
        }
    }
    Ok(true)
}

fn admitted_device(
    client: &RamfluxClient,
    scope: &Scope,
    anchor: &str,
    device: &str,
) -> Result<Vec<Value>, SdkError> {
    let peers: Vec<_> = scope.anchors.iter().map(String::as_str).collect();
    let runtime = crate::mls::MlsRuntime::open_for(client, &peers)?;
    let Some(state) = ConvStore::new(runtime.mls().kv()).get(&scope.conversation_id)? else {
        return Ok(Vec::new());
    };
    let status = match runtime.mls().status(&state.group_id) {
        Ok(status) => status,
        Err(ramflux_mls::MlsError::NotFound(_)) => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    Ok(status
        .members
        .iter()
        .filter(|member| {
            member.root_commitment.as_deref() == Some(anchor)
                && member.device_id.as_deref() == Some(device)
        })
        .map(member_json)
        .collect())
}
