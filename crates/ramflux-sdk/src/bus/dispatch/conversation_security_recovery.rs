// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Ordered recovery of admitted scopes and explicitly recovered content archives.
use super::{
    ConvStore, EVENT_PREFIX, EstablishKind, EstablishSend, LocalBusAccountState, PreparedSend,
    RamfluxClient, Scope, SdkError, Value, drain_welcomes, establish_dm, evict_forgotten,
    gate_anchor, hex, json, load_event, mark_recovery_marker, member_json, not_member, open_kv,
    order, scope_of_row, scopes, store_event, take_recovery_marker,
};

pub(super) fn local_scope_lost(client: &RamfluxClient, scope: &Scope) -> Result<bool, SdkError> {
    let runtime = crate::mls::MlsRuntime::open_for(client, &[])?;
    let store = ConvStore::new(runtime.mls().kv());
    let Some(state) = store.get(&scope.conversation_id)? else { return Ok(false) };
    if state.removed {
        return Ok(false);
    }
    match runtime.mls().status(&state.group_id) {
        Ok(_) => Ok(false),
        Err(ramflux_mls::MlsError::NotFound(_)) => Ok(true),
        Err(error) => Err(error.into()),
    }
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

/// Only the local marker created by a successful attended recovery permits restored scopes
/// without MLS keys to replace their old groups. A paired device has no such marker.
pub(super) async fn recover_marked(
    account: &LocalBusAccountState,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
) -> Result<(), SdkError> {
    let root = account.client.account_index()?.root().to_path_buf();
    let id = account.client.account_db()?.local_account_id.clone();
    if !take_recovery_marker(&root, &id) {
        return Ok(());
    }
    let result = recover_scopes(&account.client, engine).await;
    if result.is_err() {
        mark_recovery_marker(&root, &id)?;
    }
    result
}

async fn recover_scopes(
    client: &RamfluxClient,
    engine: &mut impl crate::gateway::access::GatewaySessionAccess,
) -> Result<(), SdkError> {
    let anchor = client.own_account_anchor()?;
    let device =
        client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?.device_id.clone();
    for row in scopes(client)? {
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
    Ok(())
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
