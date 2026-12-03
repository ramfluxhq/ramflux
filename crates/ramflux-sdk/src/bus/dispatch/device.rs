// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use crate::gateway::{GatewayPushProvider, GatewayPushRouteRegistration};
use crate::prelude::*;

pub(crate) async fn dispatch_device_bus_request(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    match request.method.as_str() {
        "device.list" => dispatch_device_list(request, state),
        "device.sync.status" => {
            let account = local_bus_account(state, request_account_id(request)?)?;
            Ok(local_bus_ok(history_sync_status(&account.client, request)?))
        }
        "device.rename" => {
            let body: LocalBusDeviceRenameRequest = serde_json::from_value(request.body.clone())?;
            dispatch_device_rename(request, state, &body)
        }
        "push.keyset.get" => dispatch_push_keyset_get(request, state),
        "device.refresh" => {
            super::identity_authority::dispatch_identity_authority(request, state).await
        }
        "device.revoke" => {
            let body: LocalBusDeviceRevokeRequest = serde_json::from_value(request.body.clone())?;
            dispatch_device_revoke(request, state, body).await
        }
        "device.push_route.set" => Box::pin(dispatch_push_route_set(request, state)).await,
        "device.push_route.test" => dispatch_push_route_test(request, state).await,
        "device.push_policy.set" => {
            let body: LocalBusPushPolicySetRequest = serde_json::from_value(request.body.clone())?;
            dispatch_push_policy_set(request, state, body).await
        }
        "device.activity.report" => dispatch_activity_report(request, state).await,
        "device.notifications.cleared" => dispatch_notifications_cleared(request, state).await,
        "device.sync.export" => {
            let body: LocalBusDeviceSyncExportRequest =
                serde_json::from_value(request.body.clone())?;
            dispatch_device_sync_export(request, state, &body)
        }
        "device.pair.compare" => dispatch_sas_compare(request, state).await,
        "device.pair.begin"
        | "device.pair.join"
        | "device.pair.confirm"
        | "device.pair.approve"
        | "device.pair.cancel"
        | "device.transfer.begin"
        | "device.transfer.join"
        | "device.transfer.confirm"
        | "device.transfer.cancel"
        | "device.transfer.tail_abandon"
        | "device.transfer.prepare"
        | "device.transfer.affirm"
        | "device.transfer.status"
        | "device.pair.status" => dispatch_device_pair(request, state).await,
        other => Err(SdkError::LocalBus(format!("unsupported local bus method: {other}"))),
    }
}

pub(crate) fn history_sync_status(
    client: &RamfluxClient,
    request: &LocalBusFrame,
) -> Result<serde_json::Value, SdkError> {
    if request.body.as_object().is_none_or(|body| !body.is_empty()) {
        return Err(SdkError::LocalBus("device.sync.status expects an empty object".into()));
    }
    client.generated_history_status()
}

/// Checkpoint holding this device's push route; restored into the gateway config at startup.
pub(crate) const PUSH_ROUTE_CHECKPOINT: &str = "gateway.push_route.v1";

/// Canonical empty book. A confirmed deregistration stores this shape; `""` is not a sentinel.
pub(crate) const EMPTY_PUSH_ROUTE_BOOK: &str = r#"{"routes":{},"clears":[],"clear_all":false}"#;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalBusPushRouteSetRequest {
    registration: Option<GatewayPushRouteRegistration>,
}

/// Checkpoint holding this device's node-local push policy (class and mute).
pub(crate) const DEVICE_POLICY_CHECKPOINT: &str = "gateway.device_policy.v1";

fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

/// Minimum spacing of `device.activity.report` sends, in milliseconds (K10).
const ACTIVITY_MIN_INTERVAL_MS: u64 = 60_000;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalBusPushRouteTestRequest {
    route_tag: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalBusPushPolicySetRequest {
    device_class: crate::gateway::protocol::GatewayDeviceClass,
    muted: bool,
}

/// The stored device policy, restored into the gateway config at startup.
pub(crate) fn stored_device_policy(
    client: &RamfluxClient,
) -> Result<Option<(crate::gateway::protocol::GatewayDeviceClass, bool)>, SdkError> {
    match client.projection_checkpoint(DEVICE_POLICY_CHECKPOINT)? {
        Some(value) => Ok(Some(serde_json::from_str(&value)?)),
        None => Ok(None),
    }
}

/// Own-device push test: the node queues one test wake on the named own route. A refusal is the
/// same typed `push_route_refused` bus error as `device.push_route.set`, with `details.refusal`
/// and, for `rate_limited`, `retry_after_ms`.
async fn dispatch_push_route_test(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: LocalBusPushRouteTestRequest = serde_json::from_value(request.body.clone())?;
    let account_id = request_account_id(request)?.to_owned();
    let account = local_bus_account_mut(state, &account_id)?;
    let mut engine = account.session_client().await?;
    let outcome = engine.test_push_route(body.route_tag).await;
    account.apply_session_metadata(engine);
    outcome?;
    Ok(local_bus_ok(serde_json::json!({"status": "queued"})))
}

async fn dispatch_push_policy_set(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    body: LocalBusPushPolicySetRequest,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let account = local_bus_account_mut(state, &account_id)?;
    let encoded = serde_json::to_string(&(body.device_class, body.muted))?;
    account.client.set_projection_checkpoint(DEVICE_POLICY_CHECKPOINT, &encoded)?;
    account.gateway_config.device_policy = Some((body.device_class, body.muted));
    let mut engine = account.session_client().await?;
    let outcome = engine.send_device_policy(body.device_class, body.muted).await;
    account.apply_session_metadata(engine);
    outcome?;
    Ok(local_bus_ok(serde_json::json!({
        "device_class": body.device_class,
        "muted": body.muted,
    })))
}

async fn dispatch_activity_report(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let account = local_bus_account_mut(state, &account_id)?;
    let now = wall_clock_ms();
    if account
        .last_activity_ms
        .is_some_and(|last| now.saturating_sub(last) < ACTIVITY_MIN_INTERVAL_MS)
    {
        return Ok(local_bus_ok(serde_json::json!({"sent": false, "reason": "rate_limited"})));
    }
    account.last_activity_ms = Some(now);
    let mut engine = account.session_client().await?;
    let outcome = engine.send_activity().await;
    account.apply_session_metadata(engine);
    outcome?;
    Ok(local_bus_ok(serde_json::json!({"sent": true})))
}

async fn dispatch_notifications_cleared(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let account = local_bus_account_mut(state, &account_id)?;
    let mut engine = account.session_client().await?;
    let outcome = engine.send_notifications_cleared().await;
    account.apply_session_metadata(engine);
    outcome?;
    Ok(local_bus_ok(serde_json::json!({"sent": true})))
}

/// Checkpoint holding the last push route control sequence, so a restart never reuses one.
pub(crate) const PUSH_ROUTE_SEQ_CHECKPOINT: &str = "gateway.push_route_seq.v1";

/// Last persisted push route control sequence (0 when none was saved).
pub(crate) fn stored_push_route_seq(client: &RamfluxClient) -> Result<u64, SdkError> {
    Ok(client
        .projection_checkpoint(PUSH_ROUTE_SEQ_CHECKPOINT)?
        .and_then(|value| value.parse().ok())
        .unwrap_or(0))
}

/// Persisted push route state restored into the gateway config at startup.
pub(crate) struct StoredPushRoute {
    pub(crate) routes: BTreeMap<GatewayPushProvider, GatewayPushRouteRegistration>,
    pub(crate) clears: BTreeSet<GatewayPushProvider>,
    pub(crate) clear_pending: bool,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct StoredPushBook {
    routes: BTreeMap<GatewayPushProvider, GatewayPushRouteRegistration>,
    clears: BTreeSet<GatewayPushProvider>,
    clear_all: bool,
}

/// Restores the persisted push-route book. A missing checkpoint is no routes.
/// A present empty string, or any other non-book, is invalid.
///
/// # Errors
/// Returns an error when the checkpoint is present and is not the book.
pub(crate) fn stored_push_route(client: &RamfluxClient) -> Result<StoredPushRoute, SdkError> {
    let Some(value) = client.projection_checkpoint(PUSH_ROUTE_CHECKPOINT)? else {
        return Ok(empty_stored_push());
    };
    if value.is_empty() {
        return Err(SdkError::LocalBus("invalid push route checkpoint".to_owned()));
    }
    let parsed: serde_json::Value = serde_json::from_str(&value)?;
    if parsed.get("routes").is_none() {
        return Err(SdkError::LocalBus("invalid push route checkpoint".to_owned()));
    }
    let book: StoredPushBook = serde_json::from_value(parsed)?;
    Ok(StoredPushRoute { routes: book.routes, clears: book.clears, clear_pending: book.clear_all })
}

fn empty_stored_push() -> StoredPushRoute {
    StoredPushRoute { routes: BTreeMap::new(), clears: BTreeSet::new(), clear_pending: false }
}

fn encode_stored_push(stored: &StoredPushRoute) -> Result<String, SdkError> {
    Ok(serde_json::to_string(&StoredPushBook {
        routes: stored.routes.clone(),
        clears: stored.clears.clone(),
        clear_all: stored.clear_pending,
    })?)
}

/// Sets the push route after a token change and registers it now, or clears it and deletes
/// the node route; reconnects and liveness checks re-register and renew a set route, and keep
/// retrying an unconfirmed deregistration with backoff.
async fn dispatch_push_route_set(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let body: LocalBusPushRouteSetRequest = serde_json::from_value(request.body.clone())?;
    let account_id = request_account_id(request)?.to_owned();
    let account = local_bus_account_mut(state, &account_id)?;
    let mut stored = stored_push_route(&account.client)?;
    let cleared = body.registration.is_none();
    if let Some(registration) = &body.registration {
        stored.clears.remove(&registration.provider);
        stored.clear_pending = false;
        stored.routes.insert(registration.provider, registration.clone());
    } else {
        stored.routes.clear();
        stored.clears.clear();
        stored.clear_pending = true;
    }
    let encoded = encode_stored_push(&stored)?;
    account.client.set_projection_checkpoint(PUSH_ROUTE_CHECKPOINT, &encoded)?;
    account.gateway_config.push_routes.clone_from(&stored.routes);
    account.gateway_config.push_route_clears.clone_from(&stored.clears);
    account.gateway_config.push_route_clear_pending = stored.clear_pending;
    let mut engine = account.session_client().await?;
    let outcome = engine.set_push_route(body.registration).await;
    account.apply_session_metadata(engine);
    account.persist_push_route_seq();
    account.gateway_config.push.retry_save();
    let expires_at = outcome?;
    if cleared {
        account.client.set_projection_checkpoint(PUSH_ROUTE_CHECKPOINT, EMPTY_PUSH_ROUTE_BOOK)?;
    }
    Ok(local_bus_ok(serde_json::json!({
        "registered": expires_at.is_some(),
        "deregistered": cleared,
        "expires_at": expires_at,
    })))
}

/// Local read of the central push key set state: mode, verified key set and its status.
fn dispatch_push_keyset_get(
    request: &LocalBusFrame,
    state: &LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    let account = local_bus_account(state, account_id)?;
    let now = crate::push_keyset::unix_millis_now();
    let pin = crate::push_keyset::configured_push_centre();
    let snapshot =
        account.gateway_config.push.snapshot(pin.as_ref().map(|pin| pin.centre_id.as_str()));
    let mode = snapshot.mode.clone().unwrap_or_else(|| "unknown".to_owned());
    let held = snapshot.held.as_ref();
    let (status, record) = match (&pin, held, now) {
        (None, _, _) => ("no_pin", None),
        (Some(_), None, _) => ("missing", None),
        (Some(_), Some(record), None) => ("no_clock", Some(record)),
        (Some(_), Some(record), Some(now)) if record.expires_at <= now => ("expired", Some(record)),
        (Some(pin), Some(record), Some(now)) => {
            if crate::push_keyset::offer(pin, &record.doc, None, now).is_ok() {
                ("ok", Some(record))
            } else {
                ("invalid", Some(record))
            }
        }
    };
    Ok(local_bus_ok(serde_json::json!({
        "mode": mode,
        "status": status,
        "centre_id": record.map(|record| record.centre_id.clone()),
        "seq": record.map(|record| record.seq),
        "active_kid": record.map(|record| record.active_kid.clone()),
        "expires_at": record.map(|record| record.expires_at),
        "saved": !snapshot.save_pending,
        "last_refusal": snapshot.last_refusal,
    })))
}

async fn dispatch_sas_compare(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    Box::pin(crate::bus::pairing::ensure_actor(state, account_id, request)).await?;
    let body = crate::custody::pairing::compare_bus(
        &state.config.data_root,
        account_id,
        request.body.clone(),
    )
    .await?;
    Ok(local_bus_ok(body))
}

async fn dispatch_device_pair(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    Box::pin(crate::bus::pairing::ensure_actor(state, account_id, request)).await?;
    let declaration =
        crate::client::device_label::pairing_declaration(&request.method, &request.body)?;
    let result = {
        let work = crate::custody::pairing::handle_bus(
            &state.config.data_root,
            account_id,
            &request.method,
            request.body.clone(),
        );
        tokio::pin!(work);
        loop {
            let signal = crate::custody::pairing::work_signal(&state.config.data_root, account_id);
            tokio::select! {
                result = &mut work => break result,
                () = async {
                    match signal {
                        Some(signal) => signal.notified().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Some(account) = state.accounts.get_mut(account_id) {
                        crate::custody::pairing::service_frontend(
                            &state.config.data_root, account_id, &mut account.client,
                        )?;
                    }
                }
            }
        }
    };
    if result.is_ok()
        && let Some(account) = state.accounts.get_mut(account_id)
    {
        crate::bus::pairing::refresh_source_role(account)?;
        account.client.accept_pairing_declaration(
            &state.config.data_root,
            account_id,
            declaration.as_ref(),
        )?;
    }
    match result {
        Ok(result) => Ok(local_bus_ok(serde_json::to_value(result)?)),
        Err(SdkError::PairingCode("NotFound")) => {
            Err(SdkError::LocalBus(format!("unsupported local bus method: {}", request.method)))
        }
        Err(error) => Err(error),
    }
}

fn dispatch_device_rename(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    body: &LocalBusDeviceRenameRequest,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account = local_bus_account_mut(state, request_account_id(request)?)?;
    let renamed = account.client.rename_device(&body.device_id, &body.label)?;
    Ok(local_bus_ok(renamed))
}

fn dispatch_device_list(
    request: &LocalBusFrame,
    state: &LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    let account = local_bus_account(state, account_id)?;
    let devices = account_known_devices(account)?;
    Ok(local_bus_ok(serde_json::to_value(LocalBusDeviceListResponse {
        a2ui_renderer_capabilities: ramflux_protocol::renderer_capabilities(),
        principal_id: account.gateway_config.principal_id.clone(),
        local_device_id: account.gateway_config.device_id.clone(),
        devices,
    })?))
}

async fn dispatch_device_revoke(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    body: LocalBusDeviceRevokeRequest,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?.to_owned();
    let account = local_bus_account_mut(state, &account_id)?;
    if account.client.born_v3_account.is_none() {
        return Err(SdkError::PairingCode("UpdateRequired"));
    }
    Box::pin(native_revoke::dispatch(account, &body.device_id)).await
}

fn dispatch_device_sync_export(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    body: &LocalBusDeviceSyncExportRequest,
) -> Result<LocalBusDispatchResult, SdkError> {
    crate::object::reject_retired_relay_service_key(body.relay_service_key_base64.is_some())?;
    let account = local_bus_account_mut(state, request_account_id(request)?)?;
    let root = account.client.own_account_anchor()?;
    account.client.require_native_publication_settled(&root)?;
    let staged = account.client.start_generated_history_transfer(&body.target_device_id)?;
    Ok(local_bus_ok(serde_json::json!({"target_device_id":body.target_device_id,"staged":staged})))
}

pub(crate) fn account_known_devices(
    account: &LocalBusAccountState,
) -> Result<Vec<LocalBusDeviceRecord>, SdkError> {
    let Some(native) = &account.client.born_v3_account else {
        return Err(SdkError::IdentityRootMissing);
    };
    let local = native.local_device_id()?;
    let record = native.record();
    let primary = &record.body.master_certificate.body.primary_device_ref;
    let anchor = record.body.account_anchor.as_str();
    record
        .body
        .devices
        .iter()
        .filter(|device| device.status == ramflux_protocol::DeviceSetStatus::Active)
        .map(|device| {
            let is_local = device.device_id == local;
            let is_primary = primary.account_anchor == anchor
                && primary.device_id == device.device_id
                && primary.device_epoch == device.device_epoch;
            let face = account.client.list_face(
                &device.device_id,
                is_local,
                device.branch_certificate.as_ref().map(|certificate| certificate.body.not_before),
            )?;
            Ok(LocalBusDeviceRecord {
                device_id: device.device_id.clone(),
                device_epoch: device.device_epoch,
                target_delivery_id: ramflux_protocol::qualified_device_id(
                    anchor,
                    &device.device_id,
                )?,
                capability_scope: device
                    .branch_certificate
                    .as_ref()
                    .map_or_else(Vec::new, |certificate| certificate.body.capabilities.clone()),
                is_local,
                is_primary,
                label: face.label,
                platform: face.platform,
                linked_at: face.linked_at,
                last_active_at: face.last_active_at,
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "tests/native_device.rs"]
mod native_tests;

pub(crate) mod native_revoke;
