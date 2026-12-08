// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Group-side device exchange seam. The target owns its `KeyPackage` private state.

use serde_json::{Value, json};

use super::{
    GroupEngine, Parts, host, join,
    lifecycle::{DEVICE_JOBS, DeviceJob},
};
use crate::prelude::*;

pub(crate) async fn debug_dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    if !cfg!(feature = "itest-mls-debug") {
        return Err(SdkError::LocalBusRefused {
            code: "debug_disabled".to_owned(),
            message: "group device driver requires itest-mls-debug".to_owned(),
            body: Box::new(json!({"reason_code":"debug_disabled"})),
        });
    }
    let account_id = request_account_id(request)?.to_owned();
    let account = local_bus_account_mut(state, &account_id)?;
    let body = &request.body;
    let now_ms =
        crate::push_keyset::unix_millis_now().ok_or_else(|| host::fail("internal", "clock"))?;
    let mut slot = None;
    let runtime = account.client.mls_runtime(&mut slot)?;
    let engine = GroupEngine::new(&account.client, runtime);
    let id = host::b64_fixed(text(body, "group_id")?)?;
    let response = match request.method.as_str() {
        "debug.mls.group.device_schedule" => {
            schedule(&account.client, &engine, &account_id, &id, body)?
        }
        "debug.mls.group.device_prepare" => {
            let join_pk = host::b64_bytes(text(body, "join_pk")?)?;
            let prepared =
                engine.join_own_device(id, text(body, "host_node")?, &join_pk, now_ms)?;
            if let Some(raw) = body.get("roster").and_then(Value::as_str) {
                join::sign_device_request(
                    &account.client,
                    &engine.store_handle()?,
                    &id,
                    &join_pk,
                    &host::b64_bytes(raw)?,
                )?
            } else {
                prepared
            }
        }
        "debug.mls.group.device_submit" => {
            let store = engine.store_handle()?;
            let group = super::commit::load_group(&store, &id)?;
            let opened = join::parse_opened(&host::b64_bytes(text(body, "roster")?)?)?;
            let device = join::credential_device(&opened.credential)?;
            let anchor = join::credential_anchor(&opened.credential)?;
            if anchor != account.client.own_account_anchor()? {
                return Err(host::fail("policy_rejected", "own-device anchor"));
            }
            let mut jobs: Vec<DeviceJob> = store.read(DEVICE_JOBS, b"all")?.unwrap_or_default();
            let job =
                jobs.iter().find(|job| job.group_id == id && job.device_id == device).ok_or_else(
                    || host::fail("bad_request", "device add was not scheduled by the approver"),
                )?;
            if !job.replace
                && store
                    .roster(&id)?
                    .iter()
                    .any(|row| row.anchor == anchor && row.devices.contains(&device))
            {
                return Err(host::fail("already_member", host::b64(&id)));
            }
            let parts = Parts {
                mls: runtime.mls(),
                store: &store,
                root: join::data_root(&account.client)?,
            };
            let signed = body.get("join_request").and_then(Value::as_str);
            if let Some(signed) = signed {
                let request =
                    ramflux_crypto::large_group::JoinRequest::decode(&host::b64_bytes(signed)?)
                        .map_err(|e| host::fail("bad_request", e.to_string()))?;
                if request.key_package != host::b64_bytes(text(body, "key_package")?)? {
                    return Err(host::fail("policy_rejected", "device target KeyPackage changed"));
                }
                join::submit_signed_device(&parts, &group, request, &opened, now_ms).await?;
            } else {
                return Ok(local_bus_ok(join::prepare_device_proof(
                    &group,
                    &host::b64_bytes(text(body, "key_package")?)?,
                    opened,
                )?));
            }
            jobs.retain(|job| job.group_id != id || job.device_id != device);
            store.write(DEVICE_JOBS, b"all", &jobs)?;
            json!({"state":"pending"})
        }
        _ => return Err(host::fail("bad_request", "unknown group driver method")),
    };
    Ok(local_bus_ok(response))
}

fn text<'a>(body: &'a Value, key: &str) -> Result<&'a str, SdkError> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| host::fail("bad_request", key))
}

fn schedule(
    client: &crate::RamfluxClient,
    engine: &GroupEngine<'_>,
    account_id: &str,
    id: &[u8; 32],
    body: &Value,
) -> Result<Value, SdkError> {
    if body.get("replace").and_then(Value::as_bool).unwrap_or(false) {
        super::schedule_own_sibling_replacement(client, account_id, text(body, "device_id")?)?;
    } else {
        super::schedule_own_device_add(client, account_id, text(body, "device_id")?)?;
    }
    let store = engine.store_handle()?;
    let group = super::commit::load_group(&store, id)?;
    Ok(json!({"state":"scheduled", "group_id": host::b64(id),
                "host_node": group.host_node_id, "join_pk": host::b64(&group.join_pk)}))
}
