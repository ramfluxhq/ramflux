// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local read projections and immutable actor-owned control views.

use crate::prelude::{
    LocalBusContactSafetyRequest, LocalBusConversationRequest, LocalBusDaemonState,
    LocalBusDeviceListResponse, LocalBusFrame, LocalBusMessageFrankingEvidenceRequest,
    LocalBusObjectGetStatusRequest, LocalBusObjectPutStatusRequest,
    LocalBusObjectTransferStatusRequest, LocalMcpAuditRecord, RamfluxClient, SdkError,
    local_bus_account,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
struct DownloadView {
    status: Value,
    file: Arc<Mutex<Option<std::fs::File>>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AccountViewStamp {
    writer_stamp: ramflux_storage::WriterStamp,
    utc_day: i64,
    mobile_primary_allowed: bool,
    native: Option<(
        String,
        u64,
        String,
        bool,
        crate::custody::CreationState,
        Option<std::path::PathBuf>,
    )>,
    gateway_digest: [u8; 32],
    principal_commitment: String,
    target_delivery_id: String,
    connection_instance: Option<usize>,
    session_delivery_mode: Option<&'static str>,
    engine: Option<(String, &'static str)>,
    pending_deliveries: usize,
    control_maps_digest: [u8; 32],
    mcp_registry_hashes: (String, String),
    upload_offsets: Vec<(String, usize)>,
    download_spools: Vec<(String, String, usize, usize, String, usize)>,
}

impl AccountViewStamp {
    fn gateway_config_digest(
        cfg: &crate::gateway::GatewaySessionConfig,
    ) -> Result<[u8; 32], SdkError> {
        #[cfg(all(feature = "http-connect-proxy", not(windows)))]
        let proxy_ptr = cfg.http_proxy.as_ref().map_or(0, |p| Arc::as_ptr(p) as usize);
        #[cfg(not(all(feature = "http-connect-proxy", not(windows))))]
        let proxy_ptr = 0_usize;
        let race_serial = matches!(cfg.connection_race, crate::ConnectionRace::Serial);
        let part_a = (
            cfg.custody_networking_pending,
            cfg.transport_kind.wire_name(),
            cfg.bind_addr,
            cfg.gateway_addr,
            cfg.tcp_gateway_addr,
            &cfg.server_name,
            &cfg.ca_cert,
            &cfg.client_instance_id,
            &cfg.principal_id,
            &cfg.device_id,
            &cfg.prekey_http_url,
            cfg.device_epoch,
            &cfg.branch_proof_hash,
            &cfg.target_delivery_id,
            &cfg.capability_scope,
        );
        let part_b = (
            cfg.auth_expires_at,
            cfg.now,
            &cfg.previous_session_id,
            &cfg.resume_token,
            cfg.last_seen_inbox_seq,
            &cfg.pre_auth_cookie,
            cfg.max_inflight_downstream,
            cfg.max_inflight_upstream,
            cfg.push_route_clear_pending,
            cfg.push_route_last_seq,
            cfg.session_push_advertise,
            cfg.native_grant_expires_at,
        );
        let part_c = (
            &cfg.push_routes,
            &cfg.push_route_clears,
            cfg.device_policy,
            cfg.timeout.as_nanos(),
            cfg.quic_fallback_timeout.as_nanos(),
            race_serial,
            proxy_ptr,
        );
        let serialized = zeroize::Zeroizing::new(serde_json::to_vec(&(&part_a, &part_b, &part_c))?);
        Ok(*blake3::hash(&serialized).as_bytes())
    }

    pub(super) fn capture(state: &LocalBusDaemonState, id: &str) -> Result<Option<Self>, SdkError> {
        let account = local_bus_account(state, id)?;
        let client = &account.client;
        if !client.voice_calls.is_empty() {
            return Ok(None);
        }
        let Some(writer_stamp) = client.account_db()?.exclusive_writer_stamp() else {
            return Ok(None);
        };
        let native = client.born_v3_account.as_ref().map(|native| {
            (
                native.local_account_id().to_owned(),
                native.record().body.device_set_epoch,
                native.record().signature.clone(),
                native.authority_blocked(),
                native.state(),
                client.account_index().ok().map(|index| index.root().to_path_buf()),
            )
        });
        let gateway_digest = Self::gateway_config_digest(&account.gateway_config)?;
        let control_maps_digest = *blake3::hash(&serde_json::to_vec(&(
            &account.mcp_grants,
            &account.mcp_pending_approvals,
            &account.mcp_standing_approvals,
            &account.bots,
        ))?)
        .as_bytes();
        Ok(Some(Self {
            writer_stamp,
            utc_day: crate::time::now_unix_timestamp().div_euclid(86_400),
            mobile_primary_allowed: crate::custody::mobile_primary_allowed(&state.config),
            native,
            gateway_digest,
            principal_commitment: account.principal_commitment.clone(),
            target_delivery_id: account.target_delivery_id.clone(),
            connection_instance: account
                .connection
                .as_ref()
                .map(super::super::connection_manager::ConnectionHandle::instance_id),
            session_delivery_mode: account.session_delivery_mode(),
            engine: account.engine.as_ref().map(|engine| {
                (engine.session().session_id.clone(), engine.active_transport_kind().wire_name())
            }),
            pending_deliveries: account.pending_deliveries.len(),
            control_maps_digest,
            mcp_registry_hashes: (
                account.mcp_registry.registry_hash().to_owned(),
                account.mcp_registry.tool_manifest_set_hash().to_owned(),
            ),
            upload_offsets: account
                .object_put_spools
                .iter()
                .map(|(op_id, spool)| (op_id.clone(), spool.written))
                .collect(),
            download_spools: account
                .object_get_spools
                .iter()
                .map(|(op_id, spool)| {
                    (
                        op_id.clone(),
                        spool.object_id.clone(),
                        spool.total_len,
                        spool.read_offset,
                        spool.plaintext_hash.clone(),
                        Arc::as_ptr(&spool.file) as usize,
                    )
                })
                .collect(),
        }))
    }
}

#[derive(Clone, Default)]
pub(super) struct AccountView {
    pub captured: bool,
    pub native: Option<Box<crate::custody::BornAccount>>,
    pub account_root: Option<std::path::PathBuf>,
    pub gateway_config: Option<crate::gateway::GatewaySessionConfig>,
    pub connection: Option<super::super::connection_manager::ConnectionHandle>,
    mobile_primary_allowed: bool,
    principal: String,
    anchor: String,
    status: Value,
    views: BTreeMap<&'static str, Value>,
    next_approval_expiry: Option<i64>,
    upload_offsets: BTreeMap<String, usize>,
    download_status: BTreeMap<String, DownloadView>,
    pub pcm: crate::bus::dispatch::call::call_transport::PcmGate,
}

impl AccountView {
    pub(super) fn approval_expired(&self, now: i64) -> bool {
        self.next_approval_expiry.is_some_and(|expires_at| now >= expires_at)
    }

    pub(super) fn install_reader_authority(&self, client: &mut RamfluxClient) {
        client.reader_principal_id = (!self.principal.is_empty()).then(|| self.principal.clone());
        client.born_v3_account.clone_from(&self.native);
        client.reader_account_root.clone_from(&self.account_root);
    }

    pub(super) fn capture(state: &LocalBusDaemonState, id: &str) -> Result<Self, SdkError> {
        let account = local_bus_account(state, id)?;
        let client = &account.client;
        let mut views = BTreeMap::new();
        views.insert("grant.list", json!({"grants":account.mcp_grants.values().collect::<Vec<_>>(),"approvals":super::super::dispatch::task_approval::list(account)?}));
        views.insert("grant.list_standing_approvals", json!({"standing_approvals":account.mcp_standing_approvals.values().collect::<Vec<_>>()}));
        views.insert("mcp.server.refresh", json!({"registry_hash":account.mcp_registry.registry_hash(),"tool_manifest_set_hash":account.mcp_registry.tool_manifest_set_hash()}));
        views.insert("mcp.tool.list", json!({"registry_hash":account.mcp_registry.registry_hash(),"tool_manifest_set_hash":account.mcp_registry.tool_manifest_set_hash(),"tools":account.mcp_registry.tools()}));
        views.insert("bot.list", json!({"bots":account.bots.values().collect::<Vec<_>>()}));
        let devices = super::super::dispatch::device::account_known_devices(account);
        if let Ok(devices) = devices {
            views.insert(
                "device.list",
                serde_json::to_value(LocalBusDeviceListResponse {
                    a2ui_renderer_capabilities: ramflux_protocol::renderer_capabilities(),
                    principal_id: account.gateway_config.principal_id.clone(),
                    local_device_id: account.gateway_config.device_id.clone(),
                    devices,
                })?,
            );
        }
        let native = client.born_v3_account.clone();
        let mut status = json!({
            "account_id":id,"local_account_id":id,"state":"unlocked",
            "principal_id":account.gateway_config.principal_id,
            "principal_commitment":account.principal_commitment,
            "device_id":account.gateway_config.device_id,
            "target_delivery_id":account.target_delivery_id,
            "node_id":client.account_db()?.load_actor_state::<String>("account/node-id")?,
            "session_delivery_mode":account.session_delivery_mode(),
            "session_id":account.engine.as_ref().map(|engine|engine.session().session_id.clone()),
            "active_transport_kind":account.engine.as_ref().map(|engine|engine.active_transport_kind().wire_name()),
            "pending_deliveries":account.pending_deliveries.len(),
        });
        if let Some(native) = native.as_ref() {
            status["display_name"] = json!(native.record().body.profile.display_name);
            status["principal_kind"] = json!(native.record().body.principal_kind);
            status["authority_blocked"] = json!(native.authority_blocked());
        }
        let next_approval_expiry = views
            .get("grant.list")
            .and_then(|value| value.get("approvals"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|row| row.get("expires_at").and_then(Value::as_i64))
            .min();
        Ok(Self {
            captured: true,
            account_root: native.as_ref().map(|_| client.account_index().map(|index| index.root().to_path_buf())).transpose()?,
            gateway_config: native.as_ref().map(|_| account.gateway_config.clone()),
            native,
            connection: account.connection.clone(),
            mobile_primary_allowed: crate::custody::mobile_primary_allowed(&state.config),
            principal: account.gateway_config.principal_id.clone(),
            anchor: account.principal_commitment.clone(),
            status,
            views,
            next_approval_expiry,
            upload_offsets: account.object_put_spools.iter().map(|(id,spool)|(id.clone(),spool.written)).collect(),
            download_status: account.object_get_spools.iter().map(|(id, spool)| (id.clone(), DownloadView {
                status: json!({"operation_id":id,"object_id":spool.object_id,"state":if spool.read_offset==spool.total_len {"complete"} else {"reading"},"total_len":spool.total_len,"read_offset":spool.read_offset,"plaintext_hash":spool.plaintext_hash}),
                file: Arc::clone(&spool.file),
            })).collect(),
            pcm: crate::bus::dispatch::call::call_transport::PcmGate::capture(account),
        })
    }
}

pub(super) fn read(
    client: &RamfluxClient,
    view: &AccountView,
    request: &LocalBusFrame,
) -> Result<Option<Value>, SdkError> {
    let value = match request.method.as_str() {
        "account.status" => status(client, view)?,
        "contact.list" => contacts(client, view)?,
        "contact.requests.list" => client.contact_requests_list()?,
        "contact.requests.policy.get" => {
            json!({"contact_requests":client.contact_request_policy()?,"authority_floors":client.contact_request_floor_status()?})
        }
        "contact.verification.status" => verification(client, view, request)?,
        "conversation.security" => {
            crate::bus::dispatch::conversation_security::view(client, request)?
        }
        "contact.rejected" => {
            let body: LocalBusConversationRequest = serde_json::from_value(request.body.clone())?;
            json!({"rejected":client.rejected_inbox(&body.conversation_id)?})
        }
        "object.list" => {
            super::super::dispatch::object::object_list_response(request, client)?.response_body
        }
        "object.transfer.status" => {
            let body: LocalBusObjectTransferStatusRequest =
                serde_json::from_value(request.body.clone())?;
            json!({"transfer":client.object_transfer_status(&body.object_id,body.direction.as_deref())?})
        }
        "object.put.status" => upload_status(client, view, request)?,
        "object.get.status" => {
            let body: LocalBusObjectGetStatusRequest =
                serde_json::from_value(request.body.clone())?;
            match view.download_status.get(&body.operation_id) {
                Some(DownloadView { status, file }) => {
                    let object = status["object_id"].as_str().ok_or(SdkError::ObjectErased)?;
                    client.account_db()?.check_object_access(object)?;
                    if file.lock().map_err(|_| SdkError::ObjectErased)?.is_none() {
                        return Err(SdkError::ObjectErased);
                    }
                    status.clone()
                }
                None => json!({"operation_id":body.operation_id,"state":"unknown"}),
            }
        }
        "mcp.audit.list" => {
            json!({"audit":client.account_db()?.load_mcp_audit::<LocalMcpAuditRecord>()?})
        }
        "message.franking_evidence" => {
            let body: LocalBusMessageFrankingEvidenceRequest =
                serde_json::from_value(request.body.clone())?;
            serde_json::to_value(client.selected_franking_evidence_for_direct_message(
                &body.conversation_id,
                &body.message_id,
            )?)?
        }
        "a2i.list" | "a2i.list_pending" => a2i(client, request.method == "a2i.list_pending")?,
        method => return Ok(view.views.get(method).cloned()),
    };
    Ok(Some(value))
}

fn status(client: &RamfluxClient, view: &AccountView) -> Result<Value, SdkError> {
    let mut status = view.status.clone();
    status[crate::VerifiedClassification::FIELD] =
        json!(client.verified_classification(&view.principal)?);
    native_status(client, view, &mut status)?;
    status["welcomes_parked"] =
        crate::bus::dispatch::conversation_security::parked_summary(client)?;
    if let Some(connection) = &view.connection {
        let mut snapshot = connection.snapshot();
        // The actor refreshes its cached receive status on networking observations.
        // W1 commits and ACK drains can advance the ledger between those observations,
        // so status reads need current DB watermarks even when the session stays Live.
        if let Some(receive) = &mut snapshot.receive
            && let Some(target) = status["target_delivery_id"].as_str()
        {
            let db = client.account_db()?;
            receive.committed_cursor =
                crate::bus::push_receiver::apply_w1::read_cursor(db, target)?;
            let counters = db.receive_status_counters(target)?;
            receive.ack_intents_pending = counters.ack_intents_pending;
            receive.held_entries = counters.held_entries;
        }
        if status["networking"] != json!(snapshot.state) {
            status["networking"] = json!(snapshot.state);
            status["networking_reason"] = json!(snapshot.cause);
            status.as_object_mut().ok_or(SdkError::CustodySetupInvalid)?.remove("networking_hint");
        }
        // A retired agent stays listed in the local custody record. The node's
        // refusal is the fact the local surfaces follow; it wins over that record.
        if snapshot.cause.as_ref().is_some_and(crate::AccountNetworkingReason::agent_retired) {
            status["local_device_authorized"] = json!(false);
            status["networking_reason"] = json!(snapshot.cause);
            status.as_object_mut().ok_or(SdkError::CustodySetupInvalid)?.remove("networking_hint");
        }
        status["session_delivery_mode"] = json!(connection.session_mode().receive_label());
        status["networking_snapshot"] = json!(snapshot);
        status["active_transport_kind"] = json!(snapshot.active_transport_kind);
        status["session_id"] = json!(snapshot.session_id);
    }
    // After the snapshot copy. That copy is what put pending and a null reason
    // back over the revoked-branch overlay. Sibling catch-up then runs, and it
    // leaves a revoked branch alone because authorization is already false.
    if view.native.is_some() {
        if let Some(root) = view.account_root.as_deref() {
            let id = client.account_db()?.local_account_id.clone();
            super::super::host_branch::overlay_status(&mut status, root, &id);
        }
        hold_fresh_sibling_catch_up(client, &mut status)?;
    }
    Ok(status)
}

fn native_status(
    client: &RamfluxClient,
    view: &AccountView,
    status: &mut Value,
) -> Result<(), SdkError> {
    if view.native.is_some() {
        let now = crate::custody::network_now()?;
        let native = crate::custody::load_data_account(
            view.account_root.as_deref().ok_or(SdkError::AccountDbNotUnlocked)?,
            &client.account_db()?.local_account_id,
            now,
        )?;
        crate::custody::AccountDeleteCapabilities::for_account(
            &native,
            view.mobile_primary_allowed,
        )
        .write_into(status);
        if let Some(custodian) = native.custodian_account_id() {
            status["custodian_account_id"] = serde_json::Value::from(custodian);
        }
        status["networking"] = serde_json::to_value(native.state())?;
        let last_error = client
            .account_db()?
            .load_actor_state::<Option<String>>(
                crate::bus::couriers::layer_publish::LAST_ERROR_KEY,
            )?
            .flatten();
        status["branch_lease"] =
            crate::bus::account_runtime::branch_lease::status(&native, client.account_db()?, now)?;
        status["layer_declaration"] =
            crate::bus::couriers::layer_publish::status_view(&native, now, last_error.as_deref());
        let reason = native.networking_view(now);
        status["networking_reason"] = serde_json::to_value(&reason)?;
        status.as_object_mut().ok_or(SdkError::CustodySetupInvalid)?.remove("networking_hint");
        if let Some(crate::AccountNetworkingReason::NodeBusy { capacity: Some(hint), .. }) =
            reason.as_ref().map(|view| &view.cause)
        {
            status["networking_hint"] = crate::custody::capacity_hint::message(hint).into();
        }
        let device = status["device_id"].as_str().ok_or(SdkError::CustodySetupInvalid)?;
        let authorized = !native.authority_blocked()
            && !native.branch_pending()
            && native
                .record()
                .body
                .devices
                .iter()
                .find(|entry| entry.device_id == device)
                .is_some_and(|entry| {
                    native
                        .verified()
                        .authorize(
                            &ramflux_protocol::custody::DeviceRef {
                                account_anchor: native.record().body.account_anchor.clone(),
                                device_id: entry.device_id.clone(),
                                device_epoch: entry.device_epoch,
                            },
                            "message",
                            now,
                        )
                        .is_ok()
                });
        status["local_device_authorized"] = json!(authorized);
        status["node_id"] =
            json!(client.account_db()?.load_actor_state::<String>("account/node-id")?);
    }
    Ok(())
}

const SIBLING_CATCH_UP_SECS: u64 = 45;

/// The driver's first send waits on reported `live`. A just-enrolled sibling has not received
/// its contact copy yet, so this reports pending until an accepted friend link exists or the
/// bound elapses. The session snapshot stays live and receive continues.
fn hold_fresh_sibling_catch_up(client: &RamfluxClient, status: &mut Value) -> Result<(), SdkError> {
    if status.get("networking").and_then(Value::as_str) != Some("live") {
        return Ok(());
    }
    if status.get("local_device_authorized") == Some(&Value::Bool(false)) {
        return Ok(());
    }
    let Some(device) = status.get("device_id").and_then(Value::as_str) else {
        return Ok(());
    };
    let root = match client.own_account_anchor() {
        Ok(root) => root,
        Err(SdkError::IdentityRootMissing) => return Ok(()),
        Err(error) => return Err(error),
    };
    let now = crate::custody::network_now()?;
    let Some(authority) = client.current_custody_authority(&root, now)? else {
        return Ok(());
    };
    let body = &authority.envelope().body;
    let Some(local) = body.devices.iter().find(|entry| entry.device_id == device) else {
        return Ok(());
    };
    let Some(started) =
        local.branch_certificate.as_ref().map(|certificate| certificate.body.not_before)
    else {
        return Ok(());
    };
    if now.saturating_sub(started) > SIBLING_CATCH_UP_SECS {
        return Ok(());
    }
    let sibling = body.devices.iter().any(|entry| {
        entry.device_id != device
            && authority
                .authorize(
                    &ramflux_protocol::custody::DeviceRef {
                        account_anchor: root.clone(),
                        device_id: entry.device_id.clone(),
                        device_epoch: entry.device_epoch,
                    },
                    "sync",
                    now,
                )
                .is_ok()
    });
    if !sibling || accepted_friend_link(client)? {
        return Ok(());
    }
    status["networking"] = json!("networking_pending");
    Ok(())
}

fn accepted_friend_link(client: &RamfluxClient) -> Result<bool, SdkError> {
    Ok(client.friend_links()?.iter().any(|link| {
        link.state == "accepted" && !link.blocked && link.capability_revoked_at.is_none()
    }))
}

fn contacts(client: &RamfluxClient, view: &AccountView) -> Result<Value, SdkError> {
    client.with_profile_read_scope(|| {
        let mut contacts = Vec::new();
        for link in client.friend_links()? {
            let peer = if link.requester_id == view.principal || link.requester_id == view.anchor {
                &link.target_id
            } else {
                &link.requester_id
            };
            let principal = client
                .account_db()?
                .client_record("commitment", peer)?
                .and_then(|record| record["principal_id"].as_str().map(str::to_owned))
                .unwrap_or_else(|| peer.clone());
            let mut row = serde_json::to_value(link)?;
            if let Value::Object(fields) = client.contact_entry(&principal)? {
                row.as_object_mut().ok_or(crate::ContactReason::UnknownPrincipal)?.extend(fields);
            }
            contacts.push(row);
        }
        Ok(json!({"contacts":contacts}))
    })
}

fn verification(
    client: &RamfluxClient,
    view: &AccountView,
    request: &LocalBusFrame,
) -> Result<Value, SdkError> {
    let body: LocalBusContactSafetyRequest = serde_json::from_value(request.body.clone())?;
    let commitment =
        client.resolve_contact_verification_commitment(&body.contact_identity_commitment)?;
    if let Some(connection) = &view.connection {
        connection.refresh_contact_safety(&commitment);
    }
    let compared =
        crate::client::contact_verification_cas::compared_safety_json(client, &commitment)?;
    let stored = client.contact_verification_status(&commitment)?;
    let state = compared.get("verification_state").cloned().ok_or_else(|| {
        SdkError::LocalBus("contact safety snapshot missing verification_state".into())
    })?;
    let mut value = json!({
        "contact_identity_commitment": commitment,
        "verification_state": state,
        "stored_verification_state": stored.as_ref().map_or("unverified", |record| record.verification_state.as_str()),
        "verified_at": stored.as_ref().map(|record| record.verified_at),
        "verified_by_device_id": stored.as_ref().map(|record| record.verified_by_device_id.clone()),
        "safety_number": compared.get("safety_number").cloned().unwrap_or(Value::Null),
        "fingerprint_hex": compared.get("fingerprint_hex").cloned().unwrap_or(Value::Null),
    });
    if let Some(expected) = compared.get("expected") {
        value["expected"] = expected.clone();
    }
    let verified =
        stored.as_ref().is_some_and(|record| record.verification_state.as_str() == "verified");
    crate::client::trust_pins::apply_identity(&mut value, client, Some(&commitment), verified)?;
    Ok(value)
}

fn a2i(client: &RamfluxClient, pending: bool) -> Result<Value, SdkError> {
    client.a2i_events_json(pending)
}

fn upload_status(
    client: &RamfluxClient,
    view: &AccountView,
    request: &LocalBusFrame,
) -> Result<Value, SdkError> {
    let body: LocalBusObjectPutStatusRequest = serde_json::from_value(request.body.clone())?;
    super::super::dispatch::object_status::upload_status(
        client,
        request,
        view.upload_offsets.get(&body.operation_id).copied(),
    )
}

#[cfg(test)]
mod a2i_authority_tests {
    use super::*;
    #[test]
    fn a2i_reader_refuses_before_reading_retained_rows() {
        for pending in [false, true] {
            assert!(a2i(&RamfluxClient::new(), pending).is_err());
        }
    }
}
