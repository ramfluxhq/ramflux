// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Whitelisted client rows; no object payload, nonce, key or resume token is serialized.

use crate::prelude::*;
use serde_json::{Value, json};

pub(crate) fn row(client: &RamfluxClient, directory: &str, id: &str) -> Result<Value, SdkError> {
    client.with_profile_read_scope(|| row_inner(client, directory, id))
}

fn row_inner(client: &RamfluxClient, directory: &str, id: &str) -> Result<Value, SdkError> {
    let db = client.account_db()?;
    let own = db.client_record("self", "account")?.unwrap_or_else(|| json!({}));
    let saved = db.client_record(directory, id)?.unwrap_or_else(|| json!({}));
    match directory {
        "identity" => identity(client, id, saved),
        "conversation" => conversation(client, id, &own, &saved),
        "object" => {
            let mut object = db.client_object_metadata(id)?;
            for field in [
                "name",
                "size",
                "mime",
                "direction",
                "owner",
                "conversation_id",
                "message_id",
                "relay_endpoint",
                "manifest_hash",
            ] {
                if let Some(value) = saved.get(field).filter(|value| !value.is_null()) {
                    object[field] = value.clone();
                } else if object.get(field).is_none() {
                    object[field] = Value::Null;
                }
            }
            object["transfer"] = db.client_object_transfer(id)?.unwrap_or(Value::Null);
            if let Some(operation) = db.object_operation(id)? {
                object["transfer_state"] = json!(operation.state);
            }
            if let Some(fetch) = client.received_attachment_status(id)? {
                object["transfer_state"] = fetch["transfer_state"].clone();
                object["last_error"] = fetch["last_error"].clone();
                object["operation_id"] = fetch["operation_id"].clone();
            }
            Ok(object)
        }
        "group" => group_row(client, id, &saved),
        "server" => Ok(
            json!({"id":id,"reachable":saved.get("reachable").cloned().unwrap_or(Value::Null),"last_check":saved.get("last_check").cloned().unwrap_or(Value::Null),"health_source":saved.get("health_source").cloned().unwrap_or(json!("not_checked"))}),
        ),
        "approval" => Ok(saved),
        _ => Err(SdkError::LocalBus("unknown directory".to_owned())),
    }
}

fn conversation(
    client: &RamfluxClient,
    id: &str,
    own: &Value,
    saved: &Value,
) -> Result<Value, SdkError> {
    let db = client.account_db()?;
    let viewer = client.read_device_identity()?;
    let mut value = db.client_conversation_metadata(id, viewer.as_ref())?;
    for field in ["kind", "title", "participants", "group_id", "direct_route", "open_send"] {
        value[field] = saved.get(field).cloned().unwrap_or(Value::Null);
    }
    value["self_principal_id"] = own.get("principal_id").cloned().unwrap_or(Value::Null);
    attach_direct_peer(client, db, &mut value)?;
    if let Some(placement) = client.conversation_placement(id)? {
        value["placement"] = json!(placement);
        value["request_id"] = json!(id);
        value["can_reply"] = json!(true);
        value["can_accept"] = json!(client.open_conversation_can_accept(id)?);
    }
    if let Some(group) = value.get("group_id").and_then(Value::as_str) {
        let routes = super::super::group_delivery::directory(client, group)?;
        let mut participants = std::collections::BTreeSet::new();
        if client.born_v3_account.is_some()
            && let Some(state) = db.shared_group_state(group)?
        {
            // Signed historical membership remains display metadata after device revocation.
            // Current transport authority is resolved separately in the member routes.
            participants.extend(
                state.view().members.iter().map(|member| member.identity.principal_id.clone()),
            );
        } else {
            for member in client.group_state(group)?.members {
                if let Some(peer) = client.group_device_metadata(group, &member)?
                    && let Some(id) = peer.get("principal_id").and_then(Value::as_str)
                {
                    participants.insert(id.to_owned());
                }
            }
        }
        value["participants"] = json!(participants);
        value["member_routes"] = json!(routes);
    }
    if value["participants"].is_null() {
        let mut participants = std::collections::BTreeSet::new();
        if let Some(id) = own.get("principal_id").and_then(Value::as_str) {
            participants.insert(id.to_owned());
        }
        // Legacy sender ids have no authenticated principal/root provenance. Keep them
        // unattributed instead of interpreting them through today's directory aliases.
        value["participants"] = json!(participants);
    }
    super::list_facts::attach_conversation(client, id, &mut value)?;
    Ok(value)
}

fn attach_direct_peer(
    client: &RamfluxClient,
    db: &ramflux_storage::AccountDb,
    value: &mut Value,
) -> Result<(), SdkError> {
    let Some(commitment) =
        value.pointer("/direct_route/recipient_principal_commitment").and_then(Value::as_str)
    else {
        return Ok(());
    };
    let Some(peer) = db.client_record("commitment", commitment)? else {
        return Ok(());
    };
    let Some(principal) = peer.get("principal_id").and_then(Value::as_str) else {
        return Ok(());
    };
    value["peer_principal_id"] = json!(principal);
    let identity = db.client_record("identity", principal)?;
    let stored = identity
        .as_ref()
        .and_then(|row| row.get("display_name"))
        .filter(|name| name.is_string() && name.as_str().is_some_and(|text| !text.is_empty()));
    value["peer_display_name"] = client
        .read_profile_facts(principal)
        .map(|facts| facts.profile.display_name.clone())
        .filter(|name| !name.is_empty())
        .map(|name| json!(name))
        .or_else(|| stored.cloned())
        .unwrap_or(Value::Null);
    let Some(devices) =
        identity.as_ref().and_then(|row| row.get("devices")).and_then(Value::as_array)
    else {
        return Ok(());
    };
    let selected = value.pointer("/direct_route/recipient_device_ids/0").and_then(Value::as_str);
    if let Some(device) =
        devices.iter().find(|device| device.get("device_id").and_then(Value::as_str) == selected)
    {
        value["direct_route"]["target_delivery_id"] = device["target_delivery_id"].clone();
    } else {
        value["direct_route"] = Value::Null;
    }
    Ok(())
}

fn group_row(client: &RamfluxClient, id: &str, saved: &Value) -> Result<Value, SdkError> {
    let mut group = serde_json::to_value(client.group_state(id)?)?;
    if let Some(state) = client.account_db()?.shared_group_state(id)? {
        group["name"] = json!(state.view().name);
        group["name_epoch"] = json!(state.view().name_epoch);
        group["member_outcomes"] = json!(client.group_member_delivery_outcomes(&state)?);
    }
    group["id"] = json!(id);
    group["safety_changes"] = saved.get("safety_changes").cloned().unwrap_or_else(|| json!([]));
    group["safety_change"] = saved.get("safety_change").cloned().unwrap_or(Value::Null);
    group["member_routes"] = json!(super::super::group_delivery::directory(client, id)?);
    group["conversation_id"] = saved.get("conversation_id").cloned().unwrap_or(Value::Null);
    group["conversation_ids"] = saved.get("conversation_ids").cloned().unwrap_or_else(|| json!([]));
    super::list_facts::attach_group(client, &mut group)?;
    Ok(group)
}

fn identity(client: &RamfluxClient, id: &str, mut saved: Value) -> Result<Value, SdkError> {
    saved["id"] = json!(id);
    saved["principal_commitment"] =
        saved.get("contact_identity_commitment").cloned().unwrap_or(Value::Null);
    for field in
        ["principal_id", "display_name", "kind", "contact_identity_commitment", "safety_number"]
    {
        if saved.get(field).is_none() {
            saved[field] = Value::Null;
        }
    }
    if saved.get("devices").is_none() {
        saved["devices"] = json!([]);
    }
    let commitment = saved.get("contact_identity_commitment").and_then(Value::as_str).unwrap_or("");
    saved["safety_state"] = match client.contact_safety_verification_state(
        commitment,
        saved.get("device_set_hash").and_then(Value::as_str),
    ) {
        Ok(state) => json!(state),
        // Authority unavailable is state A and is not persisted as unverified.
        // A missing born account is CustodyModeDowngrade and stays that error.
        Err(SdkError::NetworkingPending) => Value::Null,
        Err(error) => return Err(error),
    };
    let profile = client.read_profile_facts(id).map(|facts| facts.profile.clone());
    saved["kind_verified"] = json!(profile.is_some());
    if let Some(profile) = &profile {
        saved["kind"] = json!(profile.kind);
        saved["display_name"] = json!(profile.display_name);
    } else if let Some(kind) = client.root_asserted_principal_kind(id).ok().flatten() {
        saved["kind"] = json!(kind);
    }
    // Gateway-fetched safety material is persisted by the verified contact path.
    // Authority that is still loading is state A: leave the stored row and do not
    // present it as unverified. A missing born account stays CustodyModeDowngrade.
    match client.contact_entry(id) {
        Ok(contact) => {
            for field in [
                "reachable",
                "verified",
                "kind_asserted",
                "kind_verified",
                "display_name",
                "display_name_confusable_with",
                "mixed_script",
                "root_commitment",
                "root_source",
                "node",
            ] {
                saved[field] = contact[field].clone();
            }
        }
        Err(SdkError::NetworkingPending) => {}
        Err(error) => return Err(error),
    }
    saved["pair_recovery"] = json!(client.pair_recovery_metadata(id)?);
    saved["safety_number_available"] =
        json!(saved.get("safety_number").is_some_and(|number| !number.is_null()));
    saved[crate::VerifiedClassification::FIELD] = json!(client.verified_classification(id)?);
    Ok(saved)
}
