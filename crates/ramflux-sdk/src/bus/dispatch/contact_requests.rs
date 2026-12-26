// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account policy and explicit inbound request decisions through the authenticated local bus.
use crate::prelude::*;
use serde_json::json;
pub(super) async fn dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    id: &str,
) -> Result<Option<LocalBusDispatchResult>, SdkError> {
    let account = local_bus_account_mut(state, id)?;
    let method = request.method.as_str();
    match method {
        "contact.requests.list" => {
            return Ok(Some(local_bus_ok(account.client.contact_requests_list()?)));
        }
        "contact.requests.policy.get" => {
            return Ok(Some(local_bus_ok(
                json!({"contact_requests":account.client.contact_request_policy()?,"authority_floors":account.client.contact_request_floor_status()?}),
            )));
        }
        "contact.requests.policy.set" => return Ok(Some(set_policy(account, request)?)),
        "contact.requests.decline" => return Ok(Some(decline_batch(account, request).await?)),
        "contact.accept" | "contact.decline" | "contact.block" => {}
        _ => return Ok(None),
    }
    account.client.maintain_contact_requests()?;
    let selector = ["request_id", "link_id", "root_commitment", "principal_id"]
        .iter()
        .find_map(|key| request.body[*key].as_str().map(|value| (*key, value)));
    let selected = if let Some((field, selector)) = selector {
        account.client.account_db()?.select_inbound_contact_request(field, selector)?
    } else {
        None
    };
    let Some(record) = selected else {
        if method == "contact.accept"
            && let Some(response) = accept_open(account, request).await?
        {
            return Ok(Some(response));
        }
        if method == "contact.decline" || request.body.get("request_id").is_some() {
            return Err(crate::ContactReason::RequestNotFound.into());
        }
        return Ok(None);
    };
    let decision = match method {
        "contact.accept" => "accepted",
        "contact.decline" => "declined",
        _ => "blocked",
    };
    if matches!(decision, "accepted" | "declined")
        && record.state != decision
        && account.client.born_v3_account.is_some()
        && !account.client.signs_contact_consent_locally()?
        && !account.client.verified_custodian_or_own_agent(
            &record.contact_identity_commitment,
            crate::custody::network_now()?,
        )?
    {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    if decision == "accepted" && record.state == "pending" {
        let engine = account.session_client().await?;
        let manifest = account
            .client
            .peer_device_manifest(&engine.config, &record.contact_identity_commitment)
            .await;
        account.apply_session_metadata(engine);
        account.client.persist_fetched_identity_directory(&manifest?)?;
    }
    let response = account.client.account_db()?.write_transaction(|| {
        account.client.decide_inbound_contact(&record, decision)?;
        let mut response = json!({"request_id":record.request_id,"root_commitment":record.contact_identity_commitment,"state":decision,"principal_id":record.principal_id,"direction":"inbound"});
        if decision == "accepted" {
            // A pending request keeps strict first-accept semantics. An already accepted
            // request repairs its cache best-effort and must remain idempotent.
            let contact = if record.state == "pending" {
                account.client.accepted_contact_first_accept(&record.principal_id)?
            } else {
                account.client.accepted_contact_retry(&record.principal_id, None)?
            };
            response["contact"] = contact.ok_or(crate::ContactReason::RequestClosed)?;
        }
        Ok::<_, SdkError>(response)
    })?;
    if decision == "accepted" {
        let mut engine = account.session_client().await?;
        let result = crate::bus::dispatch::conversation_security::ensure_dm(
            &account.client,
            &mut engine,
            &record.contact_identity_commitment,
            "contact-accept",
        )
        .await;
        account.apply_session_metadata(engine);
        result?;
    }
    Ok(Some(local_bus_ok(response)))
}

async fn decline_batch(
    account: &mut LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    if account.client.born_v3_account.is_some()
        && !account.client.signs_contact_consent_locally()?
    {
        return Err(SdkError::PairingCode("PrimaryRequired"));
    }
    let ids = request.body["request_ids"]
        .as_array()
        .ok_or_else(|| SdkError::LocalBus("request_ids is required".into()))?;
    if ids.is_empty() || ids.len() > 32 {
        return Err(SdkError::LocalBus("request_ids must contain 1..=32 ids".into()));
    }
    account.client.maintain_contact_requests()?;
    let mut records = Vec::with_capacity(ids.len());
    for id in ids {
        let Some(id) = id.as_str().filter(|id| !id.is_empty() && id.len() <= 256) else {
            return Err(SdkError::LocalBus("request_ids entries must be short strings".into()));
        };
        let record =
            account.client.account_db()?.select_inbound_contact_request("request_id", id)?;
        let (peer, principal) = if let Some(record) = &record {
            (record.contact_identity_commitment.clone(), record.principal_id.clone())
        } else {
            let conversation = account
                .client
                .open_conversation(id)?
                .ok_or(crate::ContactReason::RequestNotFound)?;
            (conversation.peer_root, conversation.principal_id)
        };
        records.push((id.to_owned(), peer, principal, record));
    }
    let mut declined = Vec::with_capacity(records.len());
    let has_center = account
        .client
        .account_db()?
        .load_actor_state::<ramflux_protocol::username_directory::NativeDirectoryPin>(
            "reach/center",
        )?
        .is_some();
    for (id, peer, principal, record) in &records {
        if record.is_none() || has_center {
            grant_change(account, peer, None, id).await?;
        }
        if let Some(record) = record {
            account.client.decide_inbound_contact(record, "declined")?;
        }
        declined.push(json!({"request_id":id,"root_commitment":peer,"state":"declined","principal_id":principal,"direction":"inbound"}));
    }
    Ok(local_bus_ok(json!({"declined": declined})))
}

pub(super) async fn grant_change(
    account: &mut LocalBusAccountState,
    peer: &str,
    accepted: Option<bool>,
    operation: &str,
) -> Result<Option<ramflux_protocol::account_reach::ReplyPermission>, SdkError> {
    let engine = account.session_client().await?;
    let result =
        crate::reach_grants::change(&account.client, &engine.config, peer, accepted, operation)
            .await;
    account.apply_session_metadata(engine);
    result
}

async fn accept_open(
    account: &mut LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<Option<LocalBusDispatchResult>, SdkError> {
    let Some(id) = request.body["request_id"].as_str() else {
        return Ok(None);
    };
    let Some(row) = account.client.open_conversation(id)? else {
        return Ok(None);
    };
    if account.client.friend_rejection_reason(&row.peer_root)?.is_some()
        || account
            .client
            .account_db()?
            .contact_request_fence(&row.peer_root, now_unix_timestamp())?
            .is_some_and(|(state, _)| state == "blocked")
    {
        return Err(crate::ContactReason::RequestClosed.into());
    }
    if !account.client.open_conversation_can_accept(id)?
        && account.client.conversation_placement(id)? != Some("direct")
    {
        return Err(crate::ContactReason::RequestClosed.into());
    }
    let permission = grant_change(account, &row.peer_root, Some(true), id).await?;
    Ok(Some(local_bus_ok(
        json!({"request_id":id,"conversation_id":id,"state":"accepted", "permission":permission,"placement":"direct"}),
    )))
}

fn set_policy(
    account: &LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<LocalBusDispatchResult, SdkError> {
    let policy = request.body["contact_requests"]
        .as_str()
        .ok_or_else(|| SdkError::LocalBus("contact_requests is required".into()))?;
    let clear = match request.body.get("clear_retired_authority_floors") {
        None => false,
        Some(serde_json::Value::Bool(clear)) => *clear,
        Some(_) => {
            return Err(SdkError::LocalBus(
                "clear_retired_authority_floors must be boolean".into(),
            ));
        }
    };
    let db = account.client.account_db()?;
    let removed = db.write_transaction(|| -> Result<_, SdkError> {
        account.client.set_contact_request_policy(policy)?;
        if clear {
            Ok(db.clear_retired_contact_request_authority_floors(now_unix_timestamp())?)
        } else {
            Ok(0)
        }
    })?;
    Ok(local_bus_ok(json!({"contact_requests":policy,
        "authority_floors":account.client.contact_request_floor_status()?,
        "cleared_authority_floors":removed})))
}
