// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
use super::conversation_security::accept_trust;
use crate::prelude::*;

pub(crate) async fn dispatch_contact_bus_request(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    if let Some(pin) = state.config.username_directory.clone() {
        crate::username_directory::validate_center(&pin)?;
        local_bus_account(state, account_id)?
            .client
            .account_db()?
            .persist_actor_state("reach/center", &pin)?;
    }

    let result = dispatch_contact_recorded(request, state).await;
    let pin = crate::bus::username_directory::relationship::effective_pin(
        state,
        local_bus_account(state, account_id)?,
    )?;
    if matches!(
        request.method.as_str(),
        "contact.accept"
            | "contact.add"
            | "contact.card.import"
            | "contact.remove"
            | "contact.reject"
            | "contact.block"
            | "contact.unblock"
            | "contact.decline"
            | "contact.requests.decline"
    ) && (result.is_ok() || matches!(result, Err(SdkError::NetworkingPending)))
        && let Some(pin) = pin.as_ref()
        && let Err(error) = crate::bus::username_directory::relationship::report(
            local_bus_account(state, account_id)?,
            pin,
        )
        .await
    {
        let account = local_bus_account(state, account_id)?;
        let ignorable =
            crate::bus::username_directory::relationship::ignorable_unacknowledged_refusal(
                account, &error,
            )?;
        if matches!(
            request.method.as_str(),
            "contact.remove"
                | "contact.reject"
                | "contact.block"
                | "contact.decline"
                | "contact.requests.decline"
        ) && result.is_ok()
            && !ignorable
        {
            return Err(error);
        }
        if ignorable {
            tracing::debug!(
                method = request.method.as_str(),
                %error,
                "home relationship fence unavailable without prior directory state; retaining local mutation"
            );
        } else {
            tracing::warn!(
                method = request.method.as_str(),
                %error,
                "foreground relationship report deferred; background replay will retry"
            );
        }
    }
    result
}

async fn dispatch_contact_recorded(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account_id = request_account_id(request)?;
    if matches!(request.method.as_str(), "contact.block" | "contact.remove") {
        let account = local_bus_account(state, account_id)?;
        refuse_self_or_notepad_moderation(&request.method, &request.body, account)?;
    }
    if let Some(response) = super::contact_requests::dispatch(request, state, account_id).await? {
        return Ok(response);
    }
    match request.method.as_str() {
        "contact.add" | "contact.card.import" => {
            Box::pin(super::contact_resolution::add(request, state, account_id)).await
        }
        "contact.card.export" => super::contact_resolution::export(state, account_id).await,
        "contact.accept" => {
            if let Ok(body) =
                serde_json::from_value::<LocalBusContactFederatedRequest>(request.body.clone())
            {
                let account = local_bus_account_mut(state, account_id)?;
                let mut engine = account.session_client().await?;
                let link = account.client.establish_friend_link(
                    &body.link_id,
                    &body.requester_id,
                    &body.target_id,
                );
                let response = account
                    .client
                    .send_plaintext_federated_contact_event_async(
                        &mut engine,
                        "friend.accepted",
                        &body,
                        account.timeouts.http,
                    )
                    .await;
                account.apply_session_metadata(engine);
                let link = link?;
                let response = response?;
                if crate::bus::avatar::reopen_fanout(&account.client).is_ok() {
                    crate::bus::avatar::deliver_current(account).await;
                }
                Ok(local_bus_ok(serde_json::json!({
                    "link": link,
                    "delivery": response,
                })))
            } else {
                Box::pin(super::contact_resolution::add(request, state, account_id)).await
            }
        }
        "contact.request" => {
            let body: LocalBusContactFederatedRequest =
                serde_json::from_value(request.body.clone())?;
            let account = local_bus_account_mut(state, account_id)?;
            let mut engine = account.session_client().await?;
            let response = account
                .client
                .send_plaintext_federated_contact_event_async(
                    &mut engine,
                    "friend.requested",
                    &body,
                    account.timeouts.http,
                )
                .await;
            account.apply_session_metadata(engine);
            let response = response?;
            Ok(local_bus_ok(serde_json::to_value(response)?))
        }
        "contact.list" => contact_list(state, account_id),
        "contact.safety_number" => dispatch_contact_safety_number(request, state, account_id).await,
        "contact.verify" => dispatch_contact_verify(request, state, account_id),
        "contact.trust.accept_change" => accept_trust(request, state, account_id),
        "contact.verification.status" => {
            dispatch_contact_verification_status(request, state, account_id).await
        }
        "contact.remove" => fence_avatar(request, state, account_id, true).await,
        "contact.block" => fence_avatar(request, state, account_id, false).await,
        "contact.unblock" => {
            let account = local_bus_account(state, account_id)?;
            let body: LocalBusContactLinkRequest = serde_json::from_value(request.body.clone())?;
            let link = account.client.unblock_contact_locally(&body.link_id)?;
            Ok(local_bus_ok(serde_json::to_value(link)?))
        }
        "contact.reject" => {
            let account = local_bus_account(state, account_id)?;
            let body: LocalBusContactLinkRequest = serde_json::from_value(request.body.clone())?;
            let link = account.client.reject_friend_link(&body.link_id)?;
            Ok(local_bus_ok(serde_json::to_value(link)?))
        }
        "contact.rejected" => {
            let account = local_bus_account(state, account_id)?;
            let body: LocalBusConversationRequest = serde_json::from_value(request.body.clone())?;
            let rejected = account.client.rejected_inbox(&body.conversation_id)?;
            Ok(local_bus_ok(serde_json::json!({ "rejected": rejected })))
        }
        other => Err(SdkError::LocalBus(format!("unsupported local bus method: {other}"))),
    }
}

async fn fence_avatar(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
    remove: bool,
) -> Result<LocalBusDispatchResult, SdkError> {
    let vault = crate::bus::custody_setup::primary_provider(&state.config);
    let account = local_bus_account_mut(state, account_id)?;
    refuse_self_or_notepad_moderation(&request.method, &request.body, account)?;
    let link = if remove {
        let body: LocalBusContactRemoveRequest = serde_json::from_value(request.body.clone())?;
        account.client.remove_friend_link(&body.link_id, &body.scope)?
    } else {
        let body: LocalBusContactLinkRequest = serde_json::from_value(request.body.clone())?;
        account.client.block_friend_link(&body.link_id)?
    };
    if let Some(peer) =
        crate::bus::avatar::peer_of(&account.client, &link.requester_id, &link.target_id)
    {
        crate::bus::avatar::fence_peer(account, vault.as_ref(), &peer).await;
    }
    Ok(local_bus_ok(serde_json::to_value(link)?))
}

fn contact_safety_request(
    request: &LocalBusFrame,
) -> Result<LocalBusContactSafetyRequest, SdkError> {
    Ok(serde_json::from_value(request.body.clone())?)
}

async fn dispatch_contact_safety_number(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    if request.body.get("principal_id").is_some() {
        return provisional_safety(request, state, account_id, false).await;
    }
    let body = contact_safety_request(request)?;
    let account = local_bus_account_mut(state, account_id)?;
    let engine = account.session_client().await?;
    let safety = account
        .client
        .fetch_compared_contact_safety(&engine.config, &body.contact_identity_commitment)
        .await;
    account.apply_session_metadata(engine);
    Ok(local_bus_ok(safety?))
}

fn dispatch_contact_verify(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let parsed: ramflux_protocol::message::ContactSafetyVerifyRequest =
        serde_json::from_value(request.body.clone())
            .map_err(|_| crate::ContactReason::ExpectedSafetyRequired)?;
    let expected = parsed.expected.ok_or(crate::ContactReason::ExpectedSafetyRequired)?;
    let account = local_bus_account_mut(state, account_id)?;
    let result = account.client.compare_and_record_contact_safety_verified(&expected)?;
    Ok(local_bus_ok(serde_json::to_value(result)?))
}

async fn dispatch_contact_verification_status(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    account_id: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account = local_bus_account_mut(state, account_id)?;
    let body = contact_safety_request(request)?;
    let commitment = account
        .client
        .resolve_contact_verification_commitment(&body.contact_identity_commitment)?;
    let engine = account.session_client().await?;
    let safety = account.client.fetch_compared_contact_safety(&engine.config, &commitment).await;
    account.apply_session_metadata(engine);
    let safety = safety?;
    Ok(local_bus_ok(verification_body(&account.client, &commitment, &safety)?))
}

fn verification_body(
    client: &crate::RamfluxClient,
    commitment: &str,
    safety: &serde_json::Value,
) -> Result<serde_json::Value, SdkError> {
    let status = client.contact_verification_status(commitment)?;
    let state = safety.get("verification_state").cloned().ok_or_else(|| {
        SdkError::LocalBus("contact safety snapshot missing verification_state".into())
    })?;
    let mut value = serde_json::json!({
        "contact_identity_commitment": commitment,
        "verification_state": state,
        "stored_verification_state": status
            .as_ref()
            .map_or("unverified", |record| record.verification_state.as_str()),
        "verified_at": status.as_ref().map(|record| record.verified_at),
        "verified_by_device_id": status
            .as_ref()
            .map(|record| record.verified_by_device_id.clone()),
        "safety_number": safety.get("safety_number").cloned().unwrap_or(serde_json::Value::Null),
        "fingerprint_hex": safety.get("fingerprint_hex").cloned().unwrap_or(serde_json::Value::Null),
    });
    if let Some(expected) = safety.get("expected") {
        value["expected"] = expected.clone();
    }
    let verified =
        status.as_ref().is_some_and(|record| record.verification_state.as_str() == "verified");
    crate::client::trust_pins::apply_identity(&mut value, client, Some(commitment), verified)?;
    Ok(value)
}

fn contact_list(
    state: &LocalBusDaemonState,
    account_id: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account = local_bus_account(state, account_id)?;
    account.client.with_profile_read_scope(|| contact_list_inner(state, account_id))
}

fn contact_list_inner(
    state: &LocalBusDaemonState,
    account_id: &str,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account = local_bus_account(state, account_id)?;
    let links = account.client.friend_links()?;
    let mut contacts = Vec::new();
    for link in links {
        let own = [&account.gateway_config.principal_id, &account.principal_commitment];
        let peer =
            if own.contains(&&link.requester_id) { &link.target_id } else { &link.requester_id };
        let principal = account
            .client
            .account_db()?
            .client_record("commitment", peer)?
            .and_then(|r| r["principal_id"].as_str().map(str::to_owned))
            .unwrap_or_else(|| peer.clone());
        let mut value = serde_json::to_value(link)?;
        if let serde_json::Value::Object(fields) = account.client.contact_entry(&principal)? {
            value.as_object_mut().ok_or(crate::ContactReason::UnknownPrincipal)?.extend(fields);
        }
        contacts.push(value);
    }
    Ok(local_bus_ok(serde_json::json!({ "contacts": contacts })))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisionalSafety {
    principal_id: String,
    contact_identity_commitment: String,
    replace_provisional_root: Option<String>,
}
fn refuse_self_or_notepad_moderation(
    method: &str,
    body: &serde_json::Value,
    account: &LocalBusAccountState,
) -> Result<(), SdkError> {
    let invalid_self = || SdkError::LocalBusRefused {
        code: "InvalidTarget".to_owned(),
        message: format!("{method} cannot target personal notepad or own account"),
        body: Box::new(serde_json::json!({})),
    };
    let own_principal = account.gateway_config.principal_id.as_str();
    let own_anchor = account.principal_commitment.as_str();
    let own_client_anchor = account.client.own_account_anchor().ok();
    for field in [
        "link_id",
        "principal_id",
        "peer_anchor",
        "root_commitment",
        "account_anchor",
        "anchor",
        "contact_id",
        "contact_identity_commitment",
        "conversation_id",
        "target_id",
        "request_id",
    ] {
        if let Some(value) = body.get(field).and_then(serde_json::Value::as_str) {
            let trimmed = value.trim();
            if ramflux_protocol::message::dm_scope::is_notepad_id(trimmed)
                || (!own_principal.is_empty() && trimmed == own_principal)
                || (!own_anchor.is_empty() && trimmed == own_anchor)
                || own_client_anchor.as_deref().is_some_and(|a| !a.is_empty() && trimmed == a)
            {
                return Err(invalid_self());
            }
        }
    }
    if let Some(link_id) = body.get("link_id").and_then(serde_json::Value::as_str)
        && let Ok(db) = account.client.account_db()
        && let Ok(link) = db.friend_link(link_id)
        && link.requester_id == link.target_id
    {
        return Err(invalid_self());
    }
    Ok(())
}

async fn provisional_safety(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
    id: &str,
    verify: bool,
) -> Result<LocalBusDispatchResult, SdkError> {
    if verify {
        return Err(crate::ContactReason::ExpectedSafetyRequired.into());
    }
    let body: ProvisionalSafety = serde_json::from_value(request.body.clone())
        .map_err(|_| crate::ContactReason::InvalidCard)?;
    if body.replace_provisional_root.as_ref().is_some_and(String::is_empty) {
        return Err(crate::ContactReason::ExpectedSafetyRequired.into());
    }
    let account = local_bus_account_mut(state, id)?;
    if let Some(selector) = body.replace_provisional_root.as_deref() {
        let identity = account
            .client
            .account_db()?
            .client_record("identity", &body.principal_id)?
            .ok_or(crate::ContactReason::UnknownPrincipal)?;
        account.client.contact_replacement(
            &identity,
            &body.principal_id,
            &body.contact_identity_commitment,
            Some(selector),
        )?;
    }
    let engine = account.session_client().await?;
    let gateway = engine.config.clone();
    let result = async {
        let safety = account
            .client
            .preview_contact_safety(&gateway, &body.principal_id, &body.contact_identity_commitment)
            .await?;
        Ok::<_, SdkError>(local_bus_ok(safety))
    }
    .await;
    account.apply_session_metadata(engine);
    result
}
