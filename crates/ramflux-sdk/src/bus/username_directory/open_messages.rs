// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable open-send intents. Destination cost admission must activate before transport.
use crate::{
    SdkError,
    prelude::{LocalBusAccountState, LocalBusDispatchResult, LocalBusFrame, local_bus_ok},
};
use ramflux_protocol::{
    account_reach::{ReachMode, ReplyPermission},
    username_directory as w,
};
use serde::{Deserialize, Serialize};
mod controls;
mod delivery;
mod prepared;
pub(crate) use controls::ControlSend;
pub(crate) use controls::clear_refused_control;
pub(crate) use controls::enqueue_control;
use delivery::DeviceCopy;
pub(in crate::bus) use delivery::{Flight, complete, prepare_next};
pub(crate) use prepared::submit_or_queue;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    pub name: String,
    pub text: zeroize::Zeroizing<String>,
    pub operation_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reply {
    pub request_id: String,
    pub text: zeroize::Zeroizing<String>,
    pub operation_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    operation_id: String,
    peer_root: String,
    principal_id: String,
    conversation_id: String,
    message_id: String,
    text: zeroize::Zeroizing<String>,
    placement: String,
    permission: Option<ReplyPermission>,
    control: Option<ControlSend>,
    withdrawal_revision: u64,
    needs_work: bool,
    grant_reply: bool,
    expires_at: i64,
    state: String,
    completed: bool,
    last_error: Option<String>,
    copies: Vec<DeviceCopy>,
    targets: Option<Vec<crate::prekey::SdkDeviceManifestEntry>>,
}

pub(super) fn validate(text: &str, operation: &str) -> Result<(), SdkError> {
    if text.is_empty()
        || text.len() > ramflux_protocol::message::validation::MAX_TEXT_BYTES
        || operation.is_empty()
        || operation.len() > 256
        || operation.chars().any(char::is_control)
    {
        return Err(w::DirectoryCode::InvalidProfile.into());
    }
    Ok(())
}

pub(super) fn prepare_reply(
    account: &LocalBusAccountState,
    request: &LocalBusFrame,
) -> Result<(w::NativeUsernameAction, Reply), SdkError> {
    let body: Reply = serde_json::from_value(request.body.clone())?;
    validate(&body.text, &body.operation_id)?;
    let (peer_root, _, conversation_id) = reply_peer(account, &body.request_id)?;
    Ok((
        w::NativeUsernameAction::ReplyAuthorize {
            accepted: false,
            peer_root,
            conversation_id: conversation_id.clone(),
            operation_id: body.operation_id.clone(),
        },
        body,
    ))
}

fn reply_peer(
    account: &LocalBusAccountState,
    request: &str,
) -> Result<(String, String, String), SdkError> {
    if let Some(row) =
        account.client.account_db()?.select_inbound_contact_request("request_id", request)?
    {
        if row.state != "pending" || row.expires_at <= crate::prelude::now_unix_timestamp() {
            return Err(crate::ContactReason::RequestClosed.into());
        }
        let conversation = ramflux_protocol::message::dm_scope::derive(
            &account.principal_commitment,
            &row.contact_identity_commitment,
        )
        .map_err(|_| w::DirectoryCode::OwnershipMismatch)?;
        return Ok((row.contact_identity_commitment, row.principal_id, conversation));
    }
    // Open histories use their durable conversation id in the Requests reader; no request
    // quarantine row is manufactured, and replying grants no friendship.
    let row =
        account.client.open_conversation(request)?.ok_or(crate::ContactReason::RequestNotFound)?;
    if ramflux_protocol::message::dm_scope::derive(&account.principal_commitment, &row.peer_root)
        .map_err(|_| w::DirectoryCode::OwnershipMismatch)?
        != row.conversation_id
    {
        return Err(w::DirectoryCode::OwnershipMismatch.into());
    }
    Ok((row.peer_root, row.principal_id, row.conversation_id))
}

pub(super) fn start(
    account: &LocalBusAccountState,
    resolved: &crate::username_directory::ResolvedUsername,
    input: Start,
) -> Result<LocalBusDispatchResult, SdkError> {
    if resolved.root_commitment == account.principal_commitment {
        return Err(crate::ContactReason::SelfContact.into());
    }
    resolved.pin_for_add(account.client.account_db()?)?;
    account.client.remember_source_home(
        &resolved.root_commitment,
        &resolved.node,
        &crate::contact_node_fingerprint(&resolved.node_public_key)?,
    )?;
    account.client.account_db()?.persist_actor_state(
        &format!("reach/node-key/{}", resolved.node),
        &resolved.node_public_key,
    )?;
    let mode = resolved
        .reach
        .as_ref()
        .map(|row| row.policy.body.mode)
        .ok_or(w::DirectoryCode::DirectoryUnavailable)?;
    if mode != ReachMode::Open {
        return Err(SdkError::LocalBusRefused {
            code: "reach_closed".into(),
            message: "recipient is not open to unsolicited text".into(),
            body: Box::new(serde_json::json!({"reason_code":"reach_closed"})),
        });
    }
    let conversation = ramflux_protocol::message::dm_scope::derive(
        &account.principal_commitment,
        &resolved.root_commitment,
    )
    .map_err(|_| w::DirectoryCode::OwnershipMismatch)?;
    let _ = account.client.account_db()?.unhide_conversation(&conversation)?;
    enqueue(
        account,
        Intent {
            message_id: message_id(&account.principal_commitment, &input.operation_id)?,
            conversation_id: conversation.clone(),
            peer_root: resolved.root_commitment.clone(),
            principal_id: resolved.principal_id.clone(),
            text: input.text,
            operation_id: input.operation_id,
            placement: "requests".into(),
            permission: None,
            control: None,
            withdrawal_revision: withdrawal(&account.client, &conversation)?,
            needs_work: true,
            grant_reply: false,
            expires_at: crate::prelude::now_unix_timestamp()
                .saturating_add(i64::from(account.client.content_ttl()?)),
            state: "pending".into(),
            completed: false,
            last_error: None,
            copies: Vec::new(),
            targets: None,
        },
    )
}

pub(super) fn reply(
    account: &LocalBusAccountState,
    input: Reply,
    result: crate::username_directory::UsernameNetworkReply,
) -> Result<LocalBusDispatchResult, SdkError> {
    let w::NativeUsernameReply::ReplyAuthorized { permission } = result.reply else {
        return Err(w::DirectoryCode::DirectoryUnavailable.into());
    };
    let (peer_root, principal_id, conversation_id) = reply_peer(account, &input.request_id)?;
    if permission.owner_root != account.principal_commitment
        || permission.peer_root != peer_root
        || permission.conversation_id != conversation_id
        || permission.revision == 0
    {
        return Err(crate::ContactReason::RequestClosed.into());
    }
    let _ = account.client.account_db()?.unhide_conversation(&conversation_id)?;
    enqueue(
        account,
        Intent {
            message_id: message_id(&account.principal_commitment, &input.operation_id)?,
            peer_root,
            principal_id,
            conversation_id: conversation_id.clone(),
            operation_id: input.operation_id,
            text: input.text,
            placement: "requests".into(),
            permission: Some(permission),
            control: None,
            withdrawal_revision: withdrawal(&account.client, &conversation_id)?,
            needs_work: false,
            grant_reply: true,
            expires_at: crate::prelude::now_unix_timestamp()
                .saturating_add(i64::from(account.client.content_ttl()?)),
            state: "pending".into(),
            completed: false,
            last_error: None,
            copies: Vec::new(),
            targets: None,
        },
    )
}

fn message_id(root: &str, operation: &str) -> Result<String, SdkError> {
    Ok(ramflux_protocol::hash_base64url(
        "ramflux.open_message.intent.v1",
        &ramflux_protocol::canonical_json_bytes(&(root, operation))?,
    ))
}

fn enqueue(
    account: &LocalBusAccountState,
    intent: Intent,
) -> Result<LocalBusDispatchResult, SdkError> {
    enqueue_client(&account.client, intent)
}
fn withdrawal(client: &crate::RamfluxClient, conversation: &str) -> Result<u64, SdkError> {
    Ok(client
        .account_db()?
        .load_actor_state(&format!("reach/withdrawn/{conversation}"))?
        .unwrap_or(0))
}
fn enqueue_client(
    client: &crate::RamfluxClient,
    intent: Intent,
) -> Result<LocalBusDispatchResult, SdkError> {
    let db = client.account_db()?;
    let key = format!("reach/outbox/{}", intent.message_id);
    for peer in [&intent.peer_root, &intent.principal_id] {
        if db.friend_link_for_peer(peer)?.is_some_and(|link| link.blocked) {
            return Err(crate::ContactReason::RequestClosed.into());
        }
    }
    let intent = db.write_transaction(|| {
        if let Some(old) = db.load_actor_state::<Intent>(&key)? {
            if old.peer_root != intent.peer_root
                || old.text != intent.text
                || old.operation_id != intent.operation_id
                || old.conversation_id != intent.conversation_id
                || old.control != intent.control
            {
                return Err(SdkError::ReplayMismatch);
            }
            return Ok(old);
        }
        db.expire_actor_states("reach/outbox/", crate::prelude::now_unix_timestamp())?;
        crate::bus::dispatch::conversation_journal::capacity(client, "reach/outbox/")?;
        if intent.control.is_none() {
            client.remember_open_conversation(
                &intent.peer_root,
                &intent.principal_id,
                &intent.conversation_id,
            )?;
        }
        db.bind_message_container_reference(&intent.message_id, &key)?;
        db.persist_actor_state(&key, &intent)?;
        publish(client, &intent)?;
        Ok::<_, SdkError>(intent)
    })?;
    Ok(local_bus_ok(
        serde_json::json!({"conversation_id":intent.conversation_id,"message_id":intent.message_id,"placement":intent.placement,"state":intent.state,"client_message_id":intent.message_id}),
    ))
}

fn publish(client: &crate::RamfluxClient, intent: &Intent) -> Result<(), SdkError> {
    if intent.control.is_some() {
        return Ok(());
    }
    let db = client.account_db()?;
    let own = client.born_v3_account.as_ref().ok_or(SdkError::CustodyModeDowngrade)?.record();
    let mut row = db.client_record("conversation", &intent.conversation_id)?.unwrap_or_else(|| {
        serde_json::json!({
            "id":intent.conversation_id, "kind":"direct", "group_id":null,
            "participants":[own.body.principal_id, intent.principal_id],
            "participant_roots":[own.body.account_anchor, intent.peer_root],
        })
    });
    row["open_send"] = serde_json::json!({"operation_id":intent.operation_id, "state":intent.state,
        "client_message_id":intent.message_id, "message_id":intent.copies.first().map(|copy| &copy.message.message_id),
        "accepted_devices":intent.copies.iter().filter(|copy| copy.accepted).count(),
        "total_devices":intent.targets.as_ref().map(Vec::len), "last_error":intent.last_error,
    });
    db.persist_client_record("conversation", &intent.conversation_id, &row)?;
    Ok(())
}
