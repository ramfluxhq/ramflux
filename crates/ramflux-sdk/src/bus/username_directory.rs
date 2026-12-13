// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Ordered writer preparation and application; only owned public input crosses network waits.
pub(crate) mod open_messages;
mod reach;
mod recovery;
pub(crate) mod relationship;
mod retry;
mod submission;
use crate::prelude::{
    LocalBusDaemonState, LocalBusDispatchResult, LocalBusFrame, SdkError, local_bus_account,
    local_bus_account_mut, local_bus_ok, request_account_id,
};
use crate::username_directory::{self as directory, UsernameChange};
use ramflux_protocol::username_directory as w;
pub(super) use retry::{delivery_retry, delivery_status};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    operation_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resolve {
    name: String,
}

pub(super) struct Prepared {
    pub(super) gateway: crate::sealing::SealingConfig,
    pub(super) pin: w::NativeDirectoryPin,
    pub(super) root: String,
    pub(super) action: w::NativeUsernameAction,
    repairs: Vec<directory::SignedUsernameChange>,
    pub(in crate::bus) transport: directory::UsernameConnection,
    purpose: Purpose,
}
enum Purpose {
    Relationship { generation: u64 },
    Reply { input: open_messages::Reply },
    Reach { set: bool },
    Resolve { name: String, nonce: String, add: bool, start: Option<open_messages::Start> },
    Status { requested: Option<String> },
    Draft { change: UsernameChange },
    Submit,
}

pub(super) fn handles(method: &str) -> bool {
    matches!(
        method,
        "account.reach.get"
            | "account.reach.set"
            | "conversation.start"
            | "contact.requests.reply"
            | "username.resolve"
            | "username.contact.add"
            | "username.status"
            | "username.mutate"
            | "profile.update"
    )
}

pub(super) fn prepare(
    request: &LocalBusFrame,
    state: &LocalBusDaemonState,
) -> Result<Prepared, SdkError> {
    if !w::enabled() {
        return Err(w::DirectoryCode::DirectoryUnavailable.into());
    }
    let id = request_account_id(request)?;
    let account = local_bus_account(state, id)?;
    let pin =
        state.config.username_directory.clone().ok_or(w::DirectoryCode::DirectoryUnavailable)?;
    directory::validate_center(&pin)?;
    account.client.account_db()?.persist_actor_state("reach/center", &pin)?;
    let gateway = account.sealing_config()?;
    let root = account.principal_commitment.clone();
    let (action, purpose) = match request.method.as_str() {
        "contact.requests.reply" => {
            let (action, input) = open_messages::prepare_reply(account, request)?;
            (action, Purpose::Reply { input })
        }
        "conversation.start" => {
            let mut input: open_messages::Start = serde_json::from_value(request.body.clone())?;
            open_messages::validate(&input.text, &input.operation_id)?;
            input.name = directory::normalize_name(&input.name)?;
            let nonce = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
            (
                w::NativeUsernameAction::Resolve { name: input.name.clone(), nonce: nonce.clone() },
                Purpose::Resolve {
                    name: input.name.clone(),
                    nonce,
                    add: false,
                    start: Some(input),
                },
            )
        }
        "account.reach.get" => {
            if request.body != serde_json::json!({}) {
                return Err(w::DirectoryCode::InvalidProfile.into());
            }
            (w::NativeUsernameAction::ReachGet, Purpose::Reach { set: false })
        }
        "account.reach.set" => {
            (reach::prepare_set(account, &request.body)?, Purpose::Reach { set: true })
        }
        "username.resolve" | "username.contact.add" => {
            let body: Resolve = serde_json::from_value(request.body.clone())?;
            let name = directory::normalize_name(&body.name)?;
            let nonce = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
            (
                w::NativeUsernameAction::Resolve { name: name.clone(), nonce: nonce.clone() },
                Purpose::Resolve {
                    name,
                    nonce,
                    add: request.method == "username.contact.add",
                    start: None,
                },
            )
        }
        "username.status" => {
            let body: Status = serde_json::from_value(request.body.clone())?;
            (
                w::NativeUsernameAction::Status { operation_id: body.operation_id.clone() },
                Purpose::Status { requested: body.operation_id },
            )
        }
        "username.mutate" | "profile.update" => {
            submission::prepare(request, account, &pin, &gateway, &root)?
        }
        _ => return Err(w::DirectoryCode::UnsupportedVersion.into()),
    };
    let repairs = if matches!(purpose, Purpose::Status { .. } | Purpose::Draft { .. }) {
        recovery::candidates(account.client.account_db()?, &root, &pin)?
    } else {
        Vec::new()
    };
    Ok(Prepared {
        gateway,
        pin,
        root,
        action,
        repairs,
        transport: directory::UsernameConnection::default(),
        purpose,
    })
}

impl Prepared {
    /// Stable name of the prepared step for diagnostics; carries no account data.
    pub(super) fn step(&self) -> &'static str {
        match &self.purpose {
            Purpose::Relationship { .. } => "relationship_report",
            Purpose::Reply { .. } => "reply",
            Purpose::Reach { set: true } => "reach_set",
            Purpose::Reach { set: false } => "reach_get",
            Purpose::Resolve { .. } => "resolve",
            Purpose::Status { .. } => "status",
            Purpose::Draft { .. } => "draft",
            Purpose::Submit => "submit",
        }
    }

    pub(super) async fn exchange(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<directory::UsernameNetworkReply, SdkError> {
        if let Purpose::Reach { set: false } = &self.purpose {
            return crate::account_reach::exchange(
                &self.gateway,
                &self.transport,
                self.pin.clone(),
                None,
                deadline,
            )
            .await;
        }
        self.exchange_with_recovery(deadline).await
    }
}

pub(super) async fn apply(
    state: &mut LocalBusDaemonState,
    id: &str,
    prepared: Prepared,
    result: directory::UsernameNetworkReply,
) -> Result<LocalBusDispatchResult, SdkError> {
    let account = local_bus_account_mut(state, id)?;
    if account.principal_commitment != prepared.root {
        return Err(w::DirectoryCode::OwnershipMismatch.into());
    }
    let db = account.client.account_db()?;
    let now = crate::custody::network_now()?;
    match prepared.purpose {
        Purpose::Relationship { generation } => relationship::apply(account, result, generation),
        Purpose::Reach { .. } => {
            let outcome = crate::account_reach::apply(db, &result);
            if outcome.is_ok()
                || matches!(&outcome, Err(SdkError::LocalBusRefused { code, .. }) if code == "reach_revision_conflict")
            {
                reach::settle(account, &result)?;
            }
            outcome.map(local_bus_ok)
        }
        Purpose::Reply { input } => {
            crate::reach_grants::refresh(&account.client, &prepared.gateway, &prepared.pin).await?;
            open_messages::reply(account, input, result)
        }
        Purpose::Resolve { name, nonce, add, start } => {
            let resolved =
                directory::observe_resolution(db, result, &prepared.pin, &name, &nonce, now)?;
            let looked_up = crate::client::trust_pins::note_lookup(
                &account.client,
                &name,
                &resolved.root_commitment,
                false,
                u64::try_from(crate::time::now_unix_timestamp()).unwrap_or(0),
            )?;
            if let Some(body) = looked_up {
                crate::bus::dispatch::conversation_security::store_event(
                    &account.client,
                    "identity-changed",
                    &resolved.root_commitment,
                    body,
                )?;
            }
            if let Some(input) = start {
                crate::bus::dispatch::conversation_security::gate_resolved(
                    &account.client,
                    &resolved.root_commitment,
                    &input.operation_id,
                )?;
                open_messages::start(account, &resolved, input)
            } else if add {
                super::dispatch::contact_resolution::add_username(state, id, &resolved).await
            } else {
                Ok(local_bus_ok(serde_json::to_value(resolved)?))
            }
        }
        purpose => {
            let requested = match &purpose {
                Purpose::Status { requested } => requested.as_deref(),
                _ => None,
            };
            let (status, native, home) = directory::observe_status(
                db,
                result,
                &prepared.pin,
                &prepared.root,
                requested,
                now,
            )?;
            directory::settle_local_intent(db, &prepared.root, &status, now)?;
            let submit = matches!(purpose, Purpose::Submit);
            if let Purpose::Draft { change } = purpose {
                let draft = directory::prepare_username_draft(
                    prepared.pin,
                    &native,
                    &home,
                    &status,
                    &change,
                    now,
                )?;
                Ok(local_bus_ok(serde_json::json!({"draft":draft, "status":status})))
            } else {
                if submit {
                    fan_submitted_name(state, id).await;
                }
                Ok(local_bus_ok(serde_json::to_value(status)?))
            }
        }
    }
}

async fn fan_submitted_name(state: &mut LocalBusDaemonState, id: &str) {
    let now_ms = crate::push_keyset::unix_millis_now().unwrap_or(0);
    if now_ms == 0 {
        return;
    }
    let Ok(account) = super::dispatch::local_bus_account_mut(state, id) else {
        return;
    };
    let name = account
        .client
        .born_v3_account
        .as_ref()
        .map(|native| native.record().body.profile.display_name.clone())
        .unwrap_or_default();
    let mut runtime_slot = None;
    let Ok(runtime) = account.client.mls_runtime(&mut runtime_slot) else {
        return;
    };
    let engine = crate::mls::group::GroupEngine::new(&account.client, runtime);
    let _ = engine.fan_self_name(&name, now_ms).await;
}

pub(crate) async fn dispatch(
    request: &LocalBusFrame,
    state: &mut LocalBusDaemonState,
) -> Result<LocalBusDispatchResult, SdkError> {
    let prepared = prepare(request, state)?;
    let deadline = tokio::time::Instant::now() + super::runtime_limits::COMMAND_DEADLINE
        - std::time::Duration::from_secs(1);
    let result = prepared.exchange(deadline).await?;
    Box::pin(apply(state, request_account_id(request)?, prepared, result)).await
}
