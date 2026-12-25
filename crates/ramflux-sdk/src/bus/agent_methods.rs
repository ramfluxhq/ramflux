// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Connection-level entry of the agent methods (AGENT-IDENTITY-01 C3 and E4). Like `account.create.*`,
//! these frames never enter the method table: the connection layer decodes the `ProtoJSON` body, the
//! human account's runtime performs the account-scoped work by private command, and the supervisor
//! advances a creation on read (controller decision r9 item 2, r10 item 1). Remote packets cannot
//! reach this path, so no remote source can start a creation or edit a record.
use super::actor::AccountActor;
use super::supervisor::Supervisor;
use crate::{LocalBusFrame, LocalBusFrameKind, SdkError};
use ramflux_protocol::message as g;
use zeroize::Zeroizing;

/// One account-scoped call of the agent methods, run by the human account's runtime.
pub(super) enum AgentCall {
    Create(Box<g::AgentCreate>),
    Decide(Box<g::AgentCreationDecide>),
    Get(String),
    /// `agent.list` (contract 2 `AgentList`).
    List(Box<g::AgentList>),
    /// `agent.get` (contract 2 `AgentGet`): one stored record by anchor.
    Record(String),
    /// `agent.delete` (contract 2 `AgentMutation`).
    Delete(Box<g::AgentMutation>),
    /// `agent.retire` (contract 2 `AgentMutation`): the current primary retires the node record.
    Retire(Box<g::AgentMutation>),
    /// `agent.watch` (contract 2 `AgentWatch`): the changes after a cursor.
    Watch(Box<g::AgentWatch>),
    /// `agent.persona.edit` (contract 2 `AgentPersonaEdit`).
    PersonaEdit(Box<g::AgentPersonaEdit>),
    /// `agent.access.set` (contract 2 `AgentAccessSet`).
    AccessSet(Box<g::AgentAccessSet>),
    /// Internal (not a bus method): close a create whose PRX publish was refused.
    AbandonCreate(String),
}

pub(super) fn handles(method: &str) -> bool {
    matches!(
        method,
        "agent.create"
            | "agent.creation.decide"
            | "agent.operation.get"
            | "agent.list"
            | "agent.get"
            | "agent.watch"
            | "agent.delete"
            | "agent.retire"
            | "agent.persona.edit"
            | "agent.access.set"
    )
}

pub(super) async fn respond(
    request: &mut LocalBusFrame,
    supervisor: &Supervisor,
) -> Result<Zeroizing<Vec<u8>>, SdkError> {
    // Every account-scoped request starts the event router in `Supervisor::route`. An account
    // actor publishes its pending outbox through that router while it starts, so an agent call
    // that is the first request on a supervisor would otherwise wait for the actor forever.
    supervisor.start_event_router();
    match apply(request, supervisor).await {
        Ok(result) => {
            let prx = supervisor.config.prx_client();
            let mut value =
                serde_json::to_value(&result).map_err(|_| SdkError::CustodySetupInvalid)?;
            if crate::prx_owner::hierarchy_advertised(prx.as_deref()).await
                && let Some(account_id) = request.account_id.as_deref()
            {
                crate::agent_record::stamp(&mut value, &stored_records(supervisor, account_id)?);
            }
            super::io::encode_local_bus_frame(&super::io::local_bus_response(request, value))
                .map(Zeroizing::new)
        }
        Err(error) => {
            super::io::encode_local_bus_frame(&super::io::local_bus_error(request, &error))
                .map(Zeroizing::new)
        }
    }
}

async fn apply(
    request: &mut LocalBusFrame,
    supervisor: &Supervisor,
) -> Result<g::AgentConfigResult, SdkError> {
    super::custody_setup::validate_headers(request, &mut None)?;
    super::requests::deadline(request)?;
    if request.kind != LocalBusFrameKind::Request || request.operation_id.is_some() {
        return Err(SdkError::CustodySetupInvalid);
    }
    let account_id = request.account_id.clone().ok_or(SdkError::CustodySetupInvalid)?;
    let actor = supervisor
        .account_actor(&account_id)
        .filter(AccountActor::is_open)
        .ok_or(SdkError::NetworkingPending)?;
    let body = std::mem::take(&mut request.body);
    let call = match request.method.as_str() {
        "agent.create" => AgentCall::Create(Box::new(decode(body)?)),
        "agent.creation.decide" => AgentCall::Decide(Box::new(decode(body)?)),
        "agent.operation.get" => {
            let get: g::AgentOperationGet = decode(body)?;
            AgentCall::Get(get.operation_id)
        }
        "agent.list" => AgentCall::List(Box::new(decode(body)?)),
        "agent.get" => {
            let get: g::AgentGet = decode(body)?;
            AgentCall::Record(get.agent_anchor)
        }
        "agent.watch" => AgentCall::Watch(Box::new(decode(body)?)),
        "agent.delete" => AgentCall::Delete(Box::new(decode(body)?)),
        "agent.retire" => AgentCall::Retire(Box::new(decode(body)?)),
        "agent.persona.edit" => AgentCall::PersonaEdit(Box::new(decode(body)?)),
        "agent.access.set" => AgentCall::AccessSet(Box::new(decode(body)?)),
        _ => return Err(SdkError::CustodySetupInvalid),
    };
    let list_limit = match &call {
        AgentCall::List(list) => Some(list.limit),
        _ => None,
    };
    let read_id = match &call {
        AgentCall::Get(id) => Some(id.clone()),
        _ => None,
    };
    let record_anchor = match &call {
        AgentCall::Record(anchor) => Some(anchor.clone()),
        _ => None,
    };
    let reads_record = record_anchor.is_some();
    let prx = supervisor.config.prx_client();
    check_parent(prx.as_deref(), &call).await?;
    if let Some(anchor) = mutation_anchor(&call) {
        let children =
            crate::agent_record::children_of(&stored_records(supervisor, &account_id)?, anchor);
        if !children.is_empty() {
            return Err(crate::agent_record::referenced(&children));
        }
    }
    let publish = config_publish(&call);
    if let Some(publish) = &publish {
        // PRX must accept the tool names before anything is saved locally.
        publish.precheck(prx.as_deref()).await?;
    }
    let purge = purge_anchor(&call);
    let prior_effects =
        prepare_retirement_before_actor(supervisor, &actor, &account_id, &call).await?;
    let result = call_actor_with_hosted_fallback(&actor, call, record_anchor.as_deref())
        .await
        .map_err(|error| if prior_effects { post_effect_backpressure(error) } else { error })?;
    // A completed local retirement/disable/delete must stop its participant even when PRX fails.
    supervisor.maintain_agent_hosts().await;
    if let Err(error) = crate::prx_owner::after_agent(
        prx.as_deref(),
        &supervisor.config.data_root,
        publish.as_ref(),
        purge.as_deref(),
        &result,
    )
    .await
    {
        if publish.is_some() {
            abandon_create(&actor, &result, &error, prx.as_deref()).await;
        }
        return Err(error);
    }
    let result = super::agent_directory::attach_hosted(&actor, list_limit, result).await?;
    let result = if reads_record {
        crate::prx_owner::fill_revision(prx.as_deref(), result).await
    } else {
        result
    };
    match read_id {
        Some(id) if advances_on_read(&result) => {
            // A failed advance leaves the request where it was; the reread reports that state.
            let now = super::custody_setup::now()?;
            let _ = supervisor.advance_agent_creations(&account_id, now).await;
            actor.agent_call(AgentCall::Get(id)).await.map_err(post_effect_backpressure)
        }
        _ => Ok(result),
    }
}

pub(super) fn post_effect_backpressure(error: SdkError) -> SdkError {
    match error {
        SdkError::AccountCommandBackpressure => {
            super::command_admission::unavailable("account command deadline expired")
        }
        other => other,
    }
}

async fn prepare_retirement_before_actor(
    supervisor: &Supervisor,
    actor: &AccountActor,
    account_id: &str,
    call: &AgentCall,
) -> Result<bool, SdkError> {
    let mut prior_effects = false;
    if let AgentCall::Delete(mutation) = call {
        // The running session of the agent goes first (decision r23 F1 a).
        supervisor.close_agent_before_delete(account_id, mutation).await?;
        prior_effects = mutation.confirmed == Some(true);
    }
    // An unconfirmed call skips the node proof and lets the actor return `confirmation_required`.
    if mutation_confirmed(call) {
        prove_node_retirement(supervisor, actor, account_id, call)
            .await
            .map_err(|error| if prior_effects { post_effect_backpressure(error) } else { error })?;
        prior_effects = true;
    }
    Ok(prior_effects)
}

async fn call_actor_with_hosted_fallback(
    actor: &AccountActor,
    call: AgentCall,
    record_anchor: Option<&str>,
) -> Result<g::AgentConfigResult, SdkError> {
    let result = if let Some(read_result) = read_stored_agent_call(actor, &call) {
        read_result
    } else {
        actor.agent_call(call).await
    };
    match result {
        Ok(result) => Ok(result),
        Err(SdkError::AgentCreationRefused("agent_not_found")) => match record_anchor {
            Some(anchor) => match super::agent_directory::hosted_record(actor, anchor).await {
                Ok(Some(hosted)) => Ok(hosted),
                Ok(None) | Err(_) => Err(SdkError::AgentCreationRefused("agent_not_found")),
            },
            None => Err(SdkError::AgentCreationRefused("agent_not_found")),
        },
        Err(error) => Err(error),
    }
}

fn read_stored_agent_call(
    actor: &AccountActor,
    call: &AgentCall,
) -> Option<Result<g::AgentConfigResult, SdkError>> {
    if !matches!(call, AgentCall::List(_) | AgentCall::Record(_) | AgentCall::Watch(_)) {
        return None;
    }
    let store = match actor.reader_pool().ok()?.agent_record_store()? {
        Ok(store) => store,
        Err(error) => return Some(Err(error)),
    };
    Some(match call {
        AgentCall::List(list) => (|| {
            let (records, next) = store
                .page(list.cursor.as_deref(), usize::try_from(list.limit).unwrap_or(usize::MAX))?;
            let head = store.head()?;
            Ok(g::AgentConfigResult {
                value: Some(g::agent_config_result::Value::Page(g::AgentPage {
                    records: records.iter().map(crate::agent_record::to_wire_listed).collect(),
                    next,
                    journal_cursor: head.to_string(),
                })),
            })
        })(),
        AgentCall::Record(agent) => store
            .load(agent)
            .and_then(|record| record.ok_or(SdkError::AgentCreationRefused("agent_not_found")))
            .map(|record| g::AgentConfigResult {
                value: Some(g::agent_config_result::Value::Record(crate::agent_record::to_wire(
                    &record,
                ))),
            }),
        AgentCall::Watch(watch) => crate::agent_record::parse_cursor(&watch.journal_cursor)
            .and_then(|cursor| store.changes(cursor))
            .map(|changes| {
                let cursor = changes.cursor.to_string();
                g::AgentConfigResult {
                    value: Some(g::agent_config_result::Value::Page(g::AgentPage {
                        records: changes.records.iter().map(crate::agent_record::to_wire).collect(),
                        next: changes.more.then(|| cursor.clone()),
                        journal_cursor: cursor,
                    })),
                }
            }),
        _ => return None,
    })
}

async fn check_parent(
    prx: Option<&ramflux_prx_client::PrxClient>,
    call: &AgentCall,
) -> Result<(), SdkError> {
    if let AgentCall::Create(body) = call
        && let Some(parent) = body.parent.as_deref()
    {
        if parent.is_empty() {
            return Err(crate::agent_record::parent_invalid());
        }
        if !crate::prx_owner::hierarchy_advertised(prx).await {
            return Err(crate::agent_record::unavailable());
        }
    }
    Ok(())
}

/// Undoes a create that PRX refused: PRX copy (best effort), phone plan, vault items and request
/// file. Failures are logged; the caller still gets the PRX error.
async fn abandon_create(
    actor: &AccountActor,
    result: &g::AgentConfigResult,
    cause: &SdkError,
    prx: Option<&ramflux_prx_client::PrxClient>,
) {
    let Some(g::agent_config_result::Value::Custody(status)) = &result.value else {
        return;
    };
    let request_id = status.request_id.clone();
    if let (Some(client), Some(anchor)) = (prx, status.agent_anchor.as_deref()) {
        crate::prx_owner::abandon_publish(client, anchor).await;
    }
    match actor.agent_call(AgentCall::AbandonCreate(request_id.clone())).await {
        Ok(_) => {
            tracing::info!(%request_id, cause = %cause, "agent create abandoned after PRX refusal");
        }
        Err(error) => {
            tracing::warn!(%request_id, step = "local", %error, "agent create cleanup failed");
        }
    }
}

fn config_publish(call: &AgentCall) -> Option<crate::prx_owner::ConfigPublish> {
    let AgentCall::Create(body) = call else {
        return None;
    };
    crate::prx_owner::ConfigPublish::of(body)
}

fn stored_records(
    supervisor: &Supervisor,
    account_id: &str,
) -> Result<Vec<crate::agent_record::StoredAgentRecord>, SdkError> {
    let directory =
        supervisor.config.data_root.join("custody_accounts").join(account_id).join("agent_record");
    crate::agent_record::AgentRecordStore::at(directory).records()
}

fn mutation_anchor(call: &AgentCall) -> Option<&str> {
    match call {
        AgentCall::Delete(body) | AgentCall::Retire(body) => Some(body.agent_anchor.as_str()),
        _ => None,
    }
}

fn purge_anchor(call: &AgentCall) -> Option<String> {
    match call {
        AgentCall::Delete(body) => Some(body.agent_anchor.clone()),
        _ => None,
    }
}

fn mutation_confirmed(call: &AgentCall) -> bool {
    match call {
        AgentCall::Delete(mutation) | AgentCall::Retire(mutation) => {
            mutation.confirmed == Some(true)
        }
        _ => false,
    }
}

/// Node retirement before any local delete or retire. A failed proof leaves local state so a
/// retry can still sign.
async fn prove_node_retirement(
    supervisor: &Supervisor,
    actor: &AccountActor,
    human: &str,
    call: &AgentCall,
) -> Result<(), SdkError> {
    match call {
        AgentCall::Delete(mutation) => {
            super::agent_retire::prove_agent_delete(
                supervisor,
                actor,
                human,
                &mutation.agent_anchor,
            )
            .await
        }
        AgentCall::Retire(mutation) => {
            super::agent_retire::prove_primary_retire(
                supervisor,
                actor,
                human,
                &mutation.agent_anchor,
            )
            .await
        }
        _ => Ok(()),
    }
}

fn decode<T: serde::de::DeserializeOwned>(body: serde_json::Value) -> Result<T, SdkError> {
    serde_json::from_value(body).map_err(|_| SdkError::CustodySetupInvalid)
}

/// Whether an operation read advances the creation: only the custody states of contract 7.3 do.
fn advances_on_read(result: &g::AgentConfigResult) -> bool {
    match &result.value {
        Some(g::agent_config_result::Value::Custody(status)) => {
            matches!(
                status.state.as_str(),
                "authorized" | "publication_pending" | "publication_unknown"
            )
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
