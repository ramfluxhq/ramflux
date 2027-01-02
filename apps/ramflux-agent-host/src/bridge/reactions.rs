// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `reply.react` / `reply.reaction`: universal agent message reactions across 1:1 DMs and MLS groups.
use super::{
    outbox::{Journal, ReactionReceipt, State},
    unsolicited,
    wire::{self, Frame, Id},
};
use crate::bus::AgentBus as _;
use crate::{Checkpoint, Error, Result, RfdBus, participant};
use ramflux_protocol::message::validation::validate_reaction_token;
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::task::JoinSet;

const MAX_IN_FLIGHT: usize = 8;
const REACT_TIMEOUT: Duration = Duration::from_secs(20);
const INVALID_PARAMS: i64 = -32602;
const UNAVAILABLE: i64 = -32603;

pub(super) fn handles(method: &str) -> bool {
    matches!(method, "reply.react" | "reply.reaction")
}

/// Reaction requests that run beside the connection loop and end with it.
#[derive(Default)]
pub(super) struct Reactions {
    tasks: JoinSet<(Id, Value)>,
}

struct RawRequest {
    conversation_id: String,
    turn_id: Option<String>,
    message_id: Option<String>,
    token: Option<String>,
    remove: bool,
    idempotency_key: Option<String>,
}

fn parse_raw_request(params: &Value) -> Result<RawRequest> {
    let map = params.as_object().ok_or(Error::EngineRejected)?;
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "conversation_id" | "turn_id" | "message_id" | "token" | "remove" | "idempotency_key"
        ) {
            return Err(Error::EngineRejected);
        }
    }
    let conversation_id =
        map.get("conversation_id").and_then(Value::as_str).ok_or(Error::EngineRejected)?.to_owned();
    let opt_str = |field: &str| -> Result<Option<String>> {
        match map.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(Error::EngineRejected),
        }
    };
    let remove = match map.get("remove") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(Error::EngineRejected),
    };
    Ok(RawRequest {
        conversation_id,
        turn_id: opt_str("turn_id")?,
        message_id: opt_str("message_id")?,
        token: opt_str("token")?,
        remove,
        idempotency_key: opt_str("idempotency_key")?,
    })
}

struct PreparedReaction {
    bus_conversation: String,
    turn_key: Option<String>,
    resolved_message_id: String,
    token: String,
    remove: bool,
    idempotency_key: Option<String>,
    request_hash: String,
    operation_id: String,
}

impl Reactions {
    pub(super) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(super) async fn next(&mut self) -> Option<Result<(Id, Value)>> {
        Some(self.tasks.join_next().await?.map_err(|_| Error::State))
    }

    /// Start one reaction RPC, return an immediate replay/refusal frame, or reject oversized concurrency.
    pub(super) fn start(&mut self, journal: &Arc<Journal>, frame: &Frame) -> Option<Value> {
        let method = frame.method.as_deref().unwrap_or("reply.react");
        let Some(params) = frame.params.as_ref() else {
            return Some(wire::answer(&frame.id, Some(INVALID_PARAMS)));
        };
        let Some(socket) = journal.rfd_socket.clone().filter(|_| self.tasks.len() < MAX_IN_FLIGHT)
        else {
            return Some(wire::answer(&frame.id, Some(UNAVAILABLE)));
        };
        let (account, prepared) = match prepare(journal, method, params) {
            Ok(PrepareOutcome::Cached(result)) => {
                return Some(json!({ "jsonrpc": "2.0", "id": frame.id, "result": result }));
            }
            Ok(PrepareOutcome::Ready(account, prepared)) => (account, prepared),
            Err(Error::EngineUnavailable) => {
                return Some(wire::answer(&frame.id, Some(UNAVAILABLE)));
            }
            Err(Error::Storage) => {
                journal.fail(0);
                return Some(wire::answer(&frame.id, Some(UNAVAILABLE)));
            }
            Err(_) => {
                return Some(wire::answer(&frame.id, Some(INVALID_PARAMS)));
            }
        };
        let id = frame.id.clone();
        let journal = Arc::clone(journal);
        self.tasks.spawn(async move {
            let reserved_key = prepared.idempotency_key.clone();
            let outcome =
                tokio::time::timeout(REACT_TIMEOUT, execute(socket, account, &journal, prepared))
                    .await;
            let reply = match outcome {
                Ok(Ok(result)) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                Ok(Err(Error::Unauthorized | Error::EngineRejected | Error::SurfaceRefused(_))) => {
                    journal.release_reaction_in_flight(reserved_key.as_deref());
                    wire::answer(&id, Some(INVALID_PARAMS))
                }
                Ok(Err(Error::Storage)) => {
                    journal.release_reaction_in_flight(reserved_key.as_deref());
                    journal.fail(0);
                    wire::answer(&id, Some(UNAVAILABLE))
                }
                Ok(Err(_)) | Err(_) => {
                    journal.release_reaction_in_flight(reserved_key.as_deref());
                    wire::answer(&id, Some(UNAVAILABLE))
                }
            };
            (id, reply)
        });
        None
    }
}

enum PrepareOutcome {
    Cached(Value),
    Ready(String, PreparedReaction),
}

fn normalize_conversation(raw: &str) -> Result<&str> {
    if raw.is_empty() || raw.len() > 256 || raw.chars().any(char::is_control) {
        return Err(Error::EngineRejected);
    }
    let stripped = raw.strip_prefix("mls:").unwrap_or(raw);
    if stripped.is_empty() {
        return Err(Error::EngineRejected);
    }
    Ok(stripped)
}

fn validate_id_token(value: &str, max_len: usize) -> Result<()> {
    if value.is_empty() || value.len() > max_len || value.chars().any(char::is_control) {
        return Err(Error::EngineRejected);
    }
    Ok(())
}

fn prepare(journal: &Journal, method: &str, params: &Value) -> Result<PrepareOutcome> {
    let raw = parse_raw_request(params)?;
    let bus_conversation = normalize_conversation(&raw.conversation_id)?.to_owned();
    let token = raw.token.clone().unwrap_or_else(|| "👍".to_owned());
    validate_reaction_token(&token).map_err(|_| Error::EngineRejected)?;

    if let Some(turn_id) = raw.turn_id.as_deref()
        && (turn_id.is_empty()
            || turn_id.len() > 128
            || !turn_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte)))
    {
        return Err(Error::EngineRejected);
    }
    if let Some(explicit_msg) = raw.message_id.as_deref() {
        validate_id_token(explicit_msg, 256)?;
    }
    if let Some(key) = raw.idempotency_key.as_deref() {
        validate_id_token(key, 256)?;
    }

    let request_hash = wire::digest(params)?;
    journal.update(|state| {
        if !state.peer_features.contains("bridge_v1") {
            return Err(Error::Unauthorized);
        }

        if let Some(key) = raw.idempotency_key.as_deref() {
            if state.has_non_reaction_key_conflict(key) {
                return Err(Error::EngineRejected);
            }
            if let Some(existing) = state.reaction_receipts.iter().find(|item| item.key == key) {
                return if existing.hash == request_hash {
                    Ok(PrepareOutcome::Cached(existing.result.clone()))
                } else {
                    Err(Error::EngineRejected)
                };
            }
            if let Some(in_flight_hash) = state.in_flight_reactions.get(key) {
                return if in_flight_hash == &request_hash {
                    Err(Error::EngineUnavailable)
                } else {
                    Err(Error::EngineRejected)
                };
            }
        }

        let (turn_key, resolved_message_id) =
            resolve_reaction_target(state, &raw, &bus_conversation, method, params)?;

        let operation_seed = match raw.idempotency_key.as_deref() {
            Some(key) => json!(["react-v1", state.account, bus_conversation, key]),
            None => json!([
                "react-v1-noidem",
                state.account,
                bus_conversation,
                resolved_message_id,
                token,
                raw.remove,
                crate::bus::now_ms()
            ]),
        };
        let operation_id = format!(
            "rf-react-{}",
            ramflux_protocol::hash_base64url(
                "ramflux.agent.bridge.reaction.v1",
                &serde_json::to_vec(&operation_seed).map_err(|_| Error::State)?,
            )
        );

        if let Some(key) = raw.idempotency_key.as_ref() {
            state.in_flight_reactions.insert(key.clone(), request_hash.clone());
        }

        Ok(PrepareOutcome::Ready(
            state.account.clone(),
            PreparedReaction {
                bus_conversation,
                turn_key,
                resolved_message_id,
                token,
                remove: raw.remove,
                idempotency_key: raw.idempotency_key,
                request_hash,
                operation_id,
            },
        ))
    })
}

fn resolve_reaction_target(
    state: &State,
    raw: &RawRequest,
    bus_conversation: &str,
    method: &str,
    params: &Value,
) -> Result<(Option<String>, String)> {
    let Some(turn_id) = raw.turn_id.as_deref() else {
        let explicit = raw.message_id.clone().ok_or(Error::EngineRejected)?;
        return Ok((None, explicit));
    };
    let candidate_raw = State::key(&raw.conversation_id, turn_id);
    let candidate_bus = State::key(bus_conversation, turn_id);
    let found_key = if state.turns.contains_key(&candidate_bus) {
        Some(candidate_bus.clone())
    } else if state.turns.contains_key(&candidate_raw) {
        Some(candidate_raw.clone())
    } else {
        None
    };
    if let Some(found_key) = found_key {
        let turn = state.turns.get(&found_key).ok_or(Error::State)?;
        if turn.context_input() || turn.is_terminal() {
            unsolicited::log_frame(method, params, "refused", "other");
            return Err(Error::EngineRejected);
        }
        let resolved = if let Some(explicit) = raw.message_id.as_deref() {
            if let Some(group_post) = turn.group_post.as_deref()
                && explicit == turn.message
            {
                group_post.to_owned()
            } else {
                explicit.to_owned()
            }
        } else {
            if turn.unsolicited() {
                return Err(Error::EngineRejected);
            }
            turn.group_post.clone().unwrap_or_else(|| turn.message.clone())
        };
        Ok((Some(found_key), resolved))
    } else if state.retired.contains_key(&candidate_bus)
        || state.retired.contains_key(&candidate_raw)
    {
        unsolicited::log_frame(method, params, "duplicate", "other");
        Err(Error::EngineRejected)
    } else if turn_id.starts_with("m.") {
        unsolicited::log_frame(method, params, "refused", "m_prefix");
        Err(Error::Unauthorized)
    } else {
        let explicit = raw.message_id.clone().ok_or(Error::EngineRejected)?;
        Ok((None, explicit))
    }
}

async fn execute(
    socket: PathBuf,
    account: String,
    journal: &Journal,
    prepared: PreparedReaction,
) -> Result<Value> {
    let mut bus = RfdBus::connect(&socket, &account).await?;
    let mut identity = Checkpoint::default();
    participant::identity(&mut bus, &mut identity, &account).await?;
    let row = participant::conversation(&mut bus, &identity, &prepared.bus_conversation)
        .await?
        .ok_or(Error::Unauthorized)?;

    if row["group_id"].is_string() {
        let reply = bus
            .request(
                "group.message.react",
                json!({
                    "group_id": prepared.bus_conversation,
                    "post_id": prepared.resolved_message_id,
                    "token": prepared.token,
                    "remove": prepared.remove,
                }),
                Some(&prepared.operation_id),
            )
            .await?;
        if reply.get("state").and_then(Value::as_str) == Some("failed") {
            return Err(Error::EngineRejected);
        }
    } else {
        let _ = bus
            .request(
                "conversation.react",
                json!({
                    "conversation_id": prepared.bus_conversation,
                    "message_id": prepared.resolved_message_id,
                    "token": prepared.token,
                    "remove": prepared.remove,
                }),
                Some(&prepared.operation_id),
            )
            .await?;
    }

    let result = json!({
        "ok": true,
        "message_id": prepared.resolved_message_id,
        "token": prepared.token,
        "removed": prepared.remove,
    });

    journal.record_reaction(
        prepared.turn_key.as_deref(),
        prepared.idempotency_key.map(|key| ReactionReceipt {
            key,
            hash: prepared.request_hash,
            turn: prepared.turn_key.clone(),
            at_ms: crate::bus::now_ms(),
            result: result.clone(),
        }),
    )?;

    Ok(result)
}
