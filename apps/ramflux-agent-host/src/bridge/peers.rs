// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! `group.peers`: the other agents in one of this agent's groups, read on request.
use super::{
    outbox::Journal,
    wire::{self, Frame, Id},
};
use crate::{Checkpoint, Error, Result, RfdBus, participant};
use ramflux_protocol::text_safety::is_bidi_control;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};
use tokio::task::JoinSet;

pub(super) const METHOD: &str = "group.peers";
const MAX_PEERS: usize = 32;
const MAX_NAME_CHARS: usize = 64;
const MAX_CURSOR_BYTES: usize = 1024;
const MAX_IN_FLIGHT: usize = 4;
const READ_TIMEOUT: Duration = Duration::from_secs(20);
const INVALID_PARAMS: i64 = -32602;
/// The roster could not be read now; the same request may succeed later.
const UNAVAILABLE: i64 = -32603;

/// Roster reads that run beside the connection loop and end with it.
#[derive(Default)]
pub(super) struct Peers {
    reads: JoinSet<(Id, Value)>,
}
impl Peers {
    pub(super) fn is_empty(&self) -> bool {
        self.reads.is_empty()
    }
    pub(super) async fn next(&mut self) -> Option<Result<(Id, Value)>> {
        Some(self.reads.join_next().await?.map_err(|_| Error::State))
    }
    /// Start one read, or return the refusal to write at once.
    pub(super) fn start(&mut self, journal: &Journal, frame: &Frame) -> Option<Value> {
        let Ok(request) = frame.params.as_ref().ok_or(Error::EngineRejected).and_then(parse) else {
            return Some(wire::answer(&frame.id, Some(INVALID_PARAMS)));
        };
        let target = journal.rfd_socket.clone().zip(journal.snapshot().ok());
        let Some((socket, state)) = target.filter(|_| self.reads.len() < MAX_IN_FLIGHT) else {
            return Some(wire::answer(&frame.id, Some(UNAVAILABLE)));
        };
        let id = frame.id.clone();
        self.reads.spawn(async move {
            let read = tokio::time::timeout(READ_TIMEOUT, read(socket, state.account, request));
            let reply = match read.await {
                Ok(Ok(result)) => json!({"jsonrpc":"2.0","id":id,"result":result}),
                Ok(Err(Error::Unauthorized | Error::SurfaceRefused(_))) => {
                    wire::answer(&id, Some(INVALID_PARAMS))
                }
                Ok(Err(_)) | Err(_) => wire::answer(&id, Some(UNAVAILABLE)),
            };
            (id, reply)
        });
        None
    }
}

struct Request {
    conversation: String,
    limit: usize,
    cursor: Option<String>,
}

fn parse(params: &Value) -> Result<Request> {
    let conversation = wire::field(params, "conversation_id")?.to_owned();
    let limit = match params.get("limit").filter(|value| !value.is_null()) {
        None => MAX_PEERS,
        Some(value) => value
            .as_u64()
            .and_then(|limit| usize::try_from(limit).ok())
            .filter(|limit| (1..=MAX_PEERS).contains(limit))
            .ok_or(Error::EngineRejected)?,
    };
    let cursor = match params.get("cursor").filter(|value| !value.is_null()) {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|cursor| !cursor.is_empty() && cursor.len() <= MAX_CURSOR_BYTES)
                .ok_or(Error::EngineRejected)?
                .to_owned(),
        ),
    };
    Ok(Request { conversation, limit, cursor })
}

async fn read(socket: PathBuf, account: String, request: Request) -> Result<Value> {
    let mut bus = RfdBus::connect(&socket, &account).await?;
    let mut identity = Checkpoint::default();
    participant::identity(&mut bus, &mut identity, &account).await?;
    participant::conversation(&mut bus, &identity, &request.conversation)
        .await?
        .filter(|row| row["group_id"].is_string())
        .ok_or(Error::Unauthorized)?;
    let roster = participant::group_roster(&mut bus, &request.conversation).await?;
    Ok(page(&roster, &request))
}

/// Peers are ordered by anchor and the cursor is the last anchor returned, so a page boundary
/// stays valid when members join or leave between two requests.
fn page(roster: &[Value], request: &Request) -> Value {
    let anchor = |row: &Value| row["anchor"].as_str().unwrap_or_default().to_owned();
    let own = roster.iter().filter(|row| row["is_me"] == true).map(anchor).collect::<Vec<String>>();
    let peers = roster
        .iter()
        .filter(|row| row["ai_flag"] == true)
        .map(|row| (anchor(row), display_name(row)))
        .filter(|(anchor, _)| !anchor.is_empty() && !own.contains(anchor))
        .filter(|(anchor, _)| request.cursor.as_ref().is_none_or(|cursor| anchor > cursor))
        .collect::<BTreeMap<String, String>>();
    let more = peers.len() > request.limit;
    let rows = peers.into_iter().take(request.limit).collect::<Vec<_>>();
    let next = rows.last().filter(|_| more).map(|(anchor, _)| anchor.clone());
    let rows = rows
        .into_iter()
        .map(|(anchor, name)| {
            json!({"principal_id":anchor,"display_name":name,"kind":"headless_ai"})
        })
        .collect::<Vec<_>>();
    json!({"conversation_id":request.conversation,"peers":rows,"next_cursor":next})
}

/// The peer chose this name. Media markers are made inert after the filter, which could join one.
fn display_name(row: &Value) -> String {
    let visible = row["display"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .filter(|ch| !ch.is_control() && !is_bidi_control(*ch))
        .take(MAX_NAME_CHARS)
        .collect::<String>();
    let name = wire::inert_text(visible.trim()).chars().take(MAX_NAME_CHARS).collect::<String>();
    if name.is_empty() { "unknown".into() } else { name }
}
