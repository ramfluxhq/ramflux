// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Independently recover the owner's approval journal without replay bursts on a live tail.
use crate::{AgentBus, Error, Result, RfdBus};
use ramflux_sdk::{LocalBusFrame, LocalBusFrameKind};
use serde_json::{Value, json};
use std::{collections::VecDeque, path::PathBuf, time::Duration};

const PAGE_CAP: usize = 128;
const SNAPSHOT_CAP: usize = 256;

pub struct OwnerStream {
    socket: PathBuf,
    account: String,
    bus: Option<RfdBus>,
    replay: Replay,
    following: bool,
}

impl OwnerStream {
    #[must_use]
    pub fn new(socket: PathBuf, account: String) -> Self {
        Self { socket, replay: Replay::new(account.clone()), account, bus: None, following: false }
    }

    async fn receive(&mut self) -> Result<Option<LocalBusFrame>> {
        if self.bus.is_none() {
            self.bus = Some(RfdBus::connect_owner(&self.socket, &self.account).await?);
        }
        let bus = self.bus.as_mut().ok_or(Error::Bus)?;
        if self.following {
            let frame = bus.next_event().await?;
            if frame.kind == LocalBusFrameKind::Event && frame.method == "stream.lagged" {
                return Err(Error::Resync);
            }
            if frame.account_id.as_deref() != Some(&self.account) {
                return Err(Error::State);
            }
            if let Some(seq) = frame.seq {
                self.replay.cursor = self.replay.cursor.max(seq);
            }
            return Ok((frame.method == "agent.approval").then_some(frame));
        }
        if self.replay.page(bus).await? {
            // All old events were pulled in bounded pages. Only the small race after this
            // cursor uses the live queue; another lag returns to pull recovery independently.
            bus.request(
                "bus.subscribe",
                json!({"topics":["agent.approval"],"since_seq":self.replay.cursor}),
                None,
            )
            .await?;
            self.following = true;
        }
        Ok(None)
    }
}

impl AgentBus for OwnerStream {
    async fn request(
        &mut self,
        method: &str,
        body: Value,
        operation: Option<&str>,
    ) -> Result<Value> {
        self.bus.as_mut().ok_or(Error::Bus)?.request(method, body, operation).await
    }

    async fn next_event(&mut self) -> Result<LocalBusFrame> {
        loop {
            if let Some(frame) = self.replay.pending.pop_front() {
                return Ok(frame);
            }
            match self.receive().await {
                Ok(Some(frame)) => return Ok(frame),
                Ok(None) => tokio::task::yield_now().await,
                Err(error) => {
                    // Never let an owner transport/retention failure tear down the agent bus.
                    // The journal and durable approval records remain the recovery authority.
                    eprintln!("agent host owner journal recovering: {error}");
                    self.bus = None;
                    self.following = false;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }
}

struct Replay {
    account: String,
    cursor: u64,
    pending: VecDeque<LocalBusFrame>,
}

impl Replay {
    fn new(account: String) -> Self {
        // A restart replays through the idempotent approval POST. There is no new on-disk
        // cursor whose advancement could lose a decision before the POST has committed.
        Self { account, cursor: 0, pending: VecDeque::new() }
    }

    async fn page(&mut self, bus: &mut impl AgentBus) -> Result<bool> {
        let page = bus.request("stream.read", json!({"since_seq":self.cursor}), None).await?;
        let head = page["bounds"]["head_seq"].as_u64().ok_or(Error::State)?;
        if page["resync_required"].as_bool().ok_or(Error::State)? {
            self.snapshot(bus, head).await?;
            return Ok(true);
        }
        let rows = page["events"].as_array().ok_or(Error::State)?;
        let next = page["next_cursor"].as_u64().ok_or(Error::State)?;
        if rows.len() > PAGE_CAP || next < self.cursor || next > head {
            return Err(Error::Limit);
        }
        let mut pending = VecDeque::new();
        let mut previous = self.cursor;
        for row in rows {
            let seq = row["seq"].as_u64().ok_or(Error::State)?;
            if seq <= previous || seq > next {
                return Err(Error::State);
            }
            previous = seq;
            if row["topic"] == "agent.approval" {
                pending.push_back(self.frame(row["body"].clone(), Some(seq)));
            }
        }
        if next == self.cursor && next < head {
            return Err(Error::State);
        }
        self.pending = pending;
        self.cursor = next;
        Ok(next == head)
    }

    async fn snapshot(&mut self, bus: &mut impl AgentBus, head: u64) -> Result<()> {
        let snapshot =
            bus.request("agent.approval.list", json!({"include_decided":true}), None).await?;
        let rows = snapshot["approvals"].as_array().ok_or(Error::State)?;
        // The API has no continuation token. A full page cannot prove completeness.
        // Leave the cursor unchanged so recovery retries rather than silently losing rows.
        if rows.len() >= SNAPSHOT_CAP {
            return Err(Error::Limit);
        }
        self.pending = rows.iter().map(|row| self.frame(row.clone(), None)).collect();
        self.cursor = head;
        Ok(())
    }

    fn frame(&self, body: Value, seq: Option<u64>) -> LocalBusFrame {
        let id = seq.map_or_else(
            || format!("owner-snapshot-{}", body["approval_id"].as_str().unwrap_or("")),
            |seq| format!("owner-recovery-{seq}"),
        );
        let mut frame = LocalBusFrame::request(
            id,
            Some(self.account.clone()),
            "stream",
            "agent.approval",
            body,
        );
        frame.kind = LocalBusFrameKind::Event;
        frame.seq = seq;
        frame
    }
}

#[cfg(test)]
#[path = "owner_stream_tests.rs"]
mod tests;
