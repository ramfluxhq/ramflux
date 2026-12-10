// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Stream oversized JSON through serde, retaining only the request's routing metadata.
//! Ignored payloads never become a Value or String; a bounded channel feeds the parser.
use super::wire::Id;
use crate::{Error, Result};
use serde::Deserialize;
use std::io::{Cursor, Read};
use tokio::sync::mpsc;

#[derive(Deserialize)]
pub(super) struct Scope {
    pub conversation_id: Option<String>,
    pub turn_id: Option<String>,
}
#[derive(Deserialize)]
pub(super) struct OversizedRequest {
    pub jsonrpc: String,
    pub id: Id,
    pub method: String,
    pub params: Scope,
}
struct Chunks {
    receiver: mpsc::Receiver<Vec<u8>>,
    current: Cursor<Vec<u8>>,
}
impl Read for Chunks {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let count = self.current.read(output)?;
            if count != 0 || output.is_empty() {
                return Ok(count);
            }
            let Some(chunk) = self.receiver.blocking_recv() else { return Ok(0) };
            self.current = Cursor::new(chunk);
        }
    }
}
pub(super) struct Drain {
    sender: Option<mpsc::Sender<Vec<u8>>>,
    parser: tokio::task::JoinHandle<Result<OversizedRequest>>,
}
impl Drain {
    pub(super) fn start(prefix: Vec<u8>) -> Self {
        let (sender, receiver) = mpsc::channel(2);
        let parser = tokio::task::spawn_blocking(move || {
            let input =
                Cursor::new(prefix).chain(Chunks { receiver, current: Cursor::new(Vec::new()) });
            // Deliberate transport-only escape: ignored oversized payloads cannot fit I-JSON's
            // in-memory Value budget. No payload is authorized or delivered from this decoder.
            let frame: OversizedRequest =
                serde_json::from_reader(input).map_err(|_| Error::EngineRejected)?;
            if frame.jsonrpc != "2.0"
                || matches!(frame.id, Id::Null)
                || frame.method.is_empty()
                || frame.method.len() > 1024
                || frame.params.conversation_id.as_ref().is_some_and(|value| value.len() > 1024)
                || frame.params.turn_id.as_ref().is_some_and(|value| value.len() > 128)
            {
                return Err(Error::EngineRejected);
            }
            Ok(frame)
        });
        Self { sender: Some(sender), parser }
    }
    pub(super) async fn feed(&mut self, chunk: &[u8]) -> Result<()> {
        let sender = self.sender.as_ref().ok_or(Error::State)?;
        // Reserve before copying or consuming source bytes: cancellation loses no input.
        let permit = sender.reserve().await.map_err(|_| Error::EngineRejected)?;
        permit.send(chunk.to_vec());
        Ok(())
    }
    pub(super) fn end(&mut self) {
        self.sender = None;
    }
    pub(super) async fn finish(&mut self) -> Result<OversizedRequest> {
        (&mut self.parser).await.map_err(|_| Error::State)?
    }
}
impl Drop for Drain {
    fn drop(&mut self) {
        self.sender = None; // Releases a blocked parser when the socket task is cancelled.
        self.parser.abort();
    }
}
