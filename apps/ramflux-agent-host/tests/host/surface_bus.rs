// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::support::Fake;
use ramflux_agent_host::{AgentBus, Error, Result};
use ramflux_protocol::{Mutation, SurfaceEvent, SurfaceState};
use ramflux_sdk::LocalBusFrame;
use serde_json::{Value, json};
use std::collections::BTreeMap;
#[derive(Default)]
pub struct SurfaceBus {
    pub inner: Fake,
    pub state: SurfaceState,
    pub sent: Vec<Value>,
    pub requests: Vec<Value>,
    pub action: Option<Value>,
    pub lose_at: Option<usize>,
    pub conflict: bool,
    pub conflicts_remaining: u8,
    pub replica: bool,
    pub refusal: Option<ramflux_sdk::SurfaceRefusalCode>,
    pub get_failures: u8,
    pub out_of_sync: bool,
    pub resyncs: Vec<Value>,
    pub resync_failures: u8,
    pub faults: Faults,
    receipts: BTreeMap<String, Value>,
}
#[derive(Default)]
pub struct Faults {
    pub stale: StalePoint,
    pub disconnect_after_conflict: bool,
    pub lose_resync: bool,
}
#[derive(Default, PartialEq, Eq)]
pub enum StalePoint {
    #[default]
    None,
    Stream,
    Close,
}
impl SurfaceBus {
    pub fn id(&self) -> Result<&str> {
        self.state.content().map(|c| c.surface_id.as_str()).ok_or(Error::State)
    }
    pub fn decision(&mut self) -> Result<()> {
        let mut frame = ramflux_protocol::ActionFrame {
            schema: ramflux_protocol::ACTION_SCHEMA.into(),
            conversation_id: "group-thread".into(),
            surface_version: self.state.version(),
            surface_hash: self.state.hash().ok_or(Error::State)?.into(),
            source_instance: Vec::new(),
            args_hash: String::new(),
            task_binding: None,
            a2ui: ramflux_protocol::ActionMessage {
                version: "1.0".into(),
                action: ramflux_protocol::Action {
                    name: "thu".into(),
                    surface_id: self.id()?.into(),
                    source_component_id: "choice0".into(),
                    timestamp: "2026-11-14T00:00:00Z".into(),
                    context: serde_json::from_value(json!({"decision":"thu"}))
                        .map_err(|_| Error::State)?,
                    user_message: None,
                    metadata: None,
                },
            },
        };
        frame.args_hash = frame.arguments_hash().map_err(|_| Error::State)?;
        let wire = frame.wire_bytes().map_err(|_| Error::State)?;
        self.action = Some(
            json!({"id":"decision","actionable":!self.replica,"wire_base64":ramflux_protocol::encode_base64url(wire)}),
        );
        Ok(())
    }
    fn advance_before_close(&mut self) -> Result<()> {
        self.faults.stale = StalePoint::None;
        let mut frame = self.state.resync_frame().map_err(|_| Error::State)?;
        frame.surface_version += 1;
        let wire = frame.wire_bytes().map_err(|_| Error::State)?;
        self.state = self
            .state
            .apply(&SurfaceEvent::from_wire_bytes(&wire).map_err(|_| Error::State)?)
            .map_err(|_| Error::State)?;
        if let Some(action) = self.action.as_mut() {
            action["actionable"] = json!(false);
        }
        Ok(())
    }
    fn append_wire(&self, append: ramflux_protocol::AppendText) -> Result<Vec<u8>> {
        let mut frame = self.state.resync_frame().map_err(|_| Error::State)?;
        frame.surface_version += 1;
        frame.base_surface_hash = self.state.hash().map(str::to_owned);
        frame.fallback_text = None;
        frame.resync = None;
        frame.final_ = None;
        frame.closed = None;
        frame.metadata = None;
        frame.append_text = Some(append);
        self.state.prepare_event(frame).and_then(|f| f.wire_bytes()).map_err(|_| Error::State)
    }
    fn send(&mut self, body: Value) -> Result<Value> {
        self.requests.push(body.clone());
        let id = body["message_id"].as_str().ok_or(Error::State)?.to_string();
        if let Some(receipt) = self.receipts.get(&id) {
            return Ok(receipt.clone());
        }
        let raw =
            ramflux_protocol::decode_base64url(body["wire_base64"].as_str().ok_or(Error::State)?)
                .map_err(|_| Error::State)?;
        let event = SurfaceEvent::from_wire_bytes(&raw).map_err(|_| Error::State)?;
        if let Some(reason) = self.refusal.take() {
            return Err(Error::SurfaceRefused(reason));
        }
        if self.faults.stale == StalePoint::Stream
            && let Some(append) = &event.frame().append_text
        {
            self.faults.stale = StalePoint::None;
            let mut concurrent = append.clone();
            concurrent.final_ = false;
            let mut end = (concurrent.delta.len() / 2).max(1);
            while !concurrent.delta.is_char_boundary(end) {
                end -= 1;
            }
            concurrent.delta.truncate(end);
            let wire = self.append_wire(concurrent)?;
            self.state = self
                .state
                .apply(&SurfaceEvent::from_wire_bytes(&wire).map_err(|_| Error::State)?)
                .map_err(|_| Error::State)?;
            if self.faults.disconnect_after_conflict {
                self.get_failures = 1;
            }
        }
        if self.faults.stale == StalePoint::Close
            && event
                .frame()
                .a2ui
                .as_ref()
                .is_some_and(|m| matches!(m.mutation, Mutation::DeleteSurface(_)))
        {
            self.advance_before_close()?;
        }
        if (self.conflict || self.conflicts_remaining > 0)
            && event.is_resync()
            && self.action.is_some()
        {
            self.conflict = false;
            self.conflicts_remaining = self.conflicts_remaining.saturating_sub(1);
            let raw = self.append_wire(ramflux_protocol::AppendText {
                surface_id: self.id()?.into(),
                path: "/result".into(),
                delta: "Concurrent update".into(),
                final_: false,
            })?;
            self.state = self
                .state
                .apply(&SurfaceEvent::from_wire_bytes(&raw).map_err(|_| Error::State)?)
                .map_err(|_| Error::State)?;
        }
        if self.faults.disconnect_after_conflict
            && self.action.is_some()
            && event.is_resync()
            && self.state.version() >= event.version()
        {
            self.get_failures = 1;
            self.faults.disconnect_after_conflict = false;
        }
        let result = match self.state.apply(&event) {
            Ok(next) => {
                self.state = next;
                self.sent.push(body);
                json!({"accepted":true})
            }
            Err(error) => {
                let reason = match error {
                    ramflux_protocol::SurfaceReject::Version { .. } => {
                        ramflux_sdk::SurfaceRefusalCode::StaleVersion
                    }
                    _ => ramflux_sdk::SurfaceRefusalCode::StaleHash,
                };
                json!({"accepted":false,"reason_code":reason,"renderer_error":{"code":"renderer_error","reject":error}})
            }
        };
        self.receipts.insert(id, result.clone());
        if self.lose_at == Some(self.sent.len()) {
            self.lose_at = None;
            return Err(Error::Bus);
        }
        Ok(result)
    }
}
impl AgentBus for SurfaceBus {
    async fn request(
        &mut self,
        method: &str,
        body: Value,
        operation: Option<&str>,
    ) -> Result<Value> {
        match method {
            "message.read" => Ok(super::support::message_detail(
                body["conversation_id"].as_str().ok_or(Error::State)?,
                body["message_id"].as_str().ok_or(Error::State)?,
                "@agent checklist",
                false,
            )),
            "surface.send" => self.send(body),
            "surface.get" if self.get_failures > 0 => {
                self.get_failures -= 1;
                Err(Error::Bus)
            }
            "surface.resync" => {
                let id = body["message_id"].as_str().ok_or(Error::State)?.to_string();
                if let Some(response) = self.receipts.get(&id) {
                    return Ok(response.clone());
                }
                self.resyncs.push(body);
                if self.resync_failures > 0 {
                    self.resync_failures -= 1;
                } else {
                    self.out_of_sync = false;
                }
                let response = json!({"accepted":true});
                self.receipts.insert(id, response.clone());
                if self.faults.lose_resync {
                    self.faults.lose_resync = false;
                    Err(Error::Bus)
                } else {
                    Ok(response)
                }
            }
            "surface.get" => Ok(
                json!({"surface_ref":"ref","conversation_id":"group-thread","author_principal_id":"agent-principal","executor_device_id":"agent-device","is_action_executor":!self.replica,"out_of_sync":self.out_of_sync,"version":self.state.version(),"closed":self.state.is_closed(),"surface_hash":self.state.hash(),"streams":self.state.stream_states(),"snapshot":self.state.content(),"actions":self.action.iter().collect::<Vec<_>>()}),
            ),
            _ => self.inner.request(method, body, operation).await,
        }
    }
    fn next_event(&mut self) -> impl std::future::Future<Output = Result<LocalBusFrame>> {
        std::future::ready(Err(Error::Bus))
    }
}
pub fn event(seq: u64, replica: bool) -> LocalBusFrame {
    let mut frame = super::support::incoming(seq, true);
    frame.method = "surface.changed".into();
    frame.body = json!({"conversation_id":"group-thread","surface_ref":"ref","author_principal_id":"agent-principal","executor_device_id":"agent-device","is_action_executor":!replica,"last_action_id":"decision"});
    frame
}
