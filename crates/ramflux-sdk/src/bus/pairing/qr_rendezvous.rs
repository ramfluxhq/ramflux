// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Supervisor routing for joiner QR rendezvous (`open`, `status`, `cancel`, node adoption).
use crate::bus::{actor::ActorResponse, io::request_account_id, supervisor::Supervisor};
use crate::custody::pairing::{
    HttpRelay, bus_body,
    rendezvous::{cancel_join_qr, open_join_qr, peek_delivered_profile, status_join_qr},
};
use crate::{LocalBusFrame, SdkError};
use ramflux_protocol::custody::pairing::PairingWire;
use ramflux_protocol::custody::pairing::local_dto::{
    JoinQr, JoinQrAccept, JoinQrCancel, JoinQrStatus,
};
use std::sync::Arc;

fn wire_err(error: &ramflux_protocol::custody::pairing::WireError) -> SdkError {
    match error {
        ramflux_protocol::custody::pairing::WireError::Field(name) => SdkError::PairingField(name),
        _ => SdkError::PairingCode("InvalidInput"),
    }
}

pub(in crate::bus) fn adopt_slot_node(
    supervisor: &Supervisor,
    request: &LocalBusFrame,
) -> Result<(), SdkError> {
    if request.method != "device.pair.join_qr.accept" {
        return Ok(());
    }
    let account_id = request_account_id(request)?;
    let accept: JoinQrAccept = bus_body(request.body.clone())?;
    accept.validate().map_err(|error| wire_err(&error))?;
    let profile = peek_delivered_profile(&supervisor.config.data_root, account_id, &accept)?;
    let mut nodes = supervisor.nodes.borrow_mut();
    if !nodes.profiles.contains_key(&profile.node_id) {
        let node_id = profile.node_id.clone();
        nodes.profiles.insert(node_id.clone(), profile);
        if nodes.default_node_id.is_none() {
            nodes.default_node_id = Some(node_id);
        }
        nodes.save(&supervisor.config.data_root)?;
    }
    Ok(())
}

impl Supervisor {
    pub(in crate::bus) async fn join_qr_open(
        &self,
        request: &LocalBusFrame,
    ) -> Result<ActorResponse, SdkError> {
        let account_id = request_account_id(request)?;
        crate::custody::valid_id(account_id)?;
        if self.accounts.borrow().contains_key(account_id)
            || crate::custody::account_exists(&self.config.data_root, account_id)?
        {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        let pairing_config = self
            .config
            .pairing
            .clone()
            .filter(|config| config.enabled)
            .ok_or(SdkError::PairingCode("NotFound"))?;
        let req: JoinQr = bus_body(request.body.clone())?;
        req.validate().map_err(|error| wire_err(&error))?;
        let transport = Arc::new(HttpRelay::from_config(&pairing_config)?);
        let existing_nodes = self.nodes.borrow().clone();
        let result = open_join_qr(
            &self.config.data_root,
            account_id,
            &req,
            &pairing_config,
            &existing_nodes,
            transport,
        )
        .await?;
        Ok(super::super::supervisor::reply(serde_json::to_value(result)?))
    }

    pub(in crate::bus) async fn join_qr_status(
        &self,
        request: &LocalBusFrame,
    ) -> Result<ActorResponse, SdkError> {
        let account_id = request_account_id(request)?;
        crate::custody::valid_id(account_id)?;
        let _ = self
            .config
            .pairing
            .as_ref()
            .filter(|config| config.enabled)
            .ok_or(SdkError::PairingCode("NotFound"))?;
        let req: JoinQrStatus = bus_body(request.body.clone())?;
        req.validate().map_err(|error| wire_err(&error))?;
        let result = status_join_qr(&self.config.data_root, account_id, &req).await?;
        Ok(super::super::supervisor::reply(serde_json::to_value(result)?))
    }

    pub(in crate::bus) async fn join_qr_cancel(
        &self,
        request: &LocalBusFrame,
    ) -> Result<ActorResponse, SdkError> {
        let account_id = request_account_id(request)?;
        crate::custody::valid_id(account_id)?;
        let _ = self
            .config
            .pairing
            .as_ref()
            .filter(|config| config.enabled)
            .ok_or(SdkError::PairingCode("NotFound"))?;
        let req: JoinQrCancel = bus_body(request.body.clone())?;
        req.validate().map_err(|error| wire_err(&error))?;
        let result = cancel_join_qr(&self.config.data_root, account_id, &req).await?;
        Ok(super::super::supervisor::reply(serde_json::to_value(result)?))
    }
}
